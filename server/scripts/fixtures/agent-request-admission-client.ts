/** Independent loopback senders matching Go's heartbeat budgets and ticks. */
import { createHash, createHmac, randomUUID, timingSafeEqual } from 'node:crypto'
import { request as httpRequest } from 'node:http'
import { createAgentSignature, isValidAgentId, isValidAgentSecret } from '../../src/lib/agent-auth.js'

type Agent = { agentId: string; secret: string }
type Input = { url: string; agents: Agent[]; intervalMs: number; deadlineMs: number; capabilities: string[] }
let config: Input
try {
  let input = ''
  for await (const chunk of process.stdin) { input += chunk; if (Buffer.byteLength(input) > 1024 * 1024) throw Error() }
  config = JSON.parse(input)
} catch { throw Error('TIMED_CLIENT_FIXTURE_CONFIG_INVALID') }
const endpoint = new URL(config.url)
if (endpoint.protocol !== 'http:' || endpoint.hostname !== '127.0.0.1' || endpoint.pathname !== '/api/agent/heartbeat' ||
    !Array.isArray(config.agents) || config.agents.length !== 1000 || config.agents.some(agent => !isValidAgentId(agent.agentId) || !isValidAgentSecret(agent.secret))) {
  throw Error('TIMED_CLIENT_FIXTURE_TARGET_INVALID')
}
let stopped = false, connecting = 0, attempts = 0, timeouts = 0, fatal = '', recoveredAt: number | undefined
const started = performance.now(), succeeded = new Set<string>(), waiters: (() => void)[] = [], sleepers = new Set<() => void>()
const requests = new Set<ReturnType<typeof httpRequest>>()
const tick = (ms: number) => new Promise<void>(resolve => {
  const finish = () => { clearTimeout(timer); sleepers.delete(finish); resolve() }
  const timer = setTimeout(finish, ms); sleepers.add(finish)
})
const stop = () => { stopped = true; for (const finish of [...sleepers]) finish(); for (const request of requests) request.destroy() }
async function handshake() {
  if (connecting >= 32) await new Promise<void>(resolve => { waiters.push(resolve) })
  else connecting++
  let released = false
  return () => { if (released) return; released = true; const next = waiters.shift(); if (next) next(); else connecting-- }
}
type Attempt = { attempt: number; channel: string; startedAt: string; statusCode: number; connectionReused: boolean; timings: Record<string, number> }
function send(agent: Agent, body: string, timeout: number, connected: () => void) {
  const timestamp = String(Date.now()), nonce = randomUUID(), bodyHash = createHash('sha256').update(body).digest('hex')
  return new Promise<{ status: number; body: string; signature: string | undefined; nonce: string }>((resolve, reject) => {
    let responseStarted = false
    const request = httpRequest({ hostname: endpoint.hostname, port: endpoint.port, path: endpoint.pathname, method: 'POST', agent: false,
      headers: { 'content-type': 'application/json', 'content-length': Buffer.byteLength(body), 'x-incudal-agent-id': agent.agentId,
        'x-incudal-timestamp': timestamp, 'x-incudal-nonce': nonce, 'x-incudal-body-sha256': bodyHash,
        'x-incudal-signature': createAgentSignature(agent.secret, { method: 'POST', path: endpoint.pathname, timestamp, nonce, bodyHash }) } }, response => {
      responseStarted = true
      let output = ''; response.setEncoding('utf8'); response.on('data', chunk => { output += chunk })
      response.once('error', error => { clearTimeout(timer); requests.delete(request); reject(error) })
      response.once('end', () => { clearTimeout(timer); requests.delete(request); resolve({ status: response.statusCode!, body: output,
        signature: typeof response.headers['x-incudal-response-signature'] === 'string' ? response.headers['x-incudal-response-signature'] : undefined, nonce }) })
    })
    requests.add(request)
    request.once('socket', socket => { if (socket.connecting) socket.once('connect', connected); else connected() })
    request.once('error', error => { connected(); requests.delete(request); if (!responseStarted) { clearTimeout(timer); reject(error) } })
    const timer = setTimeout(() => { timeouts++; request.destroy(); requests.delete(request); reject(Error('TIMED_ATTEMPT_EXPIRED')) }, timeout)
    request.end(body)
  })
}
const workers = config.agents.map(async agent => {
  let lastSuccessAt: string | undefined, consecutiveFailures = 0, nextTick: number | undefined
  let last = { startedAt: new Date().toISOString(), attempts: 0, channel: 'primary', totalMs: 0, attemptDetails: [] as Attempt[] }
  try {
    while (!stopped) {
      const roundStarted = performance.now(), wallStarted = new Date().toISOString(), details: Attempt[] = []
      const body = JSON.stringify({ version: 'isolated-timed-client', capabilities: config.capabilities,
        guestProtectionStatus: { applied: true, checkedAt: new Date().toISOString() },
        hostProvisioningStatus: { version: 1, ready: true, checkedAt: new Date().toISOString() },
        metrics: { heartbeatIntervalSeconds: config.intervalMs / 1000 },
        heartbeatDiagnostics: { version: 1, last, consecutiveFailures, ...(lastSuccessAt ? { lastSuccessAt } : {}) } })
      let success = false
      for (let attempt = 1; attempt <= 3 && !stopped; attempt++) {
        const attemptStarted = performance.now(), wall = new Date().toISOString(), connected = await handshake()
        const timeout = Math.min(5000 - (performance.now() - attemptStarted), 20000 - (performance.now() - roundStarted))
        if (timeout <= 0 || stopped) { connected(); break }
        attempts++
        let response: Awaited<ReturnType<typeof send>> | undefined
        try { response = await send(agent, body, timeout, connected) } catch { /* timed transport failures are retried */ }
        const duration = Math.max(0, Math.round(performance.now() - attemptStarted))
        details.push({ attempt, channel: 'primary', startedAt: wall, statusCode: response?.status ?? 0, connectionReused: false,
          timings: { dnsMs: 0, tcpMs: 0, tlsMs: 0, firstByteMs: 0, readMs: 0, totalMs: duration } })
        if (response?.status === 200) {
          const expected = createHmac('sha256', agent.secret).update('payincus/agent-response/v1\n' + response.nonce + '\n').update(response.body).digest('hex')
          if (!response.signature || !/^[a-f0-9]{64}$/i.test(response.signature) || !timingSafeEqual(Buffer.from(expected), Buffer.from(response.signature.toLowerCase()))) {
            throw Error('TIMED_RESPONSE_MAC_INVALID')
          }
          success = true; lastSuccessAt = new Date().toISOString(); succeeded.add(agent.agentId)
          if (succeeded.size === config.agents.length) { recoveredAt = performance.now(); stop() }
          break
        }
        if (response && ![429, 500, 502, 503, 504].includes(response.status)) throw Error('TIMED_CLIENT_IDENTITY_REJECTED')
        if (attempt < 3 && !stopped) await tick(Math.max(0, Math.min(attempt * 1000, 20000 - (performance.now() - roundStarted))))
      }
      consecutiveFailures = success ? 0 : consecutiveFailures + 1
      last = { startedAt: wallStarted, attempts: details.length, channel: 'primary', totalMs: Math.max(0, Math.round(performance.now() - roundStarted)), attemptDetails: details }
      nextTick = nextTick === undefined ? performance.now() + config.intervalMs : nextTick + config.intervalMs
      if (!stopped) await tick(Math.max(0, nextTick - performance.now()))
    }
  } catch { fatal = 'TIMED_CLIENT_PROTOCOL_FAILED'; stop() }
})
const reporter = setInterval(() => process.stdout.write(JSON.stringify({ type: 'progress', recovered: succeeded.size, attempts, timeouts }) + '\n'), 10000)
const deadline = setTimeout(stop, config.deadlineMs)
await Promise.all(workers)
clearInterval(reporter); clearTimeout(deadline)
const success = !fatal && succeeded.size === config.agents.length && recoveredAt !== undefined && recoveredAt - started < config.deadlineMs
process.stdout.write(JSON.stringify({ type: 'result', recovered: succeeded.size, attempts, timeouts, elapsedMs: (recoveredAt ?? performance.now()) - started, success, code: fatal || (success ? 'OK' : 'TIMED_CLIENTS_NOT_RECOVERED') }) + '\n')
process.exitCode = success ? 0 : 1
