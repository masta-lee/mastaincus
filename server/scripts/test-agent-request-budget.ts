/** Actual loopback streams exercise admission, byte pressure and cleanup. */
import assert from 'node:assert/strict'
import { request as httpRequest } from 'node:http'
import Fastify from 'fastify'
import { captureAgentBodyHash } from '../src/lib/agent-request-body.js'
import { createAgentRequestBudget, completeAgentRequestProcessingPermit, withAgentRequestProcessing } from '../src/lib/agent-request-budget.js'

// Tiny test-only limits make overload observable without exhausting the host.
const budget = createAgentRequestBudget({ concurrent: 2, concurrentPerAgent: 2, processing: 1, bytes: 128, bytesPerAgent: 96, bodyTimeoutMs: 1000 })
const fair = createAgentRequestBudget({ concurrent: 4, concurrentPerAgent: 3, processing: 1, bytes: 128, bytesPerAgent: 96, bodyTimeoutMs: 1000 })
const app = Fastify({ bodyLimit: 256, forceCloseConnections: true })
app.decorateRequest('agentWireBodyHash', null)
let releaseHandler: (() => void) | undefined
let handlers = 0
const order: string[] = []
let headerGate: Promise<void> | undefined, headerEntered: (() => void) | undefined, headerChecked: (() => void) | undefined, headerDisconnected: (() => void) | undefined
app.post('/report', {
  onRequest: async (request, reply) => {
    // This server tests only budgeting. Production uses the verified HMAC ID.
    if (request.headers['x-fixture-agent'] === 'cancel-before-admit') {
      request.raw.socket.once('close', () => headerDisconnected?.())
      headerEntered?.(); await headerGate
    }
    budget.admit(request, reply, String(request.headers['x-fixture-agent']))
    if (request.headers['x-fixture-agent'] === 'cancel-before-admit') headerChecked?.()
  },
  preParsing: captureAgentBodyHash
}, request => withAgentRequestProcessing(request, async () => {
  handlers++
  if (request.headers['x-fixture-release']) completeAgentRequestProcessingPermit(request)
  if (request.headers['x-fixture-hold']) await new Promise<void>(resolve => { releaseHandler = resolve })
  return { ok: true }
}))
app.post('/fair-report', { onRequest: async (request, reply) => { fair.admit(request, reply, String(request.headers['x-fixture-agent'])) }, preParsing: captureAgentBodyHash },
  (request, reply) => withAgentRequestProcessing(request, async () => {
    order.push(String(request.headers['x-fixture-agent']))
    // This budget-only fixture models the finish of a signed production reply.
    reply.header('x-incudal-response-signature', 'fixture-only')
    if (request.headers['x-fixture-hold']) await new Promise<void>(resolve => { releaseHandler = resolve })
    return { ok: true }
  }))
const pause = (ms = 10) => new Promise(resolve => setTimeout(resolve, ms))
async function wait(check: () => boolean) {
  const until = Date.now() + 2000
  while (!check()) { assert.ok(Date.now() < until, 'budget must settle after the actual stream lifecycle'); await pause() }
}
function open(agent: string, length: number, prefix = '', hold = false, path = '/report', release = false) {
  let request!: ReturnType<typeof httpRequest>
  const response = new Promise<{ status: number; body: string }>((resolve, reject) => {
    request = httpRequest({ host: '127.0.0.1', port: (app.server.address() as { port: number }).port, path, method: 'POST', agent: false,
      headers: { 'x-fixture-agent': agent, ...(hold ? { 'x-fixture-hold': '1' } : {}), ...(release ? { 'x-fixture-release': '1' } : {}), 'content-type': 'application/json', 'content-length': length } }, reply => {
      let body = ''; reply.setEncoding('utf8'); reply.on('data', chunk => { body += chunk })
      reply.once('error', reject); reply.once('end', () => resolve({ status: reply.statusCode!, body }))
    })
    request.once('error', () => resolve({ status: 0, body: 'fixture socket closed' }))
    request.flushHeaders()
    if (prefix) request.write(prefix)
  })
  return { request, response }
}
async function send(agent: string, body = '{}', hold = false, path = '/report') {
  const pending = open(agent, Buffer.byteLength(body), '', hold, path)
  pending.request.end(body)
  return pending.response
}
try {
  await app.listen({ host: '127.0.0.1', port: 0 })
  for (const bodySent of [false, true]) {
    let releaseHeader!: () => void
    headerGate = new Promise<void>(resolve => { releaseHeader = resolve })
    const entered = new Promise<void>(resolve => { headerEntered = resolve }), checked = new Promise<void>(resolve => { headerChecked = resolve })
    const disconnected = new Promise<void>(resolve => { headerDisconnected = resolve })
    const cancelledBeforeAdmission = open('cancel-before-admit', bodySent ? 2 : 20)
    if (bodySent) cancelledBeforeAdmission.request.end('{}')
    await entered; cancelledBeforeAdmission.request.destroy(); await cancelledBeforeAdmission.response; await disconnected
    releaseHeader(); await checked
    assert.deepEqual(budget.snapshot(), { activeRequests: 0, bufferedBytes: 0, agents: 0 }, 'disconnect during asynchronous header authentication cannot acquire a dead reservation')
    assert.equal(handlers, 0, 'an already disconnected authenticated request must not enter the handler')
  }
  headerGate = undefined; headerEntered = undefined; headerChecked = undefined; headerDisconnected = undefined
  const first = open('a', 20, '{'), second = open('a', 20, '{')
  await wait(() => budget.snapshot().activeRequests === 2 && budget.snapshot().bufferedBytes === 2)
  assert.equal((await send('a')).status, 429, 'duplicate authenticated identity has its own concurrency cap')
  assert.equal((await send('b')).status, 503, 'global cap is distinct from the per-Agent cap')
  first.request.destroy(); await first.response
  await wait(() => budget.snapshot().activeRequests === 1)
  assert.equal((await send('b')).status, 200, 'aborted report immediately frees a global slot')
  second.request.destroy(); await second.response
  await wait(() => budget.snapshot().activeRequests === 0)

  for (const [identity, expected] of [['b', 503], ['a', 429]] as const) {
    const held = open('a', 100, '{"label":"' + 'a'.repeat(60))
    await wait(() => budget.snapshot().bufferedBytes === 70)
    const over = open(identity, 100, '{"label":"' + 'b'.repeat(60))
    const response = await over.response
    assert.equal(response.status, expected, 'excess bytes fail before entering the parser buffer')
    assert.equal(JSON.parse(response.body).code, 'AGENT_REPORT_BUSY')
    await wait(() => budget.snapshot().bufferedBytes === 70 && budget.snapshot().activeRequests === 1)
    held.request.destroy(); await held.response
    await wait(() => budget.snapshot().activeRequests === 0 && budget.snapshot().bufferedBytes === 0)
  }
  assert.equal((await send('a', JSON.stringify({ label: 'x'.repeat(256) }))).status, 413)
  assert.equal((await send('a', '{')).status, 400)
  await wait(() => budget.snapshot().activeRequests === 0)
  assert.equal((await send('a')).status, 200, 'size/parser errors do not strand the identity budget')

  const idle = open('a', 20)
  assert.equal((await idle.response).status, 0, 'unfinished body is released by its existing deadline')
  await wait(() => budget.snapshot().activeRequests === 0)
  const processing = send('a', '{}', true)
  await wait(() => Boolean(releaseHandler))
  await pause(1100)
  assert.equal(budget.snapshot().activeRequests, 1, 'body deadline does not kill a completed report handler')
  assert.equal(budget.snapshot().bufferedBytes, 2, 'bytes stay charged until the response finishes')
  releaseHandler!(); await processing
  await wait(() => budget.snapshot().activeRequests === 0)
  releaseHandler = undefined
  const disconnected = open('a', 2, '', true)
  disconnected.request.end('{}')
  await wait(() => Boolean(releaseHandler))
  disconnected.request.destroy(); await disconnected.response
  await pause(20)
  assert.deepEqual(budget.snapshot(), { activeRequests: 1, bufferedBytes: 2, agents: 1 }, 'disconnect retains memory held by a running handler')
  const other = send('b')
  await wait(() => budget.processingSnapshot().waitingRequests === 1)
  assert.deepEqual(budget.processingSnapshot(), { processingRequests: 1, waitingRequests: 1 }, 'legitimate reports queue instead of overloading database transactions')
  releaseHandler!()
  assert.equal((await other).status, 200, 'other legitimate hosts finish through independent admission and the bounded processing queue')
  await wait(() => budget.snapshot().activeRequests === 0)

  releaseHandler = undefined
  const held = send('a', '{}', true)
  await wait(() => Boolean(releaseHandler))
  const beforeQueued = handlers, queued = open('b', 2)
  queued.request.end('{}')
  await wait(() => budget.processingSnapshot().waitingRequests === 1)
  queued.request.destroy(); await queued.response
  await wait(() => budget.processingSnapshot().waitingRequests === 0 && budget.snapshot().activeRequests === 1)
  assert.equal(handlers, beforeQueued, 'disconnected queued requests cannot enter the report handler or consume a nonce')
  releaseHandler!(); await held; await wait(() => budget.snapshot().activeRequests === 0)
  assert.equal((await send('b')).status, 200)
  assert.deepEqual(budget.processingSnapshot(), { processingRequests: 0, waitingRequests: 0 })
  assert.equal((await send('a', '{}', false, '/fair-report')).status, 200)
  releaseHandler = undefined
  const busy = send('busy', '{}', true, '/fair-report')
  await wait(() => Boolean(releaseHandler)); order.length = 0
  const known = send('a', '{}', false, '/fair-report'), recovering = send('new', '{}', false, '/fair-report')
  await wait(() => fair.processingSnapshot().waitingRequests === 2)
  releaseHandler!(); await Promise.all([busy, known, recovering])
  assert.deepEqual(order, ['new', 'a'], 'recovering senders progress ahead of already acknowledged periodic traffic')
  await wait(() => fair.snapshot().activeRequests === 0)
  releaseHandler = undefined
  const optional = open('a', 2, '', true, '/report', true)
  optional.request.end('{}'); await wait(() => Boolean(releaseHandler))
  assert.deepEqual(budget.processingSnapshot(), { processingRequests: 0, waitingRequests: 0 })
  assert.equal((await send('b')).status, 200, 'optional response work does not hold the transaction lane')
  optional.request.destroy(); await optional.response; await pause(20)
  assert.equal(budget.snapshot().bufferedBytes, 2, 'optional response work retains body memory after disconnect')
  releaseHandler!(); await wait(() => budget.snapshot().activeRequests === 0)
  assert.deepEqual(budget.snapshot(), { activeRequests: 0, bufferedBytes: 0, agents: 0 })
  console.log('PASS actual HTTP concurrency/global and per-Agent bytes, abort/size/parser/deadline release, disconnected/completed-handler memory preservation, bounded/cancelled queue and recovering-sender fairness')
} finally { releaseHandler?.(); await app.close() }
