import type { FastifyReply, FastifyRequest } from 'fastify'
import { acceptHeartbeatDiagnostics } from './agent-heartbeat-diagnostics.js'

export interface AgentRequestBudgetLimits {
  concurrent: number
  concurrentPerAgent: number
  processing: number
  bytes: number
  bytesPerAgent: number
  bodyTimeoutMs: number
}

// The Go sender retries sequentially. Keep ample overlap for old senders,
// including the seven concurrent reports in the current-authority regression.
// Count actual bytes, never reserve every host's maximum 10 MiB body up front.
const configuredPool = Number.parseInt(process.env.DB_POOL_MAX || '20', 10)
const poolSize = Number.isSafeInteger(configuredPool) && configuredPool > 0 ? configuredPool : 20
export const DEFAULT_AGENT_REQUEST_BUDGET: Readonly<AgentRequestBudgetLimits> = Object.freeze({
  concurrent: 4096,
  concurrentPerAgent: 32,
  // Avoid Prisma's transaction-start timeout during a synchronized reconnect.
  // Leave connections for credential checks and the existing workers; retain
  // the transaction timeouts and the measured 24-report upper bound.
  processing: Math.max(1, Math.min(24, poolSize - 4)),
  bytes: 512 * 1024 * 1024,
  bytesPerAgent: 32 * 1024 * 1024,
  bodyTimeoutMs: 125000
})

interface Reservation {
  charge: (bytes: number) => void
  bodyComplete: () => void
  beginProcessing: () => Promise<boolean>
  processingPermitComplete: () => void
  processingComplete: () => void
}
const reservations = new WeakMap<FastifyRequest, Reservation>()

function busyError(statusCode: number) {
  return Object.assign(new Error('Agent reports are busy; retry shortly'), { statusCode, code: 'AGENT_REPORT_BUSY' })
}

/** Only call admit after the claimed identity and its header HMAC are verified. */
export function createAgentRequestBudget(limits: Readonly<AgentRequestBudgetLimits> = DEFAULT_AGENT_REQUEST_BUDGET) {
  for (const limit of Object.values(limits)) {
    if (!Number.isSafeInteger(limit) || limit <= 0) throw new Error('Invalid Agent request budget')
  }
  const agents = new Map<string, { requests: number; bytes: number }>()
  const waiting = new Map<object, () => void>()
  const recovering = new Set<object>()
  const replies = new Map<string, number>()
  let processingCount = 0
  let active = 0, bytes = 0
  function drain() {
    while (processingCount < limits.processing && waiting.size) {
      // Keep FIFO within each class. First/recovering senders must not remain
      // behind the periodic retries of hosts that already received a reply.
      const entry = recovering.size ? recovering.values().next().value! : waiting.keys().next().value!
      const start = waiting.get(entry)!
      waiting.delete(entry); recovering.delete(entry); start()
    }
  }

  function admit(request: FastifyRequest, reply: FastifyReply, agentId: string): boolean {
    if (reservations.has(request)) throw new Error('Agent request already admitted')
    // Header authentication awaits the database. A disconnect can happen before
    // our lifecycle listeners exist; do not reserve or parse that dead request.
    if (request.raw.aborted || request.raw.socket?.destroyed || reply.raw.destroyed) {
      reply.hijack()
      return false
    }
    const agent = agents.get(agentId) ?? { requests: 0, bytes: 0 }
    const status = agent.requests >= limits.concurrentPerAgent ? 429 : active >= limits.concurrent ? 503 : null
    if (status) {
      reply.header('Connection', 'close').header('Retry-After', '1').code(status)
        .send({ code: 'AGENT_REPORT_BUSY', error: 'Agent reports are busy; retry shortly' })
      return false
    }
    active++; agent.requests++; agents.set(agentId, agent)
    let received = 0, released = false, processing = false, permit = false, transportClosed = false
    let cancelWaiting: (() => void) | undefined
    const bodyComplete = () => { clearTimeout(timer) }
    const release = () => {
      if (released) return
      released = true; bodyComplete()
      cancelWaiting?.()
      active--; bytes -= received; agent.requests--; agent.bytes -= received
      if (agent.requests === 0) agents.delete(agentId)
      reservations.delete(request)
      reply.raw.removeListener('finish', finished)
      reply.raw.removeListener('close', closed)
      request.raw.removeListener('aborted', closed)
    }
    const closed = () => { transportClosed = true; if (!processing) release() }
    const processingPermitComplete = () => {
      if (!permit) return
      permit = false; processingCount--; drain()
    }
    const finished = () => {
      if (reply.statusCode === 200 && reply.hasHeader('x-incudal-response-signature')) {
        replies.delete(agentId); replies.set(agentId, Date.now())
        if (replies.size > 8192) replies.delete(replies.keys().next().value!)
      }
      closed()
    }
    const timer = setTimeout(() => {
      // Match the existing body-read deadline; do not time out report handlers.
      request.raw.destroy()
      release()
    }, limits.bodyTimeoutMs)
    timer.unref()
    reservations.set(request, {
      bodyComplete,
      beginProcessing() {
        if (released || transportClosed) return Promise.resolve(false)
        return new Promise<boolean>(resolve => {
          const entry = {}
          const start = () => {
            cancelWaiting = undefined
            if (released || transportClosed) { resolve(false); return }
            processing = true; permit = true; processingCount++; resolve(true)
          }
          cancelWaiting = () => { waiting.delete(entry); recovering.delete(entry); cancelWaiting = undefined; resolve(false) }
          // Header HMAC was verified before reading. Only a matching wire hash
          // can give body diagnostics priority. Legacy normalization remains
          // inside the processing budget and uses signed-reply history here.
          const body = request.body as { heartbeatDiagnostics?: unknown } | null
          const claimed = request.headers['x-incudal-body-sha256']
          const wireVerified = typeof claimed === 'string' && request.agentWireBodyHash === claimed.toLowerCase()
          const report = wireVerified ? acceptHeartbeatDiagnostics(body?.heartbeatDiagnostics, Number(request.headers['x-incudal-timestamp']), Date.now()) : null
          const lastReply = report ? typeof report.lastSuccessAt === 'string' ? Date.parse(report.lastSuccessAt) : NaN : replies.get(agentId) ?? NaN
          const age = Date.now() - lastReply
          waiting.set(entry, start)
          if (!(Number.isFinite(age) && age >= -60000 && age < 120000)) recovering.add(entry)
          drain()
        })
      },
      processingPermitComplete,
      processingComplete() {
        processingPermitComplete(); processing = false
        if (transportClosed) release()
      },
      charge(size) {
        if (released) throw Object.assign(new Error('Agent report was aborted'), { statusCode: 400 })
        if (agent.bytes + size > limits.bytesPerAgent) throw busyError(429)
        if (bytes + size > limits.bytes) throw busyError(503)
        received += size; bytes += size; agent.bytes += size
      }
    })
    reply.raw.once('finish', finished)
    reply.raw.once('close', closed)
    request.raw.once('aborted', closed)
    // Keep this one-shot listener through a late socket error after finish.
    request.raw.once('error', closed)
    return true
  }

  return { admit, snapshot: () => ({ activeRequests: active, bufferedBytes: bytes, agents: agents.size }),
    processingSnapshot: () => ({ processingRequests: processingCount, waitingRequests: waiting.size }) }
}

export const agentRequestBudget = createAgentRequestBudget()

export function chargeAgentRequestBytes(request: FastifyRequest, bytes: number): void {
  reservations.get(request)?.charge(bytes)
}

export function completeAgentRequestBody(request: FastifyRequest): void {
  reservations.get(request)?.bodyComplete()
}

/** Optional reply lookups must not occupy the bounded transaction lane. */
export function completeAgentRequestProcessingPermit(request: FastifyRequest): void {
  reservations.get(request)?.processingPermitComplete()
}

/** A client disconnect cannot refund memory still held by a running handler. */
export async function withAgentRequestProcessing<T>(request: FastifyRequest, action: () => Promise<T>): Promise<T | undefined> {
  const reservation = reservations.get(request)
  if (!reservation || !await reservation.beginProcessing()) return undefined
  try { return await action() }
  finally { reservation.processingComplete() }
}
