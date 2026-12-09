import type { FastifyRequest } from 'fastify'

const stages = new Set(['configuration','request','dns','tcp','tls','write','first_byte','read','http_status','authentication','response_mac','response_decode','canceled','budget'])
const codes = new Set(['invalid_fallback','invalid_request','encode_request','nonce_generation','dns_failed','transport_failed','timeout','tls_verification_failed','certificate_pin_mismatch','tls_handshake_failed','read_failed','response_too_large','http_status','authentication_rejected','rate_limited','response_mac_invalid','response_invalid','canceled','budget_exhausted'])
const object = (value: unknown): Record<string, unknown> | null => value && typeof value === 'object' && !Array.isArray(value) ? value as Record<string, unknown> : null
const exact = (value: Record<string, unknown>, required: string[], optional: string[] = []) => required.every(key => key in value) && Object.keys(value).every(key => required.includes(key) || optional.includes(key))
const ms = (value: unknown) => typeof value === 'number' && Number.isSafeInteger(value) && value >= 0 && value <= 86_400_000
const date = (value: unknown, now: number) => typeof value === 'string' && value.length <= 40 && Number.isFinite(Date.parse(value)) && Date.parse(value) <= now + 300_000
const channel = (value: unknown) => value === 'primary' || value === 'fallback'

function diagnostic(input: unknown, now: number): Record<string, unknown> | null {
  const value = object(input)
  if (!value || !exact(value, ['startedAt','attempts','channel','totalMs','attemptDetails'], ['failureStage','failureCode','retryAfterMs','retryAt']) ||
      !date(value.startedAt, now) || !channel(value.channel) || !ms(value.totalMs) || !Array.isArray(value.attemptDetails) || value.attemptDetails.length > 3 ||
      value.attempts !== value.attemptDetails.length || value.failureStage !== undefined && !stages.has(String(value.failureStage)) ||
      value.failureCode !== undefined && !codes.has(String(value.failureCode)) || value.retryAfterMs !== undefined && !ms(value.retryAfterMs) ||
      value.retryAt !== undefined && !date(value.retryAt, now + 86_400_000)) return null
  for (const [index, input] of value.attemptDetails.entries()) {
    const attempt = object(input), timings = object(attempt?.timings)
    if (!attempt || !timings || !exact(attempt, ['attempt','channel','startedAt','statusCode','connectionReused','timings'], ['failureStage','failureCode','requestId']) ||
        attempt.attempt !== index + 1 || !channel(attempt.channel) || !date(attempt.startedAt, now) || typeof attempt.statusCode !== 'number' ||
        !Number.isInteger(attempt.statusCode) || attempt.statusCode < 0 || attempt.statusCode > 599 || typeof attempt.connectionReused !== 'boolean' ||
        attempt.failureStage !== undefined && !stages.has(String(attempt.failureStage)) || attempt.failureCode !== undefined && !codes.has(String(attempt.failureCode)) ||
        attempt.requestId !== undefined && (typeof attempt.requestId !== 'string' || !/^[a-f0-9]{16}$/.test(attempt.requestId)) ||
        !exact(timings, ['dnsMs','tcpMs','tlsMs','firstByteMs','readMs','totalMs']) || !Object.values(timings).every(ms)) return null
  }
  return value
}

export function acceptHeartbeatDiagnostics(input: unknown, signedAt: number, receivedAt: number) {
  const value = object(input)
  if (!value || !Number.isSafeInteger(signedAt) || Math.abs(signedAt - receivedAt) > 60_000 ||
      JSON.stringify(value).length > 16384 || !exact(value, ['version','last','consecutiveFailures'], ['lastFailure','lastSuccessAt','lastServer']) ||
      value.version !== 1 || typeof value.consecutiveFailures !== 'number' || !Number.isInteger(value.consecutiveFailures) || value.consecutiveFailures < 0 || value.consecutiveFailures > 1_000_000 ||
      !diagnostic(value.last, receivedAt) || value.lastFailure !== undefined && !diagnostic(value.lastFailure, receivedAt) ||
      value.lastSuccessAt !== undefined && !date(value.lastSuccessAt, receivedAt)) return null
  if (value.lastServer !== undefined) {
    const server = object(value.lastServer), timings = object(server?.timings)
    if (!server || !timings || !exact(server, ['version','requestId','timings']) || server.version !== 1 ||
        typeof server.requestId !== 'string' || !/^[a-f0-9]{16}$/.test(server.requestId) || !Object.keys(timings).every(key => serverPhases.has(key)) ||
        !Object.values(timings).every(ms)) return null
  }
  // Times remain those of the observed round; receipt time never renews them.
  return value
}

export const serverPhases = new Set(['signature','nonce','protocolReport','instanceReport','heartbeatCommit','optionalInstructions','response','total'])
type Trace = { started: number; previous: number; requestId?: string; hostId?: number; timings: Record<string, number> }
const traces = new WeakMap<FastifyRequest, Trace>()
export function beginHeartbeatTrace(request: FastifyRequest) {
  const at = performance.now(); traces.set(request, { started: at, previous: at, timings: {} })
}
export function markHeartbeatPhase(request: FastifyRequest, phase: string, identity?: { requestId: string; hostId: number }) {
  const trace = traces.get(request)
  if (!trace || !serverPhases.has(phase)) return
  const at = performance.now(); trace.timings[phase] = Math.max(0, Math.round(at - trace.previous)); trace.previous = at
  if (identity) Object.assign(trace, identity)
}
export function heartbeatServerDiagnostics(request: FastifyRequest) {
  const trace = traces.get(request)
  return trace?.requestId ? { version: 1, requestId: trace.requestId, timings: { ...trace.timings, total: Math.max(0, Math.round(performance.now() - trace.started)) } } : null
}
export function finishHeartbeatTrace(request: FastifyRequest, status: number) {
  markHeartbeatPhase(request, 'response')
  const trace = traces.get(request), report = heartbeatServerDiagnostics(request)
  // Keep success logs sampled, failures/slow stages concrete and bounded.
  if (report && (status >= 400 || report.timings.total >= 1000 || parseInt(report.requestId.slice(0, 2), 16) < 4))
    request.log.info({ hostId: trace?.hostId, code: 'AGENT_HEARTBEAT_DIAGNOSTIC', status, ...report }, 'Agent heartbeat phases')
  traces.delete(request)
}
