// Only remembers the UI return destination, never a bearer token or authorization grant.
// A callback with expired/invalid state stays rejected by the server. The current tab can
// still return to its own profile and show that rejection without losing the message.
const KEY = 'oauth-bind-return'
const RETURN_TTL_MS = 30 * 60 * 1000
const returnErrors = new Set(['invalid_state', 'state_expired', 'invalid_session', 'access_denied', 'oauth_error'])
export function oauthFeedbackKey(error: string): string {
  const keys: Record<string, string> = {
    invalid_state: 'oauthFeedback.invalidState', state_expired: 'oauthFeedback.stateExpired',
    access_denied: 'oauthFeedback.cancelled', login_code_failed: 'oauthFeedback.exchangeFailed'
  }
  return Object.hasOwn(keys, error) ? keys[error] : 'oauthFeedback.loginFailed'
}
interface FeedbackActor {
  token: string | null
  user: { id: number; role: string } | null
}

function actorIdentity(actor: FeedbackActor): string | null {
  if (!actor.token || !actor.user) return null
  try {
    const payload = JSON.parse(atob(actor.token.split('.')[1].replace(/-/g, '+').replace(/_/g, '/')))
    const session = typeof payload.sid === 'string' ? payload.sid : Number.isFinite(payload.iat) ? `legacy:${payload.iat}` : null
    return session ? `${actor.user.id}:${actor.user.role}:${session}` : null
  } catch { return null }
}

export function clearOAuthBindingReturn(): void {
  try { sessionStorage.removeItem(KEY) } catch { /* Storage can be disabled. */ }
}

export function rememberOAuthBindingReturn(actor: FeedbackActor, path: string, now = Date.now()): void {
  clearOAuthBindingReturn()
  const identity = actorIdentity(actor)
  if (!identity || !['/profile', '/admin/profile'].includes(path)) return
  try { sessionStorage.setItem(KEY, JSON.stringify({ identity, path, createdAt: now })) } catch { /* Feedback must not block authorization. */ }
}

export function consumeOAuthBindingReturn(actor: FeedbackActor, error: unknown, expectedPath: string, now = Date.now()): string | null {
  if (typeof error !== 'string' || !returnErrors.has(error)) return null
  const identity = actorIdentity(actor)
  if (!identity) { clearOAuthBindingReturn(); return null }
  try {
    const saved = JSON.parse(sessionStorage.getItem(KEY) || 'null')
    clearOAuthBindingReturn()
    if (!saved || saved.path !== expectedPath || !['/profile', '/admin/profile'].includes(saved.path) ||
      saved.identity !== identity || !Number.isFinite(saved.createdAt) ||
      saved.createdAt > now || now - saved.createdAt >= RETURN_TTL_MS) return null
    return saved.path
  } catch { clearOAuthBindingReturn(); return null }
}
