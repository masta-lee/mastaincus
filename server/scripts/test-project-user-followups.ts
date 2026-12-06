import assert from 'node:assert/strict'
import { randomBytes } from 'node:crypto'
import { readFileSync } from 'node:fs'
import ts from 'typescript'
import Fastify from 'fastify'

// Real state signing/consumption and the shipped callback handler, with only
// persistence/network collaborators replaced. Never connect to a database/provider.
process.env.NODE_ENV = 'test'
process.env.DATABASE_URL = 'postgresql://fixture:fixture@127.0.0.1:1/user_followup_pool_test'
process.env.JWT_SECRET = randomBytes(32).toString('hex')
process.env.ENCRYPTION_KEY = randomBytes(32).toString('hex')
const { generateOAuthState, verifyAndConsumeOAuthState } = await import('../src/lib/security.js')
const { closePrismaDatabase } = await import('../src/db/prisma.js')
const { getSafeRedirectUrl } = await import('../src/lib/redirect-validator.js')
const feedback = await import('../../client/src/utils/oauth-feedback.js')
const source = readFileSync(new URL('../src/routes/oauth.ts', import.meta.url), 'utf8')
const file = ts.createSourceFile('oauth.ts', source, ts.ScriptTarget.Latest, true, ts.ScriptKind.TS)
let callback: ts.Expression | undefined
function visit(node: ts.Node) {
  if (ts.isCallExpression(node) && node.arguments[0]?.getText(file) === "'/callback/:provider'") callback = node.arguments.at(-1)
  ts.forEachChild(node, visit)
}
visit(file)
assert.ok(callback, 'the shipped callback must be found')
const helpers = file.statements.filter(node => ts.isFunctionDeclaration(node) &&
  ['isAdminRedirectPath', 'getLoginPathForRedirect', 'redirectWithQuery'].includes(node.name?.text || '')).map(node => node.getText(file)).join('\n')
const javascript = ts.transpileModule(`${helpers}\nconst callback = ${callback.getText(file)};`,
  { compilerOptions: { target: ts.ScriptTarget.ES2022, module: ts.ModuleKind.ESNext } }).outputText
let securityEvents = 0
const handler = new Function('verifyAndConsumeOAuthState', 'logSecurityEvent', 'SecurityEventType', 'getSafeRedirectUrl',
  `${javascript}\nreturn callback`)(verifyAndConsumeOAuthState, async () => { securityEvents++ },
  { LOGIN_FAILED: 'login_failed', SUSPICIOUS_ACTIVITY: 'suspicious_activity' }, getSafeRedirectUrl)
const app = Fastify()
app.get('/callback/:provider', handler)

const storage = new Map<string, string>()
const descriptor = Object.getOwnPropertyDescriptor(globalThis, 'sessionStorage')
Object.defineProperty(globalThis, 'sessionStorage', { configurable: true, value: {
  getItem: (key: string) => storage.get(key) ?? null, setItem: (key: string, value: string) => storage.set(key, value),
  removeItem: (key: string) => storage.delete(key)
} })
const actor = (id = 7, sid = 'current-tab-session', role = 'user') => ({ user: { id, role },
  token: `fixture.${Buffer.from(JSON.stringify({ id, role, sid, iat: 1 })).toString('base64url')}.not-a-signature` })
const state = (mode: 'bind' | 'login', path: string) => generateOAuthState(mode, path,
  mode === 'bind' ? { userId: 7, issuedAt: 1, sessionId: 'current-tab-session' } : undefined)
const inject = (query: Record<string, string>) => app.inject({ url: `/callback/github?${new URLSearchParams(query)}` })
try {
  for (const mode of ['bind', 'login'] as const) {
    for (const path of [mode === 'bind' ? '/profile?tab=security#oauth' : '/dashboard', mode === 'bind' ? '/admin/profile' : '/admin/users']) {
      const signed = await state(mode, path)
      const response = await inject({ state: signed, error: 'access_denied' })
      assert.equal(response.statusCode, 302)
      const location = new URL(response.headers.location!, 'https://fixture.invalid')
      assert.equal(location.pathname, mode === 'bind' ? path.split(/[?#]/)[0] : path.startsWith('/admin/') ? '/admin/login' : '/login')
      assert.equal(location.searchParams.get('error'), 'access_denied')
      if (path.includes('#')) assert.equal(location.hash, '#oauth')
      assert.equal(await verifyAndConsumeOAuthState(signed), null, 'cancelled state is consumed once')
      const replay = await inject({ state: signed, error: 'access_denied' })
      assert.equal(new URL(replay.headers.location!, 'https://fixture.invalid').searchParams.get('error'), 'state_expired')
    }
  }
  const missing = await inject({ error: 'access_denied' })
  assert.equal(missing.headers.location, '/login?error=invalid_state', 'missing state never adopts a profile return path')
  const invalid = await inject({ state: 'forged.payload', error: 'access_denied' })
  assert.equal(invalid.headers.location, '/login?error=state_expired')
  const signed = await state('bind', '/profile')
  const untrusted = await inject({ state: signed, error: 'arbitrary-provider-data' })
  assert.equal(untrusted.headers.location, '/profile?error=oauth_error', 'provider text is not reflected or logged')
  const originalNow = Date.now
  let expired: string
  try { Date.now = () => originalNow() - 11 * 60 * 1000; expired = await state('bind', '/profile') }
  finally { Date.now = originalNow }
  assert.equal((await inject({ state: expired!, error: 'access_denied' })).headers.location, '/login?error=state_expired')
  assert.ok(securityEvents >= 6)

  const now = Date.now()
  const current = actor()
  feedback.rememberOAuthBindingReturn(current, '/profile', now)
  assert.ok(![...storage.values()].join('').includes(current.token), 'feedback does not store bearer credentials')
  assert.equal(feedback.consumeOAuthBindingReturn(current, 'state_expired', '/profile', now + 1), '/profile')
  assert.equal(feedback.consumeOAuthBindingReturn(current, 'state_expired', '/profile', now + 2), null, 'return is consumed once')
  for (const changed of [actor(8), actor(7, 'replacement-session'), actor(7, 'current-tab-session', 'admin')]) {
    feedback.rememberOAuthBindingReturn(current, '/profile', now)
    assert.equal(feedback.consumeOAuthBindingReturn(changed, 'state_expired', '/profile', now + 1), null)
  }
  feedback.rememberOAuthBindingReturn(current, '/profile', now)
  assert.equal(feedback.consumeOAuthBindingReturn(current, 'state_expired', '/admin/profile', now + 1), null)
  feedback.rememberOAuthBindingReturn(current, '/profile', now)
  assert.equal(feedback.consumeOAuthBindingReturn(current, 'state_expired', '/profile', now + 30 * 60 * 1000), null)
  feedback.rememberOAuthBindingReturn(current, 'https://external.invalid', now)
  assert.equal(feedback.consumeOAuthBindingReturn(current, 'state_expired', '/profile', now + 1), null)
  feedback.rememberOAuthBindingReturn(current, '/profile', now + 1000)
  assert.equal(feedback.consumeOAuthBindingReturn(current, 'state_expired', '/profile', now), null)
  feedback.rememberOAuthBindingReturn(current, '/profile', now)
  assert.equal(feedback.consumeOAuthBindingReturn({ user: null, token: null }, 'state_expired', '/profile', now + 1), null)
  for (const invalidKey of ['constructor', 'toString', '__proto__', 'unknown']) assert.equal(feedback.oauthFeedbackKey(invalidKey), 'oauthFeedback.loginFailed')
  assert.equal(feedback.oauthFeedbackKey('login_code_failed'), 'oauthFeedback.exchangeFailed')
  console.log('PASS OAuth cancellation: genuine state validation/consumption, build-specific return path, replay/missing/expired rejection and bounded public errors; no provider/database accessed')
  console.log('PASS tab-only feedback: current account/session/entry binding, finite expiry, no credential persistence, no arbitrary redirect or prototype-key output')
} finally {
  if (descriptor) Object.defineProperty(globalThis, 'sessionStorage', descriptor)
  else Reflect.deleteProperty(globalThis, 'sessionStorage')
  await app.close()
  await closePrismaDatabase()
}
