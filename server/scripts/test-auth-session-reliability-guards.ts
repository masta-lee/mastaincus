import assert from 'node:assert/strict'
import crypto from 'node:crypto'
import { readFileSync } from 'node:fs'
import { createRequire } from 'node:module'
import Fastify from 'fastify'
import jwt from '@fastify/jwt'
import cookie from '@fastify/cookie'
import ts from 'typescript'

process.env.NODE_ENV = 'test'
process.env.DATABASE_URL ||= 'postgresql://fixture:fixture@127.0.0.1:5432/auth_reliability_pool_test'
const { FinancialIntegrityError } = await import('../src/lib/financial-integrity.js')
const { AuthenticationIntegrityError } = await import('../src/lib/authentication-integrity.js')
const { getRefreshTokenCookieOptions, getClearCookieOptions } = await import('../src/lib/cookie-config.js')
const compile = (value: string) => ts.transpileModule(value, {
  compilerOptions: { target: ts.ScriptTarget.ES2022, module: ts.ModuleKind.None }
}).outputText
const section = (source: string, start: string, end: string) => {
  const first = source.indexOf(start), last = source.indexOf(end, first)
  assert.ok(first >= 0 && last > first, `missing source boundary: ${start}`)
  return source.slice(first, last)
}
const raw = `rt_${crypto.randomBytes(32).toString('base64url')}`
const storageKey = (token: string) => `sha256:${crypto.createHash('sha256').update(token).digest('hex')}`
const sid = (token: string) => storageKey(token).slice(7, 39)
const secret = crypto.randomBytes(32).toString('hex')
let role = 'admin', status = 'active', missingUser = false, revoked = false
let sessionError: Error | undefined, userError: Error | undefined, readError: Error | undefined
let remainingReadFailures = 0, reads = 0, userReads = 0, sessionReads = 0, handlers = 0, revocations = 0
let absentRecord = false, expired = false, cleanupError = false
const prisma = {
  user: { async findUnique() {
    userReads++
    if (userError) throw userError
    return missingUser ? null : { id: 1, username: 'fixture', role, status }
  } },
  refreshToken: {
    async findUnique({ where }: { where: { token: string } }) {
      reads++
      if (remainingReadFailures-- > 0) throw readError
      if (absentRecord || where.token !== storageKey(raw)) return null
      const now = Date.now()
      return { id: 1, token: storageKey(raw), userId: 1, username: 'fixture', role,
        createdAt: new Date(now - 1000), expiresAt: new Date(now + (expired ? -1 : 60000)),
        lastActiveAt: new Date(now - 1000), ip: 'unknown', userAgent: 'unknown' }
    },
    async delete() { if (cleanupError) throw Error('controlled cleanup outage') },
    async update() {}
  }
}
const app = Fastify()
await app.register(jwt, { secret })
await app.register(cookie)
const appSource = readFileSync(new URL('../src/app.ts', import.meta.url), 'utf8')
new Function('fastify', 'prisma', 'isAccessTokenInvalidated', 'validateRecoverySession', 'recoveryHeld', 'FinancialIntegrityError', 'AuthenticationIntegrityError',
  compile(section(appSource, 'async function ensureActiveAccessToken(', '// 注意: 安全响应头已由 @fastify/helmet 处理')))(
  app, prisma, async () => { sessionReads++; if (sessionError) throw sessionError; return revoked },
  async () => true, () => false, FinancialIntegrityError, AuthenticationIntegrityError)
for (const [name, hook] of [['read', app.authenticate], ['admin', app.authenticateAdmin], ['user', app.authenticateUser]] as const) {
  app.get('/access/' + name, { onRequest: [hook] }, async request => { handlers++; return { role: request.user.role } })
}
const securitySource = readFileSync(new URL('../src/lib/security.ts', import.meta.url), 'utf8')
const verifyRefreshToken = new Function('prisma', 'crypto', 'getRefreshTokenStorageKey', 'REFRESH_TOKEN_STORAGE_PREFIX', 'FinancialIntegrityError', 'AuthenticationIntegrityError',
  compile(section(securitySource, 'export async function verifyRefreshToken(', 'export async function revokeRefreshToken(').replace('export async function', 'async function')) + '\nreturn verifyRefreshToken')(
  prisma, crypto, storageKey, 'sha256:', FinancialIntegrityError, AuthenticationIntegrityError)
const authSource = readFileSync(new URL('../src/routes/auth.ts', import.meta.url), 'utf8')
const clientRequire = createRequire(new URL('../../client/package.json', import.meta.url))
const axios = clientRequire('axios')
const clientSource = readFileSync(new URL('../../client/src/api/auth-session.ts', import.meta.url), 'utf8')
new Function('fastify', 'recoveryHeld', 'verifyRefreshToken', 'db', 'apiError', 'ErrorCode', 'revokeRefreshToken',
  'getRefreshTokenSessionId', 'updateSessionActivity', 'getRefreshTokenCookieOptions', 'getClearCookieOptions', 'FinancialIntegrityError', 'AuthenticationIntegrityError',
  compile(section(authSource, '  // 刷新 Access Token', '  // 生成邀请码 (管理员)')))(
  app, () => false, verifyRefreshToken, { findUserById: prisma.user.findUnique },
  (code: string) => ({ code, error: code }), { REFRESH_TOKEN_MISSING: 'REFRESH_TOKEN_MISSING', REFRESH_TOKEN_INVALID: 'REFRESH_TOKEN_INVALID', ACCOUNT_BANNED: 'ACCOUNT_BANNED' },
  async () => { revocations++; return true }, sid, async () => ({ expiresAt: new Date(Date.now() + 60000) }),
  getRefreshTokenCookieOptions, getClearCookieOptions, FinancialIntegrityError, AuthenticationIntegrityError)
let invalidations = 0, ticketRevocations = 0, terminalClosures = 0, revokeFailure = false
new Function('fastify', 'verifyRefreshToken', 'getRefreshTokenSessionId', 'revokeRefreshToken', 'invalidateSessionAccessToken',
  'revokeActionTicketsForSession', 'closeSessionTerminalSessions', 'getClearCookieOptions', 'logSecurityEvent', 'SecurityEventType',
  compile(section(authSource, '  // 用户登出', '  // 刷新 Access Token')))(
  app, verifyRefreshToken, sid, async () => { revocations++; if (revokeFailure) throw Error('controlled revocation write failure'); return true },
  async () => { invalidations++ }, () => { ticketRevocations++ }, () => { terminalClosures++ }, getClearCookieOptions, async () => {}, { LOGOUT: 'logout' })
const reset = () => {
  role = 'admin'; status = 'active'; missingUser = revoked = absentRecord = expired = cleanupError = revokeFailure = false
  sessionError = userError = readError = undefined
  remainingReadFailures = reads = userReads = sessionReads = handlers = revocations = invalidations = ticketRevocations = terminalClosures = 0
}
let requests = 0
try {
  for (const name of ['read', 'admin', 'user']) {
    const token = () => app.jwt.sign({ id: 1, username: 'stale', role: name === 'user' ? 'user' : 'admin', sid: sid(raw) }, { expiresIn: '15m' })
    const check = async (expected: number, code?: string, access = token()) => {
      requests++
      const response = await app.inject({ method: 'GET', url: '/access/' + name, headers: { authorization: 'Bearer ' + access } })
      assert.equal(response.statusCode, expected, name + '/' + (code || expected))
      if (code) assert.equal(response.json().code, code)
      assert.equal(handlers, expected === 200 ? 1 : 0, 'unconfirmed identity never runs the handler')
      if (expected === 503) assert.equal(response.headers['retry-after'], '5')
      return response
    }
    reset(); if (name === 'user') role = 'user'; await check(200)
    for (const failure of [Error('controlled connection refused'), Object.assign(Error('controlled pool timeout'), { code: 'P2024' })]) {
      reset(); sessionError = failure; await check(503, 'AUTH_SERVICE_UNAVAILABLE'); assert.equal(sessionReads, 1)
      reset(); userError = failure; await check(503, 'AUTH_SERVICE_UNAVAILABLE'); assert.equal(userReads, 1)
    }
    reset(); revoked = true; await check(401, 'SESSION_INVALIDATED')
    reset(); status = 'banned'; await check(401, 'ACCOUNT_BANNED')
    reset(); missingUser = true; await check(401, 'UNAUTHORIZED')
    for (const IntegrityError of [FinancialIntegrityError, AuthenticationIntegrityError]) {
      reset(); sessionError = new IntegrityError(); await check(401, 'AUTHENTICATION_INTEGRITY_FAILED')
    }
    const claims = { id: 1, username: 'fixture', role: name === 'user' ? 'user' : 'admin', sid: sid(raw),
      iat: Math.floor(Date.now() / 1000), exp: Math.floor(Date.now() / 1000) + 3600 }
    const payload = Buffer.from(JSON.stringify(claims)).toString('base64url')
    const header = Buffer.from('{"alg":"HS256","typ":"JWT"}').toString('base64url')
    const signed = token().split('.')
    const altered = (values: Record<string, unknown>) => [signed[0], Buffer.from(JSON.stringify({ ...JSON.parse(Buffer.from(signed[1], 'base64url').toString()), ...values })).toString('base64url'), signed[2]].join('.')
    for (const forged of ['invalid', Buffer.from('{"alg":"none","typ":"JWT"}').toString('base64url') + '.' + payload + '.',
      app.jwt.sign({ id: 1, role: 'admin', sid: sid(raw) }, { expiresIn: -10 }),
      header + '.' + payload + '.' + crypto.createHmac('sha256', crypto.randomBytes(32)).update(header + '.' + payload).digest('base64url'),
      altered({ id: 2 }), altered({ role: claims.role === 'admin' ? 'user' : 'admin' }), altered({ sid: crypto.randomBytes(16).toString('hex') }),
      Buffer.from('{"alg":"MD5","typ":"JWT"}').toString('base64url') + '.' + payload + '.' + crypto.createHash('md5').update('fixture').digest('hex')]) {
      reset(); await check(401, 'UNAUTHORIZED', forged); assert.equal(sessionReads + userReads, 0, 'bad/expired signatures cannot reach the database')
    }
  }
  const refresh = async (expected: number, code?: string, token = raw) => {
    requests++
    const response = await app.inject({ method: 'POST', url: '/refresh', headers: { cookie: 'refreshToken=' + encodeURIComponent(token) } })
    assert.equal(response.statusCode, expected, code || String(expected))
    if (code) assert.equal(response.json().code, code)
    if (expected === 503) {
      assert.equal(response.headers['retry-after'], '5')
      assert.equal(response.headers['set-cookie'], undefined, 'verification outage must not clear/replace the refresh cookie')
    }
    if (expected === 401 && token) assert.match(String(response.headers['set-cookie']), /refreshToken=;/)
    if (expected !== 200) assert.equal(response.json().token, undefined, 'failed verification never issues a JWT')
    return response
  }
  reset(); await refresh(200)
  reset(); readError = Error('controlled first-read failure'); remainingReadFailures = 1; await refresh(200); assert.equal(reads, 2, 'one bounded retry recovers')
  for (const failure of [Error('controlled connection refused'), Object.assign(Error('controlled transaction timeout'), { code: 'P2028' })]) {
    reset(); readError = failure; remainingReadFailures = Infinity; await refresh(503, 'AUTH_SERVICE_UNAVAILABLE'); assert.equal(reads, 2, 'failed retry ends after two reads')
  }
  reset(); userError = Error('controlled identity read failure'); await refresh(503, 'AUTH_SERVICE_UNAVAILABLE')
  reset(); absentRecord = true; await refresh(401, 'REFRESH_TOKEN_INVALID')
  reset(); expired = cleanupError = true; await refresh(401, 'REFRESH_TOKEN_INVALID')
  for (const IntegrityError of [FinancialIntegrityError, AuthenticationIntegrityError]) {
    reset(); readError = new IntegrityError(); remainingReadFailures = Infinity; await refresh(401, 'REFRESH_TOKEN_INVALID'); assert.equal(reads, 1)
    reset(); userError = new IntegrityError(); await refresh(401, 'AUTHENTICATION_INTEGRITY_FAILED')
  }
  reset(); await refresh(401, 'REFRESH_TOKEN_INVALID', storageKey(raw)); assert.equal(reads, 0, 'stored digest is never a bearer credential')
  reset(); status = 'banned'; await refresh(401, 'ACCOUNT_BANNED'); assert.equal(revocations, 1)
  for (const mode of ['valid', 'expired-jwt', 'lookup-failure', 'unidentified-lookup-failure', 'revocation-failure']) {
    reset(); requests++
    const identified = mode !== 'unidentified-lookup-failure'
    if (mode === 'lookup-failure' || !identified) { readError = Error('controlled logout lookup failure'); remainingReadFailures = Infinity }
    revokeFailure = mode === 'revocation-failure'
    const access = app.jwt.sign({ id: 1, username: 'fixture', sid: sid(raw) }, { expiresIn: mode === 'expired-jwt' || !identified ? -10 : '15m' })
    const response = await app.inject({ method: 'POST', url: '/logout', headers: { cookie: 'refreshToken=' + encodeURIComponent(raw), authorization: 'Bearer ' + access } })
    assert.equal(response.statusCode, revokeFailure ? 500 : 200, mode)
    assert.equal(revocations, 1, 'logout still attempts explicit cookie-session revocation after lookup failure')
    const cleared = !revokeFailure && identified ? 1 : 0
    assert.equal(invalidations, cleared); assert.equal(ticketRevocations, cleared); assert.equal(terminalClosures, cleared)
    if (!revokeFailure) assert.match(String(response.headers['set-cookie']), /refreshToken=;/)
    else assert.equal(response.json().message, 'controlled revocation write failure', 'failed revocation is never acknowledged as success')
  }
  // Exercise the actual fetch options against Fastify's HTTP parser. A mocked
  // Response or cookie-only inject request cannot detect an empty JSON POST.
  const origin = await app.listen({ host: '127.0.0.1', port: 0 })
  const fetchWithCookie = (input: string, options: RequestInit = {}) => fetch(origin + input, {
    ...options, headers: { ...Object.fromEntries(new Headers(options.headers)), cookie: 'refreshToken=' + encodeURIComponent(raw) }
  })
  reset()
  const malformed = await fetchWithCookie('/refresh', { method: 'POST', headers: { 'Content-Type': 'application/json' } })
  assert.equal(malformed.status, 400)
  assert.equal((await malformed.json()).code, 'FST_ERR_CTP_EMPTY_JSON_BODY')
  assert.equal(reads, 0, 'malformed JSON is rejected before refresh-session verification')
  assert.equal(malformed.headers.get('set-cookie'), null, 'parser failure does not revoke the session')
  let protocolControls = 1
  for (const file of ['App.vue', 'admin/AdminApp.vue']) {
    const source = readFileSync(new URL('../../client/src/' + file, import.meta.url), 'utf8').split('<script setup lang="ts">')[1].split('</script>')[0]
    const parsed = ts.createSourceFile(file, source, ts.ScriptTarget.Latest, true, ts.ScriptKind.TS)
    const calls: ts.CallExpression[] = []
    const visit = (node: ts.Node) => {
      if (ts.isCallExpression(node) && node.expression.getText(parsed) === 'fetch' && node.arguments[0]?.getText(parsed) === "buildApiUrl('/auth/refresh')") calls.push(node)
      ts.forEachChild(node, visit)
    }
    visit(parsed); assert.equal(calls.length, 1, file)
    reset()
    const response: Response = await new Function('fetch', 'buildApiUrl', 'refreshController', 'return ' + calls[0].getText(parsed))(
      fetchWithCookie, () => '/refresh', new AbortController())
    assert.equal(response.status, 200, file + ': the real timer request must pass JSON parsing and session verification')
    assert.equal(app.jwt.verify<{ sid: string }>((await response.json()).token).sid, sid(raw))
    protocolControls++
  }
  for (const entry of ['user', 'admin']) for (const mode of ['expired', 'near-expiry', 'reactive', 'malformed-retry', 'invalid-cookie']) {
    reset(); role = entry
    const expiresIn = mode === 'reactive' ? 3600 : mode === 'near-expiry' ? 30 : -10
    let token: string | null = app.jwt.sign({ id: 1, username: 'fixture', role: entry, sid: sid(raw) }, { expiresIn })
    if (mode === 'reactive') token = token.slice(0, token.lastIndexOf('.') + 1) + crypto.randomBytes(32).toString('base64url')
    const original = token
    let clears = 0, redirects = 0, refreshes = 0, clientClockOffset = 0
    let fault = mode === 'malformed-retry'
    absentRecord = mode === 'invalid-cookie'
    const identity = () => token ? JSON.stringify(JSON.parse(Buffer.from(token.split('.')[1], 'base64url').toString()), ['id', 'role', 'sid']) : null
    const auth = { captureAuthentication() { const target = identity(); return { aligned: true, current: () => target === identity() } },
      clearLocalAuth() { clears++; token = null }, syncToken() {} }
    const exports: { bindAuthSession?: (http: any, redirect: () => void) => void } = {}
    const modules: Record<string, unknown> = { axios: { default: axios }, '@/stores/auth': { useAuthStore: () => auth }, '@/utils/api-url': { buildApiUrl: () => '/refresh' } }
    const clientDate = class extends Date { static now() { return Date.now() + clientClockOffset } }
    new Function('exports', 'require', 'localStorage', 'fetch', 'Date', ts.transpileModule(clientSource, {
      compilerOptions: { target: ts.ScriptTarget.ES2022, module: ts.ModuleKind.CommonJS }
    }).outputText)(exports, (name: string) => { assert.ok(modules[name], name); return modules[name] },
      { getItem: () => token, setItem: (_key: string, value: string) => { token = value }, removeItem: () => { token = null } },
      async (input: string, options: RequestInit) => {
        refreshes++
        if (fault) { fault = false; return fetchWithCookie(input, { ...options, body: undefined }) }
        return fetchWithCookie(input, options)
      }, clientDate)
    const http = axios.create({ baseURL: origin, proxy: false })
    exports.bindAuthSession!(http, () => { redirects++ })
    if (mode === 'invalid-cookie') {
      await assert.rejects(http.get('/access/' + entry), (error: any) => ['UNAUTHORIZED', 'AUTHENTICATION_STATE_CHANGED'].includes(error.code))
      assert.equal(token, null); assert.equal(clears, 1); assert.equal(redirects, 1); assert.equal(handlers, 0)
    } else {
      if (mode === 'malformed-retry') {
        await assert.rejects(http.get('/access/' + entry), (error: any) => error.code === 'SESSION_REFRESH_UNAVAILABLE')
        assert.equal(token, original, 'HTTP 400 is not proof that the cookie session expired')
        assert.equal(clears + redirects + handlers + reads, 0)
        clientClockOffset = 6000 // Advance only the client's existing cooldown.
      }
      const response = await http.get('/access/' + entry)
      assert.equal(response.role, entry); assert.equal(handlers, 1)
      assert.equal(clears + redirects, 0); assert.notEqual(token, original)
      const claims = app.jwt.verify<{ sid: string; role: string; exp: number; iat: number }>(token!)
      assert.equal(claims.sid, sid(raw)); assert.equal(claims.role, entry)
      assert.equal(claims.exp - claims.iat, entry === 'admin' ? 900 : 3600, 'refresh retains the original access-token lifetime')
    }
    assert.equal(refreshes, mode === 'malformed-retry' ? 2 : 1)
    protocolControls++
  }
  console.log(`PASS ${protocolControls} native HTTP/Fastify parser/JWT/cookie controls: both timer requests and both clients refresh normally; parser 400 preserves identity and recovers without login; invalid cookies still sign out`)
  console.log(`PASS ${requests} real Fastify/JWT/cookie/auth-source controls: transient verification is bounded 503 without cookie loss or handler access; revocation, expiry, banning, integrity and forged credentials remain rejected; explicit logout retains cleanup and refuses failed revocation`)
} finally { await app.close() }

// Public OAuth ticket failures are not proof that an existing Web session failed.
let clientControls = 0
for (const entry of ['user', 'admin']) for (const expires of [3600, -10]) {
  let token: string | null = 'fixture.' + Buffer.from(JSON.stringify({ id: 1, role: entry, sid: 'original-session', exp: Math.floor(Date.now() / 1000) + expires })).toString('base64url') + '.fixture'
  let clears = 0, redirects = 0, refreshes = 0
  const identity = () => token ? JSON.parse(Buffer.from(token.split('.')[1], 'base64url').toString()).sid : null
  const auth = { captureAuthentication() { const original = identity(); return { aligned: true, current: () => original === identity() } },
    clearLocalAuth() { clears++; token = null }, syncToken() {} }
  const exports: { bindAuthSession?: (http: any, redirect: () => void) => void } = {}
  const modules: Record<string, unknown> = { axios: { default: axios }, '@/stores/auth': { useAuthStore: () => auth }, '@/utils/api-url': { buildApiUrl: (path: string) => '/api' + path } }
  new Function('exports', 'require', 'localStorage', 'fetch', ts.transpileModule(clientSource, { compilerOptions: { target: ts.ScriptTarget.ES2022, module: ts.ModuleKind.CommonJS } }).outputText)(
    exports, (name: string) => { assert.ok(modules[name], name); return modules[name] },
    { getItem: () => token, setItem: (_key: string, value: string) => { token = value }, removeItem: () => { token = null } },
    async () => { refreshes++; return new Response(JSON.stringify({ code: 'REFRESH_TOKEN_INVALID' }), { status: 401 }) })
  const http = axios.create({ adapter: async (config: any) => { throw { config, response: { status: 401, data: { code: 'INVALID_LOGIN_CODE', error: 'Controlled invalid OAuth ticket' } } } } })
  exports.bindAuthSession!(http, () => { redirects++ })
  await assert.rejects(http.post('/oauth/exchange-code', { code: 'invalid-ticket' }), (error: any) => error.code === 'INVALID_LOGIN_CODE')
  assert.equal(refreshes, 0); assert.equal(clears, 0); assert.equal(redirects, 0); assert.equal(!!token, true)
  clientControls++
  if (expires > 0) {
    await assert.rejects(http.get('/instances'), (error: any) => error.code === 'UNAUTHORIZED')
    assert.equal(refreshes, 1); assert.equal(clears, 1); assert.equal(redirects, 1); assert.equal(token, null)
    clientControls++
  }
}
console.log(`PASS ${clientControls} real Axios/shared-client controls: OAuth ticket 401 preserves the existing session without refresh, including expired access; protected Web 401 plus invalid refresh still clears it`)

// These native integration fixtures execute copied production hooks. Pin both
// their constructor parameters and actual call arguments so a new catch-path
// dependency cannot remain invisible until one particular CI failure scenario.
let fixtureControls = 0
for (const fixture of ['test-admin-instance-renewal-price-integration.ts', 'test-admin-instance-expiry-integration.ts',
  'test-admin-user-email-integration.ts', 'test-account-registration-cleanup.ts']) {
  const source = readFileSync(new URL(fixture, import.meta.url), 'utf8')
  const file = ts.createSourceFile(fixture, source, ts.ScriptTarget.Latest, true, ts.ScriptKind.TS)
  const constructors: ts.NewExpression[] = [], invocations: ts.CallExpression[] = []
  const visit = (node: ts.Node) => {
    if (ts.isNewExpression(node) && ts.isIdentifier(node.expression) && node.expression.text === 'Function' &&
      node.arguments?.[0] && ts.isStringLiteral(node.arguments[0]) && node.arguments[0].text === 'fastify') constructors.push(node)
    if (ts.isCallExpression(node)) invocations.push(node)
    ts.forEachChild(node, visit)
  }
  visit(file); assert.equal(constructors.length, 1, fixture)
  const constructor = constructors[0], names = constructor.arguments!.slice(0, -1).map(argument => {
    assert.ok(ts.isStringLiteral(argument), fixture); return argument.text
  })
  const parent = constructor.parent
  const registeredName = ts.isVariableDeclaration(parent) && ts.isIdentifier(parent.name) ? parent.name.text : undefined
  const call = invocations.find(node => node.expression === constructor || registeredName && ts.isIdentifier(node.expression) && node.expression.text === registeredName)
  assert.ok(call, fixture); assert.equal(call.arguments.length, names.length, fixture)
  for (const dependency of ['FinancialIntegrityError', 'AuthenticationIntegrityError']) {
    const position = names.indexOf(dependency); assert.ok(position >= 0, fixture)
    assert.ok(ts.isIdentifier(call.arguments[position]) && call.arguments[position].getText(file) === dependency, fixture)
  }
  const fixtureApp = Fastify(); await fixtureApp.register(jwt, { secret })
  const bindings: Record<string, unknown> = { fastify: fixtureApp, prisma,
    isAccessTokenInvalidated: async () => { if (sessionError) throw sessionError; return false },
    recoveryHeld: () => false, validateRecoverySession: async () => true, FinancialIntegrityError, AuthenticationIntegrityError }
  new Function(...names, compile(section(appSource, 'async function ensureActiveAccessToken(', '// 注意: 安全响应头已由 @fastify/helmet 处理')))(...names.map(name => bindings[name]))
  let fixtureHandlers = 0
  fixtureApp.get('/fixture', { onRequest: [fixtureApp.authenticateAdmin] }, async () => { fixtureHandlers++; return {} })
  try {
    const valid = fixtureApp.jwt.sign({ id: 1, username: 'fixture', role: 'admin', sid: sid(raw) }, { expiresIn: '15m' })
    for (const Failure of [Error, FinancialIntegrityError, AuthenticationIntegrityError]) {
      reset(); sessionError = new Failure()
      const response = await fixtureApp.inject({ method: 'GET', url: '/fixture', headers: { authorization: 'Bearer ' + valid } })
      assert.equal(response.statusCode, Failure === Error ? 503 : 401, fixture)
      assert.equal(response.json().code, Failure === Error ? 'AUTH_SERVICE_UNAVAILABLE' : 'AUTHENTICATION_INTEGRITY_FAILED', fixture)
      assert.equal(fixtureHandlers, 0, 'failed validation never invokes a business handler')
      fixtureControls++
    }
  } finally { await fixtureApp.close() }
}
console.log(`PASS ${fixtureControls} actual hook catch-path controls using all four integration fixtures' declared/invoked bindings; validation failure still refuses handlers`)
