import assert from 'node:assert/strict'
import { randomBytes } from 'node:crypto'
import { mkdtemp, mkdir, readFile, rm, writeFile, lstat } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import Fastify from 'fastify'
import jwt from '@fastify/jwt'
// @ts-ignore - same bcryptjs runtime as production auth routes.
import bcrypt from 'bcryptjs'
import { authenticator } from 'otplib'

// Explicitly isolated behavioural transactions, NOT a PostgreSQL lock/COMMIT test.
// No real credentials, external requests or customer data are used.
const privateRoot = process.env.PAYINCUS_PRIVATE_TEST_ROOT || tmpdir()
assert.ok(!/(^|[\\/])ociworker(?:-dist)?([\\/]|$)/i.test(privateRoot), 'protected directories cannot be test scratch space')
await mkdir(privateRoot, { recursive: true, mode: 0o700 })
const stateDirectory = await mkdtemp(join(privateRoot, 'api-credentials-guards-'))
process.env.NODE_ENV = 'test'
process.env.DATABASE_URL = 'postgresql://fixture:fixture@127.0.0.1:1/api_credentials_pool_test'
process.env.JWT_SECRET = randomBytes(32).toString('hex')
process.env.ENCRYPTION_KEY = randomBytes(32).toString('hex')
process.env.PLATFORM_BACKUP_STATE_DIR = stateDirectory
const { prisma, closePrismaDatabase } = await import('../src/db/prisma.js')
const { default: tokenRoutes, normalizePatExpiresAt, requiresPatStepUp, PAT_DEFAULT_LIFETIME_SECONDS,
  PAT_MIN_LIFETIME_SECONDS, PAT_MAX_LIFETIME_SECONDS } = await import('../src/routes/api-tokens.js')
const { default: oauthRoutes } = await import('../src/routes/oauth-provider.js')
const oauth = await import('../src/lib/oauth-provider.js')
const { PUBLIC_API_SCOPES, authenticatePublicApiRequest, hashPublicApiToken, getPublicApiTokenPrefix } = await import('../src/lib/public-api-auth.js')
const { authorizePublicApiWrite } = await import('../src/db/public-api-write-authorization.js')
const { encryptSensitiveData } = await import('../src/lib/security.js')
const { AuthenticationIntegrityError } = await import('../src/lib/authentication-integrity.js')
const users = await import('../src/db/users.js')
const { createVerificationCode } = await import('../src/db/email-verification.js')
const { accountOperationVerificationBinding } = await import('../src/db/operation-verification-binding.js')
const { lockApiCredentialActor, revokeUserApiCredentialsInTransaction } = await import('../src/db/api-credentials.js')
const root = resolve(import.meta.dirname, '../..')
const models = ['user', 'publicApiToken', 'oAuthClientApp', 'oAuthGrant', 'oAuthAuthorizationCode', 'oAuthAccessToken',
  'oAuthRefreshToken', 'refreshToken', 'tokenInvalidation', 'operationVerification', 'emailVerificationCode', 'log', 'instance']
type Rows = Record<string, Array<Record<string, any>>>
let state: Rows = {}, locks: string[] = [], commits = 0
let failCommit = false, failWrite: string | null = null, failRead: string | null = null
const restorers: Array<() => void> = []
const password = 'PublicFixtureStepUp1!'
const passwordHash = await bcrypt.hash(password, 12)
const originalOtpOptions = authenticator.options
const otpEpoch = 1800000000000
const otpSecret = 'JBSWY3DPEHPK3PXP'
authenticator.options = { ...originalOtpOptions, epoch: otpEpoch }
const currentOtp = authenticator.generate(otpSecret)
authenticator.options = { ...originalOtpOptions, epoch: otpEpoch - 180000 }
const expiredOtp = authenticator.generate(otpSecret)
authenticator.options = { ...originalOtpOptions, epoch: otpEpoch }
assert.notEqual(currentOtp, expiredOtp)
const actor = { id: 1, sid: 'fixture-web-session', iat: Math.floor(Date.now() / 1000) }
const admin = { id: 3, sid: 'fixture-admin-session', iat: actor.iat }
let queue = Promise.resolve()

function same(a: any, b: any): boolean {
  return a instanceof Date || b instanceof Date ? a?.getTime?.() === b?.getTime?.() : a === b
}
function matches(row: Record<string, any>, where: any = {}): boolean {
  return Object.entries(where).every(([key, value]: [string, any]) => {
    if (key === 'AND') return (Array.isArray(value) ? value : [value]).every(item => matches(row, item))
    if (key === 'OR') return value.some((item: any) => matches(row, item))
    if (key === 'NOT') return !matches(row, value)
    if (row[key] === undefined && key.includes('_') && value && typeof value === 'object') return matches(row, value)
    const actual = row[key]
    if (!value || value instanceof Date || typeof value !== 'object') return same(actual, value)
    return Object.entries(value).every(([operator, argument]: [string, any]) => {
      if (operator === 'not') return !same(actual, argument)
      if (operator === 'in') return argument.some((item: any) => same(actual, item))
      if (operator === 'equals') return typeof actual === 'string' && value.mode === 'insensitive' ? actual.toLowerCase() === argument.toLowerCase() : same(actual, argument)
      if (operator === 'mode') return true
      if (actual === null || actual === undefined) return false
      if (operator === 'gt') return actual > argument
      if (operator === 'gte') return actual >= argument
      if (operator === 'lt') return actual < argument
      if (operator === 'lte') return actual <= argument
      throw new Error('UNMODELED_FIXTURE_PREDICATE')
    })
  })
}
function project(model: string, row: any, args: any, database: Rows): any {
  if (!row) return null
  const result = { ...row }
  for (const [relation, choice] of Object.entries(args.include || args.select || {})) {
    if (!choice || !['app', 'user', 'grant'].includes(relation)) continue
    const target = relation === 'app' ? 'oAuthClientApp' : relation === 'grant' ? 'oAuthGrant' : 'user'
    const id = row[relation + 'Id']
    result[relation] = project(target, database[target].find(item => item.id === id), choice === true ? {} : choice, database)
  }
  return args.select ? Object.fromEntries(Object.keys(args.select).filter(key => args.select[key]).map(key => [key, result[key]])) : structuredClone(result)
}
function delegates(database: () => Rows) {
  const result: Record<string, any> = {}
  for (const model of models) {
    const read = (args: any = {}) => {
      if (failRead === model) { failRead = null; throw new AuthenticationIntegrityError() }
      let rows = database()[model].filter(row => matches(row, args.where))
      const ordering = Array.isArray(args.orderBy) ? args.orderBy : args.orderBy ? [args.orderBy] : []
      rows.sort((a, b) => {
        for (const order of ordering) for (const [key, direction] of Object.entries(order)) {
          if (!same(a[key], b[key])) return (a[key] > b[key] ? 1 : -1) * (direction === 'desc' ? -1 : 1)
        }
        return 0
      })
      return rows.slice(args.skip || 0, args.take === undefined ? undefined : (args.skip || 0) + args.take)
    }
    const beforeWrite = () => { if (failWrite === model) { failWrite = null; throw new Error('FIXTURE_CREDENTIAL_WRITE_FAILED') } }
    const update = (row: any, data: any) => {
      for (const [key, value] of Object.entries(data)) row[key] = value && typeof value === 'object' && 'increment' in value
        ? row[key] + value.increment : structuredClone(value)
      row.updatedAt = new Date()
      return row
    }
    const create = (args: any) => {
      beforeWrite()
      const rows = database()[model], now = new Date()
      const row = { id: Math.max(0, ...rows.map(item => item.id)) + 1, createdAt: now, updatedAt: now, revokedAt: null,
        usedAt: null, consumedAt: null, lastUsedAt: null, resourceId: null, resourceType: null,
        verified: false, verifiedAt: null, attempts: 0, deletionIntent: null, ...structuredClone(args.data) }
      rows.push(row)
      return project(model, row, args, database())
    }
    result[model] = {
      findMany: async (args: any = {}) => read(args).map(row => project(model, row, args, database())),
      findUnique: async (args: any = {}) => project(model, read(args)[0], args, database()),
      findFirst: async (args: any = {}) => project(model, read(args)[0], args, database()),
      findUniqueOrThrow: async (args: any = {}) => { const row = read(args)[0]; if (!row) throw new Error('FIXTURE_ROW_NOT_FOUND'); return project(model, row, args, database()) },
      count: async (args: any = {}) => read(args).length,
      create: async (args: any) => create(args),
      update: async (args: any) => { beforeWrite(); const row = read(args)[0]; if (!row) throw new Error('FIXTURE_ROW_NOT_FOUND'); return project(model, update(row, args.data), args, database()) },
      updateMany: async (args: any) => { beforeWrite(); const rows = read(args); rows.forEach(row => update(row, args.data)); return { count: rows.length } },
      deleteMany: async (args: any = {}) => { beforeWrite(); const selected = new Set(read(args)); database()[model] = database()[model].filter(row => !selected.has(row)); return { count: selected.size } },
      upsert: async (args: any) => { const row = read(args)[0]; if (!row) return create({ ...args, data: args.create }); beforeWrite(); return project(model, update(row, args.update), args, database()) }
    }
  }
  result.$queryRaw = async (query: any) => { locks.push((Array.isArray(query) ? query : query.strings).join('?')); return [] }
  return result
}
const live = delegates(() => state)
for (const model of models) for (const [method, implementation] of Object.entries(live[model])) {
  const holder = (prisma as any)[model], previous = holder[method]
  holder[method] = implementation
  restorers.push(() => { holder[method] = previous })
}
const previousTransaction = (prisma as any).$transaction
;(prisma as any).$transaction = async (work: (tx: any) => Promise<any>) => {
  const previous = queue
  let release!: () => void
  queue = new Promise<void>(done => { release = done })
  await previous
  const working = structuredClone(state)
  try {
    const result = await work(delegates(() => working))
    if (failCommit) { failCommit = false; throw new Error('FIXTURE_COMMIT_FAILED') }
    state = working; commits++
    return result
  } finally { release() }
}
restorers.push(() => { (prisma as any).$transaction = previousTransaction })
function fresh() {
  state = Object.fromEntries(models.map(model => [model, []]))
  const now = new Date()
  state.user = [1, 2, 3].map(id => ({ id, username: `fixture-user-${id}`, email: `fixture-${id}@example.invalid`,
    role: id === 3 ? 'admin' : 'user', status: 'active', deletionIntent: null, passwordHash,
    twoFactorEnabled: false, twoFactorSecret: null, twoFactorRecoveryCodes: null, createdAt: now, updatedAt: now }))
  state.oAuthClientApp = [1, 2].map(id => ({ id, name: `fixture-app-${id}`, clientId: `fixture-client-${id}`,
    clientSecretHash: oauth.hashOAuthSecret('fixture-client-secret'), scopes: ['profile:read', 'services:operate'],
    redirectUris: ['https://example.invalid/callback'], enabled: true, createdByUserId: 3, createdAt: now, updatedAt: now }))
  locks = []; failCommit = false; failRead = null; failWrite = null
}
function headers(id = 1, sid = id === 1 ? actor.sid : id === 3 ? admin.sid : 'fixture-other-session', iat = actor.iat) {
  return { authorization: 'Bearer ' + app.jwt.sign({ id, username: `fixture-user-${id}`, role: 'admin', sid, iat }, { expiresIn: '1h' }) }
}
function defer<T = void>() {
  let resolve!: (value: T) => void
  const promise = new Promise<T>(done => { resolve = done })
  return { promise, resolve }
}
async function stepUpGrant(operationType: 'change_password' | 'disable_2fa' = 'change_password') {
  await prisma.operationVerification.create({ data: { userId: 1, operationType, channel: 'email', code: 'fixture-hash',
    resourceType: accountOperationVerificationBinding(actor, state.user[0].email), verified: true,
    verifiedAt: new Date(), expiresAt: new Date(Date.now() + 600000) } })
}
async function pat(userId = 1, scopes: any[] = ['profile:read'], expiresAt: Date | null = null) {
  const raw = 'pat_' + randomBytes(32).toString('base64url')
  const token = await prisma.publicApiToken.create({ data: { userId, name: 'fixture-token', tokenHash: hashPublicApiToken(raw),
    tokenPrefix: getPublicApiTokenPrefix(raw), scopes, expiresAt } })
  return { raw, token }
}
async function grant(userId = 1, appId = 1) {
  return prisma.oAuthGrant.create({ data: { userId, appId, scopes: ['profile:read', 'services:operate'], lastAuthorizedAt: new Date() } })
}
async function oauthCredentials(userId = 1, appId = 1) {
  const authorization = await grant(userId, appId)
  const rawAccess = oauth.generateOAuthAccessToken(), rawRefresh = oauth.generateOAuthRefreshToken(), rawCode = oauth.generateOAuthAuthorizationCode()
  await prisma.oAuthAccessToken.create({ data: { userId, appId, grantId: authorization.id, scopes: authorization.scopes,
    tokenPrefix: oauth.getOAuthAccessTokenPrefix(rawAccess), tokenHash: oauth.hashOAuthSecret(rawAccess), expiresAt: new Date(Date.now() + 600000) } })
  await prisma.oAuthRefreshToken.create({ data: { userId, appId, grantId: authorization.id, scopes: authorization.scopes,
    tokenPrefix: oauth.getOAuthRefreshTokenPrefix(rawRefresh), tokenHash: oauth.hashOAuthSecret(rawRefresh), expiresAt: new Date(Date.now() + 600000) } })
  await prisma.oAuthAuthorizationCode.create({ data: { userId, appId, scopes: authorization.scopes, codeHash: oauth.hashOAuthSecret(rawCode),
    redirectUri: 'https://example.invalid/callback', expiresAt: new Date(Date.now() + 600000) } })
  return { authorization, rawAccess, rawRefresh, rawCode }
}
function assertRevoked(userId = 1) {
  for (const model of ['publicApiToken', 'oAuthGrant', 'oAuthAccessToken', 'oAuthRefreshToken'])
    assert.ok(state[model].filter(row => row.userId === userId).every(row => row.revokedAt instanceof Date), `${model} must be retired`)
  assert.ok(state.oAuthAuthorizationCode.filter(row => row.userId === userId).every(row => row.usedAt instanceof Date))
}
function assertLockOrder(tables: string[]) {
  const positions = tables.map(table => locks.findIndex(sql => sql.includes(`FROM ${table} `)))
  assert.ok(positions.every(position => position >= 0), 'all required locks must actually execute')
  assert.ok(positions.every((position, index) => index === 0 || position > positions[index - 1]), 'locks follow account/app/grant/credential order')
}
const app = Fastify({ logger: false })
await app.register(jwt, { secret: process.env.JWT_SECRET })
app.decorate('authenticate', async (request, reply) => {
  try { await request.jwtVerify() } catch { return reply.code(401).send({ code: 'UNAUTHORIZED' }) }
  const current = state.user.find(user => user.id === request.user.id)
  if (!current || current.status !== 'active' || current.deletionIntent !== null) return reply.code(401).send({ code: 'ACCOUNT_BANNED' })
  if (state.tokenInvalidation.some(row => row.userId === current.id && [request.user.sid, '__USER_LEVEL__'].includes(row.sessionId) && request.user.iat! <= row.invalidatedAt)) {
    return reply.code(401).send({ code: 'SESSION_INVALIDATED' })
  }
  request.user.role = current.role
})
await app.register(tokenRoutes, { prefix: '/api-tokens' })
await app.register(oauthRoutes, { prefix: '/oauth-provider' })
app.get('/public/profile', async (request, reply) => {
  const token = await authenticatePublicApiRequest(request, reply, 'profile:read')
  return token ? { userId: token.userId } : undefined
})
app.post('/public/operate', async (request, reply) => {
  const token = await authenticatePublicApiRequest(request, reply, 'services:operate')
  if (!token) return
  const allowed = await prisma.$transaction(tx => authorizePublicApiWrite(tx, token.userId, token.writeAuthorization, 'services:operate'))
  return allowed ? { allowed: true } : reply.code(403).send({ code: 'FORBIDDEN' })
})

try {
  fresh()
  const now = 1800000000000
  assert.equal(normalizePatExpiresAt(undefined, now)?.getTime(), now + PAT_DEFAULT_LIFETIME_SECONDS * 1000)
  for (const value of [null, '', 'bad', 123, new Date(now - 1).toISOString(), new Date(now + PAT_MIN_LIFETIME_SECONDS * 1000 - 1).toISOString(), new Date(now + PAT_MAX_LIFETIME_SECONDS * 1000 + 1).toISOString()]) assert.equal(normalizePatExpiresAt(value, now), null)
  for (const seconds of [PAT_MIN_LIFETIME_SECONDS, PAT_MAX_LIFETIME_SECONDS]) assert.equal(normalizePatExpiresAt(new Date(now + seconds * 1000).toISOString(), now)?.getTime(), now + seconds * 1000)
  for (const scope of PUBLIC_API_SCOPES) assert.equal(requiresPatStepUp([scope]), !scope.endsWith(':read'))
  const anonymous = await app.inject({ method: 'POST', url: '/api-tokens', payload: '{broken-json', headers: { 'content-type': 'application/json' } })
  assert.equal(anonymous.statusCode, 401, 'authentication precedes parsing')
  const issued = await app.inject({ method: 'POST', url: '/api-tokens', headers: headers(), payload: { name: 'fixture-read', scopes: ['profile:read'], userId: 2 } })
  assert.equal(issued.statusCode, 201)
  assert.equal(state.publicApiToken[0].userId, 1, 'body owner cannot override principal')
  assert.ok(Date.parse(issued.json().apiToken.expiresAt) >= Date.now() + (PAT_DEFAULT_LIFETIME_SECONDS - 5) * 1000)
  assert.equal(state.publicApiToken[0].tokenHash, hashPublicApiToken(issued.json().token))
  assert.equal((await app.inject({ method: 'POST', url: '/public/operate', headers: { authorization: 'Bearer ' + issued.json().token } })).statusCode, 403, 'read-only PAT cannot operate')
  const expiry = state.publicApiToken[0].expiresAt
  state.publicApiToken[0].expiresAt = new Date(Date.now() - 1)
  const expired = await app.inject({ url: '/public/profile', headers: { authorization: 'Bearer ' + issued.json().token } })
  assert.equal(expired.statusCode, 401); assert.equal(expired.json().code, 'PUBLIC_API_TOKEN_EXPIRED')
  state.publicApiToken[0].expiresAt = expiry
  const list = await app.inject({ url: '/api-tokens?userId=2', headers: headers() })
  assert.equal(list.statusCode, 200); assert.equal(list.headers['cache-control'], 'no-store')
  assert.ok(!list.body.includes(issued.json().token) && !list.body.includes(state.publicApiToken[0].tokenHash))
  assert.equal((await app.inject({ method: 'DELETE', url: '/api-tokens/1', headers: headers(2) })).statusCode, 404)
  assert.equal((await app.inject({ method: 'DELETE', url: '/api-tokens/1', headers: headers(3) })).statusCode, 404, 'admin is not granted someone else’s personal token')
  for (const id of ['0', '-1', '1x', '2147483648']) assert.equal((await app.inject({ method: 'DELETE', url: '/api-tokens/' + id, headers: headers() })).statusCode, 400)
  const before = state.publicApiToken.length
  for (const payload of [{ name: 'bad', scopes: ['admin:write'] }, { name: 'bad', scopes: ['profile:read'], expiresAt: null }, { name: 'bad', scopes: ['profile:read'], expiresAt: new Date(Date.now() + 60000).toISOString() }]) {
    assert.equal((await app.inject({ method: 'POST', url: '/api-tokens', headers: headers(), payload })).statusCode, 400)
  }
  assert.equal(state.publicApiToken.length, before)
  for (const scope of PUBLIC_API_SCOPES.filter(scope => requiresPatStepUp([scope]))) {
    const response = await app.inject({ method: 'POST', url: '/api-tokens', headers: headers(), payload: { name: 'fixture-write', scopes: [scope] } })
    assert.equal(response.statusCode, 403); assert.equal(response.json().code, 'API_TOKEN_STEP_UP_REQUIRED')
  }
  assert.equal((await app.inject({ method: 'POST', url: '/api-tokens', headers: headers(), payload: { name: 'fixture-write', scopes: ['services:operate'], currentPassword: 'wrong-fixture' } })).json().code, 'API_TOKEN_STEP_UP_FAILED')
  assert.equal(state.tokenInvalidation.length, 0, 'step-up failure does not claim session revocation')
  state.user[0].twoFactorEnabled = true; state.user[0].twoFactorSecret = encryptSensitiveData(otpSecret)
  for (const code of [undefined, '000000', expiredOtp]) {
    const response = await app.inject({ method: 'POST', url: '/api-tokens', headers: headers(), payload: { name: 'fixture-write', scopes: ['services:operate'], currentPassword: password, totpCode: code } })
    assert.equal(response.statusCode, 403); assert.equal(response.json().code, 'INVALID_2FA_CODE')
  }
  const valid = await app.inject({ method: 'POST', url: '/api-tokens', headers: headers(), payload: { name: 'fixture-write', scopes: ['services:operate'], currentPassword: password, totpCode: currentOtp } })
  assert.equal(valid.statusCode, 201)
  const transactionForOtp = (prisma as any).$transaction, beforeOtpWait = state.publicApiToken.length
  let otpTransactions = 0
  ;(prisma as any).$transaction = async (work: any) => {
    if (++otpTransactions === 2) authenticator.options = { ...originalOtpOptions, epoch: otpEpoch + 180000 }
    return transactionForOtp(work)
  }
  try {
    const staleOtp = await app.inject({ method: 'POST', url: '/api-tokens', headers: headers(), payload: { name: 'fixture-stale-totp', scopes: ['services:operate'], currentPassword: password, totpCode: currentOtp } })
    assert.equal(staleOtp.statusCode, 403); assert.equal(staleOtp.json().code, 'INVALID_2FA_CODE')
    assert.equal(state.publicApiToken.length, beforeOtpWait, 'TOTP that aged out during the lock wait cannot mint')
  } finally { (prisma as any).$transaction = transactionForOtp; authenticator.options = { ...originalOtpOptions, epoch: otpEpoch } }
  state.user[0].twoFactorSecret = 'unauthenticated-fixture-secret'
  assert.equal((await app.inject({ method: 'POST', url: '/api-tokens', headers: headers(), payload: { name: 'fixture-write', scopes: ['services:operate'], currentPassword: password, totpCode: currentOtp } })).statusCode, 503)
  failRead = 'user'
  assert.equal((await app.inject({ url: '/api-tokens', headers: headers() })).statusCode, 500, 'signed record read failure cannot become issuance permission')
  console.log('PASS actual Fastify PAT routes: authentication/owner/role/scope, finite expiry/default/bounds, hashed one-time receipt, current password + real current/expired TOTP, fail-closed secret/seal read')

  fresh()
  const ownPat = await pat(), otherPat = await pat(2)
  const own = await oauthCredentials(), other = await oauthCredentials(2), anotherApp = await oauthCredentials(1, 2)
  assert.equal((await app.inject({ url: '/oauth-provider/authorizations', headers: headers() })).json().authorizations.length, 2)
  assert.equal((await app.inject({ method: 'DELETE', url: '/oauth-provider/authorizations/' + other.authorization.id, headers: headers() })).statusCode, 404)
  const snapshot = structuredClone(state)
  failWrite = 'oAuthRefreshToken'
  assert.equal((await app.inject({ method: 'DELETE', url: '/oauth-provider/authorizations/' + own.authorization.id, headers: headers() })).statusCode, 500)
  assert.deepEqual(state, snapshot, 'failed grant revocation rolls back grant, access tokens and authorization codes')
  const revoked = await app.inject({ method: 'DELETE', url: '/oauth-provider/authorizations/' + own.authorization.id, headers: headers() })
  assert.equal(revoked.statusCode, 200); assert.equal(revoked.json().authorization.active, false)
  const revokeDate = revoked.json().authorization.revokedAt
  assert.equal((await app.inject({ method: 'DELETE', url: '/oauth-provider/authorizations/' + own.authorization.id, headers: headers() })).json().authorization.revokedAt, revokeDate)
  assert.equal(state.oAuthGrant.find(row => row.id === anotherApp.authorization.id)!.revokedAt, null)
  assert.equal(state.oAuthGrant.find(row => row.id === other.authorization.id)!.revokedAt, null)
  assert.equal((await app.inject({ url: '/public/profile', headers: { authorization: 'Bearer ' + own.rawAccess } })).statusCode, 401)
  assert.equal((await app.inject({ url: '/public/profile', headers: { authorization: 'Bearer ' + anotherApp.rawAccess } })).statusCode, 200)
  failCommit = true
  assert.equal((await app.inject({ method: 'DELETE', url: '/api-tokens/' + ownPat.token.id, headers: headers() })).statusCode, 500)
  assert.equal(state.publicApiToken[0].revokedAt, null, 'failed COMMIT has no revoked success')
  const patRevoke = await app.inject({ method: 'DELETE', url: '/api-tokens/' + ownPat.token.id, headers: headers() })
  assert.equal(patRevoke.statusCode, 200); assert.ok(patRevoke.json().apiToken.revokedAt)
  assert.equal((await app.inject({ url: '/public/profile', headers: { authorization: 'Bearer ' + ownPat.raw } })).statusCode, 401)
  assert.equal((await app.inject({ url: '/public/profile', headers: { authorization: 'Bearer ' + otherPat.raw } })).statusCode, 200)
  console.log('PASS actual grant/PAT revocation routes: own-only list/revoke, linked code/access/refresh retirement, idempotent receipt, other app/user preserved, failed write/COMMIT rollback and bearer denial')

  fresh(); await pat(); await oauthCredentials(); await pat(2); await oauthCredentials(2)
  const selfService = await app.inject({ method: 'POST', url: '/api-tokens/revoke-all', headers: headers(), payload: { userId: 2 } })
  assert.equal(selfService.statusCode, 200); assert.equal(selfService.json().revoked, true)
  assertRevoked(); assert.equal(state.publicApiToken.find(row => row.userId === 2)!.revokedAt, null)
  assert.equal((await app.inject({ url: '/api-tokens', headers: headers() })).statusCode, 200, 'bulk API revocation leaves Web session usable')
  const unchanged = structuredClone(state)
  await users.updateUserProfileIfCurrent((await users.get2FAMutationState(1))!, { avatarStyle: 'initials' }, actor)
  assert.deepEqual(state.publicApiToken, unchanged.publicApiToken)
  console.log('PASS self-service bulk API revocation: own PAT/OAuth credentials only, current Web session and other user preserved; ordinary avatar update does not expand revocation')

  fresh(); await pat(); const recoveryCredentials = await oauthCredentials(); await pat(2); await stepUpGrant()
  const expected = (await users.get2FAMutationState(1))!
  const prior = structuredClone(state)
  failWrite = 'oAuthRefreshToken'
  await assert.rejects(users.updateUserProfileIfCurrent(expected, { passwordHash: 'fixture-new-hash' }, actor), /FIXTURE_CREDENTIAL_WRITE_FAILED/)
  assert.deepEqual(state, prior, 'failed credential retirement rolls back password and step-up consumption')
  failCommit = true
  await assert.rejects(users.updateUserProfileIfCurrent(expected, { passwordHash: 'fixture-new-hash' }, actor), /FIXTURE_COMMIT_FAILED/)
  assert.deepEqual(state, prior)
  await users.updateUserProfileIfCurrent(expected, { passwordHash: 'fixture-new-hash' }, actor)
  assertRevoked(); assert.equal(state.publicApiToken.find(row => row.userId === 2)!.revokedAt, null)
  assert.equal((await app.inject({ url: '/api-tokens', headers: headers() })).statusCode, 401)
  await assert.rejects(oauth.exchangeOAuthRefreshToken({ clientId: 'fixture-client-1', clientSecret: 'fixture-client-secret', refreshToken: recoveryCredentials.rawRefresh }))
  await assert.rejects(oauth.exchangeOAuthAuthorizationCode({ clientId: 'fixture-client-1', clientSecret: 'fixture-client-secret', code: recoveryCredentials.rawCode, redirectUri: 'https://example.invalid/callback' }))
  console.log('PASS current password change: atomic grant/password/Web/PAT/OAuth retirement, rollback on write and COMMIT failure, old Web/refresh/code denied; unrelated user retained')

  fresh(); await pat(); await oauthCredentials()
  const resetCode = await createVerificationCode(state.user[0].email, 'password_reset')
  assert.ok(resetCode)
  const resetState = (await users.get2FAMutationState(1))!, resetBefore = structuredClone(state)
  assert.equal((await users.resetPasswordWithEmailVerification(resetState, 'wrong-code', 'fixture-reset-hash')).valid, false)
  assert.equal(state.publicApiToken[0].revokedAt, null, 'invalid recovery proof never retires credentials')
  const afterWrong = structuredClone(state)
  failWrite = 'oAuthRefreshToken'
  await assert.rejects(users.resetPasswordWithEmailVerification(resetState, resetCode.code, 'fixture-reset-hash'), /FIXTURE_CREDENTIAL_WRITE_FAILED/)
  assert.deepEqual(state, afterWrong, 'valid email proof and password roll back together with failed retirement')
  assert.equal((await users.resetPasswordWithEmailVerification(resetState, resetCode.code, 'fixture-reset-hash')).valid, true)
  assertRevoked(); assert.notDeepEqual(state.user, resetBefore.user)
  fresh(); await pat(); await oauthCredentials()
  let factorState = (await users.get2FAMutationState(1))!
  assert.equal(await users.replace2FAStateIfCurrent(factorState, { twoFactorSecret: 'fixture-setup' }, actor), true)
  factorState = (await users.get2FAMutationState(1))!
  assert.equal(await users.replace2FAStateIfCurrent(factorState, { twoFactorEnabled: true }, actor, true), true)
  assert.equal(state.publicApiToken[0].revokedAt, null, 'ordinary 2FA enable is not API credential recovery')
  const newActor = { ...actor, iat: actor.iat + 10 }
  factorState = (await users.get2FAMutationState(1))!
  assert.equal(await users.replace2FAStateIfCurrent(factorState, { twoFactorRecoveryCodes: 'fixture-new-code-set' }, newActor), true)
  assert.equal(state.publicApiToken[0].revokedAt, null, 'recovery-code rotation is not account recovery')
  factorState = (await users.get2FAMutationState(1))!
  assert.equal(await users.replace2FAStateIfCurrent(factorState, { twoFactorEnabled: false, twoFactorSecret: null, twoFactorRecoveryCodes: null }, newActor, true), true)
  assertRevoked()
  fresh(); await pat(); await oauthCredentials(); state.user[0].twoFactorEnabled = true
  await users.disable2FAComplete(1, admin); assertRevoked()
  console.log('PASS email reset and genuine 2FA recovery boundaries: invalid proof preserves credentials, valid proof consumes atomically, ordinary setup/enable/code rotation preserved; admin 2FA recovery retires API access')

  fresh(); await pat(); await oauthCredentials(); await pat(2)
  const adminResetState = (await users.get2FAMutationState(1))!
  state.user[2].role = 'user'
  await assert.rejects(users.updateUserProfileIfCurrent(adminResetState, { passwordHash: 'fixture-admin-reset' }, admin), /PROFILE_ACTOR_FORBIDDEN/)
  assert.equal(state.publicApiToken[0].revokedAt, null)
  state.user[2].role = 'admin'
  await users.updateUserProfileIfCurrent(adminResetState, { passwordHash: 'fixture-admin-reset' }, admin)
  assertRevoked(); assert.equal(state.publicApiToken.find(row => row.userId === 2)!.revokedAt, null)
  assert.equal(state.tokenInvalidation.filter(row => row.userId === admin.id).length, 0)
  fresh(); const scoped = await oauthCredentials()
  assert.equal((await app.inject({ method: 'POST', url: '/public/operate', headers: { authorization: 'Bearer ' + scoped.rawAccess } })).statusCode, 200)
  state.oAuthClientApp[0].scopes = ['profile:read']
  assert.equal((await app.inject({ method: 'POST', url: '/public/operate', headers: { authorization: 'Bearer ' + scoped.rawAccess } })).statusCode, 403)
  await assert.rejects(oauth.exchangeOAuthRefreshToken({ clientId: 'fixture-client-1', clientSecret: 'fixture-client-secret', refreshToken: scoped.rawRefresh }), /Requested scope exceeds/)
  state.oAuthClientApp[0].scopes = ['profile:read', 'services:operate']; state.oAuthGrant[0].scopes = ['profile:read']
  await assert.rejects(oauth.exchangeOAuthAuthorizationCode({ clientId: 'fixture-client-1', clientSecret: 'fixture-client-secret', code: scoped.rawCode, redirectUri: 'https://example.invalid/callback' }), /Requested scope exceeds/)
  state.oAuthGrant[0].scopes = ['profile:read', 'services:operate']; state.oAuthRefreshToken[0].expiresAt = new Date(0)
  await assert.rejects(oauth.exchangeOAuthRefreshToken({ clientId: 'fixture-client-1', clientSecret: 'fixture-client-secret', refreshToken: scoped.rawRefresh }), /has expired/)
  state.oAuthAuthorizationCode[0].expiresAt = new Date(0)
  await assert.rejects(oauth.exchangeOAuthAuthorizationCode({ clientId: 'fixture-client-1', clientSecret: 'fixture-client-secret', code: scoped.rawCode, redirectUri: 'https://example.invalid/callback' }), /has expired/)
  assert.equal(state.oAuthAccessToken.length, 1)
  console.log('PASS current administrator reset authorization, isolated target retirement, current app/grant scope fences for public writes and code/refresh exchange, expiry rejection without replacement tokens')

  // Force a genuine asynchronous gap between real bcrypt verification and final
  // issuance. The account state changes while the route is suspended.
  fresh(); await stepUpGrant()
  const entered = defer(), release = defer(), originalCompare = bcrypt.compare
  bcrypt.compare = async (...args: any[]) => { const valid = await originalCompare(...args); entered.resolve(); await release.promise; return valid }
  try {
    const issuance = app.inject({ method: 'POST', url: '/api-tokens', headers: headers(), payload: { name: 'late-fixture', scopes: ['services:operate'], currentPassword: password } })
    await entered.promise
    await users.updateUserProfileIfCurrent((await users.get2FAMutationState(1))!, { passwordHash: 'fixture-changed-during-step-up' }, actor)
    release.resolve()
    assert.equal((await issuance).statusCode, 409)
    assert.equal(state.publicApiToken.length, 0, 'late verified password cannot mint after recovery')
  } finally { release.resolve(); bcrypt.compare = originalCompare }

  for (const first of ['exchange', 'recovery'] as const) for (const kind of ['code', 'refresh'] as const) {
    fresh(); const credentials = await oauthCredentials()
    const exchange = () => kind === 'code'
      ? oauth.exchangeOAuthAuthorizationCode({ clientId: 'fixture-client-1', clientSecret: 'fixture-client-secret', code: credentials.rawCode, redirectUri: 'https://example.invalid/callback' })
      : oauth.exchangeOAuthRefreshToken({ clientId: 'fixture-client-1', clientSecret: 'fixture-client-secret', refreshToken: credentials.rawRefresh })
    const recovery = () => prisma.$transaction(async tx => { await lockApiCredentialActor(tx, actor); return revokeUserApiCredentialsInTransaction(tx, 1) })
    if (first === 'exchange') { locks = []; await exchange(); assertLockOrder(['users', 'oauth_client_apps', 'oauth_grants', kind === 'code' ? 'oauth_authorization_codes' : 'oauth_refresh_tokens']); await recovery() }
    else { await recovery(); await assert.rejects(exchange()) }
    assertRevoked()
    // A new, valid consent may reactivate the grant, but must not revive the old code.
    await oauth.createOAuthAuthorizationCode({ clientId: 'fixture-client-1', redirectUri: 'https://example.invalid/callback', scopes: ['profile:read'], userId: 1, actor, confirmed: true })
    await assert.rejects(oauth.exchangeOAuthAuthorizationCode({ clientId: 'fixture-client-1', clientSecret: 'fixture-client-secret', code: credentials.rawCode, redirectUri: 'https://example.invalid/callback' }), /already been used/)
    await assert.rejects(oauth.exchangeOAuthRefreshToken({ clientId: 'fixture-client-1', clientSecret: 'fixture-client-secret', refreshToken: credentials.rawRefresh }))
  }
  fresh(); const staleGrant = await grant()
  state.oAuthGrant[0].revokedAt = new Date()
  await assert.rejects(oauth.createOAuthAuthorizationCode({ clientId: 'fixture-client-1', redirectUri: 'https://example.invalid/callback', scopes: ['profile:read'], userId: 1, actor, confirmed: false }), /OAUTH_CONSENT_REQUIRED/)
  assert.ok(state.oAuthGrant.find(row => row.id === staleGrant.id)!.revokedAt)
  state.tokenInvalidation.push({ id: 1, userId: 1, sessionId: actor.sid, invalidatedAt: actor.iat })
  await assert.rejects(oauth.createOAuthAuthorizationCode({ clientId: 'fixture-client-1', redirectUri: 'https://example.invalid/callback', scopes: ['profile:read'], userId: 1, actor, confirmed: true }), /AUTHENTICATION_STATE_CHANGED/)
  console.log('PASS controlled asynchronous PAT recovery race; serialized memory exchange/recovery in both orders, executed SQL lock ordering, re-consent cannot revive old code/refresh, stale session and implicit revoked consent rejected (native PG concurrency unverified)')

  fresh(); const heldCredentials = await oauthCredentials()
  const hold = join(stateDirectory, 'recovery-hold.json')
  await writeFile(hold, '{}', { mode: 0o600 })
  const heldBefore = structuredClone(state)
  for (const input of [{ method: 'GET', url: '/api-tokens' }, { method: 'POST', url: '/api-tokens/revoke-all' }, { method: 'DELETE', url: '/oauth-provider/authorizations/1' }] as const) {
    assert.equal((await app.inject({ ...input, headers: headers() })).statusCode, 503)
  }
  await assert.rejects(oauth.exchangeOAuthRefreshToken({ clientId: 'fixture-client-1', clientSecret: 'fixture-client-secret', refreshToken: heldCredentials.rawRefresh }), /PLATFORM_RECOVERY_HELD/)
  assert.deepEqual(state, heldBefore)
  await rm(hold)
  const helper = await readFile(join(root, 'server/src/db/api-credentials.ts'), 'utf8')
  assert.ok(!helper.includes('$executeRaw') && !helper.includes('seal('), 'revocation must use protected delegates, not raw writes or reseal old rows')
  const profile = await readFile(join(root, 'client/src/views/ProfileView.vue'), 'utf8')
  assert.ok(profile.includes("import.meta.env.VITE_APP_ENTRY === 'admin' ? null") && profile.includes('defineAsyncComponent'))
  console.log(`PASS platform recovery hold and signed-delegate boundaries; ${commits} memory commits exercised. No PostgreSQL, production, remote service, build or customer actions.`)
} finally {
  authenticator.options = originalOtpOptions
  await app.close()
  for (const restore of restorers.reverse()) restore()
  await closePrismaDatabase()
  const metadata = await lstat(stateDirectory)
  assert.ok(metadata.isDirectory() && !metadata.isSymbolicLink() && resolve(stateDirectory).startsWith(resolve(privateRoot)))
  await rm(stateDirectory, { recursive: true })
}
process.exit(0)
