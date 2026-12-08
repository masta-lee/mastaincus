import assert from 'node:assert/strict'
import crypto from 'node:crypto'
import { readFileSync } from 'node:fs'
import Fastify from 'fastify'
import jwt from '@fastify/jwt'
import cookie from '@fastify/cookie'
import ts from 'typescript'
import { Prisma } from '@prisma/client'

Object.assign(process.env, { NODE_ENV: 'test', DATABASE_URL: 'postgresql://fixture:fixture@127.0.0.1:1/oauth_purpose_pool_test',
  JWT_SECRET: crypto.randomBytes(32).toString('hex') })
const security = await import('../src/lib/security.js')
const { closePrismaDatabase } = await import('../src/db/prisma.js')
const { getRefreshTokenCookieOptions } = await import('../src/lib/cookie-config.js')
const originalNow = Date.now, initial = originalNow()
let now = initial, controls = 0
Date.now = () => now
const decode = (ticket: string) => JSON.parse(Buffer.from(ticket.split('.')[0], 'base64url').toString())
const nonce = () => crypto.randomBytes(16).toString('hex')
const sign = (value: unknown, kind: 'state' | 'login-code', legacy = false) => {
  const payload = Buffer.from(JSON.stringify(value)).toString('base64url')
  const prefix = kind === 'state' ? 'payincus/oauth-state/v1:' : 'payincus/oauth-login-code/v1:'
  return payload + '.' + crypto.createHmac('sha256', process.env.JWT_SECRET!).update(legacy ? '' : prefix).update(payload).digest('base64url')
}
const login = (extra: Record<string, unknown> = {}) => security.generateOAuthLoginCode({ userId: 1, username: 'fixture', role: 'admin',
  binding: { id: 4, provider: 'google', providerUserId: 'provider-user-id' }, ...extra })
const check = async (ticket: string, kind: 'state' | 'login-code', accepted = false) => {
  controls++
  const result = kind === 'state' ? await security.verifyAndConsumeOAuthState(ticket) : security.verifyAndConsumeOAuthLoginCode(ticket)
  assert.equal(!!result, accepted, kind + ' purpose/schema/time control')
  return result
}
const app = Fastify()
try {
  const state = await security.generateOAuthState('bind', '/admin/profile', { userId: 1, issuedAt: Math.floor(now / 1000) - 3600, sessionId: 'original-session' })
  const code = login({ authenticatedAt: now - 120000 })
  await check(state, 'login-code'); await check(code, 'state')
  assert.equal((await check(state, 'state', true))!.purpose, 'oauth-state')
  assert.equal((await check(code, 'login-code', true))!.authenticatedAt, now - 120000, 'callback start time is not reset to issuance')
  await check(state, 'state'); await check(code, 'login-code')
  for (const kind of ['state', 'login-code'] as const) {
    const valid = decode(kind === 'state' ? await security.generateOAuthState('login', '/admin/users') : login())
    const reject = async (data: unknown) => check(sign(data, kind), kind)
    const mutations: Array<[string, unknown]> = [ ['purpose', 'other'], ['purpose', undefined], ['timestamp', undefined],
      ['timestamp', 0], ['timestamp', -1], ['timestamp', 1.5], ['timestamp', String(now)], ['timestamp', now + 1],
      ['timestamp', Number.MAX_SAFE_INTEGER + 1], ['timestamp', null], ['nonce', undefined], ['nonce', 1], ['nonce', 'short'], ['nonce', 'A'.repeat(32)] ]
    for (const [field, value] of mutations) await reject({ ...valid, nonce: nonce(), [field]: value })
    for (const data of [null, [], 'text', 1, { ...valid, nonce: nonce(), extraField: true }]) await reject(data)
    await check(sign({ ...valid, nonce: nonce() }, kind, true), kind)
    const intact = kind === 'state' ? await security.generateOAuthState('login', '/admin/users') : login()
    const parts = intact.split('.'); parts[0] = Buffer.from(JSON.stringify({ ...decode(intact), userId: 99, role: 'admin' })).toString('base64url')
    await check(parts.join('.'), kind); await check(intact, kind, true)
    const padded = kind === 'state' ? await security.generateOAuthState('login', '/admin/users') : login()
    await check(padded.replace('.', '=.'), kind); await check(padded, kind, true)
    const concurrent = kind === 'state' ? await security.generateOAuthState('login', '/admin/users') : login()
    const results = await Promise.all(Array.from({ length: 20 }, () => kind === 'state' ? security.verifyAndConsumeOAuthState(concurrent) : security.verifyAndConsumeOAuthLoginCode(concurrent)))
    assert.equal(results.filter(Boolean).length, 1); controls += 20
    const ttl = kind === 'state' ? 600000 : 60000
    for (const elapsed of [ttl - 1, ttl, ttl + 1]) {
      now = initial
      const boundary = kind === 'state' ? await security.generateOAuthState('login', '/admin/users') : login()
      now = initial + elapsed
      await check(boundary, kind, elapsed < ttl)
    }
    now = initial
  }
  const validState = decode(await security.generateOAuthState('login', '/admin/users'))
  for (const extra of [{ mode: 'other' }, { mode: ['bind'], userId: 1, userIssuedAt: Math.floor(now / 1000) },
    { redirect: null }, { userId: 1 }, { mode: 'bind' }, { mode: 'bind', userId: 1, userIssuedAt: Math.floor(now / 1000) + 1 }]) {
    await check(sign({ ...validState, nonce: nonce(), ...extra }, 'state'), 'state')
  }
  const validCode = decode(login())
  for (const extra of [{ userId: 0 }, { userId: '1' }, { username: '' }, { role: 'owner' }, { binding: undefined },
    { binding: [] }, { binding: { id: 4, provider: 'other', providerUserId: 'provider-user-id' } },
    { binding: { id: 4, provider: 'google', providerUserId: 1 } }, { authenticatedAt: undefined },
    { authenticatedAt: now + 1 }, { authenticatedAt: '1' }, { mode: 'login' }]) {
    await check(sign({ ...validCode, nonce: nonce(), ...extra }, 'login-code'), 'login-code')
  }

  // Exercise the shipped exchange route and transaction function, with explicit
  // in-memory DB boundaries only. No application workers, provider or real DB runs.
  let status = 'active', missing = false, bindingMatches = true, invalidatedAt: number | undefined, transactionBanned = false
  let writes = 0, lookups = 0
  const currentUser = () => ({ id: 1, username: 'current-user', role: 'user', status })
  const tx = { async $queryRaw() {}, user: { async findUnique() { return { ...currentUser(), status: transactionBanned ? 'banned' : status } } },
    userOAuthBinding: { async findFirst({ where }: any) { return bindingMatches && where.id === 4 && where.userId === 1 && where.provider === 'google' && where.providerUserId === 'provider-user-id' ? { id: 4 } : null } },
    tokenInvalidation: { async findUnique() { return invalidatedAt === undefined ? null : { invalidatedAt } } },
    refreshToken: { async create() { writes++ } } }
  const compile = (source: string) => ts.transpileModule(source, { compilerOptions: { target: ts.ScriptTarget.ES2022, module: ts.ModuleKind.None } }).outputText
  const dbSource = readFileSync(new URL('../src/db/oauth.ts', import.meta.url), 'utf8')
  const first = dbSource.indexOf('export async function createOAuthLoginSession('), last = dbSource.indexOf('export async function unbindOwnOAuthAccount(', first)
  assert.ok(first >= 0 && last > first)
  const createSession = new Function('prisma', 'Prisma', 'generateRefreshToken', compile(dbSource.slice(first, last).replace('export async function', 'async function')) + '\nreturn createOAuthLoginSession')(
    { $transaction: async (callback: any) => callback(tx) }, Prisma, security.generateRefreshToken)
  await app.register(jwt, { secret: process.env.JWT_SECRET! }); await app.register(cookie)
  const source = readFileSync(new URL('../src/routes/oauth.ts', import.meta.url), 'utf8')
  const file = ts.createSourceFile('oauth.ts', source, ts.ScriptTarget.Latest, true, ts.ScriptKind.TS)
  let route: ts.CallExpression | undefined
  function visit(node: ts.Node) { if (ts.isCallExpression(node) && node.arguments[0]?.getText(file) === "'/exchange-code'") route = node; ts.forEachChild(node, visit) }
  visit(file); assert.ok(route)
  new Function('fastify', 'verifyAndConsumeOAuthLoginCode', 'db', 'logSecurityEvent', 'SecurityEventType', 'getRefreshTokenCookieOptions', 'getRefreshTokenSessionId', compile(route.getText(file)))(
    app, security.verifyAndConsumeOAuthLoginCode, { async findUserById() { lookups++; return missing ? null : currentUser() }, createOAuthLoginSession: createSession },
    async () => {}, { SUSPICIOUS_ACTIVITY: 'suspicious', LOGIN_FAILED: 'failed' }, getRefreshTokenCookieOptions, security.getRefreshTokenSessionId)
  const exchange = async (ticket: string, expected: number) => {
    writes = lookups = 0; controls++
    const response = await app.inject({ method: 'POST', url: '/exchange-code', payload: { code: ticket } })
    assert.equal(response.statusCode, expected)
    if (expected !== 200) { assert.equal(writes, 0); assert.equal(response.headers['set-cookie'], undefined); assert.equal(response.json().token, undefined) }
    else { assert.equal(writes, 1); assert.equal(response.json().user.role, 'user'); assert.equal(app.jwt.verify<{ role: string }>(response.json().token).role, 'user') }
    return response
  }
  const wrongPurpose = await security.generateOAuthState('bind', '/admin/profile', { userId: 1, issuedAt: Math.floor(now / 1000) })
  await exchange(wrongPurpose, 401); assert.equal(lookups, 0)
  assert.ok(await security.verifyAndConsumeOAuthState(wrongPurpose), 'wrong consumer cannot consume the original state')
  const legitimate = login(); await exchange(legitimate, 200); await exchange(legitimate, 401)
  bindingMatches = false; await exchange(login(), 401); bindingMatches = true
  await exchange(login({ binding: { id: 4, provider: 'google', providerUserId: 'foreign-user' } }), 401)
  status = 'banned'; await exchange(login(), 403); status = 'active'
  missing = true; await exchange(login(), 401); missing = false
  transactionBanned = true; await exchange(login(), 401); transactionBanned = false
  invalidatedAt = Math.floor(now / 1000); await exchange(login(), 401)
  now += 120000; await exchange(login({ authenticatedAt: initial }), 401)
  invalidatedAt = undefined; await exchange(login(), 200)
  console.log(`PASS ${controls} actual OAuth signer/parser/nonce/TTL and Fastify exchange/transaction controls: purpose, schema, signature, expiry and replay reject; current binding, banning and revocation remain enforced; JWT role comes from current DB identity`)
} finally { Date.now = originalNow; await app.close(); await closePrismaDatabase() }
