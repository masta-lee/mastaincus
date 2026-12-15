import assert from 'node:assert/strict'
import { createHash, randomBytes, randomUUID } from 'node:crypto'
import { spawn } from 'node:child_process'
import { fileURLToPath } from 'node:url'
import { performance } from 'node:perf_hooks'
import { setTimeout as delay } from 'node:timers/promises'
import { Client } from 'pg'
import { Prisma } from '@prisma/client'
import { authenticator } from 'otplib'
import bcrypt from 'bcryptjs'
import Fastify from 'fastify'
import jwt from '@fastify/jwt'
import cookie from '@fastify/cookie'

const database = new URL(process.env.DATABASE_URL || '')
assert.ok(database.hostname === '127.0.0.1' && database.pathname.endsWith('_pool_test'), 'Use an isolated local database')
process.env.NODE_ENV = 'test'
const { prisma, closePrismaDatabase } = await import('../src/db/prisma.js')
const { completePasswordLogin, PasswordLoginProofExpiredError } = await import('../src/lib/password-login.js')
const security = await import('../src/lib/security.js')
const { invalidateAllConfigCache } = await import('../src/lib/config-cache.js')
const { default: routes } = await import('../src/routes/auth.js')

if (process.env.LOGIN_HARDENING_CHILD === '1') {
  let input = ''
  for await (const chunk of process.stdin) input += String(chunk)
  const data = JSON.parse(input)
  Date.now = () => data.epoch
  const result = await completePasswordLogin(data.identity, data.proof, { ip: '127.0.0.1', userAgent: 'isolated-child' })
  assert.equal(result.success, false, 'restarting the backend must not reset the TOTP watermark')
  assert.ok(!result.success && result.reason === 'mfa_replayed')
  await closePrismaDatabase()
  process.stdout.write('RESTART_REPLAY_REJECTED')
  process.exit(0)
}

const tag = 'login-hardening-' + randomUUID().slice(0, 8)
const password = randomBytes(18).toString('hex') + 'Aa9!'
const passwordHash = await bcrypt.hash(password, 12)
const originalNow = Date.now, originalFetch = globalThis.fetch
let epoch = Math.floor(Date.now() / 30000) * 30000 + 5000
Date.now = () => epoch
const connection = { ip: '127.0.0.1', userAgent: 'isolated-login' }
const users: number[] = []
const config = { turnstile_enabled: 'false', smtp_enabled: 'false' }
const saved = await prisma.systemConfig.findMany({ where: { key: { in: Object.keys(config) } } })
const monitor = new Client({ connectionString: database.href })
const app = Fastify()
await app.register(jwt, { secret: process.env.JWT_SECRET! })
await app.register(cookie)
app.decorate('authenticate', async (request: any) => { await request.jwtVerify() })
const secret = authenticator.generateSecret()
const code = (value = secret) => authenticator.clone({ epoch, window: 0 }).generate(value)
const identity = async (id: number) => {
  const user = await prisma.user.findUniqueOrThrow({ where: { id } })
  return { id, username: user.username, role: user.role, passwordHash: user.passwordHash,
    email: user.email, identifier: user.email ?? user.username }
}
const makeUser = async (name: string, role: 'user' | 'admin' = 'user') => {
  const user = await prisma.user.create({ data: { username: tag + name, email: tag + name + '@example.test',
    passwordHash, role, twoFactorEnabled: true, twoFactorSecret: security.encryptSensitiveData(secret) } })
  users.push(user.id)
  return user
}
const wait = async (condition: () => Promise<boolean>, name: string) => {
  const end = performance.now() + 5000
  while (!await condition()) { assert.ok(performance.now() < end, name); await delay(10) }
}
let trigger: string | undefined
try {
  await monitor.connect()
  for (const [key, value] of Object.entries(config)) await prisma.systemConfig.upsert({ where: { key }, create: { key, value }, update: { value } })
  invalidateAllConfigCache()
  await app.register(routes, { prefix: '/api/auth' })
  globalThis.fetch = (async (input, options) => {
    const target = new URL(String(input))
    if (target.hostname === '127.0.0.1') return originalFetch(input, options)
    return new Response('{}', { status: 503 })
  }) as typeof fetch

  const user = await makeUser('-race')
  const expected = await identity(user.id)
  const outcomes = await Promise.all(Array.from({ length: 8 }, () => completePasswordLogin(expected, { totpCode: code() }, connection)))
  assert.equal(outcomes.filter(result => result.success).length, 1)
  assert.ok(outcomes.filter(result => !result.success).every(result => !result.success && result.reason === 'mfa_replayed'))
  assert.equal(await prisma.refreshToken.count({ where: { userId: user.id } }), 1)
  assert.equal(await prisma.passwordLoginMfaUse.count({ where: { userId: user.id } }), 1)

  await new Promise<void>((resolve, reject) => {
    const child = spawn(process.execPath, ['--import', 'tsx', fileURLToPath(import.meta.url)], {
      env: { ...process.env, LOGIN_HARDENING_CHILD: '1' }, windowsHide: true, stdio: ['pipe', 'pipe', 'pipe']
    })
    let output = ''
    child.stdout.on('data', chunk => { output += String(chunk) })
    child.stderr.resume()
    const timeout = setTimeout(() => { child.kill(); reject(Error('Restart verification timed out')) }, 15000)
    child.on('error', reject)
    child.on('close', status => { clearTimeout(timeout); status === 0 && output === 'RESTART_REPLAY_REJECTED' ? resolve() : reject(Error('Restart replay verification failed')) })
    child.stdin.end(JSON.stringify({ identity: expected, proof: { totpCode: code() }, epoch }))
  })
  epoch += 30000
  assert.equal((await completePasswordLogin(expected, { totpCode: code() }, connection)).success, true)
  epoch -= 30000
  assert.deepEqual(await completePasswordLogin(expected, { totpCode: code() }, connection), { success: false, reason: 'mfa_replayed' })
  await prisma.user.update({ where: { id: user.id }, data: { twoFactorSecret: security.encryptSensitiveData(secret) } })
  assert.deepEqual(await completePasswordLogin(expected, { totpCode: code() }, connection), { success: false, reason: 'mfa_replayed' }, 'reencrypting the same MFA identity must not reopen its step')
  const nextSecret = authenticator.generateSecret()
  await prisma.user.update({ where: { id: user.id }, data: { twoFactorSecret: security.encryptSensitiveData(nextSecret) } })
  assert.equal((await completePasswordLogin(expected, { totpCode: code(nextSecret) }, connection)).success, true)
  assert.equal(await prisma.passwordLoginMfaUse.count({ where: { userId: user.id } }), 2)
  console.log('PASS actual PostgreSQL: concurrent single use, separate-process restart, clock rollback and MFA identity replacement')

  const rollback = await makeUser('-rollback')
  const rollbackIdentity = await identity(rollback.id)
  const recovery = security.generateRecoveryCodes()
  await prisma.user.update({ where: { id: rollback.id }, data: { twoFactorRecoveryCodes: security.encodeRecoveryCodes(recovery) } })
  trigger = 'login_session_' + randomUUID().replaceAll('-', '')
  await prisma.$executeRawUnsafe(`CREATE FUNCTION ${trigger}() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN IF NEW.user_id = ${rollback.id} THEN RAISE EXCEPTION 'controlled-session-write-failure'; END IF; RETURN NEW; END $$`)
  await prisma.$executeRawUnsafe(`CREATE TRIGGER ${trigger} BEFORE INSERT ON refresh_tokens FOR EACH ROW EXECUTE FUNCTION ${trigger}()`)
  for (const proof of [{ totpCode: code() }, { recoveryCode: recovery[0] }]) await assert.rejects(completePasswordLogin(rollbackIdentity, proof, connection))
  assert.equal(await prisma.passwordLoginMfaUse.count({ where: { userId: rollback.id } }), 0)
  assert.equal(await prisma.refreshToken.count({ where: { userId: rollback.id } }), 0)
  assert.equal(security.readRecoveryCodeHashes((await prisma.user.findUniqueOrThrow({ where: { id: rollback.id } })).twoFactorRecoveryCodes!)!.length, recovery.length)
  await prisma.$executeRawUnsafe(`DROP TRIGGER ${trigger} ON refresh_tokens`)
  await prisma.$executeRawUnsafe(`DROP FUNCTION ${trigger}()`)
  trigger = undefined
  assert.equal((await completePasswordLogin(rollbackIdentity, { totpCode: code() }, connection)).success, true, 'a rolled-back TOTP remains usable')
  const recoveries = await Promise.all(Array.from({ length: 6 }, () => completePasswordLogin(rollbackIdentity, { recoveryCode: recovery[0].toLowerCase() }, connection)))
  assert.equal(recoveries.filter(result => result.success).length, 1)
  const hashes = security.readRecoveryCodeHashes((await prisma.user.findUniqueOrThrow({ where: { id: rollback.id } })).twoFactorRecoveryCodes!)!
  assert.equal(hashes.length, recovery.length - 1)
  assert.ok(!hashes.includes(createHash('sha256').update(recovery[0]).digest('hex')))
  console.log('PASS MFA receipt/recovery consumption rolls back on real session INSERT failure; recovery code has one concurrent winner')

  const expired = await makeUser('-expiry')
  trigger = 'login_expiry_' + randomUUID().replaceAll('-', '')
  await prisma.$executeRawUnsafe(`CREATE FUNCTION ${trigger}() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN IF NEW.user_id = ${expired.id} THEN PERFORM pg_sleep(0.4); END IF; RETURN NEW; END $$`)
  await prisma.$executeRawUnsafe(`CREATE TRIGGER ${trigger} BEFORE INSERT ON refresh_tokens FOR EACH ROW EXECUTE FUNCTION ${trigger}()`)
  const pendingExpiry = completePasswordLogin(await identity(expired.id), { totpCode: code() }, connection)
  const checkedExpiry = assert.rejects(pendingExpiry, PasswordLoginProofExpiredError)
  await wait(async () => (await monitor.query("SELECT EXISTS(SELECT 1 FROM pg_stat_activity WHERE wait_event='PgSleep') AS sleeping")).rows[0].sleeping, 'session insert must reach the actual expiry trigger')
  epoch += 30000
  await checkedExpiry
  assert.equal(await prisma.passwordLoginMfaUse.count({ where: { userId: expired.id } }), 0)
  assert.equal(await prisma.refreshToken.count({ where: { userId: expired.id } }), 0)
  await prisma.$executeRawUnsafe(`DROP TRIGGER ${trigger} ON refresh_tokens`)
  await prisma.$executeRawUnsafe(`DROP FUNCTION ${trigger}()`)
  trigger = undefined

  const changes = [ { status: 'banned' }, { role: 'admin' }, { passwordHash: await bcrypt.hash(randomUUID(), 12) },
    { username: tag + '-changed' }, { email: tag + '-changed@example.test' }, { twoFactorSecret: security.encryptSensitiveData(authenticator.generateSecret()) } ]
  for (const [index, change] of changes.entries()) {
    const changed = await makeUser('-state-' + index)
    const before = await identity(changed.id)
    let locked!: () => void, release!: () => void
    const ready = new Promise<void>(resolve => { locked = resolve }), gate = new Promise<void>(resolve => { release = resolve })
    let pid = 0
    const writer = prisma.$transaction(async tx => {
      await tx.$queryRaw(Prisma.sql`SELECT id FROM users WHERE id = ${changed.id} FOR UPDATE`)
      pid = (await tx.$queryRaw<Array<{ pid: number }>>(Prisma.sql`SELECT pg_backend_pid() AS pid`))[0].pid
      locked(); await gate
      await tx.user.update({ where: { id: changed.id }, data: change as Prisma.UserUpdateInput })
    }, { timeout: 10000 })
    await ready
    const pending = completePasswordLogin(before, { totpCode: code() }, connection)
    try { await wait(async () => (await monitor.query('SELECT EXISTS(SELECT 1 FROM pg_stat_activity WHERE $1=ANY(pg_blocking_pids(pid))) AS waiting', [pid])).rows[0].waiting, 'login waits on current account writer') }
    finally { release() }
    await writer
    const result = await pending
    assert.deepEqual(result, { success: false, reason: index === changes.length - 1 ? 'mfa_invalid' : 'state_changed' })
    assert.equal(await prisma.refreshToken.count({ where: { userId: changed.id } }), 0)
    assert.equal(await prisma.passwordLoginMfaUse.count({ where: { userId: changed.id } }), 0)
  }
  console.log('PASS real account row-lock competition rechecks role/status/password/username/email/MFA; expired proof leaves no session')

  const origin = await app.listen({ host: '127.0.0.1', port: 0 })
  const send = async (username: string, suppliedPassword: string, proof: Record<string, string> = {}) => {
    const response = await fetch(origin + '/api/auth/login', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ username, password: suppliedPassword, ...proof }) })
    return { status: response.status, body: await response.json() as any, cookie: response.headers.get('set-cookie') }
  }
  for (const role of ['user', 'admin'] as const) {
    const actor = await makeUser('-http-' + role, role)
    const login = await send(actor.email!, password, { totpCode: code() })
    assert.equal(login.status, 200); assert.equal(login.body.user.role, role); assert.ok(login.cookie?.includes('HttpOnly'))
    const refreshCookie = login.cookie!.split(';')[0]
    const refresh = await fetch(origin + '/api/auth/refresh', { method: 'POST', headers: { cookie: refreshCookie } })
    assert.equal(refresh.status, 200, 'refresh does not consume another MFA code')
    const replay = await send(actor.username, password, { totpCode: code() })
    assert.equal(replay.status, 401); assert.equal(replay.body.code, 'LOGIN_MFA_REPLAYED'); assert.equal(replay.cookie, null)
    assert.equal(await prisma.refreshToken.count({ where: { userId: actor.id } }), 1)
    const missing = await send(actor.username, password)
    assert.equal(missing.body.code, 'TWO_FA_REQUIRED'); assert.equal(missing.cookie, null)
    const unknown = await send(tag + '-absent-' + role, randomUUID())
    const wrong = await send(actor.username, randomUUID())
    assert.deepEqual(wrong.body, unknown.body); assert.equal(wrong.status, 401)
    await prisma.user.update({ where: { id: actor.id }, data: { status: 'banned' } })
    assert.deepEqual((await send(actor.username, randomUUID())).body, unknown.body, 'ban state is hidden until a correct password')
    const banned = await send(actor.username, password)
    assert.equal(banned.status, 403); assert.equal(banned.body.code, 'ACCOUNT_BANNED')
  }
  console.log('PASS real HTTP user/admin login, cookie, refresh, replay and password-first account/MFA disclosure')
} finally {
  Date.now = originalNow; globalThis.fetch = originalFetch
  if (trigger) { await prisma.$executeRawUnsafe(`DROP TRIGGER IF EXISTS ${trigger} ON refresh_tokens`); await prisma.$executeRawUnsafe(`DROP FUNCTION IF EXISTS ${trigger}()`) }
  await app.close(); await monitor.end()
  await prisma.log.deleteMany({ where: { userId: { in: users } } })
  await prisma.user.deleteMany({ where: { id: { in: users } } })
  await prisma.systemConfig.deleteMany({ where: { key: { in: Object.keys(config) } } })
  if (saved.length) await prisma.systemConfig.createMany({ data: saved })
  invalidateAllConfigCache(); await closePrismaDatabase()
}
process.exit(0)
