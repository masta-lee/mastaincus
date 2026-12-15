import assert from 'node:assert/strict'
import { randomBytes, randomUUID } from 'node:crypto'
import { performance } from 'node:perf_hooks'
import { setTimeout as delay } from 'node:timers/promises'
import bcrypt from 'bcryptjs'
import nodemailer from 'nodemailer'
import Fastify from 'fastify'
import jwt from '@fastify/jwt'
import cookie from '@fastify/cookie'

const database = new URL(process.env.DATABASE_URL || '')
assert.ok(database.hostname === '127.0.0.1' && database.pathname.endsWith('_pool_test'))
process.env.NODE_ENV = 'test'
const { prisma, closePrismaDatabase } = await import('../src/db/prisma.js')
const { default: routes } = await import('../src/routes/auth.js')
const { encryptSensitiveData } = await import('../src/lib/security.js')
const { clearTransporterCache } = await import('../src/lib/mailer.js')
const { invalidateAllConfigCache } = await import('../src/lib/config-cache.js')
const { reserveVerificationDelivery, waitForVerificationDeliveries } = await import('../src/lib/verification-delivery.js')
const { createVerificationCode, verificationSendRetryAfter } = await import('../src/db/email-verification.js')
const tag = 'public-mail-' + randomUUID().slice(0, 8)
const password = randomBytes(18).toString('hex') + 'Aa9!'
const passwordHash = await bcrypt.hash(password, 12)
const users: number[] = [], addresses = new Set<string>()
const config = { smtp_enabled: 'true', smtp_host: '127.0.0.1', smtp_port: '1', smtp_secure: 'true',
  smtp_username: tag, smtp_password: encryptSensitiveData(randomUUID()), smtp_from_email: tag + '@example.test',
  registration_enabled: 'true', require_invite_code: 'false', email_domain_whitelist_enabled: 'false',
  turnstile_enabled: 'false', turnstile_site_key: tag, turnstile_secret_key: encryptSensitiveData(randomUUID()) }
const saved = await prisma.systemConfig.findMany({ where: { key: { in: Object.keys(config) } } })
const originalTransport = nodemailer.createTransport, originalFetch = globalThis.fetch, originalError = console.error
const mails: Array<{ to: string; text: string }> = [], consoleErrors: string[] = []
let delivery: 'accepted' | 'failed' = 'accepted', externalRequests = 0
nodemailer.createTransport = ((options: any) => {
  assert.equal(options.host, '127.0.0.1', 'SMTP must remain an in-memory transport boundary')
  return { async sendMail(message: { to: string; text: string }) {
    if (delivery === 'failed') throw Error('PRIVATE_SMTP_SENTINEL ' + randomUUID())
    mails.push(message); return { accepted: [message.to], rejected: [] }
  } }
}) as typeof nodemailer.createTransport
console.error = (...args: unknown[]) => { consoleErrors.push(args.map(item => typeof item === 'string' ? item : JSON.stringify(item)).join(' ')) }
const app = Fastify({ genReqId: () => tag + '-' + randomUUID() })
await app.register(jwt, { secret: process.env.JWT_SECRET! }); await app.register(cookie)
app.decorate('authenticate', async (request: any) => { await request.jwtVerify() })
const address = (suffix: string) => { const email = `${tag}-${suffix}@example.test`; addresses.add(email); return email }
const account = async (suffix: string, banned = false) => {
  const user = await prisma.user.create({ data: { username: `${tag}-${suffix}`, email: address(suffix), passwordHash,
    status: banned ? 'banned' : 'active', twoFactorEnabled: true } })
  users.push(user.id); return user
}
const send = (purpose: 'register' | 'password_reset', email: string, extra: Record<string, string> = {}) =>
  app.inject({ method: 'POST', url: purpose === 'register' ? '/api/auth/send-verification-code' : '/api/auth/forgot-password/send-code', payload: { email, ...extra } })
let reservations: NonNullable<ReturnType<typeof reserveVerificationDelivery>>[] = []
try {
  for (const [key, value] of Object.entries(config)) await prisma.systemConfig.upsert({ where: { key }, create: { key, value }, update: { value } })
  invalidateAllConfigCache(); clearTransporterCache()
  globalThis.fetch = (async (input, options) => {
    const target = new URL(String(input))
    if (target.hostname === '127.0.0.1') return originalFetch(input, options)
    if (target.hostname === 'challenges.cloudflare.com') { externalRequests++; return new Response('{"success":false}', { headers: { 'content-type': 'application/json' } }) }
    return new Response('{}', { status: 503 })
  }) as typeof fetch
  await app.register(routes, { prefix: '/api/auth' })
  const registered = await account('registered'), banned = await account('banned', true)
  const resetAccount = await account('reset'), resetBanned = await account('reset-banned', true)
  const cases = [
    ['register', address('new'), true], ['register', registered.email!, false], ['register', banned.email!, false],
    ['password_reset', address('absent'), false], ['password_reset', resetAccount.email!, true], ['password_reset', resetBanned.email!, false]
  ] as const
  for (const [purpose, email, shouldSend] of cases) {
    const before = mails.length, start = performance.now()
    const response = await send(purpose, email)
    assert.equal(response.statusCode, 200)
    assert.equal(response.json().message, 'Verification request accepted')
    assert.equal(response.json().retryAfterSeconds, 60)
    assert.ok(Number.isFinite(Date.parse(response.json().expiresAt)))
    assert.ok(performance.now() - start >= 130, 'public receipt preserves the minimum response duration')
    await waitForVerificationDeliveries()
    assert.equal(mails.length - before, shouldSend ? 1 : 0)
    const record = await prisma.emailVerificationCode.findFirstOrThrow({ where: { email } })
    assert.match(record.code, /^sha256:[a-f0-9]{64}$/)
    assert.equal(record.purpose, purpose)
    const repeated = await send(purpose === 'register' ? 'password_reset' : 'register', email)
    assert.equal(repeated.statusCode, 429, 'existing/unknown/banned recipients all share the cross-purpose cooldown')
    assert.equal(repeated.json().code, 'TOO_MANY_VERIFICATION_REQUESTS')
    assert.ok(repeated.json().retryAfterSeconds >= 1 && repeated.json().retryAfterSeconds <= 60)
    assert.equal(Number(repeated.headers['retry-after']), repeated.json().retryAfterSeconds)
    assert.equal(await prisma.emailVerificationCode.count({ where: { email } }), 1)
    assert.equal(mails.length - before, shouldSend ? 1 : 0)
  }
  for (const username of [registered.username, banned.username, resetAccount.email!, tag + '-missing']) {
    const response = await app.inject({ method: 'POST', url: '/api/auth/check-2fa', payload: { username } })
    assert.equal(response.statusCode, 200); assert.deepEqual(response.json(), { requires2FA: false })
  }
  console.log('PASS real auth routes/PG: identical known/unknown/banned public receipts, hashed purpose storage, recipient cooldown and neutral MFA precheck')

  const parallelEmail = address('parallel')
  const beforeParallel = mails.length
  const concurrent = await Promise.all(Array.from({ length: 12 }, (_, index) => send(index % 2 ? 'register' : 'password_reset', parallelEmail.toUpperCase())))
  assert.equal(concurrent.filter(response => response.statusCode === 200).length, 1)
  assert.ok(concurrent.every(response => response.statusCode === 200 || response.statusCode === 429))
  assert.equal(await prisma.emailVerificationCode.count({ where: { email: parallelEmail } }), 1)
  await waitForVerificationDeliveries()
  assert.ok(mails.length - beforeParallel <= 1)
  const quotaEmail = address('hourly')
  assert.ok(await createVerificationCode(quotaEmail, 'register'))
  for (let index = 1; index < 5; index++) {
    await prisma.emailVerificationCode.updateMany({ where: { email: quotaEmail }, data: { createdAt: new Date(Date.now() - 61000) } })
    assert.ok(await createVerificationCode(quotaEmail, index % 2 ? 'password_reset' : 'register'))
  }
  await prisma.emailVerificationCode.updateMany({ where: { email: quotaEmail }, data: { createdAt: new Date(Date.now() - 61000) } })
  assert.equal(await createVerificationCode(quotaEmail, 'change_email'), null)
  assert.ok(await verificationSendRetryAfter(quotaEmail) > 3500)
  const hourlyResponse = await send('register', quotaEmail)
  assert.equal(hourlyResponse.statusCode, 429); assert.ok(hourlyResponse.json().retryAfterSeconds > 3500)
  console.log('PASS concurrent cross-purpose allocation has one winner and the original five/hour recipient budget remains enforced')

  delivery = 'failed'
  const failedEmail = address('smtp-failed')
  const failed = await send('register', failedEmail)
  assert.equal(failed.statusCode, 200, 'SMTP eligibility/outcome is not a public account oracle')
  await waitForVerificationDeliveries()
  assert.ok(!failed.body.includes('PRIVATE_SMTP_SENTINEL'))
  assert.ok(!consoleErrors.some(line => line.includes('PRIVATE_SMTP_SENTINEL')))
  const failedLogs = await prisma.log.findMany({ where: { action: 'auth.verification_delivery', result: 'failed', content: { contains: 'register' } } })
  assert.ok(failedLogs.length >= 1)
  assert.ok(failedLogs.every(log => !log.content.includes(failedEmail) && !log.content.includes('PRIVATE_SMTP_SENTINEL')))
  delivery = 'accepted'
  const recovered = await send('register', address('smtp-recovered'))
  assert.equal(recovered.statusCode, 200); await waitForVerificationDeliveries()

  for (let index = 0; index < 128; index++) { const item = reserveVerificationDelivery(); assert.ok(item); reservations.push(item) }
  assert.equal(reserveVerificationDelivery(), null)
  const beforeCapacity = await prisma.emailVerificationCode.count({ where: { email: { in: [...addresses] } } })
  const capacityUnknown = await send('register', address('capacity')), capacityKnown = await send('register', registered.email!)
  assert.equal(capacityKnown.statusCode, 503); assert.equal(capacityUnknown.statusCode, 503)
  assert.deepEqual(capacityKnown.json(), capacityUnknown.json())
  assert.equal(await prisma.emailVerificationCode.count({ where: { email: { in: [...addresses] } } }), beforeCapacity)
  let active = 0, peak = 0, release!: () => void, completed = 0
  const gate = new Promise<void>(resolve => { release = resolve })
  for (const item of reservations) item.run(async () => { active++; peak = Math.max(peak, active); await gate; active--; completed++ })
  try { await delay(10); assert.equal(peak, 16) }
  finally { release() }
  await waitForVerificationDeliveries(); assert.equal(completed, 128); assert.equal(active, 0)
  reservations = []
  const reopened = reserveVerificationDelivery(); assert.ok(reopened); reopened.release()
  console.log('PASS failed SMTP produces controlled audit and neutral response; reservations stop at 128, active deliveries at 16, and capacity recovers')

  const reset = (email: string) => app.inject({ method: 'POST', url: '/api/auth/forgot-password/reset', payload: { email, code: '000000', password } })
  for (const email of [resetAccount.email!, resetBanned.email!, address('reset-absent')]) {
    const response = await reset(email)
    assert.equal(response.statusCode, 400); assert.equal(response.json().code, 'INVALID_EMAIL_CODE')
  }
  for (const email of [registered.email!, address('register-absent')]) {
    const response = await app.inject({ method: 'POST', url: '/api/auth/register', payload: { username: registered.username, email, password, emailCode: '000000' } })
    assert.equal(response.statusCode, 400); assert.equal(response.json().code, 'INVALID_EMAIL_CODE', 'registration checks possession before account uniqueness')
  }
  assert.equal((await prisma.emailVerificationCode.findFirstOrThrow({ where: { email: resetBanned.email! } })).attempts, 0)
  const deliveredCode = (email: string) => {
    const message = mails.find(mail => mail.to === email)
    const code = message?.text.match(/\b[1-9]\d{5}\b/)?.[0]
    assert.ok(code, 'the in-memory SMTP boundary captured a verification code')
    return code
  }
  const registrationEmail = cases[0][1]
  const registration = await app.inject({ method: 'POST', url: '/api/auth/register', payload: {
    username: tag + '-ok', email: registrationEmail, password, emailCode: deliveredCode(registrationEmail)
  } })
  if (Number.isSafeInteger(registration.json().user?.id)) users.push(registration.json().user.id)
  assert.equal(registration.statusCode, 201)
  assert.equal(typeof registration.json().token, 'string')
  assert.equal(await prisma.user.count({ where: { email: registrationEmail } }), 1)
  assert.ok((await prisma.emailVerificationCode.findFirstOrThrow({ where: { email: registrationEmail } })).consumedAt)
  const repeatedRegistration = await app.inject({ method: 'POST', url: '/api/auth/register', payload: {
    username: tag + '-again', email: registrationEmail, password, emailCode: deliveredCode(registrationEmail)
  } })
  assert.equal(repeatedRegistration.statusCode, 400); assert.equal(repeatedRegistration.json().code, 'INVALID_EMAIL_CODE')
  const nextPassword = randomBytes(18).toString('hex') + 'Bc8!'
  const correctReset = await app.inject({ method: 'POST', url: '/api/auth/forgot-password/reset', payload: {
    email: resetAccount.email!, code: deliveredCode(resetAccount.email!), password: nextPassword
  } })
  assert.equal(correctReset.statusCode, 200)
  assert.ok((await prisma.emailVerificationCode.findFirstOrThrow({ where: { email: resetAccount.email! } })).consumedAt)
  assert.equal((await prisma.user.findUniqueOrThrow({ where: { id: resetAccount.id } })).twoFactorEnabled, false)
  const newLogin = await app.inject({ method: 'POST', url: '/api/auth/login', payload: { username: resetAccount.email!, password: nextPassword } })
  assert.equal(newLogin.statusCode, 200); assert.equal(typeof newLogin.json().token, 'string')
  console.log('PASS actual SMTP-code registration, single-use proof, verified password reset and login with the new password')
  const beforeChallenge = mails.length
  await prisma.systemConfig.update({ where: { key: 'turnstile_enabled' }, data: { value: 'true' } }); invalidateAllConfigCache()
  for (const purpose of ['register', 'password_reset'] as const) {
    const missing = await send(purpose, address('challenge-' + purpose))
    assert.equal(missing.statusCode, 400); assert.equal(missing.json().code, 'TURNSTILE_TOKEN_MISSING')
    const refused = await send(purpose, address('challenge-refused-' + purpose), { turnstileToken: randomUUID() })
    assert.equal(refused.statusCode, 403); assert.equal(refused.json().code, 'TURNSTILE_VERIFICATION_FAILED')
  }
  assert.equal(mails.length, beforeChallenge); assert.equal(externalRequests, 2)
  await prisma.systemConfig.update({ where: { key: 'turnstile_enabled' }, data: { value: 'false' } }); invalidateAllConfigCache()
  const origin = await app.listen({ host: '127.0.0.1', port: 0 })
  const http = await fetch(origin + '/api/auth/send-verification-code', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ email: address('http') }) })
  assert.equal(http.status, 200); assert.equal((await http.json() as any).retryAfterSeconds, 60)
  console.log('PASS wrong reset/registration proof does not enumerate accounts; configured Turnstile gates both uses; actual HTTP request succeeds')
} finally {
  for (const item of reservations) item.release()
  await waitForVerificationDeliveries(); await app.close()
  nodemailer.createTransport = originalTransport; globalThis.fetch = originalFetch; console.error = originalError
  clearTransporterCache()
  await prisma.log.deleteMany({ where: { OR: [{ userId: { in: users } }, { action: 'auth.verification_delivery', content: { contains: '[request: ' + tag } }] } })
  await prisma.emailVerificationCode.deleteMany({ where: { email: { in: [...addresses] } } })
  await prisma.registrationReceipt.deleteMany({ where: { userId: { in: users } } })
  await prisma.user.deleteMany({ where: { id: { in: users } } })
  await prisma.systemConfig.deleteMany({ where: { key: { in: Object.keys(config) } } })
  if (saved.length) await prisma.systemConfig.createMany({ data: saved })
  invalidateAllConfigCache(); await closePrismaDatabase()
}
process.exit(0)
