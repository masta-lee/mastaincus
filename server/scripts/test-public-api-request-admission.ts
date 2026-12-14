/** Real bearer authentication and local HTTP, with no external service calls. */
import assert from 'node:assert/strict'
import { randomBytes, randomUUID } from 'node:crypto'
import { request as httpRequest } from 'node:http'
import Fastify from 'fastify'
import type { FastifyRequest } from 'fastify'

const database = new URL(process.env.DATABASE_URL || '')
assert.equal(database.hostname, '127.0.0.1')
assert.match(database.pathname, /^\/[a-z0-9_]+_pool_test$/)
assert.notEqual(process.env.NODE_ENV, 'production')
const { prisma, closePrismaDatabase } = await import('../src/db/prisma.js')
const { PUBLIC_API_SCOPES, hashPublicApiToken, getPublicApiTokenPrefix } = await import('../src/lib/public-api-auth.js')
const { default: routes } = await import('../src/routes/public-api.js')
const tag = 'public-admission-' + randomUUID()
const user = await prisma.user.create({ data: { username: tag, passwordHash: 'unusable-isolated-fixture' } })
const oauthApp = await prisma.oAuthClientApp.create({ data: { name: tag, clientId: tag, clientSecretHash: 'unusable-isolated-fixture',
  scopes: [...PUBLIC_API_SCOPES], createdByUserId: user.id } })
const grant = await prisma.oAuthGrant.create({ data: { appId: oauthApp.id, userId: user.id, scopes: [...PUBLIC_API_SCOPES] } })
const ticket = await prisma.ticket.create({ data: { userId: user.id, subject: 'Isolated admission', status: 'open' } })
const app = Fastify({ forceCloseConnections: true })
let parsed = 0, beforeParsing: ((request: FastifyRequest) => Promise<unknown>) | undefined, usageWrites = 0
app.addHook('preParsing', async (request, _reply, payload) => { parsed++; await beforeParsing?.(request); return payload })
const patUpdate = prisma.publicApiToken.update.bind(prisma.publicApiToken)
const poaUpdate = prisma.oAuthAccessToken.update.bind(prisma.oAuthAccessToken)
prisma.publicApiToken.update = (async (args: any) => { if (args.data.lastUsedAt) usageWrites++; return patUpdate(args) }) as typeof prisma.publicApiToken.update
prisma.oAuthAccessToken.update = (async (args: any) => { if (args.data.lastUsedAt) usageWrites++; return poaUpdate(args) }) as typeof prisma.oAuthAccessToken.update
type Source = 'api_token' | 'oauth_access_token'
async function issue(source: Source, scopes = [...PUBLIC_API_SCOPES]) {
  const raw = (source === 'api_token' ? 'pat_' : 'poa_') + randomBytes(32).toString('base64url')
  const data = { userId: user.id, scopes, tokenHash: hashPublicApiToken(raw), tokenPrefix: getPublicApiTokenPrefix(raw), expiresAt: new Date(Date.now() + 60000) }
  const token = source === 'api_token' ? await prisma.publicApiToken.create({ data: { ...data, name: tag } })
    : await prisma.oAuthAccessToken.create({ data: { ...data, appId: oauthApp.id, grantId: grant.id } })
  return { token, headers: { authorization: 'Bearer ' + raw } }
}
const entries = [
  { method: 'PATCH', path: '/v1/me', limit: 16384, body: { avatarStyle: 'identicon' }, status: 200 },
  { method: 'POST', path: '/v1/balance/adjustment-requests', limit: 16384, body: { amount: 1, reason: 'isolated adjustment reason', requestType: 'manual_adjust' }, status: 202 },
  { method: 'POST', path: '/v1/services/1/actions', limit: 16384, body: { action: 'invalid' }, status: 400 },
  { method: 'POST', path: '/v1/services/1/renew', limit: 16384, body: { months: 0 }, status: 400 },
  { method: 'PATCH', path: `/v1/tickets/${ticket.id}/status`, limit: 16384, body: { action: 'close' }, status: 200 },
  { method: 'POST', path: '/v1/notifications', limit: 65536, body: { title: 'Isolated', message: 'Isolated notification' }, status: 202 },
] as const
const tickets = [
  { method: 'POST', path: '/v1/tickets' }, { method: 'POST', path: `/v1/tickets/${ticket.id}/replies` }
] as const
async function headerOnly(method: string, path: string, headers: Record<string, string>) {
  return new Promise<{ status: number; code: string }>((resolve, reject) => {
    const request = httpRequest({ host: '127.0.0.1', port: (app.server.address() as { port: number }).port, method, path, agent: false,
      headers: { ...headers, 'content-type': 'application/json', 'content-length': '10485760' } }, reply => {
      let body = ''; reply.setEncoding('utf8'); reply.on('data', chunk => { body += chunk })
      reply.once('end', () => { clearTimeout(timer); request.destroy(); resolve({ status: reply.statusCode!, code: JSON.parse(body).code }) })
    })
    const timer = setTimeout(() => { request.destroy(); reject(Error('Public API authentication waited for an unsent body')) }, 2000)
    request.once('error', error => { clearTimeout(timer); reject(error) }); request.flushHeaders()
  })
}
async function send(entry: { method: string; path: string }, headers: Record<string, string>, body: string) {
  return app.inject({ method: entry.method as 'POST' | 'PATCH', url: entry.path, headers: { ...headers, 'content-type': 'application/json' }, payload: body })
}
async function reset() {
  await prisma.user.update({ where: { id: user.id }, data: { status: 'active' } })
  await prisma.oAuthClientApp.update({ where: { id: oauthApp.id }, data: { enabled: true, scopes: [...PUBLIC_API_SCOPES] } })
  await prisma.oAuthGrant.update({ where: { id: grant.id }, data: { revokedAt: null, scopes: [...PUBLIC_API_SCOPES] } })
  await prisma.ticket.update({ where: { id: ticket.id }, data: { status: 'open' } })
}
let checks = 0
try {
  await app.register(routes, { prefix: '/v1' }); await app.listen({ host: '127.0.0.1', port: 0 })
  const wrongScope = await issue('api_token', ['products:read'])
  for (const entry of [...entries, ...tickets]) {
    const before = parsed
    const missing = await send(entry, {}, '{')
    assert.equal(missing.statusCode, 401); assert.equal(missing.json().code, 'PUBLIC_API_TOKEN_REQUIRED')
    assert.deepEqual(await headerOnly(entry.method, entry.path, {}), { status: 401, code: 'PUBLIC_API_TOKEN_REQUIRED' })
    assert.deepEqual(await headerOnly(entry.method, entry.path, wrongScope.headers), { status: 403, code: 'PUBLIC_API_SCOPE_REQUIRED' })
    assert.equal(parsed, before, 'missing credentials/scope never reach preParsing'); checks += 3
  }
  assert.equal(usageWrites, 0)
  for (const source of ['api_token', 'oauth_access_token'] as const) {
    for (const entry of entries) {
      await reset()
      const { headers } = await issue(source)
      const before = usageWrites
      assert.equal((await send(entry, headers, '{')).statusCode, 400)
      assert.equal((await send(entry, headers, JSON.stringify({ padding: 'x'.repeat(entry.limit) }))).statusCode, 413)
      assert.equal(usageWrites, before, 'preflight must not write lastUsedAt for parser/size failures')
      const normal = await send(entry, headers, JSON.stringify(entry.body, null, 2))
      assert.equal(normal.statusCode, entry.status, normal.body)
      assert.equal(usageWrites, before + 1, 'handler records token usage once after parsing'); checks += 3
      for (const mode of ['revoke', 'scope'] as const) {
        const credential = await issue(source), beforeUse = usageWrites
        beforeParsing = async () => {
          beforeParsing = undefined
          const change = mode === 'revoke' ? { revokedAt: new Date() } : { scopes: [] }
          if (source === 'api_token') await prisma.publicApiToken.update({ where: { id: credential.token.id }, data: change })
          else await prisma.oAuthAccessToken.update({ where: { id: credential.token.id }, data: change })
        }
        const denied = await send(entry, credential.headers, JSON.stringify(entry.body))
        assert.equal(denied.statusCode, mode === 'revoke' ? 401 : 403, 'handler rechecks authority after preflight')
        assert.equal(usageWrites, beforeUse); checks++
      }
    }
    // Existing attachment/text ticket routes retain their original handlers.
    await reset()
    const credential = await issue(source), before = usageWrites
    const created = await send(tickets[0], credential.headers, JSON.stringify({ subject: 'Isolated ticket', content: 'Isolated ticket content' }))
    assert.equal(created.statusCode, 201, created.body)
    const replied = await send(tickets[1], credential.headers, JSON.stringify({ content: 'Isolated public reply' }))
    assert.equal(replied.statusCode, 201, replied.body)
    assert.equal(usageWrites, before + 2); checks += 2
  }
  for (const mode of ['account', 'app-disabled', 'app-scope', 'grant-revoked', 'grant-scope'] as const) {
    await reset()
    const credential = await issue('oauth_access_token'), before = usageWrites
    beforeParsing = async () => {
      beforeParsing = undefined
      if (mode === 'account') await prisma.user.update({ where: { id: user.id }, data: { status: 'banned' } })
      if (mode === 'app-disabled') await prisma.oAuthClientApp.update({ where: { id: oauthApp.id }, data: { enabled: false } })
      if (mode === 'app-scope') await prisma.oAuthClientApp.update({ where: { id: oauthApp.id }, data: { scopes: [] } })
      if (mode === 'grant-revoked') await prisma.oAuthGrant.update({ where: { id: grant.id }, data: { revokedAt: new Date() } })
      if (mode === 'grant-scope') await prisma.oAuthGrant.update({ where: { id: grant.id }, data: { scopes: [] } })
    }
    const denied = await send(entries[0], credential.headers, JSON.stringify(entries[0].body))
    assert.ok([401, 403].includes(denied.statusCode)); assert.equal(usageWrites, before); checks++
  }
  await reset()
  const credential = await issue('api_token')
  const escaped = '{"title":"' + '\\u4e2d'.repeat(120) + '","message":"' + '\\u4e2d'.repeat(2000) + '","source":"' + '\\u4e2d'.repeat(80) + '","variables":' +
    JSON.stringify(Object.fromEntries(Array.from({ length: 10 }, (_, index) => ['key' + index, '中'.repeat(120)]))) + '}'
  assert.equal((await send(entries[5], credential.headers, escaped)).statusCode, 202, 'documented Unicode/escaped notification fields fit the conservative body cap'); checks++
  console.log(`PASS ${checks} real PAT/POA/HTTP admission, scoped JSON limits, single usage write, current authority races and original ticket/notification behavior; service success/races covered by their existing integrations`)
} finally {
  beforeParsing = undefined
  prisma.publicApiToken.update = patUpdate; prisma.oAuthAccessToken.update = poaUpdate
  await app.close()
  await prisma.log.deleteMany({ where: { userId: user.id } })
  await prisma.ticket.deleteMany({ where: { userId: user.id } })
  await prisma.balanceAdjustmentRequest.deleteMany({ where: { userId: user.id } })
  await prisma.oAuthClientApp.delete({ where: { id: oauthApp.id } })
  await prisma.user.delete({ where: { id: user.id } }); await closePrismaDatabase()
}
process.exit(0)
