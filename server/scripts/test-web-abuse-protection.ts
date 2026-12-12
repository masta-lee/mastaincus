import assert from 'node:assert/strict'
import { randomBytes } from 'node:crypto'
import { readFileSync } from 'node:fs'
import Fastify from 'fastify'
import jwt from '@fastify/jwt'
import rateLimit from '@fastify/rate-limit'
import { applyConfiguredRouteRateLimits, findRateLimitRule, globalRateLimit } from '../src/config/rate-limit.js'
import { getTrustProxyConfig } from '../src/lib/trust-proxy-config.js'
import { matchedObservedAICrawler, PublicReadBudget, registerWebAbuseProtection, ROBOTS_POLICY } from '../src/lib/web-abuse-protection.js'
import { AI_CRAWLER_NAMES, AI_CRAWLER_SOURCE } from '../src/lib/web-ai-crawlers.js'

let checks = 0
const equal = (actual: unknown, expected: unknown, message: string) => { checks++; assert.equal(actual, expected, message) }
const originalTrustProxy = process.env.TRUST_PROXY
delete process.env.TRUST_PROXY
const app = Fastify({ logger: false, trustProxy: getTrustProxyConfig() })
let clock = 0, publicHandlers = 0
registerWebAbuseProtection(app, { now: () => clock, publicReadMode: 'block' })
applyConfiguredRouteRateLimits(app)
await app.register(rateLimit, { ...globalRateLimit,
  keyGenerator: request => `${request.ip}:${findRateLimitRule(request.url, request.method)?.path || 'global'}`,
  allowList: request => !request.url.startsWith('/api/')
})
await app.register(jwt, { secret: randomBytes(32).toString('hex') })
for (const url of ['/api/packages/public', '/api/packages/public/regions', '/api/host-pools/public/catalog', '/api/help', '/api/help/article/:slug']) {
  app.get(url, async () => { publicHandlers++; return { publicData: true } })
}
app.get('/api/system-config/public', async () => ({ turnstileEnabled: false }))
app.post('/api/auth/login', async () => ({ accepted: true }))
for (const url of ['/api/agent/heartbeat', '/api/recharge/callback/fixture', '/api/telegram/webhook/fixture']) {
  app.post(url, async () => ({ routingPreserved: true }))
}
for (const url of ['/api/v1/me', '/api/oauth/callback/fixture', '/api/oauth-provider/authorize', '/api/ws/instances/1/terminal', '/api/health']) {
  app.get(url, async () => ({ routingPreserved: true }))
}
app.get('/api/admin/fixture', { onRequest: [async (request, reply) => {
  try { await request.jwtVerify() } catch { return reply.code(401).send() }
  if (request.user.role !== 'admin') return reply.code(403).send()
}] }, async () => ({ administrator: true }))
app.get('/*', async () => '<html>Controlled public page</html>')

try {
  // Old SPA fallback provides an independent negative control for a crawler and an extensionless probe.
  const baseline = Fastify()
  baseline.get('/api/packages/public', async () => ({ publicData: true }))
  baseline.get('/*', async () => '<html>Controlled public page</html>')
  equal((await baseline.inject({ url: '/login', headers: { 'user-agent': 'GPTBot/1.0' } })).statusCode, 200, 'baseline permits crawler')
  equal((await baseline.inject({ url: '/api/packages/public', headers: { 'user-agent': 'GPTBot/1.0' } })).statusCode, 200, 'baseline permits public data extraction')
  equal((await baseline.inject({ url: '/.git/HEAD' })).statusCode, 200, 'baseline SPA fallback accepts probe')
  await baseline.close()
  for (const bot of ['GPTBot', 'OAI-SearchBot', 'ChatGPT-User', 'ClaudeBot', 'Claude-User', 'Claude-SearchBot', 'anthropic-ai',
    'PerplexityBot', 'Perplexity-User', 'CCBot', 'cohere-ai', 'Bytespider', 'Amazonbot', 'Googlebot', 'GoogleOther',
    'Google-Extended', 'bingbot', 'Baiduspider', 'YandexBot', 'Applebot', 'DuckAssistBot', 'YouBot', 'Meta-ExternalAgent',
    'Meta-ExternalFetcher', 'PetalBot', 'AhrefsBot', 'SemrushBot', 'MJ12bot', 'DotBot', 'visionheight.com/scan']) {
    for (const url of ['/login', '/index.html', '/api/packages/public?rotated=1', '/api/host-pools/public/catalog', '/api/help/article/test']) {
      const response = await app.inject({ url, headers: { 'user-agent': 'Mozilla/5.0 '+bot+'/1.0' } })
      equal(response.statusCode, url.startsWith('/api/') ? 403 : 200, `${bot}: public data rejected, HTML never challenged`)
      if (url.startsWith('/api/')) equal(response.json().code, 'WEB_CRAWLER_BLOCKED', 'explicit crawler rejection')
    }
    equal((await app.inject({ url: '/robots.txt', headers: { 'user-agent': bot } })).body, ROBOTS_POLICY, 'crawler can read policy')
  }
  equal(publicHandlers, 0, 'crawler rejection precedes public data work')
  for (const path of ['/.env', '/.env.production', '/.git/HEAD', '/.svn/entries', '/.hg/store', '/shell.php', '/wp-login.php',
    '/shell.phtml', '/index.aspx', '/folder/%2eenv.production', '/folder/%252eenv.production']) {
    const response = await app.inject({ url: path })
    equal(response.statusCode, 404, 'probe rejected: '+path)
    equal(response.json().code, 'WEB_PATH_NOT_FOUND', 'probe cannot reach history fallback')
  }
  equal((await app.inject({ method: 'POST', url: '/shell.php', headers: { 'content-type': 'application/json' }, payload: '{broken' })).statusCode, 404, 'probe rejected before body parsing')
  for (const url of ['/login', '/purchase', '/.well-known/acme-challenge/fixture']) {
    equal((await app.inject({ url, headers: { 'user-agent': 'Mozilla/5.0 Chrome/130.0' } })).statusCode, 200, 'ordinary browser path retained')
  }
  const paths = ['/api/packages/public', '/api/host-pools/public/catalog', '/api/help', '/api/help/article/fixture']
  for (let n = 0; n < 121; n++) {
    const response = await app.inject({ url: paths[n % paths.length]+'?rotation='+n, remoteAddress: '203.0.113.41',
      headers: { 'user-agent': n % 2 ? 'curl/8.0' : 'Mozilla/5.0', 'x-forwarded-for': `192.0.2.${n % 250+1}`,
        authorization: 'Bearer synthetic-invalid-token', cookie: 'refresh_token=synthetic-invalid-cookie' } })
    equal(response.statusCode, n < 120 ? 200 : 429, 'one aggregate quota across paths/query/UA/fake identity/header rotation')
    if (n === 120) {
      equal(response.json().code, 'PUBLIC_READ_RATE_LIMITED', 'bounded public denial')
      equal(response.headers['retry-after'], '60', 'finite Retry-After')
    }
  }
  equal((await app.inject({ url: '/api/help', remoteAddress: '203.0.113.42' })).statusCode, 200, 'independent source allowance')
  equal((await app.inject({ url: '/api/system-config/public', remoteAddress: '203.0.113.41' })).statusCode, 200, 'catalogue load cannot consume login/bootstrap quota')
  clock = 60_000
  equal((await app.inject({ url: '/api/help', remoteAddress: '203.0.113.41' })).statusCode, 200, 'public reads recover at expiry without restart')

  for (const url of ['/api/agent/heartbeat', '/api/recharge/callback/fixture', '/api/telegram/webhook/fixture']) {
    equal((await app.inject({ method: 'POST', url, headers: { 'user-agent': 'GPTBot' }, payload: { fixture: true } })).statusCode, 200, 'automation POST routing preserved')
  }
  for (const url of ['/api/v1/me', '/api/oauth/callback/fixture', '/api/oauth-provider/authorize', '/api/ws/instances/1/terminal', '/api/health']) {
    equal((await app.inject({ url, headers: { 'user-agent': 'GPTBot' } })).statusCode, 200, 'automation read routing preserved')
  }
  const userToken = app.jwt.sign({ id: 1, role: 'user', sid: 'synthetic-user-session' })
  const adminToken = app.jwt.sign({ id: 2, role: 'admin', sid: 'synthetic-admin-session' })
  equal((await app.inject({ url: '/api/admin/fixture', headers: { 'user-agent': 'GPTBot', authorization: 'Bearer invalid' } })).statusCode, 401, 'new hook cannot turn invalid credentials into an authenticated request')
  equal((await app.inject({ url: '/api/admin/fixture', headers: { authorization: 'Bearer '+userToken } })).statusCode, 403, 'user remains forbidden')
  equal((await app.inject({ url: '/api/admin/fixture', headers: { 'user-agent': 'GPTBot', authorization: 'Bearer '+adminToken } })).statusCode, 200, 'valid administrator consumer remains reachable')
  for (const token of [userToken, adminToken]) equal((await app.inject({ url: '/api/host-pools/public/catalog',
    headers: { 'user-agent': 'GPTBot', authorization: 'Bearer '+token } })).statusCode, 200, 'verified Web identity bypasses crawler checks')
  equal((await app.inject({ url: '/api/host-pools/public/catalog', headers: { 'user-agent': 'GPTBot', cookie: 'token='+adminToken } })).statusCode, 403, 'unverified cookie does not establish Web identity')
  equal((await app.inject({ url: '/api/host-pools/public/catalog', headers: { 'user-agent': 'GPTBot', authorization: 'Bearer '+adminToken.slice(0,-8)+'invalid' } })).statusCode, 403, 'forged token cannot bypass anonymous detection')
  const expired = app.jwt.sign({ id: 1, role: 'user', sid: 'synthetic-user-session', exp: 1 })
  equal((await app.inject({ url: '/api/help', headers: { 'user-agent': 'Mozilla/5.0', authorization: 'Bearer '+expired } })).statusCode, 200, 'ordinary browser with expired Web token retains public browsing')
  equal((await app.inject({ url: '/api/help', headers: { 'user-agent': 'NotGPTBotBrowser' } })).statusCode, 200, 'identifier substrings do not misclassify normal tools')
  for (let n = 0; n < 6; n++) equal((await app.inject({ method: 'POST', url: '/api/auth/login?rotation='+n,
    remoteAddress: '203.0.113.55', headers: { 'x-forwarded-for': `192.0.2.${n+1}` } })).statusCode, n < 5 ? 200 : 429, 'original login 5/minute still installed')

  // Real loopback HTTP exercises transport as well as inject's lifecycle.
  const origin = await app.listen({ host: '127.0.0.1', port: 0 })
  equal((await fetch(origin+'/login', { headers: { 'user-agent': 'ClaudeBot' } })).status, 200, 'real HTTP HTML remains unchallenged')
  equal((await fetch(origin+'/api/host-pools/public/catalog', { headers: { 'user-agent': 'ClaudeBot' } })).status, 403, 'real HTTP public data crawler denied')
  const robots = await fetch(origin+'/robots.txt', { headers: { 'user-agent': 'GPTBot' } })
  equal(robots.status, 200, 'real HTTP policy readable')
  equal(await robots.text(), ROBOTS_POLICY, 'real HTTP policy content')
  equal(robots.headers.get('x-robots-tag'), 'noindex, nofollow, noarchive, nosnippet, noimageindex', 'actual indexing header')
  const catalogue = await fetch(origin+'/api/host-pools/public/catalog', { headers: { 'user-agent': 'Mozilla/5.0' } })
  equal(catalogue.status, 200, 'ordinary browser HTTP read')
  equal((await catalogue.json() as { publicData: boolean }).publicData, true, 'normal payload retained')

  // Memory saturation does not evict current limits; expired sources are released.
  let now = 0
  const bounded = new PublicReadBudget({ maxRequests: 2, maxSources: 2, windowMs: 1000, now: () => now })
  equal(bounded.consume('one'), 0, 'first source')
  equal(bounded.consume('one'), 0, 'second request')
  equal(bounded.consume('two'), 0, 'second source')
  for (let n = 0; n < 100; n++) equal(bounded.consume('rotated-'+n), 1, 'saturation has a bounded failure')
  equal(bounded.size, 2, 'memory bounded')
  equal(bounded.consume('one'), 1, 'rotation cannot evict and reset first source')
  now = 1000
  equal(bounded.consume('three'), 0, 'expiry releases capacity')
  equal(bounded.size, 1, 'expired entries pruned')
  bounded.clear()
  equal(bounded.size, 0, 'shutdown clears state')
  assert.throws(() => new PublicReadBudget({ maxSources: 0 }))

  const ipv6 = Fastify()
  registerWebAbuseProtection(ipv6, { maxRequests: 2, publicReadMode: 'block' })
  ipv6.get('/api/help', async () => ({ ok: true }))
  try {
    for (let n = 1; n <= 3; n++) equal((await ipv6.inject({ url: '/api/help', remoteAddress: '2001:db8:1:2::'+n })).statusCode, n < 3 ? 200 : 429, 'IPv6 /64 rotation shares allowance')
    equal((await ipv6.inject({ url: '/api/help', remoteAddress: '2001:db8:1:3::1' })).statusCode, 200, 'distinct IPv6 network allowed')
    equal((await ipv6.inject({ url: '/api/help', remoteAddress: '::ffff:203.0.113.77' })).statusCode, 200, 'mapped IPv4')
    equal((await ipv6.inject({ url: '/api/help', remoteAddress: '203.0.113.77' })).statusCode, 200, 'same IPv4 second request')
    equal((await ipv6.inject({ url: '/api/help', remoteAddress: '::ffff:cb00:714d' })).statusCode, 429, 'alternate mapped notation cannot rotate source')
  } finally { await ipv6.close() }
  process.env.TRUST_PROXY = 'true'
  const proxied = Fastify({ trustProxy: getTrustProxyConfig() })
  registerWebAbuseProtection(proxied, { maxRequests: 2, publicReadMode: 'block' })
  proxied.get('/api/help', async request => ({ ip: request.ip }))
  try {
    for (let n = 0; n < 3; n++) {
      const response = await proxied.inject({ url: '/api/help', remoteAddress: '127.0.0.1',
        headers: { 'x-forwarded-for': `192.0.2.${n+1}, 203.0.113.92` } })
      equal(response.statusCode, n < 2 ? 200 : 429, 'only proxy-validated client used')
      if (n < 2) equal(response.json().ip, '203.0.113.92', 'forged leftmost hop ignored')
    }
  } finally { await proxied.close() }
  const appSource = readFileSync(new URL('../src/app.ts', import.meta.url), 'utf8')
  assert.ok(appSource.indexOf('registerWebAbuseProtection(fastify)') < appSource.indexOf('await fastify.register(rateLimit,'))
  const installer = readFileSync(new URL('../../scripts/install-panel.sh', import.meta.url), 'utf8')
  const nginx = readFileSync(new URL('../../deploy/nginx-split-intranet.conf.example', import.meta.url), 'utf8')
  assert.ok(!installer.includes('if (\\$http_user_agent ~*') && !nginx.includes('if ($http_user_agent ~*'), 'browser HTML has no new edge challenge')
  equal(AI_CRAWLER_NAMES.length, 213, 'offline rule data retained')
  equal(AI_CRAWLER_SOURCE.source, 'fc9556847f224a2063a008f66fbe357977db9fbf', 'upstream pinned')
  for (const agent of ['Code', 'Codex', 'Cursor', 'Spider', 'Scrapy', 'Operator', 'OpenAI', 'Go-http-client/1.1', 'curl/8.0', 'python-requests/2.34', 'facebookexternalhit/1.1']) {
    equal(matchedObservedAICrawler(agent), null, 'broad tools and existing previews cannot be misclassified')
  }
  equal(matchedObservedAICrawler('Mozilla/5.0 AgentDataBot/1.0'), 'AgentDataBot', 'specific upstream identifier observed')
  const previousMode = process.env.WEB_PUBLIC_READ_MODE
  delete process.env.WEB_PUBLIC_READ_MODE
  const observed = Fastify({ logger: false })
  const warnings: unknown[] = []
  observed.log.warn = ((fields: unknown) => { warnings.push(fields) }) as typeof observed.log.warn
  const observedBudget = registerWebAbuseProtection(observed, { maxRequests: 2 })
  await observed.register(jwt, { secret: randomBytes(32).toString('hex') })
  observed.get('/api/help', async () => ({ publicData: true }))
  try {
    for (let n = 0; n < 20; n++) equal((await observed.inject({ url: '/api/help', remoteAddress: '203.0.113.71',
      headers: { 'user-agent': 'Mozilla/5.0' } })).statusCode, 200, 'default observation mode never blocks shared-IP users')
    equal(warnings.length, 1, 'volume observation logged once per source window')
    for (let n = 0; n < 10; n++) equal((await observed.inject({ url: '/api/help', remoteAddress: '203.0.113.72',
      headers: { 'user-agent': 'AgentDataBot' } })).statusCode, 200, 'new upstream identifiers are observed before enforcement')
    equal(warnings.length, 3, 'bounded crawler and volume observations')
    const verified = observed.jwt.sign({ id: 1, role: 'user', sid: 'synthetic-valid-session' })
    for (let n = 0; n < 6; n++) equal((await observed.inject({ url: '/api/help', remoteAddress: '203.0.113.73',
      headers: { 'user-agent': 'GPTBot', authorization: 'Bearer '+verified } })).statusCode, 200, 'verified users bypass detection and volume accounting')
    equal(observedBudget.size, 2, 'verified Web users do not occupy public quota')
    equal(warnings.length, 3, 'no false observations for verified users')
    for (let n = 0; n < 200; n++) equal((await observed.inject({ url: '/api/help', remoteAddress: `198.51.100.${n+1}`,
      headers: { 'user-agent': 'AgentDataBot' } })).statusCode, 200, 'observation flood does not block normal handlers')
    equal(warnings.length, 100, 'observation logging bounded globally, not just by IP')
  } finally {
    await observed.close()
    if (previousMode === undefined) delete process.env.WEB_PUBLIC_READ_MODE
    else process.env.WEB_PUBLIC_READ_MODE = previousMode
  }
  equal(readFileSync(new URL('../../client/public/robots.txt', import.meta.url), 'utf8').replaceAll('\r\n', '\n'), ROBOTS_POLICY, 'both frontend builds get the same policy')
  console.log(`PASS web abuse protection: ${checks} actual Fastify/HTTP, quota, IP, bounded-memory, consumer, probe and edge policy controls; destination business auth remains covered by its original guards`)
} finally {
  await app.close()
  if (originalTrustProxy === undefined) delete process.env.TRUST_PROXY
  else process.env.TRUST_PROXY = originalTrustProxy
}
