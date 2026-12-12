import type { FastifyInstance, FastifyRequest } from 'fastify'
import { registrationSource } from './registration-source.js'
import { AI_CRAWLER_NAMES } from './web-ai-crawlers.js'

export const ROBOTS_POLICY = 'User-agent: *\nDisallow: /\n'
export const ROBOTS_HEADER = 'noindex, nofollow, noarchive, nosnippet, noimageindex'
// These identifiers are an additional rejection signal, never an authentication boundary.
export const CRAWLER_PATTERN = '(gptbot|oai-searchbot|chatgpt-user|claudebot|claude-user|claude-searchbot|anthropic-ai|perplexitybot|perplexity-user|ccbot|cohere-ai|bytespider|amazonbot|googlebot|googleother|google-extended|bingbot|baiduspider|yandexbot|applebot|duckassistbot|youbot|meta-externalagent|meta-externalfetcher|petalbot|ahrefsbot|semrushbot|mj12bot|dotbot|visionheight[.]com/scan)'
const crawler = new RegExp('(?:^|[^a-z0-9])'+CRAWLER_PATTERN+'(?=$|[^a-z0-9])', 'i')
const ambiguousAgentNames = new Set(['code', 'codex', 'cursor', 'devin', 'dot', 'hunyuan', 'instinct', 'lcc', 'muse', 'newsai',
  'notebooklm', 'openai', 'opencode', 'operator', 'qodercli', 'scrapy', 'spider', 'trae', 'useai', 'yak', 'facebookbot', 'facebookexternalhit', 'atlassian-bot'])
const escapePattern = (value: string) => value.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')
const observedCrawler = new RegExp('(?:^|[^a-z0-9])('+AI_CRAWLER_NAMES.filter(name => !ambiguousAgentNames.has(name.toLowerCase()))
  .sort((a,b) => b.length-a.length).map(escapePattern).join('|')+')(?=$|[^a-z0-9])', 'i')
const publicDataPaths = new Set([
  '/api/system-config/public',
  '/api/packages/public',
  '/api/packages/public/regions',
  '/api/host-pools/public/catalog',
  '/api/help',
  '/api/help/pinned',
  '/api/help/categories',
  '/api/help/category-config'
])

function requestPath(url: string): string {
  let path = url.split('?')[0]
  for (let n = 0; n < 2; n++) {
    try {
      const decoded = decodeURIComponent(path)
      if (decoded === path) break
      path = decoded
    } catch { break }
  }
  return path
}

export function isPublicDataPath(path: string): boolean {
  return publicDataPaths.has(path.replace(/\/$/, '')) || path.startsWith('/api/help/article/')
}

export function isSensitiveWebProbe(path: string): boolean {
  return /(?:^|\/)\.(?:git|hg|svn)(?:\/|$)|(?:^|\/)\.env(?:[./]|$)|(?:^|\/)\.DS_Store(?:\/|$)/i.test(path)
    || (!path.startsWith('/api/') && /\.(?:php\d?|phtml|asp|aspx|jsp)(?:\/|$)/i.test(path))
}

export interface PublicReadBudgetOptions {
  maxRequests?: number
  maxSources?: number
  windowMs?: number
  now?: () => number
}

export interface WebAbuseOptions extends PublicReadBudgetOptions {
  publicReadMode?: 'observe' | 'block'
}

export function matchedObservedAICrawler(userAgent: string): string | null {
  return observedCrawler.exec(userAgent)?.[1] || null
}

function hasVerifiedWebToken(fastify: FastifyInstance, request: FastifyRequest): boolean {
  const authorization = request.headers.authorization
  if (!authorization?.startsWith('Bearer ')) return false
  try {
    const claims = fastify.jwt.verify<{ id?: unknown; role?: unknown; sid?: unknown }>(authorization.slice(7))
    return Number.isSafeInteger(claims.id) && Number(claims.id) > 0 && (claims.role === 'user' || claims.role === 'admin')
      && typeof claims.sid === 'string' && claims.sid.length >= 16 && claims.sid.length <= 128
  } catch { return false }
}

/** Fixed, bounded windows for all public catalogue/help reads combined. One backend process only. */
export class PublicReadBudget {
  private readonly sources = new Map<string, { count: number; until: number; observed: number }>()
  private readonly maxRequests: number
  private readonly maxSources: number
  private readonly windowMs: number
  private readonly now: () => number
  private overflowObservedUntil = 0
  private overflowObserved = 0
  private observationUntil = 0
  private observations = 0

  constructor(options: PublicReadBudgetOptions = {}) {
    this.maxRequests = options.maxRequests ?? 120
    this.maxSources = options.maxSources ?? 10_000
    this.windowMs = options.windowMs ?? 60_000
    this.now = options.now ?? (() => performance.now())
    if (![this.maxRequests, this.maxSources, this.windowMs].every(n => Number.isSafeInteger(n) && n > 0)) {
      throw new RangeError('Invalid public read budget')
    }
  }

  get size(): number { return this.sources.size }
  clear(): void {
    this.sources.clear(); this.overflowObservedUntil = 0; this.overflowObserved = 0
    this.observationUntil = 0; this.observations = 0
  }

  noteOnce(source: string, kind: 1 | 2): boolean {
    const now = this.now()
    if (now >= this.observationUntil) { this.observationUntil = now + this.windowMs; this.observations = 0 }
    if (this.observations >= 100) return false
    const entry = this.sources.get(source)
    if (entry) {
      if (entry.observed & kind) return false
      entry.observed |= kind
      this.observations++
      return true
    }
    if (now >= this.overflowObservedUntil) { this.overflowObservedUntil = now + this.windowMs; this.overflowObserved = 0 }
    if (this.overflowObserved & kind) return false
    this.overflowObserved |= kind
    this.observations++
    return true
  }

  consume(source: string): number {
    const now = this.now()
    // Insertion order is expiry order: existing windows are never extended or moved.
    for (const [key, window] of this.sources) {
      if (window.until > now) break
      this.sources.delete(key)
    }
    const existing = this.sources.get(source)
    if (existing) {
      if (existing.count >= this.maxRequests) return Math.max(1, Math.ceil((existing.until - now) / 1000))
      existing.count++
      return 0
    }
    if (this.sources.size >= this.maxSources) {
      // Never evict an active source to let rotated addresses reset its allowance.
      const first = this.sources.values().next().value!
      return Math.max(1, Math.ceil((first.until - now) / 1000))
    }
    this.sources.set(source, { count: 1, until: now + this.windowMs, observed: 0 })
    return 0
  }
}

export function registerWebAbuseProtection(fastify: FastifyInstance, options: WebAbuseOptions = {}): PublicReadBudget {
  const budget = new PublicReadBudget(options)
  const mode = (options.publicReadMode ?? process.env.WEB_PUBLIC_READ_MODE) === 'block' ? 'block' : 'observe'
  fastify.addHook('onRequest', async (request, reply) => {
    reply.header('X-Robots-Tag', ROBOTS_HEADER)
    const path = requestPath(request.url)
    if (isSensitiveWebProbe(path)) {
      return reply.code(404).header('Cache-Control', 'no-store').send({ code: 'WEB_PATH_NOT_FOUND', error: 'Not found' })
    }
    if (request.method !== 'GET' && request.method !== 'HEAD') return
    const publicData = isPublicDataPath(path)
    if (!publicData || hasVerifiedWebToken(fastify, request)) return
    const userAgent = String(request.headers['user-agent'] || '')
    if (crawler.test(userAgent)) {
      return reply.code(403).header('Cache-Control', 'no-store').send({ code: 'WEB_CRAWLER_BLOCKED', error: 'Automated crawling is not allowed' })
    }
    // Login/bootstrap configuration retains its separate existing quota. Authenticated APIs,
    // PAT/OAuth, Agent HMAC, payment callbacks and WebSockets never consume this public budget.
    if (path.replace(/\/$/, '') === '/api/system-config/public') return
    let source: string
    try { source = registrationSource(request.ip).source }
    catch { source = registrationSource(request.raw.socket.remoteAddress || '127.0.0.1').source }
    const retryAfter = budget.consume(source)
    const agent = matchedObservedAICrawler(userAgent)
    if (agent && budget.noteOnce(source, 1)) fastify.log.warn({ code: 'AI_CRAWLER_OBSERVED', source, agent }, 'Observed anonymous AI crawler')
    if (retryAfter) {
      if (mode === 'observe') {
        if (budget.noteOnce(source, 2)) fastify.log.warn({ code: 'PUBLIC_READ_RATE_OBSERVED', source, retryAfter }, 'Observed public data request volume')
        return
      }
      return reply.code(429).header('Retry-After', String(retryAfter)).header('Cache-Control', 'no-store')
        .send({ code: 'PUBLIC_READ_RATE_LIMITED', error: 'Too many public data requests, please retry later', retryAfter })
    }
  })
  fastify.addHook('onClose', async () => { budget.clear() })
  fastify.get('/robots.txt', { config: { rateLimit: false } }, async (_request, reply) => {
    return reply.type('text/plain; charset=utf-8').send(ROBOTS_POLICY)
  })
  return budget
}
