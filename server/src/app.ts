import { startRecoveryReviewWorker, stopRecoveryReviewWorker } from './services/platform-recovery-queue.js'
import { validateRecoverySession } from './services/platform-recovery-operator.js'
import hostReplacementRoutes from './routes/host-replacements.js'
import adminInstancePushRoutes from './routes/admin-instance-push.js'
import hostPortProtocolRoutes from './routes/host-port-protocol.js'
import hostAbusePolicyRoutes from './routes/host-abuse-policy.js'
import hostOnboardingRoutes from './routes/host-onboarding.js'
import hostPoolPriceRoutes from './routes/host-pool-prices.js'
import poolOrderRoutes from './routes/pool-orders.js'
import checkoutRoutes from './routes/checkout.js'
import { startCheckoutWorker, stopCheckoutWorker } from './workers/checkoutWorker.js'
import { stopInstanceTaskWorker } from './workers/instanceTaskWorker.js'
import { stopRestoreWorker } from './workers/restoreTaskWorker.js'
import { stopBackupUploadWorker } from './workers/backupUploadWorker.js'
import { stopHostNotificationEmailWorker } from './workers/hostNotificationEmailWorker.js'
import { stopProxySiteOperationWorker } from './workers/proxySiteOperationWorker.js'
import { stopSessionCleanup, closeAllSessions } from './lib/terminal-proxy.js'
import { stopManagedSchedules, scheduleInterval, trackScheduledWork } from './services/scheduler-lifecycle.js'
import { closeApplicationHttp } from './lib/http-shutdown.js'
import { stopTrafficScheduler } from './services/traffic-scheduler.js'
import { stopBillingScheduler } from './services/billing-scheduler.js'
import { stopMailExpiryScheduler } from './services/mail-expiry-scheduler.js'
import { stopSystemMonitor } from './services/system-monitor.js'
import { stopTicketAutoCloseScheduler } from './services/ticket-auto-close-scheduler.js'
import { startHostOnboardingWorker, stopHostOnboardingWorker } from './workers/hostOnboardingWorker.js'
import { startHostRepairWorker, stopHostRepairWorker } from './workers/hostRepairWorker.js'
import { startSecurityHardeningWorker, stopSecurityHardeningWorker } from './workers/securityHardeningWorker.js'
import { startHostAddressWatch, stopHostAddressWatch } from './services/host-address-watch.js'
import { startHostPublicIpSync, stopHostPublicIpSync } from './services/host-public-ip-sync.js'
import { startHostPublicIpv6Sync, stopHostPublicIpv6Sync } from './services/host-public-ipv6-sync.js'
import { startHostOfflineAlertWorker, stopHostOfflineAlertWorker } from './workers/hostOfflineAlertWorker.js'
import { startHostMaintenanceInstructionWorker, stopHostMaintenanceInstructionWorker } from './services/host-maintenance-instruction-queue.js'
import { startSystemImageCacheWorker, stopSystemImageCacheWorker } from './workers/systemImageCacheWorker.js'
import { startPoolResourceReconciliation, stopPoolResourceReconciliation } from './services/pool-resource-reconciliation.js'
import { startPoolDiskPreparation, stopPoolDiskPreparation } from './services/pool-disk-preparation.js'
import { startUserCleanupWorker, stopUserCleanupWorker } from './services/admin-user-cleanup.js'
// 确保环境变量被加载（必须在最前面）
import './config/env.js'
import adminAliyunOssRoutes from './routes/admin-aliyun-oss.js'
import { recoveryHeld, recoveryRequestAllowed } from './services/platform-backup-core.js'
import { startPlatformBackupScheduler, stopPlatformBackupScheduler } from './services/platform-backup-scheduler.js'

import Fastify, { type FastifyReply, type FastifyRequest } from 'fastify'
import { assertRuntimeDatabaseRole } from './lib/database-role-security.js'
import cors from '@fastify/cors'
import helmet from '@fastify/helmet'
import fastifyStatic from '@fastify/static'
import fastifyJwt from '@fastify/jwt'
import fastifyMultipart from '@fastify/multipart'
import fastifyWebsocket from '@fastify/websocket'
import fastifyCookie from '@fastify/cookie'
import rateLimit from '@fastify/rate-limit'
import { readFile } from 'fs/promises'
import { fileURLToPath } from 'url'
import { dirname, join } from 'path'

// 导入数据库
import { initPrismaDatabase } from './db/init-prisma.js'
import { closePrismaDatabase, prisma, initializeFinancialDatabaseIntegrity, waitForInitialDatabaseConnection } from './db/prisma.js'

// 导入安全工具
import { checkJwtConfig, isAccessTokenInvalidated } from './lib/security.js'
import { FinancialIntegrityError } from './lib/financial-integrity.js'
import { AuthenticationIntegrityError } from './lib/authentication-integrity.js'

// 导入日志敏感信息过滤器
import { logSerializers } from './lib/log-sanitizer.js'
import { closeCaddyClients } from './lib/caddy-client.js'
import { getTrustProxyConfig } from './lib/trust-proxy-config.js'
import { getCorsOrigins } from './lib/origin-config.js'
import { registerWebAbuseProtection } from './lib/web-abuse-protection.js'
import {
  DEMO_READ_ONLY_MESSAGE,
  isDemoRequest,
  redactDemoJsonPayload,
  shouldBlockDemoMutation
} from './lib/demo-safety.js'

// 导入速率限制配置
import {
  globalRateLimit,
  configuredRateLimitKey,
  configuredRateLimitError,
  isPublicVerificationRequest,
  applyConfiguredRouteRateLimits,
  isWhitelisted,
  printRateLimitSummary
} from './config/rate-limit.js'

// 导入路由
import authRoutes from './routes/auth.js'
import userRoutes from './routes/users.js'
import instanceRoutes from './routes/instances.js'
import alpineSshSecurityRoutes from './routes/alpine-ssh-security.js'
import securityHardeningRoutes from './routes/security-hardening.js'
import hostRoutes from './routes/hosts.js'
import packageRoutes from './routes/packages.js'
import snapshotRoutes from './routes/snapshots.js'
import backupRoutes from './routes/backups.js'
import sshKeyRoutes from './routes/ssh-keys.js'
import notificationRoutes from './routes/notifications.js'
import storageConfigRoutes from './routes/storage-configs.js'
import oauthRoutes from './routes/oauth.js'
import helpRoutes from './routes/help.js'
import imageRoutes from './routes/images.js'
import logRoutes from './routes/logs.js'
import systemConfigRoutes from './routes/system-config.js'
import trafficRoutes from './routes/traffic.js'
import transferRoutes from './routes/transfers.js'
import friendsRoutes from './routes/friends.js'
import ipAddressRoutes from './routes/ip-addresses.js'
import verificationRoutes from './routes/verification.js'
import proxySitesRoutes from './routes/proxy-sites.js'
import inboxRoutes from './routes/inbox.js'
import terminalRoutes from './routes/terminal.js'
import terminalSavedCommandRoutes from './routes/terminal-saved-commands.js'
import announcementsRoutes from './routes/announcements.js'
import ticketsRoutes from './routes/tickets.js'
import checkinRoutes from './routes/checkin.js'
import resourcePoolRoutes from './routes/resource-pool.js'
import redeemCodesRoutes from './routes/redeem-codes.js'
import customInitCommandRoutes from './routes/custom-init-commands.js'
import batchConfigRoutes from './routes/batch-config.js'
import balanceRoutes from './routes/balance.js'
import hostingRoutes from './routes/hosting.js'
import instanceBillingRoutes from './routes/instance-billing.js'
import instanceDestroyRoutes from './routes/instance-destroy.js'
import rechargeRoutes from './routes/recharge.js'
import adminBillingRoutes from './routes/admin-billing.js'
import adminStatisticsRoutes from './routes/admin-statistics.js'
import adminHostingRoutes from './routes/admin-hosting.js'
import affRoutes from './routes/aff.js'
import entertainmentRoutes from './routes/entertainment.js'
import adminEntertainmentRoutes from './routes/admin-entertainment.js'
import mailRoutes from './routes/mail.js'
import adminNotificationChannelsRoutes from './routes/admin-notification-channels.js'
import telegramRoutes from './routes/telegram.js'
import agentRoutes from './routes/agent.js'
import userInviteRoutes from './routes/user-invites.js'
import vipLevelRoutes from './routes/vip-levels.js'
import vipBenefitRoutes from './routes/vip-benefits.js'
import systemUpdateRoutes from './routes/system-update.js'
import apiTokenRoutes from './routes/api-tokens.js'
import publicApiRoutes from './routes/public-api.js'
import adminOAuthAppRoutes from './routes/admin-oauth-apps.js'
import oauthProviderRoutes from './routes/oauth-provider.js'
import orderRoutes from './routes/orders.js'
import giftCardsRoutes from './routes/gift-cards.js'

const __filename = fileURLToPath(import.meta.url)
const __dirname = dirname(__filename)

// 创建 Fastify 实例
// 日志级别: fatal, error, warn, info, debug, trace
// 开发环境使用 'info' 减少噪音，可通过 LOG_LEVEL 环境变量覆盖
const fastify = Fastify({
  logger: {
    level: process.env.LOG_LEVEL || (process.env.NODE_ENV === 'production' ? 'info' : 'info'),
    transport: process.env.NODE_ENV !== 'production' ? {
      target: 'pino-pretty',
      options: { colorize: true }
    } : undefined,
    // 安全改进：使用序列化器过滤敏感信息
    serializers: logSerializers
  },
  // 关闭请求/响应日志，减少噪音
  disableRequestLogging: process.env.DISABLE_REQUEST_LOG !== 'false',
  // 信任代理：仅在后端位于可信 Nginx/内网代理之后时显式开启
  trustProxy: getTrustProxyConfig(),
  // 请求大小限制（防止 DoS 攻击）
  bodyLimit: parseInt(process.env.BODY_LIMIT || '10485760', 10), // 默认 10MB
  // 参数长度限制（使用新的 routerOptions 格式）
  routerOptions: {
    maxParamLength: 500
  },
  // 服务器超时设置（默认为120秒，以支持长时间运行的操作）
  requestTimeout: 125000, // 125秒，比操作超时稍长
  keepAliveTimeout: 125000, // 125秒，保持连接时间
  forceCloseConnections: 'idle'
})

// 自定义 schema 验证错误处理，返回友好的错误信息
import type { FastifyError } from 'fastify'

fastify.setErrorHandler((error: FastifyError, request, reply) => {
  if (error.code === 'RATE_LIMIT_EXCEEDED' && isPublicVerificationRequest(request)) {
    const wait = Number(reply.getHeader('retry-after'))
    const retryAfterSeconds = Number.isFinite(wait) && wait > 0 ? Math.min(3600, Math.ceil(wait)) : 60
    return reply.code(429).header('Retry-After', String(retryAfterSeconds)).send({
      code: 'TOO_MANY_VERIFICATION_REQUESTS', error: 'Too many verification requests, please try again later', retryAfterSeconds
    })
  }
  if ((error as FastifyError & { code?: string }).code === 'FST_REQ_FILE_TOO_LARGE') {
    return reply.code(413).send({
      error: 'Uploaded file is too large',
      code: 'FILE_TOO_LARGE'
    })
  }

  // 处理 schema 验证错误
  if (error.validation) {
    const messages: string[] = []
    for (const err of error.validation) {
      const field = err.instancePath?.replace('/', '') || (err.params as Record<string, string>)?.missingProperty || 'field'
      if (err.keyword === 'minLength') {
        if (field === 'password') {
          messages.push('Password must be at least 8 characters')
        } else if (field === 'username') {
          messages.push('Username must be at least 3 characters')
        } else {
          messages.push(`${field} is too short`)
        }
      } else if (err.keyword === 'maxLength') {
        messages.push(`${field} is too long`)
      } else if (err.keyword === 'pattern') {
        if (field === 'username') {
          messages.push('Username must start with a letter and contain only letters, numbers, underscores, and hyphens')
        } else {
          messages.push(`${field} format is invalid`)
        }
      } else if (err.keyword === 'format') {
        if ((err.params as Record<string, string>)?.format === 'email') {
          messages.push('Please enter a valid email address')
        } else {
          messages.push(`${field} format is invalid`)
        }
      } else if (err.keyword === 'required') {
        messages.push(`${field} is required`)
      } else {
        messages.push(err.message || `${field} is invalid`)
      }
    }
    return reply.code(400).send({
      error: messages[0] || 'Validation failed',
      code: 'VALIDATION_ERROR',
      details: messages.length > 1 ? messages : undefined
    })
  }

  // 其他错误：生产环境不回显 5xx 内部错误细节
  const statusCode = error.statusCode || 500
  const publicMessage = process.env.NODE_ENV === 'production' && statusCode >= 500
    ? 'Internal server error'
    : (error.message || 'Internal server error')
  return reply.code(statusCode).send({ error: publicMessage })
})

// 注册插件
await fastify.register(cors, {
  origin: getCorsOrigins(),
  credentials: true
})

// 安全头 - 使用 @fastify/helmet
await fastify.register(helmet, {
  // Content Security Policy - 生产环境启用
  contentSecurityPolicy: process.env.NODE_ENV === 'production' ? {
    directives: {
      defaultSrc: ["'self'"],
      scriptSrc: [
        "'self'",
        'https://challenges.cloudflare.com',  // Turnstile
        'https://static.cloudflareinsights.com',  // Cloudflare Analytics
      ],
      styleSrc: [
        "'self'",
        "'unsafe-inline'",  // Vue 和 Tailwind 需要
        'https://fonts.googleapis.com',
      ],
      fontSrc: [
        "'self'",
        'https://fonts.gstatic.com',
        'data:',
      ],
      imgSrc: [
        "'self'",
        'data:',
        'blob:',
        'http:',
        'https:',
        'https://kkksr.com',  // 帮助文档图片
        'https://api.dicebear.com',  // 头像服务
        'https://dicebear.incudal.com',  // 自建头像服务
        'https://*.githubusercontent.com',  // GitHub 头像
        'https://avatars.githubusercontent.com',
        'https://lh3.googleusercontent.com',  // Google 头像
      ],
      connectSrc: [
        "'self'",
        ...(process.env.SITE_URL?.startsWith('https://') ? [] : ['ws:']), // HTTP-only intranet WebSocket validation
        // 'self' includes same-origin wss on HTTPS; no cross-origin WS access.
        'https://challenges.cloudflare.com',  // Turnstile API
        'https://cloudflareinsights.com',  // Cloudflare Analytics
        'https://api.dicebear.com',  // 头像 API
        'https://dicebear.incudal.com',  // 自建头像服务
      ],
      frameSrc: [
        "'self'",
        'https://challenges.cloudflare.com',  // Turnstile iframe
      ],
      objectSrc: ["'none'"],
      baseUri: ["'self'"],
      formAction: ["'self'"],
      frameAncestors: ["'none'"],  // 防止点击劫持
      upgradeInsecureRequests: null, // 必须显式为 null，否则 helmet 默认会加上该策略强制升级 HTTPS 引发白屏
    },
  } : false,
  // 跨域嵌入策略 - 允许加载外部资源
  crossOriginEmbedderPolicy: false,
  // 跨域资源策略
  crossOriginResourcePolicy: { policy: 'cross-origin' },
  // HSTS - 纯 HTTP 部署需禁用
  hsts: false,
  // 禁止 MIME 类型嗅探
  noSniff: true,
  // 防止点击劫持
  frameguard: { action: 'deny' },
  // XSS 过滤
  xssFilter: true,
  // 隐藏 X-Powered-By
  hidePoweredBy: true,
  // Referrer Policy
  referrerPolicy: { policy: 'strict-origin-when-cross-origin' },
})

await fastify.register(fastifyJwt, {
  secret: process.env.JWT_SECRET || 'dev-secret-change-in-production'
})

await fastify.register(fastifyCookie, {
  secret: process.env.COOKIE_SECRET || 'cookie-secret-change-in-production',
  parseOptions: {}
})

await fastify.register(fastifyMultipart, {
  attachFieldsToBody: false,
  limits: {
    files: 6,
    fileSize: 50 * 1024 * 1024,
    parts: 30
  }
})

// WebSocket 插件注册（安全增强：连接数限制）
await fastify.register(fastifyWebsocket, {
  options: {
    maxPayload: 1048576, // 1MB 最大消息大小
    // 安全增强：单 IP 最大连接数限制在路由层实现
  }
})

// 全局速率限制 (配置来自 config/rate-limit.ts)
registerWebAbuseProtection(fastify)
applyConfiguredRouteRateLimits(fastify)
await fastify.register(rateLimit, {
  global: true,
  max: globalRateLimit.max,
  timeWindow: globalRateLimit.timeWindow,
  keyGenerator: configuredRateLimitKey,
  errorResponseBuilder: configuredRateLimitError,
  // 跳过白名单路径和非 API 请求
  allowList: (request) => {
    if (!request.url.startsWith('/api/')) {
      return true
    }
    return isWhitelisted(request.url)
  }
})

fastify.addHook('onRequest', async (request, reply) => {
  if (shouldBlockDemoMutation(request)) {
    return reply.code(403).send({
      error: DEMO_READ_ONLY_MESSAGE,
      code: 'DEMO_READ_ONLY'
    })
  }
})

fastify.addHook('onSend', async (request, reply, payload) => {
  if (!isDemoRequest(request) || !request.url.startsWith('/api/')) {
    return payload
  }

  const path = request.url.split('?')[0]
  if (path === '/api/auth/login' || path === '/api/auth/refresh') {
    return payload
  }

  const contentType = String(reply.getHeader('content-type') || '')
  if (!contentType.includes('application/json') || payload === undefined || payload === null) {
    return payload
  }

  const body = Buffer.isBuffer(payload) ? payload.toString('utf8') : String(payload)
  if (!body) return payload

  try {
    return JSON.stringify(redactDemoJsonPayload(JSON.parse(body)))
  } catch {
    return payload
  }
})

// JWT 认证装饰器（简化版：移除 Token 失效检查）
async function ensureActiveAccessToken(
  request: FastifyRequest,
  reply: FastifyReply
): Promise<boolean> {
  const user = request.user as { id?: number; username?: string; role?: string; status?: string; sid?: string; iat?: number }

  if (!user?.id || !user.iat) {
    reply.code(401).send({ error: 'Unauthorized', code: 'UNAUTHORIZED' })
    return false
  }

  if (!await validateRecoverySession(user)) {
    reply.code(401).send({ code: 'OSS_RECOVERY_LOGIN_REQUIRED', error: 'Recovery login required' })
    return false
  }
  const invalidated = await isAccessTokenInvalidated(user.id, user.iat, user.sid)
  if (invalidated) {
    reply.code(401).send({ error: 'Session expired', code: 'SESSION_INVALIDATED' })
    return false
  }

  if (recoveryHeld()) { user.role = 'admin'; user.status = 'active'; return true }

  const currentUser = await prisma.user.findUnique({
    where: { id: user.id },
    select: {
      username: true,
      role: true,
      status: true
    }
  })

  if (!currentUser) {
    reply.code(401).send({ error: 'Unauthorized', code: 'UNAUTHORIZED' })
    return false
  }

  if (currentUser.status !== 'active') {
    reply.code(401).send({ error: 'Account banned', code: 'ACCOUNT_BANNED' })
    return false
  }

  user.username = currentUser.username
  user.role = currentUser.role
  user.status = currentUser.status

  return true
}

async function ensureCurrentAdmin(
  request: FastifyRequest,
  reply: FastifyReply
): Promise<boolean> {
  const currentUser = request.user as { id?: number; role?: string; status?: string }
  if (!currentUser?.id || currentUser.role !== 'admin' || currentUser.status !== 'active') {
    reply.code(403).send({ error: 'Admin privileges required', code: 'ADMIN_REQUIRED' })
    return false
  }

  return true
}

function rejectAuthenticationValidation(request: FastifyRequest, reply: FastifyReply, error: unknown) {
  const integrityFailure = error instanceof FinancialIntegrityError || error instanceof AuthenticationIntegrityError
  // Do not include credentials or database query contents in this diagnostic.
  request.log.error({ code: integrityFailure ? 'AUTHENTICATION_INTEGRITY_FAILED' : 'AUTH_SERVICE_UNAVAILABLE' }, 'Authentication state validation failed')
  if (integrityFailure) {
    return reply.code(401).send({ error: 'Session integrity validation failed', code: 'AUTHENTICATION_INTEGRITY_FAILED' })
  }
  // Permission remains unconfirmed: refuse the handler without revoking the session.
  return reply.header('Retry-After', '5').code(503).send({ error: 'Authentication service temporarily unavailable', code: 'AUTH_SERVICE_UNAVAILABLE' })
}

fastify.decorate('authenticate', async function (request, reply) {
  try {
    await request.jwtVerify()
  } catch {
    return reply.code(401).send({ error: 'Unauthorized', code: 'UNAUTHORIZED' })
  }
  try {
    if (!(await ensureActiveAccessToken(request, reply))) {
      return
    }
  } catch (error) {
    return rejectAuthenticationValidation(request, reply, error)
  }
})

// 管理员权限检查 (作为 preHandler 使用)
fastify.decorate('requireAdmin', async function (request, reply) {
  // 必须先通过 authenticate，确保 request.user 存在
  if (!request.user) {
    return reply.code(401).send({ error: 'Unauthorized', code: 'UNAUTHORIZED' })
  }
  if (!(await ensureCurrentAdmin(request, reply))) {
    return
  }
})

// 组合认证+管理员检查的便捷 preHandler（简化版）
fastify.decorate('authenticateAdmin', async function (request, reply) {
  try {
    await request.jwtVerify()
  } catch {
    return reply.code(401).send({ error: 'Unauthorized', code: 'UNAUTHORIZED' })
  }
  try {
    if (!(await ensureActiveAccessToken(request, reply))) {
      return
    }
    if (!(await ensureCurrentAdmin(request, reply))) {
      return
    }
  } catch (error) {
    return rejectAuthenticationValidation(request, reply, error)
  }
})

// 组合认证+普通用户检查（禁止管理员访问）（简化版）
fastify.decorate('authenticateUser', async function (request, reply) {
  try {
    await request.jwtVerify()
  } catch {
    return reply.code(401).send({ error: 'Unauthorized', code: 'UNAUTHORIZED' })
  }
  try {
    if (!(await ensureActiveAccessToken(request, reply))) {
      return
    }
    const user = request.user as { id: number; role?: string }
    // 禁止管理员访问普通用户专属功能
    if (user.role === 'admin') {
      return reply.code(403).send({ error: 'This feature is for regular users only', code: 'USER_ONLY' })
    }
  } catch (error) {
    return rejectAuthenticationValidation(request, reply, error)
  }
})

// 注意: 安全响应头已由 @fastify/helmet 处理
// 包括: X-Content-Type-Options, X-Frame-Options, X-XSS-Protection, 
// Referrer-Policy, HSTS, CSP 等

// 健康检查
let businessStartupReady = false
fastify.get('/api/health', async () => {
  return { status: 'ok', recoveryHeld: recoveryHeld(), businessStartupReady, timestamp: new Date().toISOString() }
})

// The recovery marker is outside the restored database. Block all ordinary
// API/agent/callback/WebSocket traffic until reconciliation is acknowledged.
fastify.addHook('onRequest', async (request, reply) => {
  const path = request.url.split('?')[0]
  if (shuttingDown && path.startsWith('/api/') && path !== '/api/health') {
    reply.header('Retry-After', '5')
    return reply.code(503).send({ code: 'PLATFORM_STOPPING', error: 'Platform maintenance is starting' })
  }
  if (!recoveryHeld()) {
    if (!businessStartupReady && path.startsWith('/api/') && path !== '/api/health') {
      reply.header('Retry-After', '5')
      return reply.code(503).send({ code: 'PLATFORM_STARTING', error: 'Platform initialization is in progress' })
    }
    return
  }
  // The password login page loads both public settings and providers together;
  // keep its captcha/2FA flow usable without enabling an OAuth callback.
  if (path === '/api/oauth/providers' && (request.method === 'GET' || request.method === 'HEAD')) return reply.send({ providers: [] })
  if (recoveryRequestAllowed(request.method, request.url)) return
  if (!path.startsWith('/api/')) return
  reply.header('Retry-After', '60')
  return reply.code(503).send({ code: 'PLATFORM_RECOVERY_HELD', error: 'Platform recovery awaits administrator reconciliation' })
})
await fastify.register(adminAliyunOssRoutes, { prefix: '/api/admin/aliyun-oss' })
let backgroundShutdown: Promise<void> | null = null
function beginBackgroundShutdown(): Promise<void> {
  if (backgroundShutdown) return backgroundShutdown
  stopSystemMonitor()
  stopSessionCleanup()
  closeAllSessions('Server shutdown')
  backgroundShutdown = Promise.allSettled([stopManagedSchedules(), stopTrafficScheduler(), stopBillingScheduler(), stopMailExpiryScheduler(),
    stopTicketAutoCloseScheduler(), stopPlatformBackupScheduler(), stopHostNotificationEmailWorker(), stopProxySiteOperationWorker(),
    stopCheckoutWorker(), stopHostOnboardingWorker(), stopHostRepairWorker(), stopSecurityHardeningWorker(),
    stopSystemImageCacheWorker(), stopPoolResourceReconciliation(), stopPoolDiskPreparation(), stopUserCleanupWorker(),
    stopHostPublicIpSync(), stopHostPublicIpv6Sync(), stopHostAddressWatch(), stopRecoveryReviewWorker(), stopHostOfflineAlertWorker(), stopHostMaintenanceInstructionWorker()]).then(results => {
      const failed = results.find(result => result.status === 'rejected')
      if (failed?.status === 'rejected') throw failed.reason
    })
  // Stop every admission before waiting for any one long-running resource job.
  void backgroundShutdown.catch(() => {})
  return backgroundShutdown
}
fastify.addHook('preClose', async () => { void beginBackgroundShutdown() })
fastify.addHook('onClose', async () => { await stopRecoveryReviewWorker() })
fastify.addHook('onClose', async () => { await stopCheckoutWorker() })
fastify.addHook('preClose', async () => {
  const results = await Promise.allSettled([stopInstanceTaskWorker(), stopRestoreWorker(), stopBackupUploadWorker()])
  const failed = results.find(result => result.status === 'rejected')
  if (failed?.status === 'rejected') throw failed.reason
})
fastify.addHook('preClose', async () => { await beginBackgroundShutdown() })

// 注册 API 路由
await fastify.register(authRoutes, { prefix: '/api/auth' })
await fastify.register(userRoutes, { prefix: '/api/users' })
await fastify.register(instanceRoutes, { prefix: '/api/instances' })
await fastify.register(alpineSshSecurityRoutes, { prefix: '/api/instances' })
await fastify.register(securityHardeningRoutes, { prefix: '/api/hosts' })
await fastify.register(hostRoutes, { prefix: '/api/hosts' })
await fastify.register(hostReplacementRoutes, { prefix: '/api/instances' })
await fastify.register(adminInstancePushRoutes, { prefix: '/api/admin/instance-push' })
await fastify.register(hostPortProtocolRoutes, { prefix: '/api/hosts' })
await fastify.register(hostAbusePolicyRoutes, { prefix: '/api/hosts' })
await fastify.register(hostOnboardingRoutes, { prefix: '/api/host-onboarding' })
await fastify.register(hostPoolPriceRoutes, { prefix: '/api/host-pools' })
await fastify.register(poolOrderRoutes, { prefix: '/api/instances' })
await fastify.register(checkoutRoutes)
fastify.addHook('onClose', async () => { await stopHostOnboardingWorker() })
fastify.addHook('onClose', stopHostRepairWorker)
fastify.addHook('onClose', stopSecurityHardeningWorker)
fastify.addHook('onClose', async () => { await stopHostOfflineAlertWorker(); await stopHostMaintenanceInstructionWorker() })
fastify.addHook('onClose', stopSystemImageCacheWorker)
fastify.addHook('onClose', stopPoolResourceReconciliation)
fastify.addHook('onClose', stopPoolDiskPreparation)
fastify.addHook('onClose', stopUserCleanupWorker)
fastify.addHook('onClose', async () => { await stopHostPublicIpSync() })
fastify.addHook('onClose', async () => { await stopHostPublicIpv6Sync() })
fastify.addHook('onClose', stopHostAddressWatch)
fastify.addHook('onClose', async () => { await closeCaddyClients() })
await fastify.register(packageRoutes, { prefix: '/api/packages' })
await fastify.register(snapshotRoutes, { prefix: '/api/instances' })
await fastify.register(backupRoutes, { prefix: '/api/instances' })
await fastify.register(sshKeyRoutes, { prefix: '/api/ssh-keys' })
await fastify.register(notificationRoutes, { prefix: '/api/notifications' })
await fastify.register(storageConfigRoutes, { prefix: '/api/storage-configs' })
await fastify.register(oauthRoutes, { prefix: '/api/oauth' })
await fastify.register(helpRoutes, { prefix: '/api/help' })
await fastify.register(imageRoutes, { prefix: '/api/images' })
await fastify.register(logRoutes, { prefix: '/api/logs' })
await fastify.register(systemConfigRoutes, { prefix: '/api/system-config' })
await fastify.register(trafficRoutes, { prefix: '/api' })
await fastify.register(transferRoutes, { prefix: '/api/transfers' })
await fastify.register(friendsRoutes, { prefix: '/api/friends' })
await fastify.register(ipAddressRoutes, { prefix: '/api' })
await fastify.register(verificationRoutes, { prefix: '/api/verification' })
await fastify.register(proxySitesRoutes, { prefix: '/api' })
await fastify.register(inboxRoutes, { prefix: '/api/inbox' })
await fastify.register(terminalRoutes, { prefix: '/api/ws/instances' })
await fastify.register(terminalSavedCommandRoutes, { prefix: '/api/terminal-saved-commands' })
await fastify.register(announcementsRoutes, { prefix: '/api/announcements' })
await fastify.register(ticketsRoutes, { prefix: '/api/tickets' })
await fastify.register(checkinRoutes, { prefix: '/api/checkin' })
  await fastify.register(resourcePoolRoutes, { prefix: '/api/resource-pool' })
await fastify.register(redeemCodesRoutes, { prefix: '/api' })
await fastify.register(customInitCommandRoutes, { prefix: '/api/init-commands' })
await fastify.register(batchConfigRoutes, { prefix: '/api/hosts' })
await fastify.register(balanceRoutes, { prefix: '/api/balance' })
await fastify.register(hostingRoutes, { prefix: '/api/hosting' })
await fastify.register(instanceBillingRoutes, { prefix: '/api/instances' })
await fastify.register(instanceDestroyRoutes, { prefix: '/api/instances' })
await fastify.register(rechargeRoutes)
await fastify.register(adminBillingRoutes)
await fastify.register(adminStatisticsRoutes)
await fastify.register(adminHostingRoutes)
await fastify.register(affRoutes, { prefix: '/api/aff' })
await fastify.register(entertainmentRoutes, { prefix: '/api/entertainment' })
await fastify.register(adminEntertainmentRoutes, { prefix: '/api/admin/entertainment' })
await fastify.register(mailRoutes, { prefix: '/api/mail' })
await fastify.register(adminNotificationChannelsRoutes, { prefix: '/api/admin/notification-channels' })
await fastify.register(telegramRoutes, { prefix: '/api/telegram' })
await fastify.register(agentRoutes, { prefix: '/api/agent' })
await fastify.register(userInviteRoutes, { prefix: '/api/user-invites' })
await fastify.register(vipLevelRoutes)
await fastify.register(vipBenefitRoutes)
await fastify.register(systemUpdateRoutes, { prefix: '/api/admin/system-update' })
await fastify.register(apiTokenRoutes, { prefix: '/api/api-tokens' })
await fastify.register(publicApiRoutes, { prefix: '/api/v1' })
await fastify.register(adminOAuthAppRoutes, { prefix: '/api/admin/oauth-apps' })
await fastify.register(oauthProviderRoutes, { prefix: '/api/oauth-provider' })
await fastify.register(orderRoutes)
await fastify.register(giftCardsRoutes, { prefix: '/api/gift-cards' })

const shouldServeStaticClient = process.env.NODE_ENV === 'production' && process.env.SERVE_STATIC_CLIENT !== 'false'

// 生产环境：默认托管前端静态文件；前后端分离部署时可设置 SERVE_STATIC_CLIENT=false
if (shouldServeStaticClient) {
  const clientDistPath = join(__dirname, '../../client/dist/user')
  const indexHtmlPath = join(clientDistPath, 'index.html')
  let indexHtmlCache: string | null = null
  let previewBotSafeIndexHtmlCache: string | null = null
  const linkPreviewBotPatterns = [
    /telegrambot/i,
    /discordbot/i,
    /slackbot/i,
    /twitterbot/i,
    /linkedinbot/i,
    /facebookexternalhit/i,
    /facebot/i,
    /skypeuripreview/i,
    /teamsbot/i
  ]

  function isLinkPreviewBotRequest(request: FastifyRequest): boolean {
    const userAgentHeader = request.headers['user-agent']
    const userAgent = Array.isArray(userAgentHeader) ? userAgentHeader.join(' ') : (userAgentHeader || '')
    return linkPreviewBotPatterns.some(pattern => pattern.test(userAgent))
  }

  function buildPreviewBotSafeIndexHtml(html: string): string {
    return html
      .replace(/^\s*<meta name="description"[^>]*>\s*$/gim, '')
      .replace(/^\s*<meta property="og:[^"]+"[^>]*>\s*$/gim, '')
      .replace(/^\s*<meta name="twitter:[^"]+"[^>]*>\s*$/gim, '')
      .replace(
        /<meta name="robots" content="[^"]*">/i,
        '<meta name="robots" content="noindex,nofollow,noarchive,nosnippet,noimageindex">'
      )
  }

  async function getIndexHtml(): Promise<string> {
    if (indexHtmlCache === null) {
      indexHtmlCache = await readFile(indexHtmlPath, 'utf8')
    }
    return indexHtmlCache
  }

  async function getPreviewBotSafeIndexHtml(): Promise<string> {
    if (previewBotSafeIndexHtmlCache === null) {
      previewBotSafeIndexHtmlCache = buildPreviewBotSafeIndexHtml(await getIndexHtml())
    }
    return previewBotSafeIndexHtmlCache
  }

  async function sendAppIndex(request: FastifyRequest, reply: FastifyReply): Promise<void> {
    if (isLinkPreviewBotRequest(request)) {
      reply
        .type('text/html; charset=utf-8')
        .header('Cache-Control', 'no-cache, no-store, must-revalidate')
        .header('X-Robots-Tag', 'noindex, nofollow, noarchive, nosnippet, noimageindex')
        .send(await getPreviewBotSafeIndexHtml())
      return
    }

    await reply.sendFile('index.html', clientDistPath)
  }

  // 忽略 Cloudflare 的特殊路径（在 onRequest hook 中处理）
  // 注意：这个 hook 必须在静态文件服务之前执行
  fastify.addHook('onRequest', async (request, reply) => {
    // 如果请求 Cloudflare 的 RUM 端点，直接返回 204 并跳过后续处理
    if (request.url.startsWith('/cdn-cgi/')) {
      reply.code(204)
      reply.send()
      return reply  // 明确返回，确保后续处理器不会执行
    }
  })

  // 显式处理根路径，返回 index.html
  // 必须在静态文件服务之前注册，确保优先匹配
  fastify.get('/', async (request, reply) => {
    await sendAppIndex(request, reply)
  })

  // 注册静态文件服务
  // 注意：静态文件服务在 API 路由之后注册，Fastify 会按注册顺序匹配路由
  // 由于 API 路由都有 /api 前缀，静态文件服务不会拦截它们
  // 显式的 fastify.get('/') 路由会优先于静态文件服务的通配符匹配
  await fastify.register(fastifyStatic, {
    root: clientDistPath,
    prefix: '/',
    // 设置正确的MIME类型和缓存策略
    setHeaders: (res, pathName) => {
      // 注意：在 setHeaders 回调中，响应头尚未发送，所以不需要检查 headersSent
      // 使用 try-catch 防止可能的错误
      try {
        // 确保JavaScript和CSS文件有正确的Content-Type
        if (pathName.endsWith('.js')) {
          res.header('Content-Type', 'application/javascript; charset=utf-8')
        } else if (pathName.endsWith('.css')) {
          res.header('Content-Type', 'text/css; charset=utf-8')
        } else if (pathName.endsWith('.html')) {
          res.header('Content-Type', 'text/html; charset=utf-8')
          // HTML 文件不缓存，确保总是获取最新版本
          res.header('Cache-Control', 'no-cache, no-store, must-revalidate')
        }
        // 静态资源缓存（JS/CSS/图片等）
        if (!pathName.endsWith('.html')) {
          res.header('Cache-Control', 'public, max-age=31536000, immutable')
        }
      } catch (error) {
        // 忽略设置响应头时的错误（例如响应头已发送）
        // 这不应该发生，但作为安全措施
      }
    },
    // 禁用目录列表
    list: false,
    // 不自动处理 index.html（由显式路由和 404 handler 处理）
    index: false,
    // 允许访问所有文件类型
    wildcard: true
  })

  // 404 处理器必须在静态文件服务之后注册
  // 注意：这个处理器会捕获所有未匹配的路由
  fastify.setNotFoundHandler(async (request, reply) => {
    // 忽略 Cloudflare 的特殊路径
    if (request.url.startsWith('/cdn-cgi/')) {
      return reply.code(204).send()
    }

    // API 路由返回 JSON 错误
    if (request.url.startsWith('/api/')) {
      return reply.code(404).send({ error: 'API 路由不存在' })
    }

    // 对于前端路由（非 API、非静态资源），返回 index.html
    // 这样 Vue Router 的 history 模式可以正常工作
    // 检查是否是静态资源请求（已有文件扩展名）
    const hasExtension = /\.[a-zA-Z0-9]+$/.test(request.url.split('?')[0])
    if (hasExtension) {
      // 有扩展名的请求，返回 404
      return reply.code(404).send({ error: '文件不存在' })
    }

    // 没有扩展名的请求，返回 index.html（前端路由）
    await sendAppIndex(request, reply)
  })
}

// 启动服务器
let shuttingDown = false
let shutdownPromise: Promise<void> | null = null
let startupPromise: Promise<void> | null = null
function gracefulShutdown(signal: string): Promise<void> {
  if (shutdownPromise) return shutdownPromise
  shuttingDown = true
  businessStartupReady = false
  shutdownPromise = (async () => {
    console.log(`\n🛑 收到 ${signal} 信号，开始优雅关闭...`)
    try {
      // Protected startup exits its wait as soon as shuttingDown is set. Any
      // current initializer must finish before its DB connection is closed.
      await startupPromise?.catch(() => {})
      await closeApplicationHttp(fastify, async () => {
        const results = await Promise.allSettled([beginBackgroundShutdown(), stopInstanceTaskWorker(), stopRestoreWorker(), stopBackupUploadWorker()])
        const failed = results.find(result => result.status === 'rejected')
        if (failed?.status === 'rejected') throw failed.reason
      })
      await closePrismaDatabase()
      process.exit(0)
    } catch (error) {
      fastify.log.error(error)
      process.exit(1)
    }
  })()
  return shutdownPromise
}
process.on('SIGTERM', () => { void gracefulShutdown('SIGTERM') })
process.on('SIGINT', () => { void gracefulShutdown('SIGINT') })
const start = async (): Promise<void> => {
  try {
    // 安全配置检查
    const jwtCheck = checkJwtConfig()
    if (!jwtCheck.valid) {
      console.error('❌ 安全配置错误:')
      jwtCheck.warnings.forEach(w => console.error(`   - ${w}`))
      process.exit(1)
    }
    if (jwtCheck.warnings.length > 0) {
      console.warn('⚠️  安全配置警告:')
      jwtCheck.warnings.forEach(w => console.warn(`   - ${w}`))
    }

    if (!await waitForInitialDatabaseConnection(() => shuttingDown)) return
    if(process.env.NODE_ENV==='production')await assertRuntimeDatabaseRole(prisma)
    await initializeFinancialDatabaseIntegrity()
    if (shuttingDown) return
    // Do not run startup mutations or workers against a database awaiting review.
    if (recoveryHeld()) {
      startRecoveryReviewWorker()
      await fastify.listen({ port: parseInt(process.env.PORT || '3001', 10), host: process.env.HOST || '127.0.0.1' })
      console.log('Platform recovery protection is active; background jobs are disabled.')
      // The root worker commits the reviewed activation after protected health.
      // Keep every business initializer stopped until it durably removes hold.
      while (!shuttingDown && recoveryHeld()) await new Promise(resolve => setTimeout(resolve, 500))
      if (shuttingDown) return
      await stopRecoveryReviewWorker()
    }

    // 初始化 Prisma 数据库
    // 支持通过环境变量 RESET_DATABASE=true 清空数据库
    await initPrismaDatabase({
      resetDatabase: process.env.RESET_DATABASE === 'true' || process.env.RESET_DATABASE === '1'
    })
    if (shuttingDown) return

    const { cleanupStaleCreatingBackups } = await import('./db/backups.js')
    const staleCreatingBackups = await cleanupStaleCreatingBackups()
    if (staleCreatingBackups > 0) {
      console.log(`📦 清理了 ${staleCreatingBackups} 个长时间停留在创建中的备份记录`)
    }
    if (shuttingDown) return

    const port = parseInt(process.env.PORT || '3001', 10)
    const host = process.env.HOST || '127.0.0.1'

    if (!fastify.server.listening) await fastify.listen({ port, host })
    if (shuttingDown) return
    console.log(`🚀 Incudal 服务已启动: http://localhost:${port}`)

    startPlatformBackupScheduler()

    // 启动流量调度器
    const { startTrafficScheduler } = await import('./services/traffic-scheduler.js')
    startTrafficScheduler()

    // 启动自动快照/备份调度器
    const { startAutoPolicyScheduler } = await import('./services/auto-policy-scheduler.js')
    startAutoPolicyScheduler()

    // 启动计费调度器（自动续费、到期封停、到期删除、到期提醒）
    const { startBillingScheduler } = await import('./services/billing-scheduler.js')
    startBillingScheduler()

    // 启动邮箱订阅过期检查调度器
    const { startMailExpiryScheduler } = await import('./services/mail-expiry-scheduler.js')
    startMailExpiryScheduler()

    // 启动邮箱订阅自动续费调度器
    const { startMailAutoRenewScheduler } = await import('./services/mail-autorenew-scheduler.js')
    startMailAutoRenewScheduler()

    // 启动邮箱上游实际用量同步调度器
    const { startMailUsageScheduler } = await import('./services/mail-usage-scheduler.js')
    startMailUsageScheduler()

    // 启动托管余额调度器（解冻）
    const { startHostingScheduler } = await import('./services/hosting-scheduler.js')
    startHostingScheduler()

    // 启动实例状态同步调度器
    const { startStatusScheduler } = await import('./services/status-scheduler.js')
    startStatusScheduler()

    // 启动扩展事件重试调度器
            // 启动扩展存储定时归档调度器（默认关闭）
            // 启动实例操作任务调度器
    const { cleanupStaleTasks: cleanupStaleInstanceTasks, startInstanceTaskWorker } = await import('./workers/instanceTaskWorker.js')
    await cleanupStaleInstanceTasks()
    startInstanceTaskWorker()
    startCheckoutWorker()
    startHostOnboardingWorker()
    startHostRepairWorker()
    startSecurityHardeningWorker()
    startHostOfflineAlertWorker()
    startHostMaintenanceInstructionWorker()
    startSystemImageCacheWorker()
    startPoolResourceReconciliation()
    startPoolDiskPreparation()
    startUserCleanupWorker()
    startHostPublicIpSync()
    startHostPublicIpv6Sync()
    startHostAddressWatch()
    console.log('⚙️ 实例操作任务调度器已启动')

    // 启动备份恢复和远程上传队列 Worker
    const {
      cleanupStaleTasks: cleanupStaleRestoreTasks,
      startRestoreWorker
    } = await import('./workers/restoreTaskWorker.js')
    const {
      cleanupStaleUploadTasks,
      startBackupUploadWorker
    } = await import('./workers/backupUploadWorker.js')
    await cleanupStaleRestoreTasks()
    await cleanupStaleUploadTasks()
    if (shuttingDown) return
    startRestoreWorker()
    startBackupUploadWorker()
    console.log('📦 备份恢复和远程上传队列已启动')

    // 启动宿主机通知邮件队列 Worker
    const {
      cleanupStaleHostNotificationEmailTasks,
      startHostNotificationEmailWorker
    } = await import('./workers/hostNotificationEmailWorker.js')
    const staleHostNotificationEmailTasks = await cleanupStaleHostNotificationEmailTasks()
    if (staleHostNotificationEmailTasks > 0) {
      console.log(`📧 重新入队了 ${staleHostNotificationEmailTasks} 个宿主机通知邮件任务`)
    }
    startHostNotificationEmailWorker()
    console.log('📧 宿主机通知邮件队列已启动')

    const { startProxySiteOperationWorker } = await import('./workers/proxySiteOperationWorker.js')
    startProxySiteOperationWorker()
    console.log('反代站点持久操作队列已启动')

    // 启动终端会话清理任务
    const { startSessionCleanup } = await import('./lib/terminal-proxy.js')
    startSessionCleanup()
    console.log('🖥️ 终端会话清理任务已启动')


    // 清理卡住的转移 processing 状态
    const { cleanupStaleTransfers, cleanupTimeoutTransfers } = await import('./db/transfers.js')
    const { resumeTransferCleanups } = await import('./services/transfer-cleanup.js')
    const staleTransfers = await cleanupStaleTransfers()
    if (staleTransfers > 0) {
        console.log(`🔄 清理了 ${staleTransfers} 个卡住的转移请求`)
    }
    void trackScheduledWork(resumeTransferCleanups).catch(err => console.error('转移自动续接失败:', err))
    // 定期检查超时的 processing 状态（每5分钟）
    scheduleInterval(async () => {
        try {
            const count = await cleanupTimeoutTransfers()
            await resumeTransferCleanups()
            if (count > 0) {
                console.log(`🔄 清理了 ${count} 个超时的转移请求`)
            }
        } catch (err) {
            console.error('转移超时清理失败:', err)
        }
    }, 5 * 60 * 1000) // 5分钟

    // 启动创建超时清理任务（清理10分钟仍处于创建中的实例）
    const { getStuckCreatingInstances, getHostById } = await import('./db/index.js')
    const { failManagedProvision } = await import('./lib/managed-provisioning-lifecycle.js')
    const { failPoolProvision } = await import('./services/pool-provisioning.js')
    let createCleanupRunning = false
    const runCreateTimeoutCleanup = async () => {
      if (createCleanupRunning) return
      createCleanupRunning = true
      try {
        const targets = await getStuckCreatingInstances(10 * 60 * 1000)
        const deadline = Date.now() + 60000
        const { default: pLimit } = await import('p-limit')
        const limit = pLimit(4)
        await Promise.all(targets.map(instance => limit(async () => {
          if (Date.now() >= deadline) return
          try {
            const host = await getHostById(instance.host_id)
            if (instance.purchase_batch_id) await failPoolProvision(instance.id, host, '创建超时或先前补偿待处理')
            else await failManagedProvision(instance.id, host)
          } catch (error) {
            console.error('[CreateTimeout] Target remains pending', instance.id, error)
          }
        })))
      } catch (error) { console.error('[CreateTimeout] Scan failed', error) }
      finally { createCleanupRunning = false }
    }
    scheduleInterval(runCreateTimeoutCleanup, 2 * 60 * 1000, true)
    console.log('⏱️ 创建超时清理任务已启动（10分钟超时）')

    // 启动实例任务清理定时任务（清理7天前的已完成任务）
    const { cleanupOldTasks } = await import('./db/instance-tasks.js')
    const runInstanceTaskCleanup = async () => {
      try {
        const deleted = await cleanupOldTasks()
        if (deleted > 0) {
          console.log(`⚙️ 实例任务清理完成，删除 ${deleted} 条过期任务`)
        }
      } catch (err) {
        console.error('实例任务清理失败:', err)
      }
    }
    // 每天执行一次清理
    scheduleInterval(runInstanceTaskCleanup, 24 * 60 * 60 * 1000, true)

    // 启动站内信清理定时任务（30 天前的消息）
    const { cleanupOldMessages } = await import('./db/inbox.js')
    const runInboxCleanup = async () => {
      try {
        const deleted = await cleanupOldMessages(30)
        if (deleted > 0) {
          console.log(`📨 站内信清理完成，删除 ${deleted} 条过期消息`)
        }
      } catch (err) {
        console.error('站内信清理失败:', err)
      }
    }
    // 每天24小时执行一次清理
    scheduleInterval(runInboxCleanup, 24 * 60 * 60 * 1000, true)

    // 启动系统健康监控
    const { startSystemMonitor } = await import('./services/system-monitor.js')
    startSystemMonitor()

    // 启动工单自动关闭调度器
    const { startTicketAutoCloseScheduler } = await import('./services/ticket-auto-close-scheduler.js')
    startTicketAutoCloseScheduler()

    // 启动 AI 工单自动接管调度器（仅插件 auto 模式实际处理）
            // 启动节点连接地址监控（启动即回填，之后每 30 分钟轮训域名型地址）
    const { startHostAddressMonitor } = await import('./services/host-address-monitor.js')
    startHostAddressMonitor()

    console.log(`🔒 安全模式: ${process.env.NODE_ENV === 'production' ? '生产环境' : '开发环境'}`)
    printRateLimitSummary()
    if (shuttingDown) return
    businessStartupReady = true

    if (process.env.RESET_DATABASE === 'true' || process.env.RESET_DATABASE === '1') {
      console.log('⚠️  注意：数据库已在启动时清空，请在生产环境中移除 RESET_DATABASE 环境变量')
    }
  } catch (err) {
    fastify.log.error(err)
    if (shuttingDown) return
    process.exit(1)
  }
}

startupPromise = start()
