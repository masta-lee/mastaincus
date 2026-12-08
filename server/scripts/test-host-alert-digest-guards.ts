import assert from 'node:assert/strict'
import { randomBytes } from 'node:crypto'
import { readFileSync } from 'node:fs'
import ts from 'typescript'

Object.assign(process.env, { NODE_ENV: 'test', DATABASE_URL: 'postgresql://fixture:fixture@127.0.0.1:1/host_alert_guards_pool_test',
  JWT_SECRET: randomBytes(32).toString('hex'), ENCRYPTION_KEY: randomBytes(32).toString('hex') })
const policy = await import('../src/lib/host-alert-policy.js')
const { hostAlertTargetOf, sendHostAlertTelegram } = await import('../src/lib/host-alert-telegram.js')
const { sealNotificationConfig } = await import('../src/lib/notification-config.js')
const { telegramHtmlText } = await import('../src/lib/telegram-format.js')
const { WorkerActivity } = await import('../src/workers/worker-activity.js')
const { closePrismaDatabase } = await import('../src/db/prisma.js')
let checks = 0
const equal = (actual: unknown, expected: unknown, message?: string) => { checks++; assert.deepEqual(actual, expected, message) }
const ok = (value: unknown, message?: string) => { checks++; assert.ok(value, message) }
const now = new Date('2026-12-08T12:00:00Z')
const snapshot = { unresolved: 1000, recovering: 2, affectedInstances: null, oldestDetectedAt: new Date(now.getTime() - 240000), scanStatus: 'ok' as const,
  lastScanAt: now, scanError: null, items: Array.from({ length: 20 }, (_, index) => ({ id: index + 1, hostId: index + 1,
    hostName: `fixture-${index}-<unsafe>&` + '长'.repeat(80), ownerLabel: 'fixture', regionGroup: '地区<&>', detectedAt: new Date(now.getTime() - 240000),
    lastHeartbeatAt: null, recoveryCandidateAt: null, instanceCount: null })) }
try {
  equal(policy.HOST_OFFLINE_ALERT_AFTER_MS, 180000)
  equal(policy.HOST_ALERT_REMINDER_MS, 900000)
  equal(policy.canConfirmHostRecovery(new Date(now.getTime() - 60000), now, now), true)
  equal(policy.canConfirmHostRecovery(now, now, now), false, 'same heartbeat is not two samples')
  equal(policy.canConfirmHostRecovery(new Date(now.getTime() - 91000), now, now), false, 'gap resets recovery observation')
  equal(policy.canConfirmHostRecovery(new Date(now.getTime() - 60000), new Date(now.getTime() + 1), now), false, 'future heartbeat is not fresh evidence')
  equal(policy.hostAlertRetryAt(now, 6).getTime() - now.getTime(), 900000)
  equal(policy.hostAlertRetryAt(now, 1, 1800).getTime() - now.getTime(), 1800000, 'flood control is not shortened')
  const content = policy.formatHostAlertDigest(snapshot, { offline: 1000, recovered: 3, retired: 0, recoveredNames: ['safe', '<unsafe>'] }, now)
  equal(content.message.split('\n').filter(line => line.startsWith('• ')).length, 10)
  ok(content.message.includes('另 990 台'))
  ok(content.message.includes('未知'))
  ok(content.title.includes('🔴'))
  const escaped = telegramHtmlText(content.title, content.message)
  ok(escaped.length <= 3991)
  ok(escaped.includes('&lt;unsafe&gt;') && !escaped.includes('<unsafe>'))
  const failed = policy.formatHostAlertDigest({ ...snapshot, unresolved: 0, items: [], scanStatus: 'failed', scanError: 'test scan failure' },
    { offline: 0, recovered: 10, retired: 0, recoveredNames: [] }, now)
  ok(!failed.title.includes('全部稳定恢复'), 'failed scan cannot claim an all-clear')
  const retired = policy.formatHostAlertDigest({ ...snapshot, unresolved: 0, items: [] }, { offline: 0, recovered: 1, retired: 1, recoveredNames: [] }, now)
  ok(!retired.title.includes('全部稳定恢复'))
  ok(retired.message.includes('不视为恢复'))

  const botToken = `123456789:${randomBytes(32).toString('base64url')}`
  const config = sealNotificationConfig({ botToken, chatId: '-100123456789', messageThreadId: 7 })
  const target = hostAlertTargetOf({ id: 1, name: 'fixture channel', type: 'telegram', config })
  const duplicate = hostAlertTargetOf({ id: 2, name: 'other channel', type: 'telegram', config })
  equal(target.targetKey, duplicate.targetKey, 'identical bot/chat/thread is one destination')
  const other = hostAlertTargetOf({ id: 3, name: 'other topic', type: 'telegram', config: sealNotificationConfig({ botToken, chatId: '-100123456789', messageThreadId: 8 }) })
  ok(other.targetKey !== target.targetKey)
  const sent: Array<{ method: string; body: Record<string, unknown>; timeout: boolean }> = []
  const transport = (value: unknown, status = 200): typeof fetch => (async (input: any, init: any) => {
    sent.push({ method: String(input).split('/').at(-1)!, body: JSON.parse(init.body), timeout: !!init.signal })
    equal(init.redirect, 'manual')
    return new Response(typeof value === 'string' ? value : JSON.stringify(value), { status })
  }) as typeof fetch
  equal(await sendHostAlertTelegram(target, content, { fetcher: transport({ ok: true, result: { message_id: 10 } }) }), { ok: true, messageId: 10 })
  equal(sent[0].method, 'sendMessage'); equal(sent[0].body.message_thread_id, 7); equal(sent[0].body.parse_mode, 'HTML'); ok(sent[0].timeout)
  equal(await sendHostAlertTelegram(target, content, { fetcher: transport({ ok: true }) }), { ok: false, error: 'HOST_ALERT_SUCCESS_RECEIPT_INVALID' })
  equal(await sendHostAlertTelegram(target, content, { messageId: 10, fetcher: transport({ ok: false, description: 'Bad Request: message is not modified' }, 400) }), { ok: true, messageId: 10 })
  const missing = await sendHostAlertTelegram(target, content, { messageId: 10, fetcher: transport({ ok: false, description: 'Bad Request: message to edit not found' }, 400) })
  equal(missing.boardMissing, true)
  const limited = await sendHostAlertTelegram(target, content, { fetcher: transport({ ok: false, description: 'flood control', parameters: { retry_after: 1800 } }, 429) })
  equal(limited.retryAfterSeconds, 1800)
  const malformed = await sendHostAlertTelegram(target, content, { fetcher: transport('private response ' + botToken) })
  equal(malformed.error, 'HOST_ALERT_DELIVERY_UNCONFIRMED'); ok(!JSON.stringify(malformed).includes(botToken))
  const huge = await sendHostAlertTelegram(target, content, { fetcher: transport('x'.repeat(70 * 1024)) })
  equal(huge.ok, false)
  const aborted = new AbortController(); aborted.abort(); const before = sent.length
  equal((await sendHostAlertTelegram(target, content, { signal: aborted.signal, fetcher: transport({ ok: true }) })).ok, false)
  equal(sent.length, before, 'stopped work never starts a request')
  const network = await sendHostAlertTelegram(target, content, { fetcher: (async () => { throw Error('request URL ' + botToken) }) as typeof fetch })
  equal(network.error, 'HOST_ALERT_DELIVERY_UNCONFIRMED'); ok(!JSON.stringify(network).includes(botToken))

  // Execute the real worker's start/tick/stop code without loading the app or DB.
  const workerSource = readFileSync(new URL('../src/workers/hostOfflineAlertWorker.ts', import.meta.url), 'utf8')
  const compiled = ts.transpileModule(workerSource, { compilerOptions: { target: ts.ScriptTarget.ES2022, module: ts.ModuleKind.CommonJS } }).outputText
  let scans = 0, deliveries = 0, clears = 0, abortedDelivery = false
  const timers: Array<() => void> = []
  let deliveryRelease: (() => void) | undefined
  const exports: any = {}
  const modules: Record<string, unknown> = {
    '../services/host-availability-alerts.js': { scanHostAvailability: async () => { scans++; return { initialCursor: 7, completed: true } } },
    '../services/host-alert-delivery.js': { deliverHostAlertDigests: async (_now: unknown, cursor: number, options: { signal: AbortSignal }) => {
      equal(cursor, 7); deliveries++
      await new Promise<void>(resolve => { deliveryRelease = resolve; options.signal.addEventListener('abort', () => { abortedDelivery = true; resolve() }, { once: true }) })
    } },
    '../lib/host-alert-policy.js': policy, './worker-activity.js': { WorkerActivity }
  }
  new Function('exports', 'require', 'setInterval', 'clearInterval', 'console', compiled)(exports,
    (name: string) => { ok(modules[name], name); return modules[name] }, (fn: () => void) => { timers.push(fn); return 1 },
    () => { clears++ }, { log() {}, warn() {} })
  exports.startHostOfflineAlertWorker(); exports.startHostOfflineAlertWorker()
  await Promise.resolve(); await Promise.resolve()
  equal(timers.length, 1); equal(scans, 1); equal(deliveries, 1)
  timers[0](); await Promise.resolve(); equal(scans, 1, 'in-flight scan/delivery is not re-entered')
  await exports.stopHostOfflineAlertWorker()
  equal(abortedDelivery, true); equal(clears, 1)
  timers[0](); await Promise.resolve(); equal(scans, 1, 'late timer is inert after stop')
  ok(deliveryRelease)
  const viteSource = readFileSync(new URL('../../client/vite.config.ts', import.meta.url), 'utf8')
  const viteAst = ts.createSourceFile('vite.config.ts', viteSource, ts.ScriptTarget.Latest, true, ts.ScriptKind.TS)
  const functions = viteAst.statements.filter(ts.isFunctionDeclaration).map(node => node.getText(viteAst)).join('\n')
  const prune = new Function('input', ts.transpileModule(functions, { compilerOptions: { target: ts.ScriptTarget.ES2022, module: ts.ModuleKind.None } }).outputText + '\nreturn stripUserOnlyLocaleMessages(input)')
  for (const locale of ['zh-CN', 'zh-TW', 'en']) {
    const rawLocale = readFileSync(new URL(`../../client/src/locales/${locale}.ts`, import.meta.url), 'utf8')
    const pruned = prune(rawLocale)
    equal(pruned.includes("from './host-alerts'"), false, 'user entry drops admin-only alert import')
    equal(pruned.includes('...hostAlerts,'), false, 'user entry drops admin-only alert spread')
  }
  console.log(`PASS ${checks} host alert policy/transport/lifecycle/entry controls: bounded batch, strict recovery evidence, failure/429 receipts, destination dedup, escaping, abort/drain and admin-only locales; no real Telegram or production used`)
} finally { await closePrismaDatabase() }
