import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { dirname, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import vm from 'node:vm'
import ts from 'typescript'

const __filename = fileURLToPath(import.meta.url)
const __dirname = dirname(__filename)
const repoRoot = resolve(__dirname, '../..')

function readRepoFile(path: string): string {
  return readFileSync(resolve(repoRoot, path), 'utf8')
}

function assertStartGuard(path: string, startFunctionName: string, guardDeclaration: string): void {
  const source = readRepoFile(path)
  assert.ok(source.includes(guardDeclaration), `${path} must declare a scheduler start guard`)

  const startIndex = source.indexOf(`export function ${startFunctionName}(`)
  assert.notEqual(startIndex, -1, `${path} must export ${startFunctionName}`)

  const startBody = source.slice(startIndex)
  const guardCheckIndex = startBody.indexOf('if (schedulerStarted)')
  const guardSetIndex = startBody.indexOf('schedulerStarted = true')
  const scheduleIndex = startBody.indexOf('schedule(')
  const timerIndex = startBody.indexOf('setTimeout(')
  const firstSideEffectIndex = scheduleIndex === -1 ? timerIndex : timerIndex === -1 ? scheduleIndex : Math.min(scheduleIndex, timerIndex)

  assert.notEqual(guardCheckIndex, -1, `${startFunctionName} must return when scheduler is already started`)
  assert.notEqual(guardSetIndex, -1, `${startFunctionName} must mark scheduler as started`)
  assert.notEqual(firstSideEffectIndex, -1, `${startFunctionName} must register at least one timer`)
  assert.ok(guardCheckIndex < guardSetIndex, `${startFunctionName} must check the guard before setting it`)
  assert.ok(guardSetIndex < firstSideEffectIndex, `${startFunctionName} must set the guard before registering timers`)
}

assertStartGuard('server/src/services/auto-policy-scheduler.ts', 'startAutoPolicyScheduler', 'let schedulerStarted = false')
assertStartGuard('server/src/services/billing-scheduler.ts', 'startBillingScheduler', 'let schedulerStarted = false')
assertStartGuard('server/src/services/hosting-scheduler.ts', 'startHostingScheduler', 'let schedulerStarted = false')
assertStartGuard('server/src/services/status-scheduler.ts', 'startStatusScheduler', 'let schedulerStarted = false')
assertStartGuard('server/src/services/system-monitor.ts', 'startSystemMonitor', 'let schedulerStarted = false')
assertStartGuard('server/src/services/traffic-scheduler.ts', 'startTrafficScheduler', 'let schedulerStarted = false')
assertStartGuard('server/src/services/mail-usage-scheduler.ts', 'startMailUsageScheduler', 'let schedulerStarted = false')
assertStartGuard('server/src/services/mail-autorenew-scheduler.ts', 'startMailAutoRenewScheduler', 'let schedulerStarted = false')

const appSource = readRepoFile('server/src/app.ts')
assert.ok(
  appSource.includes("await import('./services/mail-autorenew-scheduler.js')") &&
    appSource.includes('startMailAutoRenewScheduler()'),
  'app startup must register the mail auto-renew scheduler'
)

const mailExpirySource = readRepoFile('server/src/services/mail-expiry-scheduler.ts')
const mailStartIndex = mailExpirySource.indexOf('export function startMailExpiryScheduler(')
assert.notEqual(mailStartIndex, -1, 'mail expiry scheduler must export startMailExpiryScheduler')
const mailStartBody = mailExpirySource.slice(mailStartIndex)
const mailGuardIndex = mailStartBody.indexOf('if (schedulerInterval)')
const mailReturnIndex = mailStartBody.indexOf('return schedulerInterval')
const mailSetIntervalIndex = mailStartBody.indexOf('schedulerInterval = setInterval(')
assert.ok(
  mailExpirySource.includes('let schedulerInterval: NodeJS.Timeout | null = null'),
  'mail expiry scheduler must retain the created interval handle'
)
assert.notEqual(mailGuardIndex, -1, 'mail expiry scheduler must return the existing interval on repeated start')
assert.notEqual(mailReturnIndex, -1, 'mail expiry scheduler must return the existing interval handle')
assert.notEqual(mailSetIntervalIndex, -1, 'mail expiry scheduler must assign the interval handle')
assert.ok(mailGuardIndex < mailSetIntervalIndex, 'mail expiry scheduler must guard before registering a new interval')

const images = readRepoFile('server/src/workers/systemImageCacheWorker.ts')
assert.ok(images.includes('if (timer) return') && images.includes('if (active || stopped) return') &&
  /recoveryHeld\(\)\s*\?\s*stopSystemImageDownloads\(\)\s*:\s*runSystemImageDownloads\(\)/.test(images) &&
  appSource.includes('startSystemImageCacheWorker()') &&
  appSource.includes("fastify.addHook('onClose', stopSystemImageCacheWorker)"), 'administrator image downloads are single, cancelled during recovery and closed with the backend')

// Run the shipped worker with controlled queue operations and timers. No
// application database, real timer or upstream image request is started.
const compiled = ts.transpileModule(images, { compilerOptions: { module: ts.ModuleKind.ESNext, target: ts.ScriptTarget.ES2022 } }).outputText
  .replace(/^import .*$/gm, '').replace(/^export /gm, '')
let held = false, drains = 0, stops = 0, releaseDrain: (() => void) | undefined
const timers = new Map<object, () => void>()
const worker = vm.runInNewContext(compiled + '\n({startSystemImageCacheWorker,stopSystemImageCacheWorker})', {
  recoveryHeld: () => held,
  runSystemImageDownloads: () => { drains++; return new Promise<void>(resolve => { releaseDrain = resolve }) },
  stopSystemImageDownloads: async () => { stops++ },
  setInterval: (tick: () => void) => { const id = {}; timers.set(id, tick); return id },
  clearInterval: (id: object) => { assert.ok(timers.delete(id), 'only the registered worker timer is cleared') },
  console: { warn: () => { throw Error('unexpected worker failure') } },
}) as { startSystemImageCacheWorker: () => void; stopSystemImageCacheWorker: () => Promise<void> }
const settle = () => new Promise<void>(resolve => setImmediate(resolve))
worker.startSystemImageCacheWorker()
worker.startSystemImageCacheWorker()
assert.equal(timers.size, 1); assert.equal(drains, 1)
const tick = [...timers.values()][0]
tick(); assert.equal(drains, 1, 'an active queue read cannot overlap another tick')
releaseDrain!(); await settle()
held = true; tick(); await settle()
assert.equal(stops, 1, 'entering recovery cancels active downloads')
assert.equal(drains, 1, 'recovery never drains the queue')
held = false; tick(); assert.equal(drains, 2)
const stopping = worker.stopSystemImageCacheWorker()
assert.equal(timers.size, 0); assert.equal(stops, 1, 'shutdown awaits the current queue read before cancellation')
tick(); assert.equal(drains, 2, 'a cleared or late timer cannot drain after shutdown')
releaseDrain!(); await stopping
assert.equal(stops, 2)
held = true; worker.startSystemImageCacheWorker(); await settle()
assert.equal(timers.size, 1); assert.equal(drains, 2); assert.equal(stops, 3)
await worker.stopSystemImageCacheWorker()
assert.equal(timers.size, 0); assert.equal(stops, 4)
console.log('scheduler startup idempotency and administrator image queue lifecycle checks passed')
