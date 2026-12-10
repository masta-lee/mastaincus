import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { readFileSync } from 'node:fs'
import { readHostIncusVerified, acceptHostProvisioningStatus, LEGACY_KERNEL_TERMINAL_REASON } from '../src/lib/host-provisioning-tools.js'

process.env.DATABASE_URL ||= 'postgresql://fixture:fixture@127.0.0.1:1/incus_compat_upgrade_pool_test'
const intervals = globalThis.setInterval
globalThis.setInterval = ((...args: Parameters<typeof setInterval>) => intervals(...args).unref()) as typeof setInterval
const { hostMaintenanceReportKey } = await import('../src/services/host-maintenance-instruction-queue.js')
globalThis.setInterval = intervals
const now = Date.now(), oldHash = 'a'.repeat(64), targetHash = 'b'.repeat(64)
const baseline = { version: 1, phase: 'verified', requestId: randomUUID(), hostIdentity: 'c'.repeat(64), binaryHash: oldHash,
  checkedAt: new Date(now - 1000).toISOString(), guests: [] as Array<{ name: string; uuid: string; state: string }> }
let cases = 0
const equal = (actual: unknown, expected: unknown, message?: string) => { cases++; assert.deepEqual(actual, expected, message) }
equal(readHostIncusVerified(baseline, now), baseline)
equal(readHostIncusVerified({ ...baseline, phase: 'rolled-back' }, now)?.phase, 'rolled-back', 'rollback attests only the currently installed baseline')
const guest = { name: 'ser-original', uuid: randomUUID(), state: 'Running' }
equal(readHostIncusVerified({ ...baseline, guests: [guest] }, now)?.guests, [guest])
for (const change of [{ version: true }, { version: 2 }, { phase: 'prepared' }, { phase: 'reloading' }, { phase: 'rolling-back' }, { phase: ['verified'] }, { requestId: 'invalid' }, { hostIdentity: oldHash.toUpperCase() },
  { binaryHash: '' }, { binaryHash: [oldHash] }, { checkedAt: new Date(now - 90000).toISOString() },
  { checkedAt: new Date(now + 5001).toISOString() }, { checkedAt: 'invalid' }, { guests: null }, { guests: [guest, guest] },
  { guests: [{ ...guest, uuid: 'unknown' }] }, { guests: [{ ...guest, state: 'Frozen' }] },
  { guests: [{ ...guest, name: '../original' }] }, { guests: [{ ...guest, extra: true }] }, { extra: true }])
  equal(readHostIncusVerified({ ...baseline, ...change }, now), null)
for (const key of Object.keys(baseline)) {
  const partial = { ...baseline } as Record<string, unknown>; delete partial[key]
  equal(readHostIncusVerified(partial, now), null)
}
const report = { version: 1, ready: true, checkedAt: new Date(now).toISOString(), incusCompat: 'needed',
  compatHash: targetHash, compatRequest: baseline.requestId, compatVerified: baseline, compatError: LEGACY_KERNEL_TERMINAL_REASON }
const accepted = acceptHostProvisioningStatus(report, now, now)!
equal(accepted.compatHash, targetHash, 'candidate remains distinct from the verified installed generation')
equal(accepted.compatVerified?.binaryHash, oldHash)
equal(accepted.compatError, LEGACY_KERNEL_TERMINAL_REASON)
equal(acceptHostProvisioningStatus({ ...report, compatVerified: { ...baseline, extra: 'untrusted' } }, now, now)?.compatVerified, undefined)
equal(acceptHostProvisioningStatus({ ...report, compatError: 'http://private-credential.invalid' }, now, now)?.compatError, undefined)
equal(acceptHostProvisioningStatus(report, now - 61000, now)?.compatVerified, undefined, 'expired signed report conveys no receipt')
const shifted = acceptHostProvisioningStatus({ ...report, checkedAt: new Date(now + 20000).toISOString(),
  compatVerified: { ...baseline, checkedAt: new Date(now + 19000).toISOString() } }, now + 20000, now)!
equal(shifted.compatVerified?.checkedAt, baseline.checkedAt, 'bounded clock normalization preserves receipt age')
const work = { hostProvisioningStatus: report }
equal(hostMaintenanceReportKey(work), hostMaintenanceReportKey({ metrics: { cpu: 99 }, signedAt: now + 10,
  hostProvisioningStatus: { ...report, checkedAt: new Date(now + 10).toISOString(), compatVerified: { ...baseline, checkedAt: new Date(now + 10).toISOString() } } }),
  'fresh observation does not reset fair queue position or invalidate an existing permission')
for (const change of [{ compatError: undefined }, { compatVerified: undefined }, { compatHash: oldHash },
  { compatVerified: { ...baseline, phase: 'rolled-back' } }, { compatVerified: { ...baseline, binaryHash: targetHash } }, { compatVerified: { ...baseline, guests: [guest] } }]) {
  cases++; assert.notEqual(hostMaintenanceReportKey(work), hostMaintenanceReportKey({ hostProvisioningStatus: { ...report, ...change } }),
    'changed target/authority/guest evidence invalidates cached work')
}
const main=readFileSync(new URL('../../agent/cmd/incudal-agent/main.go',import.meta.url),'utf8')
const sendHeartbeat=main.slice(main.indexOf('func sendHeartbeat('),main.indexOf('type heartbeatLogState'))
const revokedAt=sendHeartbeat.indexOf('provisioningTools.InvalidateMaintenancePermits()'),errorBranch=sendHeartbeat.indexOf('if err != nil {')
cases++;assert.ok(revokedAt>=0&&errorBranch>revokedAt,
  'unsigned legacy 2xx has no Go error: response MAC/decode failure must revoke cached permissions before that branch')
await (await import('../src/db/prisma.js')).closePrismaDatabase()
console.log(`PASS ${cases} Incus installed-generation/candidate, strict receipt, clock and queue authority controls`)
