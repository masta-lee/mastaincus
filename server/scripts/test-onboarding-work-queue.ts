import assert from 'node:assert/strict'
import { createOnboardingWorkQueue, HOST_ONBOARDING_CONCURRENCY } from '../src/lib/onboarding-work-queue.js'

const deferred = () => {
  let release!: () => void
  const promise = new Promise<void>(resolve => { release = resolve })
  return { promise, release }
}
const settle = () => new Promise<void>(resolve => setImmediate(resolve))
const slow = deferred(), recovery = deferred(), retirement = deferred()
const waiting = ['slow', 'healthy-a', 'failed', 'healthy-b', 'healthy-c'].map(id => ({ id }))
const executed: string[] = [], failures: string[] = []
let allowed = true, running = 0, peak = 0, recoveries = 0, retirements = 0
const queue = createOnboardingWorkQueue({
  allowed: () => allowed,
  claim: async excluded => {
    assert.ok(!excluded.some(id => waiting.some(task => task.id === id)), 'an active node cannot be reclaimed')
    return waiting.shift() || null
  },
  run: async task => {
    executed.push(task.id); running++; peak = Math.max(peak, running)
    try {
      await settle()
      if (task.id === 'slow') await slow.promise
      if (task.id === 'failed') throw Error('fixture failure')
    } finally { running-- }
  },
  recover: async () => { recoveries++; await recovery.promise },
  retire: async () => { retirements++; await retirement.promise },
  failed: (kind, id) => { failures.push(kind + ':' + (id || '')) }
})
assert.equal(HOST_ONBOARDING_CONCURRENCY, 3)
await Promise.all([queue.poll(), queue.poll(), queue.poll()])
await settle()
assert.deepEqual(executed, ['slow', 'healthy-a', 'failed'])
assert.equal(peak, 3)
assert.equal(queue.activeCount(), 1)
assert.deepEqual(failures, ['task:failed'])
await queue.poll(); await settle()
assert.deepEqual(executed, ['slow', 'healthy-a', 'failed', 'healthy-b', 'healthy-c'])
assert.equal(queue.activeCount(), 1, 'a stalled task leaves other slots available')
assert.equal(recoveries, 1); assert.equal(retirements, 1, 'slow retirement does not block or multiply queue polling')
allowed = false
waiting.push({ id: 'after-stop' })
await queue.poll(); assert.equal(executed.includes('after-stop'), false)
slow.release(); recovery.release(); retirement.release(); await queue.drain()
assert.equal(queue.activeCount(), 0)

const claimFailures: string[] = [], partialRuns: string[] = []
let claims = 0
const partial = createOnboardingWorkQueue({ allowed: () => true,
  claim: async () => { if (++claims === 1) return { id: 'already-leased' }; throw Error('fixture database contention') },
  run: async task => { partialRuns.push(task.id) }, recover: async () => {}, retire: async () => {},
  failed: kind => { claimFailures.push(kind) }
})
await partial.poll(); await partial.drain()
assert.deepEqual(partialRuns, ['already-leased'], 'a later claim failure cannot strand an acquired lease')
assert.deepEqual(claimFailures, ['claim'])
console.log('PASS three bounded onboarding slots, healthy progress beside a slow/failing node, independent cleanup/recovery, concurrent poll and stopped/partial-claim safety')
