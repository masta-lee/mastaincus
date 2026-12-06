import assert from 'node:assert/strict'
import { EventEmitter } from 'node:events'
import { setTimeout as wait, setImmediate } from 'node:timers/promises'
import type { WebSocket } from 'ws'
import { KeyedTaskLane } from '../src/lib/keyed-task-lane.js'
import { createOperationBudget, drainAllWork } from '../src/lib/operation-budget.js'
import { budgetIncusClient } from '../src/lib/incus/budget-client.js'
import type { IncusClient } from '../src/lib/incus/incus-client.js'
import { createTerminalFlowBudget, createTerminalRelay } from '../src/lib/terminal-flow-control.js'

class Socket extends EventEmitter {
  OPEN = 1; CLOSED = 3; readyState = 1; bufferedAmount = 0
  pauses = 0; resumes = 0; terminated = false; throwSend = false
  writes: Array<{ bytes: number; callback: (error?: Error) => void }> = []
  pause() { this.pauses++ }
  resume() { this.resumes++ }
  send(data: Buffer | string, callback: (error?: Error) => void) {
    if (this.throwSend) throw Error('controlled send failure')
    const bytes = typeof data === 'string' ? Buffer.byteLength(data) : data.length
    this.bufferedAmount += bytes; this.writes.push({ bytes, callback })
  }
  flush() { const write = this.writes.shift()!; this.bufferedAmount -= write.bytes; write.callback() }
  terminate() { this.terminated = true; this.readyState = this.CLOSED; this.bufferedAmount = 0; this.emit('close') }
  asWs() { return this as unknown as WebSocket }
}
const limits = { highWatermarkBytes: 8, lowWatermarkBytes: 4, maxBufferedBytes: 20, maxPendingMessages: 4, drainTimeoutMs: 1000 }

async function expiryQueue() {
  let stopped = false, running = 0, peak = 0, starts = 0
  const lane = new KeyedTaskLane<number>(5, () => stopped)
  const releases: Array<() => void> = []
  const tasks = Array.from({ length: 20 }, (_, id) => lane.run(id, async () => {
    starts++; running++; peak = Math.max(peak, running)
    await new Promise<void>(done => releases.push(done))
    running--; return id
  }))
  await setImmediate()
  assert.equal(starts, 5); assert.equal(peak, 5)
  const before = lane.activity()
  for (let id = 0; id < 20; id++) assert.equal(await lane.run(id, async () => { throw Error('duplicate must never run') }), undefined)
  assert.deepEqual(lane.activity(), before, 'duplicate deadline/patrol targets are deduplicated while queued too')
  stopped = true
  for (const release of releases) release()
  const results = await Promise.all(tasks)
  await lane.drain()
  assert.equal(starts, 5, 'shutdown starts no further physical work')
  assert.equal(results.filter(value => value !== undefined).length, 5)
  assert.deepEqual(lane.activity(), { targets: 0, active: 0, pending: 0 })
  const next = new KeyedTaskLane<string>(1)
  await assert.rejects(next.run('same', async () => { throw Error('controlled') }), /controlled/)
  assert.equal(await next.run('same', async () => 42), 42, 'failure releases its key for a later genuine retry')
  console.log('PASS shared physical lane: five-way limit, queued/active deduplication, stop admission, complete drain and retry recovery; no PG or remote host involved')
}

async function terminalBuffers() {
  const budget = createTerminalFlowBudget(100, 10), source = new Socket(), destination = new Socket()
  let failed = 0
  const relay = createTerminalRelay(source.asWs(), destination.asWs(), () => { failed++ }, { ...limits, budget })
  assert.equal(relay.forward('1234'), true); assert.equal(relay.forward('5678'), true)
  assert.equal(source.pauses, 1); assert.equal(budget.bytes, 8)
  destination.flush(); assert.equal(source.resumes, 1)
  relay.dispose()
  assert.equal(budget.bytes, 4, 'disposal cannot release an unflushed packet')
  const late = destination.writes[0].callback
  destination.removeAllListeners(); relay.dispose(); destination.terminate()
  assert.equal(budget.bytes, 0); assert.equal(budget.messages, 0)
  late(); assert.equal(budget.bytes, 0); assert.equal(failed, 0)

  // Data and resize channels share their source. One drained channel must not
  // resume a source that the other channel still needs paused.
  const shared = new Socket(), data = new Socket(), control = new Socket()
  const pairBudget = createTerminalFlowBudget(100, 10)
  const first = createTerminalRelay(shared.asWs(), data.asWs(), () => { throw Error('unexpected') }, { ...limits, budget: pairBudget })
  const second = createTerminalRelay(shared.asWs(), control.asWs(), () => { throw Error('unexpected') }, { ...limits, budget: pairBudget })
  first.forward('12345678'); second.forward('abcdefgh')
  assert.equal(shared.pauses, 1)
  data.flush(); assert.equal(shared.resumes, 0)
  control.flush(); assert.equal(shared.resumes, 1)
  first.dispose(); second.dispose(); assert.equal(pairBudget.bytes, 0)

  const global = createTerminalFlowBudget(10, 10), a = new Socket(), b = new Socket(), c = new Socket(), d = new Socket()
  const live = createTerminalRelay(a.asWs(), b.asWs(), () => { throw Error('first relay must survive') }, { ...limits, budget: global })
  const rejected = createTerminalRelay(c.asWs(), d.asWs(), () => { failed++ }, { ...limits, budget: global })
  live.forward('123456')
  assert.equal(rejected.forward('123456'), false, 'aggregate cap spans different sessions/channels')
  assert.equal(global.bytes, 6); assert.equal(a.terminated, false); assert.equal(c.terminated, true)
  b.terminate(); assert.equal(global.bytes, 0)

  const countBudget = createTerminalFlowBudget(100, 2), e = new Socket(), f = new Socket()
  const counted = createTerminalRelay(e.asWs(), f.asWs(), () => { failed++ }, { ...limits, budget: countBudget })
  counted.forward(''); counted.forward(''); assert.equal(counted.forward(''), false, 'tiny frames cannot bypass message capacity')
  assert.equal(countBudget.messages, 0)

  const hardBudget = createTerminalFlowBudget(100, 10), g = new Socket(), h = new Socket()
  const hard = createTerminalRelay(g.asWs(), h.asWs(), () => { failed++ }, { ...limits, budget: hardBudget })
  assert.equal(hard.forward('x'.repeat(21)), false)
  assert.equal(g.terminated, true); assert.equal(h.terminated, true); assert.equal(h.writes.length, 0)

  const errorBudget = createTerminalFlowBudget(100, 10), i = new Socket(), j = new Socket(); j.throwSend = true
  let sendReason = ''
  const broken = createTerminalRelay(i.asWs(), j.asWs(), reason => { sendReason = reason }, { ...limits, budget: errorBudget })
  assert.equal(broken.forward('data'), false); assert.equal(sendReason, 'Terminal data send failed')
  assert.equal(errorBudget.bytes, 0); assert.equal(i.terminated, false, 'ordinary send failure leaves fresh reconnection to the owner')

  const slowBudget = createTerminalFlowBudget(100, 10), k = new Socket(), l = new Socket()
  let timeoutReason = ''
  const slow = createTerminalRelay(k.asWs(), l.asWs(), reason => { timeoutReason = reason }, { ...limits, drainTimeoutMs: 10, budget: slowBudget })
  slow.forward('12345678')
  await wait(40)
  assert.equal(timeoutReason, 'Terminal output drain timeout'); assert.equal(k.terminated, true)
  assert.equal(slowBudget.bytes, 0); assert.equal(slowBudget.messages, 0)
  console.log('PASS terminal flow: pause/resume, shared pause ownership, aggregate/per-channel byte caps, tiny-message cap, send failure, drain timeout, reconnect cleanup and late callback accounting; synthetic sockets only')
}

async function cancellationBudget() {
  let release!: () => void, settled = false
  const tail = new Promise<number>(done => { release = () => done(42) })
  const draining = drainAllWork([Promise.reject(Error('controlled first failure')), tail]).catch(error => { settled = true; return error })
  await setImmediate(); assert.equal(settled, false, 'first failure cannot release ownership while another branch runs')
  release(); await draining; assert.equal(settled, true)
  const budget = createOperationBudget(20)
  const calls: any[] = []
  const original = { marker: 'original-identity', request: function(this: any, ...args: any[]) { assert.equal(this.marker, 'original-identity'); calls.push(args); return Promise.resolve({ ok: true }) }, readFile: async () => 'fixture' } as unknown as IncusClient
  const scoped = budgetIncusClient(original, budget)
  await scoped.request('GET', '/fixture', null, 120000)
  assert.ok(calls[0][3] <= 20); assert.equal(calls[0][4], budget.signal)
  let complete!: () => void
  const shared = new Promise<void>(done => { complete = done })
  await Promise.all([assert.rejects(budget.wait(shared), /OPERATION_DEADLINE_EXCEEDED/), wait(40)])
  assert.throws(() => scoped.request('PUT', '/fixture', {}), /OPERATION_DEADLINE_EXCEEDED/)
  assert.equal(calls.length, 1, 'expired budget dispatches no later request')
  complete(); await shared; budget.close()
  console.log('PASS ownership drain, monotonic deadline, original transport/gates, merged signal, bounded timeout and zero late dispatch; shared wait cancellation is not claimed as physical cancellation')
}

await expiryQueue()
await terminalBuffers()
await cancellationBudget()
console.log('PASS operation behavioural controls; actual PG wait chains and deployed WebSocket load are separate evidence')
