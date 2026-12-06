import assert from 'node:assert/strict'
import { randomBytes } from 'node:crypto'
import { setTimeout as delay } from 'node:timers/promises'
process.env.NODE_ENV = 'test'
process.env.DATABASE_URL = 'postgresql://fixture:fixture@127.0.0.1:1/ipv6_sync_pool_test'
process.env.JWT_SECRET = randomBytes(32).toString('hex')
process.env.ENCRYPTION_KEY = randomBytes(32).toString('hex')
const { prisma, closePrismaDatabase } = await import('../src/db/prisma.js')
const { syncHostPublicIpv6, scanHostPublicIpv6, stopHostPublicIpv6Sync } = await import('../src/services/host-public-ipv6-sync.js')

// The shipped orchestration runs against explicit transactional/transport fixtures.
// No PostgreSQL connection, real host, customer or network mutation is performed.
const hosts = new Map<number, any>()
const trace: string[] = []
const locks = new Map<string, Promise<void>>()
function seed(id: number, addresses: string[] = []) {
  hosts.set(id, { id, singleTenant: true, ipv6Mode: 3, ipv6Subnet: null,
    url: `https://fixture-${id}.invalid`, certPath: 'fixture-cert', keyPath: 'fixture-key',
    serverCertificate: 'fixture-server-cert', serverFingerprint: 'fixture-pin', securityHardening: null,
    onboardingNode: { status: 'succeeded', managementIp: `192.0.2.${id}` },
    publicIpv6Sync: { version: 1, addresses, primary: addresses[0] ?? null, status: 'synced' } })
}
function queryInfo(first: any, values: any[]) {
  return Array.isArray(first) ? { sql: first.join(''), values } : { sql: first.sql || first.strings?.join('') || '', values: first.values || [] }
}
const replacements: Array<() => void> = []
function replace(holder: any, name: string, next: any) {
  const previous = holder[name]; holder[name] = next; replacements.push(() => { holder[name] = previous })
}
replace(prisma.host, 'findUniqueOrThrow', async (arg: any) => structuredClone(hosts.get(arg.where.id)))
replace(prisma.host, 'findMany', async () => [...hosts.keys()].sort((a, b) => a - b).map(id => ({ id })))
replace(prisma.instance, 'findMany', async () => [])
replace(prisma, '$transaction', async (work: (tx: any) => Promise<any>) => {
  const held = new Set<string>(), releases: Array<() => void> = [], pending = new Map<number, any>()
  const acquire = async (key: string) => {
    if (held.has(key)) return
    held.add(key)
    const previous = locks.get(key)
    let release!: () => void
    const gate = new Promise<void>(resolve => { release = resolve })
    locks.set(key, gate)
    if (previous) await previous
    releases.push(() => { release(); if (locks.get(key) === gate) locks.delete(key) })
  }
  const tx = {
    $executeRaw: async () => 0,
    $queryRaw: async (first: any, ...parameters: any[]) => {
      const q = queryInfo(first, parameters)
      if (q.sql.includes('pg_advisory_xact_lock')) {
        const key = `${q.values[0]}:${q.values[1]}`
        trace.push(`lock:${key}`); await acquire(key); return [{ locked: true }]
      }
      if (q.sql.includes('FROM hosts')) {
        trace.push(`host-row:${q.values[0]}`)
        await acquire(`host-row:${q.values[0]}`)
        return hosts.has(q.values[0]) ? [{ id: q.values[0] }] : []
      }
      return []
    },
    host: {
      findUniqueOrThrow: async (arg: any) => structuredClone(hosts.get(arg.where.id)),
      count: async (arg: any) => [...hosts.values()].filter(host => host.id !== arg.where.id.not &&
        arg.where.OR.some((filter: any) => (host.publicIpv6Sync?.addresses || []).includes(filter.publicIpv6Sync.array_contains[0]))).length,
      update: async (arg: any) => { const updated = { ...hosts.get(arg.where.id), ...structuredClone(arg.data) }; pending.set(arg.where.id, updated); return updated }
    },
    instance: { findMany: async () => [] }
  }
  try { const result = await work(tx); for (const [id, host] of pending) hosts.set(id, host); return result }
  finally { for (const release of releases.reverse()) release() }
})
function deferred<T = void>() {
  let resolve!: (value: T) => void
  const promise = new Promise<T>(done => { resolve = done })
  return { promise, resolve }
}
async function until(predicate: () => boolean) {
  const deadline = Date.now() + 3000
  while (!predicate()) { assert.ok(Date.now() < deadline, 'bounded fixture progress'); await delay(2) }
}
function dependencies(discover?: (id: number) => Promise<string[]>, connect?: (id: number) => Promise<any>) {
  return {
    connect: async (host: any, database: any, timeout: number) => {
      assert.strictEqual(database, prisma, 'cold pool lookup happens outside a reserved transaction connection')
      assert.equal(timeout, 15000)
      trace.push(`connect:${host.id}`)
      if (connect) return connect(host.id)
      return { id: host.id, withMaintenanceDatabase() { return this }, request: async () => [] }
    },
    discover: async (client: any) => discover ? discover(client.id) : [`2603:c020:802a:cc00::${client.id}`],
    reconcile: async () => { throw Error('empty host must not mutate a customer') }
  } as any
}
try {
  seed(1); seed(2)
  const blocked = deferred<string[]>()
  const deps = dependencies(async id => id === 1 ? blocked.promise : ['2603:c020:802a:cc00::2'])
  const slow = syncHostPublicIpv6(1, {}, deps)
  await until(() => trace.includes('host-row:1'))
  const fast = await syncHostPublicIpv6(2, {}, deps)
  assert.equal(fast.status, 'synced', 'an unrelated healthy host progresses while another host is slow')
  blocked.resolve(['2603:c020:802a:cc00::1']); await slow
  for (const id of [1, 2]) assert.ok(trace.indexOf(`connect:${id}`) < trace.indexOf(`host-row:${id}`))
  assert.ok(!trace.some(line => line.endsWith(':public-ipv6-sync')), 'no fleet-wide address lock spans remote I/O')

  hosts.clear(); seed(3); seed(4)
  const common = '2603:c020:802a:cc00::5'
  const results = await Promise.all([syncHostPublicIpv6(3, {}, dependencies(async () => [common])), syncHostPublicIpv6(4, {}, dependencies(async () => [common]))])
  assert.equal(results.filter(value => value.status === 'synced').length, 1)
  assert.equal(results.filter(value => value.error === 'IPV6_ALREADY_ASSIGNED').length, 1)
  assert.equal([...hosts.values()].filter(host => host.publicIpv6Sync.addresses.includes(common)).length, 1, 'conflicting address claims serialize through commit')

  hosts.clear(); seed(5)
  const connected = deferred<any>()
  const changed = syncHostPublicIpv6(5, {}, dependencies(undefined, async () => connected.promise))
  await until(() => trace.includes('connect:5'))
  hosts.get(5).serverFingerprint = 'replacement-pin'
  connected.resolve({ id: 5, withMaintenanceDatabase() { return this } })
  await assert.rejects(changed, /IPV6_MANAGEMENT_IDENTITY_CHANGED/)
  assert.deepEqual(hosts.get(5).publicIpv6Sync.addresses, [])

  hosts.clear(); seed(6)
  const waiting = syncHostPublicIpv6(6, {}, dependencies(undefined, () => new Promise(() => {})))
  await until(() => trace.includes('connect:6'))
  const stop = stopHostPublicIpv6Sync()
  await assert.rejects(waiting, /IPV6_SYNC_STOPPING/)
  await stop
  assert.ok(!trace.includes('host-row:6'), 'cancelled connection admission never enters a mutation transaction')

  hosts.clear(); for (let id = 10; id < 17; id++) seed(id)
  let active = 0, maximum = 0, completed = 0
  await scanHostPublicIpv6(dependencies(async id => {
    active++; maximum = Math.max(maximum, active); await delay(8); active--; completed++
    return [`2603:c020:802a:cc00::${id}`]
  }))
  assert.equal(completed, 7)
  assert.equal(maximum, 3, 'background scanning admits only three hosts at a time')
  assert.equal(locks.size, 0, 'every transaction releases its exact locks')
  console.log('PASS IPv6 orchestration: bounded three-host scan, no fleet-wide I/O lock, conflict serialization, connect-before-transaction, changed TLS rejection and stop cancellation; isolated models/transports only')
} finally {
  await stopHostPublicIpv6Sync()
  for (const restore of replacements.reverse()) restore()
  await closePrismaDatabase()
}
