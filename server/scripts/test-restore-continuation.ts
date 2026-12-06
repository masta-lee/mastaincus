import assert from 'node:assert/strict'
import { createHash, randomUUID } from 'node:crypto'
import { readFileSync } from 'node:fs'
import { createRequire } from 'node:module'
import { dirname, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { isDeepStrictEqual } from 'node:util'
import { setImmediate as settle } from 'node:timers/promises'
import { Prisma } from '@prisma/client'
import ts from 'typescript'

// Run the shipped worker, authorization, durable steps, identity/protocol
// validators, stop/rename/start helpers, activity and cancellation budget.
// The DB/transport/timers are explicitly in-memory fixtures: no Prisma client,
// shared DB, production host, real Incus disk or external service is opened.
const root = resolve(dirname(fileURLToPath(import.meta.url)), '../..')
const nativeRequire = createRequire(import.meta.url)
const source = (name: string) => readFileSync(resolve(root, name), 'utf8')
const clone = <T>(value: T): T => structuredClone(value)
const originalUuid = randomUUID(), restoredUuid = randomUUID()
const originalName = 'continuation-fixture', tempName = 'restore-' + randomUUID().replaceAll('-', '')
const operationPath = '/1.0/operations/' + randomUUID()
const originalDate = '2026-11-01T00:00:00.123000000Z', restoredDate = '2026-12-06T07:59:55.456000000Z'
const blueprint: any = { name: originalName, type: 'container', status: 'Stopped', status_code: 102, created_at: originalDate,
  profiles: [], config: { 'volatile.uuid': originalUuid, 'volatile.eth0.hwaddr': '00:16:3e:00:11:22',
    'limits.cpu': '2', 'limits.memory': '512MiB', 'security.privileged': 'false', 'security.nesting': 'true', 'boot.autostart': 'false' },
  devices: { root: { type: 'disk', path: '/', pool: 'original-disk', size: '20GiB' },
    eth0: { type: 'nic', network: 'incusbr0', 'ipv4.address': '10.99.0.2', 'ipv6.address': 'fd00:99::2', hwaddr: '00:16:3e:00:11:22' },
    proxy: { type: 'proxy', listen: 'tcp:192.0.2.1:22', connect: 'tcp:10.99.0.2:22', nat: 'true' } } }
const copy = () => ({ ...clone(blueprint), name: tempName, created_at: restoredDate,
  config: { ...blueprint.config, 'volatile.uuid': restoredUuid } })

function equal(actual: any, expected: any): boolean {
  if (expected === Prisma.DbNull || expected === Prisma.JsonNull) return actual === null
  return isDeepStrictEqual(actual, expected)
}
function matches(row: any, where: any): boolean {
  if (!where) return true
  for (const [key, expected] of Object.entries(where)) {
    if (expected === undefined) continue
    if (key === 'OR') { if (!(expected as any[]).some(child => matches(row, child))) return false; continue }
    if (key === 'AND') { if (!(Array.isArray(expected) ? expected : [expected]).every(child => matches(row, child))) return false; continue }
    const actual = row[key]
    if (expected && typeof expected === 'object' && !(expected instanceof Date)) {
      const condition = expected as any
      if ('equals' in condition && !equal(actual, condition.equals)) return false
      if ('in' in condition && !condition.in.some((value: any) => equal(actual, value))) return false
      if ('notIn' in condition && condition.notIn.some((value: any) => equal(actual, value))) return false
      if ('not' in condition && equal(actual, condition.not)) return false
      if ('gt' in condition && !(actual > condition.gt)) return false
      if ('lt' in condition && !(actual < condition.lt)) return false
      if ('lte' in condition && !(actual <= condition.lte)) return false
      if ('gte' in condition && !(actual >= condition.gte)) return false
    } else if (!equal(actual, expected)) return false
  }
  return true
}
class FixtureIncusApiError extends Error {
  readonly nativeResponse = true
  constructor(message: string, readonly statusCode: number, readonly path: string) { super(message) }
}
class FixtureIncusTransportError extends Error {
  readonly nativeResponse = false
  constructor(message: string, readonly statusCode: number, readonly path: string) { super(message) }
}
class Fixture {
  now = Date.parse('2026-12-06T08:00:00Z')
  held = false
  data: Record<string, any[]> = {
    user: [{ id: 7, status: 'active', role: 'user', deletionIntent: null, balance: 12345n },
      { id: 8, status: 'active', role: 'user', deletionIntent: null, balance: 9876n },
      { id: 9, status: 'active', role: 'admin', deletionIntent: null, balance: 4321n }],
    host: [{ id: 41, userId: 8, name: 'fixture-host', url: 'https://fixture.invalid:8443', certPath: 'fixture-cert', keyPath: 'fixture-key',
      serverCertificate: 'fixture-original-server-certificate', serverFingerprint: 'fixture-original-fingerprint', status: 'online',
      natPortsUsedCount: 1, instanceCount: 1, memoryAllocated: 512, diskAllocated: 1024, securityHardening: {} }],
    instance: [{ id: 101, userId: 7, hostId: 41, incusId: originalName, name: 'Fixture guest', createdAt: new Date('2026-11-01T00:00:00.123Z'),
      status: 'stopped', expiresAt: new Date('2027-01-01T00:00:00Z'), price: 777, renewalPrice: 888,
      deletionIntent: null, provisioningCleanupPending: false, deletionBillingPending: false,
      monthlyTrafficUsed: 123456n, ipv4: '10.99.0.2', ipv6: 'fd00:99::2', dedicatedIpv4: true,
      storagePoolName: 'stale-package-default', snapshottedSpecs: { cpu: 100, memory: 512, disk: 1024,
        paidReceipt: 'fixture-paid-receipt', customerIdentity: 'fixture-ssh-network',
        recoveryIdentity: { uuid: originalUuid, createdAt: originalDate, project: 'default' } } }],
    backup: [{ id: 301, instanceId: 101, name: 'Saved backup', incusName: 'saved', status: 'ready', createdAt: new Date('2026-11-02T00:00:00Z') },
      { id: 302, instanceId: 101, name: 'Second backup', incusName: 'second', status: 'ready', createdAt: new Date('2026-11-03T00:00:00Z') },
      { id: 399, instanceId: 202, name: 'Other backup', incusName: 'other', status: 'ready', createdAt: new Date('2026-11-04T00:00:00Z') }],
    snapshot: [{ id: 501, instanceId: 101, incusName: 'source-snapshot' }, { id: 599, instanceId: 202, incusName: 'other-snapshot' }],
    trafficSnapshot: [{ id: 601, instanceId: 101, rxRaw: 333n, txRaw: 444n }, { id: 699, instanceId: 202, rxRaw: 555n, txRaw: 666n }],
    tokenInvalidation: [], instanceTask: [], backupUploadTask: [], restoreTask: [], instanceTransfer: [],
    autoSnapshotOperation: [], proxySiteOperation: []
  }
  remote = new Map<string, any>([[originalName, clone(blueprint)]])
  operations = new Map<string, any>()
  operationGroups: any = { running: [], success: [] }
  calls: Array<{ method: string; path: string; timeout: number; billing?: number; scoped: boolean }> = []
  dbWrites: Array<{ model: string; data: any }> = []
  locks: Array<[number, number]> = []
  denyLocks = new Set<number>()
  timers = new Map<object, { kind: string; delay: number; tick: () => void }>()
  connections: any[] = []
  notifications = 0
  logs = 0
  exports = 0
  imports = 0
  collected = 0
  diagnosticWrites = 0
  transactionDepth = 0
  committedWrites: any[] = []
  persisted?: (row: any) => void | Promise<void>
  beforeRequest?: (method: string, path: string, body: any) => void | Promise<void>
  afterRequest?: (method: string, path: string, body: any) => void | Promise<void>
  afterImport?: () => void | Promise<void>
  lostReply?: 'stop' | 'import' | 'delete' | 'rename' | 'start'
  rejectCompletion = false
  hangingPath?: string
  hangingEntered?: () => void
  pendingIo = 0
  task: any
  private tail = Promise.resolve()

  constructor() {
    const instance = this.data.instance[0], host = this.data.host[0], backup = this.data.backup[0]
    const hostIdentity = createHash('sha256').update(JSON.stringify([host.id, host.userId, host.url, host.certPath, host.keyPath,
      host.serverCertificate, host.serverFingerprint])).digest('hex')
    this.task = { id: 901, instanceId: instance.id, backupId: backup.id, hostId: host.id, userId: 7, ownerId: 7,
      originalIncusId: originalName, originalInstanceName: instance.name, tempInstanceName: tempName, status: 'PROCESSING',
      actorSid: randomUUID(), actorIat: Math.floor(this.now / 1000) - 5, attemptId: randomUUID(),
      identityHash: createHash('sha256').update(JSON.stringify([instance.id, instance.userId, instance.hostId, instance.incusId,
        instance.createdAt.toISOString(), backup.id, backup.instanceId, backup.incusName, backup.createdAt.toISOString(), hostIdentity])).digest('hex'),
      startedAt: new Date(this.now - 30000), createdAt: new Date(this.now - 60000), finishedAt: null, progress: 'preparing', error: null, recoveryState: null }
    this.data.restoreTask = [this.task]
  }
  get current() { return this.data.restoreTask.find(row => row.id === this.task.id)! }
  touch(data: any, update: any) {
    for (const [key, value] of Object.entries(update)) {
      if (value === undefined) continue
      data[key] = value && typeof value === 'object' && 'increment' in value ? data[key] + (value as any).increment : clone(value)
    }
  }
  model(name: string): any {
    const fixture = this
    const rows = (args: any = {}) => {
      let found = fixture.data[name].filter(row => matches(row, args.where))
      const order = Array.isArray(args.orderBy) ? args.orderBy : args.orderBy ? [args.orderBy] : []
      found = found.sort((a, b) => {
        for (const entry of order) for (const [key, direction] of Object.entries(entry)) {
          if (a[key] < b[key]) return direction === 'desc' ? 1 : -1
          if (a[key] > b[key]) return direction === 'desc' ? -1 : 1
        }
        return 0
      })
      return args.take === undefined ? found : found.slice(0, args.take)
    }
    return {
      findFirst: async (args: any) => clone(rows(args)[0] ?? null),
      findUnique: async (args: any) => clone(rows(args)[0] ?? null),
      findUniqueOrThrow: async (args: any) => { const row = rows(args)[0]; assert.ok(row, `fixture row ${name}`); return clone(row) },
      findMany: async (args: any) => clone(rows(args)),
      count: async (args: any) => rows(args).length,
      groupBy: async (args: any) => [...new Set(rows(args).map(row => row.hostId))].map(hostId => ({ hostId })),
      updateMany: async (args: any) => {
        const found = rows(args)
        if (fixture.rejectCompletion && name === 'restoreTask' && args.data.status === 'COMPLETED') throw Error('fixture completion commit refused')
        fixture.dbWrites.push({ model: name, data: clone(args.data) })
        if (found.length && args.data.progress === 'manual_intervention') fixture.diagnosticWrites++
        for (const row of found) {
          fixture.touch(row, args.data)
          if (name === 'restoreTask' && (args.data.recoveryState || args.data.status === 'COMPLETED')) {
            if (fixture.transactionDepth) fixture.committedWrites.push(clone(row))
            else await fixture.persisted?.(clone(row))
          }
        }
        return { count: found.length }
      },
      deleteMany: async (args: any) => {
        const found = rows(args), ids = new Set(found.map(row => row.id))
        fixture.dbWrites.push({ model: name, data: { deleteIds: [...ids] } })
        fixture.data[name] = fixture.data[name].filter(row => !ids.has(row.id))
        return { count: found.length }
      }
    }
  }
  database(): any {
    const db: any = Object.fromEntries(Object.keys(this.data).map(name => [name, this.model(name)]))
    db.$executeRaw = async () => 0
    db.$queryRaw = async (query: any, ...values: any[]) => {
      const text = Array.isArray(query) ? query.join(' ') : query.text ?? query.sql ?? ''
      if (text.includes('pg_try_advisory_xact_lock')) {
        const args = query.values ?? values
        this.locks.push([args[0], args[1]])
        return [{ locked: !this.denyLocks.has(args[0]) }]
      }
      return []
    }
    db.$transaction = async (work: (tx: any) => Promise<any>) => {
      let release!: () => void
      const previous = this.tail
      this.tail = new Promise<void>(done => { release = done })
      await previous
      const before = clone(this.data)
      this.transactionDepth++
      this.committedWrites = []
      let result: any, writes: any[]
      try { result = await work(db); writes = this.committedWrites }
      catch (error) { this.data = before; throw error }
      finally { this.transactionDepth--; this.committedWrites = []; release() }
      // A crash/lost reply AFTER commit must not roll back durable intent.
      for (const row of writes!) await this.persisted?.(row)
      return result
    }
    return db
  }
  receipt(status = 'Success', code = 200) {
    return { id: operationPath.split('/').pop(), class: 'task', status, status_code: code,
      created_at: '2026-12-06T07:59:54Z', updated_at: '2026-12-06T07:59:56Z', resources: { instances: ['/1.0/instances/' + tempName] }, metadata: {} }
  }
  mutationCount(action: string) {
    return this.calls.filter(call => action === 'import' ? call.method === 'POST' && call.path === '/1.0/instances'
      : action === 'delete' ? call.method === 'DELETE'
      : action === 'rename' ? call.method === 'POST' && call.path !== '/1.0/instances'
      : call.method === 'PUT' && (call as any).action === action).length
  }
  checkpoint() {
    return clone({ users: this.data.user, host: this.data.host, instance: this.data.instance,
      backups: this.data.backup, snapshots: this.data.snapshot, traffic: this.data.trafficSnapshot })
  }
}

function harness(fixture: Fixture) {
  const cache = new Map<string, any>()
  const db = fixture.database()
  class Clock extends Date {
    constructor(value?: any) { super(value ?? fixture.now) }
    static now() { return fixture.now }
  }
  const registerTimer = (kind: string) => (tick: () => void, delay: number) => {
    const id = { unref() {} }
    fixture.timers.set(id, { kind, tick, delay }); return id
  }
  const clearTimer = (id: object) => { fixture.timers.delete(id) }
  class Agent {
    closed = false
    async destroy() { this.closed = true }
    async close() { this.closed = true }
  }
  class Client {
    agent: Agent | null = null
    options: any
    maintenanceDb?: any
    billingId?: number
    constructor(options: any) { this.options = clone(options); fixture.connections.push(this) }
    createTransport() { return new Agent() }
    async connect(timeout = 120000) { this.agent = this.createTransport(); return this.request('GET', '/1.0', null, timeout) }
    async close() { await this.agent?.close(); this.agent = null }
    async beginMaintenanceAccess(_method: string) { return () => {} }
    withMaintenanceDatabase(tx: any) { const scoped = Object.create(this); scoped.maintenanceDb = tx; scoped.close = async () => {}; return scoped }
    withBillingInstance(id: number) { const scoped = Object.create(this); scoped.billingId = id; return scoped }
    async restorePaidBootPolicy() { assert.equal(this.billingId, 101, 'start must carry the current paid instance capability') }
    async request(method: string, path: string, body: any = null, timeout = 120000, signal?: AbortSignal, conditions?: any): Promise<any> {
      await fixture.beforeRequest?.(method, path, body)
      await conditions?.onDispatch?.()
      signal?.throwIfAborted()
      const call = { method, path, timeout, billing: this.billingId, scoped: Boolean(this.maintenanceDb), action: body?.action }
      fixture.calls.push(call)
      assert.ok(timeout > 0 && timeout <= 600000, 'all request timeouts are bounded')
      if (path === fixture.hangingPath) {
        fixture.pendingIo++
        fixture.hangingEntered?.()
        try {
          return await new Promise((_resolve, reject) => {
            assert.ok(signal, 'hanging owned I/O must have the actual budget abort signal')
            const cancel = () => { signal!.removeEventListener('abort', cancel); reject(signal!.reason) }
            signal!.addEventListener('abort', cancel, { once: true })
          })
        } finally { fixture.pendingIo-- }
      }
      let response: any
      if (path === '/1.0') response = {}
      else if (path === '/1.0/operations?recursion=1') response = clone(fixture.operationGroups)
      else if (fixture.operations.has(path)) response = clone(fixture.operations.get(path))
      else if (path.startsWith('/1.0/operations/')) throw new FixtureIncusApiError('fixture operation expired', 404, path)
      else {
        const match = /^\/1\.0\/instances\/([^/?]+)(\/state)?$/.exec(path)
        assert.ok(match, 'only the exact original, temporary, operation and state paths are reachable')
        const name = decodeURIComponent(match[1]), remote = fixture.remote.get(name)
        if (!remote) throw new FixtureIncusApiError('fixture exact absence', 404, path)
        if (method === 'GET') response = clone(match[2] ? { status: remote.status } : remote)
        else {
          if (this.maintenanceDb) assert.ok(fixture.transactionDepth > 0, 'mutations retain the original transaction fences')
          if (method === 'DELETE') {
            assert.equal(name, originalName, 'never delete a temporary or unrelated guest')
            assert.equal(remote.config['volatile.uuid'], originalUuid, 'DELETE protects the original UUID')
            fixture.remote.delete(name)
            if (fixture.lostReply === 'delete') { fixture.lostReply = undefined; throw Error('fixture lost DELETE reply') }
          } else if (method === 'POST') {
            assert.equal(name, tempName); assert.equal(body.name, originalName)
            assert.equal(remote.config['volatile.uuid'], restoredUuid, 'rename protects the recorded restored UUID')
            assert.equal(fixture.remote.has(originalName), false)
            fixture.remote.delete(name); remote.name = originalName; fixture.remote.set(originalName, remote)
            if (fixture.lostReply === 'rename') { fixture.lostReply = undefined; throw Error('fixture lost rename reply') }
          } else {
            assert.equal(method, 'PUT'); assert.ok(match[2]); assert.equal(name, originalName)
            assert.equal(remote.config['volatile.uuid'], body.action === 'stop' ? originalUuid : restoredUuid)
            if (body.action === 'start') assert.equal(this.billingId, 101)
            remote.status = body.action === 'start' ? 'Running' : 'Stopped'
            if (fixture.lostReply === body.action) { fixture.lostReply = undefined; throw Error('fixture lost state reply') }
          }
          response = {}
        }
      }
      await fixture.afterRequest?.(method, path, body)
      return response
    }
  }
  const isolatedModules: Record<string, any> = {
    'server/src/db/prisma.ts': { prisma: db },
    'server/src/services/platform-backup-core.ts': { recoveryHeld: () => fixture.held },
    'server/src/lib/incus/incus-client.ts': { IncusClient: Client, IncusApiError: FixtureIncusApiError, IncusTransportError: FixtureIncusTransportError },
    'server/src/db/snapshot-operation-guards.ts': { hasPendingSnapshotOperation: async (instanceId: number, tx: any) =>
      Boolean(await tx.autoSnapshotOperation.findFirst({ where: { instanceId, state: { in: ['pending', 'applying', 'retry', 'blocked'] } } })) },
    'server/src/lib/notifier.ts': { sendNotification: async () => { fixture.notifications++ } },
    'server/src/db/logs.ts': { createLog: async () => { fixture.logs++ } },
    'server/src/services/instance-traffic-collector.ts': { collectTrafficForInstanceWithClient: async () => {
      fixture.collected++; return { success: true, currentUsage: fixture.data.instance[0].monthlyTrafficUsed }
    } },
    'server/src/lib/incus/incus-backups.ts': { getBackupExportStream: async (_client: any, original: string, backup: string, options: any) => {
      assert.equal(original, originalName); assert.equal(backup, 'saved'); options.signal.throwIfAborted(); fixture.exports++
      return { stream: new ReadableStream({ start(controller) { controller.enqueue(new Uint8Array([1, 2, 3])); controller.close() } }) }
    } }
  }
  function load(name: string): any {
    if (isolatedModules[name]) return isolatedModules[name]
    if (cache.has(name)) return cache.get(name).exports
    let text = source(name)
    if (name === 'server/src/lib/incus/incus-instances.ts') {
      const file = ts.createSourceFile(name, text, ts.ScriptTarget.Latest, true)
      const fn = file.statements.find(node => ts.isFunctionDeclaration(node) && node.name?.text === 'startInstance')
      assert.ok(fn, 'load the actual shipped start function, not a reimplementation')
      text = "import { readCustomerIsolation } from './customer-isolation.js'\n" + fn.getText(file)
    }
    const javascript = ts.transpileModule(text, { compilerOptions: { module: ts.ModuleKind.CommonJS, target: ts.ScriptTarget.ES2022 } }).outputText
    const module = { exports: {} as any }; cache.set(name, module)
    const requireFixture = (specifier: string) => {
      if (!specifier.startsWith('.')) {
        assert.ok(['node:crypto', 'node:stream', 'stream', '@prisma/client', 'undici'].includes(specifier), `unexpected external import ${specifier}`)
        return nativeRequire(specifier)
      }
      const path = resolve(root, dirname(name), specifier).slice(root.length + 1).replaceAll('\\', '/').replace(/\.js$/, '.ts')
      const allowed = ['server/src/db/restore-task-authorization.ts', 'server/src/db/user-write-authorization.ts', 'server/src/db/restore-task-steps.ts',
        'server/src/db/advisory-locks.ts', 'server/src/db/proxy-site-operation-guards.ts', 'server/src/lib/transfer-host-identity.ts', 'server/src/lib/instance-expiry.ts',
        'server/src/lib/incus/restore-identity.ts', 'server/src/lib/incus/customer-isolation.ts', 'server/src/lib/incus/incus-restore.ts', 'server/src/lib/incus/incus-utils.ts',
        'server/src/lib/incus/incus-instances.ts', 'server/src/lib/incus/budget-client.ts', 'server/src/lib/operation-budget.ts',
        'server/src/workers/db-failure-backoff.ts', 'server/src/workers/worker-activity.ts']
      assert.ok(isolatedModules[path] || allowed.includes(path), `fixture refuses unexpected application import ${path}`)
      return load(path)
    }
    new Function('require', 'module', 'exports', 'Date', 'setTimeout', 'clearTimeout', 'setInterval', 'clearInterval', 'console', javascript)(
      requireFixture, module, module.exports, Clock, registerTimer('timeout'), clearTimer, registerTimer('interval'), clearTimer,
      { log() {}, warn() {}, error() {} })
    if (name === 'server/src/lib/incus/incus-restore.ts') {
      // Only the binary transport is adapted. The actual stop/rename helpers and
      // native receipt/identity checks above remain the shipped implementations.
      module.exports.restoreFromStream = async (params: any) => {
        const release = await params.client.beginMaintenanceAccess('POST')
        try {
          params.signal.throwIfAborted()
          for await (const _bytes of params.backupStream) { /* consume the source completely */ }
          assert.equal(params.targetName, tempName); assert.equal(params.poolName, 'original-disk')
          assert.equal(fixture.remote.has(tempName), false, 'never repeat import into an occupied name')
          fixture.calls.push({ method: 'POST', path: '/1.0/instances', timeout: params.timeoutMs, scoped: false })
          fixture.imports++
          fixture.remote.set(tempName, copy()); fixture.operations.set(operationPath, fixture.receipt())
          await fixture.afterImport?.()
          if (fixture.lostReply === 'import') { fixture.lostReply = undefined; throw Error('fixture lost import reply') }
          await params.onOperation(operationPath)
          params.signal.throwIfAborted()
          await load('server/src/lib/incus/customer-isolation.ts').readCustomerIsolation(params.client, tempName)
        } finally { params.backupStream.destroy(); release() }
      }
    }
    return module.exports
  }
  const worker = load('server/src/workers/restoreTaskWorker.ts')
  const identities = load('server/src/lib/incus/restore-identity.ts')
  const steps = load('server/src/db/restore-task-steps.ts')
  const state = (stage: string): any => {
    const hash = identities.restoreConfigurationHash(blueprint)
    const value: any = { version: 1, stage, intentHash: steps.restoreIntentHash(fixture.current), original: { uuid: originalUuid, type: 'container', pool: 'original-disk', configurationHash: hash, createdAt: originalDate },
      backups: [{ id: 301, incusName: 'saved' }, { id: 302, incusName: 'second' }], snapshots: [{ id: 501, incusName: 'source-snapshot' }] }
    if (stage !== 'stopping') value.operation = operationPath
    if (['replacing', 'renaming', 'starting'].includes(stage)) value.restored = { ...value.original, uuid: restoredUuid, createdAt: restoredDate }
    return value
  }
  const seed = (stage: string) => {
    fixture.current.recoveryState = state(stage); fixture.current.progress = 'manual_intervention'
    if (stage === 'importing' || stage === 'replacing') fixture.remote.set(tempName, copy())
    if (stage === 'renaming') { fixture.remote.delete(originalName); fixture.remote.set(tempName, copy()) }
    if (stage === 'starting') { fixture.remote.delete(tempName); const imported = copy(); imported.name = originalName; fixture.remote.set(originalName, imported) }
    fixture.operations.set(operationPath, fixture.receipt())
  }
  return { worker, identities, steps, state, seed }
}
function originalBinding(fixture: Fixture) {
  const task = fixture.current
  return clone(Object.fromEntries(['attemptId', 'startedAt', 'identityHash', 'actorSid', 'actorIat', 'ownerId', 'userId', 'hostId',
    'instanceId', 'backupId', 'originalIncusId', 'originalInstanceName', 'tempInstanceName'].map(key => [key, task[key]])))
}
function noCustomerChanges(fixture: Fixture, before: ReturnType<Fixture['checkpoint']>, completed = false) {
  assert.deepEqual(fixture.data.user, before.users, 'zero balances/account/financial changes')
  assert.deepEqual(fixture.data.host, before.host, 'zero host capacity/network/inventory changes')
  const instance = clone(fixture.data.instance[0]), old = clone(before.instance[0])
  for (const key of ['name', 'storagePoolName', 'restoredFrom']) { delete instance[key]; delete old[key] }
  if (completed) delete instance.snapshottedSpecs.recoveryIdentity
  if (completed) delete old.snapshottedSpecs.recoveryIdentity
  assert.deepEqual(instance, old, 'paid terms, prices, traffic usage, ownership, SSH/network and other specs remain identical')
  assert.equal(fixture.calls.some(call => /\/networks|\/files|\/exec|\/snapshots/.test(call.path)), false, 'zero network/guest file/exec/snapshot mutations')
  assert.deepEqual(fixture.data.backup.find(row => row.id === 399), before.backups.find(row => row.id === 399))
  assert.deepEqual(fixture.data.snapshot.filter(row => row.instanceId === 202), before.snapshots.filter(row => row.instanceId === 202))
  assert.deepEqual(fixture.data.trafficSnapshot.filter(row => row.instanceId === 202), before.traffic.filter(row => row.instanceId === 202))
  if (!completed) {
    assert.deepEqual(fixture.data.backup, before.backups, 'old backup records survive every incomplete attempt')
    assert.deepEqual(fixture.data.snapshot, before.snapshots, 'old snapshot records survive every incomplete attempt')
    assert.deepEqual(fixture.data.trafficSnapshot, before.traffic, 'traffic baseline is not reset before atomic completion')
  }
}
async function completed(fixture: Fixture, before: ReturnType<Fixture['checkpoint']>, binding: any, worker: any) {
  assert.equal(fixture.current.status, 'COMPLETED', fixture.current.error ?? 'completion expected')
  assert.deepEqual(originalBinding(fixture), binding, 'continuation retains the original attempt, timestamps, session and target binding')
  assert.equal(fixture.remote.size, 1)
  assert.equal(fixture.remote.get(originalName).config['volatile.uuid'], restoredUuid)
  assert.equal(fixture.remote.get(originalName).status, 'Running')
  const identity = fixture.data.instance[0].snapshottedSpecs.recoveryIdentity
  assert.deepEqual(identity, { uuid: restoredUuid, createdAt: restoredDate, project: 'default' })
  assert.equal(fixture.data.backup.filter(row => row.instanceId === 101).every(row => row.status === 'deleted'), true)
  assert.equal(fixture.data.snapshot.some(row => row.instanceId === 101), false)
  assert.equal(fixture.data.trafficSnapshot.some(row => row.instanceId === 101), false)
  noCustomerChanges(fixture, before, true)
  const calls = fixture.calls.length
  await worker.reconcileRestoreTask(901); await worker.executeRestoreTask(901)
  assert.equal(fixture.calls.length, calls, 'completed attempts are not re-imported, re-started or re-finalized')
  await worker.stopRestoreWorker()
  assert.equal(fixture.timers.size, 0, 'no budget or background timer survives completion/shutdown')
}
async function manual(fixture: Fixture, before: ReturnType<Fixture['checkpoint']>, binding: any, worker: any, code?: string) {
  assert.equal(fixture.current.status, 'PROCESSING')
  assert.equal(fixture.current.finishedAt, null)
  assert.equal(fixture.current.progress, 'manual_intervention')
  assert.match(fixture.current.error, /宿主 #41.*恢复阶段/)
  if (code) assert.match(fixture.current.error, new RegExp(code))
  assert.ok(fixture.current.error.length < 1200, 'bounded sanitized actionable diagnostics')
  assert.deepEqual(originalBinding(fixture), binding)
  noCustomerChanges(fixture, before)
  await worker.stopRestoreWorker()
  assert.equal(fixture.timers.size, 0)
}
let cases = 0

// Restart from each genuine persisted stage; stopping alone may still perform
// its first import, importing requires the native operation-target receipt.
for (const stage of ['stopping', 'importing', 'replacing', 'renaming', 'starting']) {
  const fixture = new Fixture(), h = harness(fixture); h.seed(stage)
  const before = fixture.checkpoint(), binding = originalBinding(fixture)
  await h.worker.cleanupStaleTasks(); await h.worker.reconcileRestoreTask(901)
  await completed(fixture, before, binding, h.worker)
  assert.equal(fixture.imports, stage === 'stopping' ? 1 : 0, 'only the original stopping intent may perform a first import')
  assert.equal(fixture.collected, 0, 'a stopped source is never recollected or recharged on continuation')
  cases++
}

// Existing version-1 JSON has no new consistency checksum or target extension.
// Its genuine original source columns/receipts still reconcile without a schema
// migration; the admitted original attempt acquires only additive metadata.
for (const stage of ['stopping', 'importing', 'replacing', 'renaming', 'starting']) {
  const fixture = new Fixture(), h = harness(fixture); h.seed(stage)
  delete fixture.current.recoveryState.intentHash
  const before = fixture.checkpoint(), binding = originalBinding(fixture)
  await h.worker.reconcileRestoreTask(901)
  assert.equal(fixture.current.recoveryState.version, 1)
  assert.equal(fixture.current.recoveryState.intentHash, h.steps.restoreIntentHash(fixture.current))
  await completed(fixture, before, binding, h.worker)
  cases++
}

// A saved consistency checksum cannot be used with a replacement source actor,
// session, attempt/timestamp or target, even if that actor currently has access.
for (const field of ['attemptId', 'startedAt', 'identityHash', 'actorSid', 'actorIat', 'userId', 'ownerId', 'hostId', 'backupId', 'originalInstanceName', 'tempInstanceName']) {
  const fixture = new Fixture(), h = harness(fixture); h.seed('replacing')
  const changed: Record<string, any> = { attemptId: randomUUID(), startedAt: new Date(fixture.now), identityHash: 'a'.repeat(64),
    actorSid: randomUUID(), actorIat: fixture.current.actorIat + 1, userId: 8, ownerId: 8, hostId: 42, backupId: 302,
    originalInstanceName: 'changed-original-name', tempInstanceName: 'restore-' + randomUUID().replaceAll('-', '') }
  fixture.current[field] = changed[field]
  const before = fixture.checkpoint(), binding = originalBinding(fixture), receipt = clone(fixture.current.recoveryState)
  await h.worker.reconcileRestoreTask(901)
  assert.equal(fixture.calls.length, 0, field + ': cannot reinterpret the original persisted source')
  assert.deepEqual(fixture.current.recoveryState, receipt)
  assert.match(fixture.current.error, /RESTORE_INTENT_UNVERIFIED/)
  assert.equal(fixture.current.status, 'PROCESSING'); assert.equal(fixture.current.finishedAt, null)
  assert.deepEqual(originalBinding(fixture), binding)
  noCustomerChanges(fixture, before)
  const count = fixture.diagnosticWrites
  fixture.now += 600000; await h.worker.reconcileRestoreTask(901)
  assert.equal(fixture.diagnosticWrites, count, 'changed intent diagnosis is bounded')
  await h.worker.stopRestoreWorker()
  cases++
}

// Execute the actual original workflow, crash just AFTER each durable commit,
// then run a fresh module context against exactly the same attempt/receipts.
for (const stage of ['stopping', 'import-operation', 'replacing', 'renaming', 'starting']) {
  const fixture = new Fixture(), h = harness(fixture)
  const before = fixture.checkpoint(), binding = originalBinding(fixture)
  let crashed = false
  fixture.persisted = row => {
    if (crashed) return
    const state = row.recoveryState
    if (stage === 'import-operation' ? state?.stage === 'importing' && state.operation : state?.stage === stage) {
      crashed = true; throw Error('fixture crash after durable commit')
    }
  }
  await h.worker.executeRestoreTask(901)
  assert.equal(crashed, true, stage)
  assert.equal(fixture.current.status, 'PROCESSING')
  fixture.persisted = undefined; fixture.now += 600000
  const restarted = harness(fixture)
  await restarted.worker.cleanupStaleTasks(); await restarted.worker.reconcileRestoreTask(901)
  await completed(fixture, before, binding, restarted.worker)
  assert.equal(fixture.imports, 1, 'a crash never sends a second import')
  cases++
}

// Commit of importing, before any response is recorded, is deliberately an
// ambiguous window. It must not be turned into a repeat POST to release gates.
{
  const fixture = new Fixture(), h = harness(fixture), before = fixture.checkpoint(), binding = originalBinding(fixture)
  fixture.persisted = row => { if (row.recoveryState?.stage === 'importing' && !row.recoveryState.operation) throw Error('fixture crash before import receipt') }
  await h.worker.executeRestoreTask(901)
  fixture.persisted = undefined; fixture.now += 600000
  const restarted = harness(fixture)
  await restarted.worker.reconcileRestoreTask(901)
  assert.equal(fixture.imports, 0)
  assert.equal(fixture.mutationCount('delete'), 0)
  await manual(fixture, before, binding, restarted.worker, 'RESTORE_IMPORT_RECEIPT_MISSING')
  cases++
}

for (const action of ['stop', 'delete', 'rename', 'start'] as const) {
  const fixture = new Fixture(), h = harness(fixture)
  if (action === 'stop') fixture.remote.get(originalName).status = 'Running'
  const before = fixture.checkpoint(), binding = originalBinding(fixture)
  fixture.lostReply = action
  await h.worker.executeRestoreTask(901)
  assert.equal(fixture.current.status, 'PROCESSING', action)
  const originalWrites = fixture.mutationCount(action)
  fixture.now += 600000
  const restarted = harness(fixture)
  await restarted.worker.reconcileRestoreTask(901)
  await completed(fixture, before, binding, restarted.worker)
  assert.equal(fixture.mutationCount(action), originalWrites, 'exact identity/absence converges lost reply without repeating ' + action)
  assert.equal(fixture.imports, 1)
  cases++
}
{
  const fixture = new Fixture(), h = harness(fixture), before = fixture.checkpoint(), binding = originalBinding(fixture)
  fixture.lostReply = 'import'
  await h.worker.executeRestoreTask(901)
  assert.ok(fixture.remote.has(tempName))
  fixture.now += 600000
  const restarted = harness(fixture); await restarted.worker.reconcileRestoreTask(901)
  assert.equal(fixture.imports, 1); assert.equal(fixture.mutationCount('delete'), 0)
  await manual(fixture, before, binding, restarted.worker, 'RESTORE_IMPORT_RECEIPT_MISSING')
  cases++
}

// Native proof variations: id/class, exact resources, terminal status/code and
// timestamps are all load-bearing. Nothing is adopted by name/config alone.
const badProofs: Array<[string, (receipt: any) => any]> = [
  ['wrong operation id', receipt => ({ ...receipt, id: randomUUID() })],
  ['wrong operation class', receipt => ({ ...receipt, class: 'websocket' })],
  ['missing target association', receipt => ({ ...receipt, resources: {} })],
  ['wrong instance resource', receipt => ({ ...receipt, resources: { instances: ['/1.0/instances/unrelated-fixture'] } })],
  ['multiple resource targets', receipt => ({ ...receipt, resources: { instances: ['/1.0/instances/' + tempName, '/1.0/instances/unrelated-fixture'] } })],
  ['absolute resource URL', receipt => ({ ...receipt, resources: { instances: ['https://fixture.invalid/1.0/instances/' + tempName] } })],
  ['wrong status code', receipt => ({ ...receipt, status_code: 103 })],
  ['success plus error', receipt => ({ ...receipt, err: 'fixture failure' })],
  ['missing creation time', receipt => ({ ...receipt, created_at: undefined })],
  ['non-native timestamp', receipt => ({ ...receipt, created_at: '42' })],
  ['backwards receipt time', receipt => ({ ...receipt, updated_at: '2026-01-01T00:00:00Z' })],
  ['failed operation', receipt => ({ ...receipt, status: 'Failure', status_code: 400 })],
  ['cancelled operation', receipt => ({ ...receipt, status: 'Cancelled', status_code: 401 })]
]
for (const [label, mutate] of badProofs) {
  const fixture = new Fixture(), h = harness(fixture); h.seed('importing')
  fixture.operations.set(operationPath, mutate(fixture.receipt()))
  const before = fixture.checkpoint(), binding = originalBinding(fixture)
  await h.worker.reconcileRestoreTask(901)
  assert.equal(fixture.calls.some(call => call.method !== 'GET'), false, label)
  assert.equal(fixture.current.recoveryState.restored, undefined, 'unrecorded copy UUID must not be fabricated')
  assert.ok(fixture.current.recoveryState.continuation.exhausted)
  const count = fixture.calls.length
  fixture.now += 600000; await h.worker.cleanupStaleTasks(); await h.worker.reconcileRestoreTask(901)
  assert.equal(fixture.calls.length, count, 'malformed/failed receipt is not repeatedly polled')
  await manual(fixture, before, binding, h.worker, 'RESTORE_IMPORT_')
  cases++
}

for (const stage of ['replacing', 'renaming', 'starting']) for (const fault of ['wrong-uuid', 'changed-configuration', 'changed-created-at']) {
  const fixture = new Fixture(), h = harness(fixture); h.seed(stage)
  const current = fixture.remote.get(stage === 'starting' ? originalName : tempName)
  if (fault === 'wrong-uuid') current.config['volatile.uuid'] = randomUUID()
  if (fault === 'changed-configuration') current.devices.eth0['ipv6.address'] = 'fd00:99::bad'
  if (fault === 'changed-created-at') current.created_at = '2026-12-06T07:59:57Z'
  const remote = clone([...fixture.remote]), before = fixture.checkpoint(), binding = originalBinding(fixture)
  await h.worker.reconcileRestoreTask(901)
  assert.equal(fixture.calls.some(call => call.method !== 'GET'), false)
  assert.deepEqual([...fixture.remote], remote, 'identical name or changed copy is never deleted, renamed or started')
  await manual(fixture, before, binding, h.worker, 'RESTORE_IDENTITY_UNVERIFIED')
  cases++
}
{
  const fixture = new Fixture(), h = harness(fixture); h.seed('replacing')
  fixture.remote.get(originalName).config['volatile.uuid'] = randomUUID()
  const remote = clone([...fixture.remote]), before = fixture.checkpoint(), binding = originalBinding(fixture)
  await h.worker.reconcileRestoreTask(901)
  assert.equal(fixture.mutationCount('delete'), 0); assert.deepEqual([...fixture.remote], remote)
  await manual(fixture, before, binding, h.worker, 'RESTORE_IDENTITY_UNVERIFIED')
  cases++
}
for (const stage of ['importing', 'replacing', 'renaming', 'starting']) {
  const fixture = new Fixture(), h = harness(fixture); h.seed(stage); fixture.remote.clear()
  const before = fixture.checkpoint(), binding = originalBinding(fixture)
  await h.worker.reconcileRestoreTask(901)
  assert.equal(fixture.calls.some(call => call.method !== 'GET'), false)
  await manual(fixture, before, binding, h.worker, 'RESTORE_BOTH_COPIES_ABSENT')
  cases++
}
for (const fault of ['both names present', 'unrelated original occupied']) {
  const fixture = new Fixture(), h = harness(fixture); h.seed('renaming')
  const unrelated = clone(blueprint); unrelated.config['volatile.uuid'] = randomUUID(); fixture.remote.set(originalName, unrelated)
  if (fault === 'unrelated original occupied') fixture.remote.delete(tempName)
  const remote = clone([...fixture.remote]), before = fixture.checkpoint(), binding = originalBinding(fixture)
  await h.worker.reconcileRestoreTask(901)
  assert.equal(fixture.calls.some(call => call.method !== 'GET'), false)
  assert.deepEqual([...fixture.remote], remote, 'no deletion of any unrelated occupied copy')
  await manual(fixture, before, binding, h.worker)
  cases++
}

// A plain error/HTTP 404 at another path cannot prove native instance absence.
for (const fault of ['not-found-text', 'wrong-404-path', 'foreign-404-object', 'forbidden', 'transport-html-404', 'transport-json-404']) {
  const fixture = new Fixture(), h = harness(fixture); h.seed('replacing'); fixture.remote.delete(originalName)
  fixture.beforeRequest = (_method, path) => {
    if (path !== '/1.0/instances/' + originalName) return
    if (fault === 'not-found-text') throw Error('fixture not found')
    if (fault === 'wrong-404-path') throw new FixtureIncusApiError('fixture profile absent', 404, '/1.0/profiles/missing')
    if (fault === 'foreign-404-object') throw { statusCode: 404, path }
    if (fault.startsWith('transport-')) throw new FixtureIncusTransportError('fixture non-native response', 404, path)
    throw new FixtureIncusApiError('fixture forbidden', 403, path)
  }
  const before = fixture.checkpoint(), binding = originalBinding(fixture)
  await h.worker.reconcileRestoreTask(901)
  assert.equal(fixture.calls.some(call => call.method !== 'GET'), false)
  assert.ok(fixture.remote.has(tempName))
  await manual(fixture, before, binding, h.worker)
  cases++
}

const invalidStates: Array<[string, (fixture: Fixture) => void]> = [
  ['missing original state', f => { f.current.recoveryState = null }],
  ['unknown state version', f => { f.current.recoveryState.version = 2 }],
  ['unknown stage', f => { f.current.recoveryState.stage = 'restoring' }],
  ['malformed original uuid', f => { f.current.recoveryState.original.uuid = '-'.repeat(36) }],
  ['missing manifest', f => { delete f.current.recoveryState.backups }],
  ['duplicate manifest', f => { f.current.recoveryState.backups.push(clone(f.current.recoveryState.backups[0])) }],
  ['selected backup unbound', f => { f.current.recoveryState.backups = [{ id: 302, incusName: 'second' }] }],
  ['missing restored uuid', f => { delete f.current.recoveryState.restored.uuid }],
  ['same original and restored uuid', f => { f.current.recoveryState.restored.uuid = originalUuid }],
  ['unsafe operation URL', f => { f.current.recoveryState.operation = 'https://fixture.invalid/1.0/operations/' + randomUUID() }],
  ['wrong saved operation target', f => { f.current.recoveryState.operationTarget = '/1.0/instances/unrelated-fixture' }],
  ['invalid retry count', f => { f.current.recoveryState.continuation = { attempts: -1 } }],
  ['unbounded future backoff', f => { f.current.recoveryState.continuation = { attempts: 1, nextAttemptAt: '2099-01-01T00:00:00Z' } }]
]
for (const [label, mutate] of invalidStates) {
  const fixture = new Fixture(), h = harness(fixture); h.seed('replacing'); mutate(fixture)
  const before = fixture.checkpoint(), binding = originalBinding(fixture), evidence = clone(fixture.current.recoveryState)
  await h.worker.reconcileRestoreTask(901)
  assert.equal(fixture.calls.length, 0, label)
  assert.deepEqual(fixture.current.recoveryState, evidence, 'invalid original proof is never repaired by inventing evidence')
  const diagnoses = fixture.diagnosticWrites
  fixture.now += 600000; await h.worker.cleanupStaleTasks(); await h.worker.reconcileRestoreTask(901)
  assert.equal(fixture.diagnosticWrites, diagnoses, 'unverifiable legacy proof is diagnosed once')
  await manual(fixture, before, binding, h.worker)
  cases++
}

for (const fault of ['actor-revoked', 'all-sessions-revoked', 'actor-banned', 'owner-changed', 'host-pin-changed', 'backup-changed', 'manifest-changed', 'paid-expired']) {
  const fixture = new Fixture(), h = harness(fixture); h.seed('replacing')
  if (fault === 'actor-revoked' || fault === 'all-sessions-revoked') fixture.data.tokenInvalidation.push({ userId: 7,
    sessionId: fault === 'actor-revoked' ? fixture.current.actorSid : '__USER_LEVEL__', invalidatedAt: fixture.current.actorIat })
  if (fault === 'actor-banned') fixture.data.user[0].status = 'banned'
  if (fault === 'owner-changed') fixture.data.instance[0].userId = 8
  if (fault === 'host-pin-changed') fixture.data.host[0].serverFingerprint = 'fixture-different-pin'
  if (fault === 'backup-changed') fixture.data.backup[0].incusName = 'changed-backup'
  if (fault === 'manifest-changed') fixture.data.snapshot.push({ id: 502, instanceId: 101, incusName: 'later-snapshot' })
  if (fault === 'paid-expired') fixture.data.instance[0].expiresAt = new Date(fixture.now - 1)
  const before = fixture.checkpoint(), binding = originalBinding(fixture)
  await h.worker.reconcileRestoreTask(901)
  assert.equal(fixture.calls.length, 0, fault + ': authority is rechecked before connecting')
  assert.equal(fixture.connections.length, 0)
  assert.equal(fixture.current.recoveryState.continuation.exhausted, true)
  await manual(fixture, before, binding, h.worker, fault === 'paid-expired' ? 'RESTORE_BOOT_BLOCKED' : 'RESTORE_AUTHORITY_CHANGED')
  cases++
}
// Revocation DURING an already accepted import cannot erase its genuine receipt
// or authorize a replacement. Evidence persistence itself grants no mutation.
{
  const fixture = new Fixture(), h = harness(fixture), before = fixture.checkpoint(), binding = originalBinding(fixture)
  fixture.afterImport = () => { fixture.data.tokenInvalidation.push({ userId: 7, sessionId: fixture.current.actorSid, invalidatedAt: fixture.current.actorIat }) }
  await h.worker.executeRestoreTask(901)
  assert.equal(fixture.current.recoveryState.operation, operationPath)
  assert.equal(fixture.current.recoveryState.operationTarget, '/1.0/instances/' + tempName)
  assert.equal(fixture.mutationCount('delete'), 0)
  fixture.now += 600000; const restarted = harness(fixture); await restarted.worker.reconcileRestoreTask(901)
  await manual(fixture, before, binding, restarted.worker, 'RESTORE_AUTHORITY_CHANGED')
  cases++
}

for (const fault of ['pending-instance-task', 'pending-upload', 'pending-restore', 'pending-snapshot', 'pending-proxy', 'pending-transfer', 'processing-other-host-task', 'host-lock', 'instance-lock']) {
  const fixture = new Fixture(), h = harness(fixture); h.seed('replacing')
  if (fault === 'pending-instance-task' || fault === 'processing-other-host-task') fixture.data.instanceTask.push({ id: 2,
    instanceId: fault === 'pending-instance-task' ? 101 : 202, hostId: 41, status: fault === 'pending-instance-task' ? 'PENDING' : 'PROCESSING' })
  if (fault === 'pending-upload') fixture.data.backupUploadTask.push({ id: 2, instanceId: 101, hostId: 41, status: 'PENDING' })
  if (fault === 'pending-restore') fixture.data.restoreTask.push({ ...clone(fixture.current), id: 902, status: 'PENDING' })
  if (fault === 'pending-snapshot') fixture.data.autoSnapshotOperation.push({ id: 2, instanceId: 101, state: 'pending' })
  if (fault === 'pending-proxy') fixture.data.proxySiteOperation.push({ id: 2, instanceId: 101, state: 'retry' })
  if (fault === 'pending-transfer') fixture.data.instanceTransfer.push({ id: 2, instanceId: 101, status: 'pending' })
  if (fault === 'host-lock') fixture.denyLocks.add(4101)
  if (fault === 'instance-lock') fixture.denyLocks.add(4106)
  const before = fixture.checkpoint(), binding = originalBinding(fixture)
  await h.worker.reconcileRestoreTask(901)
  assert.equal(fixture.calls.length, 0, fault + ': own task exclusion must not exclude other fences')
  assert.equal(fixture.current.recoveryState.continuation.attempts, 1)
  assert.equal(fixture.current.recoveryState.continuation.exhausted, false)
  const diagnoses = fixture.diagnosticWrites
  await h.worker.reconcileRestoreTask(901)
  assert.equal(fixture.diagnosticWrites, diagnoses, 'backoff is enforced before another admission')
  await manual(fixture, before, binding, h.worker, 'RESTORE_WORKFLOW_BUSY')
  cases++
}
// A queued restore for another instance on the same host remains queued until
// the original PROCESSING attempt completes; it is never adopted or cancelled.
{
  const fixture = new Fixture(), h = harness(fixture); h.seed('replacing')
  const pending = { ...clone(fixture.current), id: 902, instanceId: 202, status: 'PENDING', attemptId: null, recoveryState: null }
  fixture.data.restoreTask.push(pending)
  assert.equal(await h.worker.claimNextTask(41), null)
  const before = fixture.checkpoint(), binding = originalBinding(fixture)
  await h.worker.reconcileRestoreTask(901)
  assert.deepEqual(fixture.data.restoreTask.find(row => row.id === 902), pending)
  await completed(fixture, before, binding, h.worker)
  cases++
}

// Native pending operations and polls have a durable finite admission budget.
for (const pending of ['import', 'same-guest-operation', 'unidentified-operation']) {
  const fixture = new Fixture(), h = harness(fixture); h.seed(pending === 'import' ? 'importing' : 'starting')
  if (pending === 'import') fixture.operations.set(operationPath, fixture.receipt('Running', 103))
  else fixture.operationGroups = { running: [{ ...fixture.receipt('Running', 103), id: randomUUID(),
    resources: pending === 'same-guest-operation' ? { instances: ['/1.0/instances/' + originalName] } : {} }] }
  const before = fixture.checkpoint(), binding = originalBinding(fixture)
  for (let attempt = 1; attempt <= h.steps.RESTORE_CONTINUATION_LIMIT; attempt++) {
    await h.worker.reconcileRestoreTask(901)
    assert.equal(fixture.current.recoveryState.continuation.attempts, attempt)
    const count = fixture.calls.length
    await h.worker.reconcileRestoreTask(901)
    assert.equal(fixture.calls.length, count, 'no polling within durable backoff')
    fixture.now += 600000
  }
  assert.equal(fixture.current.recoveryState.continuation.exhausted, true)
  assert.equal(fixture.calls.some(call => call.method !== 'GET'), false)
  const count = fixture.calls.length
  const restarted = harness(fixture); await restarted.worker.cleanupStaleTasks()
  await restarted.worker.reconcileRestoreTask(901); await restarted.worker.reconcileRestoreTask(901)
  assert.equal(fixture.calls.length, count, 'restart cannot replenish the original finite budget')
  await manual(fixture, before, binding, restarted.worker)
  cases++
}

for (const malformed of ['absolute-resource', 'project-qualified-resource', 'invalid-resource', 'non-integer-status']) {
  const fixture = new Fixture(), h = harness(fixture); h.seed('starting')
  const paths: Record<string, string> = { 'absolute-resource': 'https://fixture.invalid/1.0/instances/' + originalName,
    'project-qualified-resource': '/1.0/instances/' + originalName + '?project=default', 'invalid-resource': 'not-an-instance-resource' }
  fixture.operationGroups = { running: [{ ...fixture.receipt('Running', 103), id: randomUUID(),
    status_code: malformed === 'non-integer-status' ? Number.NaN : 103,
    resources: { instances: [paths[malformed] ?? '/1.0/instances/' + originalName] } }] }
  const before = fixture.checkpoint(), binding = originalBinding(fixture)
  await h.worker.reconcileRestoreTask(901)
  assert.equal(fixture.calls.some(call => call.method !== 'GET'), false)
  assert.equal(fixture.current.recoveryState.continuation.exhausted, true, 'malformed operation inventory is not permission to repeat a write')
  await manual(fixture, before, binding, h.worker, 'RESTORE_IDENTITY_UNVERIFIED')
  cases++
}

// Completion is one transaction: failed final CAS/commit retains every old
// association and baseline, then converges the same already-running UUID.
{
  const fixture = new Fixture(), h = harness(fixture); h.seed('starting')
  const before = fixture.checkpoint(), binding = originalBinding(fixture)
  fixture.rejectCompletion = true
  await h.worker.reconcileRestoreTask(901)
  noCustomerChanges(fixture, before)
  assert.equal(fixture.current.status, 'PROCESSING')
  const starts = fixture.mutationCount('start')
  fixture.rejectCompletion = false; fixture.now += 600000
  const restarted = harness(fixture); await restarted.worker.reconcileRestoreTask(901)
  await completed(fixture, before, binding, restarted.worker)
  assert.equal(fixture.mutationCount('start'), starts, 'rollback of DB completion never repeats an already successful start')
  cases++
}
{
  const fixture = new Fixture(), h = harness(fixture); h.seed('starting')
  const before = fixture.checkpoint(), binding = originalBinding(fixture)
  fixture.persisted = row => { if (row.status === 'COMPLETED') throw Error('fixture lost DB commit reply') }
  await h.worker.reconcileRestoreTask(901)
  assert.equal(fixture.current.status, 'COMPLETED')
  fixture.persisted = undefined
  const restarted = harness(fixture)
  await completed(fixture, before, binding, restarted.worker)
  assert.equal(fixture.dbWrites.filter(write => write.model === 'trafficSnapshot').length, 1)
  cases++
}

// Concurrent reconciliation is single-flight before the first DB await, and
// shutdown cancels and physically drains owned I/O, not merely a detached wait.
{
  const fixture = new Fixture(), h = harness(fixture); h.seed('starting')
  fixture.hangingPath = '/1.0'
  const entered = new Promise<void>(done => { fixture.hangingEntered = done })
  const before = fixture.checkpoint(), binding = originalBinding(fixture)
  const first = h.worker.reconcileRestoreTask(901)
  await entered
  await Promise.all([h.worker.reconcileRestoreTask(901), h.worker.reconcileRestoreTask(901), h.worker.executeRestoreTask(901)])
  assert.equal(fixture.calls.length, 1); assert.equal(fixture.current.recoveryState.continuation.attempts, 1)
  const started = performance.now()
  await h.worker.stopRestoreWorker(); await first
  assert.ok(performance.now() - started < 1000, 'stop aborts/drains owned continuation I/O promptly')
  assert.equal(fixture.pendingIo, 0)
  const count = fixture.calls.length
  await h.worker.reconcileRestoreTask(901); await h.worker.executeRestoreTask(901)
  assert.equal(await h.worker.claimNextTask(41), null)
  assert.equal(fixture.calls.length, count, 'all public entry points refuse new I/O after stop')
  await manual(fixture, before, binding, h.worker, 'RESTORE_PAUSED')
  cases++
}
{
  const fixture = new Fixture(), h = harness(fixture); h.seed('starting')
  fixture.hangingPath = '/1.0'
  const entered = new Promise<void>(done => { fixture.hangingEntered = done })
  const before = fixture.checkpoint(), binding = originalBinding(fixture)
  const execution = h.worker.reconcileRestoreTask(901); await entered
  const deadlines = [...fixture.timers.values()].filter(timer => timer.kind === 'timeout')
  assert.equal(deadlines.length, 1); assert.equal(deadlines[0].delay, 90000)
  deadlines[0].tick(); await execution
  assert.equal(fixture.pendingIo, 0); assert.equal(fixture.calls.length, 1)
  await manual(fixture, before, binding, h.worker, 'RESTORE_OUTCOME_UNCONFIRMED')
  cases++
}
for (const gate of ['held-at-entry', 'held-before-final-dispatch', 'stop-before-final-dispatch']) {
  const fixture = new Fixture(), h = harness(fixture); h.seed('starting')
  const before = fixture.checkpoint(), binding = originalBinding(fixture)
  if (gate === 'held-at-entry') fixture.held = true
  else fixture.beforeRequest = async (method, path) => {
    if (method !== 'PUT' || !path.endsWith('/state')) return
    if (gate === 'held-before-final-dispatch') fixture.held = true
    else void h.worker.stopRestoreWorker()
  }
  await h.worker.reconcileRestoreTask(901)
  assert.equal(fixture.mutationCount('start'), 0, 'hold/stop is checked after preceding asynchronous gates at actual dispatch')
  assert.equal(fixture.calls.some(call => call.method !== 'GET'), false)
  if (gate === 'held-at-entry') {
    assert.equal(fixture.calls.length, 0); assert.equal(fixture.connections.length, 0)
    fixture.held = false; await h.worker.stopRestoreWorker()
  } else await manual(fixture, before, binding, h.worker, 'RESTORE_PAUSED')
  cases++
}
// Worker polling discovers PROCESSING even without any PENDING host groups,
// and a recovery hold cancels an already admitted owned request on that tick.
{
  const fixture = new Fixture(), h = harness(fixture); h.seed('starting')
  fixture.hangingPath = '/1.0'
  const entered = new Promise<void>(done => { fixture.hangingEntered = done })
  h.worker.startRestoreWorker(); h.worker.startRestoreWorker()
  const polls = [...fixture.timers.values()].filter(timer => timer.kind === 'interval')
  assert.equal(polls.length, 2, 'only the original queue/timeout intervals exist')
  polls.find(timer => timer.delay === 5000)!.tick(); await entered
  assert.equal(fixture.calls.length, 1); fixture.held = true
  polls.find(timer => timer.delay === 5000)!.tick(); await settle(); await h.worker.stopRestoreWorker()
  assert.equal(fixture.pendingIo, 0); assert.equal(fixture.calls.length, 1)
  for (const timer of polls) timer.tick()
  await settle()
  assert.equal(fixture.calls.length, 1, 'late timer callbacks cannot reconnect after shutdown')
  assert.equal(fixture.timers.size, 0)
  cases++
}
// Permanently rejected, future-backoff and exhausted rows on other hosts must
// not consume the two remote slots or starve a later eligible PROCESSING row.
for (const earlier of ['legacy-rejected', 'future-backoff', 'exhausted']) {
  const fixture = new Fixture(), h = harness(fixture); h.seed('starting')
  const oldTasks: any[] = []
  for (let index = 0; index < 2; index++) {
    const old = { ...clone(fixture.current), id: 899 + index, hostId: 60 + index, instanceId: 202, backupId: 399 }
    if (earlier === 'legacy-rejected') {
      old.recoveryState = null; old.error = 'RESTORE_STATE_UNVERIFIED: fixture retained original manual evidence'
    } else {
      old.recoveryState.backups = [{ id: 399, incusName: 'other' }]; old.recoveryState.snapshots = []
      old.recoveryState.intentHash = h.steps.restoreIntentHash(old)
      old.recoveryState.continuation = earlier === 'exhausted' ? { attempts: 6, exhausted: true, reasonCode: 'RESTORE_IMPORT_PENDING' }
        : { attempts: 1, nextAttemptAt: new Date(fixture.now + 60000).toISOString() }
    }
    oldTasks.push(clone(old)); fixture.data.restoreTask.push(old)
  }
  fixture.hangingPath = '/1.0'
  h.worker.startRestoreWorker()
  const poll = [...fixture.timers.values()].find(timer => timer.kind === 'interval' && timer.delay === 5000)!
  poll.tick(); await settle()
  assert.equal(fixture.calls.length, 1, earlier + ': skip non-admitted rows before reserving continuation slots')
  assert.equal(fixture.current.recoveryState.continuation.attempts, 1)
  for (const old of oldTasks) assert.deepEqual(fixture.data.restoreTask.find(row => row.id === old.id), old)
  await h.worker.stopRestoreWorker()
  assert.equal(fixture.pendingIo, 0); assert.equal(fixture.timers.size, 0)
  cases++
}
{
  const fixture = new Fixture(), h = harness(fixture); h.seed('starting')
  fixture.current.progress = 'starting'
  fixture.current.recoveryState.continuation = { attempts: 6, nextAttemptAt: new Date(fixture.now + 5000).toISOString() }
  const before = fixture.checkpoint(), binding = originalBinding(fixture)
  await h.worker.cleanupStaleTasks(); await h.worker.reconcileRestoreTask(901)
  assert.equal(fixture.calls.length, 0, 'a crash after the sixth admission cannot replenish its remote budget')
  const diagnoses = fixture.diagnosticWrites
  await h.worker.cleanupStaleTasks(); await h.worker.reconcileRestoreTask(901)
  assert.equal(fixture.diagnosticWrites, diagnoses)
  await manual(fixture, before, binding, h.worker, 'RESTORE_RETRY_EXHAUSTED')
  cases++
}

// The final completion read protects configuration drift after the earlier
// running/UUID check, before any old DB association or baseline is removed.
{
  const fixture = new Fixture(), h = harness(fixture); h.seed('starting')
  let runningReads = 0
  fixture.afterRequest = (method, path) => {
    if (method === 'GET' && path === '/1.0/instances/' + originalName && fixture.remote.get(originalName)?.status === 'Running') {
      if (++runningReads === 3) fixture.remote.get(originalName).config['limits.cpu'] = '3'
    }
  }
  const before = fixture.checkpoint(), binding = originalBinding(fixture)
  await h.worker.reconcileRestoreTask(901)
  await manual(fixture, before, binding, h.worker, 'RESTORE_IDENTITY_UNVERIFIED')
  assert.equal(fixture.mutationCount('start'), 1)
  cases++
}
{
  const fixture = new Fixture(), h = harness(fixture); h.seed('replacing')
  let sourceReads = 0
  fixture.afterRequest = (method, path) => {
    if (method === 'GET' && path === '/1.0/instances/' + originalName && ++sourceReads === 1) {
      fixture.remote.get(originalName).config['volatile.uuid'] = randomUUID()
    }
  }
  const before = fixture.checkpoint(), binding = originalBinding(fixture)
  await h.worker.reconcileRestoreTask(901)
  assert.equal(fixture.mutationCount('delete'), 0, 'replacement rechecks the original UUID directly before destructive work')
  await manual(fixture, before, binding, h.worker, 'RESTORE_IDENTITY_UNVERIFIED')
  cases++
}
// Three distinct hosts cannot create more than two admitted physical
// continuations. The third retains its original attempt with zero admission.
{
  const fixture = new Fixture(), h = harness(fixture); h.seed('starting')
  for (let index = 1; index <= 2; index++) {
    const host = { ...clone(fixture.data.host[0]), id: 41 + index }
    const instance = { ...clone(fixture.data.instance[0]), id: 101 + index, hostId: host.id }
    const backup = { ...clone(fixture.data.backup[0]), id: 302 + index, instanceId: instance.id }
    fixture.data.host.push(host); fixture.data.instance.push(instance); fixture.data.backup.push(backup)
    const hostIdentity = createHash('sha256').update(JSON.stringify([host.id, host.userId, host.url, host.certPath, host.keyPath,
      host.serverCertificate, host.serverFingerprint])).digest('hex')
    const task = { ...clone(fixture.current), id: 901 + index, hostId: host.id, instanceId: instance.id, backupId: backup.id, attemptId: randomUUID(),
      identityHash: createHash('sha256').update(JSON.stringify([instance.id, instance.userId, instance.hostId, instance.incusId,
        instance.createdAt.toISOString(), backup.id, backup.instanceId, backup.incusName, backup.createdAt.toISOString(), hostIdentity])).digest('hex') }
    task.recoveryState.backups = [{ id: backup.id, incusName: backup.incusName }]; task.recoveryState.snapshots = []
    task.recoveryState.intentHash = h.steps.restoreIntentHash(task)
    fixture.data.restoreTask.push(task)
  }
  fixture.hangingPath = '/1.0'
  let entered = 0, ready!: () => void
  const twoEntered = new Promise<void>(done => { ready = done })
  fixture.hangingEntered = () => { if (++entered === 2) ready() }
  const work = [901, 902, 903].map(id => h.worker.reconcileRestoreTask(id))
  await twoEntered
  assert.equal(fixture.pendingIo, 2); assert.equal(fixture.calls.length, 2)
  assert.equal(fixture.data.restoreTask.find(row => row.id === 903).recoveryState.continuation, undefined)
  await h.worker.stopRestoreWorker(); await Promise.all(work)
  assert.equal(fixture.pendingIo, 0); assert.equal(fixture.timers.size, 0)
  assert.equal(fixture.calls.length, 2)
  cases++
}
// The original (non-reconciliation) entry also refuses late dispatch. Already
// accepted transport work remains in activity until physical completion/deadline.
{
  const fixture = new Fixture(), h = harness(fixture)
  fixture.hangingPath = '/1.0'
  const entered = new Promise<void>(done => { fixture.hangingEntered = done })
  const before = fixture.checkpoint(), binding = originalBinding(fixture)
  const execution = h.worker.executeRestoreTask(901); await entered
  let stopped = false
  const draining = h.worker.stopRestoreWorker().then(() => { stopped = true })
  await settle(); assert.equal(stopped, false)
  await h.worker.executeRestoreTask(901); assert.equal(await h.worker.claimNextTask(41), null)
  assert.equal(fixture.calls.length, 1)
  const deadline = [...fixture.timers.values()].find(timer => timer.kind === 'timeout')!
  assert.equal(deadline.delay, 600000); deadline.tick()
  await execution; await draining
  assert.equal(fixture.pendingIo, 0); assert.equal(fixture.calls.length, 1); assert.equal(fixture.timers.size, 0)
  assert.equal(fixture.current.status, 'FAILED', 'a read-only pre-intent preparation failure can terminate safely')
  assert.deepEqual(originalBinding(fixture), binding)
  noCustomerChanges(fixture, before)
  cases++
}
console.log(`PASS ${cases} restore continuation behavior scenarios: durable original stages/receipts, crashes and lost replies, strict native proof/404, UUID/config/authority/workflow gates, atomic associations/traffic/current identity, finite restart budget/backoff, duplicate reconcile and bounded stop/hold; zero real DB/host/financial/network actions. Native Incus disk/SIGKILL and deployed customer connectivity remain separate evidence.`)
