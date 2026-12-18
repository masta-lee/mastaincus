// Execute the actual integrity libraries with in-memory filesystem/Prisma/PG
// boundaries. No database, socket, customer data or on-disk baseline is used.
// This proves pagination/verification behavior, not a native PG capacity limit.
import assert from 'node:assert/strict'
import * as crypto from 'node:crypto'
import * as path from 'node:path'
import { readFile } from 'node:fs/promises'
import { Prisma } from '@prisma/client'
import ts from 'typescript'
import * as batches from '../src/lib/integrity-batches.js'

const financialSource = await readFile(new URL('../src/lib/financial-integrity.ts', import.meta.url), 'utf8')
const authenticationSource = await readFile(new URL('../src/lib/authentication-integrity.ts', import.meta.url), 'utf8')
const size = batches.INTEGRITY_BATCH_SIZE, secret = 'isolated-o08-batching-guard-key'
const schemas = new Map(Prisma.dmmf.datamodel.models.map(model => [model.name[0].toLowerCase() + model.name.slice(1), model]))
const enumValues = new Map(Prisma.dmmf.datamodel.enums.map(value => [value.name, value.values[0].name]))
type Row = Record<string, any>
type Data = { tables: Record<string, Row[]>; financePresent?: boolean; authenticationPresent?: boolean }
const compiled = (source: string) => ts.transpileModule(source, { compilerOptions: { target: ts.ScriptTarget.ES2022, module: ts.ModuleKind.CommonJS } }).outputText
const financeJs = compiled(financialSource), authJs = compiled(authenticationSource)
function copy<T>(value: T): T {
  if (value instanceof Date) return new Date(value.getTime()) as T
  if (Prisma.Decimal.isDecimal(value)) return new Prisma.Decimal(value) as T
  if (Array.isArray(value)) return value.map(copy) as T
  if (value && typeof value === 'object') return Object.fromEntries(Object.entries(value).map(([key, child]) => [key, copy(child)])) as T
  return value
}
function canonical(value: any): any {
  if (value instanceof Date) return value.toISOString()
  if (Prisma.Decimal.isDecimal(value) || typeof value === 'bigint') return value.toString()
  if (Array.isArray(value)) return value.map(canonical)
  if (value && typeof value === 'object') return Object.fromEntries(Object.keys(value).sort().map(key => [key, canonical(value[key])]))
  return value
}
const fingerprint = (value: any) => crypto.createHash('sha256').update(JSON.stringify(canonical(value))).digest('hex')
const financeBaseline = () => crypto.createHmac('sha256', secret).update('payincus/financial-integrity/v1\nbaseline\nv1\n').update('{"version":1}').digest('hex')
const authBaseline = () => crypto.createHmac('sha256', secret).update('payincus/authentication-integrity/baseline/v1').digest('hex')
const marker = () => JSON.stringify({ version: 1, signature: financeBaseline(), authenticationSignature: authBaseline() })
const compare = (left: any, right: any) => left < right ? -1 : left > right ? 1 : 0
function compareKeys(left: Row, right: Row, keys: string[]) {
  for (const key of keys) { const result = compare(left[key], right[key]); if (result) return result }
  return 0
}
function matchesWhere(row: Row, where?: Row): boolean {
  return !where || Object.entries(where).every(([key, value]) => {
    if (key === 'OR') return value.some((item: Row) => matchesWhere(row, item))
    if (key === 'AND') return value.every((item: Row) => matchesWhere(row, item))
    if (value && typeof value === 'object') {
      if ('gt' in value) return compare(row[key], value.gt) > 0
      if ('in' in value) return value.in.includes(row[key])
      if ('not' in value) return row[key] !== value.not
    }
    return row[key] === value
  })
}
function projection(row: Row, names: string[], sql = false) {
  return Object.fromEntries(names.map(name => [name, sql && (Prisma.Decimal.isDecimal(row[name]) || typeof row[name] === 'bigint') ? row[name].toString() : copy(row[name])]))
}

let financeDefinitions: any, authDefinitions: any
function harness(input: Data, options: { marker?: string | null; afterPage?: (model: string, live: Data) => void } = {}) {
  let live = copy(input), transactionData: Data | undefined, dirty = false, file = options.marker === null ? undefined : options.marker ?? marker()
  const stats = { queries: 0, pages: 0, sealReads: 0, identities: 0, ledgerPages: 0, writes: 0, commits: 0, rollbacks: 0, locks: 0, maxRows: 0, maxKeys: 0, fileWrites: 0, releases: 0, poolEnds: 0 }
  const transactionOptions: any[] = [], pageCounts = new Map<string, number>()
  const rows = (model: string) => (transactionData || live).tables[model] || []
  const returned = (result: Row[]) => { stats.maxRows = Math.max(stats.maxRows, result.length); return copy(result) }
  const bound = (count: number) => { stats.maxKeys = Math.max(stats.maxKeys, count); assert.ok(count <= size, 'integrity query key set must stay bounded') }
  const active = () => assert.ok(transactionData, 'every integrity page/lookup uses the same active snapshot')
  const fs = {
    readFile: async () => { if (file === undefined) throw Error('fixture marker missing'); return file },
    mkdir: async () => {}, lstat: async () => ({ isDirectory: () => true, isSymbolicLink: () => false, uid: 0, gid: 0 }),
    open: async () => ({ writeFile: async (value: string) => { file = value; stats.fileWrites++ }, sync: async () => {}, chmod: async () => {}, close: async () => {} }),
    rename: async () => {}, unlink: async () => {}
  }
  const scalarNames = (sql: string) => [...sql.matchAll(/AS "([^"]+)"/g)].map(match => match[1])
  const dbField = (model: string, column: string) => {
    column = column.replaceAll('"', '').replace(/^l\./, '')
    if (column === 'record_id') return 'recordId'
    return schemas.get(model)?.fields.find(field => (field.dbName || field.name) === column)?.name || column
  }
  const page = (model: string, sql: string, values: any[]) => {
    const keys = sql.slice(sql.indexOf(' ORDER BY ') + 10, sql.indexOf(' LIMIT ')).split(',').map(column => dbField(model, column.trim()))
    const cursor = sql.match(/\(([\w".,]+)\)\s*>\s*\((\$\d+(?:,\$\d+)*)\)/)
    const after = cursor ? Object.fromEntries(cursor[1].split(',').map((column, index) => [dbField(model, column), values[Number(cursor[2].split(',')[index].slice(1)) - 1]])) : undefined
    const limit = sql.match(/LIMIT \$(\d+)/)!
    assert.equal(values[Number(limit[1]) - 1], size)
    stats.pages++
    return rows(model).filter(row => !after || compareKeys(row, after, keys) > 0).sort((left, right) => compareKeys(left, right, keys)).slice(0, size)
  }
  // These fixture hashes stand in for PG's jsonb_build_array(... )::text output.
  // Both old string_agg and new streaming paths must use that exact SQL term.
  const ledgerRows = (sql: string, values: any[]) => {
    assert.ok(sql.includes(financeDefinitions.ledgerSqlFacts), 'v1 PG ledger encoding must not change')
    assert.ok(sql.includes("encode(sha256(convert_to("))
    let userIds: number[], after: Row | undefined, limit: number
    if (sql.includes('l.user_id=ANY($1::int[])')) userIds = values[0]
    else {
      const list = sql.match(/l\.user_id IN \(([^)]+)\)/)!
      userIds = [...list[1].matchAll(/\$(\d+)/g)].map(match => values[Number(match[1]) - 1])
    }
    bound(userIds.length)
    const cursor = sql.match(/\(l\.user_id,l\.id\)\s*>\s*\((\$\d+),(\$\d+)\)/)
    if (cursor) after = { userId: values[Number(cursor[1].slice(1)) - 1], id: values[Number(cursor[2].slice(1)) - 1] }
    limit = values[Number(sql.match(/LIMIT \$(\d+)/)![1]) - 1]
    assert.equal(limit, size); assert.ok(sql.includes('ORDER BY l.user_id,l.id'))
    stats.ledgerPages++
    return returned(rows('balanceLog').filter(row => userIds.includes(row.userId) && (!after || compareKeys(row, after, ['userId', 'id']) > 0))
      .sort((left, right) => compareKeys(left, right, ['userId', 'id'])).slice(0, limit).map(row => ({
        userId: row.userId, id: row.id, signature: rows('financialIntegritySeal').find(seal => seal.kind === 'ledger' && seal.recordId === String(row.id))?.signature || null, hash: ledgerHash(row)
      })))
  }
  const sqlQuery = async (statement: string, values: any[] = []) => {
    const sql = statement.replace(/\s+/g, ' ').trim(); stats.queries++
    if (sql.startsWith('BEGIN')) { assert.equal(transactionData, undefined); transactionData = copy(live); dirty = false; transactionOptions.push(sql); return { rows: [] } }
    if (sql === 'ROLLBACK') { active(); transactionData = undefined; stats.rollbacks++; return { rows: [] } }
    active()
    if (sql.includes('to_regclass')) return { rows: [{ present: sql.includes('authentication') ? live.authenticationPresent !== false : live.financePresent !== false }] }
    if (sql.includes('pg_advisory_xact_lock')) { stats.locks++; return { rows: [{ value: true }] } }
    if (sql.includes('FROM balance_logs l LEFT JOIN')) return { rows: ledgerRows(sql, values) }
    const table = sql.match(/\bFROM "?([a-z_]+)"?(?:\s|$)/)![1]
    const model = [...schemas].find(([, schema]) => schema.dbName === table)![0]
    if (sql.startsWith('SELECT 1 ')) return { rows: rows(model).length ? [{ value: 1 }] : [] }
    if (sql.includes("='baseline' AND record_id='v1'")) return { rows: returned(rows(model).filter(row => (row.kind || row.model) === 'baseline' && row.recordId === 'v1').map(row => ({ signature: row.signature }))) }
    if (sql.includes('record_id=ANY($2::text[])')) {
      bound(values[1].length); stats.sealReads++
      return { rows: returned(rows(model).filter(row => (row.kind || row.model) === values[0] && values[1].includes(row.recordId)).map(row => ({ recordId: row.recordId, signature: row.signature }))) }
    }
    if (sql.includes(' LIMIT $')) return { rows: returned(page(model, sql, values).map(row => projection(row, scalarNames(sql).length > 1 ? scalarNames(sql) : model === 'financialIntegritySeal' ? ['kind', 'recordId', 'signature'] : model === 'authenticationIntegritySeal' ? ['model', 'recordId', 'signature'] : scalarNames(sql), true))) }
    // Reverse original-row lookup: exact native keys, with all values bound.
    stats.identities++
    const identities = sql.split(' WHERE ')[1].split(' OR ').map(condition => Object.fromEntries([...condition.matchAll(/"([^"]+)"=\$(\d+)/g)].map(match => [dbField(model, match[1]), values[Number(match[2]) - 1]])))
    bound(identities.length)
    return { rows: returned(rows(model).filter(row => identities.some(identity => matchesWhere(row, identity))).map(row => projection(row, scalarNames(sql), true))) }
  }
  const client = { query: sqlQuery, release: () => { stats.releases++ } }
  const rawSql = (query: any, values: any[]) => Array.isArray(query) ? Prisma.sql(query as any, ...values) : query
  const tx: any = {
    $queryRaw: async (query: any, ...values: any[]) => { const sql = rawSql(query, values); return (await sqlQuery(sql.text, sql.values)).rows },
    $executeRaw: async (query: any) => {
      active(); stats.queries++; stats.writes++; dirty = true
      assert.ok(query.text.includes('INSERT INTO token_invalidations(user_id,session_id,invalidated_at)'))
      assert.ok(query.text.includes('ON CONFLICT(user_id,session_id) DO UPDATE SET invalidated_at=EXCLUDED.invalidated_at'))
      bound(query.values.length / 2)
      transactionData!.tables.tokenInvalidation ||= []
      for (let index = 0; index < query.values.length; index += 2) {
        const userId = query.values[index], invalidatedAt = query.values[index + 1], original = rows('tokenInvalidation').find(row => row.userId === userId && row.sessionId === '__USER_LEVEL__')
        if (original) original.invalidatedAt = invalidatedAt
        else rows('tokenInvalidation').push({ id: Math.max(0, ...rows('tokenInvalidation').map(row => row.id)) + 1, userId, sessionId: '__USER_LEVEL__', invalidatedAt, createdAt: new Date('2026-01-01T00:00:00Z') })
      }
      return query.values.length / 2
    }
  }
  for (const model of schemas.keys()) tx[model] = {
    findMany: async (args: any) => {
      active(); stats.queries++
      if (args.take !== undefined) {
        assert.equal(args.take, size); assert.equal(args.skip, undefined); assert.equal(args.cursor, undefined); stats.pages++
      } else if (args.where?.recordId?.in) { bound(args.where.recordId.in.length); stats.sealReads++ }
      else { assert.ok(args.where?.OR && args.where.OR.every((identity: Row) => Object.values(identity).every(value => typeof value !== 'object'))); bound(args.where.OR.length); stats.identities++ }
      const keys = args.orderBy?.map((entry: Row) => Object.keys(entry)[0]) || []
      let result = rows(model).filter(row => matchesWhere(row, args.where)).sort((left, right) => compareKeys(left, right, keys))
      if (args.take) result = result.slice(0, args.take)
      assert.ok(args.select && Object.values(args.select).every(value => value === true))
      const selected = returned(result.map(row => projection(row, Object.keys(args.select))))
      if (args.take && !model.endsWith('IntegritySeal')) {
        const count = (pageCounts.get(model) || 0) + 1; pageCounts.set(model, count)
        if (count === 1) options.afterPage?.(model, live)
      }
      return selected
    },
    findUnique: async (args: any) => {
      active(); stats.queries++
      const identity = Object.values(args.where)[0] as Row
      assert.equal(identity.kind || identity.model, 'baseline', 'startup must not query seals or original rows per record')
      return copy(rows(model).find(row => matchesWhere(row, identity)) || null)
    },
    count: async () => { stats.queries++; return rows(model).length },
    createMany: async (args: any) => { active(); bound(args.data.length); stats.queries++; stats.writes++; dirty = true; transactionData!.tables[model] ||= []; rows(model).push(...copy(args.data)); return { count: args.data.length } },
    create: async (args: any) => { active(); stats.queries++; stats.writes++; dirty = true; transactionData!.tables[model] ||= []; rows(model).push(copy(args.data)); return copy(args.data) },
    upsert: async (args: any) => {
      active(); stats.queries++; stats.writes++; dirty = true
      const identity = Object.values(args.where)[0] as Row, original = rows(model).find(row => matchesWhere(row, identity))
      if (original) Object.assign(original, copy(args.update))
      else { transactionData!.tables[model] ||= []; rows(model).push(copy(args.create)) }
      return copy(original || args.create)
    },
    deleteMany: async () => { active(); stats.queries++; stats.writes++; dirty = true; const count = rows(model).length; transactionData!.tables[model] = []; return { count } }
  }
  const raw = { ...tx, $transaction: async (action: (value: any) => Promise<any>, settings: any) => {
    assert.equal(transactionData, undefined); transactionData = copy(live); dirty = false; transactionOptions.push(settings)
    try { const result = await action(tx); if (dirty) live = transactionData!; transactionData = undefined; stats.commits++; return result }
    catch (error) { transactionData = undefined; stats.rollbacks++; throw error }
  } }
  class Pool {
    constructor(settings: any) { assert.equal(settings.max, 1); assert.equal(new URL(settings.connectionString).port, '1') }
    async connect() { return client }
    async end() { stats.poolEnds++ }
  }
  const environment = { env: { NODE_ENV: 'test', ENCRYPTION_KEY: secret, FINANCIAL_INTEGRITY_STATE_DIR: '/memory-only-fixture/payincus-o08', DATABASE_URL: 'postgresql://fixture:fixture@127.0.0.1:1/o08_never_connect' }, platform: 'win32' }
  let finance: any, authentication: any
  const imports = (name: string) => {
    if (name === 'node:crypto') return crypto
    if (name === '@prisma/client') return { Prisma }
    if (name === 'node:fs') return { existsSync: () => file !== undefined }
    if (name === 'node:fs/promises') return fs
    if (name === 'node:path') return path
    if (name === 'pg') return { Pool }
    if (name === './integrity-batches.js') return batches
    if (name === './host-credential-integrity.js') return {
      // These v1 snapshots contain no Host records. Host encryption/seal
      // migration has its own actual PG guard, including required-host checks.
      hostCredentialIntegrityEnabled: () => false,
      hostCredentialBaselineSignature: (key: string) => crypto.createHmac('sha256',key).update('payincus/host-credentials/baseline/v1').digest('hex'),
      verifyHostCredentialDatabaseSeals: async (_client: unknown, _key: string, required: boolean) => { assert.equal(required,false) },
      rewriteHostInstallTokenWhere: (where: unknown) => where,
      projectHostCredentials: (row: unknown) => row,
      verifyHostCredentials: () => { throw Error('unexpected Host in v1 batching fixture') },
      hostCredentialSignature: () => { throw Error('unexpected Host in v1 batching fixture') },
      protectRestoredHostCredentials: () => { throw Error('unexpected restore in v1 batching fixture') },
      protectHostCredentialWrite: (data: unknown) => data,
      HOST_CREDENTIAL_FIELDS: []
    }
    if (name === './financial-integrity.js') return finance
    if (name === './authentication-integrity.js') return authentication
    throw Error('unexpected isolated integrity import')
  }
  finance = new Function('require', 'exports', 'process', financeJs + '\nreturn {...exports,definitions:{models,sealedFields,orderedKinds,ledgerSqlFacts}}')(imports, {}, environment)
  authentication = new Function('require', 'exports', 'process', authJs + '\nreturn {...exports,definitions:{fields}}')(imports, {}, environment)
  return { finance, authentication, raw, client, stats, transactionOptions, get data() { return live }, get marker() { return file }, get active() { return !!transactionData } }
}
const definitions = harness({ tables: {} })
financeDefinitions = definitions.finance.definitions; authDefinitions = definitions.authentication.definitions
function identity(kind: string, row: Row) {
  return kind === 'renewal' ? JSON.stringify([row.userId, row.requestKey]) : kind === 'deletedReceipt' ? JSON.stringify([row.providerId, row.tradeHash]) : String(row.id)
}
function signedFields(fields: string[], row: Row) { return Object.fromEntries(fields.map(field => [field, row[field]])) }
function signFinancial(kind: string, row: Row, head?: Row) {
  const facts = signedFields(financeDefinitions.sealedFields[kind], row), value = kind === 'wallet' ? { ...facts, ledger: head } : facts
  return crypto.createHmac('sha256', secret).update('payincus/financial-integrity/v1\n').update(kind).update('\n').update(identity(kind, row)).update('\n').update(JSON.stringify(canonical(value))).digest('hex')
}
function signAuthentication(model: string, row: Row) {
  return crypto.createHmac('sha256', secret).update('payincus/authentication-integrity/v1\n').update(model).update('\n').update(JSON.stringify(canonical(signedFields(authDefinitions.fields[model], row)))).digest('hex')
}
function ledgerHash(row: Row) { return fingerprint({ fixturePgJsonb: signedFields(financeDefinitions.sealedFields.ledger, row) }) }
function defaultRow(model: string, index: number): Row {
  const result: Row = {}
  for (const field of schemas.get(model)!.fields.filter(field => field.kind !== 'object')) {
    result[field.name] = field.type === 'Int' ? 1 : field.type === 'BigInt' ? 9007199254740993n : field.type === 'Decimal' ? new Prisma.Decimal('10.01') :
      field.type === 'Boolean' ? false : field.type === 'DateTime' ? new Date(1609459200000 + index * 1000) : field.type === 'Json' ? { index, text: 'quote"\\,colon:\n中文', list: [false, null, { a: 1 }] } : enumValues.get(field.type) || `fixture-${field.name}-${index}`
  }
  const id = schemas.get(model)!.fields.find(field => field.name === 'id')
  if (id) result[id.name] = id.type === 'Int' ? index * 3 + 1 : ['1', '10', '100', '2'][index] || `order/${String(index).padStart(6, '0')}:"\\\n中文`
  return result
}
function dataset(counts: Record<string, number> = {}): Data {
  const data: Data = { tables: {} }, models = new Set([...Object.values(financeDefinitions.models), ...Object.keys(authDefinitions.fields)]) as Set<string>
  for (const model of models) data.tables[model] = Array.from({ length: counts[model] ?? 2 }, (_, index) => defaultRow(model, index))
  const users = data.tables.user, providers = data.tables.paymentProvider
  for (const [model, table] of Object.entries(data.tables)) for (const [index, row] of table.entries()) {
    if (row.userId !== undefined) row.userId = users[index % Math.max(1, users.length)]?.id || 1
    if (row.providerId !== undefined) row.providerId = providers[index % Math.max(1, providers.length)]?.id || 1
    if (model === 'renewalRequest') { row.userId = users[Math.floor(index / (size + 1)) % Math.max(1, users.length)]?.id || 1; row.requestKey = `request-${String(index).padStart(6, '0')}:"\\\n中文` }
    if (model === 'deletedPaymentReceipt') { row.providerId = providers[Math.floor(index / (size + 1)) % Math.max(1, providers.length)]?.id || 1; row.tradeHash = `trade-${String(index).padStart(6, '0')}:"\\\n中文` }
    if (model === 'balanceLog') row.userId = users[index < size * 3 + 1 ? 0 : (index - size * 3 - 1) % Math.max(1, users.length)]?.id || 1
    if (model === 'user') { row.balance = new Prisma.Decimal('100.01'); row.affBalance = new Prisma.Decimal('0'); row.hostingBalance = new Prisma.Decimal('0') }
  }
  data.tables.financialIntegritySeal = []; data.tables.authenticationIntegritySeal = []
  for (const kind of financeDefinitions.orderedKinds.filter((kind: string) => kind !== 'wallet')) for (const row of data.tables[financeDefinitions.models[kind]]) data.tables.financialIntegritySeal.push({ kind, recordId: identity(kind, row), signature: signFinancial(kind, row) })
  for (const user of users) {
    const logs = data.tables.balanceLog.filter(row => row.userId === user.id).sort((left, right) => left.id - right.id)
    const text = logs.map(row => `${row.id}:${signFinancial('ledger', row)}:${ledgerHash(row)}`).join(',')
    const head = { count: String(logs.length), hash: crypto.createHash('sha256').update(text).digest('hex') }
    data.tables.financialIntegritySeal.push({ kind: 'wallet', recordId: String(user.id), signature: signFinancial('wallet', user, head) })
  }
  data.tables.financialIntegritySeal.push({ kind: 'baseline', recordId: 'v1', signature: financeBaseline() })
  for (const model of Object.keys(authDefinitions.fields)) for (const row of data.tables[model]) data.tables.authenticationIntegritySeal.push({ model, recordId: String(row.id), signature: signAuthentication(model, row) })
  data.tables.authenticationIntegritySeal.push({ model: 'baseline', recordId: 'v1', signature: authBaseline() })
  for (const kind of financeDefinitions.orderedKinds) {
    const receipts = data.tables.financialIntegritySeal.filter(row => row.kind === kind)
    assert.equal(new Set(receipts.map(row => row.recordId)).size, receipts.length, `fixture must preserve primary-key uniqueness: ${kind}`)
  }
  return data
}
const largeCounts = { user: size * 2 + 1, balanceLog: size * 8 + 17, renewalRequest: size * 2, deletedPaymentReceipt: size * 2, checkoutOrder: size * 2 + 1,
  refreshToken: size * 2 + 1, publicApiToken: size * 2, oAuthAccessToken: size * 2 + 1, emailVerificationCode: size * 2 + 1, tokenInvalidation: size * 2 + 1 }
const large = dataset(largeCounts), originals = fingerprint(large)
function queryBound(data: Data) {
  let bound = 3 // two baselines and the original authentication advisory lock
  for (const [models, seal] of [[Object.values(financeDefinitions.models), 'financialIntegritySeal'], [Object.keys(authDefinitions.fields), 'authenticationIntegritySeal']] as [string[], string][]) {
    for (const model of models) {
      const count = data.tables[model].length
      bound += Math.floor(count / size) + 1 + Math.ceil(count / size)
    }
    const count = data.tables[seal].length
    bound += Math.floor(count / size) + 1 + Math.ceil(count / size) + models.length
  }
  // Each ledger belongs to one bounded wallet page; even an empty page needs
  // only one terminal read, not one ledger query per wallet.
  return bound + Math.floor(data.tables.balanceLog.length / size) + Math.ceil(data.tables.user.length / size)
}
const valid = harness(large)
await valid.finance.initializeFinancialIntegrity(valid.raw)
await valid.authentication.initializeAuthenticationIntegrity(valid.raw)
assert.equal(fingerprint(valid.data), originals); assert.equal(valid.stats.writes, 0); assert.equal(valid.stats.fileWrites, 0)
assert.deepEqual(valid.transactionOptions.map(value => [value.maxWait, value.timeout, value.isolationLevel]), [[30000, 120000, Prisma.TransactionIsolationLevel.RepeatableRead], [30000, 120000, Prisma.TransactionIsolationLevel.Serializable]])
assert.equal(valid.stats.locks, 1); assert.equal(valid.stats.commits, 2); assert.ok(valid.stats.maxRows <= size); assert.ok(valid.stats.maxKeys <= size)
assert.ok(valid.stats.queries <= queryBound(large), 'startup query count must scale by pages plus fixed model overhead, not records')
assert.ok(valid.stats.ledgerPages > 3, 'long single-wallet history crosses multiple bounded pages')
assert.equal(valid.finance.financialIntegrityEnabled(), true); assert.equal(valid.authentication.authenticationIntegrityEnabled(), true)
console.log('PASS complete startup snapshots: unchanged v1 HMACs, all fields/history, compound/string identities, long/empty wallets and bounded query/page sizes')

// Keep each failure fixture narrowly focused. The large all-model fixture
// above proves scale; repeating it for every bit flip would only slow the suite.
const tampering = dataset({ checkoutOrder: size * 2 + 1, oAuthAccessToken: size * 2 + 1 })
const ledgerTampering = dataset({ balanceLog: size * 2 + 1 })
const compoundTampering = dataset({ renewalRequest: size * 2, deletedPaymentReceipt: size * 2 })
let rejected = 0
async function reject(data: Data, family: 'finance' | 'authentication', sql = false, settings: { marker?: string | null } = {}) {
  const test = harness(data, settings), before = fingerprint(test.data), beforeMarker = test.marker
  const code = family === 'finance' ? 'FINANCIAL_INTEGRITY_INVALID' : 'AUTHENTICATION_INTEGRITY_INVALID'
  if (sql) {
    if (family === 'authentication') await test.client.query('BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY')
    try {
      await assert.rejects(family === 'finance' ? test.finance.verifyFinancialDatabaseSeals('o08_never_connect', secret) : test.authentication.verifyAuthenticationDatabaseSeals(test.client, secret, true), (error: any) => error.message === code)
    } finally { if (test.active) await test.client.query('ROLLBACK') }
  } else await assert.rejects(family === 'finance' ? test.finance.initializeFinancialIntegrity(test.raw) : test.authentication.initializeAuthenticationIntegrity(test.raw), (error: any) => error.message === code)
  assert.equal(fingerprint(test.data), before); assert.equal(test.marker, beforeMarker); assert.equal(test.stats.fileWrites, 0)
  assert.equal(test.finance.financialIntegrityEnabled(), false); assert.equal(test.authentication.authenticationIntegrityEnabled(), false)
  rejected++
  return test
}
for (const family of ['finance', 'authentication'] as const) {
  const table = family === 'finance' ? 'checkoutOrder' : 'oAuthAccessToken', sealTable = family === 'finance' ? 'financialIntegritySeal' : 'authenticationIntegritySeal', dimension = family === 'finance' ? 'kind' : 'model', category = family === 'finance' ? 'checkout' : table
  for (const scenario of ['altered', 'missing-seal', 'deleted-original', 'unsealed-new', 'extra-seal', 'duplicate-seal', 'alias-seal', 'unknown-model', 'prototype-model', 'extra-baseline', 'invalid-baseline', 'deleted-baseline']) {
    const data = copy(tampering), last = data.tables[table].at(-1)!, id = String(last.id)
    const receipts = data.tables[sealTable], receipt = receipts.find(row => row[dimension] === category && row.recordId === id)!
    if (scenario === 'altered') receipt.signature = 'f'.repeat(64)
    if (scenario === 'missing-seal') data.tables[sealTable] = receipts.filter(row => row !== receipt)
    if (scenario === 'deleted-original') data.tables[table].pop()
    if (scenario === 'unsealed-new') { const extra = copy(last); extra.id = typeof last.id === 'number' ? last.id + 3 : last.id + '-extra'; data.tables[table].push(extra) }
    if (scenario === 'extra-seal') receipts.push({ ...receipt, recordId: typeof last.id === 'number' ? String(last.id + 3) : last.id + '-extra' })
    if (scenario === 'duplicate-seal') receipts.push(copy(receipt))
    if (scenario === 'alias-seal') receipts.push({ [dimension]: family === 'finance' ? 'renewal' : 'user', recordId: family === 'finance' ? '[1, "request-alias"]' : '01', signature: 'a'.repeat(64) })
    if (scenario === 'unknown-model') receipts.push({ [dimension]: 'zzUnexpected', recordId: '1', signature: 'a'.repeat(64) })
    if (scenario === 'prototype-model') receipts.push({ [dimension]: 'toString', recordId: '1', signature: 'a'.repeat(64) })
    if (scenario === 'extra-baseline') receipts.push({ [dimension]: 'baseline', recordId: 'v2', signature: family === 'finance' ? financeBaseline() : authBaseline() })
    if (scenario === 'invalid-baseline') receipts.find(row => row[dimension] === 'baseline')!.signature = '0'.repeat(64)
    if (scenario === 'deleted-baseline') data.tables[sealTable] = receipts.filter(row => row[dimension] !== 'baseline')
    await reject(data, family); await reject(data, family, true)
  }
}
for (const field of ['userId', 'appId', 'grantId', 'tokenHash', 'scopes', 'revokedAt', 'createdAt']) {
  const data = copy(tampering), row = data.tables.oAuthAccessToken.at(-1)!
  row[field] = field === 'scopes' ? ['admin:*'] : field.endsWith('At') ? new Date('2040-01-01T00:00:00Z') :
    field === 'userId' ? (row.userId === data.tables.user[0].id ? data.tables.user[1].id : data.tables.user[0].id) :
      field === 'appId' ? data.tables.oAuthClientApp[1].id : field === 'grantId' ? data.tables.oAuthGrant[1].id : 'replaced'
  await reject(data, 'authentication')
}
for (const field of ['userId', 'amount', 'balanceBefore', 'balanceAfter', 'orderId', 'createdAt']) {
  const data = copy(ledgerTampering), row = data.tables.balanceLog.at(-1)!
  row[field] = field === 'createdAt' ? new Date('2040-01-01T00:00:00Z') : field === 'userId' ? (row.userId === data.tables.user[0].id ? data.tables.user[1].id : data.tables.user[0].id) :
    Prisma.Decimal.isDecimal(row[field]) ? row[field].plus(1) : 'replaced'
  await reject(data, 'finance')
}
for (const kind of ['renewal', 'deletedReceipt']) {
  const data = copy(compoundTampering), model = financeDefinitions.models[kind], row = data.tables[model].at(-1)!, oldId = identity(kind, row)
  row[kind === 'renewal' ? 'requestKey' : 'tradeHash'] += '-changed'
  await reject(data, 'finance')
  const missing = copy(compoundTampering); missing.tables.financialIntegritySeal = missing.tables.financialIntegritySeal.filter(seal => seal.kind !== kind || seal.recordId !== oldId)
  await reject(missing, 'finance')
}
// Removing both an original ledger row and its seal still invalidates the signed
// wallet history count/hash. Other records retain the existing seal-set boundary.
const erasedLedger = copy(ledgerTampering), erased = erasedLedger.tables.balanceLog.pop()!
erasedLedger.tables.financialIntegritySeal = erasedLedger.tables.financialIntegritySeal.filter(seal => seal.kind !== 'ledger' || seal.recordId !== String(erased.id))
await reject(erasedLedger, 'finance'); await reject(erasedLedger, 'finance', true)
await reject(large, 'finance', false, { marker: JSON.stringify({ version: 1, signature: '0'.repeat(64) }) })
await reject(large, 'authentication', false, { marker: JSON.stringify({ version: 1, signature: financeBaseline(), authenticationSignature: '0'.repeat(64) }) })
console.log(`PASS ${rejected} fail-closed cases: late-page altered/missing/extra/deleted/duplicate seals, original identities, ownership/credentials and wallet history deletion; zero resealing`)

for (const family of ['finance', 'authentication'] as const) {
  const target = family === 'finance' ? 'checkoutOrder' : 'oAuthAccessToken'
  let changed = false
  const test = harness(large, { afterPage: (model, live) => {
    if (changed || model !== target) return
    changed = true; live.tables[target].pop()
    const extra = copy(live.tables[target].at(-1)!); extra.id = typeof extra.id === 'number' ? extra.id + 30 : extra.id + '-late'; live.tables[target].push(extra)
  } })
  await (family === 'finance' ? test.finance.initializeFinancialIntegrity(test.raw) : test.authentication.initializeAuthenticationIntegrity(test.raw))
  assert.ok(changed); assert.equal(test.stats.commits, 1); assert.equal(test.stats.writes, 0)
  await reject(test.data, family)
}
console.log('PASS cross-page external delete/insert: one original snapshot completes; a new startup rejects the changed snapshot')

for (const count of [0, 1, size - 1, size, size + 1, size * 2]) {
  const counts = Object.fromEntries([...new Set([...Object.values(financeDefinitions.models), ...Object.keys(authDefinitions.fields)])].map(model => [model, count === 0 ? 0 : 1])) as Record<string, number>
  Object.assign(counts, { renewalRequest: count, deletedPaymentReceipt: count, checkoutOrder: count, refreshToken: count, balanceLog: count })
  const data = dataset(counts), test = harness(data)
  await test.finance.initializeFinancialIntegrity(test.raw); await test.authentication.initializeAuthenticationIntegrity(test.raw)
  assert.equal(fingerprint(test.data), fingerprint(data)); assert.ok(test.stats.maxRows <= size)
  await test.finance.verifyFinancialDatabaseSeals('o08_never_connect', secret, false, true)
  assert.equal(test.active, false); assert.equal(test.stats.releases, 1); assert.equal(test.stats.poolEnds, 1)
}
console.log('PASS empty histories, one/partial pages and exact page multiples through startup and full read-only SQL verification')

// The only baseline-writing path remains the original migration, in one
// serializable transaction. Existing evidence must validate before any commit.
const migration = dataset({ user: size * 2 + 1, balanceLog: size * 3 + 1, refreshToken: size * 2 + 1 })
migration.tables.financialIntegritySeal = []; migration.tables.authenticationIntegritySeal = []
migration.tables.tokenInvalidation[0].sessionId = '__USER_LEVEL__'
const originalInvalidation = copy(migration.tables.tokenInvalidation[0])
const legacy = harness(migration, { marker: null })
await legacy.finance.initializeFinancialIntegrity(legacy.raw)
await legacy.authentication.initializeAuthenticationIntegrity(legacy.raw)
assert.deepEqual(legacy.transactionOptions.map(value => [value.timeout, value.isolationLevel]), [[120000, Prisma.TransactionIsolationLevel.Serializable], [120000, Prisma.TransactionIsolationLevel.Serializable]])
assert.equal(legacy.stats.locks, 2); assert.equal(legacy.data.tables.refreshToken.length, 0)
assert.equal(legacy.data.tables.tokenInvalidation.filter(row => row.sessionId === '__USER_LEVEL__').length, migration.tables.user.length)
const retainedInvalidation = legacy.data.tables.tokenInvalidation.find(row => row.userId === originalInvalidation.userId && row.sessionId === '__USER_LEVEL__')!
assert.equal(retainedInvalidation.id, originalInvalidation.id); assert.equal(retainedInvalidation.createdAt.getTime(), originalInvalidation.createdAt.getTime())
assert.ok(retainedInvalidation.invalidatedAt > originalInvalidation.invalidatedAt)
assert.equal(fingerprint(legacy.data.tables.user), fingerprint(migration.tables.user))
assert.ok(legacy.stats.maxRows <= size); assert.ok(legacy.stats.maxKeys <= size); assert.ok(legacy.stats.queries < 200)
await legacy.finance.initializeFinancialIntegrity(legacy.raw); await legacy.authentication.initializeAuthenticationIntegrity(legacy.raw)
const failedMigration = copy(large), invalidExistingSeal = failedMigration.tables.financialIntegritySeal.find(row => row.kind === 'checkout' && row.recordId === identity('checkout', failedMigration.tables.checkoutOrder.at(-1)!))!
invalidExistingSeal.signature = '0'.repeat(64); failedMigration.tables.financialIntegritySeal = [invalidExistingSeal]
const rolledBackMigration = await reject(failedMigration, 'finance', false, { marker: null })
assert.ok(rolledBackMigration.stats.writes > 0, 'earlier migration pages must roll back when a later existing signature is invalid')
const forbiddenAuthBootstrap = harness(large, { marker: JSON.stringify({ version: 1, signature: financeBaseline() }) })
forbiddenAuthBootstrap.data.tables.authenticationIntegritySeal = forbiddenAuthBootstrap.data.tables.authenticationIntegritySeal.filter(row => row.model !== 'baseline')
await assert.rejects(forbiddenAuthBootstrap.authentication.initializeAuthenticationIntegrity(forbiddenAuthBootstrap.raw), /AUTHENTICATION_INTEGRITY_INVALID/)
assert.equal(forbiddenAuthBootstrap.stats.writes, 0)
console.log('PASS bounded original migration: serializable locks, legacy bearer retirement, retained user identities and no promotion of invalid existing evidence')

const absent = harness({ ...dataset(Object.fromEntries([...schemas.keys()].map(key => [key, 0]))), financePresent: false, authenticationPresent: false })
await absent.finance.verifyFinancialDatabaseSeals('o08_never_connect', secret, true, false)
await assert.rejects(absent.finance.verifyFinancialDatabaseSeals('o08_never_connect', secret, true, true), /AUTHENTICATION_INTEGRITY_INVALID/)
assert.equal(absent.active, false)
console.log(JSON.stringify({ isolatedOnly: true, noDatabaseOrFilesystemWrites: true, batchSize: size,
  financialRows: Object.values(financeDefinitions.models).reduce((count: number, model: any) => count + large.tables[model].length, 0),
  authenticationRows: Object.keys(authDefinitions.fields).reduce((count, model) => count + large.tables[model].length, 0),
  startupQueries: valid.stats.queries, startupQueryBound: queryBound(large), maxReturnedRows: valid.stats.maxRows, maxKeySet: valid.stats.maxKeys, lateTamperingCases: rejected,
  originalEncodingAndSnapshotPreserved: true, nativePostgresCapacityValidated: false }))
