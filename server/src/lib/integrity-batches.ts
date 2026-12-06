// Only the financial/authentication integrity scans use these helpers. The
// caller supplies its existing transaction/client: a page never opens a new
// transaction or changes the snapshot, timeout or signed identity.
import type { Prisma } from '@prisma/client'

export const INTEGRITY_BATCH_SIZE = 256
type Row = Record<string, any>
export type IntegritySqlClient = { query(sql: string, values?: any[]): Promise<{ rows: any[] }> }
export type IntegritySqlKey = { name: string; column: string }

const compoundKeys: Record<string, readonly string[]> = {
  RenewalRequest: ['userId', 'requestKey'], DeletedPaymentReceipt: ['providerId', 'tradeHash'],
  FinancialIntegritySeal: ['kind', 'recordId'], AuthenticationIntegritySeal: ['model', 'recordId']
}
export function integrityPrimaryKeys(model: Prisma.DMMF.Model): string[] {
  // Prisma 7's production runtime DMMF omits primaryKey/isId. These are the
  // schema's exact compound keys; all other scanned models have a native id.
  const keys = compoundKeys[model.name] || ['id']
  if (keys.some(key => !model.fields.some(field => field.name === key && field.kind !== 'object'))) throw new Error('INTEGRITY_PRIMARY_KEY_INVALID')
  return [...keys]
}
export const integritySelect = (fields: readonly string[]) => Object.fromEntries(fields.map(field => [field, true]))
export const integrityIdentifier = (name: string) => '"' + name.replaceAll('"', '""') + '"'
export function integritySqlKeys(model: Prisma.DMMF.Model): IntegritySqlKey[] {
  return integrityPrimaryKeys(model).map(name => ({ name, column: integrityIdentifier(model.fields.find(field => field.name === name)!.dbName || name) }))
}
export function integritySqlProjection(model: Prisma.DMMF.Model, fields: readonly string[]): string {
  return model.fields.filter(field => fields.includes(field.name)).map(field => integrityIdentifier(field.dbName || field.name) +
    (field.type === 'DateTime' ? " AT TIME ZONE 'UTC'" : '') + ' AS ' + integrityIdentifier(field.name)).join(',')
}

// Retain only the current page and its native key tuple, not a history-sized
// seen set. Use the database's ordering/collation for text and compound keys.
export async function* integrityBatches(fetch: (after?: Row) => Promise<Row[]>, keys: readonly string[]): AsyncGenerator<Row[]> {
  let after: Row | undefined
  for (;;) {
    const rows = await fetch(after)
    if (!rows.length) return
    const next = Object.fromEntries(keys.map(key => [key, rows[rows.length - 1][key]]))
    yield rows
    if (rows.length < INTEGRITY_BATCH_SIZE) return
    after = next
  }
}

export function prismaIntegrityBatches(delegate: { findMany(args: any): Promise<any[]> }, keys: readonly string[], fields: readonly string[]) {
  return integrityBatches(after => delegate.findMany({
    select: integritySelect([...fields, ...keys]), take: INTEGRITY_BATCH_SIZE,
    orderBy: keys.map(key => ({ [key]: 'asc' })),
    ...(after ? { where: { OR: keys.map((key, index) => ({
      ...Object.fromEntries(keys.slice(0, index).map(previous => [previous, after[previous]])), [key]: { gt: after[key] }
    })) } } : {})
  }), keys)
}

// SQL fragments and identifiers come only from installed Prisma metadata or
// fixed application SQL, never from restored data. Every cursor/value is bound.
export function sqlIntegrityBatches(client: IntegritySqlClient, projection: string, from: string, keys: readonly IntegritySqlKey[], filter?: { sql: string; values: any[] }) {
  return integrityBatches(async after => {
    const values = [...(filter?.values || [])], conditions = filter ? [filter.sql] : []
    if (after) {
      const parameters = keys.map(key => { values.push(after[key.name]); return '$' + values.length })
      conditions.push('(' + keys.map(key => key.column).join(',') + ') > (' + parameters.join(',') + ')')
    }
    values.push(INTEGRITY_BATCH_SIZE)
    return (await client.query('SELECT ' + projection + ' FROM ' + from +
      (conditions.length ? ' WHERE ' + conditions.map(sql => '(' + sql + ')').join(' AND ') : '') +
      ' ORDER BY ' + keys.map(key => key.column).join(',') + ' LIMIT $' + values.length, values)).rows
  }, keys.map(key => key.name))
}

// A reverse seal page looks up its exact original key set in one bounded query,
// including native compound keys (not compound findUnique selectors/coercions).
export async function sqlIntegrityRowsByIdentity(client: IntegritySqlClient, table: string, keys: readonly IntegritySqlKey[], identities: Row[]) {
  if (!identities.length) return []
  const values: any[] = []
  const conditions = identities.map(row => '(' + keys.map(key => {
    values.push(row[key.name]); return key.column + '=$' + values.length
  }).join(' AND ') + ')')
  return (await client.query('SELECT ' + keys.map(key => key.column + ' AS ' + integrityIdentifier(key.name)).join(',') +
    ' FROM ' + table + ' WHERE ' + conditions.join(' OR '), values)).rows
}
