import { createCipheriv, createDecipheriv, createHash, createHmac, randomBytes, randomUUID, timingSafeEqual } from 'node:crypto'
import { existsSync, lstatSync, readFileSync } from 'node:fs'
import { mkdir, open, readFile, rename, unlink } from 'node:fs/promises'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { Prisma, type PrismaClient } from '@prisma/client'
import { prismaIntegrityBatches, sqlIntegrityBatches, integritySqlProjection, integritySqlKeys, integrityIdentifier, type IntegritySqlClient } from './integrity-batches.js'

// Independent of authentication/financial v1: old seals and OSS identities keep their wire format.
export const HOST_CREDENTIAL_FIELDS = ['id','userId','caddyEnabled','caddyUsername','caddyPassword','caddyPort','installToken','installTokenHash','installTokenExpire','isInstalled','installPending','certDownloadCount','certDownloadExpire','credentialSeal']
const signedFields = HOST_CREDENTIAL_FIELDS.filter(field => field !== 'credentialSeal')
const schema = Prisma.dmmf.datamodel.models.find(model => model.name === 'Host')!
const statePath = () => join(process.env.NODE_ENV === 'production' ? '/var/lib/incudal-finance' : resolve(process.env.FINANCIAL_INTEGRITY_STATE_DIR || '.cache/financial-integrity'), 'baseline.json')
const pendingPath = () => statePath() + '.hosts-prepared'
let enabled: boolean | undefined
export class HostCredentialIntegrityError extends Error { constructor() { super('HOST_CREDENTIAL_INTEGRITY_INVALID') } }
const secret = () => process.env.ENCRYPTION_KEY || ''
function key(value = secret()) { if (value.length < 16) throw new HostCredentialIntegrityError(); return createHash('sha256').update(value).digest() }
function canonical(value: unknown): unknown { return value instanceof Date ? value.toISOString() : value }
function mac(prefix: string, value: string, encryptionKey = secret()) {
  key(encryptionKey)
  return createHmac('sha256', encryptionKey).update(prefix).update(value).digest('hex')
}
export function hostCredentialBaselineSignature(encryptionKey = secret()) { return mac('payincus/host-credentials/baseline/v1', '', encryptionKey) }
function matches(actual: unknown, expected: string) {
  return typeof actual === 'string' && /^[a-f0-9]{64}$/.test(actual) && timingSafeEqual(Buffer.from(actual,'hex'),Buffer.from(expected,'hex'))
}
function facts(row: any) { return JSON.stringify(signedFields.map(field => canonical(row[field]))) }
function encrypted(value: string) { return /^[a-f0-9]{32}:[a-f0-9]{32}:(?:[a-f0-9]{2})*$/i.test(value) }
function encrypt(value: string, encryptionKey = secret()) {
  if (value.length > 1024) throw new HostCredentialIntegrityError()
  const iv = randomBytes(16), cipher = createCipheriv('aes-256-gcm',key(encryptionKey),iv)
  const bytes = Buffer.concat([cipher.update(value,'utf8'),cipher.final()])
  return iv.toString('hex')+':'+cipher.getAuthTag().toString('hex')+':'+bytes.toString('hex')
}
function decrypt(value: string, encryptionKey = secret()): string {
  if (value.length > 4096 || !encrypted(value)) throw new HostCredentialIntegrityError()
  try {
    const [iv,tag,data] = value.split(':'), decipher = createDecipheriv('aes-256-gcm',key(encryptionKey),Buffer.from(iv,'hex'))
    decipher.setAuthTag(Buffer.from(tag,'hex'))
    return decipher.update(Buffer.from(data,'hex')).toString('utf8')+decipher.final('utf8')
  } catch { throw new HostCredentialIntegrityError() }
}
export function hostInstallTokenHash(token: string, encryptionKey = secret()) {
  if (token.length > 1024) throw new HostCredentialIntegrityError()
  return mac('payincus/host-install-token/v1\n', token, encryptionKey)
}
export function hostCredentialIntegrityEnabled() {
  if (enabled === undefined) {
    const marker = existsSync(statePath()) ? JSON.parse(readFileSync(statePath(),'utf8')) : {}
    if (marker.hostCredentialSignature !== undefined && !matches(marker.hostCredentialSignature,hostCredentialBaselineSignature())) throw new HostCredentialIntegrityError()
    enabled = marker.hostCredentialSignature !== undefined || existsSync(pendingPath())
  }
  return enabled
}
export function hostCredentialSignature(row: any, encryptionKey = secret()) {
  for (const field of ['caddyUsername','caddyPassword','installToken','installTokenHash']) if (row[field] !== null && (typeof row[field] !== 'string' || row[field].length > 4096)) throw new HostCredentialIntegrityError()
  return mac('payincus/host-credentials/v1\n', facts(row), encryptionKey)
}
export function verifyHostCredentials(row: any, encryptionKey = secret()) {
  if (!matches(row.credentialSeal,hostCredentialSignature(row,encryptionKey))) throw new HostCredentialIntegrityError()
  if (row.caddyPassword !== null) decrypt(row.caddyPassword,encryptionKey)
  if (row.installToken !== null) {
    if (!matches(row.installTokenHash,hostInstallTokenHash(decrypt(row.installToken,encryptionKey),encryptionKey))) throw new HostCredentialIntegrityError()
  } else if (row.installTokenHash !== null) throw new HostCredentialIntegrityError()
}
export function projectHostCredentials(row: any) {
  if (!hostCredentialIntegrityEnabled() || row.id === undefined) return row
  return {...row, caddyPassword: row.caddyPassword === null ? null : decrypt(row.caddyPassword), installToken: row.installToken === null ? null : decrypt(row.installToken)}
}
export function protectHostCredentialWrite(data: any) {
  if (!data || !hostCredentialIntegrityEnabled()) return data
  if (Object.hasOwn(data,'credentialSeal') || Object.hasOwn(data,'installTokenHash')) throw new HostCredentialIntegrityError()
  const result = {...data}
  for (const field of ['caddyPassword','installToken']) if (data[field] !== undefined) {
    const value = typeof data[field] === 'object' && data[field] !== null ? data[field].set : data[field]
    if (value !== null && typeof value !== 'string') throw new HostCredentialIntegrityError()
    result[field] = value === null ? null : encrypt(value)
    if (field === 'installToken') result.installTokenHash = value === null ? null : hostInstallTokenHash(value)
  }
  return result
}
export function rewriteHostInstallTokenWhere(where: any): any {
  if (!where || !hostCredentialIntegrityEnabled()) return where
  const result = {...where}
  for (const field of ['AND','OR','NOT']) if (where[field]) result[field] = Array.isArray(where[field]) ? where[field].map(rewriteHostInstallTokenWhere) : rewriteHostInstallTokenWhere(where[field])
  if (typeof where.installToken === 'string') {
    const hash = hostInstallTokenHash(where.installToken)
    if (where.installTokenHash !== undefined && where.installTokenHash !== hash) throw new HostCredentialIntegrityError()
    delete result.installToken; result.installTokenHash = hash
  }
  return result
}
async function atomicJson(path: string, value: unknown) {
  const owner = lstatSync(dirname(path))
  if (!owner.isDirectory() || owner.isSymbolicLink()) throw new HostCredentialIntegrityError()
  const temporary = path+'.'+randomUUID(), file = await open(temporary,'wx',0o600)
  try {
    if (process.platform !== 'win32' && process.getuid?.() === 0) await file.chown(owner.uid,owner.gid)
    await file.writeFile(JSON.stringify(value));await file.sync()
  } finally { await file.close() }
  try { await rename(temporary,path) } finally { await unlink(temporary).catch(()=>{}) }
  if (process.platform !== 'win32') { const directory = await open(dirname(path),'r');try { await directory.sync() } finally { await directory.close() } }
}
function enrollmentAuthority() {
  if (process.env.NODE_ENV === 'test') {
    const url = new URL(process.env.DATABASE_URL || '')
    if (url.hostname === '127.0.0.1' && url.pathname.endsWith('_pool_test')) return true
  }
  if (process.env.NODE_ENV !== 'production') return false
  const root = '/usr/local/libexec/incudal/host-credentials-runtime', path = root+'/manifest.json'
  if (!existsSync(path)) return false
  for (let current = path; current !== '/usr/local/libexec/incudal'; current = dirname(current)) {
    const stat = lstatSync(current)
    if (stat.uid !== 0 || stat.mode & 0o022 || stat.isSymbolicLink()) throw new HostCredentialIntegrityError()
  }
  const manifest = JSON.parse(readFileSync(path,'utf8'))
  return manifest.version === 1 && manifest.files?.['server/dist/lib/host-credential-integrity.js'] === createHash('sha256').update(readFileSync(fileURLToPath(import.meta.url))).digest('hex')
}
function assertLegacyRow(row: any) {
  if (row.credentialSeal !== null || row.installTokenHash !== null ||
      ['caddyPassword','installToken'].some(field => row[field] !== null && (typeof row[field] !== 'string' || row[field].length > 1024 || encrypted(row[field])))) throw new HostCredentialIntegrityError()
}
function legacyRow(row: any, encryptionKey: string) {
  assertLegacyRow(row)
  const data = {caddyPassword: row.caddyPassword === null ? null : encrypt(row.caddyPassword,encryptionKey),
    installToken: row.installToken === null ? null : encrypt(row.installToken,encryptionKey),
    installTokenHash: row.installToken === null ? null : hostInstallTokenHash(row.installToken,encryptionKey)}
  return {...data,credentialSeal:hostCredentialSignature({...row,...data},encryptionKey)}
}
export async function initializeHostCredentialIntegrity(raw: PrismaClient) {
  const path = statePath(), marker = JSON.parse(await readFile(path,'utf8')), encryptionKey = secret()
  key(encryptionKey)
  if (marker.hostCredentialSignature !== undefined && !matches(marker.hostCredentialSignature,hostCredentialBaselineSignature(encryptionKey))) throw new HostCredentialIntegrityError()
  await raw.$transaction(async tx => {
    await tx.$queryRaw`SELECT true FROM pg_advisory_xact_lock(4130, 3)`
    let count = 0, sealed = 0
    const inventory = createHmac('sha256',encryptionKey).update('payincus/host-credential-enrollment/v1\n')
    for await (const rows of prismaIntegrityBatches(tx.host,['id'],HOST_CREDENTIAL_FIELDS)) for (const row of rows) {
      count++; if (row.credentialSeal !== null) { verifyHostCredentials(row,encryptionKey); sealed++ } else assertLegacyRow(row)
      inventory.update(facts(row)).update('\n')
    }
    if (marker.hostCredentialSignature !== undefined) { if (sealed !== count) throw new HostCredentialIntegrityError();return }
    if (sealed) { if (sealed !== count) throw new HostCredentialIntegrityError();return }
    if (count && !enrollmentAuthority()) throw new Error('HOST_CREDENTIAL_ENROLLMENT_REQUIRED')
    const hash = inventory.digest('hex')
    if (existsSync(pendingPath())) {
      const pending = JSON.parse(await readFile(pendingPath(),'utf8'))
      if (pending.version !== 1 || pending.count !== count || !matches(pending.inventory,hash)) throw new HostCredentialIntegrityError()
    } else { await mkdir(dirname(path),{recursive:true,mode:0o700});await atomicJson(pendingPath(),{version:1,count,inventory:hash}) }
    for await (const rows of prismaIntegrityBatches(tx.host,['id'],HOST_CREDENTIAL_FIELDS)) for (const row of rows) await tx.host.update({where:{id:row.id},data:legacyRow(row,encryptionKey)})
  },{maxWait:30000,timeout:120000,isolationLevel:Prisma.TransactionIsolationLevel.Serializable})
  if (marker.hostCredentialSignature === undefined) await atomicJson(path,{...marker,hostCredentialSignature:hostCredentialBaselineSignature(encryptionKey)})
  await unlink(pendingPath()).catch(()=>{})
  enabled = true
}
export async function verifyHostCredentialDatabaseSeals(client: IntegritySqlClient, encryptionKey: string, required = false) {
  const present = (await client.query("SELECT EXISTS (SELECT 1 FROM information_schema.columns WHERE table_schema='public' AND table_name='hosts' AND column_name='credential_seal') AS present")).rows[0]?.present
  if (!present) { if (required) throw new HostCredentialIntegrityError();return }
  const any = (await client.query('SELECT 1 FROM hosts WHERE credential_seal IS NOT NULL LIMIT 1')).rows.length > 0
  if (!required && !any) return
  for await (const rows of sqlIntegrityBatches(client,integritySqlProjection(schema,HOST_CREDENTIAL_FIELDS),integrityIdentifier('hosts'),integritySqlKeys(schema))) for (const row of rows) verifyHostCredentials(row,encryptionKey)
}
export async function protectRestoredHostCredentials(client: IntegritySqlClient, encryptionKey: string, taskId: string) {
  // Caller is the archive-authenticated disposable staging transaction.
  if (!/^[a-f0-9-]{36}$/.test(taskId) || (await client.query('SELECT current_database() AS database')).rows[0]?.database !== 'incudal_restore_'+taskId.replace(/-/g,'')) throw new HostCredentialIntegrityError()
  for await (const rows of sqlIntegrityBatches(client,integritySqlProjection(schema,HOST_CREDENTIAL_FIELDS),integrityIdentifier('hosts'),integritySqlKeys(schema))) for (const row of rows) {
    if (row.credentialSeal !== null) { verifyHostCredentials(row,encryptionKey);continue }
    const data = legacyRow(row,encryptionKey)
    await client.query('UPDATE hosts SET caddy_password=$2,install_token=$3,install_token_hash=$4,credential_seal=$5 WHERE id=$1',[row.id,data.caddyPassword,data.installToken,data.installTokenHash,data.credentialSeal])
  }
}
