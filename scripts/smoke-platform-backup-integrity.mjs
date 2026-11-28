// Explicit, isolated Linux drill. Creates only UUID-named fixture/verification databases.
// No live application database is restored or changed; no row values or credentials are printed.
import assert from 'node:assert/strict'
import childProcess, { execFile, execFileSync } from 'node:child_process'
import { promisify } from 'node:util'
import { syncBuiltinESMExports } from 'node:module'
import { randomUUID } from 'node:crypto'
import { readFileSync, readlinkSync, statSync } from 'node:fs'
import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises'
import { join } from 'node:path'

assert.equal(process.platform, 'linux')
assert.equal(process.getuid(), 0)
assert.equal(process.env.RUN_BACKUP_INTEGRITY_DRILL, '1', 'Explicit isolated drill authorization required')
await import(process.env.INTEGRITY_ENV_MODULE || '/opt/incudal/server/dist/config/env.js')
const db = await import(process.env.INTEGRITY_DATABASE_MODULE || '/opt/incudal/server/dist/services/platform-backup-database.js')
const exec = promisify(execFile)

function restoreChildProof(child, program) {
  assert.ok(child instanceof childProcess.ChildProcess && Number.isSafeInteger(child.pid) && child.pid > 0,
    'Restore proof must come from this invocation\'s actual ChildProcess')
  const root = `/proc/${child.pid}`
  const status = readFileSync(`${root}/status`, 'utf8')
  const ids = name => {
    const line = status.split('\n').find(value => value.startsWith(`${name}:`))
    assert.ok(line, 'Restore child must expose native process credentials')
    const values = line.trim().split(/\s+/).slice(1)
    assert.ok(values.length === 4 && values.every(value => value === '0'), 'Restore child real/effective/saved/filesystem UID and GID must all be root')
    return values
  }
  const raw = readFileSync(`${root}/stat`, 'utf8')
  const fields = raw.slice(raw.lastIndexOf(')') + 2).trim().split(/\s+/)
  assert.equal(Number(raw.slice(0, raw.indexOf(' '))), child.pid)
  assert.equal(Number(fields[1]), process.pid, 'Restore child must belong to this drill process')
  assert.ok(/^[1-9][0-9]*$/.test(fields[19]) && !['Z', 'X', 'x'].includes(fields[0]), 'Restore child must be alive with a native start time')
  const installed = statSync(program), loaded = statSync(`${root}/exe`)
  assert.ok(installed.isFile() && installed.uid === 0 && !(installed.mode & 0o022), 'Restore client executable must remain root protected')
  assert.equal(loaded.dev, installed.dev); assert.equal(loaded.ino, installed.ino)
  assert.equal(readlinkSync(`${root}/ns/pid`), readlinkSync('/proc/self/ns/pid'))
  return { pid: child.pid, start: fields[19], uid: ids('Uid'), gid: ids('Gid'), executable: [loaded.dev, loaded.ino] }
}

async function withRestoreProcessIsolation(database, major, action) {
  assert.ok(/^incudal_restore_[a-f0-9]{32}$/.test(database) && Number.isInteger(major))
  const uid = Number((await exec('/usr/bin/id', ['-u', 'incudal'])).stdout.trim())
  const gid = Number((await exec('/usr/bin/id', ['-g', 'incudal'])).stdout.trim())
  assert.ok(Number.isSafeInteger(uid) && Number.isSafeInteger(gid) && uid > 0 && gid > 0)
  const originalSpawn = childProcess.spawn, expectedProgram = `/usr/lib/postgresql/${major}/bin/psql`
  const proofs = []
  let inspectionFailure
  // The real client waits for stdin until this synchronous observer returns.
  // No child PID is discovered by scanning, no spawn state is synthesized.
  const observe = (...argv) => {
    const child = originalSpawn(...argv)
    const [program, args, options] = argv
    if (program !== expectedProgram || !Array.isArray(args) || options?.env?.PGDATABASE !== database) return child
    let stage = 'MIGRATION_IDENTITY'
    try {
      assert.ok(options.env.PGUSER === 'incudal_migrate' && typeof options.env.PGPASSWORD === 'string' && options.env.PGPASSWORD.length > 0,
        'Restore must use the retained migration identity without exposing its credential')
      stage = 'NATIVE_BEFORE'
      const before = restoreChildProof(child, program)
      stage = 'ENVIRON_DENIAL'
      const denied = execFileSync(process.execPath, ['-e', `
        const fs = require('node:fs');
        const [pid, uid, gid] = process.argv.slice(1).map(Number);
        if (!Number.isSafeInteger(pid) || pid <= 0 || process.getuid() !== uid || process.geteuid() !== uid || process.getgid() !== gid || process.getegid() !== gid) process.exit(40);
        let readable = false;
        try {
          const fd = fs.openSync('/proc/' + pid + '/environ', fs.constants.O_RDONLY);
          try { fs.readSync(fd, Buffer.alloc(1), 0, 1, 0); } finally { fs.closeSync(fd); }
          readable = true;
        } catch (error) {
          if (!['EACCES', 'EPERM', 'ENOENT'].includes(error.code)) process.exit(42);
          process.stdout.write('ENVIRON_DENIED\\n');
        }
        if (readable) process.exit(41);
      `, String(child.pid), String(uid), String(gid)], {
        uid, gid, env: { PATH: '/usr/bin:/bin', LC_ALL: 'C' }, timeout: 5000, maxBuffer: 4096,
        stdio: ['ignore', 'pipe', 'ignore']
      })
      assert.equal(denied.toString('utf8'), 'ENVIRON_DENIED\n', 'Ordinary incudal must be unable to read the actual restore child environment')
      // ENOENT under hidepid is accepted only while root confirms the same
      // actual child remains alive before and after the unprivileged attempt.
      stage = 'NATIVE_AFTER'
      assert.deepEqual(restoreChildProof(child, program), before)
      proofs.push(before)
    } catch {
      inspectionFailure = new Error(`RESTORE_PROCESS_ISOLATION_${stage}_FAILED`)
      // Terminate only the newly created ChildProcess held by this wrapper.
      // Return its real handle so the original utility finally still reaps it.
      child.kill('SIGKILL')
    }
    return child
  }
  childProcess.spawn = observe
  syncBuiltinESMExports()
  try {
    try { await action() } catch (error) { throw inspectionFailure || error }
    assert.ok(!inspectionFailure, 'Restore process isolation inspection must complete')
    assert.equal(proofs.length, 1, 'The real restoreDatabaseSql client must be observed once')
    console.log('PASS: actual SQL restore child has root UID/GID; ordinary incudal cannot read its environment; native executable and process lifetime verified.')
  } finally {
    childProcess.spawn = originalSpawn
    syncBuiltinESMExports()
  }
}

async function verifyPg18ProducedArchive(source, directory) {
  const folder = await mkdtemp(join(directory, 'producer18-'))
  const dump = join(folder, 'database18.dump'), schema = join(folder, 'schema18.sql')
  const runtime = db.postgresConnection()
  const uid = Number((await exec('/usr/bin/id', ['-u', 'incudal'])).stdout.trim())
  const gid = Number((await exec('/usr/bin/id', ['-g', 'incudal'])).stdout.trim())
  assert.ok(uid > 0 && gid > 0)
  const environment = { PATH: '/usr/bin:/bin', LC_ALL: 'C', PGHOST: runtime.url.hostname,
    PGPORT: runtime.url.port || '5432', PGDATABASE: source, PGUSER: runtime.user,
    PGPASSWORD: decodeURIComponent(runtime.url.password), PGCONNECT_TIMEOUT: '15' }
  let captured
  // The background fixture writer has stopped. Both real PG18 dumps use the
  // same held export snapshot; capture the unchanged fixture with the product
  // inventory and verify that complete report against the PG18 archive.
  await db.pgRecoveryTransaction(async query => {
    const [{ snapshot }] = await query('SELECT pg_export_snapshot() AS snapshot')
    assert.match(snapshot, /^[0-9A-F]{8}-[0-9A-F]{8}-[1-9][0-9]*$/)
    const native = async (args, path) => {
      const { stdout } = await exec('/usr/lib/postgresql/18/bin/pg_dump', args, {
        uid, gid, env: environment, encoding: 'buffer', timeout: 60000, maxBuffer: 16 * 1024 * 1024
      })
      await writeFile(path, stdout, { flag: 'wx', mode: 0o600 })
    }
    await native(['--format=custom', '--create', '--large-objects', `--snapshot=${snapshot}`], dump)
    await native(['--schema-only', '--no-owner', '--no-privileges', '--no-tablespaces', `--snapshot=${snapshot}`], schema)
    captured = await db.captureDatabaseBackup(join(folder, 'native-server.dump'), folder, source)
  }, source)
  const report = { ...captured.report, schemaSha256: db.publicSchemaFingerprint(await readFile(schema, 'utf8')) }
  // This comparison also checks that the product inventory and the exported
  // PG18 snapshot contain the same rows, counters, schema and large objects.
  await db.verifyRestoredDatabase(source, report, await mkdtemp(join(folder, 'source-check-')), 'source18', dump)
  await db.verifyDatabaseBackup(dump, report, await mkdtemp(join(folder, 'archive-check-')), randomUUID(), true)
  const readable = await db.exportReadableDatabase(dump, report, await mkdtemp(join(folder, 'readable-')))
  const sql = readable.find(item => item.name === 'database.sql')
  assert.ok(sql)
  const restored = `incudal_restore_${randomUUID().replaceAll('-', '')}`
  await db.createBackupRestoreDatabase(restored)
  try {
    await withRestoreProcessIsolation(restored, captured.metadata.postgresMajor,
      () => db.restoreDatabaseSql(sql.path, restored))
    await db.verifyRestoredDatabase(restored, report, await mkdtemp(join(folder, 'sql-check-')), 'sql18', dump)
  } finally { await db.localDatabaseAdmin(`DROP DATABASE ${db.quoteIdentifier(restored)} WITH (FORCE);`) }
  console.log(`PASS: PG${captured.metadata.postgresMajor} server / PG18 producer restores native archive and readable SQL with complete source integrity and protected client credentials.`)
}

const originalUrl = process.env.DATABASE_URL
const connection = db.postgresConnection()
const suffix = randomUUID().replace(/-/g, '')
const source = `incudal_check_${suffix}`, restored = `incudal_restore_${suffix}`
const role = `incudal_integrity_role_${suffix.slice(0, 16)}`
const directory = await mkdtemp('/var/tmp/incudal-integrity-')
const q = db.quoteIdentifier
let sourceCreated = false, restoredCreated = false, roleCreated = false
try {
  await db.localDatabaseAdmin(`CREATE ROLE ${q(role)} NOLOGIN;`); roleCreated = true
  await db.createBackupRestoreDatabase(source); sourceCreated = true
  await db.pgQuery(`
    CREATE TABLE _prisma_migrations (migration_name text, checksum text, finished_at timestamptz, rolled_back_at timestamptz);
    INSERT INTO _prisma_migrations VALUES ('fixture',repeat('a',64),now(),NULL);
    CREATE TABLE ledger (id bigint, amount numeric(30,8), note text, payload jsonb, bytes bytea, happened_at timestamptz, labels integer[], raw_json json);
    INSERT INTO ledger VALUES (9223372036854775807,0.00000001,'中文😀 '' "', '{"a":[1,null,"中"]}',decode('0001ff','hex'),'2026-10-20 13:14:15.123456+08','[2:3]={1,2}'::integer[], '{ "x": 1, "x": 2 }'::json);
    INSERT INTO ledger SELECT * FROM ledger;
    INSERT INTO ledger VALUES (NULL,99999999999999999999.12345678,NULL,NULL,NULL,NULL,NULL,NULL);
    CREATE SCHEMA "edge schema";
    CREATE TYPE "edge schema".state AS ENUM ('new','paid');
    CREATE TABLE "edge schema"."quoted.table" (id bigserial PRIMARY KEY, state "edge schema".state DEFAULT 'paid');
    INSERT INTO "edge schema"."quoted.table" DEFAULT VALUES;
    CREATE VIEW ledger_view AS SELECT amount FROM ledger;
    CREATE MATERIALIZED VIEW ledger_summary AS SELECT count(*) AS records FROM ledger;
    CREATE TABLE partitioned (id integer, amount numeric) PARTITION BY RANGE (id);
    CREATE TABLE partition_leaf PARTITION OF partitioned FOR VALUES FROM (0) TO (10);
    INSERT INTO partitioned VALUES (1,1.01),(2,2.02);
    CREATE TABLE concurrent_ledger (id bigserial PRIMARY KEY, amount numeric NOT NULL DEFAULT 0.01);
    CREATE TABLE financial_integrity_seals (kind text,record_id text,signature text);
  `,[],source)
  const user=q(connection.user)
  const grantSql=`GRANT USAGE ON SCHEMA public,"edge schema" TO ${user};GRANT SELECT,INSERT,UPDATE,DELETE ON ALL TABLES IN SCHEMA public,"edge schema" TO ${user};GRANT USAGE,SELECT ON ALL SEQUENCES IN SCHEMA public,"edge schema" TO ${user};REVOKE INSERT,UPDATE,DELETE ON _prisma_migrations FROM ${user};`
  await db.pgQuery(grantSql,[],source)
  await exec('/usr/sbin/runuser', ['-u', 'postgres', '--', 'psql', '-X', '-v', 'ON_ERROR_STOP=1', '-p', connection.url.port || '5432', '-d', source, '-c', `GRANT SELECT ON public.ledger TO ${q(role)};`])
  const query=(sql,args=[])=>db.pgRecoveryTransaction(tx=>tx(sql,args),source)
  const [{ oid }] = await query("SELECT lo_from_bytea(0,decode(repeat('ab',5000),'hex')) AS oid")
  let writing = true
  const writer = (async () => {
    while (writing) { await query('INSERT INTO concurrent_ledger DEFAULT VALUES'); await new Promise(resolve => setTimeout(resolve, 40)) }
  })()
  const dump = join(directory, 'database.dump')
  let captured
  try { captured = await db.captureDatabaseBackup(dump, directory, source) } finally { writing = false; await writer }
  const concurrent = captured.report.tables.find(table => table.name === 'concurrent_ledger')
  const [{ count }] = await query('SELECT count(*)::text AS count FROM concurrent_ledger')
  assert.ok(BigInt(count) > BigInt(concurrent.rows), 'fixture must commit writes after the exported snapshot')
  assert.equal(captured.report.tables.find(table => table.name === 'ledger').rows, '3')
  assert.equal(captured.report.largeObjects.objects, '1')
  const globals = await readFile(captured.globals, 'utf8')
  assert.ok(globals.includes(role), 'global role definitions must be preserved')
  const schemaSql = join(directory, 'archive-schema.sql')
  await exec('pg_restore', ['--schema-only', '--file', schemaSql, dump])
  assert.ok((await readFile(schemaSql, 'utf8')).includes(`TO ${role}`), 'table grants must be preserved in the full archive')
  await db.verifyDatabaseBackup(dump, captured.report, directory, randomUUID(), true)
  const readableSql = await db.exportReadableDatabase(dump, captured.report, directory)
  assert.equal(readableSql.filter(file => file.name.startsWith('tables/')).length, captured.report.tables.length)
  assert.ok(readableSql.some(file => file.name === 'tables/edge%20schema/quoted%2Etable.sql'))
  const fullSql = readableSql.find(file => file.name === 'database.sql')
  assert.ok((await readFile(fullSql.path, 'utf8')).includes('CREATE TABLE public.ledger'))
  // Restore the human-readable full SQL to another disposable database, without the live CREATE DATABASE/role mapping.
  const sqlDatabase = `incudal_restore_${randomUUID().replaceAll('-','')}`
  // Restore requires the root-retained identity of the installed live database,
  // while the actual archive remains from the isolated fixture source.
  process.env.DATABASE_URL=originalUrl
  await db.createBackupRestoreDatabase(sqlDatabase)
  try {
    await withRestoreProcessIsolation(sqlDatabase, captured.metadata.postgresMajor,
      () => db.restoreDatabaseSql(fullSql.path, sqlDatabase))
    const compareDir = await mkdtemp(join(directory, 'sql-verify-'))
    await db.verifyRestoredDatabase(sqlDatabase, captured.report, compareDir, 'sql')
  } finally { await db.localDatabaseAdmin(`DROP DATABASE ${q(sqlDatabase)} WITH (FORCE);`) }
  console.log('PASS: every table has readable SQL derived from the same archive; full SQL restores into an isolated database with matching integrity.')
  console.log('PASS: full shared-snapshot backup restores despite concurrent fixture writes; schema, every table, duplicate rows, numeric/Unicode/binary values, partitions, materialized view, large objects and authorization archive verified.')
  await verifyPg18ProducedArchive(source, directory)
  {
    const archive = await import(process.env.INTEGRITY_ARCHIVE_MODULE || '/opt/incudal/server/dist/services/platform-backup-archive.js')
    const report = join(directory, 'database-integrity.json'), env = join(directory, 'runtime.env')
    await writeFile(report, JSON.stringify(captured.report), { mode: 0o600 })
    await writeFile(env, 'ENCRYPTION_KEY=isolated-drill-placeholder\n', { mode: 0o600 })
    const encrypted = join(directory, 'payload.enc'), password = randomUUID()
    const manifest = await archive.encryptBackup([{ name: 'database.dump', path: dump }, { name: 'database-globals.sql', path: captured.globals }, { name: 'database-integrity.json', path: report }, { name: 'runtime.env', path: env }], { format: 1, id: randomUUID(), installationId: randomUUID(), version: '1.6.8', createdAt: new Date().toISOString(), migrationHash: captured.metadata.migrationHash, postgresMajor: captured.metadata.postgresMajor, databaseBytes: captured.metadata.bytes }, password, encrypted)
    const decoded = await archive.decryptBackup(encrypted, password, join(directory, 'decoded'))
    assert.deepEqual(decoded.manifest, manifest)
    assert.ok(decoded.zipPath)
    assert.equal((await readFile(decoded.zipPath)).readUInt32LE(0), 0x04034b50)
    const verification = await mkdtemp(join(directory, 'zip-verify-'))
    await db.verifyDatabaseBackup(decoded.files.get('database.dump'), JSON.parse(await readFile(decoded.files.get('database-integrity.json'), 'utf8')), verification, randomUUID(), true)
    console.log('PASS: encrypted ZIP/ZIP64 decrypts to a standard ZIP and its complete database restores with all integrity checks matched.')
  }

  await db.createBackupRestoreDatabase(restored); restoredCreated = true
  await db.restoreDatabase(dump, restored)
  await db.pgQuery('UPDATE ledger SET amount=amount+1 WHERE id IS NULL', [], restored)
  await assert.rejects(db.verifyRestoredDatabase(restored, captured.report, directory, 'tampered-rows'), /OSS_DATABASE_INTEGRITY_MISMATCH/)
  console.log('PASS: changed financial value with unchanged row count is rejected.')
  await db.pgQuery('UPDATE ledger SET amount=amount-1 WHERE id IS NULL', [], restored)
  await db.pgQuery('UPDATE ledger SET labels=ARRAY[1,2] WHERE id IS NOT NULL', [], restored)
  await assert.rejects(db.verifyRestoredDatabase(restored, captured.report, directory, 'tampered-array-bounds'), /OSS_DATABASE_INTEGRITY_MISMATCH/)
  console.log('PASS: changed array lower bounds with identical elements are rejected.')
  await db.pgQuery("UPDATE ledger SET labels='[2:3]={1,2}'::integer[] WHERE id IS NOT NULL", [], restored)
  const sequence = captured.report.sequences.find(item => item.schema === 'edge schema')
  await db.pgQuery('SELECT setval($1::regclass,$2::bigint,true)', [sequence.reference, '999999999'], restored)
  await assert.rejects(db.verifyRestoredDatabase(restored, captured.report, directory, 'tampered-sequence'), /OSS_DATABASE_INTEGRITY_MISMATCH/)
  console.log('PASS: incorrect sequence counter is rejected.')
  await db.pgQuery('SELECT setval($1::regclass,$2::bigint,$3::boolean)', [sequence.reference, sequence.lastValue, sequence.isCalled], restored)
  await db.pgRecoveryTransaction(tx=>tx("SELECT lo_put($1,0,decode('ff','hex'))", [oid]), restored)
  await assert.rejects(db.verifyRestoredDatabase(restored, captured.report, directory, 'tampered-large-object'), /OSS_DATABASE_INTEGRITY_MISMATCH/)
  console.log('PASS: damaged large-object content is rejected.')
  await db.pgQuery('DROP TABLE "edge schema"."quoted.table"', [], restored)
  await assert.rejects(db.verifyRestoredDatabase(restored, captured.report, directory, 'missing-table'), /OSS_DATABASE_INTEGRITY_MISMATCH/)
  console.log('PASS: missing table is rejected.')
  await exec('/usr/sbin/runuser', ['-u', 'postgres', '--', 'psql', '-X', '-v', 'ON_ERROR_STOP=1', '-p', connection.url.port || '5432', '-d', source, '-c', 'CREATE FOREIGN DATA WRAPPER fixture_fdw; CREATE SERVER fixture_server FOREIGN DATA WRAPPER fixture_fdw; CREATE FOREIGN TABLE foreign_fixture (id integer) SERVER fixture_server;'])
  const foreign = await mkdtemp(join(directory, 'foreign-'))
  await assert.rejects(db.captureDatabaseBackup(join(foreign, 'database.dump'), foreign, source), /OSS_DATABASE_FOREIGN_TABLE_UNSUPPORTED/)
  console.log('PASS: unsupported foreign-table data is refused before publishing a backup.')
} finally {
  process.env.DATABASE_URL = originalUrl
  if (restoredCreated) await db.localDatabaseAdmin(`DROP DATABASE ${q(restored)} WITH (FORCE);`)
  if (sourceCreated) await db.localDatabaseAdmin(`DROP DATABASE ${q(source)} WITH (FORCE);`)
  if (roleCreated) await db.localDatabaseAdmin(`DROP ROLE ${q(role)};`)
  assert.ok(directory.startsWith('/var/tmp/incudal-integrity-'))
  await rm(directory, { recursive: true, force: true })
}
