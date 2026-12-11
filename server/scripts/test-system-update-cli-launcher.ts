import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { assertProductionUpdateCliLauncher, startProductionUpdateCliTask } from '../src/lib/system-update-cli-launcher.js'

const helper = '/usr/local/libexec/incudal/incudal-online-task'
const systemctl = '/usr/bin/systemctl'
const fragment = '/etc/systemd/system/incudal-online-update@.service'
const databaseHelper = '/usr/local/libexec/incudal/database-secure-task'
const databaseDropInDirectory = fragment + '.d'
const databaseDropIn = databaseDropInDirectory + '/zz-database-security.conf'
const databaseInstaller = readFileSync(new URL('../../scripts/install-platform-backup.sh', import.meta.url), 'utf8')
const installedDropIn = databaseInstaller.match(/cat > "\/etc\/systemd\/system\/\$unit\.d\/zz-database-security\.conf" <<EOF\r?\n([\s\S]*?)\r?\nEOF/)
assert.ok(installedDropIn, 'the retained launcher fixture must come from the actual installer')
const databaseDropInSource = installedDropIn[1].replace(/\r\n/g, '\n').replace(/\$operation\b/g, 'update') + '\n'
const app = '/opt/incudal/releases/v1.8.19-fixture'
const ready = { LoadState: 'loaded', FragmentPath: fragment, DropInPaths: '', User: 'root', Group: 'root',
  WorkingDirectory: '/opt/incudal', RootDirectory: '', RootImage: '', ExecStartPre: '', ExecStartPost: '', ExecCondition: '',
  ExecStart: '{ path=' + helper + ' ; argv[]=' + helper + ' update 1 ; ignore_errors=no ; pid=0 ; }' }

function fixture(options: { uid?: number; environment?: Record<string, string>; file?: string; metadata?: Record<string, unknown>;
  properties?: Record<string, string>; acknowledgement?: string; current?: string; helperSource?: string;
  database?: boolean; databaseSource?: string; dropInSource?: string; omittedProperties?: string[] } = {}) {
  const calls: { file: string; args: string[] }[] = []
  const deps = {
    uid: () => options.uid ?? 0,
    environment: () => options.environment || {},
    lstat: async (path: string) => ({ uid: 0, gid: 0, mode: path === databaseDropIn ? 0o644 : 0o755, nlink: 1,
      isFile: () => [helper, systemctl, fragment, databaseHelper, databaseDropIn, app + '/deploy/incudal-online-task.sh.example'].includes(path),
      isDirectory: () => ![helper, systemctl, fragment, databaseHelper, databaseDropIn, app + '/deploy/incudal-online-task.sh.example'].includes(path),
      ...(options.file === path ? options.metadata : {}) }) as any,
    realpath: async (path: string) => path === '/opt/incudal/current' ? options.current || app : path === '/opt/incudal' ? app : path,
    readFile: async (path: string) => Buffer.from(path === helper ? options.helperSource ?? 'reviewed helper source' :
      path === databaseHelper ? options.databaseSource ?? 'reviewed helper source' :
      path === databaseDropIn ? options.dropInSource ?? databaseDropInSource : 'reviewed helper source'),
    execute: async (file: string, args: string[]) => {
      calls.push({ file, args })
      if (file === helper) { assert.deepEqual(args, ['verify-runtime']); return options.acknowledgement ?? 'INCUDAL_SEALED_RUNTIME_VERIFIED\n' }
      assert.equal(file, systemctl)
      if (args[0] === 'show') {
        assert.equal(args[1], 'incudal-online-update@1.service', 'readiness must not start an existing task')
        const database = options.database ? { DropInPaths: databaseDropIn, ExecStart: ready.ExecStart.replaceAll(helper, databaseHelper) } : {}
        return Object.entries({ ...ready, ...database, ...options.properties }).filter(([key]) =>
          !options.omittedProperties?.includes(key)).map(([key, value]) => key + '=' + value).join('\n')
      }
      assert.equal(args[0], 'start')
      return ''
    }
  }
  return { calls, deps }
}

const valid = fixture()
await assertProductionUpdateCliLauncher(app, '/opt/incudal', valid.deps)
assert.deepEqual(valid.calls.map(call => call.file), [helper, systemctl])
await startProductionUpdateCliTask(73, valid.deps)
assert.deepEqual(valid.calls.at(-1), { file: systemctl, args: ['start', '--no-block', 'incudal-online-update@73.service'] })

const database = fixture({ database: true })
await assertProductionUpdateCliLauncher(app, '/opt/incudal', database.deps)
await startProductionUpdateCliTask(74, database.deps)
assert.deepEqual(database.calls.at(-1), { file: systemctl, args: ['start', '--no-block', 'incudal-online-update@74.service'] })
for (const retained of [false, true]) {
  const emptyArrays = fixture({ database: retained,
    omittedProperties: ['ExecStartPre', 'ExecStartPost', 'ExecCondition', ...(retained ? [] : ['DropInPaths'])] })
  await assertProductionUpdateCliLauncher(app, '/opt/incudal', emptyArrays.deps)
  assert.ok(emptyArrays.calls.every(call => call.args[0] !== 'start'))
}
for (const missing of ['LoadState', 'FragmentPath', 'User', 'Group', 'WorkingDirectory', 'RootDirectory', 'RootImage', 'ExecStart']) {
  const required = fixture({ omittedProperties: [missing] })
  await assert.rejects(assertProductionUpdateCliLauncher(app, '/opt/incudal', required.deps), /fixed root launcher/)
  assert.ok(required.calls.every(call => call.args[0] !== 'start'))
}
const missingRetainedOverride = fixture({ database: true, omittedProperties: ['DropInPaths'] })
await assert.rejects(assertProductionUpdateCliLauncher(app, '/opt/incudal', missingRetainedOverride.deps), /fixed root launcher/)
for (const options of [
  { databaseSource: 'changed executable' }, { dropInSource: databaseDropInSource + 'ExecStartPre=/tmp/hook\n' },
  { dropInSource: databaseDropInSource.replace('update %i', 'update %i extra') },
  { dropInSource: databaseDropInSource.replace('120min', '999min') },
  ...[databaseHelper, databaseDropIn, databaseDropInDirectory].flatMap(file => [
    { file, metadata: { uid: 1000 } }, { file, metadata: { gid: 1000 } }, { file, metadata: { mode: 0o777 } },
    { file, metadata: { isFile: () => false, isDirectory: () => false } }]),
  { file: databaseHelper, metadata: { nlink: 2 } }, { file: databaseDropIn, metadata: { nlink: 2 } },
  { file: databaseHelper, metadata: { mode: 0o4755 } },
  { properties: { DropInPaths: databaseDropIn + ' ' + databaseDropIn } },
  { properties: { DropInPaths: databaseDropIn + ' /tmp/override.conf' } },
  { properties: { ExecStart: ready.ExecStart } }, { properties: { ExecStartPre: '/tmp/hook' } }
]) {
  const target = fixture({ database: true, ...options })
  await assert.rejects(assertProductionUpdateCliLauncher(app, '/opt/incudal', target.deps), /Untrusted production database|fixed root launcher/)
  assert.ok(target.calls.every(call => call.args[0] !== 'start'), 'an altered retained database launcher must never dispatch a task')
}

for (const options of [{ uid: 1000 }, { environment: { SYSTEM_UPDATE_USE_SYSTEMD: 'false' } },
  { file: helper, metadata: { uid: 1000 } }, { file: helper, metadata: { gid: 1000 } },
  { file: helper, metadata: { mode: 0o775 } }, { file: helper, metadata: { nlink: 2 } },
  { file: helper, metadata: { mode: 0o4755 } },
  { file: helper, metadata: { isFile: () => false } }, { file: '/usr/local/libexec/incudal', metadata: { mode: 0o777 } },
  { file: '/usr/local', metadata: { isDirectory: () => false } },
  { file: systemctl, metadata: { mode: 0o664 } }, { file: fragment, metadata: { uid: 1000 } }]) {
  const target = fixture(options)
  await assert.rejects(assertProductionUpdateCliLauncher(app, '/opt/incudal', target.deps), /require root|Untrusted/)
  assert.equal(target.calls.length, 0, 'untrusted launcher cannot execute before task creation')
}
for (const properties of [{ LoadState: 'not-found' }, { FragmentPath: '/tmp/update.service' }, { DropInPaths: '/tmp/override.conf' },
  { User: 'incudal' }, { Group: 'incudal' }, { WorkingDirectory: app }, { RootDirectory: '/tmp/other-root' }, { RootImage: '/tmp/image' },
  { ExecStart: '{ path=/usr/bin/node ; argv[]=/usr/bin/node unsigned-worker.js ; }' },
  { ExecStart: ready.ExecStart.replace('update 1 ;', 'update 1 extra ;') }, { ExecStart: ready.ExecStart + ready.ExecStart }]) {
  const target = fixture({ properties })
  await assert.rejects(assertProductionUpdateCliLauncher(app, '/opt/incudal', target.deps), /fixed root launcher/)
  assert.ok(target.calls.every(call => call.args[0] !== 'start'), 'invalid unit may be inspected but never started')
}
for (const properties of [{ ExecStartPre: '/tmp/untrusted' }, { ExecStartPost: '/tmp/untrusted' }, { ExecCondition: '/tmp/untrusted' }]) {
  const target = fixture({ properties })
  await assert.rejects(assertProductionUpdateCliLauncher(app, '/opt/incudal', target.deps), /fixed root launcher/)
  assert.ok(target.calls.every(call => call.args[0] !== 'start'))
}
for (const options of [{ helperSource: 'different helper source' },
  { file: app + '/deploy/incudal-online-task.sh.example', metadata: { uid: 1000 } }]) {
  const target = fixture(options)
  await assert.rejects(assertProductionUpdateCliLauncher(app, '/opt/incudal', target.deps), /Untrusted production update helper source/)
  assert.equal(target.calls.length, 0)
}
for (const acknowledgement of ['', 'INCUDAL_SEALED_RUNTIME_VERIFIED\nextra', 'INCUDAL_UNSEALED']) {
  const target = fixture({ acknowledgement })
  await assert.rejects(assertProductionUpdateCliLauncher(app, '/opt/incudal', target.deps), /runtime verification failed/)
  assert.equal(target.calls.length, 1)
}
const stale = fixture({ current: '/opt/incudal/releases/other' })
await assert.rejects(assertProductionUpdateCliLauncher(app, '/opt/incudal', stale.deps), /does not match the current release/)
assert.equal(stale.calls.length, 0)
const writableRelease = fixture({ file: app, metadata: { mode: 0o777 } })
await assert.rejects(assertProductionUpdateCliLauncher(app, '/opt/incudal', writableRelease.deps), /Untrusted current release parent/)
assert.equal(writableRelease.calls.length, 0)
const unsupported = fixture()
await assert.rejects(assertProductionUpdateCliLauncher(app, '/tmp/other', unsupported.deps), /installed systemd launcher/)
assert.equal(unsupported.calls.length, 0)
for (const taskId of [0, -1, 1.5, Number.NaN, Number.MAX_SAFE_INTEGER + 1]) {
  const target = fixture()
  await assert.rejects(startProductionUpdateCliTask(taskId, target.deps), /Invalid production update task id/)
  assert.equal(target.calls.length, 0)
}
console.log('PASS production CLI launcher: sealed runtime, root paths, exact unit, refusal before task and positive task dispatch')
