import { execFile } from 'node:child_process'
import { lstat, readFile, realpath } from 'node:fs/promises'
import { posix } from 'node:path'
import { promisify } from 'node:util'

const helper = '/usr/local/libexec/incudal/incudal-online-task'
const systemctl = '/usr/bin/systemctl'
const unit = 'incudal-online-update@1.service'
const fragment = '/etc/systemd/system/incudal-online-update@.service'
const databaseHelper = '/usr/local/libexec/incudal/database-secure-task'
const databaseDropInDirectory = fragment + '.d'
const databaseDropIn = databaseDropInDirectory + '/zz-database-security.conf'
const databaseDropInSource = '[Service]\nTimeoutStartSec=120min\nExecStart=\nExecStart=' + databaseHelper + ' update %i\n'
const execFileAsync = promisify(execFile)
const rootEnvironment = { PATH: '/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin', LC_ALL: 'C' }

const dependencies = {
  uid: () => process.getuid?.(),
  environment: () => process.env,
  lstat,
  readFile,
  realpath,
  execute: async (file: string, args: string[]) => {
    const result = await execFileAsync(file, args, { env: rootEnvironment, timeout: 60000, maxBuffer: 1024 * 1024 })
    return result.stdout
  }
}

/** CLI and the web updater must enter the same sealed root worker. Validate
 * that path before a durable task is created; never repair or seal it here. */
export async function assertProductionUpdateCliLauncher(appDir: string, installDir: string, deps = dependencies): Promise<void> {
  if (deps.uid() !== 0 || deps.environment().SYSTEM_UPDATE_USE_SYSTEMD === 'false' || installDir !== '/opt/incudal') {
    throw Error('Production command-line updates require root and the installed systemd launcher')
  }
  for (const path of ['/', '/usr', '/usr/bin', '/usr/local', '/usr/local/libexec', '/usr/local/libexec/incudal',
    '/etc', '/etc/systemd', '/etc/systemd/system', helper, systemctl, fragment]) {
    const info = await deps.lstat(path)
    const executable = path === helper || path === systemctl
    const file = executable || path === fragment
    if (info.uid !== 0 || info.gid !== 0 || info.mode & 0o022 ||
        (file ? !info.isFile() || info.nlink !== 1 : !info.isDirectory()) ||
        executable && (info.mode & 0o7777) !== 0o755) {
      throw Error('Untrusted production update launcher')
    }
  }
  let current: string
  try { current = await deps.realpath('/opt/incudal/current') }
  catch (error) {
    if ((error as NodeJS.ErrnoException).code !== 'ENOENT') throw error
    current = await deps.realpath(installDir)
  }
  if (await deps.realpath(appDir) !== current) throw Error('Command-line updater does not match the current release')
  if (current !== installDir && !current.startsWith(installDir + '/releases/')) throw Error('Current release is outside the installation')
  for (let parent = current; ; parent = posix.dirname(parent)) {
    const info = await deps.lstat(parent)
    if (!info.isDirectory() || info.uid !== 0 || info.gid !== 0 || info.mode & 0o022) throw Error('Untrusted current release parent')
    if (parent === '/') break
  }
  const template = current + '/deploy/incudal-online-task.sh.example'
  const source = await deps.lstat(template)
  if (!source.isFile() || source.uid !== 0 || source.gid !== 0 || source.nlink !== 1 || source.mode & 0o022 ||
      !(await deps.readFile(helper)).equals(await deps.readFile(template))) throw Error('Untrusted production update helper source')
  if ((await deps.execute(helper, ['verify-runtime'])).trim() !== 'INCUDAL_SEALED_RUNTIME_VERIFIED') {
    throw Error('Production update runtime verification failed')
  }
  const output = await deps.execute(systemctl, ['show', unit, '-p', 'LoadState', '-p', 'FragmentPath', '-p', 'DropInPaths',
    '-p', 'User', '-p', 'Group', '-p', 'WorkingDirectory', '-p', 'RootDirectory', '-p', 'RootImage', '-p', 'ExecStart',
    '-p', 'ExecStartPre', '-p', 'ExecStartPost', '-p', 'ExecCondition'])
  const properties: Record<string, string> = {}
  for (const line of output.split(/\r?\n/)) {
    const at = line.indexOf('=')
    if (at > 0) properties[line.slice(0, at)] = line.slice(at + 1)
  }
  // systemctl omits empty command/drop-in arrays on some supported versions.
  // Required scalars and the nonempty ExecStart still need explicit values.
  for (const name of ['DropInPaths', 'ExecStartPre', 'ExecStartPost', 'ExecCondition']) {
    if (properties[name] === undefined) properties[name] = ''
  }
  let launcher = helper
  if (properties.DropInPaths === databaseDropIn) {
    for (const path of [databaseDropInDirectory, databaseDropIn, databaseHelper]) {
      const info = await deps.lstat(path)
      const directory = path === databaseDropInDirectory
      if (info.uid !== 0 || info.gid !== 0 || info.mode & 0o022 ||
          (directory ? !info.isDirectory() : !info.isFile() || info.nlink !== 1) ||
          (info.mode & 0o7777) !== (directory || path === databaseHelper ? 0o755 : 0o644)) {
        throw Error('Untrusted production database update launcher')
      }
    }
    if (!(await deps.readFile(databaseHelper)).equals(await deps.readFile(template)) ||
        !(await deps.readFile(databaseDropIn)).equals(Buffer.from(databaseDropInSource))) {
      throw Error('Untrusted production database update launcher source')
    }
    launcher = databaseHelper
  } else if (properties.DropInPaths !== '') {
    throw Error('Production update systemd unit does not use the fixed root launcher')
  }
  const command = properties.ExecStart || ''
  if (properties.LoadState !== 'loaded' || properties.FragmentPath !== fragment ||
      properties.User !== 'root' || properties.Group !== 'root' || properties.WorkingDirectory !== installDir ||
      properties.RootDirectory !== '' || properties.RootImage !== '' ||
      properties.ExecStartPre !== '' || properties.ExecStartPost !== '' || properties.ExecCondition !== '' ||
      !command.includes(`path=${launcher} ;`) || !command.includes(`argv[]=${launcher} update 1 ;`) ||
      (command.match(/\bpath=/g) || []).length !== 1 || (command.match(/argv\[\]=/g) || []).length !== 1) {
    throw Error('Production update systemd unit does not use the fixed root launcher')
  }
}

export async function startProductionUpdateCliTask(taskId: number, deps = dependencies): Promise<void> {
  if (!Number.isSafeInteger(taskId) || taskId <= 0) throw Error('Invalid production update task id')
  await deps.execute(systemctl, ['start', '--no-block', `incudal-online-update@${taskId}.service`])
}
