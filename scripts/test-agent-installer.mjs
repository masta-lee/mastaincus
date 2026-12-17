import { existsSync, mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve, sep } from 'node:path'
import { fileURLToPath } from 'node:url'
import { spawnSync } from 'node:child_process'

const root = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const temporaryRoot = resolve(process.env.PAYINCUS_TEST_TEMP_DIR || tmpdir())
const work = mkdtempSync(join(temporaryRoot, 'payincus-agent-installer-'))
const bash = process.platform === 'win32' ? 'C:/Program Files/Git/bin/bash.exe' : 'bash'
if (process.platform === 'win32' && !existsSync(bash)) throw new Error('Git Bash is required for the isolated installer test')
const env = Object.fromEntries(Object.entries(process.env).filter(([key]) =>
  !key.startsWith('INCUDAL_') && !['BASH_ENV', 'ENV', 'SHELLOPTS', 'BASHOPTS'].includes(key)))
try {
  // Windows forks are expensive with the enlarged companion/rollback coverage.
  // Split only the fixture, keeping the original per-process outer budget and
  // every product network/probe/upgrade limit. No group is skipped or retried.
  const knownGroups = ['initial', 'original', 'companion', 'locking', 'rollback', 'dry', 'supervisor-only', 'supervisor-only-identity', 'supervisor-only-failures', 'shared-lock']
  const boundedWindowsGroups = ['initial', 'original', 'companion-packages', 'companion-probe', 'locking-owner', 'locking-state', 'rollback', 'dry', 'supervisor-only', 'supervisor-only-identity', 'supervisor-only-failures', 'shared-lock']
  const acceptedGroups = new Set([...knownGroups, ...boundedWindowsGroups])
  const args = process.argv.slice(2)
  if (args.length && (args.length !== 2 || args[0] !== '--group')) throw new Error('Use --group with a comma-separated known installer fixture group list')
  const groups = args.length ? args[1].split(',') : process.platform === 'win32' ? boundedWindowsGroups : ['all']
  if (args.length && (!groups.length || groups.some(group => !acceptedGroups.has(group)) || new Set(groups).size !== groups.length)) throw new Error('Unknown or duplicate installer fixture group')
  for (const parent of ['companion', 'locking']) if (groups.includes(parent) && groups.some(group => group.startsWith(parent + '-'))) throw new Error('Overlapping installer fixture groups')
  for (const group of groups) {
    const result = spawnSync(bash, ['scripts/test-agent-installer.sh', work.replaceAll('\\', '/'), group], {
      cwd: root, env, encoding: 'utf8', timeout: 300_000, maxBuffer: 4 * 1024 * 1024,
    })
    process.stdout.write(result.stdout ?? '')
    process.stderr.write(result.stderr ?? '')
    if (result.error) throw result.error
    if (result.status !== 0) throw new Error(`Isolated Agent installer group ${group} failed (${result.status ?? result.signal})`)
  }
} finally {
  const target = resolve(work)
  if (!target.startsWith(temporaryRoot + sep) || !target.includes('payincus-agent-installer-')) {
    throw new Error('Refusing to clean an unexpected test directory')
  }
  rmSync(target, { recursive: true, force: true })
}
