import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { mkdtemp, readFile, rm, writeFile, symlink } from 'node:fs/promises'
import { join, resolve, sep } from 'node:path'
import { execFile } from 'node:child_process'
import { promisify } from 'node:util'
import { defaultImagePreloadTargets, preloadDefaultSystemImages, readImagePreloadState, writeImagePreloadState } from '../src/services/system-image-preload.js'

const logs = resolve('../logs'), directory = await mkdtemp(join(logs, 'default-image-preload-'))
assert.ok(resolve(directory).startsWith(logs + sep))
process.env.SYSTEM_IMAGE_CACHE_DIR = directory
const images = [
  { remoteAlias: 'images:debian/13/cloud', architecture: 'x86_64', instanceType: 'both' },
  { remoteAlias: 'images:debian/13/cloud/arm64', architecture: 'aarch64', instanceType: 'both' }
]
const sha = (bytes: Buffer) => createHash('sha256').update(bytes).digest('hex')
const archives = Object.fromEntries(['amd64', 'arm64'].map(arch => {
  const metadata = Buffer.from('first install metadata ' + arch), root = Buffer.from('first install container ' + arch), vm = Buffer.from('first install vm ' + arch)
  return [arch, { metadata, root, vm }]
}))
const source = { products: Object.fromEntries(Object.entries(archives).map(([arch, files]) => [arch, { arch, aliases: 'debian/13/cloud', versions: { fixed: { items: {
  metadata: { ftype: 'incus.tar.xz', path: `images/${arch}/metadata.tar.xz`, sha256: sha(files.metadata), size: files.metadata.length,
    combined_rootxz_sha256: sha(Buffer.concat([files.metadata, files.root])), 'combined_disk-kvm-img_sha256': sha(Buffer.concat([files.metadata, files.vm])) },
  root: { ftype: 'root.tar.xz', path: `images/${arch}/rootfs.tar.xz`, sha256: sha(files.root), size: files.root.length },
  vm: { ftype: 'disk-kvm.img', path: `images/${arch}/disk.img`, sha256: sha(files.vm), size: files.vm.length }
} } } }])) }
const originalFetch = globalThis.fetch
let reads = 0
globalThis.fetch = (async (input: unknown) => {
  reads++; const url = String(input)
  if (url.endsWith('/streams/v1/images.json')) return Response.json(source)
  for (const [arch, files] of Object.entries(archives)) {
    if (url.endsWith(`/${arch}/metadata.tar.xz`)) return new Response(files.metadata)
    if (url.endsWith(`/${arch}/rootfs.tar.xz`)) return new Response(files.root)
    if (url.endsWith(`/${arch}/disk.img`)) return new Response(files.vm)
  }
  throw Error('unexpected source')
}) as typeof fetch
try {
  const defaultsSql = await readFile('prisma/migrations/20260619193000_refresh_default_system_images/migration.sql', 'utf8')
  const defaults = [...defaultsSql.matchAll(/\('[^']*', '(images:[^']+)', 'Linux', '(x86_64|aarch64)', '(container|vm|both)'/g)]
    .map(row => ({ remoteAlias: row[1], architecture: row[2], instanceType: row[3] }))
  const allDefaults = defaultImagePreloadTargets(defaults)
  assert.equal(allDefaults.length, 88, 'every currently offered default architecture/type is prepared')
  assert.equal(allDefaults.filter(x => x.architecture === 'x86_64').length, 48)
  assert.equal(allDefaults.filter(x => x.architecture === 'aarch64').length, 40, 'container-only ARM entries do not invent VM targets')
  assert.equal(defaultImagePreloadTargets([...images, images[0], { ...images[0], hidden: true }, { ...images[0], remoteAlias: 'images:debian/11/cloud' }]).length, 4)
  assert.throws(() => defaultImagePreloadTargets([{ ...images[0], remoteAlias: 'images:debian/13/cloud/arm64' }]), /ARCHITECTURE_MISMATCH/)
  assert.throws(() => defaultImagePreloadTargets([{ ...images[0], instanceType: 'invalid' }]), /TARGET_INVALID/)
  const snapshots: any[] = []
  const first = await preloadDefaultSystemImages(images, { progress: async state => { snapshots.push(state); await writeImagePreloadState(state) } })
  assert.equal(first.phase, 'complete'); assert.equal(first.total, 4); assert.equal(first.completed, 4)
  assert.deepEqual(await readImagePreloadState(), first)
  assert.equal(snapshots[0].phase, 'running'); assert.equal(snapshots[0].completed, 0)
  assert.ok(snapshots.slice(0, -1).every(x => x.phase === 'running'))
  assert.equal(snapshots.at(-1).phase, 'complete')
  const initialReads = reads
  globalThis.fetch = (async () => { throw Error('first-install images must remain usable with upstream disconnected') }) as typeof fetch
  const again = await preloadDefaultSystemImages(images)
  assert.equal(again.phase, 'complete'); assert.equal(again.completed, 4); assert.equal(reads, initialReads)
  const program = `import {preloadDefaultSystemImages} from './src/services/system-image-preload.ts'; globalThis.fetch=async()=>{throw Error('upstream download forbidden')}; const state=await preloadDefaultSystemImages(${JSON.stringify(images)}); if(state.phase!=='complete'||state.completed!==4)throw Error('all defaults not available from original cache')`
  await promisify(execFile)(process.execPath, ['--import', 'tsx', '--input-type=module', '-e', program], { cwd: process.cwd(), env: process.env, timeout: 30000 })
  const deferred = join(directory, 'deferred-install')
  const deferProgram = `globalThis.fetch=async()=>{throw Error('deferred install cannot download')};process.argv=['node','preload-default-system-images','--defer'];await import('./src/scripts/preload-default-system-images.ts')`
  await promisify(execFile)(process.execPath, ['--import', 'tsx', '--input-type=module', '-e', deferProgram], { cwd: process.cwd(), env: { ...process.env, NODE_ENV: 'test', SYSTEM_IMAGE_CACHE_DIR: deferred }, timeout: 30000 })
  const deferredState = JSON.parse(await readFile(join(deferred, 'preload-state.json'), 'utf8'))
  assert.equal(deferredState.phase, 'deferred'); assert.equal(deferredState.completed, 0)
  const failed = await preloadDefaultSystemImages(images, { available: async () => true, cache: async () => { throw Error('SYSTEM_IMAGE_HASH_MISMATCH') } })
  assert.equal(failed.phase, 'failed'); assert.equal(failed.failures.length, 4); assert.equal(failed.completed, 0)
  const unknown = await preloadDefaultSystemImages(images, { available: async () => null, cache: async () => { throw Error('SYSTEM_IMAGE_CATALOG_UNAVAILABLE') } })
  assert.equal(unknown.phase, 'failed'); assert.equal(unknown.unavailable, 0)
  const mismatch = await preloadDefaultSystemImages(images, { available: async () => true, cache: async () => ({ version: 1, alias: 'images:wrong/cloud', architecture: 'x86_64', type: 'container', fingerprint: 'a'.repeat(64), parts: [] }) })
  assert.equal(mismatch.phase, 'failed'); assert.equal(mismatch.completed, 0)
  const absent = await preloadDefaultSystemImages(images, { available: async () => false })
  assert.equal(absent.phase, 'failed', 'an entirely unavailable catalog cannot complete installation')
  const controller = new AbortController(); controller.abort()
  assert.equal((await preloadDefaultSystemImages(images, { signal: controller.signal })).phase, 'failed')
  await assert.rejects(preloadDefaultSystemImages([]), /CATALOG_EMPTY/)
  const marker = join(directory, 'preload-state.json'), before = await readFile(marker)
  await writeFile(marker, '{invalid')
  await assert.rejects(readImagePreloadState()); await assert.rejects(writeImagePreloadState(first))
  await writeFile(marker, before)
  const outer = join(directory, 'protected-original.json'); await writeFile(outer, before)
  await rm(marker)
  try {
    await symlink(outer, marker, 'file')
    await assert.rejects(writeImagePreloadState(first))
    assert.deepEqual(await readFile(outer), before)
  } catch (error) { if (process.platform !== 'win32' || !['EPERM', 'EACCES'].includes((error as NodeJS.ErrnoException).code || '')) throw error }
  const installer = await readFile('../scripts/install-panel.sh', 'utf8')
  const fresh = installer.slice(installer.indexOf('\ndo_install()'), installer.indexOf('\nmain()'))
  assert.ok(fresh.indexOf('configure_initial_system_images ||') > fresh.indexOf('run_migrations ||'))
  assert.ok(fresh.indexOf('configure_initial_system_images ||') < fresh.indexOf('start_service ||'))
  assert.ok(fresh.indexOf('configure_initial_system_images ||') < fresh.indexOf('show_result ||'))
  const upgrade = installer.slice(installer.indexOf('\ndo_upgrade()'), installer.indexOf('\ndo_uninstall()'))
  assert.ok(upgrade.includes('preload_default_system_images --resume') && !upgrade.includes('preload_default_system_images --fresh'))
  console.log('PASS optional first-install images: full architecture/type plan, durable state, upstream-free reuse across processes, explicit download failure/cancellation and original-cache preservation')
} finally { globalThis.fetch = originalFetch; assert.ok(resolve(directory).startsWith(logs + sep)); await rm(directory, { recursive: true, force: true }) }
