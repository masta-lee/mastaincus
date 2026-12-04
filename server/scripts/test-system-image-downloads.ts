import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { mkdtemp, readFile, readdir, rm, writeFile, symlink, lstat } from 'node:fs/promises'
import { join, resolve, sep } from 'node:path'
import { execFile } from 'node:child_process'
import { promisify } from 'node:util'
import { setTimeout as sleep } from 'node:timers/promises'
import { cacheSystemImage, imagePartPath, imageCacheDiskFits } from '../src/services/system-image-cache.js'
import { filterAvailableOfficialImages } from '../src/lib/official-image-availability.js'
import { requestSystemImageDownload, runSystemImageDownloads, stopSystemImageDownloads, systemImageDownloadStatus } from '../src/services/system-image-downloads.js'

const logRoot = resolve('../logs'), directory = await mkdtemp(join(logRoot, 'system-image-downloads-'))
process.env.SYSTEM_IMAGE_CACHE_DIR = directory
const sha = (bytes: Buffer) => createHash('sha256').update(bytes).digest('hex')
const images = [
  { remoteAlias: 'images:debian/13/cloud', architecture: 'x86_64', instanceType: 'both' },
  { remoteAlias: 'images:debian/13/cloud/arm64', architecture: 'aarch64', instanceType: 'container' },
  { remoteAlias: 'images:alpine/3.24/cloud', architecture: 'x86_64', instanceType: 'container' }
]
const sourceFiles = new Map<string, Buffer>(), reads = new Map<string, number>()
const products = Object.fromEntries(images.map((image, index) => {
  const metadata = Buffer.from('download-control metadata ' + index), root = Buffer.from('download-control rootfs ' + index), vm = Buffer.from('download-control VM ' + index)
  const leaf = 'images/test-' + index + '/', items = {
    metadata: { ftype: 'incus.tar.xz', path: leaf + 'incus.tar.xz', size: metadata.length, sha256: sha(metadata),
      combined_rootxz_sha256: sha(Buffer.concat([metadata, root])), 'combined_disk-kvm-img_sha256': sha(Buffer.concat([metadata, vm])) },
    root: { ftype: 'root.tar.xz', path: leaf + 'rootfs.tar.xz', size: root.length, sha256: sha(root) },
    vm: { ftype: 'disk-kvm.img', path: leaf + 'disk.img', size: vm.length, sha256: sha(vm) }
  }
  for (const [path, bytes] of [[items.metadata.path, metadata], [items.root.path, root], [items.vm.path, vm]] as const) sourceFiles.set(path, bytes)
  return [String(index), { arch: image.architecture === 'aarch64' ? 'arm64' : 'amd64', aliases: image.remoteAlias.slice(7).replace(/\/arm64$/, ''), versions: { fixed: { items } } }]
}))
const originalFetch = globalThis.fetch
let activeBodies = 0, peakBodies = 0, bodyDelay = 90, corrupt = ''
const sourceFetch = (async (input: unknown, init?: RequestInit) => {
  const url = String(input); assert.ok(url.startsWith('https://images.linuxcontainers.org/'))
  const path = url.slice('https://images.linuxcontainers.org/'.length)
  reads.set(path, (reads.get(path) || 0) + 1)
  if (path === 'streams/v1/images.json') return Response.json({ products })
  const original = sourceFiles.get(path); assert.ok(original)
  const bytes = path === corrupt ? Buffer.alloc(original.length, 7) : original
  let completed = false, timeout: ReturnType<typeof setTimeout> | undefined, abort: (() => void) | undefined
  const finish = () => { if (!completed) { completed = true; activeBodies--; if (timeout) clearTimeout(timeout); if (abort) init?.signal?.removeEventListener('abort', abort) } }
  return new Response(new ReadableStream({
    start(controller) {
      activeBodies++; peakBodies = Math.max(peakBodies, activeBodies)
      abort = () => { if (!completed) { finish(); controller.error(init?.signal?.reason || Error('cancelled')) } }
      init?.signal?.addEventListener('abort', abort, { once: true })
      if (init?.signal?.aborted) { abort(); return }
      const half = Math.ceil(bytes.length / 2); controller.enqueue(bytes.subarray(0, half))
      timeout = setTimeout(() => { if (!completed) { controller.enqueue(bytes.subarray(half)); controller.close(); finish() } }, bodyDelay)
    },
    cancel() { finish() }
  }))
}) as typeof fetch
globalThis.fetch = sourceFetch
async function until(predicate: () => Promise<boolean>, limit = 10000) {
  const deadline = Date.now() + limit
  while (Date.now() < deadline) { if (await predicate()) return; await sleep(20) }
  assert.fail('bounded download observation timed out')
}
try {
  const GiB = 1024 ** 3, MiB = 1024 ** 2
  assert.equal(imageCacheDiskFits(3 * GiB, 2 * GiB, 0), true)
  assert.equal(imageCacheDiskFits(3 * GiB, 2 * GiB, 2 * GiB), false, 'individually fitting parallel downloads cannot consume the service reserve')
  assert.equal(imageCacheDiskFits(768 * MiB, 256 * MiB, 0), true)
  assert.equal(imageCacheDiskFits(767 * MiB, 256 * MiB, 0), false)
  assert.equal(imageCacheDiskFits(NaN, 256 * MiB, 0), false)
  for (const image of images) assert.equal((await systemImageDownloadStatus(image)).status, 'missing')
  await runSystemImageDownloads()
  assert.equal(reads.size, 0, 'listing and an empty worker do not prefetch default images')
  const submitted = await Promise.all(Array.from({ length: 12 }, () => requestSystemImageDownload(images[0])))
  assert.ok(submitted.every(state => state.status === 'queued'))
  assert.equal((await readdir(directory)).filter(name => /^download-state-[a-f0-9]{64}\.json$/.test(name)).length, 1, 'repeated administrator clicks persist one accepted request')
  await requestSystemImageDownload(images[1]); await requestSystemImageDownload(images[2])
  assert.equal(reads.size, 0, 'acceptance completes before the worker starts network IO')
  await runSystemImageDownloads()
  await until(async () => (await systemImageDownloadStatus(images[0])).downloadedBytes > 0)
  assert.equal((await systemImageDownloadStatus(images[2])).status, 'queued', 'at most two image jobs download at once')
  await until(async () => {
    await runSystemImageDownloads()
    return (await Promise.all(images.map(systemImageDownloadStatus))).every(state => state.status === 'ready')
  })
  await stopSystemImageDownloads()
  assert.ok(peakBodies <= 2, 'two jobs also bound the actual simultaneous response streams')
  for (const index of [0, 1, 2]) assert.equal(reads.get('images/test-' + index + '/incus.tar.xz'), 1)
  const first = await cacheSystemImage(images[0].remoteAlias, images[0].architecture, 'container')
  const rootPath = await imagePartPath(first.parts[1]), originalRoot = await readFile(rootPath)
  const snapshot = JSON.stringify([...reads])
  globalThis.fetch = (async () => { assert.fail('a downloaded image must not request the upstream catalog or files') }) as typeof fetch
  assert.equal((await filterAvailableOfficialImages(images)).length, 3)
  assert.equal((await requestSystemImageDownload(images[0])).status, 'ready')
  await cacheSystemImage(images[0].remoteAlias, images[0].architecture, 'container')
  assert.equal(JSON.stringify([...reads]), snapshot)
  const offline = `import {requestSystemImageDownload,systemImageDownloadStatus,runSystemImageDownloads} from './src/services/system-image-downloads.ts';import{filterAvailableOfficialImages}from'./src/lib/official-image-availability.ts';globalThis.fetch=async()=>{throw Error('upstream forbidden')};const images=${JSON.stringify(images)};if((await filterAvailableOfficialImages(images)).length!==3)throw Error('local list lost');for(const image of images){if((await systemImageDownloadStatus(image)).status!=='ready'||(await requestSystemImageDownload(image)).status!=='ready')throw Error('cache not ready')}await runSystemImageDownloads()`
  await promisify(execFile)(process.execPath, ['--import', 'tsx', '--input-type=module', '-e', offline], { cwd: process.cwd(), env: process.env, timeout: 30000 })
  assert.deepEqual(await readFile(rootPath), originalRoot)

  globalThis.fetch = sourceFetch
  await rm(rootPath)
  assert.equal((await systemImageDownloadStatus(images[0])).status, 'partial', 'one available type is not labeled as a complete two-type download')
  corrupt = 'images/test-0/rootfs.tar.xz'
  await requestSystemImageDownload(images[0]); await runSystemImageDownloads()
  await until(async () => (await systemImageDownloadStatus(images[0])).status === 'failed')
  assert.equal((await systemImageDownloadStatus(images[0])).errorCode, 'SYSTEM_IMAGE_HASH_MISMATCH')
  await stopSystemImageDownloads()
  assert.equal((await readdir(directory)).some(name => name.endsWith('.download')), false)
  const failedState = (await readdir(directory)).filter(name => /^download-state-[a-f0-9]{64}\.json$/.test(name))
  assert.ok((await Promise.all(failedState.map(async name => JSON.parse(await readFile(join(directory, name), 'utf8'))))).some(state => state.phase === 'failed'))
  corrupt = ''
  const metadataBefore = reads.get('images/test-0/incus.tar.xz')
  await requestSystemImageDownload(images[0]); await runSystemImageDownloads()
  await until(async () => (await systemImageDownloadStatus(images[0])).status === 'ready')
  await stopSystemImageDownloads()
  assert.equal(reads.get('images/test-0/incus.tar.xz'), metadataBefore, 'retry reuses already downloaded parts and the original pin')
  assert.equal(reads.get('images/test-0/disk.img'), 1)

  const arm = await cacheSystemImage(images[1].remoteAlias, images[1].architecture, 'container')
  const armRoot = await imagePartPath(arm.parts[1]); await rm(armRoot)
  bodyDelay = 1000
  await requestSystemImageDownload(images[1]); await runSystemImageDownloads()
  await until(async () => (await systemImageDownloadStatus(images[1])).downloadedBytes > 0)
  await stopSystemImageDownloads()
  assert.equal((await systemImageDownloadStatus(images[1])).status, 'queued', 'shutdown keeps an accepted request for continuation')
  const resumed = `import{runSystemImageDownloads,systemImageDownloadStatus,stopSystemImageDownloads}from'./src/services/system-image-downloads.ts';let reads=0;globalThis.fetch=async input=>{reads++;if(String(input)!=='https://images.linuxcontainers.org/images/test-1/rootfs.tar.xz')throw Error('original part URL required');return new Response(Buffer.from(${JSON.stringify(sourceFiles.get('images/test-1/rootfs.tar.xz')!.toString('base64'))},'base64'))};const image=${JSON.stringify(images[1])};await runSystemImageDownloads();for(let i=0;i<100;i++){if((await systemImageDownloadStatus(image)).status==='ready')break;await new Promise(r=>setTimeout(r,20))}await stopSystemImageDownloads();if((await systemImageDownloadStatus(image)).status!=='ready'||reads!==1)throw Error('persisted request not continued precisely')`
  await promisify(execFile)(process.execPath, ['--import', 'tsx', '--input-type=module', '-e', resumed], { cwd: process.cwd(), env: process.env, timeout: 30000 })
  assert.deepEqual(await readFile(armRoot), sourceFiles.get('images/test-1/rootfs.tar.xz'))

  globalThis.fetch = (async () => { assert.fail('invalid and external requests cannot access the network') }) as typeof fetch
  await assert.rejects(requestSystemImageDownload({ ...images[0], remoteAlias: 'custom:debian' }), /TARGET_INVALID/)
  await assert.rejects(requestSystemImageDownload({ ...images[0], remoteAlias: 'images:debian/13/cloud/arm64' }), /ARCHITECTURE_MISMATCH/)
  assert.equal((await systemImageDownloadStatus({ ...images[0], remoteAlias: 'custom:debian' })).status, 'unsupported')
  const targets = [{ alias: 'images:ubuntu/24.04/cloud', architecture: 'x86_64', type: 'container' }]
  const marker = join(directory, 'download-state-' + sha(Buffer.from(JSON.stringify(targets))) + '.json')
  await writeFile(marker, '{invalid')
  const invalidImage = { remoteAlias: targets[0].alias, architecture: targets[0].architecture, instanceType: targets[0].type }
  await assert.rejects(requestSystemImageDownload(invalidImage))
  assert.equal(await readFile(marker, 'utf8'), '{invalid')
  await rm(marker)
  const outer = join(directory, 'retained-original.json'); await writeFile(outer, '{original}')
  try {
    await symlink(outer, marker, 'file')
    await assert.rejects(requestSystemImageDownload(invalidImage))
    assert.equal(await readFile(outer, 'utf8'), '{original}')
  } catch (error) { if (process.platform !== 'win32' || !['EPERM', 'EACCES'].includes((error as NodeJS.ErrnoException).code || '')) throw error }
  const routes = await readFile('src/routes/images.ts', 'utf8')
  const downloadRoute = routes.slice(routes.indexOf("}>('/admin/:id/download'"), routes.indexOf('管理员：创建镜像'))
  assert.ok(downloadRoute.includes('onRequest: [fastify.authenticate, fastify.requireAdmin]'))
  assert.ok(downloadRoute.indexOf('if (recoveryHeld())') < downloadRoute.indexOf('requestSystemImageDownload(image)'))
  assert.ok(downloadRoute.indexOf('getSystemImageById(id)') < downloadRoute.indexOf('requestSystemImageDownload(image)'))
  assert.ok(!downloadRoute.includes('request.body'), 'only the registered image ID controls download destinations')
  console.log('PASS administrator image downloads: explicit acceptance, local-only listing/reuse, two stream limit, progress, persistent failure/retry, original-part reuse and cross-process interruption continuation; strict target/state and recovery/admin gates')
} finally {
  globalThis.fetch = originalFetch; await stopSystemImageDownloads()
  assert.ok(resolve(directory).startsWith(logRoot + sep) && !(await lstat(directory)).isSymbolicLink())
  await rm(directory, { recursive: true, force: true })
}
