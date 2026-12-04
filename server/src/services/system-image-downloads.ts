import { createHash, randomUUID } from 'node:crypto'
import { constants } from 'node:fs'
import { lstat, mkdir, open, readdir, rename, rm } from 'node:fs/promises'
import { join } from 'node:path'
import { cacheSystemImage, cachedSystemImageInfo, systemImageCacheDirectory, systemImageTransferProgress } from './system-image-cache.js'
import { defaultImagePreloadTargets, type DefaultImage, type PreloadTarget } from './system-image-preload.js'

export type SystemImageDownloadStatus = {
  status: 'ready' | 'missing' | 'partial' | 'queued' | 'downloading' | 'failed' | 'unsupported';
  downloadedBytes: number; completedTargets: number; totalTargets: number; errorCode: string | null;
}
type DownloadState = { schemaVersion: 1; targets: PreloadTarget[];
  phase: 'queued' | 'downloading' | 'complete' | 'failed'; updatedAt: string; errorCode: string | null }
type Job = { state: DownloadState; controller?: AbortController; promise?: Promise<void> }
const jobs = new Map<string, Job>()
const accepting = new Map<string, Promise<SystemImageDownloadStatus>>()
let loaded = false
const keyOf = (targets: PreloadTarget[]) => createHash('sha256').update(JSON.stringify(targets)).digest('hex')
const targetsOf = (image: DefaultImage) => defaultImagePreloadTargets([{ ...image, hidden: false }])
function safeCode(error: unknown) {
  if (error instanceof SyntaxError) return 'SYSTEM_IMAGE_DOWNLOAD_STATE_INVALID'
  const value = (error as NodeJS.ErrnoException)?.code === 'ENOSPC' ? 'SYSTEM_IMAGE_CACHE_DISK_LOW' : error instanceof Error ? error.message : ''
  return /^SYSTEM_IMAGE_[A-Z0-9_]+$/.test(value) ? value : 'SYSTEM_IMAGE_DOWNLOAD_FAILED'
}
async function folder(create = false) {
  const path = systemImageCacheDirectory()
  if (process.env.NODE_ENV === 'production' && path !== '/var/lib/incudal-images') throw Error('SYSTEM_IMAGE_CACHE_DIRECTORY_INVALID')
  if (create) await mkdir(path, { recursive: true, mode: 0o750 })
  const info = await lstat(path)
  if (!info.isDirectory() || info.isSymbolicLink()) throw Error('SYSTEM_IMAGE_CACHE_DIRECTORY_INVALID')
  return path
}
function validateState(state: DownloadState, key: string) {
  if (!state || state.schemaVersion !== 1 || !Array.isArray(state.targets) || ![1, 2].includes(state.targets.length) ||
    !['queued', 'downloading', 'complete', 'failed'].includes(state.phase) || typeof state.updatedAt !== 'string' ||
    state.updatedAt.length > 40 || !Number.isFinite(Date.parse(state.updatedAt)) ||
    (state.errorCode !== null && (typeof state.errorCode !== 'string' || !/^SYSTEM_IMAGE_[A-Z0-9_]{1,100}$/.test(state.errorCode)))) throw Error('SYSTEM_IMAGE_DOWNLOAD_STATE_INVALID')
  const planned = defaultImagePreloadTargets(state.targets.map(target => ({ remoteAlias: target.alias, architecture: target.architecture, instanceType: target.type })))
  if (JSON.stringify(planned) !== JSON.stringify(state.targets) || keyOf(planned) !== key) throw Error('SYSTEM_IMAGE_DOWNLOAD_STATE_INVALID')
}
async function readState(key: string): Promise<DownloadState | null> {
  try {
    const path = join(await folder(), 'download-state-' + key + '.json'), named = await lstat(path)
    if (!named.isFile() || named.isSymbolicLink() || named.nlink !== 1 || named.size > 16384) throw Error('SYSTEM_IMAGE_DOWNLOAD_STATE_INVALID')
    const descriptor = await open(path, constants.O_RDONLY | constants.O_NOFOLLOW)
    try {
      const before = await descriptor.stat()
      if (before.ino !== named.ino || before.dev !== named.dev || before.nlink !== 1 || before.size > 16384 ||
        (process.platform !== 'win32' && before.mode & 0o022)) throw Error('SYSTEM_IMAGE_DOWNLOAD_STATE_INVALID')
      const state = JSON.parse(await descriptor.readFile('utf8')) as DownloadState
      const after = await descriptor.stat()
      if (before.size !== after.size || before.mtimeMs !== after.mtimeMs) throw Error('SYSTEM_IMAGE_DOWNLOAD_STATE_INVALID')
      validateState(state, key); return state
    } finally { await descriptor.close() }
  } catch (error) { if ((error as NodeJS.ErrnoException).code === 'ENOENT') return null; throw error }
}
async function writeState(key: string, state: DownloadState) {
  validateState(state, key)
  const path = await folder(true)
  await readState(key) // Never replace an invalid or redirected existing state.
  const temporary = join(path, 'download-state-' + key + '.' + randomUUID() + '.tmp')
  const descriptor = await open(temporary, 'wx', 0o640)
  try {
    await descriptor.writeFile(JSON.stringify(state)); await descriptor.sync(); await descriptor.close()
    await rename(temporary, join(path, 'download-state-' + key + '.json'))
  } catch (error) { await descriptor.close().catch(() => {}); throw error }
  finally { await rm(temporary, { force: true }) }
}

export async function systemImageDownloadStatus(image: DefaultImage): Promise<SystemImageDownloadStatus> {
  const empty: SystemImageDownloadStatus = { status: 'missing', downloadedBytes: 0, completedTargets: 0, totalTargets: 0, errorCode: null }
  try {
    const targets = targetsOf(image)
    if (!targets.length) return { ...empty, status: 'unsupported' }
    const copies = await Promise.all(targets.map(target => cachedSystemImageInfo(target.alias, target.architecture, target.type)))
    const completedTargets = copies.filter(Boolean).length
    const downloadedBytes = copies.reduce((sum, copy, index) => sum + (copy?.bytes || systemImageTransferProgress(targets[index].alias, targets[index].architecture, targets[index].type).receivedBytes), 0)
    const base = { downloadedBytes, completedTargets, totalTargets: targets.length, errorCode: null }
    if (completedTargets === targets.length) return { ...base, status: 'ready' }
    const key = keyOf(targets), state = jobs.get(key)?.state || await readState(key)
    if (state && ['queued', 'downloading', 'failed'].includes(state.phase)) {
      return { ...base, status: state.phase as 'queued' | 'downloading' | 'failed', errorCode: state.errorCode }
    }
    return { ...base, status: completedTargets ? 'partial' : 'missing' }
  } catch (error) { return { ...empty, status: 'failed', errorCode: safeCode(error) } }
}

export async function requestSystemImageDownload(image: DefaultImage): Promise<SystemImageDownloadStatus> {
  const targets = targetsOf(image)
  if (!targets.length) throw Error('SYSTEM_IMAGE_TARGET_INVALID')
  const key = keyOf(targets), previous = accepting.get(key)
  if (previous) return previous
  const pending = (async () => {
    const status = await systemImageDownloadStatus(image)
    if (status.status === 'ready') return status
    if (status.status === 'queued' || status.status === 'downloading') {
      if (!jobs.has(key)) {
        const state = await readState(key)
        if (state) jobs.set(key, { state: { ...state, phase: 'queued' } })
      }
      return status
    }
    if ([...jobs.values()].filter(job => ['queued', 'downloading'].includes(job.state.phase)).length + accepting.size > 128) throw Error('SYSTEM_IMAGE_DOWNLOAD_QUEUE_FULL')
    const state: DownloadState = { schemaVersion: 1, targets, phase: 'queued', updatedAt: new Date().toISOString(), errorCode: null }
    await writeState(key, state); jobs.set(key, { state })
    return { ...status, status: 'queued' as const, errorCode: null }
  })()
  accepting.set(key, pending)
  try { return await pending } finally { if (accepting.get(key) === pending) accepting.delete(key) }
}

async function execute(key: string, job: Job) {
  const controller = new AbortController(); job.controller = controller
  try {
    job.state = { ...job.state, phase: 'downloading', updatedAt: new Date().toISOString(), errorCode: null }
    await writeState(key, job.state)
    for (const target of job.state.targets) {
      controller.signal.throwIfAborted()
      const archive = await cacheSystemImage(target.alias, target.architecture, target.type, controller.signal)
      if (archive.alias !== target.alias || archive.architecture !== target.architecture || archive.type !== target.type) throw Error('SYSTEM_IMAGE_PRELOAD_RESULT_MISMATCH')
    }
    controller.signal.throwIfAborted()
    job.state = { ...job.state, phase: 'complete', updatedAt: new Date().toISOString(), errorCode: null }
    await writeState(key, job.state)
  } catch (error) {
    job.state = { ...job.state, phase: controller.signal.aborted ? 'queued' : 'failed', updatedAt: new Date().toISOString(),
      errorCode: controller.signal.aborted ? 'SYSTEM_IMAGE_DOWNLOAD_INTERRUPTED' : safeCode(error) }
    await writeState(key, job.state)
  } finally { job.controller = undefined }
}

/** Resume only persisted administrator requests. No default-image auto-fetch. */
export async function runSystemImageDownloads() {
  if (!loaded) {
    let names: string[] = []
    try { names = await readdir(await folder()) } catch (error) { if ((error as NodeJS.ErrnoException).code !== 'ENOENT') throw error }
    for (const name of names) {
      const match = /^download-state-([a-f0-9]{64})\.json$/.exec(name)
      if (!match || jobs.has(match[1])) continue
      try {
        const state = await readState(match[1])
        if (state && ['queued', 'downloading'].includes(state.phase)) jobs.set(match[1], { state: { ...state, phase: 'queued' } })
      } catch { console.warn('[SystemImageCache] 下载状态无效，原文件已保留') }
    }
    loaded = true
  }
  let running = [...jobs.values()].filter(job => job.promise).length
  for (const [key, job] of jobs) {
    if (running >= 2) break
    if (job.promise || job.state.phase !== 'queued') continue
    running++
    job.promise = execute(key, job).catch(error => {
      job.state = { ...job.state, phase: 'failed', errorCode: safeCode(error) }
      console.warn('[SystemImageCache] 下载结果保存失败，原缓存已保留')
    }).finally(() => { job.promise = undefined })
  }
}
export async function stopSystemImageDownloads() {
  const pending: Promise<void>[] = []
  for (const job of jobs.values()) {
    job.controller?.abort(Error('SYSTEM_IMAGE_DOWNLOAD_INTERRUPTED'))
    if (job.promise) pending.push(job.promise)
  }
  await Promise.allSettled(pending)
}
