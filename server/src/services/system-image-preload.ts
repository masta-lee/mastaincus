import { lstat, mkdir, open, rename, rm } from 'node:fs/promises'
import { randomUUID } from 'node:crypto'
import { constants } from 'node:fs'
import { join, resolve } from 'node:path'
import { cacheSystemImage, type CachedSystemImage } from './system-image-cache.js'
import { officialImageAvailable } from '../lib/official-image-availability.js'
import { retiredDefaultSystemImage } from '../lib/retired-system-images.js'

export type DefaultImage = { remoteAlias: string; architecture: string; instanceType: string; hidden?: boolean }
export type PreloadTarget = { alias: string; architecture: 'x86_64' | 'aarch64'; type: 'container' | 'vm' }
export type PreloadState = { schemaVersion: 1; phase: 'deferred' | 'running' | 'failed' | 'complete'; checkedAt: string;
  total: number; completed: number; unavailable: number; failures: Array<PreloadTarget & { code: string }> }
const directory = () => resolve(process.env.SYSTEM_IMAGE_CACHE_DIR || '/var/lib/incudal-images')
export function defaultImagePreloadTargets(images: DefaultImage[]): PreloadTarget[] {
  const targets = new Map<string, PreloadTarget>()
  for (const image of images) {
    if (image.hidden || !image.remoteAlias.startsWith('images:') || retiredDefaultSystemImage(image.remoteAlias)) continue
    if (!/^images:[a-zA-Z0-9_:./-]{1,240}$/.test(image.remoteAlias) || image.remoteAlias.split('/').includes('..') ||
      !['x86_64', 'aarch64', 'amd64', 'arm64'].includes(image.architecture) || !['container', 'vm', 'both'].includes(image.instanceType)) throw Error('SYSTEM_IMAGE_PRELOAD_TARGET_INVALID')
    const architecture = ['arm64', 'aarch64'].includes(image.architecture) ? 'aarch64' : 'x86_64'
    const suffix = image.remoteAlias.match(/\/(amd64|arm64|x86_64|aarch64)$/)?.[1]
    if (suffix && (['arm64', 'aarch64'].includes(suffix) ? 'aarch64' : 'x86_64') !== architecture) throw Error('SYSTEM_IMAGE_ARCHITECTURE_MISMATCH')
    for (const type of image.instanceType === 'both' ? ['container', 'vm'] as const : [image.instanceType as 'container' | 'vm']) {
      const target = { alias: image.remoteAlias, architecture, type } as PreloadTarget
      targets.set(JSON.stringify(target), target)
    }
  }
  return [...targets.values()]
}
export async function readImagePreloadState(): Promise<PreloadState | null> {
  const folder = directory()
  if (process.env.NODE_ENV === 'production' && folder !== '/var/lib/incudal-images') throw Error('SYSTEM_IMAGE_CACHE_DIRECTORY_INVALID')
  try {
    const parent = await lstat(folder)
    if (!parent.isDirectory() || parent.isSymbolicLink()) throw Error('SYSTEM_IMAGE_CACHE_DIRECTORY_INVALID')
    const marker = join(folder, 'preload-state.json')
    const named = await lstat(marker)
    if (!named.isFile() || named.isSymbolicLink() || named.nlink !== 1) throw Error('SYSTEM_IMAGE_PRELOAD_STATE_INVALID')
    const descriptor = await open(marker, constants.O_RDONLY | constants.O_NOFOLLOW)
    try {
      const before = await descriptor.stat()
      if (!before.isFile() || before.dev !== named.dev || before.ino !== named.ino || before.nlink !== 1 || before.size > 65536 || (process.platform !== 'win32' && before.mode & 0o022)) throw Error('SYSTEM_IMAGE_PRELOAD_STATE_INVALID')
      const state = JSON.parse(await descriptor.readFile('utf8')) as PreloadState
      const after = await descriptor.stat()
      if (before.ino !== after.ino || before.size !== after.size || before.mtimeMs !== after.mtimeMs || state.schemaVersion !== 1 ||
        !['deferred', 'running', 'failed', 'complete'].includes(state.phase) || !Number.isSafeInteger(state.total) || state.total < 0 ||
        !Number.isSafeInteger(state.completed) || !Number.isSafeInteger(state.unavailable) || state.completed < 0 || state.unavailable < 0 ||
        state.completed + state.unavailable > state.total || !Array.isArray(state.failures) ||
        (state.phase === 'complete' && (!state.completed || state.completed + state.unavailable !== state.total || state.failures.length))) throw Error('SYSTEM_IMAGE_PRELOAD_STATE_INVALID')
      return state
    } finally { await descriptor.close() }
  } catch (error) { if ((error as NodeJS.ErrnoException).code === 'ENOENT') return null; throw error }
}
export async function writeImagePreloadState(state: PreloadState): Promise<void> {
  const folder = directory()
  if (process.env.NODE_ENV === 'production' && folder !== '/var/lib/incudal-images') throw Error('SYSTEM_IMAGE_CACHE_DIRECTORY_INVALID')
  await mkdir(folder, { recursive: true, mode: 0o750 })
  const parent = await lstat(folder)
  if (!parent.isDirectory() || parent.isSymbolicLink()) throw Error('SYSTEM_IMAGE_CACHE_DIRECTORY_INVALID')
  await readImagePreloadState()
  const temporary = join(folder, 'preload-state.' + randomUUID() + '.json')
  const descriptor = await open(temporary, 'wx', 0o640)
  try {
    await descriptor.writeFile(JSON.stringify(state)); await descriptor.sync(); await descriptor.close()
    await rename(temporary, join(folder, 'preload-state.json'))
  } catch (error) { await descriptor.close().catch(() => {}); throw error }
  finally { await rm(temporary, { force: true }) }
}
export async function preloadDefaultSystemImages(images: DefaultImage[], options: {
  signal?: AbortSignal;
  progress?: (state: PreloadState, target?: PreloadTarget) => Promise<void>;
  cache?: (alias: string, architecture: string, type: 'container' | 'vm', signal?: AbortSignal) => Promise<CachedSystemImage>;
  available?: (alias: string, architecture: string, type: 'container' | 'vm') => Promise<boolean | null>;
} = {}): Promise<PreloadState> {
  const targets = defaultImagePreloadTargets(images)
  const state: PreloadState = { schemaVersion: 1, phase: 'running', checkedAt: new Date().toISOString(), total: targets.length, completed: 0, unavailable: 0, failures: [] }
  if (!targets.length) throw Error('SYSTEM_IMAGE_PRELOAD_CATALOG_EMPTY')
  const cache = options.cache || cacheSystemImage, available = options.available || officialImageAvailable
  const controller = new AbortController()
  const signal = options.signal ? AbortSignal.any([options.signal, controller.signal]) : controller.signal
  let cursor = 0, progress = Promise.resolve()
  const report = (target?: PreloadTarget) => {
    state.checkedAt = new Date().toISOString()
    const snapshot = structuredClone(state)
    progress = progress.then(() => options.progress?.(snapshot, target))
    return progress
  }
  await report()
  async function worker() {
    while (cursor < targets.length) {
      const target = targets[cursor++]
      try {
        signal.throwIfAborted()
        if (await available(target.alias, target.architecture, target.type) === false) state.unavailable++
        else {
          signal.throwIfAborted()
          const archive = await cache(target.alias, target.architecture, target.type, signal)
          if (archive.alias !== target.alias || archive.architecture !== target.architecture || archive.type !== target.type) throw Error('SYSTEM_IMAGE_PRELOAD_RESULT_MISMATCH')
          state.completed++
        }
      } catch (error) {
        const message = (error as NodeJS.ErrnoException)?.code === 'ENOSPC' ? 'SYSTEM_IMAGE_CACHE_DISK_LOW' : error instanceof Error ? error.message : ''
        state.failures.push({ ...target, code: /^SYSTEM_IMAGE_[A-Z0-9_]+$/.test(message) ? message : 'SYSTEM_IMAGE_PRELOAD_FAILED' })
      }
      try { await report(target) } catch (error) { controller.abort(error); throw error }
      if (signal.aborted) return
    }
  }
  const workers = await Promise.allSettled([worker(), worker()])
  const rejected = workers.find(item => item.status === 'rejected')
  if (rejected?.status === 'rejected') throw rejected.reason
  state.phase = !signal.aborted && !state.failures.length && state.completed > 0 && state.completed + state.unavailable === state.total ? 'complete' : 'failed'
  await report()
  return structuredClone(state)
}
