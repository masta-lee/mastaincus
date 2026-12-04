import { preloadDefaultSystemImages, readImagePreloadState, writeImagePreloadState } from '../services/system-image-preload.js'
import { lstat, readdir } from 'node:fs/promises'
import { join } from 'node:path'

async function main() {
  const mode = process.argv[2]
  if (!['--fresh', '--resume', '--defer'].includes(mode || '')) throw Error('SYSTEM_IMAGE_PRELOAD_MODE_INVALID')
  const previous = await readImagePreloadState()
  if (mode === '--resume') {
    console.log('[SystemImagePreload] 已有安装保留原镜像库，无需重新预取')
    return
  }
  if (mode === '--defer') {
    if (previous?.phase !== 'complete') await writeImagePreloadState({ ...(previous || { schemaVersion: 1, total: 0, completed: 0, unavailable: 0, failures: [] }), phase: 'deferred', checkedAt: new Date().toISOString() })
    console.log('[SystemImagePreload] 稍后可在后台镜像页下载')
    return
  }
  await writeImagePreloadState({ schemaVersion: 1, phase: 'running', checkedAt: new Date().toISOString(), total: 0, completed: 0, unavailable: 0, failures: [] })
  const controller = new AbortController()
  const stop = () => controller.abort(Error('SYSTEM_IMAGE_PRELOAD_CANCELLED'))
  process.once('SIGTERM', stop); process.once('SIGINT', stop)
  const { prisma, closePrismaDatabase } = await import('../db/prisma.js')
  let latest = { total: 0, completed: 0, unavailable: 0, failures: [] as unknown[] }
  const heartbeat = setInterval(() => {
    void (async () => {
      try {
        const folder = process.env.SYSTEM_IMAGE_CACHE_DIR || '/var/lib/incudal-images'
        const names = (await readdir(folder)).filter(name => /^[a-f0-9]{64}\.[a-f0-9-]+\.download$/.test(name))
        let bytes = 0
        for (const name of names) { try { const info = await lstat(join(folder, name)); if (info.isFile() && !info.isSymbolicLink()) bytes += info.size } catch { /* A completed download is atomically renamed. */ } }
        console.log(`[SystemImagePreload] 已保存 ${latest.completed}/${latest.total}，当前下载已写入 ${Math.round(bytes / 1024 ** 2)} MiB`)
      } catch { /* The final cache operation retains the actual error. */ }
    })()
  }, 30000)
  heartbeat.unref()
  try {
    const images = await prisma.systemImage.findMany({ where: { hidden: false, remoteAlias: { startsWith: 'images:' } }, orderBy: { id: 'asc' } })
    const state = await preloadDefaultSystemImages(images, { signal: controller.signal, progress: async (progress, target) => {
      latest = progress
      await writeImagePreloadState(progress)
      if (target) console.log(`[SystemImagePreload] ${progress.completed + progress.unavailable + progress.failures.length}/${progress.total} ${target.alias} ${target.architecture}/${target.type} · 已保存 ${progress.completed}，不可用 ${progress.unavailable}，失败 ${progress.failures.length}`)
    } })
    if (state.phase !== 'complete') {
      for (const failed of state.failures) console.error(`[SystemImagePreload] ${failed.alias} ${failed.architecture}/${failed.type}: ${failed.code}`)
      throw Error('SYSTEM_IMAGE_PRELOAD_INCOMPLETE')
    }
    console.log(`[SystemImagePreload] 首装镜像库已准备：${state.completed} 项已完整校验保存，${state.unavailable} 项已确认上游不提供`)
  } finally { clearInterval(heartbeat); process.removeListener('SIGTERM', stop); process.removeListener('SIGINT', stop); await closePrismaDatabase() }
}
main().catch(async () => {
  try { const state = await readImagePreloadState(); if (state && state.phase !== 'complete') await writeImagePreloadState({ ...state, phase: 'failed' }) } catch { /* Preserve an invalid or unwritable marker for diagnosis. */ }
  console.error('SYSTEM_IMAGE_PRELOAD_INCOMPLETE：镜像下载未全部完成，可在后台继续下载；已保存文件保留'); process.exitCode = 1
})
