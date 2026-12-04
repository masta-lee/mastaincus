import { recoveryHeld } from '../services/platform-backup-core.js'
import { runSystemImageDownloads, stopSystemImageDownloads } from '../services/system-image-downloads.js'

let timer: ReturnType<typeof setInterval> | undefined
let active: Promise<void> | undefined
let stopped = true
export function startSystemImageCacheWorker() {
  if (timer) return
  stopped = false
  const tick = () => {
    if (active || stopped) return
    active = (recoveryHeld() ? stopSystemImageDownloads() : runSystemImageDownloads())
      .catch(() => console.warn('[SystemImageCache] 下载队列暂不可读，原缓存已保留'))
      .finally(() => { active = undefined })
  }
  timer = setInterval(tick, 2000); tick()
}
export async function stopSystemImageCacheWorker() {
  stopped = true
  if (timer) clearInterval(timer)
  timer = undefined
  await active
  await stopSystemImageDownloads()
}
