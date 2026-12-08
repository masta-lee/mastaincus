/** Durable host alert scans/digests. Business online/offline detection remains
 * three minutes; the two-heartbeat recovery gate applies to notifications only. */
import { scanHostAvailability } from '../services/host-availability-alerts.js'
import { deliverHostAlertDigests } from '../services/host-alert-delivery.js'
import { HOST_ALERT_SCAN_INTERVAL_MS } from '../lib/host-alert-policy.js'
import { WorkerActivity } from './worker-activity.js'

let timer: ReturnType<typeof setInterval> | undefined
let ticking = false
let stopped = true
let controller: AbortController | undefined
const activity = new WorkerActivity()

async function tick(): Promise<void> {
  if (stopped || ticking) return
  ticking = true
  const current = new AbortController()
  controller = current
  try {
    const now = new Date()
    const result = await scanHostAvailability(now, () => stopped)
    if (result.completed && !stopped) await deliverHostAlertDigests(now, result.initialCursor, { signal: current.signal })
  } catch {
    // Keep cursor/incident state untouched on errors; never publish an empty
    // healthy summary or credentials from an exception's query/request contents.
    console.warn('[HostOfflineAlert] 状态检查或告警投递未完成，持久记录保留，等待重试')
  } finally {
    if (controller === current) controller = undefined
    ticking = false
  }
}

export function startHostOfflineAlertWorker(): void {
  if (!stopped) return
  stopped = false
  timer = setInterval(() => { void activity.run(tick) }, HOST_ALERT_SCAN_INTERVAL_MS)
  void activity.run(tick)
  console.log('[HostOfflineAlert] Worker started (60s scans, 3min detection, durable aggregated notices)')
}

export async function stopHostOfflineAlertWorker(): Promise<void> {
  stopped = true
  if (timer) { clearInterval(timer); timer = undefined }
  controller?.abort()
  await activity.drain()
}
