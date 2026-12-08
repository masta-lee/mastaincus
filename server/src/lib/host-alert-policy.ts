/** Notification policy only; never changes inventory, identity or customer state. */
export const HOST_OFFLINE_ALERT_AFTER_MS = 3 * 60 * 1000
export const HOST_RECOVERY_FRESH_MS = 90 * 1000
export const HOST_ALERT_SCAN_INTERVAL_MS = 60 * 1000
export const HOST_ALERT_REMINDER_MS = 15 * 60 * 1000
export const HOST_ALERT_BOARD_REFRESH_MS = 5 * 60 * 1000
export const HOST_ALERT_DETAIL_LIMIT = 10
export const HOST_ALERT_SCAN_HEALTH_KEY = 'host_alert_scan_health'

export interface HostAlertItem {
  id: number
  hostId: number
  hostName: string
  ownerLabel: string
  regionGroup: string | null
  detectedAt: Date
  lastHeartbeatAt: Date | null
  recoveryCandidateAt: Date | null
  instanceCount: number | null
}
export interface HostAlertSnapshot {
  unresolved: number
  recovering: number
  affectedInstances: number | null
  oldestDetectedAt: Date | null
  items: HostAlertItem[]
  scanStatus: 'pending' | 'ok' | 'failed'
  lastScanAt: Date | null
  scanError: string | null
}
export interface HostAlertChanges {
  offline: number
  recovered: number
  retired: number
  recoveredNames: string[]
}

export function canConfirmHostRecovery(previous: Date | null, current: Date | null, now: Date): boolean {
  return !!previous && !!current && current.getTime() > previous.getTime() &&
    current.getTime() - previous.getTime() <= HOST_RECOVERY_FRESH_MS &&
    now.getTime() - current.getTime() >= 0 && now.getTime() - current.getTime() <= HOST_RECOVERY_FRESH_MS
}

export function hostAlertRetryAt(now: Date, attempts: number, retryAfterSeconds?: number): Date {
  const delay = retryAfterSeconds !== undefined && Number.isSafeInteger(retryAfterSeconds) && retryAfterSeconds > 0
    ? retryAfterSeconds * 1000 : attempts >= 6 ? HOST_ALERT_REMINDER_MS : Math.min(HOST_ALERT_REMINDER_MS, 5000 * 2 ** Math.min(Math.max(attempts - 1, 0), 8))
  // Respect long flood-control delays rather than retrying earlier. An invalid
  // server deadline requires attention, not an immediate retry loop.
  const time = now.getTime() + delay
  return new Date(Number.isFinite(time) && time <= 8.64e15 ? time : 8.64e15)
}

const clean = (value: string, length = 60) => Array.from(value.replace(/\s+/g, ' ').trim()).slice(0, length).join('')
const time = (value: Date) => value.toLocaleString('zh-CN', { timeZone: 'Asia/Shanghai', hour12: false })
export function formatHostAlertDigest(snapshot: HostAlertSnapshot, changes: HostAlertChanges, now: Date, board = false): { title: string; message: string } {
  const impact = snapshot.affectedInstances === null ? '未知（统计未完成，优先核验）' : `${snapshot.affectedInstances} 台`
  const urgent = snapshot.unresolved > 0 && (snapshot.affectedInstances === null || snapshot.affectedInstances > 0)
  const fullyRecovered = snapshot.scanStatus === 'ok' && !snapshot.unresolved && changes.recovered > 0 && !changes.retired
  const title = board ? '宿主告警状态板' : snapshot.scanStatus !== 'ok' ? '🔴 宿主状态未能完整核验' : fullyRecovered ? '🟢 受监控节点已全部稳定恢复'
    : snapshot.unresolved ? `${urgent ? '🔴' : '🟠'} 宿主状态汇总` : '宿主告警状态变更'
  const lines = [
    ...(snapshot.scanStatus !== 'ok' ? [`状态核验异常：${snapshot.scanError || '尚未核验，不能确认所有节点正常'}`] : []),
    ...(!board ? [`本轮新增离线：${changes.offline} 台 ｜ 恢复：${changes.recovered} 台`] : []),
    `当前未稳定恢复：${snapshot.unresolved} 台（恢复观察：${snapshot.recovering} 台）`,
    `影响客户实例：${impact}`,
    ...(changes.retired ? [`监控停用/节点移除：${changes.retired} 台，不视为恢复`] : []),
    ...(snapshot.oldestDetectedAt ? [`最早检测离线：${time(snapshot.oldestDetectedAt)}`] : []),
    ...snapshot.items.slice(0, HOST_ALERT_DETAIL_LIMIT).map(item => {
      const minutes = Math.max(0, Math.floor((now.getTime() - item.detectedAt.getTime()) / 60000))
      return `• ${clean(item.hostName)}${item.regionGroup ? `（${clean(item.regionGroup, 24)}）` : ''}｜${item.recoveryCandidateAt ? '恢复观察' : '待恢复'} ${minutes}分｜实例 ${item.instanceCount ?? '未知'}`
    }),
    ...(snapshot.unresolved > HOST_ALERT_DETAIL_LIMIT ? [`另 ${snapshot.unresolved - HOST_ALERT_DETAIL_LIMIT} 台，完整清单在管理端机器池`] : []),
    ...(!board && changes.recoveredNames.length ? [`已恢复：${changes.recoveredNames.slice(0, HOST_ALERT_DETAIL_LIMIT).map(name => clean(name, 40)).join('、')}${changes.recovered > HOST_ALERT_DETAIL_LIMIT ? ' 等' : ''}`] : []),
    snapshot.unresolved ? '仍未恢复时每15分钟汇总提醒，不逐台刷屏。' : '当前无待稳定恢复节点；停用或移除不等于恢复。',
    '完整未恢复/历史/通知失败：管理端 → 机器池',
    `数据更新时间：${time(now)}`
  ]
  return { title, message: lines.join('\n') }
}
