import { createHash } from 'node:crypto'
import { prisma } from '../db/prisma.js'
import { sanitizeTokensInString } from '../lib/log-sanitizer.js'
import { hostAlertTargetOf, sendHostAlertTelegram, type HostAlertTelegramTarget } from '../lib/host-alert-telegram.js'
import { formatHostAlertDigest, hostAlertRetryAt, HOST_ALERT_REMINDER_MS, HOST_ALERT_SCAN_INTERVAL_MS, HOST_ALERT_BOARD_REFRESH_MS, type HostAlertSnapshot } from '../lib/host-alert-policy.js'
import { getHostAlertChanges, getHostAlertSnapshot } from './host-availability-alerts.js'
import { recoveryHeld } from './platform-backup-core.js'

let delivering = false
const eligibleChannel = { enabled: true, alertCategory: 'host', user: { role: 'admin', status: 'active' } } as const

async function discoverTargets(now: Date, initialCursor: number, snapshot: HostAlertSnapshot): Promise<HostAlertTelegramTarget[]> {
  const channels = await prisma.notificationChannel.findMany({ where: eligibleChannel, orderBy: { id: 'asc' } })
  const targets = new Map<string, HostAlertTelegramTarget>(), keys: string[] = []
  for (const channel of channels) {
    let target: HostAlertTelegramTarget
    try { target = hostAlertTargetOf(channel) }
    catch {
      const targetKey = `invalid:${channel.id}`; keys.push(targetKey)
      await prisma.hostAlertTargetState.upsert({ where: { targetKey },
        create: { targetKey, channelId: channel.id, channelName: sanitizeTokensInString(channel.name).slice(0, 100), pendingInitial: true,
          noticeAttempts: 1, noticeError: '宿主告警渠道配置无法验证，请检查并重新保存渠道', noticeNextAttemptAt: new Date(now.getTime() + HOST_ALERT_REMINDER_MS) },
        update: { active: true, noticeError: '宿主告警渠道配置无法验证，请检查并重新保存渠道' } })
      continue
    }
    if (targets.has(target.targetKey)) continue
    targets.set(target.targetKey, target); keys.push(target.targetKey)
    // A database failure is not an invalid Telegram configuration.
    await prisma.hostAlertTargetState.upsert({ where: { targetKey: target.targetKey },
      create: { targetKey: target.targetKey, channelId: channel.id, channelName: target.channelName, lastEventId: initialCursor,
        pendingInitial: snapshot.unresolved > 0 || snapshot.scanStatus !== 'ok' },
      update: { channelId: channel.id, channelName: target.channelName, active: true } })
  }
  // Do not send old pending payloads after a channel was disabled, reassigned or
  // rekeyed. Keep the historical row/log, but only current verified targets run.
  await prisma.hostAlertTargetState.updateMany({ where: { active: true, targetKey: { notIn: keys } }, data: { active: false } })
  return [...targets.values()]
}

async function freshTarget(expected: HostAlertTelegramTarget): Promise<HostAlertTelegramTarget | null> {
  const channel = await prisma.notificationChannel.findFirst({ where: { id: expected.channelId, ...eligibleChannel } })
  if (!channel) return null
  try { const actual = hostAlertTargetOf(channel); return actual.targetKey === expected.targetKey ? actual : null }
  catch { return null }
}

function boardHash(snapshot: HostAlertSnapshot, now: Date): string {
  return createHash('sha256').update(JSON.stringify({ unresolved: snapshot.unresolved, recovering: snapshot.recovering,
    impact: snapshot.affectedInstances, scanStatus: snapshot.scanStatus, scanError: snapshot.scanError,
    items: snapshot.items.map(item => [item.id, item.hostName, item.regionGroup, item.detectedAt, item.recoveryCandidateAt, item.instanceCount]),
    ageBucket: snapshot.unresolved ? Math.floor(now.getTime() / HOST_ALERT_BOARD_REFRESH_MS) : 0 })).digest('hex')
}

async function deliverTarget(target: HostAlertTelegramTarget, snapshot: HostAlertSnapshot, throughId: number, now: Date,
  options: { signal?: AbortSignal; fetcher?: typeof fetch }) {
  if (options.signal?.aborted) return
  let state = await prisma.hostAlertTargetState.findUniqueOrThrow({ where: { targetKey: target.targetKey } })
  const hash = boardHash(snapshot, now)
  const changes = await getHostAlertChanges(state.lastEventId, throughId)
  const changed = throughId > state.lastEventId
  const elapsed = state.lastNoticeAt ? now.getTime() - state.lastNoticeAt.getTime() : Infinity
  const reminder = (snapshot.unresolved > 0 || snapshot.scanStatus !== 'ok') && elapsed >= HOST_ALERT_REMINDER_MS
  const riskChanged = snapshot.unresolved > 0 && snapshot.affectedInstances !== state.lastNoticeImpact &&
    (snapshot.affectedInstances === null || snapshot.affectedInstances > 0)
  const needNotice = state.pendingInitial || changed || reminder || riskChanged
  const noticeDue = !state.noticeNextAttemptAt || state.noticeNextAttemptAt <= now
  let newMessageId: number | undefined

  if (needNotice && noticeDue && elapsed >= HOST_ALERT_SCAN_INTERVAL_MS) {
    const current = await freshTarget(target)
    if (!current || options.signal?.aborted) {
      if (!current) await prisma.hostAlertTargetState.update({ where: { targetKey: target.targetKey }, data: { active: false } })
      return
    }
    // Resolve every change against current durable incident state. No saved
    // "offline" text is replayed after the same incident already recovered.
    const content = formatHostAlertDigest(snapshot, changes, now)
    const log = await prisma.notificationLog.create({ data: { channelId: current.channelId, eventType: 'admin_alert.host.digest',
      message: sanitizeTokensInString(`${content.title}\n${content.message}`).slice(0, 2000), status: 'pending' } })
    const result = await sendHostAlertTelegram(current, content, options)
    if (result.ok && result.messageId) {
      newMessageId = result.messageId
      await prisma.$transaction(async tx => {
        await tx.notificationLog.update({ where: { id: log.id }, data: { status: 'sent', error: null } })
        await tx.hostAlertTargetState.update({ where: { targetKey: target.targetKey }, data: { lastEventId: throughId,
          lastNoticeAt: now, lastNoticeImpact: snapshot.affectedInstances, pendingInitial: false, noticeAttempts: 0,
          noticeNextAttemptAt: null, noticeError: null,
          ...(!state.boardMessageId ? { boardMessageId: result.messageId, boardHash: hash, boardAttempts: 0, boardNextAttemptAt: null, boardError: null } : {}) } })
      })
      state = await prisma.hostAlertTargetState.findUniqueOrThrow({ where: { targetKey: target.targetKey } })
    } else {
      const attempts = Math.min(6, state.noticeAttempts + 1), error = result.error || '宿主通知投递未确认'
      const next = hostAlertRetryAt(now, attempts, result.retryAfterSeconds)
      await prisma.$transaction(async tx => {
        await tx.notificationLog.update({ where: { id: log.id }, data: { status: 'failed', error } })
        await tx.hostAlertTargetState.update({ where: { targetKey: target.targetKey }, data: { noticeAttempts: attempts,
          noticeNextAttemptAt: next, noticeError: error,
          ...(result.retryAfterSeconds ? { boardNextAttemptAt: new Date(Math.max(next.getTime(), state.boardNextAttemptAt?.getTime() || 0)) } : {}) } })
      })
      if (result.retryAfterSeconds) return // flood control also covers board edits
      state = await prisma.hostAlertTargetState.findUniqueOrThrow({ where: { targetKey: target.targetKey } })
    }
  }

  if (options.signal?.aborted || !state.boardMessageId || state.boardHash === hash || state.boardNextAttemptAt && state.boardNextAttemptAt > now) return
  const current = await freshTarget(target)
  if (!current) { await prisma.hostAlertTargetState.update({ where: { targetKey: target.targetKey }, data: { active: false } }); return }
  const content = formatHostAlertDigest(snapshot, { offline: 0, recovered: 0, retired: 0, recoveredNames: [] }, now, true)
  const log = await prisma.notificationLog.create({ data: { channelId: current.channelId, eventType: 'admin_alert.host.board',
    message: sanitizeTokensInString(`${content.title}\n${content.message}`).slice(0, 2000), status: 'pending' } })
  const result = await sendHostAlertTelegram(current, content, { ...options, messageId: state.boardMessageId })
  await prisma.$transaction(async tx => {
    await tx.notificationLog.update({ where: { id: log.id }, data: { status: result.ok ? 'sent' : 'failed', error: result.ok ? null : result.error || '状态板更新未确认' } })
    if (result.ok) {
      await tx.hostAlertTargetState.update({ where: { targetKey: target.targetKey }, data: { boardHash: hash, boardAttempts: 0, boardNextAttemptAt: null, boardError: null } })
    } else if (result.boardMissing) {
      // Reuse this round's acknowledged new message; no second fresh message.
      await tx.hostAlertTargetState.update({ where: { targetKey: target.targetKey }, data: { boardMessageId: newMessageId || null,
        boardHash: newMessageId ? hash : null, boardAttempts: 0, boardNextAttemptAt: null,
        boardError: null, pendingInitial: !newMessageId && snapshot.unresolved > 0 } })
    } else {
      const attempts = Math.min(6, state.boardAttempts + 1), next = hostAlertRetryAt(now, attempts, result.retryAfterSeconds)
      await tx.hostAlertTargetState.update({ where: { targetKey: target.targetKey }, data: { boardAttempts: attempts,
        boardNextAttemptAt: next, boardError: result.error || '状态板更新未确认',
        ...(result.retryAfterSeconds ? { noticeNextAttemptAt: new Date(Math.max(next.getTime(), state.noticeNextAttemptAt?.getTime() || 0)) } : {}) } })
    }
  })
}

/** Serialized within the one supported backend. Events + acknowledged cursors
 * form a durable derived outbox; transport timeout never implies delivery success. */
export async function deliverHostAlertDigests(now: Date, initialCursor: number,
  options: { signal?: AbortSignal; fetcher?: typeof fetch } = {}): Promise<void> {
  if (delivering || recoveryHeld() || options.signal?.aborted) return
  delivering = true
  try {
    const snapshot = await getHostAlertSnapshot()
    const throughId = (await prisma.hostAvailabilityEvent.aggregate({ _max: { id: true } }))._max.id || 0
    const targets = await discoverTargets(now, initialCursor, snapshot)
    for (let offset = 0; offset < targets.length; offset += 3) {
      if (options.signal?.aborted) return
      await Promise.all(targets.slice(offset, offset + 3).map(async target => {
        try { await deliverTarget(target, snapshot, throughId, now, options) }
        catch {
          // A persistence failure can happen after Telegram accepted the request;
          // never advance the cursor or pretend exactly-once delivery in that case.
          try {
            await prisma.hostAlertTargetState.update({ where: { targetKey: target.targetKey },
              data: { noticeError: '通知回执持久化未确认，请检查数据库；系统保留事件并重试', noticeNextAttemptAt: new Date(now.getTime() + HOST_ALERT_REMINDER_MS) } })
          } catch { /* Original durable event/cursor is retained when DB is down. */ }
        }
      }))
    }
  } finally { delivering = false }
}
