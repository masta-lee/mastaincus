import { createHash } from 'node:crypto'
import { openNotificationConfig } from './notification-config.js'
import { sanitizeTokensInString } from './log-sanitizer.js'
import { telegramHtmlText } from './telegram-format.js'
import { readNotificationBody } from './notification-response.js'

export interface HostAlertTelegramTarget {
  targetKey: string
  channelId: number
  channelName: string
  botToken: string
  chatId: string
  threadId?: number
}
export interface HostAlertTelegramResult {
  ok: boolean
  messageId?: number
  error?: string
  retryAfterSeconds?: number
  boardMissing?: boolean
}

export function hostAlertTargetOf(channel: { id: number; name: string; type: string; config: unknown }): HostAlertTelegramTarget {
  if (channel.type !== 'telegram') throw Error('HOST_ALERT_CHANNEL_UNSUPPORTED')
  const config = openNotificationConfig(channel.config)
  const botToken = typeof config.botToken === 'string' ? config.botToken.trim() : ''
  const chatId = typeof config.chatId === 'string' ? config.chatId.trim() : ''
  if (!botToken || !chatId) throw Error('HOST_ALERT_CHANNEL_INVALID')
  const threadId = typeof config.messageThreadId === 'number' && Number.isSafeInteger(config.messageThreadId) && config.messageThreadId > 0 ? config.messageThreadId : undefined
  const targetKey = createHash('sha256').update(botToken).update('\0').update(chatId).update('\0').update(String(threadId || 0)).digest('hex')
  return { targetKey, channelId: channel.id, channelName: sanitizeTokensInString(channel.name).slice(0, 100), botToken, chatId, ...(threadId ? { threadId } : {}) }
}

/** Real default transport; tests replace fetch explicitly, never a configurable URL. */
export async function sendHostAlertTelegram(
  target: HostAlertTelegramTarget,
  content: { title: string; message: string },
  options: { messageId?: number; signal?: AbortSignal; fetcher?: typeof fetch } = {}
): Promise<HostAlertTelegramResult> {
  if (options.signal?.aborted) return { ok: false, error: 'HOST_ALERT_DELIVERY_STOPPED' }
  const editing = options.messageId !== undefined
  try {
    const signal = options.signal ? AbortSignal.any([options.signal, AbortSignal.timeout(15_000)]) : AbortSignal.timeout(15_000)
    const response = await (options.fetcher || fetch)(`https://api.telegram.org/bot${target.botToken}/${editing ? 'editMessageText' : 'sendMessage'}`, {
      method: 'POST', redirect: 'manual', signal, headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ chat_id: target.chatId,
        text: telegramHtmlText(sanitizeTokensInString(content.title), sanitizeTokensInString(content.message)), parse_mode: 'HTML',
        link_preview_options: { is_disabled: true },
        ...(editing ? { message_id: options.messageId } : target.threadId ? { message_thread_id: target.threadId } : {}) })
    })
    const value: unknown = JSON.parse(await readNotificationBody(response))
    if (!value || typeof value !== 'object' || Array.isArray(value)) return { ok: false, error: 'HOST_ALERT_RESPONSE_UNCONFIRMED' }
    const json = value as { ok?: unknown; result?: { message_id?: unknown }; description?: unknown; parameters?: { retry_after?: unknown } }
    const description = typeof json.description === 'string' ? sanitizeTokensInString(json.description).slice(0, 300) : ''
    if (response.ok && json.ok === true) {
      const id = json.result?.message_id
      if (typeof id === 'number' && Number.isSafeInteger(id) && id > 0) return { ok: true, messageId: id }
      if (editing) return { ok: true, messageId: options.messageId }
      return { ok: false, error: 'HOST_ALERT_SUCCESS_RECEIPT_INVALID' }
    }
    if (editing && response.status === 400 && description.toLowerCase().includes('message is not modified')) return { ok: true, messageId: options.messageId }
    const retry = json.parameters?.retry_after
    const retryAfterSeconds = typeof retry === 'number' && Number.isSafeInteger(retry) && retry > 0 ? retry : undefined
    const boardMissing = editing && response.status === 400 && /message to edit not found|message can't be edited/i.test(description)
    return { ok: false, error: description || `HOST_ALERT_HTTP_${response.status}`,
      ...(retryAfterSeconds ? { retryAfterSeconds } : {}), ...(boardMissing ? { boardMissing: true } : {}) }
  } catch {
    // Fetch/JSON errors can contain the request URL or response credentials. Keep
    // them out of logs/API; an unknown receipt remains pending for a bounded retry.
    return { ok: false, error: options.signal?.aborted ? 'HOST_ALERT_DELIVERY_STOPPED' : 'HOST_ALERT_DELIVERY_UNCONFIRMED' }
  }
}
