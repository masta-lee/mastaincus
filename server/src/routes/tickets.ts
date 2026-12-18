/**
 * 工单系统 API 路由
 * 
 * 安全措施：
 * - 身份认证：所有接口需要登录
 * - 权限校验：用户只能访问自己的工单或自己宿主机收到的工单
 * - 输入验证：验证所有用户输入
 */

import type { FastifyInstance, FastifyRequest, FastifyReply } from 'fastify'
import { Readable } from 'node:stream'
import * as ticketDb from '../db/tickets.js'
import { ticketUploadBudget, beginTicketUploadProcessing, completeTicketUploadProcessing, limitTicketPayload, reserveTicketImageProxy } from '../lib/request-budget.js'
import * as db from '../db/index.js'
import { prisma } from '../db/prisma.js'
import { getAllAdminUserIds } from '../db/users.js'
import { apiError, ErrorCode } from '../lib/errors.js'
import { sendNotification } from '../lib/notifier.js'
import { notifyAdminTicketClosed, notifyAdminTicketCreated, notifyAdminTicketReplied } from '../lib/admin-alerts.js'
import { assertSafeHttpUrl, safeFetch } from '../lib/outbound-security.js'
import {
  ALLOWED_IMAGE_MIME_TYPES,
  cleanupUploadedTicketImages,
  isHandledTicketPayloadError,
  ticketPayloadStatusCode,
  readTicketPayload,
  TICKET_UPLOAD_BODY_LIMIT,
  uploadTicketImages,
  MAX_TICKET_PROXY_IMAGE_SIZE
} from '../lib/ticket-attachments.js'
// 工单状态类型
type TicketStatus = 'open' | 'in_progress' | 'resolved' | 'closed'

// 工单优先级类型
type TicketPriority = 'low' | 'normal' | 'high' | 'urgent'

async function getTicketHostOwnership(hostId: number | null | undefined) {
  if (!hostId) return null

  return prisma.host.findUnique({
    where: { id: hostId },
    select: {
      id: true,
      name: true,
      userId: true,
      user: {
        select: {
          role: true
        }
      }
    }
  })
}

// 工单分类
const VALID_CATEGORIES = ['general', 'billing', 'technical', 'abuse']

// 工单优先级
const VALID_PRIORITIES: TicketPriority[] = ['low', 'normal', 'high', 'urgent']

// 工单状态
const VALID_STATUSES: TicketStatus[] = ['open', 'in_progress', 'resolved', 'closed']

// 扩展的状态类型（包含 active）
type ExtendedTicketStatus = TicketStatus | 'active'

const TICKET_PROXY_FETCH_TIMEOUT_MS = 15_000
const POSITIVE_INTEGER_ID_RE = /^[1-9]\d*$/

function normalizeAllowedImageMimeType(value: string | null | undefined): string | null {
  const normalized = value?.split(';')[0]?.trim().toLowerCase()
  return normalized && ALLOWED_IMAGE_MIME_TYPES.has(normalized) ? normalized : null
}

function parsePositiveId(value: unknown): number | null {
  if (typeof value === 'number') {
    return Number.isSafeInteger(value) && value > 0 && value <= 2_147_483_647 ? value : null
  }

  if (typeof value !== 'string' || !POSITIVE_INTEGER_ID_RE.test(value)) {
    return null
  }

  const parsed = Number(value)
  return Number.isSafeInteger(parsed) && parsed <= 2_147_483_647 ? parsed : null
}

function parseOptionalPositiveId(value: unknown): number | undefined | null {
  if (value === undefined || value === null || value === '') {
    return undefined
  }

  return parsePositiveId(value)
}

function parsePositiveInteger(value: unknown, fallback: number, max?: number): number {
  if (typeof value !== 'number' && (typeof value !== 'string' || !POSITIVE_INTEGER_ID_RE.test(value))) return fallback
  const parsed = Number(value)
  if (!Number.isSafeInteger(parsed) || parsed <= 0) {
    return fallback
  }

  return max === undefined ? parsed : Math.min(parsed, max)
}

function sanitizeContent(value: string | undefined): string {
  return typeof value === 'string' ? value.trim() : ''
}

function normalizeTicketStatusBody(body: unknown): TicketStatus | null {
  if (!body || typeof body !== 'object' || Array.isArray(body)) {
    return null
  }

  const { status } = body as { status?: unknown }
  return typeof status === 'string' && VALID_STATUSES.includes(status as TicketStatus)
    ? status as TicketStatus
    : null
}

class RemoteImageTooLargeError extends Error {}

async function readRemoteImageBody(response: Response, controller: AbortController, signal: AbortSignal): Promise<Readable> {
  const contentLength = Number(response.headers.get('content-length') || '0')
  if (Number.isFinite(contentLength) && contentLength > MAX_TICKET_PROXY_IMAGE_SIZE) throw new RemoteImageTooLargeError('Remote image is too large')
  if (!response.body) return Readable.from([])

  const reader = response.body.getReader()
  let totalBytes = 0, done = false
  let finishing: Promise<void> | undefined
  const finish = () => finishing ??= (async () => {
    await reader.cancel().catch(() => undefined)
    reader.releaseLock()
    controller.abort()
  })()
  const read = async (): Promise<Buffer | null> => {
    const result = await reader.read()
    if (result.done) { done = true; return null }
    const value = result.value
    totalBytes += value.byteLength
    if (totalBytes > MAX_TICKET_PROXY_IMAGE_SIZE) throw new RemoteImageTooLargeError('Remote image is too large')
    return Buffer.from(value.buffer, value.byteOffset, value.byteLength)
  }
  try {
    // Check an initial bounded portion before sending headers. Later bytes
    // follow downstream backpressure and never accumulate as a complete image.
    const prefix: Buffer[] = []
    while (!done && totalBytes < 64 * 1024) {
      const chunk = await read()
      if (chunk) prefix.push(chunk)
    }
    const stream = Readable.from((async function* () {
      try {
        for (const chunk of prefix) yield chunk
        while (!done) {
          const chunk = await read()
          if (chunk) yield chunk
        }
      } catch (error) {
        throw error instanceof RemoteImageTooLargeError ? error : new Error(signal.aborted ? 'Remote image request timed out' : 'Failed to load remote image')
      } finally { await finish() }
    })(), { objectMode: false, highWaterMark: 64 * 1024 })
    stream.once('close', () => { void finish().catch(() => controller.abort()) })
    return stream
  } catch (error) { await finish(); throw error }
}

export default async function ticketsRoutes(fastify: FastifyInstance) {

  // ==================== 用户端 API ====================

  /**
   * 创建工单
   * POST /tickets
   * instanceId 可选：如果不选实例，工单直接发给管理员
   */
  fastify.post('/', {
    onRequest: [fastify.authenticate, ticketUploadBudget],
    preParsing: [limitTicketPayload],
    bodyLimit: TICKET_UPLOAD_BODY_LIMIT
  }, async (request: FastifyRequest, reply: FastifyReply) => {
    const { user } = request
    beginTicketUploadProcessing(request)
    let uploadedAttachments: ticketDb.CreateTicketMessageAttachmentData[] = []

    try {
      if (!await db.getSystemConfigBoolean('ticket_enabled', true)) {
        return reply.code(403).send(apiError(ErrorCode.FORBIDDEN, 'Ticket creation is disabled'))
      }

      const payload = await readTicketPayload(request)
      const instanceId = parseOptionalPositiveId(payload.fields.instanceId)
      const subject = sanitizeContent(payload.fields.subject)
      const category = sanitizeContent(payload.fields.category)
      const priority = sanitizeContent(payload.fields.priority) as TicketPriority
      const content = sanitizeContent(payload.fields.content)

      if (instanceId === null) {
        return reply.code(400).send(apiError(ErrorCode.INVALID_ID))
      }

      // 输入验证
      if (!subject || subject.length < 2 || subject.length > 200) {
        return reply.code(400).send(apiError(ErrorCode.INVALID_PARAMS, 'Subject must be 2-200 characters'))
      }
      if (content.length > 5000) {
        return reply.code(400).send(apiError(ErrorCode.INVALID_PARAMS, 'Content must be 0-5000 characters'))
      }
      if (payload.images.length === 0 && content.length < 10) {
        return reply.code(400).send(apiError(ErrorCode.INVALID_PARAMS, 'Content must be 10-5000 characters when no images are attached'))
      }
      if (category && !VALID_CATEGORIES.includes(category)) {
        return reply.code(400).send(apiError(ErrorCode.INVALID_PARAMS, 'Invalid category'))
      }
      if (priority && !VALID_PRIORITIES.includes(priority)) {
        return reply.code(400).send(apiError(ErrorCode.INVALID_PARAMS, 'Invalid priority'))
      }

      let hostId: number | null = null
      let instance: Awaited<ReturnType<typeof db.getInstanceById>> | null = null
      let host: Awaited<ReturnType<typeof getTicketHostOwnership>> | null = null

      // 如果选择了实例，验证实例存在且属于该用户
      if (instanceId !== undefined) {
        instance = await db.getInstanceById(instanceId)
        if (!instance || instance.user_id !== user.id) {
          return reply.code(400).send(apiError(ErrorCode.INSTANCE_NOT_FOUND))
        }
        hostId = instance.host_id

        // 检查宿主机是否存在
        host = await getTicketHostOwnership(hostId)
        if (!host) {
          return reply.code(404).send(apiError(ErrorCode.HOST_NOT_FOUND))
        }
      }

      if (payload.images.length > 0) {
        uploadedAttachments = await uploadTicketImages(payload.images)
      }

      // 创建工单（instanceId 和 hostId 可以为 null，表示直接发给管理员）
      const result = await ticketDb.createTicket({
        userId: user.id,
        actor: user,
        hostId,
        instanceId: instanceId ?? null,
        subject,
        category: category || 'general',
        priority: priority || 'normal',
        content,
        attachments: uploadedAttachments
      })

      // 发送通知：如果是用户托管节点的实例，发送给节点所有者；否则发送给管理员
      try {
        if (host && host.user.role !== 'admin') {
          // 用户托管节点：发送通知给节点所有者
          await sendNotification(host.userId, 'ticket_created', {
            username: user.username,
            subject,
            hostName: host.name,
            instanceName: instance?.name || '无'
          })
        } else {
          // 官方节点或未选择实例：发送通知给所有管理员
          const adminIds = await getAllAdminUserIds()
          for (const adminId of adminIds) {
            await sendNotification(adminId, 'ticket_created', {
              username: user.username,
              subject,
              hostName: host?.name || '系统',
              instanceName: instance?.name || '无'
            })
          }
          void notifyAdminTicketCreated({
            ticketId: result.ticketId,
            username: user.username,
            subject,
            content,
            category: category || 'general',
            priority: priority || 'normal',
            attachmentCount: uploadedAttachments.length,
            hostName: host?.name || '系统',
            instanceName: instance?.name || '无'
          }).catch(err => console.warn('[Tickets] 管理员工单告警发送失败:', err))
        }
      } catch (err) {
        console.error('[Tickets] Failed to send notification:', err)
      }


      return reply.code(201).send({
        message: 'Ticket created successfully',
        ticket: {
          id: result.ticketId,
          messageId: result.messageId
        }
      })
    } catch (error: any) {
      if (uploadedAttachments.length > 0) {
        await cleanupUploadedTicketImages(uploadedAttachments)
      }
      if (error instanceof ticketDb.TicketMutationError) {
        return reply.code(error.statusCode).send({ error: error.code, message: error.message })
      }
      if (!isHandledTicketPayloadError(error)) {
        throw error
      }
      return reply.code(ticketPayloadStatusCode(error)).send(apiError(ErrorCode.INVALID_PARAMS, error?.message || 'Invalid ticket payload'))
    } finally {
      completeTicketUploadProcessing(request)
    }
  })

  /**
   * 获取我的工单列表
   * GET /tickets
   * 支持 active 状态筛选（排除已关闭）、搜索
   */
  fastify.get<{
    Querystring: {
      status?: ExtendedTicketStatus
      search?: string
      page?: number
      pageSize?: number
    }
  }>('/', {
    onRequest: [fastify.authenticate]
  }, async (request: FastifyRequest<{
    Querystring: {
      status?: ExtendedTicketStatus
      search?: string
      page?: number
      pageSize?: number
    }
  }>, reply: FastifyReply) => {
    const { user } = request
    const { status, search, page, pageSize } = request.query

    // 验证状态
    if (status && status !== 'active' && !VALID_STATUSES.includes(status as TicketStatus)) {
      return reply.code(400).send(apiError(ErrorCode.INVALID_PARAMS, 'Invalid status'))
    }

    const result = await ticketDb.getUserTickets(user.id, {
      status: status as TicketStatus | 'active' | undefined,
      search,
      page: parsePositiveInteger(page, 1),
      pageSize: parsePositiveInteger(pageSize, 10, 100)
    })

    return reply.send(result)
  })

  /**
   * 读取工单图片内容（鉴权代理）
   * GET /tickets/attachments/:attachmentId/content
   */
  fastify.get<{
    Params: { attachmentId: string }
  }>('/attachments/:attachmentId/content', {
    onRequest: [fastify.authenticate]
  }, async (request: FastifyRequest<{
    Params: { attachmentId: string }
  }>, reply: FastifyReply) => {
    const { user } = request
    const attachmentId = parsePositiveId(request.params.attachmentId)

    if (attachmentId === null) {
      return reply.code(400).send(apiError(ErrorCode.INVALID_ID))
    }

    const attachment = await ticketDb.getTicketMessageAttachmentById(attachmentId)
    if (!attachment) {
      return reply.code(404).send(apiError(ErrorCode.NOT_FOUND))
    }

    const access = await ticketDb.canUserAccessTicket(user.id, attachment.ticketId, user.role)
    if (!access.canAccess) {
      return reply.code(404).send(apiError(ErrorCode.NOT_FOUND))
    }

    const controller = new AbortController()
    const deadline = AbortSignal.timeout(TICKET_PROXY_FETCH_TIMEOUT_MS)
    const signal = AbortSignal.any([controller.signal, deadline])
    let upstream: Response | undefined
    let imageStream: Readable | undefined
    const releaseProxy = reserveTicketImageProxy(user.id)
    if (!releaseProxy) return reply.code(429).send({ error: '图片加载正在处理，请稍后重试', code: 'IMAGE_PROXY_BUSY' })
    const expired = () => { imageStream?.destroy(new Error('Remote image request timed out')); controller.abort() }
    deadline.addEventListener('abort', expired, {once:true})
    const finished = () => { releaseProxy(); deadline.removeEventListener('abort', expired); reply.raw.off('close', disconnected) }
    const disconnected = () => { controller.abort(); imageStream?.destroy(); finished() }
    reply.raw.once('finish', finished); reply.raw.once('close', disconnected)
    try {
      const safeImageUrl = await assertSafeHttpUrl(attachment.url, 'Ticket attachment image URL')
      upstream = await safeFetch(safeImageUrl.toString(), {
        redirect: 'manual',
        signal
      }, 'Ticket attachment image URL')

      if (!upstream.ok) {
        return reply.code(502).send(apiError(ErrorCode.UPSTREAM_ERROR, 'Failed to load remote image'))
      }

      const upstreamMimeType = normalizeAllowedImageMimeType(upstream.headers.get('content-type'))
      const storedMimeType = normalizeAllowedImageMimeType(attachment.mimeType)
      if (upstream.headers.get('content-type') && !upstreamMimeType) {
        return reply.code(502).send(apiError(ErrorCode.UPSTREAM_ERROR, 'Remote file is not an allowed image type'))
      }
      const responseMimeType = upstreamMimeType ?? storedMimeType
      if (!responseMimeType) {
        return reply.code(502).send(apiError(ErrorCode.UPSTREAM_ERROR, 'Attachment image type is not allowed'))
      }

      imageStream = await readRemoteImageBody(upstream, controller, signal)

      reply.header('Cache-Control', 'private, max-age=300')
      reply.header('X-Content-Type-Options', 'nosniff')
      reply.header('Content-Type', responseMimeType)
      return reply.send(imageStream)
    } catch (error) {
      const message = error instanceof RemoteImageTooLargeError ? 'Remote image is too large'
        : deadline.aborted || (error instanceof Error && error.name === 'TimeoutError') ? 'Remote image request timed out'
          : 'Failed to load remote image'
      return reply.code(502).send(apiError(ErrorCode.UPSTREAM_ERROR, message))
    } finally {
      // Stop unread HTTP/MIME/size-rejected bodies as well as timed-out streams.
      if (!imageStream) {
        controller.abort(); releaseProxy()
        if (upstream?.body && !upstream.body.locked) await upstream.body.cancel().catch(() => undefined)
      }
    }
  })

    /**
   * 获取工单详情
   * GET /tickets/:id
   */
  fastify.get<{
    Params: { id: string }
  }>('/:id', {
    onRequest: [fastify.authenticate]
  }, async (request: FastifyRequest<{
    Params: { id: string }
  }>, reply: FastifyReply) => {
    const { user } = request
    const ticketId = parsePositiveId(request.params.id)

    if (ticketId === null) {
      return reply.code(400).send(apiError(ErrorCode.INVALID_ID))
    }

    // 权限检查
    const access = await ticketDb.canUserAccessTicket(user.id, ticketId, user.role)
    if (!access.canAccess) {
      return reply.code(404).send(apiError(ErrorCode.NOT_FOUND))
    }

    const ticket = await ticketDb.getTicketById(ticketId)
    if (!ticket) {
      return reply.code(404).send(apiError(ErrorCode.NOT_FOUND))
    }

    return reply.send({
      ticket,
      isOwner: access.isOwner,
      isCreator: access.isCreator
    })
  })

  /**
   * 获取后台客服工作台上下文（仅管理员）
   * GET /tickets/:id/support-context
   */
  fastify.get<{
    Params: { id: string }
  }>('/:id/support-context', {
    onRequest: [fastify.authenticate, fastify.requireAdmin]
  }, async (request: FastifyRequest<{
    Params: { id: string }
  }>, reply: FastifyReply) => {
    const ticketId = parsePositiveId(request.params.id)

    if (ticketId === null) {
      return reply.code(400).send(apiError(ErrorCode.INVALID_ID))
    }

    const context = await ticketDb.getAdminTicketSuccessContext(ticketId)
    if (!context) {
      return reply.code(404).send(apiError(ErrorCode.NOT_FOUND))
    }

    return reply.send(context)
  })

    /**
   * 创建内部备注（仅管理员，用户端不可见）
   * POST /tickets/:id/internal-notes
   */
  fastify.post<{
    Params: { id: string }
    Body: { content?: string }
  }>('/:id/internal-notes', {
    onRequest: [fastify.authenticate, fastify.requireAdmin]
  }, async (request: FastifyRequest<{
    Params: { id: string }
    Body: { content?: string }
  }>, reply: FastifyReply) => {
    const { user } = request
    const ticketId = parsePositiveId(request.params.id)
    const content = sanitizeContent(request.body?.content)

    if (ticketId === null) {
      return reply.code(400).send(apiError(ErrorCode.INVALID_ID))
    }
    if (content.length < 1 || content.length > 3000) {
      return reply.code(400).send(apiError(ErrorCode.INVALID_PARAMS, 'Internal note must be 1-3000 characters'))
    }

    const ticket = await ticketDb.getTicketById(ticketId)
    if (!ticket) {
      return reply.code(404).send(apiError(ErrorCode.NOT_FOUND))
    }

    try {
      const note = await ticketDb.createTicketInternalNote(ticketId, user.id, user.username, content, user)
      return reply.code(201).send({ note })
    } catch (error) {
      if (error instanceof ticketDb.TicketMutationError) return reply.code(error.statusCode).send({ error: error.code, message: error.message })
      throw error
    }
  })

  /**
   * 关联客服处理对象（仅管理员）
   * POST /tickets/:id/links
   */
  fastify.post<{
    Params: { id: string }
    Body: { objectType?: string; objectId?: number | string }
  }>('/:id/links', {
    onRequest: [fastify.authenticate, fastify.requireAdmin]
  }, async (request: FastifyRequest<{
    Params: { id: string }
    Body: { objectType?: string; objectId?: number | string }
  }>, reply: FastifyReply) => {
    const { user } = request
    const ticketId = parsePositiveId(request.params.id)
    const objectId = parsePositiveId(request.body?.objectId)
    const objectType = ticketDb.normalizeTicketObjectLinkType(request.body?.objectType)

    if (ticketId === null || objectId === null) {
      return reply.code(400).send(apiError(ErrorCode.INVALID_ID))
    }
    if (!objectType) {
      return reply.code(400).send(apiError(ErrorCode.INVALID_PARAMS, 'Invalid object type'))
    }

    let link: Awaited<ReturnType<typeof ticketDb.createTicketObjectLink>>
    try {
      link = await ticketDb.createTicketObjectLink(ticketId, objectType, objectId, user.id, user.username, user)
    } catch (error) {
      if (error instanceof ticketDb.TicketMutationError) return reply.code(error.statusCode).send({ error: error.code, message: error.message })
      throw error
    }
    if (!link) {
      return reply.code(404).send(apiError(ErrorCode.NOT_FOUND))
    }

    return reply.code(201).send({ link })
  })

  /**
   * 从客服工作台发送一条站内通知（仅管理员）
   * POST /tickets/:id/notify
   */
  fastify.post<{
    Params: { id: string }
    Body: { content?: string }
  }>('/:id/notify', {
    onRequest: [fastify.authenticate, fastify.requireAdmin]
  }, async (request: FastifyRequest<{
    Params: { id: string }
    Body: { content?: string }
  }>, reply: FastifyReply) => {
    const { user } = request
    const ticketId = parsePositiveId(request.params.id)
    const content = sanitizeContent(request.body?.content)

    if (ticketId === null) {
      return reply.code(400).send(apiError(ErrorCode.INVALID_ID))
    }
    if (content.length < 1 || content.length > 1000) {
      return reply.code(400).send(apiError(ErrorCode.INVALID_PARAMS, 'Notification must be 1-1000 characters'))
    }

    const ticket = await ticketDb.getTicketById(ticketId)
    if (!ticket) {
      return reply.code(404).send(apiError(ErrorCode.NOT_FOUND))
    }

    let notice: Awaited<ReturnType<typeof ticketDb.commitTicketNotification>>
    try {
      notice = await ticketDb.commitTicketNotification(ticketId, ticket.userId, user, content)
    } catch (error) {
      if (error instanceof ticketDb.TicketMutationError) return reply.code(error.statusCode).send({ error: error.code, message: error.message })
      throw error
    }
    await sendNotification(notice.userId, 'ticket_replied', notice.data, { inboxAlreadyCommitted: true })

    return reply.send({ message: 'Notification sent successfully' })
  })

  /**
   * 获取工单消息列表
   * GET /tickets/:id/messages
   */
  fastify.get<{
    Params: { id: string }
    Querystring: { page?: number; pageSize?: number }
  }>('/:id/messages', {
    onRequest: [fastify.authenticate]
  }, async (request: FastifyRequest<{
    Params: { id: string }
    Querystring: { page?: number; pageSize?: number }
  }>, reply: FastifyReply) => {
    const { user } = request
    const ticketId = parsePositiveId(request.params.id)
    const { page, pageSize } = request.query

    if (ticketId === null) {
      return reply.code(400).send(apiError(ErrorCode.INVALID_ID))
    }

    // 权限检查
    const access = await ticketDb.canUserAccessTicket(user.id, ticketId, user.role)
    if (!access.canAccess) {
      return reply.code(404).send(apiError(ErrorCode.NOT_FOUND))
    }

    const result = await ticketDb.getTicketMessages(ticketId, {
      page: parsePositiveInteger(page, 1),
      pageSize: parsePositiveInteger(pageSize, 50, 100)
    })

    return reply.send(result)
  })

  /**
   * 回复工单（用户或管理员）
   * POST /tickets/:id/messages
   */
  fastify.post<{
    Params: { id: string }
  }>('/:id/messages', {
    onRequest: [fastify.authenticate, ticketUploadBudget],
    preParsing: [limitTicketPayload],
    bodyLimit: TICKET_UPLOAD_BODY_LIMIT
  }, async (request: FastifyRequest<{
    Params: { id: string }
  }>, reply: FastifyReply) => {
    const { user } = request
    const ticketId = parsePositiveId(request.params.id)

    if (ticketId === null) {
      return reply.code(400).send(apiError(ErrorCode.INVALID_ID))
    }

    let uploadedAttachments: ticketDb.CreateTicketMessageAttachmentData[] = []
    beginTicketUploadProcessing(request)

    try {
      const payload = await readTicketPayload(request)
      const content = sanitizeContent(payload.fields.content)

      // 输入验证
      if (content.length > 5000) {
        return reply.code(400).send(apiError(ErrorCode.INVALID_PARAMS, 'Content must be 0-5000 characters'))
      }
      if (payload.images.length === 0 && content.length < 1) {
        return reply.code(400).send(apiError(ErrorCode.INVALID_PARAMS, 'Content must be 1-5000 characters when no images are attached'))
      }

      // 权限检查
      const access = await ticketDb.canUserAccessTicket(user.id, ticketId, user.role)
      if (!access.canAccess) {
        return reply.code(404).send(apiError(ErrorCode.NOT_FOUND))
      }

      // 获取工单详情
      const ticket = await ticketDb.getTicketById(ticketId)
      if (!ticket) {
        return reply.code(404).send(apiError(ErrorCode.NOT_FOUND))
      }

      // 检查工单状态
      if (ticket.status === 'closed') {
        return reply.code(400).send(apiError(ErrorCode.INVALID_PARAMS, 'Cannot reply to a closed ticket'))
      }

      if (payload.images.length > 0) {
        uploadedAttachments = await uploadTicketImages(payload.images)
      }

      // 添加消息
      const message = await ticketDb.addTicketMessage(
        ticketId,
        user.id,
        content,
        access.isOwner,
        uploadedAttachments,
        user
      )

      // 发送通知
      // 判断是否是托管实例的工单（宿主机有所有者且不是管理员账号）
      const hostedTicketHost = await getTicketHostOwnership(ticket.host?.id)
      const isHostedTicket = hostedTicketHost?.user.role === 'user'

      try {
        if (access.isOwner) {
          // 宿主机所有者或管理员回复，通知工单创建用户
          await sendNotification(ticket.userId, 'ticket_replied', {
            subject: ticket.subject,
            hostName: ticket.host?.name || '系统',
            replyFrom: user.username
          })
        } else {
          // 用户回复工单
          if (isHostedTicket) {
            // 托管实例的工单：通知宿主机所有者
            await sendNotification(hostedTicketHost!.userId, 'ticket_replied', {
              subject: ticket.subject,
              hostName: ticket.host?.name || '系统',
              replyFrom: user.username
            })
          } else {
            // 官方节点或无实例的工单：通知所有管理员
            const adminIds = await getAllAdminUserIds()
            for (const adminId of adminIds) {
              await sendNotification(adminId, 'ticket_replied', {
                subject: ticket.subject,
                hostName: ticket.host?.name || '系统',
                replyFrom: user.username
              })
            }
            void notifyAdminTicketReplied({
              ticketId,
              subject: ticket.subject,
              replyFrom: user.username,
              excerpt: content,
              hostName: ticket.host?.name || '系统'
            }).catch(err => console.warn('[Tickets] 管理员工单告警发送失败:', err))
          }
        }
      } catch (err) {
        console.error('[Tickets] Failed to send notification:', err)
      }


      return reply.code(201).send({
        message: 'Message added successfully',
        data: message
      })
    } catch (error: any) {
      if (uploadedAttachments.length > 0) {
        await cleanupUploadedTicketImages(uploadedAttachments)
      }
      if (error instanceof ticketDb.TicketMutationError) {
        return reply.code(error.statusCode).send({ error: error.code, message: error.message })
      }
      if (!isHandledTicketPayloadError(error)) {
        throw error
      }
      return reply.code(ticketPayloadStatusCode(error)).send(apiError(ErrorCode.INVALID_PARAMS, error?.message || 'Invalid ticket reply payload'))
    } finally {
      completeTicketUploadProcessing(request)
    }
  })

  /**
   * 删除工单消息（仅管理员）
   * DELETE /tickets/:id/messages/:messageId
   */
  fastify.delete<{
    Params: { id: string; messageId: string }
  }>('/:id/messages/:messageId', {
    onRequest: [fastify.authenticate, fastify.requireAdmin]
  }, async (request: FastifyRequest<{
    Params: { id: string; messageId: string }
  }>, reply: FastifyReply) => {
    const ticketId = parsePositiveId(request.params.id)
    const messageId = parsePositiveId(request.params.messageId)

    if (ticketId === null || messageId === null) {
      return reply.code(400).send(apiError(ErrorCode.INVALID_ID))
    }

    // 检查消息是否存在且属于该工单
    const message = await ticketDb.getTicketMessageById(messageId)
    if (!message || message.ticketId !== ticketId) {
      return reply.code(404).send(apiError(ErrorCode.NOT_FOUND))
    }

    // Return only the attachment manifest committed with this authorized deletion.
    let attachments: Array<{ providerVersion: string; providerFileId: string | null }>
    try {
      attachments = await ticketDb.deleteTicketMessage(messageId, ticketId, request.user)
    } catch (error) {
      if (error instanceof ticketDb.TicketMutationError) return reply.code(error.statusCode).send({ error: error.code, message: error.message })
      throw error
    }

    if (attachments.length > 0) {
      await cleanupUploadedTicketImages(attachments)
    }

    return reply.send({
      message: 'Message deleted successfully'
    })
  })

  /**
   * 更新工单状态（管理员/宿主机所有者；工单创建者可重开已关闭工单）
   * PATCH /tickets/:id/status
   */
  fastify.patch<{
    Params: { id: string }
    Body: { status: TicketStatus }
  }>('/:id/status', {
    onRequest: [fastify.authenticate]
  }, async (request: FastifyRequest<{
    Params: { id: string }
    Body: { status: TicketStatus }
  }>, reply: FastifyReply) => {
    const { user } = request
    const ticketId = parsePositiveId(request.params.id)
    const status = normalizeTicketStatusBody(request.body)

    if (ticketId === null) {
      return reply.code(400).send(apiError(ErrorCode.INVALID_ID))
    }

    // 验证状态
    if (!status) {
      return reply.code(400).send(apiError(ErrorCode.INVALID_PARAMS, 'Invalid status'))
    }

    // 权限检查：处理方可更新状态；工单创建者只能将自己的已关闭工单重开为 open
    const access = await ticketDb.canUserAccessTicket(user.id, ticketId, user.role)
    if (!access.canAccess) {
      return reply.code(404).send(apiError(ErrorCode.NOT_FOUND))
    }

    // 获取工单详情
    const ticket = await ticketDb.getTicketById(ticketId)
    if (!ticket) {
      return reply.code(404).send(apiError(ErrorCode.NOT_FOUND))
    }

    const isCreatorReopen = access.isCreator && ticket.status === 'closed' && status === 'open'
    if (!access.isOwner && !isCreatorReopen) {
      return reply.code(403).send(apiError(ErrorCode.FORBIDDEN))
    }

    // 更新状态
    try {
      await ticketDb.updateTicketStatus(ticketId, status, { actor: user, action: 'status', expectedStatus: ticket.status })
    } catch (error) {
      if (error instanceof ticketDb.TicketMutationError) return reply.code(error.statusCode).send({ error: error.code, message: error.message })
      throw error
    }

    // 发送通知给用户
    try {
      await sendNotification(ticket.userId, 'ticket_status_changed', {
        subject: ticket.subject,
        hostName: ticket.host?.name || '系统',
        newStatus: status
      })
    } catch (err) {
      console.error('[Tickets] Failed to send notification:', err)
    }

    return reply.send({
      message: 'Status updated successfully',
      status
    })
  })

  /**
   * 关闭工单（用户或管理员）
   * POST /tickets/:id/close
   */
  fastify.post<{
    Params: { id: string }
  }>('/:id/close', {
    onRequest: [fastify.authenticate]
  }, async (request: FastifyRequest<{
    Params: { id: string }
  }>, reply: FastifyReply) => {
    const { user } = request
    const ticketId = parsePositiveId(request.params.id)

    if (ticketId === null) {
      return reply.code(400).send(apiError(ErrorCode.INVALID_ID))
    }

    // 权限检查
    const access = await ticketDb.canUserAccessTicket(user.id, ticketId, user.role)
    if (!access.canAccess) {
      return reply.code(404).send(apiError(ErrorCode.NOT_FOUND))
    }

    // 获取工单详情
    const ticket = await ticketDb.getTicketById(ticketId)
    if (!ticket) {
      return reply.code(404).send(apiError(ErrorCode.NOT_FOUND))
    }

    if (ticket.status === 'closed') {
      return reply.code(400).send(apiError(ErrorCode.INVALID_PARAMS, 'Ticket is already closed'))
    }

    // 更新状态
    try {
      await ticketDb.updateTicketStatus(ticketId, 'closed', { actor: user, action: 'close', expectedStatus: ticket.status })
    } catch (error) {
      if (error instanceof ticketDb.TicketMutationError) return reply.code(error.statusCode).send({ error: error.code, message: error.message })
      throw error
    }

    // 发送通知
    // 判断是否是托管实例的工单（宿主机有所有者且不是管理员账号）
    const hostedTicketHost = await getTicketHostOwnership(ticket.host?.id)
    const isHostedTicket = hostedTicketHost?.user.role === 'user'
    
    try {
      if (access.isCreator) {
        // 用户关闭工单
        if (isHostedTicket) {
          // 托管实例的工单：通知宿主机所有者
          await sendNotification(hostedTicketHost!.userId, 'ticket_closed', {
            subject: ticket.subject,
            hostName: ticket.host?.name || '系统',
            closedBy: user.username
          })
        } else {
          // 官方节点或无实例的工单：通知所有管理员
          const adminIds = await getAllAdminUserIds()
          for (const adminId of adminIds) {
            await sendNotification(adminId, 'ticket_closed', {
              subject: ticket.subject,
              hostName: ticket.host?.name || '系统',
              closedBy: user.username
            })
          }
          void notifyAdminTicketClosed({
            ticketId,
            subject: ticket.subject,
            closedBy: user.username,
            hostName: ticket.host?.name || '系统'
          }).catch(err => console.warn('[Tickets] 管理员工单告警发送失败:', err))
        }
      } else {
        // 宿主机所有者或管理员关闭工单，通知工单创建用户
        await sendNotification(ticket.userId, 'ticket_closed', {
          subject: ticket.subject,
          hostName: ticket.host?.name || '系统',
          closedBy: user.username
        })
      }
    } catch (err) {
      console.error('[Tickets] Failed to send notification:', err)
    }

    return reply.send({
      message: 'Ticket closed successfully'
    })
  })

  // ==================== 宿主机所有者 API ====================

  /**
   * 获取宿主机收到的工单列表
   * GET /tickets/hosts/:hostId
   * 支持 active 状态筛选、搜索
   */
  fastify.get<{
    Params: { hostId: string }
    Querystring: {
      status?: ExtendedTicketStatus
      search?: string
      page?: number
      pageSize?: number
    }
  }>('/hosts/:hostId', {
    onRequest: [fastify.authenticate]
  }, async (request: FastifyRequest<{
    Params: { hostId: string }
    Querystring: {
      status?: ExtendedTicketStatus
      search?: string
      page?: number
      pageSize?: number
    }
  }>, reply: FastifyReply) => {
    const { user } = request
    const hostId = parsePositiveId(request.params.hostId)
    const { status, search, page, pageSize } = request.query

    if (hostId === null) {
      return reply.code(400).send(apiError(ErrorCode.INVALID_ID))
    }

    // 验证宿主机所有权
    const host = await db.getHostById(hostId)
    if (!host || host.user_id !== user.id) {
      return reply.code(403).send(apiError(ErrorCode.FORBIDDEN))
    }

    // 验证状态
    if (status && status !== 'active' && !VALID_STATUSES.includes(status as TicketStatus)) {
      return reply.code(400).send(apiError(ErrorCode.INVALID_PARAMS, 'Invalid status'))
    }

    const result = await ticketDb.getHostTickets(hostId, {
      status: status as TicketStatus | 'active' | undefined,
      search,
      page: parsePositiveInteger(page, 1),
      pageSize: parsePositiveInteger(pageSize, 10, 100)
    })

    return reply.send(result)
  })

  /**
   * 获取所有宿主机的工单（汇总视图）
   * GET /tickets/my-hosts
   * 支持 active 状态筛选、搜索
   */
  fastify.get<{
    Querystring: {
      status?: ExtendedTicketStatus
      hostId?: number
      sourceType?: 'all' | 'user' | 'official' | 'hosted'
      queue?: 'pending' | 'due_soon' | 'overdue' | 'waiting_user' | 'waiting_internal'
      search?: string
      page?: number
      pageSize?: number
    }
  }>('/my-hosts', {
    onRequest: [fastify.authenticate]
  }, async (request: FastifyRequest<{
    Querystring: {
      status?: ExtendedTicketStatus
      hostId?: number
      sourceType?: 'all' | 'user' | 'official' | 'hosted'
      queue?: 'pending' | 'due_soon' | 'overdue' | 'waiting_user' | 'waiting_internal'
      search?: string
      page?: number
      pageSize?: number
    }
  }>, reply: FastifyReply) => {
    const { user } = request
    const { status, hostId, sourceType, queue, search, page, pageSize } = request.query
    const isAdmin = user.role === 'admin'
    const parsedHostId = parseOptionalPositiveId(hostId)

    // 验证状态
    if (status && status !== 'active' && !VALID_STATUSES.includes(status as TicketStatus)) {
      return reply.code(400).send(apiError(ErrorCode.INVALID_PARAMS, 'Invalid status'))
    }

    if (parsedHostId === null) {
      return reply.code(400).send(apiError(ErrorCode.INVALID_ID))
    }

    if (sourceType && !['all', 'user', 'official', 'hosted'].includes(sourceType)) {
      return reply.code(400).send(apiError(ErrorCode.INVALID_PARAMS, 'Invalid source type'))
    }
    if (queue && !['pending', 'due_soon', 'overdue', 'waiting_user', 'waiting_internal'].includes(queue)) {
      return reply.code(400).send(apiError(ErrorCode.INVALID_PARAMS, 'Invalid queue'))
    }
    if (queue && !isAdmin) {
      return reply.code(403).send(apiError(ErrorCode.FORBIDDEN))
    }

    if (!isAdmin && sourceType && sourceType !== 'all' && sourceType !== 'hosted') {
      return reply.code(403).send(apiError(ErrorCode.FORBIDDEN))
    }

    if (parsedHostId !== undefined && sourceType === 'user') {
      return reply.code(400).send(apiError(ErrorCode.INVALID_PARAMS, 'User tickets cannot be filtered by host'))
    }

    // 如果指定了 hostId，验证所有权（管理员跳过验证）
    if (parsedHostId !== undefined && !isAdmin) {
      const host = await db.getHostById(parsedHostId)
      if (!host || host.user_id !== user.id) {
        return reply.code(403).send(apiError(ErrorCode.FORBIDDEN))
      }
    }

    // 管理员查看所有工单，普通用户只查看自己节点的工单
    const result = await ticketDb.getOwnerAllTickets(isAdmin ? undefined : user.id, {
      status: status as TicketStatus | 'active' | undefined,
      hostId: parsedHostId,
      sourceType: sourceType && sourceType !== 'all' ? sourceType : undefined,
      queue,
      search,
      page: parsePositiveInteger(page, 1),
      pageSize: parsePositiveInteger(pageSize, 10, 100)
    })

    return reply.send(result)
  })

  /**
   * 获取待处理工单数量
   * GET /tickets/pending-count
   */
  fastify.get('/pending-count', {
    onRequest: [fastify.authenticate]
  }, async (request: FastifyRequest, reply: FastifyReply) => {
    const { user } = request
    const isAdmin = user.role === 'admin'

    // 检查用户是否拥有节点
    const userHostCount = isAdmin ? 0 : await db.prisma.host.count({
      where: { userId: user.id }
    })

    // 管理员不显示"我的工单"数量（前端已隐藏该标签）
    const [userCount, ownerCount] = await Promise.all([
      isAdmin ? Promise.resolve(0) : ticketDb.getUserOpenTicketCount(user.id),
      ticketDb.getOwnerPendingTicketCount(isAdmin ? undefined : user.id)
    ])

    return reply.send({
      userTickets: userCount,
      hostTickets: ownerCount,
      total: userCount + ownerCount,
      isHostOwner: isAdmin || userHostCount > 0  // 管理员或拥有节点的用户
    })
  })
}
