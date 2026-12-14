import type { FastifyInstance } from 'fastify'
import { prisma } from '../db/prisma.js'
import { authorizeUserWrite } from '../db/user-write-authorization.js'
import { getTicketInstanceRefundQuote } from '../services/ticket-instance-refund.js'
import { readDeletionIntent } from '../services/instance-deletion.js'

class ReadError extends Error {
  constructor(message: string, readonly statusCode: number) { super(message) }
}

export default async function adminTicketRefundRoutes(app: FastifyInstance) {
  for (const endpoint of ['ticket-refund-preview', 'deletion-result'] as const) {
    app.get<{ Params: { id: string } }>(`/api/admin/instances/:id/${endpoint}`, {
      onRequest: [app.authenticate, app.requireAdmin],
      config: { rateLimit: { max: 30, timeWindow: '1 minute' } }
    }, async (request, reply) => {
      reply.header('Cache-Control', 'no-store')
      const id = Number(request.params.id)
      if (!/^[1-9]\d*$/.test(request.params.id) || !Number.isSafeInteger(id) || id > 2147483647) {
        return reply.code(400).send({ error: '无效的实例ID' })
      }
      try {
        return await prisma.$transaction(async tx => {
          const actor = request.user!
          if (!await authorizeUserWrite(tx, actor.id, actor) ||
              (await tx.user.findUnique({ where: { id: actor.id }, select: { role: true } }))?.role !== 'admin') {
            throw new ReadError('管理员权限已变更', 403)
          }
          const instance = await tx.instance.findUnique({ where: { id } })
          if (!instance) throw new ReadError('实例不存在', 404)
          if (endpoint === 'deletion-result') {
            const state = readDeletionIntent(instance.deletionIntent)
            if (!state) throw new ReadError('删除任务不存在', 404)
            return { instanceId: id, refundRequested: state.refund, success: state.status === 'done', pending: state.status !== 'done',
              refundPending: state.refundPending || false, refundAmount: state.refundAmount || 0 }
          }
          if (instance.status === 'deleted' || instance.deletionBillingPending) {
            throw new ReadError('实例正在删除或已删除', 409)
          }
          return { instanceId: id, ownerId: instance.userId, hostId: instance.hostId, incusId: instance.incusId,
            version: instance.version, ...await getTicketInstanceRefundQuote(instance, tx) }
        }, { isolationLevel: 'RepeatableRead' })
      } catch (error) {
        if (error instanceof ReadError) return reply.code(error.statusCode).send({ error: error.message })
        request.log.error({ code: 'TICKET_DELETION_READ_FAILED' }, 'Administrator instance deletion read failed')
        return reply.code(500).send({ error: endpoint === 'deletion-result' ? '删除状态加载失败' : '退款金额加载失败' })
      }
    })
  }
}
