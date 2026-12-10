import type { FastifyInstance } from 'fastify'
import { prisma } from '../db/prisma.js'
import { hostHardeningContext } from '../services/host-hardening-context.js'
import { retryHostMaintenanceInstruction } from '../services/host-maintenance-instruction-queue.js'

/** Administrative status only. Grants no remote action or trust. */
export default async function securityHardeningRoutes(fastify: FastifyInstance) {
  fastify.get<{ Params: { id: string } }>('/:id/security-hardening', { onRequest: [fastify.authenticateAdmin] }, async (request, reply) => {
    reply.header('Cache-Control','no-store')
    const id = Number(request.params.id)
    if (!/^[1-9]\d*$/.test(request.params.id) || !Number.isSafeInteger(id) || id > 2147483647) return reply.code(400).send({ error: 'INVALID_ID' })
    const context = await prisma.$transaction(tx => hostHardeningContext(tx, id), { maxWait: 1000, timeout: 5000, isolationLevel: 'RepeatableRead' })
    if (!context) return reply.code(404).send({ error: 'HOST_NOT_FOUND' })
    return context
  })
  fastify.post<{ Params: { id: string } }>('/:id/security-hardening/instruction-retry', { onRequest: [fastify.authenticateAdmin] }, async (request, reply) => {
    reply.header('Cache-Control','no-store')
    const id = Number(request.params.id), body = request.body
    if (!/^[1-9]\d*$/.test(request.params.id) || !Number.isSafeInteger(id) || id > 2147483647 ||
        !body || typeof body !== 'object' || Array.isArray(body) || Object.keys(body).length) return reply.code(400).send({ error: 'INVALID_REQUEST' })
    try { return await retryHostMaintenanceInstruction(id, request.user.id) }
    catch (error) {
      const code = error instanceof Error ? error.message : ''
      if (code === 'HOST_MAINTENANCE_INSTRUCTION_ACTOR_REVOKED') return reply.code(403).send({ code, error: 'Administrator authority changed' })
      if (code === 'HOST_NOT_FOUND') return reply.code(404).send({ code, error: 'Host not found' })
      if (code === 'HOST_MAINTENANCE_INSTRUCTION_RECOVERY_HELD') return reply.code(503).send({ code, error: 'Recovery protection is active' })
      return reply.code(code === 'HOST_MAINTENANCE_INSTRUCTION_RETRY_UNAVAILABLE' ? 409 : 503).send({
        code: 'HOST_MAINTENANCE_INSTRUCTION_RETRY_UNAVAILABLE', error: 'Refresh the current maintenance check before retrying' })
    }
  })
}
