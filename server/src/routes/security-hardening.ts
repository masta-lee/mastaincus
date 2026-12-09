import type { FastifyInstance } from 'fastify'
import { prisma } from '../db/prisma.js'
import { hostHardeningContext } from '../services/host-hardening-context.js'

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
}
