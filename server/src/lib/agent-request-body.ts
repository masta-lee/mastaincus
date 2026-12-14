import { createHash } from 'node:crypto'
import { Transform, type Readable } from 'node:stream'
import type { FastifyReply, FastifyRequest } from 'fastify'
import { createAgentBodyHash } from './agent-auth.js'
import { chargeAgentRequestBytes, completeAgentRequestBody } from './agent-request-budget.js'

declare module 'fastify' {
  interface FastifyRequest {
    agentWireBodyHash: string | null
  }
}

/** Preserve the bytes signed by Go before JSON parsing changes numbers or escaping. */
export async function captureAgentBodyHash(
  request: FastifyRequest,
  reply: FastifyReply,
  payload: NodeJS.ReadableStream
): Promise<Transform> {
  const limit = request.routeOptions.bodyLimit
  const tooLarge = () => {
    reply.header('Connection', 'close')
    return Object.assign(new Error('Agent report body is too large'), { statusCode: 413 })
  }
  const length = request.headers['content-length']
  if (typeof length === 'string' && /^\d+$/.test(length) && Number(length) > limit) throw tooLarge()
  let size = 0
  const hash = createHash('sha256')
  const signed = new Transform({
    transform(chunk: Buffer, _encoding, done) {
      size += chunk.length
      signed.receivedEncodedLength = size
      if (size > limit) return done(tooLarge())
      try {
        chargeAgentRequestBytes(request, chunk.length)
        hash.update(chunk)
        done(null, chunk)
      } catch (error) {
        reply.header('Connection', 'close').header('Retry-After', '1')
        done(error as Error)
      }
    },
    flush(done) {
      request.agentWireBodyHash = hash.digest('hex')
      completeAgentRequestBody(request)
      done()
    }
  }) as Transform & { receivedEncodedLength: number }
  signed.receivedEncodedLength = 0
  const sourceError = (error: Error) => { signed.destroy(error) }
  const aborted = () => { signed.destroy(Object.assign(new Error('Agent report was aborted'), { statusCode: 400 })) }
  const cleanup = () => {
    payload.removeListener('error', sourceError)
    payload.removeListener('close', sourceClose)
    request.raw.removeListener('aborted', aborted)
  }
  const sourceClose = () => {
    if (!(payload as Readable).readableEnded) aborted()
    cleanup()
  }
  payload.once('error', sourceError)
  payload.once('close', sourceClose)
  request.raw.once('aborted', aborted)
  signed.once('close', () => {
    payload.unpipe(signed)
    if ((payload as Readable).readableEnded) cleanup()
  })
  return payload.pipe(signed)
}

export function matchesAgentBodyHash(request: Pick<FastifyRequest, 'body' | 'agentWireBodyHash'>, expected: string): boolean {
  const hash = expected.toLowerCase()
  // Legacy clients hash the panel's normalized object instead of the wire bytes.
  // Both paths bind the signature to the received report; never trust the header alone.
  return request.agentWireBodyHash === hash || createAgentBodyHash(request.body ?? {}) === hash
}
