import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { EventEmitter } from 'node:events'
import { request as httpRequest } from 'node:http'
import { Readable } from 'node:stream'
import Fastify from 'fastify'
import type { FastifyReply, FastifyRequest } from 'fastify'
import { captureAgentBodyHash, matchesAgentBodyHash } from '../src/lib/agent-request-body.js'
import { createAgentBodyHash, createAgentSignature, verifyAgentSignature } from '../src/lib/agent-auth.js'

const app = Fastify({ bodyLimit: 2048 })
app.decorateRequest('agentWireBodyHash', null)
const secret = 'ias_fixture_only_secret'
app.post('/heartbeat', { preParsing: captureAgentBodyHash }, async (request, reply) => {
  const bodyHash = String(request.headers['x-body-hash'])
  const signature = String(request.headers['x-signature'])
  const signed = { method: 'POST', path: '/heartbeat', timestamp: '1', nonce: 'fixture', bodyHash }
  if (!matchesAgentBodyHash(request, bodyHash) || !verifyAgentSignature(secret, signed, signature)) {
    return reply.code(401).send({ ok: false })
  }
  return { ok: true }
})
async function send(body: string, hash = createHash('sha256').update(body).digest('hex')) {
  return app.inject({ method: 'POST', url: '/heartbeat', payload: body, headers: {
    'content-type': 'application/json', 'x-body-hash': hash,
    'x-signature': createAgentSignature(secret, { method: 'POST', path: '/heartbeat', timestamp: '1', nonce: 'fixture', bodyHash: hash })
  } })
}
try {
  for (const body of [
    '{"load":1e-7,"bytes":9007199254740993}',
    '{"line":"\\u2028\\u2029","label":"<>&"}',
    '{"2":true,"10":false,"negativeZero":-0}',
    '{"emoji":"😀","unicode":"中文","nested":{"b":1,"a":2}}'
  ]) assert.equal((await send(body)).statusCode, 200, body)
  const legacy = { z: 1, a: { y: 2, x: 3 } }
  assert.equal((await send(JSON.stringify(legacy), createAgentBodyHash(legacy))).statusCode, 200)
  const original = '{"bytes":1}'
  const hash = createHash('sha256').update(original).digest('hex')
  assert.equal((await send('{"bytes":2}', hash)).statusCode, 401, 'modified report must fail')
  assert.equal((await send('{')).statusCode, 400, 'malformed JSON must not bypass parser')
  assert.equal((await send(JSON.stringify({ label: 'x'.repeat(2048) }))).statusCode, 413, 'bounded body')
  await app.listen({ host: '127.0.0.1', port: 0 })
  const chunked = (body: Buffer) => new Promise<number>((resolve, reject) => {
    const bodyHash = createHash('sha256').update(body).digest('hex')
    const request = httpRequest({ host: '127.0.0.1', port: (app.server.address() as { port: number }).port, path: '/heartbeat', method: 'POST',
      headers: { 'content-type': 'application/json', 'x-body-hash': bodyHash,
        'x-signature': createAgentSignature(secret, { method: 'POST', path: '/heartbeat', timestamp: '1', nonce: 'fixture', bodyHash }) } }, response => {
      response.resume(); response.once('end', () => resolve(response.statusCode!))
    })
    request.once('error', reject)
    // Split UTF-8 and escape sequences across actual HTTP chunks.
    for (let at = 0; at < body.length; at += 3) request.write(body.subarray(at, at + 3))
    request.end()
  })
  assert.equal(await chunked(Buffer.from('{"emoji":"😀","unicode":"中文","bytes":9007199254740993}')), 200)
  assert.equal(await chunked(Buffer.from(JSON.stringify({ label: 'x'.repeat(2048) }))), 413, 'chunked body has the same limit')

  const streamingRequest = { routeOptions: { bodyLimit: 1024 * 1024 }, headers: {}, raw: new EventEmitter(), agentWireBodyHash: null } as unknown as FastifyRequest
  const reply = { header() { return this } } as unknown as FastifyReply
  const chunks = Array.from({ length: 16 }, (_, index) => Buffer.alloc(32768, index))
  let produced = 0
  const source = Readable.from((async function* () { for (const chunk of chunks) { produced++; yield chunk } })(), { objectMode: false, highWaterMark: 1024 })
  const stream = await captureAgentBodyHash(streamingRequest, reply, source)
  await new Promise(resolve => setImmediate(resolve))
  assert.ok(produced < chunks.length, 'preParsing passes backpressure instead of collecting the whole body')
  assert.equal(streamingRequest.agentWireBodyHash, null, 'a partial stream has no completed digest')
  const received: Buffer[] = []
  for await (const chunk of stream) received.push(chunk)
  assert.deepEqual(Buffer.concat(received), Buffer.concat(chunks))
  assert.equal(streamingRequest.agentWireBodyHash, createHash('sha256').update(Buffer.concat(chunks)).digest('hex'))
  const broken = new Readable({ read() { this.push(Buffer.from('{')); this.destroy(Error('isolated source failure')) } })
  streamingRequest.agentWireBodyHash = null
  const interrupted = await captureAgentBodyHash(streamingRequest, reply, broken)
  await assert.rejects(async () => { for await (const _chunk of interrupted) { /* consume the real stream */ } }, /isolated source failure/)
  assert.equal(streamingRequest.agentWireBodyHash, null, 'source failure cannot publish a partial digest')
  console.log('agent wire body authentication: 8 vectors plus real HTTP chunking, stream backpressure and source failure passed')
} finally { await app.close() }
