import type { FastifyReply, FastifyRequest } from 'fastify'
import { Transform } from 'node:stream'
import { TICKET_UPLOAD_BODY_LIMIT } from './ticket-image-limits.js'

export const MAX_TICKET_JSON_BODY_BYTES = 256 * 1024
const ticketWireErrors = new WeakMap<FastifyRequest, Error>()
export function assertTicketPayloadWithinBudget(request: FastifyRequest) {
  const error = ticketWireErrors.get(request)
  if (error) throw error
}
function ticketBodyLimitError() {
  return Object.assign(new Error('Request body is too large'), { statusCode: 413, code: 'FST_REQ_FILE_TOO_LARGE' })
}

/** Cap text/JSON before parsing; the large route limit is for files only. */
export async function limitTicketPayload(request: FastifyRequest, reply: FastifyReply, payload: NodeJS.ReadableStream): Promise<NodeJS.ReadableStream> {
  const multipart = String(request.headers['content-type'] || '').split(';')[0].trim().toLowerCase() === 'multipart/form-data'
  const limit = multipart ? TICKET_UPLOAD_BODY_LIMIT : MAX_TICKET_JSON_BODY_BYTES
  const length = request.headers['content-length']
  if (typeof length === 'string' && /^\d+$/.test(length) && Number(length) > limit) {
    reply.header('Connection', 'close')
    throw ticketBodyLimitError()
  }
  if (multipart) {
    // Multipart's iterator reads request.raw, rather than Fastify's replacement
    // payload. Observe the same stream without diverting its bytes or starting
    // it before the multipart consumer has attached.
    const raw = request.raw
    let received = 0
    const cleanup = () => { raw.off('data', count); raw.off('end', cleanup) }
    const count = (chunk: Buffer) => {
      received += chunk.length
      if (received <= limit || ticketWireErrors.has(request)) return
      const error = ticketBodyLimitError(); ticketWireErrors.set(request, error)
      reply.header('Connection', 'close'); raw.pause()
      if (raw.listenerCount('error')) raw.emit('error', error)
      else if (!reply.sent) reply.code(413).send({ error: error.message, code: error.code })
    }
    const complete = () => { cleanup(); if (ticketWireErrors.has(request)) raw.destroy() }
    raw.on('data', count); raw.pause(); raw.once('end', cleanup)
    reply.raw.once('finish', complete); reply.raw.once('close', complete)
    return payload
  }
  let received = 0
  const limited = new Transform({
    transform(chunk: Buffer, _encoding, done) {
      received += chunk.length
      ;(limited as Transform & { receivedEncodedLength: number }).receivedEncodedLength = received
      if (received > limit) {
        reply.header('Connection', 'close')
        done(ticketBodyLimitError())
      } else done(null, chunk)
    }
  })
  const sourceError = (error: Error) => limited.destroy(error)
  payload.once('error', sourceError)
  limited.once('close', () => payload.removeListener('error', sourceError))
  return payload.pipe(limited)
}

const counts = new Map<number,number>()
const uploadReservations=new WeakMap<FastifyRequest,{release:()=>void;timer:ReturnType<typeof setTimeout>;processing:boolean}>()
let activeUploads=0,activeStorageTests=0
export async function ticketUploadBudget(request: FastifyRequest,reply: FastifyReply) {
  const multipart=String(request.headers['content-type']||'').split(';')[0].trim().toLowerCase()==='multipart/form-data'
  if(!multipart)return
  const id=request.user?.id ?? (request as FastifyRequest & { publicApiTicketAuth?: { userId: number } }).publicApiTicketAuth?.userId
  if(!id)return reply.code(401).send({code:'UNAUTHORIZED',error:'Unauthorized'})
  if(activeUploads>=1 || counts.has(id))return reply.code(429).send({code:'UPLOAD_BUSY',error:'图片上传正在处理，请稍后重试'})
  activeUploads++;counts.set(id,1)
  let released=false
  const release=()=>{if(released)return;released=true;activeUploads--;counts.delete(id)}
  const timeout=setTimeout(()=>{request.raw.destroy(new Error('UPLOAD_DEADLINE_EXCEEDED'));if(!reservation.processing)release()},120000)
  const reservation={release,timer:timeout,processing:false}
  uploadReservations.set(request,reservation)
  timeout.unref()
  const complete=()=>{if(!reservation.processing){clearTimeout(timeout);release()}}
  reply.raw.once('finish',complete);reply.raw.once('close',complete);request.raw.once('aborted',complete)
}
export function beginTicketUploadProcessing(request:FastifyRequest){const reservation=uploadReservations.get(request);if(reservation)reservation.processing=true}
export function completeTicketUploadProcessing(request:FastifyRequest){const reservation=uploadReservations.get(request);if(reservation){clearTimeout(reservation.timer);reservation.release();uploadReservations.delete(request)}}
export async function runStorageTest<T>(action:()=>Promise<T>):Promise<T>{
  if(activeStorageTests>=4)throw Object.assign(new Error('存储连接测试繁忙，请稍后重试'),{statusCode:429})
  activeStorageTests++
  try{return await action()}finally{activeStorageTests--}
}

const imageProxyUsers = new Map<number, number>()
let activeImageProxies = 0
export function reserveTicketImageProxy(userId: number): (() => void) | null {
  if (activeImageProxies >= 8 || (imageProxyUsers.get(userId) || 0) >= 6) return null
  activeImageProxies++; imageProxyUsers.set(userId, (imageProxyUsers.get(userId) || 0) + 1)
  let released = false
  return () => {
    if (released) return
    released = true; activeImageProxies--
    const count = (imageProxyUsers.get(userId) || 1) - 1
    if (count) imageProxyUsers.set(userId, count)
    else imageProxyUsers.delete(userId)
  }
}
