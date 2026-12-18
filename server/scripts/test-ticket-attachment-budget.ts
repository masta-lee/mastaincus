import assert from 'node:assert/strict'
import { Readable } from 'node:stream'
import Fastify from 'fastify'
import multipart from '@fastify/multipart'
process.env.DATABASE_URL ||= 'postgresql://guard@127.0.0.1:1/ticket_attachment_guard'
const { readTicketPayload, isHandledTicketPayloadError, ticketPayloadStatusCode, MAX_TICKET_IMAGE_SIZE, TICKET_UPLOAD_BODY_LIMIT } = await import('../src/lib/ticket-attachments.js')
const { ticketUploadBudget, limitTicketPayload, beginTicketUploadProcessing, completeTicketUploadProcessing } = await import('../src/lib/request-budget.js')
const { closePrismaDatabase } = await import('../src/db/prisma.js')
const app = Fastify({ forceCloseConnections: true })
const wireFailures: Error[] = []
app.addHook('onError', async (_request, _reply, error) => { if (error.message === 'Request body is too large') wireFailures.push(error) })
await app.register(multipart, { limits: { fileSize: 50*1024*1024, files: 6 } })
app.post('/upload', {
  onRequest: [async request => { request.user = { id: 1, role: 'user', username: 'isolated-upload' } as any }, ticketUploadBudget],
  preParsing: [limitTicketPayload], bodyLimit: TICKET_UPLOAD_BODY_LIMIT
}, async (request, reply) => {
  beginTicketUploadProcessing(request)
  try {
    const payload = await readTicketPayload(request)
    return { fields: payload.fields, images: payload.images.map(image => ({ bytes: image.sizeBytes, mime: image.contentType })) }
  } catch (error) {
    if (!isHandledTicketPayloadError(error)) throw error
    if (error.message === 'Request body is too large') wireFailures.push(error)
    return reply.code(ticketPayloadStatusCode(error)).send({ error: error.message })
  } finally { completeTicketUploadProcessing(request) }
})
await app.listen({ host: '127.0.0.1', port: 0 })
const endpoint = 'http://127.0.0.1:'+(app.server.address() as {port:number}).port+'/upload'
const boundary = 'isolated-ticket-byte-budget'
const png = Buffer.from('iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVQIHWP4z8DwHwAFgAI/ScLbtAAAAABJRU5ErkJggg==','base64')
const exact = Buffer.alloc(MAX_TICKET_IMAGE_SIZE);png.copy(exact)
function body(files: Array<{ data:Buffer; mime?:string; field?:string }>, content='Valid support message') {
  const chunks=[Buffer.from('--'+boundary+'\r\nContent-Disposition: form-data; name="content"\r\n\r\n'+content+'\r\n')]
  for (const file of files) chunks.push(Buffer.from('--'+boundary+'\r\nContent-Disposition: form-data; name="'+(file.field||'images')+'"; filename="fixture.png"\r\nContent-Type: '+(file.mime||'image/png')+'\r\n\r\n'),file.data,Buffer.from('\r\n'))
  chunks.push(Buffer.from('--'+boundary+'--\r\n'));return Buffer.concat(chunks)
}
let cases = 0
async function post(payload: Buffer, chunked=false) {
  const id = ++cases
  const headers={'content-type':'multipart/form-data; boundary='+boundary}
  const input=chunked?Readable.from((function*(){for(let offset=0;offset<payload.length;offset+=16384)yield payload.subarray(offset,offset+16384)})()):payload
  const response=await fetch(endpoint,{method:'POST',headers,body:input,duplex:'half'} as any).catch(error=>{ throw new Error('Upload case '+id+' ('+payload.length+' bytes; chunked='+chunked+') failed',{cause:error}) })
  console.log('upload case',id,'status',response.status)
  return {status:response.status,body:await response.json() as any}
}
try {
  const normal=await post(body([{data:png}]))
  assert.equal(normal.status,200);assert.equal(normal.body.images[0].bytes,png.length)
  const six=await post(body(Array.from({length:6},()=>({data:exact}))))
  assert.equal(six.status,200,JSON.stringify(six.body));assert.equal(six.body.images.length,6);assert.equal(six.body.images.reduce((sum:number,image:any)=>sum+image.bytes,0),12*1024*1024)
  const oversize=await post(body([{data:Buffer.concat([exact,Buffer.from([0])])}]))
  assert.equal(oversize.status,413,JSON.stringify(oversize.body))
  for(const file of [{data:Buffer.from('<html><script>alert(1)</script></html>')},{data:png,mime:'image/jpeg'},{data:png,mime:'text/html'}]) assert.equal((await post(body([file]))).status,400)
  const huge=Buffer.from(png);huge.writeUInt32BE(8193,16)
  assert.equal((await post(body([{data:huge}]))).status,400)
  assert.equal((await post(body(Array.from({length:7},()=>({data:png}))))).status,413)
  assert.equal((await post(body([{data:Buffer.concat([exact,Buffer.from([0])]),field:'unknown'}]))).status,413)
  const wire=Buffer.alloc(TICKET_UPLOAD_BODY_LIMIT+1,65)
  for (const chunked of [false,true]) {
    const before=wireFailures.length
    try { assert.equal((await post(wire,chunked)).status,413) }
    catch(error) { assert.equal((error as any).cause?.cause?.code,'ECONNRESET','only early closure of the rejected oversized body is permitted') }
    assert.equal(wireFailures.length,before+1,'the actual server must reject declared/chunked wire bytes, even when TCP closes before the client reads 413')
  }
  assert.equal((await post(body([{data:png}]))).status,200,'rejected requests release the global/per-user upload reservation')
  console.log('PASS actual loopback HTTP multipart: 2MiB inclusive, six images/12MiB, signature/MIME/dimensions, seventh/unknown/oversize rejection, declared/chunked wire limit and subsequent normal upload')
} finally { await app.close();await closePrismaDatabase() }
