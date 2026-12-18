import assert from 'node:assert/strict'
import { getDateStringInTimezone } from '../src/lib/timezone.js'
import { randomUUID } from 'node:crypto'
import { mkdtemp, rm } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import Fastify from 'fastify'
import multipart from '@fastify/multipart'
import { Pool } from 'pg'
const database=new URL(process.env.DATABASE_URL||'')
assert.equal(database.hostname,'127.0.0.1');assert.ok(database.pathname.endsWith('_pool_test'));assert.notEqual(process.env.NODE_ENV,'production')
const state=await mkdtemp(join(tmpdir(),'security-audit-http-'))
Object.assign(process.env,{NODE_ENV:'test',ENCRYPTION_KEY:'isolated-audit-http-encryption-key',JWT_SECRET:'isolated-audit-http-jwt-key',FINANCIAL_INTEGRITY_STATE_DIR:state})
const raw=new Pool({connectionString:database.href})
assert.equal((await raw.query('SELECT count(*)::int count FROM users')).rows[0].count,0,'requires an empty disposable database')
const {prisma,initializeFinancialDatabaseIntegrity,closePrismaDatabase}=await import('../src/db/prisma.js')
const {encryptSensitiveData}=await import('../src/lib/security.js')
const {invalidateAllConfigCache}=await import('../src/lib/config-cache.js')
const {hashPublicApiToken,getPublicApiTokenPrefix}=await import('../src/lib/public-api-auth.js')
const [configRoutes,packageRoutes,logRoutes,billingRoutes,hostRoutes,ticketRoutes,publicRoutes]=await Promise.all([
  import('../src/routes/system-config.js'),import('../src/routes/packages.js'),import('../src/routes/logs.js'),import('../src/routes/admin-billing.js'),
  import('../src/routes/hosts.js'),import('../src/routes/tickets.js'),import('../src/routes/public-api.js')])
const app=Fastify({forceCloseConnections:true})
const originalFetch=globalThis.fetch
const tag='audit-http-'+randomUUID().slice(0,8)
let bedUploads=0,origin=''
const png=Buffer.from('iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVQIHWP4z8DwHwAFgAI/ScLbtAAAAABJRU5ErkJggg==','base64')
function parseCsv(input:string){
 const rows:string[][]=[],row:string[]=[];let value='',quoted=false
 for(let i=0;i<input.length;i++){
  const c=input[i]
  if(c==='"'){if(quoted&&input[i+1]==='"'){value+='"';i++}else quoted=!quoted}
  else if(c===','&&!quoted){row.push(value);value=''}
  else if(c==='\n'&&!quoted){row.push(value);rows.push([...row]);row.length=0;value=''}
  else value+=c
 }
 if(value||row.length){row.push(value);rows.push([...row])}return rows
}
try{
 await initializeFinancialDatabaseIntegrity()
 await prisma.systemConfig.create({data:{key:'footer_telegram_link',value:'',type:'string'}})
 await prisma.systemConfig.create({data:{key:'brand_name',value:'fixture-brand',type:'string'}})
 for(const [key,value]of [['free_site_register_gift_enabled','false'],['free_site_register_gift_balance','0'],['free_site_register_gift_points','0']])await prisma.systemConfig.create({data:{key,value,type:'string'}})
 const admin=await prisma.user.create({data:{username:tag+'-admin',passwordHash:'unusable-fixture',role:'admin'}})
 const seller=await prisma.user.create({data:{username:tag+'-seller',email:tag+'@example.invalid',passwordHash:'unusable-fixture'}})
 const buyer=await prisma.user.create({data:{username:tag+'-buyer',passwordHash:'unusable-fixture',balance:123}})
 const actors=new Map([admin,seller,buyer].map(user=>[user.id,{...user,sid:randomUUID(),iat:Math.floor(Date.now()/1000)+1}]))
 const authenticate=async(request:any)=>{request.user=actors.get(Number(request.headers['x-fixture-actor']||admin.id))}
 const requireAdmin=async(request:any,reply:any)=>{if(request.user?.role!=='admin')return reply.code(403).send({code:'FORBIDDEN'})}
 for(const name of ['authenticate','authenticateUser','authenticateOptional'])app.decorate(name,authenticate)
 app.decorate('authenticateAdmin',async(request:any,reply:any)=>{await authenticate(request);return requireAdmin(request,reply)})
 app.decorate('requireAdmin',requireAdmin)
 await app.register(multipart,{limits:{fileSize:50*1024*1024,files:6}})
 await app.register(configRoutes.default,{prefix:'/api/system-config'});await app.register(packageRoutes.default,{prefix:'/api/packages'})
 await app.register(logRoutes.default,{prefix:'/api/logs'});await app.register(billingRoutes.default)
 await app.register(hostRoutes.default,{prefix:'/api/hosts'});await app.register(ticketRoutes.default,{prefix:'/api/tickets'})
 await app.register(publicRoutes.default,{prefix:'/api/v1'})
 origin=await app.listen({host:'127.0.0.1',port:0})
 const request=(url:string,actor=admin.id,method:'GET'|'POST'|'PUT'|'PATCH'='GET',payload?:unknown)=>app.inject({method,url,headers:{'x-fixture-actor':String(actor)},payload:payload as any})
 for(const value of ['javascript:alert(1)','data:text/html,fixture','https://user:'+['synthetic','credential'].join('-')+'@example.invalid']){
  const response=await request('/api/system-config',admin.id,'PUT',{configs:[{key:'brand_name',value:'must-not-save'},{key:'footer_telegram_link',value}]})
  assert.equal(response.statusCode,400,response.body)
  assert.equal((await prisma.systemConfig.findUniqueOrThrow({where:{key:'brand_name'}})).value,'fixture-brand','invalid display links cannot partially save a batch')
 }
 assert.equal((await request('/api/system-config',buyer.id,'PUT',{configs:[{key:'footer_telegram_link',value:'https://t.me/incudal_com'}]})).statusCode,403)
 assert.equal((await request('/api/system-config',admin.id,'PUT',{configs:[{key:'footer_telegram_link',value:'https://t.me/incudal_com'}]})).statusCode,200)
 assert.equal((await request('/api/system-config/public')).json().footerTelegramLink,'https://t.me/incudal_com')
 await prisma.systemConfig.update({where:{key:'footer_telegram_link'},data:{value:'javascript:legacy-fixture'}})
 invalidateAllConfigCache()
 assert.equal((await request('/api/system-config/public')).json().footerTelegramLink,null,'legacy unsafe values never enter public link rendering')
 const host=await prisma.host.create({data:{userId:seller.id,name:tag,url:'https://8.8.8.8:8443'}})
 const pkg=await prisma.package.create({data:{userId:seller.id,name:tag,active:true,globalShared:true,cpuMax:1000,memoryMax:2048,diskMax:10240}})
 const plan={packageId:pkg.id,cpu:100,memory:256,disk:1024,portLimit:1,snapshotLimit:1,backupLimit:1,siteLimit:1,swapSize:0,trafficLimit:1024n,billingCycle:1}
 await prisma.packagePlan.create({data:{...plan,name:'published',price:10,isActive:true}})
 await prisma.packagePlan.create({data:{...plan,name:'private-plan',price:99,isActive:false}})
 for(const suffix of ['', '?activeOnly=false']){
  const response=await request('/api/packages/'+pkg.id+'/plans'+suffix,buyer.id)
  assert.equal(response.statusCode,200,response.body);assert.deepEqual(response.json().plans.map((p:any)=>p.name),['published'])
 }
 for(const actor of [seller.id,admin.id])assert.equal((await request('/api/packages/'+pkg.id+'/plans',actor)).json().plans.length,2,'owner/admin keeps inactive plan management')
 const profile=(await request('/api/packages/'+pkg.id+'/owner-info',buyer.id)).json()
 assert.equal(profile.email,'');assert.equal(profile.hostCount,null);assert.equal(profile.instanceCount,null);assert.equal(profile.vipLevel,0)
 const guest=await prisma.instance.create({data:{userId:buyer.id,hostId:host.id,packageId:pkg.id,name:tag,incusId:tag,image:'images:alpine/3.24/cloud',status:'running',cpu:100,memory:256,disk:1024,billingPrice:10,expiresAt:new Date('2027-01-18T00:00:00Z')}})
 await prisma.package.update({where:{id:pkg.id},data:{active:false,hidden:true}})
 assert.equal((await request('/api/packages/'+pkg.id+'/owner-info',buyer.id)).json().email,seller.email,'existing customer retains legitimate private seller detail')
 assert.equal((await request('/api/packages/'+pkg.id+'/owner-info',admin.id)).statusCode,200)
 const stranger=await prisma.user.create({data:{username:tag+'-stranger',passwordHash:'unusable-fixture'}});actors.set(stranger.id,{...stranger,sid:randomUUID(),iat:Math.floor(Date.now()/1000)+1})
 assert.equal((await request('/api/packages/'+pkg.id+'/owner-info',stranger.id)).statusCode,404)
 const formula='=HYPERLINK("https://example.invalid","fixture")'
 await prisma.log.create({data:{userId:buyer.id,module:'system',action:'audit-fixture',content:formula,result:'success'}})
 const audit=await request('/api/logs/audit/export',admin.id)
 assert.equal(audit.statusCode,200);assert.ok(parseCsv(audit.body.replace(/^\ufeff/,'')).some(row=>row.at(-1)==="'"+formula))
 assert.equal((await request('/api/logs/audit/export',buyer.id)).statusCode,403)
 const adjustment=await prisma.balanceAdjustmentRequest.create({data:{userId:buyer.id,requestedByUserId:admin.id,amount:-5,reason:formula}})
 const exported=await request('/api/admin/billing/reconciliation/export?date='+getDateStringInTimezone(adjustment.createdAt,'Asia/Shanghai')+'&type=adjustments',admin.id)
 assert.equal(exported.statusCode,200,exported.body)
 const rows=parseCsv(exported.body.replace(/^\ufeff/,''));assert.equal(rows[1][3],'-5');assert.equal(rows[1][11],"'"+formula)
 for(const actor of [admin.id,buyer.id]){
  const response=await request('/api/hosts',actor,'POST',{name:'PEER'+buyer.id+'-fixture',url:'https://8.8.8.8:8443',certPath:'/dev/zero',keyPath:'/etc/passwd'})
  assert.equal(response.statusCode,400,'arbitrary certificate input is rejected by the real schema')
 }
 assert.equal((await request('/api/hosts/'+host.id,seller.id,'PATCH',{certPath:'/dev/zero'})).statusCode,400)
 for(const [key,value]of [['ticket_image_lsky_base_url','https://8.8.8.8'],['ticket_image_lsky_api_version','v1'],['ticket_image_lsky_token',encryptSensitiveData('synthetic-lsky-token')]])await prisma.systemConfig.create({data:{key,value,type:'string'}})
 globalThis.fetch=(async(input:any,options:any)=>{
  const url=new URL(String(input));if(url.origin===origin)return originalFetch(input,options)
  assert.equal(url.hostname,'8.8.8.8','no external message/provider socket is permitted')
  if(options?.method==='POST'){bedUploads++;return new Response(JSON.stringify({status:true,data:{key:String(bedUploads),url:'https://8.8.8.8/fixture-'+bedUploads+'.png',name:'fixture.png',mimetype:'image/png',width:1,height:1}}),{headers:{'content-type':'application/json'}})}
  if(options?.method==='DELETE')return new Response('{"status":true}',{headers:{'content-type':'application/json'}})
  return new Response(png,{headers:{'content-type':'image/png'}})
 }) as typeof fetch
 const pat='pat_'+Buffer.alloc(32,7).toString('base64url')
 await prisma.publicApiToken.create({data:{userId:buyer.id,name:'isolated-fixture',tokenPrefix:getPublicApiTokenPrefix(pat),tokenHash:hashPublicApiToken(pat),scopes:['tickets:read','tickets:write']}})
 const form=(data=png)=>{const value=new FormData();value.set('subject','Isolated image support');value.set('content','Valid support message');value.append('images',new Blob([data],{type:'image/png'}),'fixture.png');return value}
 const post=async(path:string,payload:FormData,publicApi=false)=>{const response=await fetch(origin+path,{method:'POST',headers:publicApi?{authorization:'Bearer '+pat}:{'x-fixture-actor':String(buyer.id)},body:payload});return{status:response.status,data:await response.json() as any}}
 const web=await post('/api/tickets',form());assert.equal(web.status,201,JSON.stringify(web.data))
 const publicTicket=await post('/api/v1/tickets',form(),true);assert.equal(publicTicket.status,201,JSON.stringify(publicTicket.data))
 assert.equal((await post('/api/tickets/'+web.data.ticket.id+'/messages',form())).status,201)
 assert.equal((await post('/api/v1/tickets/'+publicTicket.data.data.id+'/replies',form(),true)).status,201)
 assert.equal(bedUploads,4)
 const before=await prisma.ticket.count(),oversized=Buffer.alloc(2*1024*1024+1);png.copy(oversized)
 assert.equal((await post('/api/tickets',form(oversized))).status,413)
 assert.equal((await post('/api/v1/tickets',form(oversized),true)).status,413)
 assert.equal(await prisma.ticket.count(),before);assert.equal(bedUploads,4,'rejected bytes never reach the image provider')
 assert.equal((await prisma.instance.findUniqueOrThrow({where:{id:guest.id}})).incusId,guest.incusId)
 assert.equal((await prisma.user.findUniqueOrThrow({where:{id:buyer.id}})).balance.toString(),'123')
 console.log('PASS real PG/Fastify and loopback HTTP: safe config/legacy link, literal audit/financial exports and numeric amount, public/private/customer/owner plan scopes, certificate schemas, four image ticket routes and 2MiB rejection; original customer/wallet preserved. Provider/notification network remains isolated.')
}finally{
 globalThis.fetch=originalFetch;await app.close();await closePrismaDatabase()
 await raw.query("DO $$ DECLARE t record; BEGIN FOR t IN SELECT tablename FROM pg_tables WHERE schemaname='public' AND tablename <> '_prisma_migrations' LOOP EXECUTE format('TRUNCATE %I CASCADE',t.tablename); END LOOP; END $$")
 await raw.end();await rm(state,{recursive:true,force:true})
}
process.exit(0)
