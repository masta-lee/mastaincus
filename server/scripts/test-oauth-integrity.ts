import assert from 'node:assert/strict'
import {createRequire} from 'node:module'
import {randomUUID} from 'node:crypto'
import {mkdtemp,rm} from 'node:fs/promises'
import {tmpdir} from 'node:os'
import {join} from 'node:path'
import Fastify from 'fastify'
import type { PublicApiScope } from '../src/lib/public-api-auth.js'
const req=createRequire(import.meta.url),{Pool}=req('../node_modules/pg')
const base=new URL(process.env.DATABASE_URL||'');assert.equal(base.hostname,'127.0.0.1');assert.ok(base.pathname.endsWith('_pool_test'));const name=base.pathname.slice(1)
const raw=new Pool({connectionString:base.href}),folder=await mkdtemp(join(tmpdir(),'security-regression-'))
assert.equal((await raw.query('SELECT count(*)::int count FROM users')).rows[0].count,0,'regression requires an empty disposable database')
Object.assign(process.env,{NODE_ENV:'test',DATABASE_URL:base.href,ENCRYPTION_KEY:'isolated-oauth-repair-encryption-key',JWT_SECRET:'isolated-oauth-repair-jwt-key',FINANCIAL_INTEGRITY_STATE_DIR:folder})
const {prisma,initializeFinancialDatabaseIntegrity,closePrismaDatabase}=await import('../src/db/prisma.ts')
const {hashOAuthSecret,exchangeOAuthAuthorizationCode,exchangeOAuthRefreshToken}=await import('../src/lib/oauth-provider.ts')
const {createOAuthClientApp,updateOAuthClientApp,createOAuthAuthorizationCode}=await import('../src/lib/oauth-provider.ts')
const {generatePublicApiToken,hashPublicApiToken,getPublicApiTokenPrefix}=await import('../src/lib/public-api-auth.js')
const {default:publicApiRoutes}=await import('../src/routes/public-api.js')

async function checkCurrentOAuthAuthorization(userId: number) {
 const scopes: PublicApiScope[]=['profile:read','balance:read']
 const redirectUri='https://oauth-client.example/current-authorization'
 const {app:client,clientSecret}=await createOAuthClientApp({name:'current-authorization',redirectUris:[redirectUri],scopes,enabled:true,createdByUserId:userId})
 const peer=await prisma.user.create({data:{username:'oauth-peer-'+randomUUID(),passwordHash:'fixture'}})
 const foreignClient=(await createOAuthClientApp({name:'foreign-authorization',redirectUris:[redirectUri],scopes,enabled:true,createdByUserId:userId})).app
 const http=Fastify()
 let patId: number | undefined
 try {
  await http.register(publicApiRoutes,{prefix:'/api/v1'})
  const address=await http.listen({host:'127.0.0.1',port:0})
  const actor={id:userId,sid:randomUUID(),iat:Math.floor(Date.now()/1000)+1}
  const issue=async (requestedScopes: PublicApiScope[])=>{
   const authorization=await createOAuthAuthorizationCode({clientId:client.clientId,redirectUri,scopes:requestedScopes,userId,actor,confirmed:true})
   const code=new URL(authorization.redirectTo).searchParams.get('code')!
   return exchangeOAuthAuthorizationCode({clientId:client.clientId,clientSecret,code,redirectUri})
  }
  const editApp=(currentScopes: PublicApiScope[],enabled=true)=>updateOAuthClientApp(client.id,{name:client.name,redirectUris:[redirectUri],scopes:currentScopes,enabled})
  const read=async (token: string,path='/balance',status=200)=>{
   const response=await fetch(address+'/api/v1'+path,{headers:{authorization:'Bearer '+token},signal:AbortSignal.timeout(15000)})
   const body=await response.json() as any
   assert.equal(response.status,status,path+' must use current authorization')
   if(status===403)assert.equal(body.code,'PUBLIC_API_SCOPE_REQUIRED')
   if(status!==200)assert.equal(body.data,undefined,'denied reads must not return user data')
   if(status===200&&path==='/balance')assert.equal(body.data.userId,userId)
   return body
  }
  const credentials=await issue(scopes)
  const token=await prisma.oAuthAccessToken.findUniqueOrThrow({where:{tokenHash:hashPublicApiToken(credentials.accessToken)}})
  const grant=await prisma.oAuthGrant.findUniqueOrThrow({where:{id:token.grantId!}})
  await read(credentials.accessToken)
  assert.deepEqual((await read(credentials.accessToken,'/me')).meta.scopes,scopes)

  await editApp(['profile:read'])
  const lastUsed=await prisma.oAuthAccessToken.findUniqueOrThrow({where:{id:token.id}})
  await read(credentials.accessToken,'/balance',403)
  assert.equal((await prisma.oAuthAccessToken.findUniqueOrThrow({where:{id:token.id}})).lastUsedAt?.getTime(),lastUsed.lastUsedAt?.getTime(),'denied reads must not update last-used time')
  assert.deepEqual((await read(credentials.accessToken,'/me')).meta.scopes,['profile:read'],'response metadata must omit removed app scopes')
  await editApp(scopes)
  await read(credentials.accessToken)

  const narrower=await issue(['profile:read'])
  await read(credentials.accessToken,'/balance',403)
  assert.deepEqual((await read(credentials.accessToken,'/me')).meta.scopes,['profile:read'],'response metadata must omit removed grant scopes')
  await read(narrower.accessToken,'/balance',403)
  await assert.rejects(exchangeOAuthRefreshToken({clientId:client.clientId,clientSecret,refreshToken:credentials.refreshToken}),/scope/i)
  await issue(scopes)
  await read(credentials.accessToken)
  await read(narrower.accessToken,'/balance',403)

  await prisma.oAuthAccessToken.update({where:{id:token.id},data:{grantId:null}})
  await read(credentials.accessToken,'/balance',401)
  const wrongUserGrant=await prisma.oAuthGrant.create({data:{userId:peer.id,appId:client.id,scopes}})
  await prisma.oAuthAccessToken.update({where:{id:token.id},data:{grantId:wrongUserGrant.id}})
  await read(credentials.accessToken,'/balance',401)
  const wrongAppGrant=await prisma.oAuthGrant.create({data:{userId,appId:foreignClient.id,scopes}})
  await prisma.oAuthAccessToken.update({where:{id:token.id},data:{grantId:wrongAppGrant.id}})
  await read(credentials.accessToken,'/balance',401)
  await prisma.oAuthAccessToken.update({where:{id:token.id},data:{grantId:grant.id}})
  await prisma.oAuthGrant.update({where:{id:grant.id},data:{revokedAt:new Date()}})
  await read(credentials.accessToken,'/balance',401)
  await prisma.oAuthGrant.update({where:{id:grant.id},data:{revokedAt:null}})
  await editApp(scopes,false)
  await read(credentials.accessToken,'/balance',401)
  await editApp(scopes)
  await prisma.oAuthAccessToken.update({where:{id:token.id},data:{revokedAt:new Date()}})
  await read(credentials.accessToken,'/balance',401)
  await prisma.oAuthAccessToken.update({where:{id:token.id},data:{revokedAt:null,expiresAt:new Date(Date.now()-1000)}})
  await read(credentials.accessToken,'/balance',401)
  await prisma.oAuthAccessToken.update({where:{id:token.id},data:{expiresAt:new Date(Date.now()+60000)}})
  await prisma.user.update({where:{id:userId},data:{status:'banned'}})
  await read(credentials.accessToken,'/balance',401)
  await prisma.user.update({where:{id:userId},data:{status:'active'}})
  await read(credentials.accessToken)

  const pat=generatePublicApiToken()
  patId=(await prisma.publicApiToken.create({data:{userId,name:'retained-pat',tokenHash:hashPublicApiToken(pat),tokenPrefix:getPublicApiTokenPrefix(pat),scopes}})).id
  await editApp(['profile:read'])
  await read(pat)
  await Promise.all(Array.from({length:8},()=>read(credentials.accessToken,'/balance',403)))
  await read(credentials.accessToken,'/me')
  await read('poa_'+randomUUID(),'/balance',401)
  await read('ordinary-web-session-fixture','/balance',401)
  console.log(JSON.stringify({currentOAuthAuthorization:true,realLocalHttp:true,appScopeReductionDenied:true,grantScopeReductionDenied:true,retainedScopeWorks:true,effectiveScopeMetadata:true,refreshScopeRecheck:true,missingOrMismatchedGrantDenied:true,revokedExpiredDisabledBannedDenied:true,patUnaffected:true,concurrentReadsAfterReduction:8}))
 } finally {
  await http.close()
  if(patId)await prisma.publicApiToken.delete({where:{id:patId}})
  await prisma.oAuthClientApp.delete({where:{id:client.id}})
  await prisma.oAuthClientApp.delete({where:{id:foreignClient.id}})
  await prisma.user.delete({where:{id:peer.id}})
 }
}
try{
 await initializeFinancialDatabaseIntegrity()
 const user=await prisma.user.create({data:{username:'oauth-repair-'+randomUUID(),passwordHash:'fixture'}})
 const secret='posec_'+randomUUID(),clientId='pocli_'+randomUUID(),redirectUri='https://oauth-client.example/callback'
 const app=await prisma.oAuthClientApp.create({data:{name:'repair',clientId,clientSecretHash:hashOAuthSecret(secret),redirectUris:[redirectUri],scopes:['services:operate'],createdByUserId:user.id}})
 await prisma.oAuthGrant.create({data:{userId:user.id,appId:app.id,scopes:['services:operate']}})
 const code='poc_'+randomUUID()
 await prisma.oAuthAuthorizationCode.create({data:{userId:user.id,appId:app.id,codeHash:hashOAuthSecret(code),redirectUri,scopes:['services:operate'],expiresAt:new Date(Date.now()+60000)}})
 const inputs={clientId,clientSecret:secret,code,redirectUri}
 const results=await Promise.allSettled([exchangeOAuthAuthorizationCode(inputs),exchangeOAuthAuthorizationCode(inputs)])
 assert.equal(results.filter(x=>x.status==='fulfilled').length,1)
 const refresh=(results.find(x=>x.status==='fulfilled') as PromiseFulfilledResult<any>).value.refreshToken
 const refreshes=await Promise.allSettled([exchangeOAuthRefreshToken({clientId,clientSecret:secret,refreshToken:refresh}),exchangeOAuthRefreshToken({clientId,clientSecret:secret,refreshToken:refresh})])
 assert.equal(refreshes.filter(x=>x.status==='fulfilled').length,1)
 const banned='poc_'+randomUUID();await prisma.user.update({where:{id:user.id},data:{status:'banned'}})
 await prisma.oAuthAuthorizationCode.create({data:{userId:user.id,appId:app.id,codeHash:hashOAuthSecret(banned),redirectUri,scopes:['services:operate'],expiresAt:new Date(Date.now()+60000)}})
 await assert.rejects(exchangeOAuthAuthorizationCode({...inputs,code:banned}),/not active/)
 await prisma.user.update({where:{id:user.id},data:{status:'active'}})
 const grant=await prisma.oAuthGrant.upsert({where:{appId_userId:{appId:app.id,userId:user.id}},create:{appId:app.id,userId:user.id,scopes:['services:operate']},update:{revokedAt:null}})
 await prisma.oAuthClientApp.update({where:{id:app.id},data:{enabled:false}})
 await assert.rejects(exchangeOAuthAuthorizationCode({...inputs,code:banned}))
 await prisma.oAuthClientApp.update({where:{id:app.id},data:{enabled:true}})
 await prisma.oAuthGrant.update({where:{id:grant.id},data:{revokedAt:new Date()}})
 await assert.rejects(exchangeOAuthAuthorizationCode({...inputs,code:banned}))
 await prisma.oAuthGrant.update({where:{id:grant.id},data:{revokedAt:null}})
 const sealed=(await raw.query('SELECT signature FROM authentication_integrity_seals WHERE model=$1 AND record_id=$2',['oAuthClientApp',String(app.id)])).rows[0].signature
 await raw.query('UPDATE oauth_client_apps SET enabled=false WHERE id=$1',[app.id])
 await assert.rejects(prisma.oAuthClientApp.count({where:{id:app.id}}))
 await raw.query('UPDATE oauth_client_apps SET enabled=true WHERE id=$1',[app.id])
 assert.equal((await raw.query('SELECT signature FROM authentication_integrity_seals WHERE model=$1 AND record_id=$2',['oAuthClientApp',String(app.id)])).rows[0].signature,sealed)
 const projected=await prisma.oAuthClientApp.findUniqueOrThrow({where:{id:app.id},select:{name:true,createdBy:{select:{username:true}}}})
 assert.deepEqual(Object.keys(projected).sort(),['createdBy','name']);assert.deepEqual(Object.keys(projected.createdBy),['username'])
 await prisma.oAuthClientApp.delete({where:{id:app.id}})
 await checkCurrentOAuthAuthorization(user.id)
 const {verifyFinancialDatabaseSeals}=await import('../src/lib/financial-integrity.ts')
 await verifyFinancialDatabaseSeals(name,process.env.ENCRYPTION_KEY!)
 console.log(JSON.stringify({localDbOnly:true,authorizationCodeSingleUse:true,refreshSingleUse:true,bannedCodeRejected:true,disabledClientRejected:true,revokedGrantRejected:true,compoundUpsertWorks:true,selectedRelationPreservesProjection:true,tamperedAggregateRejected:true,appCascadeSealsClean:true,authenticationSealsEnabled:true}))
}finally{await closePrismaDatabase();await raw.query("DO $$ DECLARE t record; BEGIN FOR t IN SELECT tablename FROM pg_tables WHERE schemaname='public' AND tablename <> '_prisma_migrations' LOOP EXECUTE format('TRUNCATE %I CASCADE',t.tablename); END LOOP; END $$");await raw.end();await rm(folder,{recursive:true,force:true})}
process.exit(0)
