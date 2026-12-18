import assert from 'node:assert/strict'
import { randomUUID, randomBytes, generateKeyPairSync } from 'node:crypto'
import { mkdir, readFile, writeFile, stat } from 'node:fs/promises'
import { join, resolve } from 'node:path'
import { execFile, spawn } from 'node:child_process'
import { fileURLToPath } from 'node:url'
import { promisify } from 'node:util'
import { Client } from 'pg'
import { encryptBackup, decryptBackup, hashFile } from '../src/services/platform-backup-archive.js'
import { readHostKernelInspection, type HostKernelInspection } from '../src/lib/host-kernel-maintenance-plan.js'
const exec = promisify(execFile), url = new URL(process.env.DATABASE_URL || '')
assert.equal(url.hostname, '127.0.0.1');assert.ok(['55453','55454'].includes(url.port));assert.ok(url.pathname.endsWith('_pool_test'))
assert.notEqual(process.env.NODE_ENV,'production');process.env.NODE_ENV='test'
process.env.FINANCIAL_INTEGRITY_STATE_DIR=resolve('..','logs','host-ip-finance-'+randomUUID())
const toolRoot = process.env.HOST_IP_PG_TOOLS;assert.ok(toolRoot, 'Supply the existing local PG tools directory')
const pgTool = (name:string) => join(toolRoot, name + (process.platform === 'win32' ? '.exe' : ''))
const originalEncryptionKey=process.env.ENCRYPTION_KEY||randomBytes(32).toString('hex');process.env.ENCRYPTION_KEY=originalEncryptionKey
const { encryptSensitiveData } = await import('../src/lib/security.js')
const { generateAgentId, generateAgentSecret, hashAgentSecret, createAgentBodyHash, createAgentSignature } = await import('../src/lib/agent-auth.js')
const { prisma, closePrismaDatabase, initializeFinancialDatabaseIntegrity } = await import('../src/db/prisma.js')
const { financialIntegrityStatePath } = await import('../src/lib/financial-integrity.js')
const { verifyHostCredentialDatabaseSeals, projectHostCredentials } = await import('../src/lib/host-credential-integrity.js')
const isolation = await prisma.$queryRaw<Array<{count:bigint}>>`SELECT COUNT(*) AS count FROM users`
assert.equal(Number(isolation[0].count),0,'roundtrip requires an empty disposable source database')
const id = randomUUID(), prefix = 'ip-backup-' + id, database = 'ip_roundtrip_' + id.replaceAll('-', '')
const dir = resolve('..', 'logs', 'host-ip-fix-backup-roundtrip', id);await mkdir(dir,{recursive:true})
const adminUrl = new URL(url);adminUrl.pathname='/postgres';const admin = new Client({connectionString:adminUrl.href});await admin.connect()
const env = {...process.env, PGHOST:url.hostname, PGPORT:url.port, PGUSER:decodeURIComponent(url.username), PGPASSWORD:decodeURIComponent(url.password), PGCONNECT_TIMEOUT:'10'}
const actor = await prisma.user.create({data:{username:prefix,role:'admin',passwordHash:'fixture-only',balance:77}})
const batch = await prisma.hostOnboardingBatch.create({data:{id,createdById:actor.id,name:prefix,accountLabel:'isolated',defaults:{}}})
let target:Client|undefined, created=false
try {
 const plan = (branch:string,version:string):HostKernelInspection => ({status:'up-to-date',branch,flavor:'linux-virt',bootloader:'grub',
  runningRelease:version.replace('-r0','-0-virt'),installedVersion:version,candidateVersion:null,candidateRelease:null,planHash:null,reason:null})
 const state = (branch:string,version:string) => ({status:'verified',kernel:{revision:'host-kernel-v1',identityHash:'b'.repeat(64),status:'up-to-date',
  checkedAt:'2026-12-18T00:00:00.000Z',nextCheckAt:'2026-12-19T00:00:00.000Z',reason:null,plan:plan(branch,version)}})
 const originalSshFingerprint='SHA256:'+Buffer.alloc(32,3).toString('base64').replace(/=+$/,'')
 const originalPeerKey=Buffer.alloc(32,5).toString('base64')
 const stable325State=state('3.25','7.3.9-r0'),stable324State=state('3.24','6.18.68-r0')
 const host = await prisma.host.create({data:{userId:actor.id,name:prefix,url:'https://10.253.241.1:8443',natPublicIp:'4.2.2.8',natBindIp:'10.0.0.13', singleTenant:true,isInstalled:true,status:'online',
  managementSshHost:'10.253.241.1',managementSshPort:22,managementSshUser:'root',securityHardening:stable325State,cpuAllowanceMax:200,memoryMax:768,customerDiskGiB:30,
  publicIpv6Sync:{observedIp:'2001:db8:2::8',status:'pending',error:'IP_V6_CHECK_PENDING',retryAttempts:2},
  publicIpSync:{observedIp:'4.2.2.9',status:'pending',error:'IP_SSH_UNREACHABLE',retryAttempts:3,nextCheckAt:'2030-01-01T00:00:00Z'},publicIpSyncBlocked:false,
  onboardingNode:{create:{batchId:batch.id,name:prefix,publicIp:'4.2.2.7',managementIp:'10.253.241.1',nodePublicKey:originalPeerKey,sshFingerprint:originalSshFingerprint,
   status:'succeeded',deletedAt:new Date(),credentialsExpireAt:new Date(0)}}},include:{onboardingNode:true}})
 const task = await prisma.hostOnboardingNode.create({data:{batchId:batch.id,name:prefix+'-new',publicIp:'4.2.2.7',status:'queued',credentialsExpireAt:new Date(0)}})
 const hidden = await prisma.hostOnboardingNode.create({data:{batchId:batch.id,name:prefix+'-deleted',publicIp:'4.2.2.6',status:'failed',deletedAt:new Date(),credentialsExpireAt:new Date(0)}})
 const secondHost = await prisma.host.create({data:{userId:actor.id,name:prefix+'-second',url:'https://10.253.241.2:8443',natPublicIp:'4.2.2.4',singleTenant:true,isInstalled:true,status:'online',
  securityHardening:stable324State,cpuAllowanceMax:200,memoryMax:768,customerDiskGiB:30,
  onboardingNode:{create:{batchId:batch.id,name:prefix+'-second',publicIp:'4.2.2.5',status:'succeeded',credentialsExpireAt:new Date(0)}}}})
 const originalAgents:Array<{agentId:string;hostId:number;branch:string;secret:string}>=[]
 for(const [targetHost,branch] of [[host,'3.25'],[secondHost,'3.24']] as const) {
  const agentId=generateAgentId(),secret=generateAgentSecret();originalAgents.push({agentId,secret,hostId:targetHost.id,branch})
  await prisma.hostAgent.create({data:{hostId:targetHost.id,agentId,secretHash:hashAgentSecret(secret),secretEncrypted:encryptSensitiveData(secret),
   status:'online',version:branch==='3.25'?'v1.0.26':'v1.0.25',lastSeenAt:new Date(),lastReport:{metrics:{kernelVersion:branch==='3.25'?'7.3.9-0-virt':'6.18.68-0-virt'}}}})
  await prisma.instance.create({data:{userId:actor.id,hostId:targetHost.id,
  name:prefix+'-customer-'+branch.replace('.','-'),incusId:prefix+'-customer-'+branch.replace('.','-'),image:'images:alpine/'+branch+'/cloud',status:'running',cpu:200,memory:768,disk:30720,
  ipv4:'10.10.0.2',ipv6:branch==='3.25'?'2001:db8:1::25':'2001:db8:1::24',billingPrice:9.5,expiresAt:new Date('2030-01-01T00:00:00Z'),
  rootPassword:encryptSensitiveData('isolated-customer-'+randomBytes(12).toString('hex')),
  snapshottedSpecs:{managedCleanup:{uuid:randomUUID(),attempt:randomUUID()},originalCustomerData:'preserved'}}})
 }
 await prisma.host.update({where:{id:host.id},data:{publicIpSyncBlocked:true}})
 const originalHostTokens = new Map<number,string>()
 for(const [targetHost,branch]of [[host,'3.25'],[secondHost,'3.24']] as const){
  const token=randomUUID();originalHostTokens.set(targetHost.id,token)
  await prisma.host.update({where:{id:targetHost.id},data:{caddyUsername:'roundtrip-caddy',caddyPassword:'synthetic-roundtrip-'+branch,caddyPort:8444,caddyEnabled:true,installToken:token,installTokenExpire:new Date('2030-01-01T00:00:00Z')}})
 }
 await initializeFinancialDatabaseIntegrity()
 const customerSql='SELECT id,user_id,host_id,name,image,status,ipv4,ipv6,cpu,memory,disk,billing_price::text,expires_at::text,root_password,snapshotted_specs FROM instances WHERE user_id=$1 ORDER BY id'
 const originalCustomers=await prisma.$queryRawUnsafe(customerSql,actor.id)
 const dump=join(dir,'database.dump'), runtime=join(dir,'runtime.env'), encrypted=join(dir,'fixture.picbkp'), metadata={format:1 as const,id,installationId:randomUUID(),version:'1.8.28',createdAt:new Date().toISOString(),migrationHash:'a'.repeat(64),postgresMajor:16,databaseBytes:10000000}
 await exec(pgTool('pg_dump'),['--format=custom','--create','--large-objects','--file',dump,'--dbname',url.pathname.slice(1)],{env,maxBuffer:1000000})
 metadata.databaseBytes=(await stat(dump)).size
 await writeFile(runtime,'FIXTURE_ISOLATED=true\nENCRYPTION_KEY='+originalEncryptionKey+'\n')
 const management=join(dir,'management.key'),gateway=join(dir,'gateway.conf'),peer=join(dir,'peer.json')
 await writeFile(management,generateKeyPairSync('ed25519').privateKey.export({format:'pem',type:'pkcs8'}))
 await writeFile(gateway,'[Interface]\nAddress = 10.253.240.1/20\nPrivateKey = '+randomBytes(32).toString('base64')+'\n')
 await writeFile(peer,JSON.stringify({nodeId:host.onboardingNode!.id,managementIp:'10.253.241.1',nodePublicKey:originalPeerKey,sshFingerprint:originalSshFingerprint}))
 const identitySources=[{name:'management.key',path:management},{name:'gateway.conf',path:gateway},{name:'peers/'+host.onboardingNode!.id+'.json',path:peer}]
 await encryptBackup([{name:'database.dump',path:dump},{name:'runtime.env',path:runtime},{name:'finance-baseline.json',path:financialIntegrityStatePath()},...identitySources],metadata,'isolated-fixture-password',encrypted)
 const decoded=await decryptBackup(encrypted,'isolated-fixture-password',join(dir,id))
 assert.equal(await hashFile(decoded.files.get('database.dump')!),await hashFile(dump))
 for(const identity of identitySources) assert.equal(await hashFile(decoded.files.get(identity.name)!),await hashFile(identity.path),'original management identity preserved by authenticated archive')
 await admin.query('CREATE DATABASE "'+database+'" TEMPLATE template0');created=true
 await exec(pgTool('pg_restore'),['--dbname',database,'--no-owner','--no-privileges','--exit-on-error','--single-transaction',decoded.files.get('database.dump')!],{env,maxBuffer:1000000})
 const targetUrl=new URL(url);targetUrl.pathname='/'+database;target=new Client({connectionString:targetUrl.href});await target.connect()
 const restoredRuntime=await readFile(decoded.files.get('runtime.env')!,'utf8')
 const restoredKey=/^ENCRYPTION_KEY=(.+)$/m.exec(restoredRuntime)?.[1];assert.ok(restoredKey,'original runtime key is included in the authenticated backup')
 await verifyHostCredentialDatabaseSeals(target,restoredKey,true)
 await assert.rejects(verifyHostCredentialDatabaseSeals(target,restoredKey+'changed',true))
 for(const [targetHost,branch]of [[host,'3.25'],[secondHost,'3.24']] as const){
  const row=(await target.query('SELECT id,user_id AS "userId",caddy_enabled AS "caddyEnabled",caddy_username AS "caddyUsername",caddy_password AS "caddyPassword",caddy_port AS "caddyPort",install_token AS "installToken",install_token_hash AS "installTokenHash",install_token_expire AT TIME ZONE \'UTC\' AS "installTokenExpire",credential_seal AS "credentialSeal" FROM hosts WHERE id=$1',[targetHost.id])).rows[0]
  assert.notEqual(row.caddyPassword,'synthetic-roundtrip-'+branch);assert.equal(projectHostCredentials(row).caddyPassword,'synthetic-roundtrip-'+branch);assert.equal(projectHostCredentials(row).installToken,originalHostTokens.get(targetHost.id))
 }
 const child=spawn(process.execPath,['--import','tsx',fileURLToPath(new URL('./fixtures/check-restored-alpine-agents.ts',import.meta.url))],
  {env:{...process.env,DATABASE_URL:targetUrl.href,ENCRYPTION_KEY:restoredKey},stdio:['pipe','pipe','pipe'],timeout:60000})
 let childOutput='',childErrors='';child.stdout.on('data',chunk=>{childOutput=(childOutput+chunk).slice(-65536)});child.stderr.on('data',chunk=>{childErrors=(childErrors+chunk).slice(-65536)})
 child.stdin.end(JSON.stringify(originalAgents.map(agent=>{const payload={method:'POST',path:'/api/agent/heartbeat',timestamp:String(Date.now()),nonce:randomUUID(),
  bodyHash:createAgentBodyHash({metrics:{alpineBranch:agent.branch}})};return{agentId:agent.agentId,hostId:agent.hostId,branch:agent.branch,secretHash:hashAgentSecret(agent.secret),
  payload,signature:createAgentSignature(agent.secret,payload)}})))
 const childCode=await new Promise<number|null>((resolve,reject)=>{child.once('error',reject);child.once('close',resolve)})
 assert.equal(childCode,0,'new process validates original Agent signatures from restored credentials: '+childErrors)
 assert.equal(JSON.parse(childOutput).restoredAgentsVerified,2)
 const nodeRows=async()=> (await target!.query('SELECT id,public_ip,active_public_ip,host_id,status,deleted_at,identity_reset,peer_retirement FROM host_onboarding_nodes WHERE batch_id=$1 ORDER BY id',[batch.id])).rows
 const restored=await nodeRows()
 const restoredVersions=(await target.query('SELECT id,security_hardening FROM hosts WHERE id=ANY($1::int[]) ORDER BY id',[[host.id,secondHost.id]])).rows
 assert.deepEqual(restoredVersions.find(row=>row.id===host.id).security_hardening,stable325State)
 assert.deepEqual(restoredVersions.find(row=>row.id===secondHost.id).security_hardening,stable324State)
 for(const row of restoredVersions) assert.equal(readHostKernelInspection(row.security_hardening.kernel.plan).status,'up-to-date','mixed restored host versions remain readable')
 assert.ok(JSON.stringify((await target.query(customerSql,[actor.id])).rows)===JSON.stringify(originalCustomers),'mixed-host restore preserves customer UUID, ownership, network, limits, price and expiry')
 assert.equal((await target.query('SELECT balance::text FROM users WHERE id=$1',[actor.id])).rows[0].balance,'77.00','restore preserves the original balance')
 const restoredIdentity=(await target.query('SELECT management_ip,node_public_key,ssh_fingerprint FROM host_onboarding_nodes WHERE id=$1',[host.onboardingNode!.id])).rows[0]
 assert.deepEqual(restoredIdentity,{management_ip:'10.253.241.1',node_public_key:originalPeerKey,ssh_fingerprint:originalSshFingerprint})
 const restoredV6=(await target.query('SELECT public_ipv6_sync FROM hosts WHERE id=$1',[host.id])).rows[0].public_ipv6_sync
 assert.deepEqual(restoredV6,{observedIp:'2001:db8:2::8',status:'pending',error:'IP_V6_CHECK_PENDING',retryAttempts:2})
 const restoredSync=(await target.query('SELECT public_ip_sync,public_ip_sync_blocked FROM hosts WHERE id=$1',[host.id])).rows[0]
 assert.deepEqual(restoredSync.public_ip_sync,{observedIp:'4.2.2.9',status:'pending',error:'IP_SSH_UNREACHABLE',retryAttempts:3,nextCheckAt:'2030-01-01T00:00:00Z'})
 assert.equal(restoredSync.public_ip_sync_blocked,true,'restore preserves retry deadline and unverified-address protection')
 assert.equal(restored.find(n=>n.id===host.onboardingNode!.id).active_public_ip,'4.2.2.8','hidden attached task still owns confirmed current address')
 assert.equal(restored.find(n=>n.id===task.id).active_public_ip,'4.2.2.7','historical input can be reused by new task')
 assert.equal(restored.find(n=>n.id===hidden.id).active_public_ip,null,'deleted unprovisioned task has no effective reservation')
 await target.query('UPDATE hosts SET nat_public_ip=$1 WHERE id=$2',['4.2.2.10',host.id])
 assert.equal((await nodeRows()).find(n=>n.id===host.onboardingNode!.id).active_public_ip,'4.2.2.10','restored trigger follows next IP change')
 assert.ok(JSON.stringify((await target.query(customerSql,[actor.id])).rows)===JSON.stringify(originalCustomers),'next public IP change preserves customers and their original identities')
 await assert.rejects(target.query('UPDATE host_onboarding_nodes SET public_ip=$1 WHERE id=$2',['4.2.2.10',task.id]),(error:any)=>error.code==='23505')
 await target.query('UPDATE host_onboarding_nodes SET deleted_at=NOW() WHERE id=$1',[task.id])
 assert.equal((await nodeRows()).find(n=>n.id===task.id).active_public_ip,null)
 // Rebuild the 239-migration schema shape, then apply the trusted migration.
 await target.query('DELETE FROM host_onboarding_nodes WHERE id=$1',[task.id])
 await target.query('DROP TRIGGER host_current_public_ip ON hosts; DROP FUNCTION propagate_host_public_ip(); DROP TRIGGER onboarding_active_public_ip ON host_onboarding_nodes; DROP FUNCTION maintain_onboarding_active_public_ip(); ALTER TABLE host_onboarding_nodes DROP COLUMN active_public_ip; DROP INDEX host_onboarding_nodes_public_ip_updated_at_idx; CREATE UNIQUE INDEX host_onboarding_nodes_public_ip_key ON host_onboarding_nodes(public_ip)')
 const migration=await readFile(new URL('../prisma/migrations/202611040002_host_current_public_ip/migration.sql',import.meta.url),'utf8')
 await target.query('UPDATE hosts SET nat_public_ip=$1 WHERE id=$2',['4.2.2.10',secondHost.id])
 await assert.rejects(target.query(migration),(error:any)=>error.code==='23505','conflicting effective IP ownership must reject the whole migration')
 await target.query('ROLLBACK')
 assert.equal((await target.query("SELECT COUNT(*)::int AS count FROM information_schema.columns WHERE table_name='host_onboarding_nodes' AND column_name='active_public_ip'")).rows[0].count,0,'failed migration leaves the old schema intact')
 assert.ok((await target.query("SELECT to_regclass('host_onboarding_nodes_public_ip_key') AS original_index")).rows[0].original_index,'failed migration preserves original unique index')
 assert.equal((await target.query('SELECT nat_public_ip FROM hosts WHERE id=$1',[host.id])).rows[0].nat_public_ip,'4.2.2.10','migration failure does not alter current host address')
 await target.query('UPDATE hosts SET nat_public_ip=$1 WHERE id=$2',['4.2.2.4',secondHost.id])
 await target.query(migration)
 assert.equal((await nodeRows()).find(n=>n.id===host.onboardingNode!.id).active_public_ip,'4.2.2.10','old backup backfill uses current Host, not original input')
 assert.equal((await nodeRows()).find(n=>n.id===hidden.id).active_public_ip,null)
 // Confirm ON DELETE SET NULL releases a hidden historical task atomically.
 await target.query('DELETE FROM instances WHERE user_id=$1',[actor.id])
 await target.query('DELETE FROM hosts WHERE id=$1',[host.id])
 assert.equal((await nodeRows()).find(n=>n.id===host.onboardingNode!.id).active_public_ip,null)
 await writeFile(join(dir,'verified.json'),JSON.stringify({verifiedAt:new Date().toISOString(),encryptedDumpHash:await hashFile(encrypted),restoredCustomDump:true,mixedAlpine324325:true,mixedAgent2526:true,originalManagementIdentity:true,restoredOriginalAgentSignaturesInNewProcess:true,customerIdentityNetworkBilling:true,ipv6RetryPreserved:true,oldMigrationBackfill:true,conflictingMigrationAtomicRollback:true,activeUnique:true,hiddenAttachedReserved:true,deletedReleased:true,productionAccess:false},null,2))
 console.log('PASS real pg_dump -> authenticated archive -> decrypt -> pg_restore: current/history effective index, hidden attached task, duplicate rejection, future update and deletion; old 239 schema migration backfill. Local isolated database; OSS transport not exercised.')
}finally{
 await target?.end();if(created)await admin.query('DROP DATABASE "'+database+'"');await admin.end()
 await prisma.instance.deleteMany({where:{userId:actor.id}});await prisma.host.deleteMany({where:{userId:actor.id}});await prisma.hostOnboardingBatch.delete({where:{id:batch.id}});await prisma.user.delete({where:{id:actor.id}});await closePrismaDatabase()
 const cleanup=new Client({connectionString:url.href});await cleanup.connect()
 try {await cleanup.query('TRUNCATE financial_integrity_seals,authentication_integrity_seals')}finally{await cleanup.end()}
}
