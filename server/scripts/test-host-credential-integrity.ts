import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { mkdtemp, rm, readFile, stat, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { Pool } from 'pg'
import { execFileSync } from 'node:child_process'
import { runInNewContext } from 'node:vm'
const url = new URL(process.env.DATABASE_URL || '')
assert.equal(url.hostname,'127.0.0.1');assert.ok(url.pathname.endsWith('_pool_test'));assert.notEqual(process.env.NODE_ENV,'production')
const state=await mkdtemp(join(tmpdir(),'host-credential-integrity-'))
Object.assign(process.env,{NODE_ENV:'test',ENCRYPTION_KEY:'isolated-host-credential-encryption-key',JWT_SECRET:'isolated-host-credential-jwt-key',FINANCIAL_INTEGRITY_STATE_DIR:state})
const raw=new Pool({connectionString:url.href}),key=process.env.ENCRYPTION_KEY!
assert.equal((await raw.query('SELECT count(*)::int count FROM users')).rows[0].count,0,'requires an empty disposable database')
const {prisma,closePrismaDatabase,initializeFinancialDatabaseIntegrity}=await import('../src/db/prisma.js')
const {HostCredentialIntegrityError,verifyHostCredentialDatabaseSeals,verifyHostCredentials,projectHostCredentials,protectRestoredHostCredentials}=await import('../src/lib/host-credential-integrity.js')
const {caddyCredentialDigest}=await import('../src/lib/caddy-script-token.js')
const tag='host-credential-'+randomUUID(),token=randomUUID(),originalPassword='synthetic-original-caddy'
const legacySource=await readFile(new URL('../../scripts/smoke-legacy-online-upgrade.mjs',import.meta.url),'utf8')
const legacyDeclaration=legacySource.match(/^async function prepareLegacyHostCredentials[\s\S]*?^}/m)?.[0]
assert.ok(legacyDeclaration)
const prepareLegacy=runInNewContext('('+legacyDeclaration+')',{assert,randomUUID})
const taskId=randomUUID(),staging='incudal_restore_'+taskId.replace(/-/g,'')
let restored:Pool|undefined
try {
  const user=await prisma.user.create({data:{username:tag,passwordHash:'unusable-local-fixture',role:'admin',balance:123}})
  const host=await prisma.host.create({data:{userId:user.id,name:tag,url:'https://8.8.8.8:8443',caddyEnabled:true,caddyUsername:'synthetic-caddy-user',caddyPassword:originalPassword,caddyPort:8444,installToken:token,installTokenExpire:new Date('2027-01-01T00:00:00Z')}})
  const digest=caddyCredentialDigest(host)
  const legacy=await prepareLegacy(raw,user.id)
  await initializeFinancialDatabaseIntegrity()
  const baselinePath=join(state,'baseline.json'),baselineBefore=await readFile(baselinePath),metadataBefore=await stat(baselinePath)
  await initializeFinancialDatabaseIntegrity()
  const metadataAfter=await stat(baselinePath)
  assert.deepEqual(await readFile(baselinePath),baselineBefore)
  for(const field of ['ino','uid','gid','mode','mtimeMs'] as const)assert.equal(metadataAfter[field],metadataBefore[field],'repeat validation never replaces the original private baseline')
  if(process.platform==='linux'&&process.env.GITHUB_ACTIONS==='true'&&process.env.RUNNER_ENVIRONMENT==='github-hosted'){
    const interrupted=JSON.parse(baselineBefore.toString());delete interrupted.hostCredentialSignature
    await writeFile(baselinePath,JSON.stringify(interrupted))
    const rootInit="const {initializeFinancialDatabaseIntegrity,closePrismaDatabase}=await import("+JSON.stringify(new URL('../src/db/prisma.js',import.meta.url).href)+");await initializeFinancialDatabaseIntegrity();await closePrismaDatabase();process.exit(0)"
    execFileSync('sudo',['--preserve-env=DATABASE_URL,NODE_ENV,JWT_SECRET,ENCRYPTION_KEY,FINANCIAL_INTEGRITY_STATE_DIR',process.execPath,'--import','tsx','--input-type=module','-'],{input:rootInit,env:process.env,stdio:'pipe',timeout:30000})
    const recovered=await stat(baselinePath)
    assert.equal(recovered.uid,metadataBefore.uid);assert.equal(recovered.gid,metadataBefore.gid);assert.equal(recovered.mode&0o777,metadataBefore.mode&0o777)
    assert.deepEqual(await readFile(baselinePath),baselineBefore,'root recovery preserves the service-owned private marker and original signed values')
  }
  const stored=(await raw.query('SELECT caddy_password,install_token,install_token_hash,credential_seal FROM hosts WHERE id=$1',[host.id])).rows[0]
  assert.notEqual(stored.caddy_password,originalPassword);assert.notEqual(stored.install_token,token)
  assert.match(stored.credential_seal,/^[a-f0-9]{64}$/);assert.match(stored.install_token_hash,/^[a-f0-9]{64}$/)
  const view=await prisma.host.findUniqueOrThrow({where:{id:host.id}})
  assert.equal(view.caddyPassword,originalPassword);assert.equal(view.installToken,token);assert.equal(caddyCredentialDigest(view),digest)
  assert.equal((await prisma.host.findUniqueOrThrow({where:{installToken:token},select:{id:true}})).id,host.id)
  assert.equal(await prisma.host.findUnique({where:{installToken:stored.install_token}}),null)
  assert.equal(await prisma.host.findUnique({where:{installToken:stored.install_token_hash}}),null)
  const legacyBefore=(await raw.query('SELECT caddy_password,install_token,install_token_hash,credential_seal,install_token_expire FROM hosts WHERE id=$1',[legacy.id])).rows[0]
  assert.notEqual(legacyBefore.caddy_password,legacy.password)
  assert.equal(await prepareLegacy(raw,user.id,legacy),legacy)
  assert.equal(await prepareLegacy(raw,user.id,legacy),legacy)
  assert.deepEqual((await raw.query('SELECT caddy_password,install_token,install_token_hash,credential_seal,install_token_expire FROM hosts WHERE id=$1',[legacy.id])).rows[0],legacyBefore,'late rollback/retry never inserts or re-signs its already encrypted fixture')
  const legacyView=await prisma.host.findUniqueOrThrow({where:{id:legacy.id}})
  assert.equal(legacyView.caddyPassword,legacy.password);assert.equal(legacyView.installToken,legacy.token);assert.equal(legacyView.installTokenExpire?.toISOString(),legacy.expiresAt)
  await assert.rejects(prepareLegacy(raw,user.id),/unrecorded fixture/)
  await assert.rejects(prepareLegacy(raw,user.id,{...legacy,ownerId:user.id+1}),/original host owner/)
  await assert.rejects(prepareLegacy(raw,user.id,{...legacy,id:2147483647}),/original host record/)
  await prisma.host.delete({where:{id:legacy.id}})
  const bulk=await prisma.host.createManyAndReturn({data:[{userId:user.id,name:tag+'-bulk',url:'https://8.8.8.8:8443',caddyPassword:'synthetic-bulk'}],include:{user:{select:{id:true,role:true}}}})
  assert.equal(bulk.length,1);assert.equal(bulk[0].caddyPassword,'synthetic-bulk')
  assert.deepEqual(bulk[0].user,{id:user.id,role:'admin'})
  const duplicate=await prisma.host.createMany({data:[{id:host.id,userId:user.id,name:tag+'-duplicate',url:'https://8.8.8.8:8443',caddyPassword:'must-not-replace'}],skipDuplicates:true})
  assert.equal(duplicate.count,0);assert.equal((await prisma.host.findUniqueOrThrow({where:{id:host.id}})).caddyPassword,originalPassword)
  await verifyHostCredentialDatabaseSeals(raw,key,true);await prisma.host.delete({where:{id:bulk[0].id}})
  await raw.query('UPDATE users SET role=$2 WHERE id=$1',[user.id,'user'])
  await assert.rejects(prisma.host.createManyAndReturn({data:[{userId:user.id,name:tag+'-forged-user',url:'https://8.8.8.8:8443'}],include:{user:true}}),'bulk insertion must verify returned existing authentication relations')
  await raw.query('UPDATE users SET role=$2 WHERE id=$1',[user.id,'admin'])
  assert.equal(await prisma.host.count({where:{name:tag+'-forged-user'}}),0,'invalid related user rolls back the entire host insertion')
  const child = "const {prisma,closePrismaDatabase}=await import("+JSON.stringify(new URL('../src/db/prisma.js',import.meta.url).href)+");const h=await prisma.host.findUniqueOrThrow({where:{id:Number(process.env.TEST_HOST_ID)}});if(h.caddyPassword!==process.env.TEST_HOST_PASS||h.installToken!==process.env.TEST_INSTALL_TOKEN)throw Error('RESTART_CREDENTIAL_MISMATCH');await closePrismaDatabase();console.log('PASS independent process retained original host credentials');process.exit(0)"
  const restarted=execFileSync(process.execPath,['--import','tsx','--input-type=module','-e',child],{cwd:process.cwd(),env:{...process.env,TEST_HOST_ID:String(host.id),TEST_HOST_PASS:originalPassword,TEST_INSTALL_TOKEN:token},encoding:'utf8',timeout:20000})
  assert.ok(restarted.includes('PASS independent process'))
  assert.deepEqual(await prisma.host.findUniqueOrThrow({where:{id:host.id},select:{id:true}}),{id:host.id},'secret fields added for verification never widen projection')
  assert.equal((await prisma.host.updateMany({where:{id:host.id},data:{caddyEnabled:false}})).count,1)
  assert.equal((await prisma.host.findUniqueOrThrow({where:{id:host.id}})).caddyPassword,originalPassword)
  const reference=await raw.connect();let referenceTimer:ReturnType<typeof setTimeout>|undefined
  try {
    await reference.query('BEGIN');await reference.query('SELECT id FROM hosts WHERE id=$1 FOR KEY SHARE',[host.id])
    await Promise.race([prisma.host.update({where:{id:host.id},data:{status:'online'}}),new Promise((_,reject)=>{referenceTimer=setTimeout(()=>reject(Error('HOST_METADATA_BLOCKED_BY_CUSTOMER_FK')),2000)})])
  } finally {clearTimeout(referenceTimer);await reference.query('ROLLBACK');reference.release()}
  await prisma.host.update({where:{id:host.id},data:{caddyEnabled:true}})
  const current=(await raw.query('SELECT caddy_password,credential_seal FROM hosts WHERE id=$1',[host.id])).rows[0]
  await raw.query('UPDATE hosts SET caddy_password=$2 WHERE id=$1',[host.id,'db-forged-caddy'])
  assert.equal((await prisma.host.createMany({data:[{id:host.id,userId:user.id,name:tag+'-tampered-duplicate',url:'https://8.8.8.8:8443'}],skipDuplicates:true})).count,0)
  await assert.rejects(prisma.host.findUnique({where:{id:host.id}}),HostCredentialIntegrityError)
  await raw.query('UPDATE hosts SET caddy_password=$2 WHERE id=$1',[host.id,current.caddy_password])
  await raw.query('UPDATE hosts SET is_installed=true WHERE id=$1',[host.id])
  await assert.rejects(prisma.host.findUnique({where:{id:host.id}}),HostCredentialIntegrityError,'database changes cannot reopen installation authority')
  await raw.query('UPDATE hosts SET is_installed=false WHERE id=$1',[host.id])
  process.env.ENCRYPTION_KEY='different-isolated-host-credential-key'
  await assert.rejects(prisma.host.findUnique({where:{id:host.id}}),HostCredentialIntegrityError)
  process.env.ENCRYPTION_KEY=key
  await raw.query('UPDATE hosts SET credential_seal=NULL WHERE id=$1',[host.id])
  await assert.rejects(initializeFinancialDatabaseIntegrity(),HostCredentialIntegrityError,'a missing seal is never silently re-enrolled')
  await raw.query('UPDATE hosts SET credential_seal=$2 WHERE id=$1',[host.id,current.credential_seal])
  await initializeFinancialDatabaseIntegrity()
  await verifyHostCredentialDatabaseSeals(raw,key,true)
  await assert.rejects(protectRestoredHostCredentials(raw,key,taskId),HostCredentialIntegrityError,'live database cannot use the archive migration authority')
  await raw.query('CREATE DATABASE '+staging+' TEMPLATE template0')
  const destination=new URL(url);destination.pathname='/'+staging
  restored=new Pool({connectionString:destination.href})
  await restored.query('CREATE TABLE hosts(id INT PRIMARY KEY,user_id INT NOT NULL,caddy_enabled BOOLEAN NOT NULL,caddy_username TEXT,caddy_password TEXT,caddy_port INT,install_token TEXT,install_token_hash TEXT,install_token_expire TIMESTAMP(3),is_installed BOOLEAN DEFAULT false,install_pending BOOLEAN DEFAULT false,cert_download_count INT DEFAULT 0,cert_download_expire TIMESTAMP(3),credential_seal TEXT)')
  await restored.query('INSERT INTO hosts(id,user_id,caddy_enabled,caddy_username,caddy_password,caddy_port,install_token,install_token_expire) VALUES($1,$2,true,$3,$4,8444,$5,$6)',[host.id,user.id,host.caddyUsername,originalPassword,token,host.installTokenExpire])
  await protectRestoredHostCredentials(restored,key,taskId)
  await verifyHostCredentialDatabaseSeals(restored,key,true)
  const row=(await restored.query('SELECT id,user_id AS "userId",caddy_enabled AS "caddyEnabled",caddy_username AS "caddyUsername",caddy_password AS "caddyPassword",caddy_port AS "caddyPort",install_token AS "installToken",install_token_hash AS "installTokenHash",install_token_expire AT TIME ZONE \'UTC\' AS "installTokenExpire",is_installed AS "isInstalled",install_pending AS "installPending",cert_download_count AS "certDownloadCount",cert_download_expire AT TIME ZONE \'UTC\' AS "certDownloadExpire",credential_seal AS "credentialSeal" FROM hosts')).rows[0]
  verifyHostCredentials(row,key);assert.equal(projectHostCredentials(row).caddyPassword,originalPassword);assert.equal(projectHostCredentials(row).installToken,token)
  await protectRestoredHostCredentials(restored,key,taskId);assert.equal((await restored.query('SELECT credential_seal FROM hosts')).rows[0].credential_seal,row.credentialSeal,'repeated authenticated staging migration keeps the original sealed bytes')
  assert.ok(JSON.parse(await readFile(join(state,'baseline.json'),'utf8')).hostCredentialSignature)
  const fleet:number[]=[],started=Date.now();let next=0
  await Promise.all(Array.from({length:8},async()=>{while(next<1000){const index=next++;const row=await prisma.host.create({data:{userId:user.id,name:tag+'-fleet-'+index,url:'https://8.8.8.8:8443'}});fleet.push(row.id)}}))
  const createdMs=Date.now()-started,updateStart=Date.now();next=0
  await Promise.all(Array.from({length:8},async()=>{while(next<fleet.length){const id=fleet[next++]!;await prisma.host.update({where:{id},data:{status:'online'}})}}))
  const updatedMs=Date.now()-updateStart
  assert.equal(await prisma.host.count({where:{id:{in:fleet},status:'online'}}),1000)
  await verifyHostCredentialDatabaseSeals(raw,key,true)
  console.log(JSON.stringify({encryptedHostFleet:1000,concurrency:8,createdMs,updatedMs,customerForeignKeyDoesNotBlock:true}))
  await prisma.host.deleteMany({where:{id:{in:fleet}}})
  assert.equal((await prisma.user.findUniqueOrThrow({where:{id:user.id}})).balance.toString(),'123')
  console.log('PASS real isolated PG: original Caddy/installation token, ciphertext at rest, keyed lookup, unchanged grant digest, exact projections, bulk update, tampering/wrong-key/missing-seal rejection, repeat init and guarded staging conversion; wallet unchanged')
  await prisma.host.delete({where:{id:host.id}});await prisma.user.delete({where:{id:user.id}})
} finally {
  if(restored)await restored.end()
  await raw.query('DROP DATABASE IF EXISTS '+staging+' WITH (FORCE)')
  await closePrismaDatabase();await raw.query("DO $$ DECLARE t record; BEGIN FOR t IN SELECT tablename FROM pg_tables WHERE schemaname='public' AND tablename <> '_prisma_migrations' LOOP EXECUTE format('TRUNCATE %I CASCADE',t.tablename); END LOOP; END $$")
  await raw.end();await rm(state,{recursive:true,force:true})
}
process.exit(0)
