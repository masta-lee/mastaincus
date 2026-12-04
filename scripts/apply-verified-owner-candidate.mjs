// Deploy an unpublished, publisher-signed candidate through the installed OTA
// worker. Only the candidate Release HTTP transport is supplied locally; all
// package verification, backup, migrations, readiness and rollback stay real.
import assert from 'node:assert/strict'
import {readFileSync,createReadStream,existsSync,realpathSync,lstatSync,writeFileSync} from 'node:fs'
import {createHash,createPublicKey,verify} from 'node:crypto'
import {execFileSync} from 'node:child_process'
import {Readable} from 'node:stream'
import {resolve,basename,join} from 'node:path'
import {sealedRuntimeLinks,sealedRuntimeLinksMatch} from './sealed-runtime-links.mjs'
import {drainLegacyOwnerBackend} from './drain-legacy-owner-backend.mjs'

assert.equal(process.platform,'linux');assert.equal(process.getuid(),0)
assert.equal(process.env.INCUDAL_OWNER_CANDIDATE_DEPLOY,'authorized-test')
// systemd-run's root transient task need not inherit a login environment.
// The installed original worker runs git --global and needs its real root HOME.
process.env.HOME='/root'
const archive=resolve(process.argv[2]||''),version=String(process.argv[3]||'')
assert.ok(process.argv.length===4||process.argv.length===5&&process.argv[4]==='--preflight')
const finalizeTool=join(import.meta.dirname,'finalize-verified-owner-candidate.mjs')
const finalizer=lstatSync(finalizeTool);assert.ok(finalizer.isFile()&&!finalizer.isSymbolicLink()&&finalizer.uid===0&&!(finalizer.mode&0o022))
assert.match(version,/^v1\.8\.(?:14|15)-test\.[a-f0-9]{7}$/)
const arch=process.arch==='arm64'?'arm64':'amd64',name=`incudal-${version}-linux-${arch}.tar.gz`
assert.equal(basename(archive),name)
const bytes=readFileSync(archive),sha256=createHash('sha256').update(bytes).digest('hex'),signature=readFileSync(archive+'.sig','utf8').trim()
const key=createPublicKey({format:'der',type:'spki',key:Buffer.concat([Buffer.from('302a300506032b6570032100','hex'),Buffer.from('y6C9aLon6OtgHPp5KPVDpxoNha95YptW03o4Dp2djQA=','base64')])})
assert.ok(verify(null,Buffer.from('payincus/panel-package/v1\n'+version.slice(1)+'\nlinux-'+arch+'\n'+sha256),key,Buffer.from(signature,'base64')))
const app=realpathSync(existsSync('/opt/incudal/current')?'/opt/incudal/current':'/opt/incudal')
assert.ok(app==='/opt/incudal'||app.startsWith('/opt/incudal/releases/'))
assert.ok(!existsSync('/var/lib/incudal-backup/recovery-hold.json'))
// Match the root launcher's sealed current source checks before importing it.
const sourceManifest='/var/lib/incudal-ota/manifests/'+createHash('sha256').update(app).digest('hex')+'.sha256'
for(const file of[sourceManifest,sourceManifest+'.links']){const s=lstatSync(file);assert.ok(s.isFile()&&!s.isSymbolicLink()&&s.uid===0&&s.gid===0&&!(s.mode&0o022))}
execFileSync('sha256sum',['--check','--strict','--quiet',sourceManifest],{cwd:app,stdio:'pipe'})
const links=sealedRuntimeLinks(app)
assert.ok(sealedRuntimeLinksMatch(links,readFileSync(sourceManifest+'.links')),'SEALED_RUNTIME_LINKS_MISMATCH')
const originalOrigins=execFileSync('git',['-C','/opt/incudal','config','--local','--get-all','remote.origin.url'],{encoding:'utf8'}).trim().split(/\r?\n/)
assert.ok(originalOrigins.length===1&&['https://github.com/masta-lee/mastaincus.git','https://github.com/mastalee928/payincus.git'].includes(originalOrigins[0]),'OWNER_CANDIDATE_ORIGIN_UNTRUSTED')
assert.ok(execFileSync('git',['-C','/opt/incudal','remote','get-url','origin'],{encoding:'utf8'}).trim()===originalOrigins[0],'OWNER_CANDIDATE_ORIGIN_REWRITTEN')
assert.ok(execFileSync('git',['-C','/opt/incudal','ls-remote','--get-url','https://github.com/masta-lee/mastaincus.git'],{encoding:'utf8'}).trim()==='https://github.com/masta-lee/mastaincus.git','OWNER_CANDIDATE_SOURCE_REWRITTEN')
// The original sealed worker may predate repository migration. Override only
// its HTTP source, without editing the old runtime, .env or Git metadata.
process.env.SYSTEM_UPDATE_RELEASE_REPOSITORY='masta-lee/mastaincus'
process.env.INCUDAL_APP_DIR=app;process.env.INSTALL_DIR='/opt/incudal';process.env.SYSTEM_UPDATE_APPLY_MODE='artifact';process.env.SERVICE_NAME='incudal-backend'
assert.notEqual(process.env.RUN_DB_CHECKS,'0')
await import(app+'/server/dist/config/env.js')
const {prisma,closePrismaDatabase}=await import(app+'/server/dist/db/prisma.js')
assert.equal(await prisma.systemUpdateTask.count({where:{status:{in:['pending','running']}}}),0)
assert.equal(await prisma.instanceTask.count({where:{status:{in:['PENDING','PROCESSING']}}}),0)
assert.equal(await prisma.restoreTask.count({where:{status:{in:['PENDING','PROCESSING']}}}),0)
assert.equal(await prisma.backupUploadTask.count({where:{status:{in:['PENDING','PROCESSING']}}}),0)
const admin=await prisma.user.findFirstOrThrow({where:{role:'admin',status:'active'},orderBy:{id:'asc'},select:{id:true}})
if(process.argv[4]==='--preflight'){await closePrismaDatabase();console.log('OWNER_SIGNED_CANDIDATE_PREFLIGHT_PASSED');process.exit(0)}
const{migrateCandidateRepositoryConfiguration}=await import(finalizeTool)
migrateCandidateRepositoryConfiguration(archive,version)
// Legacy systemd policy may still have a 30-second stop timeout. Our exact
// sealed current process drains before the original worker's no-op stop call.
try {
 const drained=await drainLegacyOwnerBackend(app)
 // The legacy timeout may happen while idempotent host patrol drains. Never
 // proceed over durable accepted instance/restore/upload work or old tasks.
 assert.equal(await prisma.instanceTask.count({where:{status:{in:['PENDING','PROCESSING']}}}),0)
 assert.equal(await prisma.restoreTask.count({where:{status:{in:['PENDING','PROCESSING']}}}),0)
 assert.equal(await prisma.backupUploadTask.count({where:{status:{in:['PENDING','PROCESSING']}}}),0)
 if(drained.legacyExitTimeout){
  const root=import.meta.dirname;assert.ok(root.startsWith('/root/'))
  execFileSync('/usr/bin/python3',['-I','-B',join(root,'baseline.py'),'verify-after-workers'],{stdio:'pipe',timeout:60000})
  execFileSync(process.execPath,[join(root,'authority.mjs'),'verify'],{stdio:'pipe',timeout:60000})
  execFileSync(process.execPath,[join(root,'customers.mjs'),'verify'],{stdio:'pipe',timeout:60000})
  writeFileSync(join(root,'legacy-exit-timeout.private.json'),JSON.stringify({...drained,at:new Date().toISOString(),taskQueueEmpty:true,originalBaselinesVerified:true}),{mode:0o600,flag:'wx'})
 }
}
catch(error) {
  await closePrismaDatabase()
  // No candidate files or database migrations have been applied. Start the
  // original supported service if graceful drain failed before its worker.
  execFileSync('/usr/bin/systemctl',['start','incudal-backend.service'],{stdio:'pipe',timeout:600000})
  throw error
}
const task=await prisma.systemUpdateTask.create({data:{targetVersion:version,status:'pending',startedByUserId:admin.id}})
const url=`https://github.com/masta-lee/mastaincus/releases/download/${version}/${name}`,manifestUrl=`https://github.com/masta-lee/mastaincus/releases/download/${version}/ota-manifest.json`
const manifest={artifacts:[{name,platform:'linux',arch,url,sha256,size:bytes.length,version,signature}]}
const release={tag_name:version,draft:false,prerelease:true,assets:[{id:1,name:'ota-manifest.json',browser_download_url:manifestUrl},{id:2,name,browser_download_url:url,size:bytes.length,digest:'sha256:'+sha256}]}
const original=globalThis.fetch
globalThis.fetch=async(input,options)=>{
 const address=String(input)
 if(address===`https://api.github.com/repos/masta-lee/mastaincus/releases/tags/${version}`)return Response.json(release)
 if(address===manifestUrl||address==='https://api.github.com/repos/masta-lee/mastaincus/releases/assets/1')return Response.json(manifest)
 if(address===url||address==='https://api.github.com/repos/masta-lee/mastaincus/releases/assets/2')return new Response(Readable.toWeb(createReadStream(archive)),{headers:{'content-length':String(bytes.length)}})
 return original(input,options)
}
process.env.PATH='/usr/local/libexec/incudal/ota-path:'+process.env.PATH
process.argv=[process.execPath,join(app,'server/dist/scripts/run-system-update-task.js'),String(task.id),version]
console.log('OWNER_SIGNED_CANDIDATE_TASK:'+task.id)
await import(join(app,'server/dist/scripts/run-system-update-task.js'))
// The installed worker starts its asynchronous main without exporting it.
// Match the root wrapper's postflight on natural successful worker completion.
process.once('beforeExit',()=>{
 if(process.exitCode){
  // A fatal original-worker preflight can happen before its rollback block.
  // Restart only the same completely sealed original app, never an unknown
  // partially applied tree or a replacement current release.
  const current=realpathSync(existsSync('/opt/incudal/current')?'/opt/incudal/current':'/opt/incudal')
  if(current===app){
   execFileSync('sha256sum',['--check','--strict','--quiet',sourceManifest],{cwd:app,stdio:'pipe'})
   assert.ok(sealedRuntimeLinksMatch(sealedRuntimeLinks(app),readFileSync(sourceManifest+'.links')),'SEALED_RUNTIME_LINKS_MISMATCH')
   execFileSync('/usr/bin/systemctl',['start','incudal-backend.service'],{stdio:'pipe',timeout:600000})
  }
  return
 }
 execFileSync(process.execPath,[finalizeTool,archive,version,String(task.id)],{stdio:'inherit',timeout:180000})
})
