// A single legacy backend keeps its original entry/worker and reads protected host credentials.
import * as modules from 'node:module'
import { createRequire } from 'node:module'
import { readFileSync, lstatSync, realpathSync, readlinkSync, existsSync } from 'node:fs'
import { resolve, dirname } from 'node:path'
import { pathToFileURL } from 'node:url'
import { createHash, createHmac, timingSafeEqual } from 'node:crypto'
const ROOT='/usr/local/libexec/incudal/host-credentials-runtime'
const BASELINE='/var/lib/incudal-finance/baseline.json'
function trusted(path,root,owners=[0]) {
  if(!path.startsWith(root+'/')||realpathSync(path)!==path)throw Error('HOST_CREDENTIAL_RUNTIME_UNTRUSTED')
  for(let parent=path;parent!==dirname(root);parent=dirname(parent)){
    const stat=lstatSync(parent)
    if(!owners.includes(stat.uid)||stat.mode&0o022||stat.isSymbolicLink())throw Error('HOST_CREDENTIAL_RUNTIME_UNTRUSTED')
  }
}
async function prepare() {
  const entry=resolve(process.argv[1]||'')
  if(!entry.endsWith('/server/dist/app.js'))return
  const main=realpathSync(entry),app=main.slice(0,-'/server/dist/app.js'.length)
  if(app!=='/opt/incudal'&&!/^\/opt\/incudal\/releases\/[A-Za-z0-9._-]+$/.test(app))throw Error('HOST_CREDENTIAL_LEGACY_ENTRY_UNTRUSTED')
  if(readFileSync(app+'/server/dist/db/prisma.js','utf8').includes('initializeHostCredentialIntegrity'))return
  const marker=existsSync(BASELINE)?JSON.parse(readFileSync(BASELINE,'utf8')):{}
  if(marker.hostCredentialSignature===undefined&&!existsSync(BASELINE+'.hosts-prepared'))return
  const version=JSON.parse(readFileSync(app+'/server/package.json','utf8')).version
  if(['1.8.13','1.8.14'].includes(version))return // The existing security bridge already uses the protected client.
  if(!/^1\.8\.(?:1[5-9]|2[0-7])$/.test(version))throw Error('HOST_CREDENTIAL_LEGACY_VERSION_UNSUPPORTED')
  const runtime=new URL(process.env.DATABASE_URL||'postgresql://invalid@localhost/invalid')
  if(runtime.username!=='incudal'||!['localhost','127.0.0.1','[::1]'].includes(runtime.hostname))throw Error('HOST_CREDENTIAL_LEGACY_DATABASE_UNSUPPORTED')
  const encryptionKey=process.env.ENCRYPTION_KEY||''
  if(encryptionKey.length<16)throw Error('HOST_CREDENTIAL_INTEGRITY_INVALID')
  trusted(BASELINE,'/var/lib/incudal-finance',[0,lstatSync('/var/lib/incudal-finance').uid])
  if(marker.hostCredentialSignature!==undefined){
    const expected=createHmac('sha256',encryptionKey).update('payincus/host-credentials/baseline/v1').digest('hex')
    if(!/^[a-f0-9]{64}$/.test(marker.hostCredentialSignature)||!timingSafeEqual(Buffer.from(marker.hostCredentialSignature,'hex'),Buffer.from(expected,'hex')))throw Error('HOST_CREDENTIAL_INTEGRITY_INVALID')
  }
  trusted(ROOT+'/manifest.json',ROOT)
  const manifest=JSON.parse(readFileSync(ROOT+'/manifest.json','utf8'))
  if(manifest.version!==1||!manifest.files||!manifest.links)throw Error('HOST_CREDENTIAL_RUNTIME_UNTRUSTED')
  for(const [relative,target]of Object.entries(manifest.links)){
    if(relative.startsWith('/')||relative.split('/').some(part=>['.','..',''].includes(part))||typeof target!=='string')throw Error('HOST_CREDENTIAL_RUNTIME_UNTRUSTED')
    const path=ROOT+'/'+relative,stat=lstatSync(path)
    if(!stat.isSymbolicLink()||stat.uid!==0||readlinkSync(path)!==target||!realpathSync(path).startsWith(ROOT+'/'))throw Error('HOST_CREDENTIAL_RUNTIME_UNTRUSTED')
  }
  for(const [relative,hash]of Object.entries(manifest.files)){
    if(relative.startsWith('/')||relative.split('/').some(part=>['.','..',''].includes(part))||!/^[a-f0-9]{64}$/.test(hash))throw Error('HOST_CREDENTIAL_RUNTIME_UNTRUSTED')
    const path=ROOT+'/'+relative;trusted(path,ROOT)
    if(createHash('sha256').update(readFileSync(path)).digest('hex')!==hash)throw Error('HOST_CREDENTIAL_RUNTIME_UNTRUSTED')
  }
  for(const name of ['server/dist/db/prisma.js','server/dist/lib/authentication-integrity.js','server/dist/lib/financial-integrity.js','server/dist/lib/host-credential-integrity.js','host-credentials-loader.mjs'])if(!manifest.files[name])throw Error('HOST_CREDENTIAL_RUNTIME_UNTRUSTED')
  const bindings=['db/prisma.js','lib/authentication-integrity.js','lib/financial-integrity.js'].map(relative=>[pathToFileURL(app+'/server/dist/'+relative).href,pathToFileURL(ROOT+'/server/dist/'+relative).href])
  bindings.push([pathToFileURL(createRequire(main).resolve('@prisma/client')).href,pathToFileURL(createRequire(ROOT+'/server/package.json').resolve('@prisma/client')).href])
  const aliases=new Map(bindings),to=pathToFileURL(ROOT+'/server/dist/db/prisma.js').href
  if(typeof modules.registerHooks==='function')modules.registerHooks({resolve(specifier,context,next){const result=next(specifier,context),target=aliases.get(result.url);return target?{...result,url:target}:result}})
  else if(typeof modules.register==='function')modules.register(pathToFileURL(ROOT+'/host-credentials-loader.mjs').href,import.meta.url,{data:{bindings}})
  else throw Error('HOST_CREDENTIAL_LEGACY_NODE_UNSUPPORTED')
  const current=await import(to)
  await current.initializeFinancialDatabaseIntegrity()
}
await prepare()
