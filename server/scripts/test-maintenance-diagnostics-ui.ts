/** Real admin client and dialog; only authentication/read APIs use local fixtures. */
import assert from 'node:assert/strict'
import { randomBytes } from 'node:crypto'
import { createRequire } from 'node:module'
import { mkdir, writeFile } from 'node:fs/promises'
import { resolve } from 'node:path'
import { pathToFileURL } from 'node:url'
import Fastify from 'fastify'
import jwt from '@fastify/jwt'
import { Browser } from '../../.agents/skills/design-taste-frontend/scripts/lib/cdp.mjs'
import { probe } from '../../.agents/skills/design-taste-frontend/scripts/lib/probe.mjs'
import { zhCN, en, zhTW } from '../../client/src/locales/security-hardening.js'
import { SECURITY_HARDENING_REVISION } from '../src/lib/security-hardening.js'

const root=resolve(import.meta.dirname,'../..'),out=resolve(root,'logs/maintenance-ui-'+new Date().toISOString().replace(/[:.]/g,'-'))
await mkdir(out,{recursive:true,mode:0o700});await mkdir(resolve(out,'profiles'),{mode:0o700})
process.env.TASTE_SKILL_TMP=resolve(out,'profiles');process.env.NODE_ENV='test'
process.env.DATABASE_URL='postgresql://fixture:fixture@127.0.0.1:1/maintenance_ui_pool_test'
process.env.JWT_SECRET=randomBytes(32).toString('hex');process.env.VITE_APP_ENTRY='admin';process.env.VITE_API_BASE_URL='/api'
const {hardeningPublicView}=await import('../src/lib/hardening-view.js')
const {closePrismaDatabase}=await import('../src/db/prisma.js')
const uuid='11111111-1111-4111-8111-111111111111',hash='a'.repeat(64),plan={status:'available',branch:'3.24',flavor:'linux-virt',bootloader:'grub',runningRelease:'6.18.58-0-virt',installedVersion:'6.18.58-r0',candidateVersion:'6.18.66-r0',candidateRelease:'6.18.66-0-virt',planHash:hash,reason:null}
function report(){
  const now=Date.now(),at=new Date(now).toISOString(),startedAt=new Date(now-60000).toISOString()
  const value=hardeningPublicView({revision:SECURITY_HARDENING_REVISION,status:'verified',phase:'finished',checkedAt:at,nextCheckAt:new Date(now+86400000).toISOString(),
    maintenance:{revision:'host-maintenance-v1',requestId:uuid,identityHash:hash,bootId:uuid,prepareHash:hash,recipe:'alpine-kernel-patch-v1',architecture:'x86_64',phase:'restoring',rebootIssued:true,startedAt,deadline:new Date(now+1140000).toISOString(),customers:[],expectedPlanHash:hash,error:'HARDENING_KERNEL_PACKAGE_INVENTORY_CHANGED'},
    kernel:{revision:'host-kernel-v1',identityHash:hash,status:'retry',checkedAt:at,nextCheckAt:new Date(now+30000).toISOString(),plan,reason:'HARDENING_KERNEL_PACKAGE_INVENTORY_CHANGED'}})
  const attempt={attempt:1,channel:'primary',startedAt:at,statusCode:200,connectionReused:false,requestId:'a'.repeat(16),timings:{dnsMs:0,tcpMs:2,tlsMs:5,firstByteMs:9,readMs:1,totalMs:18}}
  const round={startedAt:at,attempts:1,channel:'primary',totalMs:18,attemptDetails:[attempt]}
  return{hostId:93,...value,heartbeat:{lastSeenAt:new Date(now-30000).toISOString(),status:'online',observedAt:at},readiness:{stock:'unavailable',observedAt:at},
    heartbeatDiagnostics:{version:1,consecutiveFailures:0,last:round,lastFailure:{...round,startedAt:new Date(now-120000).toISOString(),failureStage:'dns',failureCode:'timeout'},lastServer:{version:1,requestId:'b'.repeat(16),timings:{signature:1,nonce:2,heartbeatCommit:4,optionalInstructions:0,total:9}}}}
}
function inventory(){const r=report();return{id:93,name:'#93 新加坡 · 本地验证',accountLabel:null,publicIp:null,managementAddress:'fixture-local',countryCode:'SG',machineGroup:'OCI',regionGroup:'新加坡',architecture:'x86_64',status:'online',isInstalled:true,instanceCount:0,agentLastSeenAt:r.heartbeat.lastSeenAt,machineGroupId:1,regionGroupId:1,resourcePreset:'E2',customerDiskGiB:30,cpuAllowanceMax:200,memoryMax:768,storageSize:34,resourceSnapshot:null,singleTenant:true,stock:'unavailable',sellReason:'not-ready',instances:[],securityHardening:r,portProtocol:{requested:'tcp_udp',applied:'tcp_udp',status:'applied'}}}
let failedRead=false,reads=0
const requests:Array<{path:string;status:number}>=[]
const api=Fastify({logger:false});await api.register(jwt,{secret:randomBytes(32).toString('hex')})
api.addHook('onResponse',async(request,reply)=>{requests.push({path:request.url.split('?')[0],status:reply.statusCode})})
api.get('/api/auth/me',async(request:any,reply)=>{try{await request.jwtVerify();return{success:true,user:{id:1,username:'本地验证管理员',role:'admin',email:'fixture@example.invalid',balance:0,points:0}}}catch{return reply.code(401).send({code:'UNAUTHORIZED'})}})
api.get('/api/health',async()=>({status:'ok',recoveryHeld:false,businessStartupReady:true}))
api.get('/api/system-config/public',async()=>({brandName:'OCI',brandSubtitle:'本地维护验证',avatarApiBase:api.listeningOrigin+'/api/avatar',registrationEnabled:false,requireInviteCode:false,ticketEnabled:true,freeSiteMode:false}))
api.get('/api/avatar/*',async(_r,reply)=>reply.type('image/svg+xml').send('<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 32 32"><circle cx="16" cy="16" r="16" fill="gray"/></svg>'))
api.get('/api/host-onboarding/inventory',async()=>({hosts:[inventory()],total:1,page:1,pageSize:20,machineGroups:['OCI'],regionGroups:['新加坡'],groups:[{id:1,name:'OCI',counts:{total:1,available:0,assigned:0,unavailable:1},regions:[{id:1,machineGroupId:1,name:'新加坡',countryCode:'SG',counts:{total:1,available:0,assigned:0,unavailable:1}}]}],summary:{total:1,available:0,assigned:0,unavailable:1},ungrouped:{total:0,available:0,assigned:0,unavailable:0},sellable:0}))
api.get('/api/hosts/93/security-hardening',async(_r,reply)=>{reads++;return failedRead?reply.code(503).send({code:'LOCAL_FIXTURE_READ_FAILED'}):report()})
api.get('/api/hosts/abuse-policy',async(_r,reply)=>reply.code(503).send({code:'LOCAL_FIXTURE_POLICY_UNAVAILABLE'}))
api.setNotFoundHandler(async(request,reply)=>request.method==='GET'?{success:true,total:0,page:1,pageSize:20,groups:[],hosts:[],batches:[],retirements:[],configured:false,summary:{scanStatus:'pending',unresolved:0,recovering:0,affectedInstances:null,deliveryFailures:0},incidents:[],items:[],data:[],messages:[],notifications:[],enabled:true}:reply.code(405).send({code:'FIXTURE_WRITE_FORBIDDEN'}))
await api.listen({host:'127.0.0.1',port:0})
process.env.VITE_DEV_PROXY_TARGET=api.listeningOrigin!
const token=api.jwt.sign({id:1,role:'admin',sid:'isolated-maintenance-ui'})
const require=createRequire(resolve(root,'client/package.json')),{createServer}=await import(pathToFileURL(require.resolve('vite')).href)
const tailwind=require('tailwindcss/loadConfig')(resolve(root,'client/tailwind.config.js'));tailwind.content=[resolve(root,'client/index.html'),resolve(root,'client/src/**/*.{vue,js,ts}')]
const vite=await createServer({configFile:resolve(root,'client/vite.config.ts'),root:resolve(root,'client'),mode:'development',cacheDir:resolve(out,'vite-cache'),
  css:{postcss:{plugins:[require('tailwindcss')(tailwind),require('autoprefixer')()]}},server:{host:'127.0.0.1',port:19867,strictPort:true}})
let browser:any,activePage:any
const frames:any[]=[]
// Use the real taste inspector's measurements, scoped to the component under
// review. The inert fixture background is not part of this dialog's design.
const componentProbe=probe.toString().replaceAll('document.body', "document.querySelector('dialog[open]')")
async function until(check:()=>Promise<boolean>){const deadline=Date.now()+45000;while(!await check()){assert.ok(Date.now()<deadline,'real maintenance dialog did not reach expected state');await new Promise(resolve=>setTimeout(resolve,80))}}
async function key(page:any,name:string,code:string,vk:number){await page.send('Page.bringToFront');await page.send('Input.dispatchKeyEvent',{type:'keyDown',key:name,code,windowsVirtualKeyCode:vk});if(name==='Enter')await page.send('Input.dispatchKeyEvent',{type:'char',key:name,code,text:'\r',windowsVirtualKeyCode:vk});await page.send('Input.dispatchKeyEvent',{type:'keyUp',key:name,code,windowsVirtualKeyCode:vk})}
try{
  await vite.listen();browser=await Browser.launch()
  for(const [locale,text] of [['zh-CN',zhCN],['en',en],['zh-TW',zhTW]] as const)for(const theme of ['light','dark'])for(const width of [1440,768,390]){
    const page=await browser.newPage({width,height:width===390?844:1000,mobile:width===390,reducedMotion:true})
    activePage=page
    await page.send('Network.enable');await page.send('Network.setBlockedURLs',{urls:['https://*']})
    await page.send('Page.addScriptToEvaluateOnNewDocument',{source:`window.__maintenanceTestErrors=[];const originalError=console.error;console.error=(...args)=>{window.__maintenanceTestErrors.push(args.filter(a=>a instanceof Error).map(a=>a.message));originalError(...args)};localStorage.setItem('token',${JSON.stringify(token)});localStorage.setItem('locale',${JSON.stringify(locale)});localStorage.setItem('theme',${JSON.stringify(theme)});`})
    await page.goto('http://127.0.0.1:19867/admin/host-onboarding',{settleMs:100})
    await until(()=>page.eval((title:string)=>!!Array.from(document.querySelectorAll('button')).find(b=>b.title===title),text.detail))
    await page.eval((title:string)=>{const b=Array.from(document.querySelectorAll('button')).find(b=>b.title===title)!;b.focus()},text.detail)
    await page.eval((title:string)=>Array.from(document.querySelectorAll('button')).find(b=>b.title===title)!.click(),text.detail)
    await until(()=>page.eval(()=>!!document.querySelector('dialog[open] [data-hardening-heartbeat-diagnostics]')))
    assert.equal(await page.eval(()=>location.pathname),'/admin/host-onboarding')
    const metrics=await page.eval(()=>{
      const dialog=document.querySelector<HTMLDialogElement>('dialog[open]')!,box=dialog.getBoundingClientRect(),strong=dialog.querySelector('[data-hardening-heartbeat] strong')!
      const overflow=Array.from(dialog.querySelectorAll<HTMLElement>('p,dl,dd,h2,h3,summary,button')).filter(el=>el.clientWidth>0&&el.scrollWidth>el.clientWidth+1).map(el=>el.tagName)
      return{width:box.width,left:box.left,right:box.right,viewport:innerWidth,height:box.height,viewportHeight:innerHeight,overflow,
        heartbeat:strong.textContent,stock:dialog.querySelector('[data-hardening-readiness] strong')?.textContent,
        diagnosticTop:dialog.querySelector('[data-hardening-diagnostic]')!.getBoundingClientRect().top,diagnosticBottom:dialog.querySelector('[data-hardening-diagnostic]')!.getBoundingClientRect().bottom,
        failure:dialog.querySelector('[data-hardening-diagnostic]')?.textContent,diagnostics:dialog.querySelector('[data-hardening-heartbeat-diagnostics]')?.textContent,
        closeHeight:dialog.querySelector('footer button')!.getBoundingClientRect().height,background:getComputedStyle(dialog).backgroundColor,color:getComputedStyle(dialog).color}
    })
    assert.deepEqual(metrics.overflow,[]);assert.ok(metrics.left>=0&&metrics.right<=metrics.viewport&&metrics.height<=metrics.viewportHeight)
    assert.ok(metrics.closeHeight>=44);assert.equal(metrics.heartbeat,text.heartbeatStates.received);assert.equal(metrics.stock,text.readinessStates.unavailable)
    assert.ok(metrics.failure.includes(text.reasons.HARDENING_KERNEL_PACKAGE_INVENTORY_CHANGED));assert.ok(metrics.diagnostics.includes(text.heartbeatLastFailure))
    assert.ok(metrics.diagnosticTop>=0&&metrics.diagnosticBottom<metrics.viewportHeight,'current failure and next step must be visible without scrolling')
    const inspection=await page.eval((source:string)=>new Function('return ('+source+')()')(),componentProbe)
    assert.deepEqual(inspection.color.lowContrast,[],`maintenance dialog contrast: ${locale}/${theme}/${width}`)
    await page.screenshot({path:resolve(out,`${locale}-${theme}-${width}.png`),format:'png'})
    await page.eval(()=>document.querySelector<HTMLElement>('dialog[open] summary')!.focus());await key(page,'Enter','Enter',13)
    await until(()=>page.eval(()=>!!document.querySelector('dialog[open] details[open]')))
    assert.ok(await page.eval(()=>document.querySelector('dialog[open] details')!.textContent!.includes('0 ms')))
    await key(page,'Escape','Escape',27);await until(()=>page.eval(()=>!document.querySelector('dialog[open]')))
    assert.equal(await page.eval(()=>document.activeElement?.getAttribute('title')),text.detail)
    frames.push({locale,theme,width,...metrics,inspection});await page.close()
    console.log(`Maintenance UI ${locale}/${theme}/${width} passed`)
  }
  const page=await browser.newPage({width:390,height:844,mobile:true,reducedMotion:true})
  await page.send('Page.addScriptToEvaluateOnNewDocument',{source:`localStorage.setItem('token',${JSON.stringify(token)});localStorage.setItem('locale','zh-CN');localStorage.setItem('theme','dark');`})
  await page.goto('http://127.0.0.1:19867/admin/host-onboarding',{settleMs:100})
  await until(()=>page.eval((title:string)=>!!Array.from(document.querySelectorAll('button')).find(b=>b.title===title),zhCN.detail));failedRead=true
  await page.eval((title:string)=>Array.from(document.querySelectorAll('button')).find(b=>b.title===title)!.click(),zhCN.detail)
  await until(()=>page.eval(()=>!!document.querySelector('dialog[open] [role="alert"]')))
  assert.ok(await page.eval(()=>document.querySelector('dialog[open]')!.textContent!.includes('原结果保留')))
  assert.ok(await page.eval(()=>!!localStorage.getItem('token')));assert.equal(await page.eval(()=>location.pathname),'/admin/host-onboarding')
  await page.screenshot({path:resolve(out,'retained-failure-dark-390.png'),format:'png'});failedRead=false
  await page.eval(async()=>{const element=document.querySelector('dialog[open]') as any;await element.__vueParentComponent.setupState.refresh()})
  await until(()=>page.eval(()=>!!document.querySelector('[data-hardening-heartbeat-diagnostics]')&&!document.querySelector('dialog[open] [role="alert"]')))
  await writeFile(resolve(out,'receipt.json'),JSON.stringify({scope:'real admin app/dialog, local authentication and read fixtures, no PG/host/production',frames,reads,readFailureRetained:true,keyboardAndFocus:true},null,2))
  console.log('PASS 18 real Chrome views: three locales, 1440/768/390px, light/dark, 44px close, timing disclosure keyboard, Escape focus, failed read retention and recovery; '+out)
}catch(error){if(activePage){await activePage.screenshot({path:resolve(out,'failed-ui.png'),format:'png'}).catch(()=>{});console.log(JSON.stringify({requests,visible:await activePage.eval(()=>({path:location.pathname,text:document.body.innerText.slice(0,1800),errors:(window as any).__maintenanceTestErrors})).catch(()=>null)}))}throw error
}finally{failedRead=false;await browser?.close();await vite.close();await api.close();await closePrismaDatabase()}
