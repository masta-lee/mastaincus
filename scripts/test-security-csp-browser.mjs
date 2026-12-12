import assert from 'node:assert/strict'
import {createServer} from 'node:http'
import {readFile,stat,mkdir,writeFile} from 'node:fs/promises'
import {resolve,extname,sep} from 'node:path'
import {Browser,sleep} from '../.agents/skills/design-taste-frontend/scripts/lib/cdp.mjs'
const root=resolve(import.meta.dirname,'..'),template=await readFile(resolve(root,'deploy/nginx-split-intranet.conf.example'),'utf8')
const policies=[...template.matchAll(/add_header Content-Security-Policy "([^"\n]+)" always;/g)].map(match=>match[1])
assert.equal(policies.length,2);assert.ok(policies.every(policy=>!policy.split(';').find(rule=>rule.trim().startsWith('script-src')).includes('unsafe-inline')))
const servers=[];let browser
const mime={'.js':'text/javascript','.css':'text/css','.html':'text/html','.svg':'image/svg+xml','.json':'application/json','.webp':'image/webp','.woff2':'font/woff2'}
const output=resolve(root,'logs','security-csp-browser-'+new Date().toISOString().replace(/[:.]/g,'-')+'-'+process.pid)
await mkdir(output,{recursive:true});process.env.TASTE_SKILL_TMP=output
const measurements=[]
const focused=process.argv.includes('--admin-button-only')
function luminance(color){const values=(color.match(/[\d.]+/g)||[]).slice(0,3).map(Number);assert.equal(values.length,3,color);return values.map(value=>{const s=value/255;return s<=0.04045?s/12.92:((s+0.055)/1.055)**2.4}).reduce((sum,value,index)=>sum+value*[0.2126,0.7152,0.0722][index],0)}
function contrast(foreground,background){const a=luminance(foreground),b=luminance(background);return(Math.max(a,b)+0.05)/(Math.min(a,b)+0.05)}
function composite(color,surface,opacity){const rgb=value=>(value.match(/[\d.]+/g)||[]).slice(0,3).map(Number);const foreground=rgb(color),background=rgb(surface);assert.equal(foreground.length,3);assert.equal(background.length,3);return 'rgb('+foreground.map((value,index)=>value*opacity+background[index]*(1-opacity)).join(',')+')'}
function visibleContrast(state,color=state.foreground){return state.opacity===1?contrast(color,state.background):contrast(composite(color,state.surface,state.opacity),composite(state.background,state.surface,state.opacity))}
async function buttonState(page){return page.eval(()=>{const button=document.querySelector('form button[type="submit"]');if(!button)return null;const style=getComputedStyle(button),rect=button.getBoundingClientRect(),spinner=button.querySelector('.admin-auth-spinner');return{label:button.innerText.trim(),foreground:style.color,background:style.backgroundColor,surface:getComputedStyle(button.closest('.card')||button.parentElement).backgroundColor,opacity:Number(style.opacity),visible:style.display!=='none'&&style.visibility!=='hidden',disabled:button.disabled,rect:{x:rect.x,y:rect.y,width:rect.width,height:rect.height},spinnerColor:spinner?getComputedStyle(spinner).borderTopColor:null}})}
function checkButton(state,label){assert.ok(state?.visible&&state.opacity>0&&state.label&&state.rect.width>100&&state.rect.height>=32,label+' has a visible labelled submit');assert.ok(!state.label.includes('auth.'),label+' label is translated');assert.ok(visibleContrast(state)>=4.5,label+': foreground '+state.foreground+' on '+state.background+' hides the label')}
try {
  browser=await Browser.launch()
  for(const [index,entry]of ['user','admin'].entries()) {
    if(focused&&entry!=='admin')continue
    const directory=resolve(root,'client/dist',entry)
    const pendingLogins=[]
    const server=createServer(async(request,response)=>{
      response.setHeader('Content-Security-Policy',policies[index]);response.setHeader('Cache-Control','no-store')
      const path=new URL(request.url,'http://fixture.invalid').pathname
      if(path==='/api/auth/login'&&request.method==='POST'){request.resume();response.setHeader('Content-Type','application/json');pendingLogins.push(response);return}
      if(path.startsWith('/api/')){response.setHeader('Content-Type','application/json');response.end(JSON.stringify(path.endsWith('/public')||path.includes('/config')?{brandName:'Incudal',turnstileEnabled:false}:{providers:[],data:[],success:true}));return}
      try {
        const file=resolve(directory,'.'+decodeURIComponent(path));assert.ok(file===directory||file.startsWith(directory+sep))
        const target=(await stat(file).catch(()=>null))?.isFile()?file:resolve(directory,'index.html')
        response.setHeader('Content-Type',mime[extname(target)]||'application/octet-stream');response.end(await readFile(target))
      }catch{response.writeHead(404);response.end()}
    });servers.push(server);await new Promise(done=>server.listen(0,'127.0.0.1',done))
    const port=server.address().port
    const page=await browser.newPage({reducedMotion:true})
    await page.send('Page.addScriptToEvaluateOnNewDocument',{source:`const q=new URL(location.href).searchParams;localStorage.setItem('locale',q.get('guardLocale'));localStorage.setItem('theme',q.get('guardTheme'));localStorage.removeItem('token');window.cspViolations=[];document.addEventListener('securitypolicyviolation',event=>window.cspViolations.push({directive:event.effectiveDirective,blocked:event.blockedURI}));`})
    for(const locale of focused?['zh-CN']:['zh-CN','zh-TW','en'])for(const theme of ['light','dark'])for(const width of focused?[1440]:[390,1440]) {
      await page.setViewport({width,height:900,mobile:width<768})
      await page.goto(`http://127.0.0.1:${port}/login?guardLocale=${locale}&guardTheme=${theme}`,{settleMs:600})
      for(let deadline=Date.now()+10000;!await page.eval(()=>document.querySelectorAll('input').length>=2);){assert.ok(Date.now()<deadline,`${entry} login did not load`);await sleep(100)}
      assert.equal(await page.eval(theme=>document.documentElement.classList.contains(theme),theme),true)
      assert.deepEqual(await page.eval(()=>window.cspViolations.filter(event=>/script|style/.test(event.directive))),[],`${entry}/${locale} shipped login script and styles comply with actual header`)
      const label=`${entry}/${locale}/${theme}/${width}`
      const idle=await buttonState(page);measurements.push({entry,locale,theme,width,state:'idle',...idle,contrast:idle?visibleContrast(idle):null})
      if(entry==='admin'&&locale==='zh-CN')await page.screenshot({path:resolve(output,`${entry}-${locale}-${theme}-${width}-idle.png`),format:'png'})
      checkButton(idle,label)
      if(entry==='admin')assert.equal(idle.label,{'zh-CN':'继续','zh-TW':'繼續',en:'Continue'}[locale])
      await page.send('Input.dispatchMouseEvent',{type:'mouseMoved',x:idle.rect.x+idle.rect.width/2,y:idle.rect.y+idle.rect.height/2});await sleep(180)
      const hover=await buttonState(page);measurements.push({entry,locale,theme,width,state:'hover',...hover});checkButton(hover,label+'/hover')
      if(entry==='admin'){
        await page.eval(()=>{for(const [index,input]of [...document.querySelectorAll('form input')].slice(0,2).entries()){input.value=index?'SyntheticUiFixturePassword9!':'ui-fixture@example.invalid';input.dispatchEvent(new Event('input',{bubbles:true}))}document.querySelector('form').requestSubmit()})
        for(let deadline=Date.now()+10000;!pendingLogins.length||!await page.eval(()=>document.querySelector('.admin-auth-submit:disabled .admin-auth-spinner'));){assert.ok(Date.now()<deadline,label+' actual login did not reach loading and the fixture server');await sleep(50)}
        assert.equal(pendingLogins.length,1,label+' real login request reached the fixture server')
        const loading=await buttonState(page);measurements.push({entry,locale,theme,width,state:'loading',...loading});checkButton(loading,label+'/loading')
        assert.equal(loading.disabled,true);assert.ok(visibleContrast(loading,loading.spinnerColor)>=4.5,label+' loading spinner is visible')
        if(locale==='zh-CN')await page.screenshot({path:resolve(output,`${entry}-${locale}-${theme}-${width}-loading.png`),format:'png'})
        pendingLogins.shift().writeHead(503).end(JSON.stringify({code:'AUTH_SERVICE_UNAVAILABLE',error:'Controlled local verification outage'}))
        for(let deadline=Date.now()+10000;await page.eval(()=>document.querySelector('.admin-auth-submit').disabled);){assert.ok(Date.now()<deadline,label+' login button did not recover');await sleep(50)}
        assert.equal(await page.eval(()=>document.querySelector('.admin-auth-error')?.innerText.includes('Controlled local verification outage')),true)
        const recovered=await buttonState(page);measurements.push({entry,locale,theme,width,state:'recovered',...recovered});checkButton(recovered,label+'/recovered');assert.equal(recovered.label,idle.label)
        await page.eval(()=>document.querySelector('form button[type="submit"]').click())
        for(let deadline=Date.now()+10000;!pendingLogins.length;){assert.ok(Date.now()<deadline,label+' retry did not reach the fixture server');await sleep(50)}
        assert.equal(pendingLogins.length,1);assert.equal((await buttonState(page)).disabled,true)
        pendingLogins.shift().writeHead(503).end(JSON.stringify({code:'AUTH_SERVICE_UNAVAILABLE',error:'Controlled local verification outage'}))
        for(let deadline=Date.now()+10000;await page.eval(()=>document.querySelector('.admin-auth-submit').disabled);){assert.ok(Date.now()<deadline,label+' retry did not recover');await sleep(50)}
        checkButton(await buttonState(page),label+'/retry-recovered')
      }
      await page.eval(()=>{const script=document.createElement('script');script.textContent='window.inlineAttackRan=true';document.head.append(script)})
      assert.equal(await page.eval(()=>window.inlineAttackRan===true),false)
      console.log(`PASS Chrome shipped ${label}: submit/hover${entry==='admin'?'/loading/disabled/retry':''} readable, CSP clean, inline injection blocked`)
    }
    await page.close()
  }
  console.log('Browser evidence: '+output)
}finally{await writeFile(resolve(output,'measurements.json'),JSON.stringify(measurements,null,2));if(browser)await browser.close();for(const server of servers){server.closeAllConnections();await new Promise(done=>server.close(done))}}
