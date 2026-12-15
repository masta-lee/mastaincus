import assert from 'node:assert/strict'
import {readFileSync} from 'node:fs'
import Fastify from 'fastify'
import rateLimit from '@fastify/rate-limit'
import ts from 'typescript'
import {applyConfiguredRouteRateLimits,configuredRateLimitKey,configuredRateLimitError,isPublicVerificationRequest,globalRateLimit} from '../src/config/rate-limit.js'
const source=readFileSync(new URL('../src/app.ts',import.meta.url),'utf8')
assert.ok(source.indexOf('applyConfiguredRouteRateLimits(fastify)') < source.indexOf('await fastify.register(rateLimit,'),'route policies must precede the plugin hook that consumes them')
const app=Fastify()
const handlerStart = source.indexOf('fastify.setErrorHandler('), handlerEnd = source.indexOf('// 注册插件', handlerStart)
assert.ok(handlerStart >= 0 && handlerEnd > handlerStart)
new Function('fastify', 'isPublicVerificationRequest', ts.transpileModule(source.slice(handlerStart, handlerEnd), {
 compilerOptions: { target: ts.ScriptTarget.ES2022, module: ts.ModuleKind.None }
}).outputText)(app, isPublicVerificationRequest)
applyConfiguredRouteRateLimits(app)
await app.register(rateLimit,{...globalRateLimit,keyGenerator:configuredRateLimitKey,errorResponseBuilder:configuredRateLimitError})
app.post('/api/auth/register',async()=>({accepted:true}))
app.post('/api/auth/send-verification-code',async()=>({accepted:true}))
app.post('/api/auth/forgot-password/send-code',async()=>({accepted:true}))
app.post('/api/auth/login',async()=>({accepted:true}))
app.post('/api/agent/heartbeat',async()=>({accepted:true}))
try {
 for(let n=0;n<5;n++){
  const result=await app.inject({method:'POST',url:'/api/auth/register?rotate='+n,remoteAddress:'203.0.113.20',headers:{'x-forwarded-for':`192.0.2.${n+1}`}})
  assert.equal(result.statusCode,n<3?200:429,'exactly three requests, query/header rotation cannot bypass')
 }
 assert.equal((await app.inject({method:'POST',url:'/api/auth/register',remoteAddress:'203.0.113.21'})).statusCode,200)
 for(let n=0;n<6;n++)assert.equal((await app.inject({method:'POST',url:'/api/auth/send-verification-code',remoteAddress:'203.0.113.20'})).statusCode,n<5?200:429)
 for (const path of ['/api/auth/send-verification-code', '/api/auth/forgot-password/send-code']) {
  for(let n=0;n<7;n++) {
   const result=await app.inject({method:'POST',url:path+'?rotate='+n,
    remoteAddress:`2001:db8:1234:5678::${n+1}`,headers:{'x-forwarded-for':`2001:db8:ffff:${n}::1`}})
   assert.equal(result.statusCode,n<5?200:429,'IPv6 address/query/untrusted-header rotation shares the /64 budget for '+path)
   if (result.statusCode === 429) {
    assert.equal(result.json().code, 'TOO_MANY_VERIFICATION_REQUESTS')
    assert.ok(result.json().retryAfterSeconds >= 3590 && result.json().retryAfterSeconds <= 3600)
    assert.equal(Number(result.headers['retry-after']), result.json().retryAfterSeconds, 'source quota exposes its actual wait to the resend UI')
   }
  }
  assert.equal((await app.inject({method:'POST',url:path,remoteAddress:'2001:db8:1234:5679::1'})).statusCode,200,'another /64 is independent')
 }
 for (let n=0;n<5;n++) assert.equal((await app.inject({method:'POST',url:'/api/auth/login',remoteAddress:'2001:db8:1234:5678::1'})).statusCode,200,'mail cooldown does not affect normal password login')
 assert.equal((await app.inject({method:'POST',url:'/api/auth/login',remoteAddress:'2001:db8:1234:5678::2'})).statusCode,200,'normal login keeps per-IP keys')
 for(let n=0;n<6;n++)assert.equal((await app.inject({method:'POST',url:'/api/auth/forgot-password/send-code',remoteAddress:n%2?'::ffff:203.0.113.22':'203.0.113.22'})).statusCode,n<5?200:429,'IPv4-mapped aliases are the same mail source')
 for (let n=0;n<8;n++) assert.equal((await app.inject({method:'POST',url:'/api/agent/heartbeat',remoteAddress:'2001:db8:1234:5678::1'})).statusCode,200,'mail abuse never consumes Agent heartbeat budget')
 console.log('PASS real Fastify rate-limit plugin: installed route policy enforces 3/min registrations and 5/hour verification requests; spoofed headers and query rotation rejected')
} finally {await app.close()}
