import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { initialize, resolve as resolveLegacy } from '../../scripts/host-credentials-loader.mjs'
const source = readFileSync(new URL('../../scripts/host-credentials-startup.mjs',import.meta.url),'utf8')
const installer = readFileSync(new URL('../../scripts/install-host-credentials-runtime.sh',import.meta.url),'utf8')
const auth = readFileSync(new URL('../src/lib/authentication-integrity.ts',import.meta.url),'utf8')
const from='file:///opt/incudal/releases/old/server/dist/db/prisma.js',to='file:///usr/local/libexec/incudal/host-credentials-runtime/server/dist/db/prisma.js'
initialize({bindings:[[from,to]]})
const original={url:from,format:'module'}
assert.deepEqual(await resolveLegacy('./prisma.js',{},async()=>original),{url:to,format:'module'})
const untouched={url:'file:///opt/incudal/releases/old/server/dist/routes/tickets.js',format:'module'}
assert.equal(await resolveLegacy('./tickets.js',{},async()=>untouched),untouched,'business entry/routes keep the original package')
for(const text of ['manifest.files','manifest.links','stat.uid','stat.mode&0o022','realpathSync','createHash','initializeFinancialDatabaseIntegrity','modules.registerHooks','modules.register(','hostCredentialSignature','lib/authentication-integrity.js','lib/financial-integrity.js',"resolve('@prisma/client')"]) assert.ok(source.includes(text),'missing guarded legacy credential runtime: '+text)
for(const text of ['/usr/local/libexec/incudal/host-credentials-runtime','zzzz-host-credentials.conf','legacy-database-startup.mjs','manifest.json','root:root','chmod -R go-w']) assert.ok(installer.includes(text),'missing persistent independently owned runtime: '+text)
assert.ok(auth.includes("model === 'host' ? 'FOR NO KEY UPDATE' : 'FOR UPDATE'"),'host credential writes preserve the established no-key row lock')
assert.ok(!auth.match(/const fields:[\s\S]*?\n}/)?.[0].includes("host: ['"),'existing authentication v1 model list must not change')
console.log('Host credential runtime guards passed: exact aliases, retained original routes, source/permission/manifest boundaries, Node fallback and original host row-lock mode')
