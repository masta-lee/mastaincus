import assert from 'node:assert/strict'
import { createHash, createHmac, randomUUID } from 'node:crypto'
import Fastify from 'fastify'
import { protectedAgentFixture } from './fixtures/guest-protection.js'
const database = new URL(process.env.DATABASE_URL || '')
assert.equal(database.hostname, '127.0.0.1'); assert.ok(database.pathname.endsWith('_pool_test')); assert.notEqual(process.env.NODE_ENV,'production')
process.env.JWT_SECRET ||= 'isolated-address-watch-integration'
const { prisma, closePrismaDatabase } = await import('../src/db/prisma.js')
const { default: agentRoutes } = await import('../src/routes/agent.js')
const { generateAgentId, generateAgentSecret, hashAgentSecret, createAgentSignature } = await import('../src/lib/agent-auth.js')
const { encryptSensitiveData } = await import('../src/lib/security.js')
const { flushHostAddressObservations, recordHostAddressObservation, stopHostAddressWatch } = await import('../src/services/host-address-watch.js')
const { syncHostPublicIp, publicIpView, scanHostPublicIps } = await import('../src/services/host-public-ip-sync.js')
const { syncHostPublicIpv6, recordDiscoveredHostPublicIpv6 } = await import('../src/services/host-public-ipv6-sync.js')
const { hostAddressObservation } = await import('../src/lib/host-address-observation.js')
const { applyCustomerInstanceView } = await import('../src/lib/customer-instance-view.js')
const prefix='address-test-'+randomUUID().slice(0,8),label=prefix
const owner=await prisma.user.create({data:{username:prefix+'-owner',passwordHash:'unusable-local-fixture',role:'admin'}})
const buyer=await prisma.user.create({data:{username:prefix+'-buyer',passwordHash:'unusable-local-fixture',balance:123}})
const id=(kind:string)=>'ocid1.'+kind+'.oc1..'+'a'.repeat(32)
const batch = await prisma.hostOnboardingBatch.create({ data: { id: randomUUID(), createdById: owner.id, name: prefix, accountLabel: label, defaults: {} } })
const a = '2603:c024:c004:dd00::1', b = '2603:c024:c004:dd00::2'
const host = await prisma.host.create({ data: { userId: owner.id, name: prefix, url: 'https://10.253.240.239:8443', status: 'online', isInstalled: true,
  singleTenant: true, resourcePreset: 'E2', architecture: 'x86_64', cpuAllowanceMax: 200, memoryMax: 768, storageSize: 34, customerDiskGiB: 30, ipv6Mode: 3, natPublicIp: '8.8.8.8', natBindIp: '10.0.0.74', natPublicIpv6: a, natBindIpv6: a, natPortStart: 1, natPortEnd: 65535,
  certPath: 'fixture.crt', keyPath: 'fixture.key', serverCertificate: 'fixture-cert', serverFingerprint: 'fixture-pin',
  portProtocol: 'tcp', portProtocolApplied: 'tcp', portProtocolRevision: 1, portProtocolAppliedRevision: 1,
  publicIpSync: { status: 'synced', observedIp: '8.8.8.8', candidateIp: '8.8.8.8', managementCheckedAt: new Date().toISOString(), verifiedAt: new Date().toISOString() },
  publicIpv6Sync: { version: 1, addresses: [a], primary: a, status: 'synced' },
  agent: { create: protectedAgentFixture(['dedicated-ipv6-v1']) },
  onboardingNode: { create: { batchId: batch.id, name: prefix, publicIp: '8.8.8.8', managementIp: '10.253.240.239', sshPort: 22,
    sshFingerprint: 'SHA256:fixture-host', nodePublicKey: Buffer.alloc(32, 1).toString('base64'), status: 'succeeded', credentialsExpireAt: new Date(0) } }
}, include: { onboardingNode: true, agent: true } })
const guest = await prisma.instance.create({ data: { userId: buyer.id, hostId: host.id, name: prefix + '-guest', incusId: prefix + '-guest', image: 'images:alpine/3.24/cloud',
  status: 'running', dedicatedIpv4: true, dedicatedNetworkReady: true, ipv4: '10.10.3.227', cpu: 200, memory: 768, disk: 30720,
  billingPrice: 10, expiresAt: new Date('2027-01-16T00:00:00Z'),
  dedicatedIpv6: { version: 1, hostId: host.id, instanceName: prefix + '-guest', primary: a, status: 'ready', configured: true, mappings: [{ publicIp: a, privateIp: 'fd42::2', ready: true }] }
} })
const hostBefore = { url: host.url, serverCertificate: host.serverCertificate, serverFingerprint: host.serverFingerprint, nodePublicKey: host.onboardingNode!.nodePublicKey, publicIp: host.onboardingNode!.publicIp }
const guestBefore = { incusId: guest.incusId, userId: guest.userId, status: guest.status, cpu: guest.cpu, memory: guest.memory, disk: guest.disk, billingPrice: guest.billingPrice, expiresAt: guest.expiresAt!.toISOString() }
let secret=generateAgentSecret()
let agent=await prisma.hostAgent.update({where:{hostId:host.id},data:{agentId:generateAgentId(),status:'online',secretHash:hashAgentSecret(secret),secretEncrypted:encryptSensitiveData(secret)}})
const originalSeen=agent.lastSeenAt!.toISOString()
let allocation={ipv4:'168.107.24.22',ipv6:[b]},localReads=0,deliveries=0,seeds=0
let peer = { nodeId: host.onboardingNode!.id, managementIp: host.onboardingNode!.managementIp!, publicIp: '8.8.8.8', lastHandshakeAt: Math.floor(Date.now() / 1000), listenPort: 53201 }
let forwards: Array<any> = [], local = [a]
const client: any = { withMaintenanceDatabase() { return this }, request: async (method: string, route: string, body?: any) => {
  if (method === 'GET') {
    if (route === '/1.0/networks?recursion=1') return [{ name: 'eth0', type: 'physical', managed: false }]
    if (route === '/1.0/networks/eth0/state') return { state: 'up', addresses: [{ family: 'inet', scope: 'global', address: host.natBindIp }] }
    if (route === '/1.0/instances?recursion=1&all-projects=true') return [{ name: guest.incusId, project: 'default', status: 'Running' }]
    if (route === '/1.0/networks/incusbr0/forwards?recursion=1') return structuredClone(forwards)
  }
  if (route.startsWith('/1.0/networks/incusbr0/forwards')) {
    if (method === 'POST') { forwards.push(structuredClone(body)); return {} }
    if (method === 'PUT') { Object.assign(forwards.find(row => row.listen_address === decodeURIComponent(route.split('/').pop()!))!, body); return {} }
    if (method === 'DELETE') { forwards = forwards.filter(row => row.listen_address !== decodeURIComponent(route.split('/').pop()!)); return {} }
  }
  throw Error('Unexpected request: ' + method + ' ' + route)
} }
const ipDeps = { peers: async () => [structuredClone(peer)], connect: async () => client, fingerprints: async () => ['SHA256:fixture-customer'],
  seed: async (nodeId: string, input: any) => { seeds++; assert.equal(nodeId, peer.nodeId); assert.equal(input.managementIp, peer.managementIp); assert.equal(input.nodePublicKey, host.onboardingNode!.nodePublicKey); assert.equal(input.listenPort, 53201);
    peer = { ...peer, publicIp: input.publicIp, lastHandshakeAt: Math.floor(Date.now() / 1000) }; return { nodeId, endpointSeeded: true, keysAndRoutesPreserved: true } },
  verify: async (address: string, _port: number, fingerprints: string[]) => { assert.equal(address, allocation.ipv4); assert.deepEqual(fingerprints, ['SHA256:fixture-customer']) }
}
const v6Deps = { connect: async () => client, discover: async () => { localReads++; return local }, reconcile: async (_client: unknown, input: any) => {
  deliveries++; return { version: 1, hostId: input.hostId, instanceName: input.name, primary: input.addresses[0] ?? null, configured: true, status: input.addresses.length ? 'ready' as const : 'none' as const,
    checkedAt: new Date().toISOString(), error: null, mappings: input.addresses.map((publicIp: string) => ({ publicIp, privateIp: 'fd42::3', ready: true })) }
} }

const app=Fastify({forceCloseConnections:true,trustProxy:['127.0.0.0/8','::1/128']})
app.decorate('authenticate',async()=>{})
app.decorate('authenticateAdmin',async()=>{})
await app.register(agentRoutes,{prefix:'/api/agent'});await app.listen({host:'127.0.0.1',port:0})
const endpoint='http://127.0.0.1:'+(app.server.address() as {port:number}).port+'/api/agent/public-addresses'
const route='/api/agent/public-addresses'
function body(addresses:string[]|null,nodeId=host.onboardingNode!.id,failed=false){return {publicAddressObservation:{version:1,nodeId,reportedAt:new Date().toISOString(),ipv4ProbeFailed:failed,vnics:addresses===null?null:[{vnicId:id('vnic'),mac:'02:00:00:00:00:01',privateIp:host.natBindIp!,ipv6:addresses}]}}}
async function send(input=body(allocation.ipv6),source=allocation.ipv4,opts:{agentId?:string;key?:string;nonce?:string;wire?:string;path?:string}={}){
 const wire=JSON.stringify(input),timestamp=String(Date.now()),nonce=opts.nonce??randomUUID(),bodyHash=createHash('sha256').update(wire).digest('hex'),key=opts.key??secret
 const response=await fetch(endpoint,{method:'POST',headers:{'content-type':'application/json','x-forwarded-for':source,'x-incudal-agent-id':opts.agentId??agent.agentId,'x-incudal-timestamp':timestamp,'x-incudal-nonce':nonce,'x-incudal-body-sha256':bodyHash,'x-incudal-signature':createAgentSignature(key,{method:'POST',path:opts.path??route,timestamp,nonce,bodyHash})},body:opts.wire??wire})
 const raw=await response.text()
 if(response.status===200){const mac=createHmac('sha256',key).update('payincus/agent-response/v1\n'+nonce+'\n').update(raw).digest('hex');assert.equal(response.headers.get('x-incudal-response-signature'),mac)}
 return {status:response.status,raw}
}
const current=()=>prisma.host.findUniqueOrThrow({where:{id:host.id},include:{onboardingNode:true}})
const fleet:number[]=[],fleetAgentIds:string[]=[]
try{
 const nonce=randomUUID()
 const initial=await send(body(allocation.ipv6),allocation.ipv4,{nonce}); assert.equal(initial.status,200,initial.raw)
 assert.equal((await send(body(allocation.ipv6),allocation.ipv4,{nonce})).status,401,'a signed observation cannot replay its nonce')
 assert.equal((await send(body(allocation.ipv6),allocation.ipv4,{path:'/api/agent/heartbeat'})).status,401,'a heartbeat MAC cannot authorize the observer route')
 assert.equal((await send(body(allocation.ipv6),allocation.ipv4,{wire:JSON.stringify(body([]))})).status,401,'wire-body changes fail authentication')
 assert.equal((await send(body(['x'.repeat(17000)]))).status,413,'the observer has a separate bounded body')
 await flushHostAddressObservations()
 let row=await current();assert.equal(publicIpView(row).currentIp,allocation.ipv4);assert.equal(row.natPublicIp,'8.8.8.8');assert.equal(row.publicIpSyncBlocked,true)
 assert.equal((await prisma.hostAgent.findUniqueOrThrow({where:{id:agent.id}})).lastSeenAt!.toISOString(),originalSeen,'address watching never manufactures liveness')
 const missingPort = { nodeId: peer.nodeId, managementIp: peer.managementIp, publicIp: peer.publicIp, lastHandshakeAt: peer.lastHandshakeAt }
 const unavailable = await syncHostPublicIp(host.id,{force:true},{...ipDeps,peers:async()=>[missingPort]})
 assert.equal(unavailable.error,'IP_GATEWAY_UPGRADE_REQUIRED','legacy gateways missing the port field cannot seed an invented endpoint')
 const failedState = (await current()).publicIpSync as Record<string,unknown>
 assert.equal((await send()).status,200);await flushHostAddressObservations()
 const repeatedState = (await current()).publicIpSync as Record<string,unknown>
 for(const field of ['status','error','retryAttempts','nextCheckAt'])assert.deepEqual(repeatedState[field],failedState[field],'the same signed candidate preserves failure and backoff: '+field)
 assert.equal((await current()).natPublicIp,'8.8.8.8');assert.equal((await current()).publicIpSyncBlocked,true)
 await scanHostPublicIps({...ipDeps,peers:async()=>[missingPort]})
 assert.equal(((await current()).publicIpSync as Record<string,unknown>).nextCheckAt,failedState.nextCheckAt,'an old capability cannot bypass its backoff')
 await scanHostPublicIps(ipDeps)
 assert.equal((await current()).natPublicIp,allocation.ipv4,'a valid updated gateway immediately rechecks old upgrade-required failure')
 assert.equal((await current()).publicIpSyncBlocked,false)
 const noEndpoint = await syncHostPublicIp(host.id,{force:true},{...ipDeps,peers:async()=>[{...missingPort,listenPort:null}]})
 assert.equal(noEndpoint.error,'IP_MANAGEMENT_OFFLINE','an updated gateway with no runtime endpoint is transient offline, not missing software')
 await syncHostPublicIp(host.id,{force:true},ipDeps)
 row=await current();assert.equal(row.natPublicIp,allocation.ipv4);assert.equal(row.publicIpSyncBlocked,false);assert.equal(seeds,1,'a new IP reseeds even a recently handshaken original peer')
 assert.equal((await syncHostPublicIpv6(host.id,{force:true},v6Deps)).status,'pending');assert.equal(deliveries,0,'new IPv6 needs the local address before customer mapping')
 local=[b];await syncHostPublicIpv6(host.id,{force:true},v6Deps);assert.equal((await prisma.instance.findUniqueOrThrow({where:{id:guest.id}})).status,'running')
 assert.equal((await send(body([]))).status,200);await flushHostAddressObservations();row=await current();assert.equal(row.natPublicIpv6,null)
 const response:Record<string,any>={nat_public_ip:row.natPublicIp,ipv6:b}
 applyCustomerInstanceView(response,{dedicated_ipv4:true,dedicated_network_ready:true,public_ip_sync_blocked:false,public_ip_sync:row.publicIpSync,host_id:host.id,incus_id:guest.incusId,dedicated_ipv6:guest.dedicatedIpv6},false)
 assert.equal(response.ipv4,allocation.ipv4);assert.equal(response.ipv6,null);assert.deepEqual(response.publicIpv6Addresses,[])
 assert.equal(await recordDiscoveredHostPublicIpv6({id:row.id,url:row.url,cert_path:row.certPath,key_path:row.keyPath,server_certificate:row.serverCertificate,server_fingerprint:row.serverFingerprint},b),false,'stale manual IPv6 discovery cannot undo metadata removal')
 const readsBefore=localReads;await syncHostPublicIpv6(host.id,{force:true},v6Deps);assert.equal(localReads,readsBefore,'known removal ignores a stale OS address');assert.equal((await current()).natBindIpv6,null)
 allocation.ipv6=[a,b];local=[a,b];assert.equal((await send()).status,200);await flushHostAddressObservations();await syncHostPublicIpv6(host.id,{force:true},v6Deps)
 const forwardedOverride=process.env.AGENT_TRUST_FORWARDED_IP;process.env.AGENT_TRUST_FORWARDED_IP='true'
 try {
  assert.equal((await send(body(allocation.ipv6),'1.0.0.1, '+allocation.ipv4)).status,200);await flushHostAddressObservations()
  assert.equal(hostAddressObservation((await current()).publicIpSync,host.id)!.ipv4,allocation.ipv4,'untrusted leading forwarding claims cannot select the host address, even with the legacy heartbeat override')
 }finally{if(forwardedOverride===undefined)delete process.env.AGENT_TRUST_FORWARDED_IP;else process.env.AGENT_TRUST_FORWARDED_IP=forwardedOverride}
 const beforeFailure=hostAddressObservation((await current()).publicIpSync,host.id)!
 assert.equal((await send(body(null))).status,200);await flushHostAddressObservations();assert.deepEqual(hostAddressObservation((await current()).publicIpSync,host.id)!.ipv6,beforeFailure.ipv6,'metadata failure retains verified IPv6')
 const beforeIdentity=(await current()).publicIpSync
 assert.equal((await send(body([],randomUUID()))).status,200);await flushHostAddressObservations();assert.deepEqual((await current()).publicIpSync,beforeIdentity,'a different original node cannot write the host')
 await prisma.host.update({where:{id:host.id},data:{securityHardening:{maintenance:{phase:'waiting-boot'}}}})
 assert.equal((await send(body([]),'1.0.0.1')).status,200);await flushHostAddressObservations();assert.deepEqual((await current()).publicIpSync,beforeIdentity,'maintenance preserves address/protection')
 await prisma.host.update({where:{id:host.id},data:{securityHardening:(await import('@prisma/client')).Prisma.DbNull}})
 assert.equal((await send(body([]))).status,200)
 const oldSecret=secret;secret=generateAgentSecret();agent=await prisma.hostAgent.update({where:{id:agent.id},data:{secretHash:hashAgentSecret(secret),secretEncrypted:encryptSensitiveData(secret)}})
 await flushHostAddressObservations();assert.deepEqual((await current()).publicIpSync,beforeIdentity,'rotation revokes already queued old-key observations')
 assert.equal((await send(body([]),allocation.ipv4,{key:oldSecret})).status,401)
 assert.equal((await send()).status,200);await flushHostAddressObservations()
 // Virtual elapsed time exercises the hold; no product timeout is shortened.
 const realNow=Date.now,start=realNow();let virtual=start;Date.now=()=>virtual
 try{
  for(const offset of [30000,60000,210000]){virtual=start+offset;const report={...body(allocation.ipv6,host.onboardingNode!.id,true).publicAddressObservation,reportedAt:new Date(virtual).toISOString()};await recordHostAddressObservation({agent,report,source:a,signedAt:virtual,receivedAt:virtual})}
  row=await current();assert.equal(publicIpView(row).currentIp,null);assert.equal(row.natPublicIp,allocation.ipv4,'unknown connectivity retains last ingress-verified IPv4');assert.equal(row.publicIpSyncBlocked,false,'a probe failure cannot invent an unsaleable host')
  assert.equal((await syncHostPublicIp(host.id,{force:true},ipDeps)).blocked,false)
 }finally{Date.now=realNow}
 assert.equal((await send()).status,200);await flushHostAddressObservations();await syncHostPublicIp(host.id,{force:true},ipDeps)
 const {Client}=await import('pg');const holder=new Client({connectionString:process.env.DATABASE_URL});await holder.connect();await holder.query('BEGIN');await holder.query('SELECT id FROM hosts WHERE id=$1 FOR UPDATE',[host.id])
 try{
  assert.equal((await send()).status,200)
  for(let i=0;i<5;i++){
   const extra=await prisma.host.create({data:{userId:owner.id,name:prefix+'-fleet-'+i,url:'https://10.253.243.'+(i+1)+':8443',singleTenant:true,status:'online',natPublicIp:'8.8.4.'+(i+1),natBindIp:'10.0.1.'+(i+1),serverFingerprint:'fleet-pin-'+i,serverCertificate:'fixture',onboardingNode:{create:{batchId:batch.id,name:prefix+'-fleet-'+i,publicIp:'8.8.4.'+(i+1),managementIp:'10.253.243.'+(i+1),sshPort:22,sshFingerprint:'SHA256:fixture-fleet',nodePublicKey:Buffer.alloc(32,i+2).toString('base64'),status:'succeeded',credentialsExpireAt:new Date(0)}},agent:{create:{...protectedAgentFixture(),agentId:generateAgentId(),status:'online',secretHash:hashAgentSecret(secret),secretEncrypted:encryptSensitiveData(secret)}}},include:{onboardingNode:true,agent:true}})
   fleet.push(extra.id);fleetAgentIds.push(extra.agent!.agentId)
   assert.equal((await send(body(null,extra.onboardingNode!.id),'8.8.4.'+(i+1),{agentId:extra.agent!.agentId})).status,200)
  }
  await flushHostAddressObservations()
  for(const id of fleet)assert.ok(hostAddressObservation((await prisma.host.findUniqueOrThrow({where:{id}})).publicIpSync,id),'one busy host does not stop other hosts beyond the first four lanes')
 }finally{await holder.query('ROLLBACK');await holder.end()}
 row=await current();assert.deepEqual({url:row.url,serverCertificate:row.serverCertificate,serverFingerprint:row.serverFingerprint,nodePublicKey:row.onboardingNode!.nodePublicKey,publicIp:row.onboardingNode!.publicIp},hostBefore)
 const finalGuest=await prisma.instance.findUniqueOrThrow({where:{id:guest.id}});assert.deepEqual({incusId:finalGuest.incusId,userId:finalGuest.userId,status:finalGuest.status,cpu:finalGuest.cpu,memory:finalGuest.memory,disk:finalGuest.disk,billingPrice:finalGuest.billingPrice,expiresAt:finalGuest.expiresAt!.toISOString()},guestBefore)
 assert.equal((await prisma.user.findUniqueOrThrow({where:{id:buyer.id}})).balance.toNumber(),123);assert.equal(await prisma.instanceTask.count({where:{instanceId:guest.id}}),0)
 console.log('Host address watch integration passed: real local HTTP/HMAC/PostgreSQL, IPv4 replacement/unconfirmed hold, IMDS IPv6 replacement/removal, original peer rejoin, identity/credential/maintenance races, fair queue and customer/wallet preservation; remote Incus/ingress are controlled adapters')
}finally{
 await stopHostAddressWatch();await app.close();await prisma.hostAgentNonce.deleteMany({where:{agentId:{in:[agent.agentId,...fleetAgentIds]}}});await prisma.instance.deleteMany({where:{hostId:{in:[host.id,...fleet]}}});await prisma.host.deleteMany({where:{id:{in:[host.id,...fleet]}}});await prisma.hostOnboardingBatch.delete({where:{id:batch.id}});await prisma.user.deleteMany({where:{id:{in:[owner.id,buyer.id]}}});await closePrismaDatabase()
}
