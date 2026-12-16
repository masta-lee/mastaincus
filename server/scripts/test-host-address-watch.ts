import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { readFile } from 'node:fs/promises'
import type { HostAddressObservation } from '../src/lib/host-address-observation.js'
process.env.JWT_SECRET ||= 'isolated-address-watch-guards'
process.env.DATABASE_URL ||= 'postgresql://test:test@127.0.0.1:1/unreachable_guard_test'
const { hostAddressReport, hostAddressObservation, sealHostAddressObservation, publicAddressSource } = await import('../src/lib/host-address-observation.js')
const { publicIpState } = await import('../src/lib/host-public-ip.js')
const { applyCustomerInstanceView } = await import('../src/lib/customer-instance-view.js')
const { instanceMetricsFault } = await import('../src/lib/instance-metrics-observation.js')
const { publicIpView } = await import('../src/services/host-public-ip-sync.js')
const now=Date.now(), nodeId=randomUUID(), a='2603:c024:c004:dd00::1'
const report={version:1 as const,nodeId,reportedAt:new Date(now).toISOString(),ipv4ProbeFailed:false,vnics:[{vnicId:'ocid1.vnic.oc1..'+'a'.repeat(32),mac:'02:00:00:00:00:01',privateIp:'10.0.0.74',ipv6:[a,'fd42::1']}]}
assert.deepEqual(hostAddressReport(report,now,now)?.vnics?.[0]?.ipv6,[a])
assert.deepEqual(hostAddressReport({...report,vnics:[{...report.vnics[0],ipv6:[]}]},now,now)?.vnics?.[0]?.ipv6,[])
assert.equal(hostAddressReport({...report,vnics:null},now,now)?.vnics,null)
for(const patch of [{version:2},{nodeId:'another-host'},{ipv4ProbeFailed:'yes'},{reportedAt:new Date(now-180000).toISOString()},{vnics:[]},{vnics:undefined}]) assert.equal(hostAddressReport({...report,...patch},now,now),null)
for(const ipv6 of [['invalid'],[a,a],Array(257).fill(a)]) assert.throws(()=>hostAddressReport({...report,vnics:[{...report.vnics[0],ipv6}]},now,now))
assert.equal(publicAddressSource('::ffff:168.107.24.22'),'168.107.24.22');assert.equal(publicAddressSource('10.0.0.74'),null);assert.equal(publicAddressSource('127.0.0.1'),null)
const observation:HostAddressObservation={version:1,hostId:251,nodeId,serverFingerprint:'fixture-pin',checkedAt:new Date(now).toISOString(),signedAt:now,
 ipv4:null,ipv4State:'unconfirmed',ipv4CheckedAt:new Date(now-180000).toISOString(),ipv4Failures:3,firstIpv4FailureAt:new Date(now-60000).toISOString(),ipv6:[],ipv6Known:true,vnicId:report.vnics[0]!.vnicId,mac:report.vnics[0]!.mac,privateIp:'10.0.0.74'}
const state={addressObservation:sealHostAddressObservation(observation),status:'pending',error:'IP_ADDRESS_UNCONFIRMED',observedIp:null}
assert.deepEqual(hostAddressObservation(state,251,'fixture-pin'),observation)
assert.equal(hostAddressObservation(state,109,'fixture-pin'),null);assert.equal(hostAddressObservation(state,251,'other-pin'),null)
assert.equal(hostAddressObservation({addressObservation:state.addressObservation.slice(0,-1)+'x'}),null)
assert.equal(Object.hasOwn(publicIpState(state),'addressObservation'),false)
assert.equal(publicIpView({id:251,natPublicIp:'8.8.8.8',natBindIp:'10.0.0.74',publicIpSync:state,publicIpSyncBlocked:false,singleTenant:true}).currentIp,null)
const response:Record<string,any>={ipv6:a,nat_public_ip:'8.8.8.8'}
applyCustomerInstanceView(response,{dedicated_ipv4:true,dedicated_network_ready:true,public_ip_sync_blocked:false,public_ip_sync:state,host_id:251,incus_id:'guest',dedicated_ipv6:{version:1,hostId:251,instanceName:'guest',status:'ready',primary:a,configured:true,mappings:[{publicIp:a,privateIp:'fd42::2',ready:true}]}},false)
assert.equal(response.ipv4,null);assert.equal(response.nat_public_ip,null);assert.equal(response.publicIpUpdating,true);assert.equal(response.ssh_port,null);assert.equal(response.ipv6,null);assert.deepEqual(response.publicIpv6Addresses,[]);assert.equal(response.publicIpv6Status,'none')
const live={status:'online',agent:{enabled:true,lastSeenAt:new Date()}}
for(const code of ['ECONNRESET','ETIMEDOUT','EHOSTUNREACH','ENETUNREACH']) assert.equal(instanceMetricsFault(live,Object.assign(Error('transport'),{code})),false)
assert.equal(instanceMetricsFault(live,Object.assign(Error('identity'),{code:'INCUS_FINGERPRINT_MISMATCH'})),true);assert.equal(instanceMetricsFault(live,Error('unknown failure')),true)
const source=await readFile(new URL('../src/services/host-address-watch.ts',import.meta.url),'utf8')
assert.equal(source.includes('natPublicIp: null'),false,'a probe failure cannot delete ingress-verified IPv4')
const app=await readFile(new URL('../src/app.ts',import.meta.url),'utf8');assert.ok(app.includes('startHostAddressWatch()')&&app.includes('stopHostAddressWatch()')&&app.includes("addHook('onClose', stopHostAddressWatch)"))
const {enqueueHostAddressObservation,stopHostAddressWatch}=await import('../src/services/host-address-watch.js')
const authority={id:1,hostId:1,agentId:'agt_isolated_budget',secretHash:'fixture',secretEncrypted:null,enabled:true,status:'online' as const}
for(let id=1;id<=5000;id++)assert.equal(enqueueHostAddressObservation({...authority,hostId:id},{...report,vnics:null},'8.8.8.8',now,now),true)
assert.equal(enqueueHostAddressObservation({...authority,hostId:5001},{...report,vnics:null},'8.8.8.8',now,now),false,'host count cannot grow without bound')
await stopHostAddressWatch()
const dense={...report,vnics:[{...report.vnics[0]!,ipv6:Array.from({length:256},(_,i)=>'2603:c024:c004:dd00:'+i.toString(16)+'::1')}]}
let accepted=0
while(accepted<5000&&enqueueHostAddressObservation({...authority,hostId:accepted+1},dense,'8.8.8.8',now,now))accepted++
assert.ok(accepted>0&&accepted<5000,'the byte budget rejects dense reports before the host count limit')
await stopHostAddressWatch()
const {closePrismaDatabase}=await import('../src/db/prisma.js');await closePrismaDatabase()
console.log('Host address watch guards passed: signed report boundaries, empty metadata, protected receipt, current IP visibility and live guest state')
