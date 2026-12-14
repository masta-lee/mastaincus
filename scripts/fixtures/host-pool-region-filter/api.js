import { POOL_REGION_LOCATIONS } from '@/utils/poolRegionCatalog'

const groups = [202, 101].map(id => ({
  id, name: id === 202 ? 'E2' : 'ARM2C',
  regions: [...POOL_REGION_LOCATIONS, { name: '自定义地区 Alpha 10', countryCode: null }, { name: '空地区 Empty', countryCode: null }]
    .map((region, index) => ({ id: id * 1000 + index + 1, machineGroupId: id, name: region.name, countryCode: region.countryCode }))
    .reverse(),
}))
const hosts = []
function addHost(machine, region) {
  const assigned = machine?.id === 202 && region?.name.includes('东京')
  hosts.push({
    id: hosts.length + 1, name: `pool-host-${String(hosts.length + 1).padStart(4, '0')}`,
    architecture: machine?.id === 101 ? 'aarch64' : 'x86_64', resourcePreset: machine?.name || 'E2', customerDiskGiB: 30,
    cpuAllowanceMax: 100, memoryMax: 1024, status: 'online', stock: assigned ? 'assigned' : 'available',
    machineGroupId: machine?.id ?? null, regionGroupId: region?.id ?? null,
    machineGroup: machine?.name ?? null, regionGroup: region?.name ?? null,
    countryCode: region?.countryCode ?? null, publicIp: '192.0.2.10', accountLabel: 'local-fixture',
    poolSingleTenant: true, poolFaulted: false, instanceCount: assigned ? 1 : 0,
    instances: assigned ? [{ id: hosts.length + 1, name: 'isolated-guest', user: { username: 'isolated-customer' } }] : [],
    agentLastSeenAt: new Date().toISOString(), sellReasons: [],
  })
}
for (const machine of groups) for (const region of machine.regions) {
  const count = region.name.includes('Empty') ? 0 : region.name.includes('Alpha') ? 30 : 10
  for (let index = 0; index < count; index++) addHost(machine, region)
}
for (let index = 0; index < 20; index++) { addHost(null, null); addHost(groups[0], null) }
if (hosts.length !== 1000) throw Error('Fixture must contain exactly 1000 hosts')

export const state = { groups, hosts, reads: [], alertReads: [], hardeningReads: [], writes: [], pending: [], defer: false, failNext: false }
const counts = records => records.reduce((result, host) => {
  result.total++; result[host.stock]++; return result
}, { total: 0, available: 0, assigned: 0, unavailable: 0 })
export function response(query) {
  const filtered = state.hosts.filter(host =>
    (query.machineGroupId === undefined || (host.machineGroupId ?? 0) === query.machineGroupId) &&
    (query.regionGroupId === undefined || (host.regionGroupId ?? 0) === query.regionGroupId) &&
    (!query.stock || host.stock === query.stock) && (!query.search || host.name.includes(query.search)))
  return {
    hosts: structuredClone(filtered.slice((query.page - 1) * 20, query.page * 20)), total: filtered.length,
    groups: state.groups.map(group => ({ ...group, counts: counts(state.hosts.filter(host => host.machineGroupId === group.id)),
      regions: group.regions.map(region => ({ ...region, counts: counts(state.hosts.filter(host => host.regionGroupId === region.id)) })),
    })),
    summary: counts(state.hosts), ungrouped: counts(state.hosts.filter(host => host.machineGroupId === null)),
  }
}
export function reply(index, result) {
  const item = state.pending[index]
  item.resolve(result || response(item.query))
}
export default { hostOnboarding: new Proxy({
  inventory: async query => {
    state.reads.push(structuredClone(query))
    if (state.failNext) { state.failNext = false; throw Error('Controlled inventory read failure') }
    if (state.defer) return new Promise((resolve, reject) => state.pending.push({ query, resolve, reject }))
    return response(query)
  },
  alerts: async query => {
    state.alertReads.push(query)
    return { summary: { scanStatus: 'ok', lastScanAt: new Date().toISOString(), scanError: null, unresolved: 0,
      recovering: 0, affectedInstances: 0, deliveryFailures: 0, oldestDetectedAt: null },
    total: 0, page: query.page, pageSize: 20, incidents: [], deliveries: [] }
  },
  securityHardening: async hostId => {
    if (!state.hosts.some(host => host.id === hostId)) throw Error('Unknown fixture host')
    state.hardeningReads.push(hostId)
    return { hostId, status: 'pending', phase: null, checkedAt: null, nextCheckAt: null, updateAttempts: 0,
      environment: null, diagnostic: null, instances: [] }
  },
}, { get(target, name) {
  if (name in target) return target[name]
  return async (...args) => { state.writes.push({ name, args }); throw Error('Unexpected host operation blocked by read-only fixture') }
} }) }
