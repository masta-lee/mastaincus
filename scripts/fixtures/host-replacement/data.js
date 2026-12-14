// Synthetic candidates shared by automated and system-input browser checks.
const regions = [
  { id: 101, name: '日本东部（东京）', countryCode: 'jp', count: 600 },
  { id: 102, name: '日本中部（大阪）', countryCode: 'jp', count: 300 },
  { id: 103, name: '澳大利亚东南部（悉尼）', countryCode: 'au', count: 99 },
  { id: null, name: null, countryCode: null, count: 1 }
]
let hostSequence = 0
const hosts = regions.flatMap(region => Array.from({ length: region.count }, (_, i) => ({ id: ++hostSequence,
  name: `fixture-${region.id ?? 'ungrouped'}-${i + 1}`, natPublicIp: `192.0.2.${i % 200 + 1}`,
  regionGroupId: region.id, countryCode: region.countryCode, regionGroupEntry: region.name ? { name: region.name } : null })))
export const options = { hosts, backups: [{ id: 7, remoteFileName: 'isolated-backup.tar.gz', finishedAt: '2026-12-14T01:00:00Z' }], task: null }
