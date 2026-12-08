import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { createRequire } from 'node:module'
import vm from 'node:vm'

// Executes the actual Vue state and auth snapshot in memory. No server, browser or network.
const require = createRequire(new URL('../client/package.json', import.meta.url))
const vue = require('vue'), pinia = require('pinia'), ts = require('typescript'), sfc = require('vue/compiler-sfc')
const componentSource = readFileSync(new URL('../client/src/components/host/HostAlertPanel.vue', import.meta.url), 'utf8')
const authSource = readFileSync(new URL('../client/src/stores/auth.ts', import.meta.url), 'utf8')
const { descriptor, errors } = sfc.parse(componentSource)
assert.deepEqual(errors, [])
assert.deepEqual(sfc.compileTemplate({ source: descriptor.template.content, filename: 'HostAlertPanel.vue', id: 'host-alert-state', compilerOptions: { expressionPlugins: ['typescript'] } }).errors, [])
assert.deepEqual(sfc.compileStyle({ source: descriptor.styles[0].content, id: 'data-v-host-alert-state', scoped: true }).errors, [])
const compile = source => ts.transpileModule(source, { compilerOptions: { module: ts.ModuleKind.CommonJS, target: ts.ScriptTarget.ES2022 } }).outputText
const componentCode = compile(sfc.compileScript(descriptor, { id: 'host-alert-state' }).content)
const authCode = compile(authSource)
const messages = {}
vm.runInNewContext(compile(readFileSync(new URL('../client/src/locales/host-alerts.ts', import.meta.url), 'utf8')), { exports: messages })
let checks = 0
const equal = (actual, expected, label) => { checks++; assert.equal(actual, expected, label) }
const same = (actual, expected, label) => { checks++; assert.deepEqual(actual, expected, label) }
const ok = (value, label) => { checks++; assert.ok(value, label) }
const token = (id = 1, sid = 'fixture-session', role = 'admin', marker = '') => 'fixture.' + btoa(JSON.stringify({ id, sid, role, marker })) + '.fixture'
const user = (id = 1, role = 'admin') => ({ id, role, username: `fixture-${id}` })
const at = '2026-12-08T10:00:00.000Z'
const incident = (id = 11, patch = {}) => ({ id, hostId: id, hostName: `fixture-host-${id}`, hostPresent: true, ownerLabel: 'fixture-owner', regionGroup: null,
  status: 'offline', detectedAt: at, lastHeartbeatAt: at, recoveryCandidateAt: null, endedAt: null, endReason: null, instanceCount: null, ...patch })
const delivery = (patch = {}) => ({ targetKey: 'fixture-target', channelId: 2, channelName: 'Fixture notifications', active: true, pending: true,
  noticeAttempts: 3, noticeNextAttemptAt: at, lastError: 'fixture delivery unavailable', boardAttempts: 1, boardNextAttemptAt: at, boardError: null, lastSentAt: null, ...patch })
const payload = ({ page = 1, filter = 'open', total = 41, summary = {}, incidents, deliveries } = {}) => ({
  summary: { scanStatus: 'ok', lastScanAt: at, scanError: null, unresolved: 57, recovering: 9, affectedInstances: null, deliveryFailures: 4, oldestDetectedAt: at, ...summary },
  incidents: incidents ?? (filter === 'delivery' ? [] : [incident()]), deliveries: deliveries ?? (filter === 'delivery' ? [delivery()] : []), total, page, pageSize: 20
})
const flush = async () => { await Promise.resolve(); await vue.nextTick(); await Promise.resolve() }

function fixture({ verified = true, role = 'admin', aligned = true } = {}) {
  const values = new Map([['token', token(1, 'fixture-session', role)]]), requests = [], timers = new Map(), listeners = new Map()
  let timerId = 0
  const storage = { getItem: key => values.get(key) ?? null, setItem: (key, value) => values.set(key, String(value)), removeItem: key => values.delete(key) }
  const window = {
    addEventListener(name, fn) { if (!listeners.has(name)) listeners.set(name, new Set()); listeners.get(name).add(fn) },
    removeEventListener(name, fn) { listeners.get(name)?.delete(fn) }
  }
  const authExports = {}
  vm.runInNewContext(authCode, { exports: authExports, require: name => ({ vue, pinia, '@/api': { default: { auth: {} } } })[name],
    localStorage: storage, window, atob, setTimeout: () => 0, console }, { filename: 'auth.fixture.ts' })
  const auth = authExports.useAuthStore(pinia.createPinia())
  if (verified) auth.user = user(1, role)
  if (!aligned) storage.setItem('token', token(2))
  const hooks = { mounted: [], activated: [], deactivated: [], unmounted: [] }
  const localVue = { ...vue, useId: () => 'fixture', onMounted: fn => hooks.mounted.push(fn), onActivated: fn => hooks.activated.push(fn),
    onDeactivated: fn => hooks.deactivated.push(fn), onUnmounted: fn => hooks.unmounted.push(fn) }
  const componentExports = {}, scope = vue.effectScope()
  const api = { hostOnboarding: { alerts: params => new Promise((resolve, reject) => requests.push({ params: JSON.parse(JSON.stringify(params)), resolve, reject })) } }
  const modules = { vue: localVue, 'vue-router': { RouterLink: {} }, 'vue-i18n': { useI18n: () => ({ t: key => key, locale: vue.ref('en') }) },
    '@/api/admin': { default: api }, '@/stores/auth': { useAuthStore: () => auth } }
  vm.runInNewContext(componentCode, { exports: componentExports, require: name => { assert.ok(modules[name], name); return modules[name] }, atob, window,
    setTimeout: (fn, delay) => { const id = ++timerId; timers.set(id, { fn, delay }); return id }, clearTimeout: id => timers.delete(id) }, { filename: 'HostAlertPanel.fixture.ts' })
  const view = scope.run(() => componentExports.default.setup({}, { expose() {} }))
  hooks.mounted.forEach(fn => fn()); hooks.activated.forEach(fn => fn())
  return {
    view, auth, storage, requests, timers, hooks,
    last: () => requests.at(-1),
    async resolve(request = requests.at(-1), data = payload({ page: request.params.page, filter: request.params.filter })) { request.resolve(data); await flush() },
    async reject(request = requests.at(-1)) { request.reject(Error('fixture transport failure')); await flush() },
    switch(id = 1, sid = 'fixture-session', nextRole = 'admin', marker = '') { storage.setItem('token', token(id, sid, nextRole, marker)); auth.syncToken(); auth.user = user(id, nextRole) },
    storageEvent(value = token(2), key = 'token') { const oldValue = storage.getItem('token'); storage.setItem('token', value); for (const fn of [...(listeners.get('storage') ?? [])]) fn({ key, oldValue, newValue: value }) },
    snapshot: () => JSON.stringify({ summary: view.summary.value, response: view.response.value, key: view.loadedKey.value, error: view.error.value,
      loading: view.loading.value, expanded: view.expanded.value, filter: view.filter.value, page: view.page.value, search: view.search.value }),
    unmount() { hooks.unmounted.forEach(fn => fn()); scope.stop() }
  }
}
const run = async fn => { const f = fixture(); try { await fn(f) } finally { f.unmount() } }

await run(async f => {
  equal(f.requests.length, 1, 'initial KeepAlive activation must not duplicate the mount read')
  same(f.last().params, { page: 1, filter: 'open' }, 'initial query')
  equal(f.view.summary.value, null, 'initial counts are unknown, not zero')
  equal(f.view.showEmpty.value, false, 'an unread list is not empty')
  equal(f.view.countText(0), 'hostAlerts.pending', 'initial zero cannot imply an all-clear')
  await f.resolve()
  equal(f.view.summary.value.unresolved, 57, 'global count is not derived from one page')
  equal(f.view.summary.value.affectedInstances, null, 'unknown affected instances remain unknown')
  equal(f.view.countText(null), 'hostAlerts.unknown', 'unknown count display')
  equal(f.view.pages.value, 3, 'pagination uses total and fixed page size 20')
  equal([...f.timers.values()][0].delay, 15000, 'read-only records poll every 15 seconds')
  f.view.changePage(2); same(f.last().params, { page: 2, filter: 'open' }, 'page query')
  equal(f.view.ready.value, false, 'old page is hidden under the new page number')
  equal(f.view.summary.value.unresolved, 57, 'pagination does not zero the full summary')
  await f.resolve()
  f.view.searchDraft.value = '  fixture-owner  '; f.view.submitSearch()
  same(f.last().params, { page: 1, filter: 'open', search: 'fixture-owner' }, 'trimmed search resets page')
  equal(f.view.ready.value, false, 'old search results are not relabeled')
  await f.resolve()
  f.view.selectFilter('history'); same(f.last().params, { page: 1, filter: 'history', search: 'fixture-owner' }, 'history keeps committed search')
  await f.resolve(f.last(), payload({ filter: 'history', incidents: [incident(12, { hostPresent: false, status: 'removed', endedAt: at, endReason: 'removed' })] }))
  equal(f.view.response.value.incidents[0].hostPresent, false, 'removed hosts stay distinct')
  f.view.toggleFilter('delivery'); same(f.last().params, { page: 1, filter: 'delivery' }, 'summary shortcut opens an unfiltered delivery list')
  await f.resolve()
  equal(f.view.response.value.deliveries[0].noticeAttempts, 3, 'delivery and summary-message attempts remain separate')
  equal(f.view.response.value.deliveries[0].boardAttempts, 1, 'summary-message attempts')
  f.view.closePanel(); equal(f.view.expanded.value, false, 'closing never changes host operations')
})
console.log('PASS summary, unknown counts, fixed pagination, search, history, delivery fields and close')

for (const failure of [false, true]) await run(async f => {
  await f.resolve(); const old = (f.view.refresh(), f.last())
  f.view.changePage(2); const current = f.last(); await f.resolve(current, payload({ page: 2, incidents: [incident(22)] }))
  const before = f.snapshot(), timerCount = f.timers.size
  failure ? await f.reject(old) : await f.resolve(old, payload({ summary: { unresolved: 999 } }))
  equal(f.snapshot(), before, `late page ${failure ? 'failure' : 'success'} must not change the current page`)
  equal(f.timers.size, timerCount, 'old finalizer must not replace the current polling timer')
})
await run(async f => {
  const old = f.last(); f.view.selectFilter('delivery'); f.view.selectFilter('open')
  await f.resolve(f.last(), payload({ incidents: [incident(33)] })); const before = f.snapshot()
  await f.resolve(old, payload({ incidents: [incident(99)] }))
  equal(f.snapshot(), before, 'filter ABA must reject an older response for the same final query')
  f.view.searchDraft.value = 'old search'; f.view.submitSearch(); const oldSearch = f.last()
  f.view.searchDraft.value = 'new search'; f.view.submitSearch(); await f.resolve(); const afterSearch = f.snapshot()
  await f.reject(oldSearch); equal(f.snapshot(), afterSearch, 'late search failure must not replace current data')
})
await run(async f => {
  await f.resolve(); f.view.changePage(3)
  await f.resolve(f.last(), payload({ page: 3, total: 0, incidents: [] }))
  same(f.last().params, { page: 1, filter: 'open' }, 'shrinking totals return to an existing page')
  equal(f.view.showEmpty.value, false, 'out-of-range page is not an empty result')
  await f.resolve(f.last(), payload({ total: 0, incidents: [] })); equal(f.view.showEmpty.value, true, 'only a successful scanned empty page may be empty')
})
console.log('PASS late page/search responses, query ABA, timer ownership and shrinking totals')

for (const mode of ['account', 'session', 'role', 'aba', 'logout', 'storage-event', 'storage-clear']) for (const failure of [false, true]) await run(async f => {
  await f.resolve(); const old = (f.view.refresh(), f.last())
  if (mode === 'account') f.switch(2)
  if (mode === 'session') f.switch(1, 'replacement-session')
  if (mode === 'role') f.switch(1, 'fixture-session', 'user')
  if (mode === 'aba') { f.switch(2); f.switch(1) }
  if (mode === 'logout') f.auth.clearLocalAuth()
  if (mode === 'storage-event') f.storageEvent()
  if (mode === 'storage-clear') f.storageEvent(token(), null)
  equal(f.view.summary.value, null, `${mode} immediately clears previous identity counts`)
  equal(f.view.response.value, null, `${mode} immediately clears previous identity records`)
  const before = f.snapshot()
  failure ? await f.reject(old) : await f.resolve(old)
  equal(f.snapshot(), before, `${mode}/${failure} late receipt isolation`)
})
for (const failure of [false, true]) await run(async f => {
  const old = f.last(); f.storage.setItem('token', token(2))
  failure ? await f.reject(old) : await f.resolve(old)
  equal(f.view.summary.value, null, 'silent storage mismatch cannot apply alert counts')
  equal(f.view.error.value, 'identity', 'silent mismatch requires verification, not an empty list')
  equal(f.view.loading.value, false, 'silent identity mismatch cannot leave a spinner forever')
})
await run(async f => {
  const request = f.last(); f.switch(1, 'fixture-session', 'admin', 'refreshed')
  equal(f.requests.length, 1, 'same-session JWT refresh does not reset the list')
  await f.resolve(request); equal(f.view.summary.value.unresolved, 57, 'same-session receipt remains valid')
})
for (const options of [{ verified: false }, { role: 'user' }, { aligned: false }]) {
  const f = fixture(options)
  try { equal(f.requests.length, 0, 'unknown, non-admin or unaligned identity cannot read alerts'); equal(f.view.showEmpty.value, false, 'identity denial is not empty data') }
  finally { f.unmount() }
}
console.log('PASS current identity, account/session/role/ABA/storage/logout isolation and same-session refresh')

for (const failure of [false, true]) await run(async f => {
  await f.resolve(); const savedTimer = [...f.timers.values()][0].fn, old = (f.view.refresh(), f.last())
  f.hooks.deactivated.forEach(fn => fn()); const before = f.snapshot(), reads = f.requests.length
  failure ? await f.reject(old) : await f.resolve(old)
  equal(f.snapshot(), before, 'deactivated component ignores late receipts')
  equal(f.timers.size, 0, 'deactivation clears polling')
  savedTimer(); equal(f.requests.length, reads, 'obsolete timer cannot read while inactive')
  f.hooks.activated.forEach(fn => fn()); equal(f.requests.length, reads + 1, 'activation requests fresh data')
  const next = f.last(); f.unmount(); const unmounted = f.snapshot()
  await f.resolve(next); equal(f.snapshot(), unmounted, 'unmount ignores the pending receipt')
})
console.log('PASS KeepAlive deactivation, activation, unmount and obsolete timer isolation')

await run(async f => {
  await f.reject(); equal(f.view.summary.value, null, 'first read failure does not create zero counts')
  equal(f.view.showEmpty.value, false, 'first failure does not create an empty list')
  equal(f.view.error.value, 'load', 'first read failure is explicit')
  equal(f.view.countText(0), 'hostAlerts.readError', 'read error overrides numeric button labels')
  f.view.refresh(); await f.resolve(); const retained = JSON.stringify(f.view.response.value)
  f.view.refresh(); await f.reject()
  equal(JSON.stringify(f.view.response.value), retained, 'transport failure retains previously read records')
  equal(f.view.summary.value.unresolved, 57, 'transport failure retains known global counts internally')
  equal(f.view.showEmpty.value, false, 'retained data failure is not empty')
  f.view.refresh(); await f.resolve(f.last(), payload({ total: 0, incidents: [] }))
  equal(f.view.showEmpty.value, true, 'explicit retry can establish an actually empty successful result')
})
for (const scanStatus of ['pending', 'failed']) await run(async f => {
  await f.resolve(f.last(), payload({ total: 0, incidents: [], summary: { scanStatus, unresolved: 0, recovering: 0, deliveryFailures: 0, scanError: scanStatus === 'failed' ? 'fixture scan failed' : null } }))
  equal(f.view.countText(0), scanStatus === 'pending' ? 'hostAlerts.pending' : 'hostAlerts.readError', `${scanStatus} zero is not an all-clear`)
  equal(f.view.showEmpty.value, false, `${scanStatus} zero is not an empty successful list`)
  equal(f.view.canPaginate.value, false, `${scanStatus} does not advertise zero total records`)
  f.view.refresh(); await f.resolve(); const saved = JSON.stringify(f.view.response.value)
  f.view.refresh(); await f.resolve(f.last(), payload({ total: 0, incidents: [], summary: { scanStatus, unresolved: 0, deliveryFailures: 0, scanError: 'fixture scan unavailable' } }))
  equal(JSON.stringify(f.view.response.value), saved, `${scanStatus} empty scan cannot erase saved incident records`)
  equal(f.view.summary.value.scanError, 'fixture scan unavailable', 'current scan error remains visible')
  equal(f.view.showEmpty.value, false, 'failed scan with retained records is not empty')
})
await run(async f => {
  await f.resolve(f.last(), payload({ summary: { scanStatus: 'failed', scanError: 'fixture scan failed' } }))
  equal(f.view.hasRecords.value, true, 'previously persisted records are readable even before a successful scan')
  equal(f.view.countText(0), 'hostAlerts.readError', 'persisted records do not establish current healthy counts')
  f.view.refresh(); await f.resolve(f.last(), payload({ incidents: [incident(14, { status: 'recovering', recoveryCandidateAt: at, instanceCount: null })] }))
  equal(f.view.response.value.incidents[0].status, 'recovering', 'recovery observation is not relabeled as online')
  equal(f.view.response.value.incidents[0].instanceCount, null, 'unknown per-host instance counts remain unknown')
})
await run(async f => {
  f.view.toggleFilter('delivery'); await f.resolve()
  f.view.refresh(); await f.resolve(f.last(), payload({ filter: 'delivery', summary: { scanStatus: 'failed', scanError: 'fixture scan failed' }, deliveries: [delivery({ noticeAttempts: 7, boardAttempts: 4 })] }))
  equal(f.view.response.value.deliveries[0].noticeAttempts, 7, 'scan failure does not freeze independent delivery retry receipts')
  equal(f.view.response.value.deliveries[0].boardAttempts, 4, 'summary-message retry receipts can advance during scan failure')
  const saved = JSON.stringify(f.view.response.value)
  f.view.refresh(); await f.resolve(f.last(), payload({ filter: 'delivery', total: 0, deliveries: [], summary: { scanStatus: 'pending', deliveryFailures: 0 } }))
  equal(JSON.stringify(f.view.response.value), saved, 'unverified empty delivery response does not erase known failures')
})
for (const malformed of [null, {}, { summary: {} }, payload({ summary: { scanStatus: undefined } }), { ...payload(), pageSize: 10 }, { ...payload(), page: 2 }, payload({ total: -1 }), payload({ incidents: [incident(1, { hostPresent: undefined })] })]) await run(async f => {
  await f.resolve(f.last(), malformed)
  equal(f.view.error.value, 'load', 'invalid response is a read failure')
  equal(f.view.showEmpty.value, false, 'invalid response is not an empty success')
  equal(f.view.summary.value, null, 'invalid response does not create a summary')
})
console.log('PASS read failure/retry, pending/failed scans, preserved incidents, recovery observation and invalid receipts')

same(Object.keys(messages.zhCN.hostAlerts).sort(), Object.keys(messages.en.hostAlerts).sort(), 'Simplified Chinese keys')
same(Object.keys(messages.zhTW.hostAlerts).sort(), Object.keys(messages.en.hostAlerts).sort(), 'Traditional Chinese keys')
for (const locale of Object.values(messages)) for (const status of ['offline', 'recovering', 'recovered', 'unmonitored', 'removed']) ok(locale.hostAlerts.status[status], 'every incident status has a localized label')
ok(componentSource.includes('incident.instanceCount ??') && componentSource.includes('incident.hostPresent'), 'unknown counts and removed host links have explicit rendering branches')
ok(componentSource.includes('/admin/resources/hosts/${incident.hostId}'), 'incident links reuse the existing host detail path')
ok(!componentSource.includes('btn-primary') && !componentSource.includes('overflow-x-auto'), 'no legacy primary button or horizontally scrolling list')
ok(componentSource.includes('min-height: 44px') && componentSource.includes(':focus-visible'), '44px controls and visible keyboard focus')
ok(!/\{\{[^}]*delivery\.targetKey/.test(componentSource), 'target keys are internal list keys, not displayed connection details')
console.log(`PASS ${checks} host-alert state assertions; actual Vue state, template/style compilation and local auth snapshot; no server/browser/network`)
