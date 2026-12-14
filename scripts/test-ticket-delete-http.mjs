import assert from 'node:assert/strict'
import { createServer as createHttpServer } from 'node:http'
import { existsSync, mkdirSync, readFileSync } from 'node:fs'
import { createRequire } from 'node:module'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { resolve } from 'node:path'
import { Browser, sleep } from '../.agents/skills/design-taste-frontend/scripts/lib/cdp.mjs'

const root = fileURLToPath(new URL('..', import.meta.url)).replaceAll('\\', '/').replace(/\/$/, '')
const require = createRequire(new URL('../client/package.json', import.meta.url))
const { createServer, build } = await import(pathToFileURL(require.resolve('vite')).href)
const output = resolve(root, 'logs/ticket-delete-refund/http-browser', `run-${new Date().toISOString().replaceAll(':', '-')}`); mkdirSync(output, { recursive: true })
process.env.TASTE_SKILL_TMP = output; process.env.VITE_APP_ENTRY = 'admin'
const requests = [], statuses = new Map()
let walletCents = 7000, deferSupport = false
const ticket = id => ({ id, userId: 23, hostId: 17, instanceId: id, subject: 'Isolated wallet refund', category: 'billing',
  priority: 'normal', status: 'open', createdAt: '2026-12-14T00:00:00Z', updatedAt: '2026-12-14T00:00:00Z',
  instance: { id, name: `Fixture ${id}`, status: statuses.get(id) || 'running' } })
const support = (id, cents = walletCents) => ({ ticket: ticket(id), userContext: { id: 23, username: 'isolated-customer',
  emailMasked: null, role: 'user', status: 'active', balance: (cents / 100).toFixed(2), createdAt: '2026-12-14T00:00:00Z',
  counts: { instances: statuses.get(id) === 'deleted' ? 0 : 1, ticketsCreated: 1, rechargeRecords: 0, balanceLogs: cents > 7000 ? 2 : 1 } },
  recentOrders: [], recentOrderCases: [], recentInstances: [], links: [], internalNotes: [], timeline: [], knowledgeSuggestions: [],
  quickActions: { userPath: '/admin/users/23', balanceAdjustmentPath: '/admin/billing', instancePath: null, hostPath: null } })
const backend = createHttpServer(async (req, res) => {
  res.setHeader('Content-Type', 'application/json')
  const chunks = []; for await (const chunk of req) chunks.push(chunk)
  const body = Buffer.concat(chunks).toString()
  const entry = { method: req.method, url: req.url, authenticated: req.headers.authorization?.startsWith('Bearer fixture.'),
    body: body ? JSON.parse(body) : null, done: false, reply(data, status = 200) {
      this.done = true; res.statusCode = status; res.end(JSON.stringify(data))
    } }
  requests.push(entry)
  if (!entry.authenticated && !req.url.includes('system-config')) { entry.reply({ error: 'Fixture authentication required' }, 401); return }
  if (req.method === 'GET' && req.url.startsWith('/api/tickets/')) {
    const url = new URL(req.url, 'http://127.0.0.1'), match = /^\/api\/tickets\/(\d+)(.*)$/.exec(url.pathname)
    if (match) {
      const id = Number(match[1])
      if (!match[2]) entry.reply({ ticket: ticket(id), isOwner: true, isCreator: false })
      else if (match[2] === '/messages') entry.reply({ messages: [], total: 0, page: 1, pageSize: 100, totalPages: 0 })
      else if (match[2] === '/support-context') { if (!deferSupport) entry.reply(support(id)) }
      return
    }
    if (url.pathname.endsWith('/pending-count')) entry.reply({ userTickets: 0, hostTickets: 1, total: 1, isHostOwner: true })
    else if (url.pathname.endsWith('/my-hosts')) entry.reply({ tickets: [], total: 0, page: 1, pageSize: 100, totalPages: 0 })
    return
  }
  const match = /^\/api\/instances\/(\d+)(.*)$/.exec(req.url)
  if (match && req.method === 'GET') {
    const id = Number(match[1]), status = statuses.get(id) || 'running'
    if (!match[2]) entry.reply({ instance: { id, name: `Fixture ${id}`, status, cpu: 100, memory: 512, disk: 5,
      packagePlanId: 1, billingPrice: 10, instanceType: 'container', isHostOwner: true,
      expiryIdentity: { ownerId: 23, hostId: 17, incusId: `fixture-${id}` } } })
    else if (match[2] === '/config') entry.reply({ swap: { available: false }, config: {} })
    else if (match[2] === '/active-task') entry.reply({ task: null })
    else if (match[2] === '/stats') entry.reply({ status, stats: { memory: { usage: 100, limit: 512, usagePercent: 20 },
      disk: { usage: 1, limit: 5, usagePercent: 20 }, network: { bytesReceived: 100, bytesSent: 100 } } })
    else entry.reply({ task: null })
    return
  }
  if (req.url.includes('/ticket-refund-preview') || req.url.includes('/deletion-result') || req.method === 'POST' || req.method === 'DELETE') return
  entry.reply({})
})
await new Promise(resolve => backend.listen(0, '127.0.0.1', resolve))
const options = { configFile: root + '/client/vite.config.ts', root: root + '/scripts/fixtures/ticket-instance-card', cacheDir: resolve(output, 'vite-cache'), publicDir: false,
  logLevel: 'error', resolve: { alias: [
    ...['vue', 'pinia', 'vue-i18n', 'vue-router'].map(name => ({ find: name,
      replacement: require.resolve(name === 'vue' ? 'vue/dist/vue.esm-bundler.js' : name) })),
    { find: 'axios', replacement: fileURLToPath(new URL('./dist/esm/axios.js', pathToFileURL(require.resolve('axios/package.json')))) }
  ], dedupe: ['vue', 'pinia', 'vue-i18n', 'vue-router'] },
  css: { postcss: { plugins: [require('tailwindcss')({ ...require('tailwindcss/loadConfig')(root + '/client/tailwind.config.js'),
    content: [root + '/client/src/**/*.vue'] }), require('autoprefixer')()] } },
  server: { host: '127.0.0.1', port: 19826, strictPort: true, fs: { allow: [root] },
    proxy: { '/api': { target: `http://127.0.0.1:${backend.address().port}`, changeOrigin: true } } } }
let server, browser, staticServer
try {
  server = await createServer(options)
  assert.equal(server.config.resolve.alias.find(row => String(row.find) === String(/^@\/api$/))?.replacement.replaceAll('\\', '/'),
    root + '/client/src/api/admin.ts', 'use the actual shipped administrator API alias')
  await server.listen(); browser = await Browser.launch(); const page = await browser.newPage({ reducedMotion: true })
  const wait = async predicate => { const deadline = Date.now() + 12000; while (!await predicate()) { assert.ok(Date.now() < deadline, 'ticket HTTP browser condition timed out'); await sleep(25) } }
  const pending = async suffix => { let value; await wait(() => !!(value = requests.find(row => !row.done && row.url.endsWith(suffix)))); return value }
  const ready = id => wait(() => page.eval(id => window.cardHarness?.view()?.instance?.id === id && !window.cardHarness.view().loading, id))
  const select = async id => { await page.eval(id => { window.cardHarness.state.summary = { id, name: `Fixture ${id}`, status: 'running' } }, id); await ready(id) }
  const open = async () => { await page.eval(() => document.querySelector('button[aria-haspopup="dialog"]').click()); await wait(() => page.eval(() => !!document.querySelector('dialog.ticket-delete-dialog')?.open)) }
  const close = async () => { await page.eval(() => document.querySelector('dialog').dispatchEvent(new Event('cancel', { cancelable: true }))); await wait(() => page.eval(() => !document.querySelector('dialog.ticket-delete-dialog'))) }
  const refund = async id => {
    await page.eval(() => document.querySelectorAll('dialog input[type="radio"]')[1].click())
    const request = await pending('/ticket-refund-preview')
    assert.equal(request.method, 'GET'); assert.equal(request.authenticated, true)
    request.reply({ instanceId: id, ownerId: 23, hostId: 17, incusId: `fixture-${id}`, version: 7,
      monthlyPrice: 10, remainingDays: 14.999, maxRefundable: 10, refundAmount: 4.99 })
    await wait(() => page.eval(() => document.querySelector('dialog strong')?.textContent.includes('4.99')))
    await page.eval(() => { const input = document.querySelector('dialog textarea'); input.value = 'isolated HTTP test'; input.dispatchEvent(new Event('input', { bubbles: true })) })
  }
  const submit = async () => { await page.eval(() => document.querySelector('dialog form').requestSubmit()); await sleep(50) }
  const notice = () => page.eval(() => window.cardHarness.toasts.at(-1))
  await page.goto('http://127.0.0.1:19826', { settleMs: 800 })
  await ready(1).catch(async error => {
    console.error('Ticket HTTP startup:', await page.eval(() => ({ text: document.body.innerText, harness: !!window.cardHarness,
      resources: performance.getEntriesByType('resource').slice(-8).map(row => row.name) })),
    requests.map(row => ({ method: row.method, url: row.url, authenticated: row.authenticated, done: row.done })), page.consoleErrors)
    throw error
  })
  await open()
  assert.equal(await page.eval(() => document.querySelector('dialog input').checked), true)
  await page.screenshot({ path: resolve(output, 'default-only-delete.png'), format: 'png' })
  assert.equal(requests.some(row => row.url.endsWith('/ticket-refund-preview')), false, 'only deletion does not need a refund request')
  await submit(); let request = await pending('/instances/1')
  assert.equal(request.method, 'DELETE'); assert.equal(request.authenticated, true); assert.deepEqual(request.body, {})
  await submit(); assert.equal(requests.filter(row => row.method === 'DELETE').length, 1)
  statuses.set(1, 'deleted'); request.reply({ success: true, pending: false, refundPending: false, refundAmount: 0 })
  await wait(() => page.eval(() => !document.querySelector('dialog.ticket-delete-dialog')))
  assert.equal((await notice()).type, 'success')

  await select(2); await open(); await refund(2); await submit(); request = await pending('/delete-and-refund')
  assert.equal(request.method, 'POST'); assert.equal(request.authenticated, true)
  assert.deepEqual(request.body, { refundType: 'daily', reason: 'isolated HTTP test', databaseOnly: false, expectedVersion: 7 })
  statuses.set(2, 'deleted')
  request.reply({ success: false, pending: true, refundPending: false, refundAmount: 0 }, 202)
  await wait(() => page.eval(() => !document.querySelector('dialog.ticket-delete-dialog')))
  assert.equal((await notice()).type, 'info'); assert.equal(await page.eval(() => window.cardHarness.view().optimisticStatus), null)
  await ready(2); assert.equal(await page.eval(() => window.cardHarness.view().displayStatus), 'deleting')
  await page.eval(() => { void window.cardHarness.view().pollDeletionResult() }); request = await pending('/deletion-result')
  assert.equal(request.method, 'GET'); assert.equal(request.authenticated, true)
  request.reply({ instanceId: 2, refundRequested: true, success: true, pending: false, refundPending: false, refundAmount: 0.16 })
  await wait(() => page.eval(() => window.cardHarness.view().displayStatus === 'deleted'))
  assert.ok((await notice()).message.includes('0.16'))

  await select(3); await open(); await refund(3); await submit(); request = await pending('/delete-and-refund')
  statuses.set(3, 'deleted'); request.reply({ success: true, pending: false, refundPending: false, refundAmount: 4.99 })
  await wait(() => page.eval(() => !document.querySelector('dialog.ticket-delete-dialog')))
  assert.equal((await notice()).type, 'success'); assert.ok((await notice()).message.includes('钱包'))

  await select(4); await open(); await refund(4); await submit(); request = await pending('/delete-and-refund')
  const beforeMalformed = await page.eval(() => window.cardHarness.toasts.length)
  request.reply({})
  await wait(() => page.eval(() => !!document.querySelector('dialog [role="alert"]')))
  assert.equal(await page.eval(() => document.querySelector('dialog button[type="submit"]').disabled), true)
  assert.equal(await page.eval(() => window.cardHarness.toasts.length), beforeMalformed)
  assert.equal(await page.eval(() => window.cardHarness.view().optimisticStatus), null)
  await close()

  await select(5); await open(); await refund(5); await submit(); request = await pending('/delete-and-refund')
  const beforeExternalReceipt = await page.eval(() => window.cardHarness.toasts.length)
  request.reply({ success: true, pending: false, refundPending: true, refundAmount: 4.99 })
  await wait(() => page.eval(() => !!document.querySelector('dialog [role="alert"]')))
  assert.equal(await page.eval(() => window.cardHarness.toasts.length), beforeExternalReceipt, 'external refund receipt cannot masquerade as wallet credit')
  assert.equal(await page.eval(() => document.querySelector('dialog button[type="submit"]').disabled), true)
  await close()

  await select(7); await open(); await page.eval(() => document.querySelectorAll('dialog input[type="radio"]')[1].click())
  const obsolete = await pending('/ticket-refund-preview'); await select(8)
  obsolete.reply({ instanceId: 7, ownerId: 23, hostId: 17, incusId: 'fixture-7', version: 7, monthlyPrice: 10,
    remainingDays: 15, maxRefundable: 10, refundAmount: 4.99 })
  await sleep(100); assert.equal(await page.eval(() => !!document.querySelector('dialog.ticket-delete-dialog')), false)
  await open(); await refund(8)
  await page.setViewport({ width: 390, height: 844, mobile: true })
  await page.eval(() => window.cardHarness.theme.setTheme('dark')); await sleep(220)
  assert.equal(await page.eval(() => document.documentElement.scrollWidth <= innerWidth), true)
  await page.screenshot({ path: resolve(output, 'actual-admin-mobile-dark.png'), format: 'png' })
  await submit(); request = await pending('/delete-and-refund'); statuses.set(8, 'deleted')
  request.reply({ success: true, pending: false, refundPending: false, refundAmount: 4.99 })
  await wait(() => page.eval(() => !document.querySelector('dialog.ticket-delete-dialog')))
  assert.equal((await notice()).type, 'success'); assert.ok((await notice()).message.includes('4.99'))
  console.log('PASS actual admin API and authenticated HTTP: delete-only and daily wallet refund paths, duplicate submit, pending/completed refund, malformed receipt and stale target')

  statuses.clear()
  await page.goto('http://127.0.0.1:19826/?ticket=41', { settleMs: 800 })
  await ready(41)
  await wait(() => page.eval(() => document.body.innerText.includes('¥70.00')))
  const supportReads = () => requests.filter(row => row.url.endsWith('/tickets/41/support-context')).length
  const beforeForeignTarget = supportReads()
  await page.eval(() => window.cardHarness.ticketView().onInstanceDeleted(99)); await sleep(80)
  assert.equal(supportReads(), beforeForeignTarget, 'another instance cannot refresh the active ticket balance')
  deferSupport = true
  await page.eval(() => { void window.cardHarness.ticketView().loadSupportContext() })
  const oldSupport = await pending('/tickets/41/support-context'), staleContext = support(41, 7000)
  await open(); await refund(41); await submit(); request = await pending('/delete-and-refund')
  const beforeQueuedSupport = supportReads()
  request.reply({ success: false, pending: true, refundPending: false, refundAmount: 0 }, 202)
  await wait(() => page.eval(() => !document.querySelector('dialog.ticket-delete-dialog')))
  assert.equal(supportReads(), beforeQueuedSupport, 'pending deletion must not pretend the wallet has been credited')
  await page.eval(() => { void window.cardHarness.view().pollDeletionResult() })
  request = await pending('/deletion-result'); statuses.set(41, 'deleted'); walletCents += 16; deferSupport = false
  request.reply({ instanceId: 41, refundRequested: true, success: true, pending: false, refundPending: false, refundAmount: 0.16 })
  await wait(() => page.eval(() => document.body.innerText.includes('¥70.16')))
  assert.equal(supportReads(), beforeQueuedSupport + 1, 'confirmed deletion refreshes the actual ticket customer context')
  oldSupport.reply(staleContext); await sleep(100)
  assert.equal(await page.eval(() => window.cardHarness.ticketView().supportContext.userContext.balance), '70.16', 'obsolete context cannot restore the old balance')
  await page.screenshot({ path: resolve(output, 'actual-ticket-refunded-wallet.png'), format: 'png' })
  console.log('PASS actual TicketsView refreshes the customer wallet after confirmed settlement and rejects stale support context and foreign-instance events')

  await server.close(); server = undefined
  const dist = resolve(output, 'dist')
  await build({ ...options, mode: 'production', build: { outDir: dist, emptyOutDir: true, minify: false } })
  statuses.clear()
  staticServer = createHttpServer((req, res) => {
    if (req.url.startsWith('/api/')) { backend.emit('request', req, res); return }
    const path = req.url === '/' ? dist + '/index.html' : dist + req.url.split('?')[0]
    if (!existsSync(path)) { res.statusCode = 404; res.end(); return }
    res.setHeader('Content-Type', path.endsWith('.js') ? 'application/javascript' : path.endsWith('.css') ? 'text/css' : 'text/html')
    res.end(readFileSync(path))
  })
  await new Promise(resolve => staticServer.listen(19826, '127.0.0.1', resolve))
  await page.goto('http://127.0.0.1:19826', { settleMs: 800 })
  await wait(() => page.eval(() => !!document.querySelector('button[aria-haspopup="dialog"]')))
  await open(); await refund(1)
  assert.equal(await page.eval(() => document.querySelector('dialog input').checked), false)
  await submit(); request = await pending('/delete-and-refund'); statuses.set(1, 'deleted')
  request.reply({ success: true, pending: false, refundPending: false, refundAmount: 4.99 })
  await wait(() => page.eval(() => !document.querySelector('dialog.ticket-delete-dialog')))
  assert.ok((await notice()).message.includes('4.99'))
  console.log('PASS production administrator bundle opens the single deletion dialog and submits the actual daily refund API')
  assert.equal(page.consoleErrors.length, 0, page.consoleErrors.join('\n'))
} finally {
  if (browser) await browser.close()
  if (server) await server.close()
  for (const row of requests) if (!row.done) row.reply({})
  if (staticServer) { staticServer.closeAllConnections(); await new Promise(resolve => staticServer.close(resolve)) }
  backend.closeAllConnections(); await new Promise(resolve => backend.close(resolve))
}
