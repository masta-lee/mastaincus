/** Real admin app, routes and cache files; catalog/database/upstream are isolated fixtures. */
import assert from 'node:assert/strict'
import { createHash, randomBytes } from 'node:crypto'
import { createRequire } from 'node:module'
import { mkdir, readFile, writeFile, rm, lstat } from 'node:fs/promises'
import { resolve, sep } from 'node:path'
import { pathToFileURL } from 'node:url'
import { setTimeout as sleep } from 'node:timers/promises'
import Fastify from 'fastify'
import jwt from '@fastify/jwt'
import { Browser } from '../../.agents/skills/design-taste-frontend/scripts/lib/cdp.mjs'
import { probe, layout, app } from '../../.agents/skills/design-taste-frontend/scripts/lib/probe.mjs'
import { judge, judgeLayout, judgeApp, APP_SKIP } from '../../.agents/skills/design-taste-frontend/scripts/lib/rules.mjs'

const root = resolve(import.meta.dirname, '../..')
const logRoot = resolve(root, 'logs')
await mkdir(logRoot, { recursive: true, mode: 0o700 })
const logFolder = await lstat(logRoot)
assert.ok(logFolder.isDirectory() && !logFolder.isSymbolicLink(), 'UI artifacts stay inside the real checkout log directory')
const out = resolve(logRoot, 'admin-image-download-ui-' + new Date().toISOString().replace(/[:.]/g, '-'))
assert.ok(out.startsWith(logRoot + sep))
await mkdir(out, { recursive: false, mode: 0o700 })
const profiles = resolve(out, 'profiles'); await mkdir(profiles, { mode: 0o700 })
const cache = resolve(out, 'image-cache'), backup = resolve(out, 'recovery-state')
await mkdir(cache, { mode: 0o750 }); await mkdir(backup, { mode: 0o750 })
process.env.SYSTEM_IMAGE_CACHE_DIR = cache; process.env.PLATFORM_BACKUP_STATE_DIR = backup
process.env.NODE_ENV = 'test'; process.env.DATABASE_URL = 'postgresql://fixture:fixture@127.0.0.1:1/fixture_pool_test'
process.env.JWT_SECRET = randomBytes(32).toString('hex'); process.env.TASTE_SKILL_TMP = profiles
process.env.VITE_APP_ENTRY = 'admin'; process.env.VITE_API_BASE_URL = '/api'
const { prisma, closePrismaDatabase } = await import('../src/db/prisma.js')
const { default: imageRoutes } = await import('../src/routes/images.js')
const { cacheSystemImage } = await import('../src/services/system-image-cache.js')
const { requestSystemImageDownload, runSystemImageDownloads, stopSystemImageDownloads, systemImageDownloadStatus } = await import('../src/services/system-image-downloads.js')
const rows = [
  { id: 1, name: 'Debian 13', remoteAlias: 'images:debian/13/cloud', architecture: 'x86_64', instanceType: 'container', icon: 'debian' },
  { id: 2, name: 'Alpine 3.24 (ARM64)', remoteAlias: 'images:alpine/3.24/cloud/arm64', architecture: 'aarch64', instanceType: 'container', icon: 'alpine' },
  { id: 3, name: 'Debian 14', remoteAlias: 'images:debian/14/cloud', architecture: 'x86_64', instanceType: 'both', icon: 'debian' },
  { id: 4, name: 'Ubuntu 24.04', remoteAlias: 'images:ubuntu/24.04/cloud', architecture: 'x86_64', instanceType: 'container', icon: 'ubuntu' },
  { id: 5, name: '自定义镜像', remoteAlias: 'custom:debian', architecture: 'x86_64', instanceType: 'container', icon: 'debian' },
  { id: 6, name: 'AlmaLinux 9 (ARM64) · 长名称换行验证', remoteAlias: 'images:almalinux/9/cloud/arm64', architecture: 'aarch64', instanceType: 'container', icon: 'almalinux' }
].map((row, i) => ({ ...row, osType: 'Linux', sortOrder: i * 10, hidden: i === 5 }))
const model = prisma.systemImage as unknown as { findMany: () => Promise<typeof rows>; findUnique: (args: { where: { id: number } }) => Promise<typeof rows[number] | null> }
model.findMany = async () => structuredClone(rows)
model.findUnique = async args => structuredClone(rows.find(row => row.id === args.where.id) || null)
const sha = (bytes: Uint8Array) => createHash('sha256').update(bytes).digest('hex')
const bodies = new Map<string, Buffer>(), sourceReads = new Map<string, number>()
const products = Object.fromEntries(rows.filter(row => row.remoteAlias.startsWith('images:')).map(row => {
  const metadata = Buffer.from('isolated UI metadata ' + row.id), rootfs = Buffer.alloc(2 * 1024 ** 2, row.id), vm = Buffer.alloc(2 * 1024 ** 2, row.id + 10)
  const base = `images/ui-${row.id}/`, items = {
    metadata: { path: base + 'incus.tar.xz', ftype: 'incus.tar.xz', size: metadata.length, sha256: sha(metadata),
      combined_rootxz_sha256: sha(Buffer.concat([metadata, rootfs])), 'combined_disk-kvm-img_sha256': sha(Buffer.concat([metadata, vm])) },
    root: { path: base + 'rootfs.tar.xz', ftype: 'root.tar.xz', size: rootfs.length, sha256: sha(rootfs) },
    vm: { path: base + 'disk.img', ftype: 'disk-kvm.img', size: vm.length, sha256: sha(vm) }
  }
  for (const [path, bytes] of [[items.metadata.path, metadata], [items.root.path, rootfs], [items.vm.path, vm]] as const) bodies.set(path, bytes)
  return [String(row.id), { aliases: row.remoteAlias.slice(7).replace(/\/arm64$/, ''), arch: row.architecture === 'aarch64' ? 'arm64' : 'amd64', versions: { fixed: { items } } }]
}))
const nativeFetch = globalThis.fetch
let badPart = 'images/ui-4/rootfs.tar.xz', slow = false
globalThis.fetch = (async (input: unknown, options?: RequestInit) => {
  const url = new URL(String(input))
  if (['127.0.0.1', 'localhost', '[::1]'].includes(url.hostname)) return nativeFetch(input as RequestInfo, options)
  assert.equal(url.origin, 'https://images.linuxcontainers.org', 'test forbids all other external destinations')
  const path = url.pathname.slice(1); sourceReads.set(path, (sourceReads.get(path) || 0) + 1)
  if (path === 'streams/v1/images.json') return Response.json({ products })
  const original = bodies.get(path); assert.ok(original)
  const bytes = path === badPart ? Buffer.alloc(original.length, 99) : original
  if (!slow || path.endsWith('incus.tar.xz')) return new Response(bytes)
  return new Response(new ReadableStream({
    async start(controller) {
      try {
        for (let offset = 0; offset < bytes.length; offset += 128 * 1024) {
          options?.signal?.throwIfAborted(); controller.enqueue(bytes.subarray(offset, offset + 128 * 1024)); await sleep(220)
        }
        controller.close()
      } catch (error) { controller.error(error) }
    }
  }))
}) as typeof fetch
const api = Fastify({ logger: false }), requests: Array<{ method: string; path: string; status: number }> = []
const holdLists: Array<() => void> = []
let holdNextList = false, delayDownloadReply = false
await api.register(jwt, { secret: randomBytes(32).toString('hex') })
api.decorate('authenticate', async function(request: any, reply: any) {
  try { await request.jwtVerify(); request.user.role = request.user.id === 1 ? 'admin' : 'user' }
  catch { return reply.code(401).send({ error: 'UNAUTHORIZED' }) }
})
api.decorate('requireAdmin', async function(request: any, reply: any) {
  if (request.user?.role !== 'admin') return reply.code(403).send({ error: 'ADMIN_REQUIRED' })
})
api.addHook('onSend', async (request, _reply, payload) => {
  if (request.method === 'GET' && request.url === '/api/images/admin' && holdNextList) {
    holdNextList = false; await new Promise<void>(done => holdLists.push(done))
  }
  if (request.method === 'POST' && request.url.endsWith('/download') && delayDownloadReply) await sleep(600)
  return payload
})
api.addHook('onResponse', async (request, reply) => { requests.push({ method: request.method, path: request.url.split('?')[0], status: reply.statusCode }) })
api.get('/api/system-config/public', async () => ({ brandName: 'OCI', brandSubtitle: '镜像管理验证', brandLogoUrl: '/api/fixture-logo.svg', avatarApiBase: api.listeningOrigin + '/api/avatar', registrationEnabled: false, requireInviteCode: false, ticketEnabled: true, freeSiteMode: false }))
api.get('/api/fixture-logo.svg', async (_request, reply) => reply.type('image/svg+xml').send('<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64"><rect width="64" height="64" rx="12" fill="black"/><text x="32" y="39" text-anchor="middle" font-family="sans-serif" font-size="22" fill="white">OCI</text></svg>'))
api.get('/api/avatar/*', async (_request, reply) => reply.type('image/svg+xml').send('<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 32 32"><rect width="32" height="32" fill="#777"/><circle cx="16" cy="11" r="5" fill="white"/><path d="M6 29a10 10 0 0 1 20 0" fill="white"/></svg>'))
api.get('/api/health', async () => ({ status: 'ok', recoveryHeld: false, businessStartupReady: true }))
api.get('/api/auth/me', { onRequest: [api.authenticate] }, async request => ({ success: true, user: { id: request.user!.id, username: '验证管理员', role: request.user!.role, email: 'fixture@example.invalid', balance: 0, points: 0, recoveryOperator: false } }))
api.setNotFoundHandler(async (request, reply) => {
  if (request.method !== 'GET') return reply.code(405).send({ error: 'FIXTURE_WRITE_FORBIDDEN' })
  return { success: true, count: 0, total: 0, unreadCount: 0, unread: 0, data: [], messages: [], notifications: [], items: [], enabled: true }
})
await api.register(imageRoutes, { prefix: '/api/images' })
await api.listen({ host: '127.0.0.1', port: 0 })
const apiBase = api.listeningOrigin!, token = api.jwt.sign({ id: 1, role: 'admin', sid: 'isolated-admin-image-ui' })
const userToken = api.jwt.sign({ id: 17, role: 'admin', sid: 'isolated-nonadmin-image-ui' })
process.env.VITE_DEV_PROXY_TARGET = apiBase
const require = createRequire(resolve(root, 'client/package.json'))
const { createServer } = await import(pathToFileURL(require.resolve('vite')).href)
const tailwind = require('tailwindcss/loadConfig')(resolve(root, 'client/tailwind.config.js'))
tailwind.content = [resolve(root, 'client/index.html'), resolve(root, 'client/src/**/*.{vue,js,ts}')]
const vite = await createServer({ configFile: resolve(root, 'client/vite.config.ts'), root: resolve(root, 'client'), mode: 'development', cacheDir: resolve(out, 'vite-cache'),
  css: { postcss: { plugins: [require('tailwindcss')(tailwind), require('autoprefixer')()] } },
  server: { host: '127.0.0.1', port: 19863, strictPort: true } })
let browser: any, tick: ReturnType<typeof setInterval> | undefined
const frames: unknown[] = [], findings: unknown[] = []
async function until(check: () => Promise<boolean>, limit = 45000) {
  const end = Date.now() + limit
  while (Date.now() < end) { if (await check()) return; await sleep(100) }
  throw Error('ADMIN_IMAGE_UI_STATE_NOT_READY')
}
try {
  const before = JSON.stringify([...sourceReads])
  for (const [id, auth, expected] of [[1, '', 401], [1, userToken, 403], [0, token, 400], [999, token, 404]] as const) {
    const result = await api.inject({ method: 'POST', url: `/api/images/admin/${id}/download`, headers: auth ? { authorization: 'Bearer ' + auth } : {} })
    assert.equal(result.statusCode, expected)
  }
  const marker = resolve(backup, 'recovery-hold.json'); await writeFile(marker, '{}', { flag: 'wx', mode: 0o640 })
  assert.equal((await api.inject({ method: 'POST', url: '/api/images/admin/1/download', headers: { authorization: 'Bearer ' + token } })).statusCode, 503)
  await rm(marker); assert.equal(JSON.stringify([...sourceReads]), before)
  await cacheSystemImage(rows[0].remoteAlias, rows[0].architecture, 'container')
  await cacheSystemImage(rows[2].remoteAlias, rows[2].architecture, 'container')
  await requestSystemImageDownload(rows[3]); await runSystemImageDownloads()
  await until(async () => (await systemImageDownloadStatus(rows[3])).status === 'failed')
  await stopSystemImageDownloads()
  tick = setInterval(() => { void runSystemImageDownloads() }, 100)
  await vite.listen(); browser = await Browser.launch()
  assert.ok(resolve(browser.dir).startsWith(profiles + sep) && !(await lstat(browser.dir)).isSymbolicLink())
  const page = await browser.newPage({ width: 1440, height: 1000, reducedMotion: true })
  await page.send('Network.enable'); await page.send('Network.setBlockedURLs', { urls: ['https://*'] })
  await page.send('Page.addScriptToEvaluateOnNewDocument', { source: `localStorage.setItem('token',${JSON.stringify(token)});localStorage.setItem('locale','zh-CN');localStorage.setItem('theme','light');` })
  await page.goto('http://127.0.0.1:19863/admin/images', { settleMs: 100 })
  await until(async () => page.eval(() => Boolean(document.querySelector('.nimbus-view [data-image-download]'))))
  assert.equal(await page.eval(() => location.pathname), '/admin/images')
  const select = async (id: number) => page.eval((id: number) => {
    const view = document.querySelector('.nimbus-view') as any, state = view.__vueParentComponent.setupState
    const image = state.images.find((row: any) => row.id === id)
    return { status: image.download.status, bytes: image.download.downloadedBytes }
  }, id)
  assert.equal((await select(1)).status, 'ready'); assert.equal((await select(2)).status, 'missing')
  assert.equal((await select(3)).status, 'partial'); assert.equal((await select(4)).status, 'failed')
  const sourceBeforeListing = JSON.stringify([...sourceReads])
  const coldDark = await browser.newPage({ width: 390, height: 844, reducedMotion: true })
  await coldDark.send('Network.enable'); await coldDark.send('Network.setBlockedURLs', { urls: ['https://*'] })
  await coldDark.send('Page.addScriptToEvaluateOnNewDocument', { source: `localStorage.setItem('token',${JSON.stringify(token)});localStorage.setItem('locale','zh-CN');localStorage.setItem('theme','dark');` })
  await coldDark.goto('http://127.0.0.1:19863/admin/images', { settleMs: 100 })
  await until(async () => coldDark.eval(() => Boolean(document.querySelector('.nimbus-view [data-image-download]'))))
  await coldDark.eval(async () => { await document.fonts.ready })
  await coldDark.screenshot({ path: resolve(out, 'cold-dark-390.png'), format: 'png', fullPage: true })
  await writeFile(resolve(out, 'cold-dark-text.json'), JSON.stringify(await coldDark.eval(() => {
    return [...document.querySelectorAll('.nimbus-view h1, .nimbus-view .text-themed-muted, .nimbus-view [data-image-download]')].slice(0, 15).map(node => {
      const style = getComputedStyle(node)
      return { text: node.textContent!.trim(), color: style.color, font: style.fontFamily, weight: style.fontWeight, textShadow: style.textShadow, textStroke: style.webkitTextStrokeWidth }
    })
  }), null, 2), { flag: 'wx' })
  for (const locale of ['zh-CN', 'zh-TW', 'en']) for (const theme of ['light', 'dark']) for (const width of [1440, 1024, 390]) {
    await page.setViewport({ width, height: width < 600 ? 844 : 1000, mobile: width < 600 })
    await page.eval(async ({ locale, theme }: { locale: string; theme: string }) => {
      const themes = await import('/src/stores/theme.ts'); themes.useThemeStore().setTheme(theme)
      const languages = await import('/src/locales/index.ts'); languages.setLocale(locale)
    }, { locale, theme })
    await sleep(200)
    await page.eval(async () => { await document.fonts.ready })
    const frame = await page.eval(() => {
      const view = document.querySelector('.nimbus-view')!
      const buttons = [...view.querySelectorAll('button')].filter((node: any) => node.checkVisibility()).map(node => {
        const style = getComputedStyle(node), transforms = []
        for (let parent: Element | null = node; parent; parent = parent.parentElement) {
          const transform = getComputedStyle(parent).transform
          if (transform !== 'none') transforms.push({ element: parent.tagName, classes: parent.getAttribute('class'), transform })
        }
        return { text: node.textContent!.trim(), title: node.getAttribute('aria-label') || node.getAttribute('title'),
          width: node.getBoundingClientRect().width, height: node.getBoundingClientRect().height,
          font: style.fontFamily, size: style.fontSize, padding: [style.paddingLeft, style.paddingRight], transforms }
      })
      const overflow = [...view.querySelectorAll('td,th')].filter((node: any) => node.checkVisibility() && node.scrollWidth > node.clientWidth + 1).map(node => ({ text: node.textContent!.trim(), extra: node.scrollWidth - node.clientWidth }))
      return { pageOverflow: document.documentElement.scrollWidth > innerWidth, buttons, overflow, title: document.title,
        rootFilter: getComputedStyle(document.documentElement).filter }
    })
    frames.push({ locale, theme, width, ...frame })
    await writeFile(resolve(out, `${locale}-${theme}-${width}.json`), JSON.stringify(frame, null, 2), { flag: 'wx' })
    await page.screenshot({ path: resolve(out, `${locale}-${theme}-${width}.png`), format: 'png', fullPage: true })
    assert.equal(frame.pageOverflow, false); assert.deepEqual(frame.overflow, [])
    assert.equal(frame.rootFilter, 'none', 'icon treatment must never filter the full page or remove status colors')
    const rowButtons = frame.buttons.filter((button: any) => button.title)
    const shortTargets = rowButtons.filter((button: any) => !(button.height >= 43.9 && button.width >= 43.9))
    assert.deepEqual(shortTargets, [], 'row controls keep 44px targets: ' + JSON.stringify({ locale, theme, width, shortTargets }))
    const metrics = await page.eval(probe), grid = await page.eval(layout), screen = await page.eval(app)
    const pageChecks = [...judge(metrics, { width, allow: [] }), ...judgeLayout(grid, { width, allow: [] })]
      .filter((finding: any) => !APP_SKIP.has(finding.id) && !['no-title', 'small-title'].includes(finding.id))
    const checks = [...pageChecks, ...judgeApp(screen, metrics, { width, allow: [] })]
    findings.push({ locale, theme, width, checks })
    await writeFile(resolve(out, `${locale}-${theme}-${width}-inspection.json`), JSON.stringify(checks, null, 2), { flag: 'wx' })
    assert.deepEqual(checks.filter((check: any) => check.level === 'FAIL'), [], 'image page keeps flat monochrome controls and readable layout')
  }
  assert.equal(JSON.stringify([...sourceReads]), sourceBeforeListing, 'listing and visual checks never ask for upstream images')
  await page.setViewport({ width: 1440, height: 1000, mobile: false })
  await page.eval(async () => { (await import('/src/locales/index.ts')).setLocale('zh-CN'); (await import('/src/stores/theme.ts')).useThemeStore().setTheme('light') })
  holdNextList = true; slow = true; delayDownloadReply = true
  await page.eval(() => { void (document.querySelector('.nimbus-view') as any).__vueParentComponent.setupState.loadImages(true) })
  await until(async () => holdLists.length === 1)
  const postsBefore = requests.filter(row => row.method === 'POST' && row.path === '/api/images/admin/2/download').length
  await page.eval(() => {
    const state = (document.querySelector('.nimbus-view') as any).__vueParentComponent.setupState
    state.downloadImage(state.images.find((row: any) => row.id === 2)); state.downloadImage(state.images.find((row: any) => row.id === 2))
  })
  await until(async () => ['queued', 'downloading', 'ready'].includes((await select(2)).status))
  holdLists.shift()!(); await sleep(250)
  assert.notEqual((await select(2)).status, 'missing', 'an old list response cannot undo accepted download state')
  assert.equal(requests.filter(row => row.method === 'POST' && row.path === '/api/images/admin/2/download').length, postsBefore + 1)
  await until(async () => (await select(2)).status === 'downloading' && (await select(2)).bytes > 0)
  await page.screenshot({ path: resolve(out, 'active-download-desktop.png'), format: 'png', fullPage: true })
  await until(async () => (await select(2)).status === 'ready')
  badPart = ''; delayDownloadReply = false
  await page.eval(() => {
    const state = (document.querySelector('.nimbus-view') as any).__vueParentComponent.setupState
    state.downloadImage(state.images.find((row: any) => row.id === 4))
  })
  await until(async () => (await select(4)).status === 'ready')
  const beforeReadyRequest = JSON.stringify([...sourceReads])
  await page.eval(() => { const state = (document.querySelector('.nimbus-view') as any).__vueParentComponent.setupState; state.downloadImage(state.images.find((row: any) => row.id === 1)) })
  await sleep(300); assert.equal(JSON.stringify([...sourceReads]), beforeReadyRequest)
  await writeFile(resolve(out, 'inspection.json'), JSON.stringify({ frames, findings }, null, 2), { flag: 'wx' })
  const result = { passed: true, actualAdminAppAndRoutes: true, databaseAndImageSourceAreIsolatedFixtures: true,
    realCacheFilesAndHashes: true, visualScenarios: frames.length, noPageOrCellOverflow: true, rowTargetsAtLeast44px: true,
    unauthorizedNonadminInvalidIdMissingImageAndRecoveryGateChecked: true, duplicateClickAcceptedOnce: true,
    oldListCannotUndoAcceptance: true, actualDownloadProgressAndRetry: true, downloadedImagesCauseZeroUpstreamRequests: true,
    productionHostCustomerOrFinanceActions: 0, screenshotDirectory: out }
  await writeFile(resolve(out, 'completion.json'), JSON.stringify(result, null, 2), { flag: 'wx' }); console.log(JSON.stringify(result))
} finally {
  while (holdLists.length) holdLists.shift()!()
  if (tick) clearInterval(tick)
  await stopSystemImageDownloads(); await vite.close(); await api.close(); await closePrismaDatabase()
  globalThis.fetch = nativeFetch
  if (browser) { assert.ok(resolve(browser.dir).startsWith(profiles + sep) && !(await lstat(browser.dir)).isSymbolicLink()); await browser.close() }
  console.log('ADMIN_IMAGE_UI_BROWSER_CLOSED')
}
