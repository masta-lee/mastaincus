import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { createRequire } from 'node:module'
import { mkdirSync, writeFileSync } from 'node:fs'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { resolve } from 'node:path'
import { Browser, sleep } from '../.agents/skills/design-taste-frontend/scripts/lib/cdp.mjs'

const root = fileURLToPath(new URL('..', import.meta.url)).replaceAll('\\', '/')
const require = createRequire(new URL('../client/package.json', import.meta.url))
const { createServer } = await import(pathToFileURL(require.resolve('vite')).href)
const { default: vue } = await import(pathToFileURL(require.resolve('@vitejs/plugin-vue')).href)
const beforeFix = process.argv.includes('--before-fix')
const hostMenuOnly = process.argv.includes('--host-menu-only')
const baseOutput = resolve(root, 'logs/host-pool-region-filter')
const output = resolve(baseOutput, (beforeFix ? 'before-' : 'browser-') + new Date().toISOString().replace(/[:.]/g, '-'))
mkdirSync(output, { recursive: true }); process.env.TASTE_SKILL_TMP = output
const fixtureRoot = root + '/scripts/fixtures/host-pool-region-filter'
const tailwind = require('tailwindcss/loadConfig')(root + '/client/tailwind.config.js')
tailwind.content = [root + '/client/src/**/*.{vue,js,ts}', fixtureRoot + '/*.js']
const aliases = []
if (beforeFix) {
  const source = execFileSync('git', ['show', 'ce8ad9ca76a00ad1415dea4930072db630882207:client/src/components/host/HostInventoryPanel.vue'], { cwd: root, encoding: 'utf8' })
    .replaceAll("from './", "from '@/components/host/")
  const path = resolve(output, 'HostInventoryPanel-before.vue'); writeFileSync(path, source)
  aliases.push({ find: /^@\/components\/host\/HostInventoryPanel\.vue$/, replacement: path })
}
const server = await createServer({ configFile: false, cacheDir: resolve(output, 'vite-cache'), root: fixtureRoot,
  publicDir: root + '/client/public', plugins: [vue()], resolve: { alias: [...aliases,
    { find: /^@\/api(?:\/admin)?$/, replacement: fixtureRoot + '/api.js' },
    { find: '@fontsource-variable/inter', replacement: require.resolve('@fontsource-variable/inter') },
    { find: '@fontsource-variable/jetbrains-mono', replacement: require.resolve('@fontsource-variable/jetbrains-mono') },
    { find: '@', replacement: root + '/client/src' },
    ...['vue', 'pinia', 'vue-i18n', 'vue-router'].map(name => ({ find: name, replacement: require.resolve(name === 'vue' ? 'vue/dist/vue.esm-bundler.js' : name) })),
  ], dedupe: ['vue', 'pinia', 'vue-i18n', 'vue-router'] },
  css: { postcss: { plugins: [require('tailwindcss')(tailwind), require('autoprefixer')()] } },
  server: { host: '127.0.0.1', port: 19785, strictPort: true, fs: { allow: [root] } },
})
let browser, page
const results = [], pictures = [], network = []
const pass = label => { results.push(label); console.log('PASS ' + label) }
try {
  await server.listen()
  if (process.argv.includes('--inspect-only')) { console.log('Read-only pool fixture http://127.0.0.1:19785/'); await new Promise(() => {}) }
  browser = await Browser.launch(); page = await browser.newPage({ reducedMotion: true })
  await page.send('Network.enable')
  browser.on(page.sessionId, 'Network.requestWillBeSent', event => network.push({ url: event.request.url, method: event.request.method }))
  const run = async (fn, arg) => { const value = await page.eval(fn, arg); await sleep(60); return value }
  const waitFor = async (fn, label, milliseconds = 15000) => {
    const until = Date.now() + milliseconds
    while (!await page.eval(fn)) { assert.ok(Date.now() < until, label + ': ' + await page.eval(() => document.body.innerText.slice(0, 1500))); await sleep(60) }
  }
  const readonly = async () => {
    assert.deepEqual(await page.eval(() => window.poolFilterHarness?.state.writes || []), [])
    assert.equal(await page.eval(() => window.poolFilterHarness?.state.hosts.filter(host => host.stock === 'unavailable').length || 0), 0)
  }
  const fresh = async () => {
    await readonly(); await page.goto('http://127.0.0.1:19785/', { settleMs: 200 })
    await waitFor(() => window.poolFilterHarness?.view()?.groups.length === 2 && !window.poolFilterHarness.view().loading, 'real inventory panel mounted')
    assert.equal(await page.eval(() => window.poolFilterHarness.state.hosts.length), 1000)
  }
  const clickAt = async box => {
    await page.send('Input.dispatchMouseEvent', { type: 'mousePressed', button: 'left', clickCount: 1, ...box })
    await page.send('Input.dispatchMouseEvent', { type: 'mouseReleased', button: 'left', clickCount: 1, ...box })
    await sleep(80)
  }
  const click = async selector => clickAt(await page.eval(selector => {
    const el = document.querySelector(selector)
    if (!el) throw Error('Missing control ' + selector)
    el.scrollIntoView({ block: 'nearest' }); const r = el.getBoundingClientRect()
    return { x: r.x + r.width / 2, y: r.y + r.height / 2 }
  }, selector))
  const machine = async id => clickAt(await page.eval(id => {
    const h = window.poolFilterHarness, label = id === '' ? h.t('hostInventory.allMachines') : id === 0 ? h.t('hostInventory.machineUnset') : h.state.groups.find(group => group.id === id).name
    const el = [...document.querySelectorAll('#pool-group-filters button')].find(el => el.textContent.startsWith(label))
    const r = el.getBoundingClientRect(); return { x: r.x + r.width / 2, y: r.y + r.height / 2 }
  }, id))
  const key = async (key, code, windowsVirtualKeyCode, modifiers = 0) => {
    await page.send('Input.dispatchKeyEvent', { type: 'keyDown', key, code, windowsVirtualKeyCode, modifiers, ...(key === 'Enter' ? { text: '\r', unmodifiedText: '\r' } : {}) })
    await page.send('Input.dispatchKeyEvent', { type: 'keyUp', key, code, windowsVirtualKeyCode, modifiers }); await sleep(60)
  }
  const open = async () => { await click('[data-pool-region-trigger]'); await waitFor(() => !!document.querySelector('[data-pool-region-popup] input[role="combobox"]'), 'region menu open') }
  const search = async text => {
    await run(() => document.querySelector('[data-pool-region-popup] input[role="combobox"]').focus())
    await key('a', 'KeyA', 65, 2); await page.send('Input.insertText', { text }); await sleep(80)
  }
  const ids = () => page.eval(() => [...document.querySelectorAll('[data-region-id]')].map(el => Number(el.dataset.regionId)))
  const region = (id, name) => page.eval(({ id, name }) => window.poolFilterHarness.region(id, name).id, { id, name })
  const lastRead = () => page.eval(() => window.poolFilterHarness.state.reads.at(-1))
  const wheel = async deltaY => {
    const box = await page.eval(() => { const r = document.querySelector('[data-pool-region-list]').getBoundingClientRect(); return { x: r.x + r.width / 2, y: r.y + r.height / 2 } })
    await page.send('Input.dispatchMouseEvent', { type: 'mouseMoved', ...box })
    await page.send('Input.dispatchMouseEvent', { type: 'mouseWheel', deltaX: 0, deltaY, ...box }); await sleep(250)
  }
  const snapshot = () => page.eval(() => ({ open: !!document.querySelector('[data-pool-region-popup]'),
    query: document.querySelector('input[role="combobox"]')?.value,
    active: document.querySelector('input[role="combobox"]')?.getAttribute('aria-activedescendant'),
    scroll: document.querySelector('[data-pool-region-list]')?.scrollTop,
    focus: document.activeElement?.getAttribute('role'),
    ids: [...document.querySelectorAll('[data-region-id]')].map(el => Number(el.dataset.regionId)),
  }))
  const picture = async name => { const path = resolve(output, name + '.png'); await page.screenshot({ path, format: 'png' }); pictures.push(path) }
  const hostActions = async () => {
    const anchor = await page.eval(async () => {
      await document.fonts.ready
      const button = [...document.querySelectorAll('article .host-row-menu > button')][2]
      button.scrollIntoView({ block: 'center', behavior: 'instant' })
      window.scrollBy({ top: button.getBoundingClientRect().bottom - (innerHeight - 24), behavior: 'instant' })
      await new Promise(resolve => requestAnimationFrame(() => requestAnimationFrame(resolve)))
      window.poolMenuAnchor = button
      const r = button.getBoundingClientRect()
      const x = r.x + r.width / 2, y = r.y + r.height / 2, hit = document.elementFromPoint(x, y)
      return { x, y, control: button.getAttribute('aria-controls'), hit: hit === button || button.contains(hit),
        top: r.top, bottom: r.bottom, scroll: window.scrollY }
    })
    assert.equal(anchor.hit, true, 'host action pointer must hit its settled trigger: ' + JSON.stringify(anchor))
    await clickAt({ x: anchor.x, y: anchor.y })
    await waitFor(() => !!document.querySelector('[data-host-menu-popup], .host-row-menu > .card'), 'host action menu opens: ' + JSON.stringify(anchor))
    assert.equal(await page.eval(() => document.querySelector('[data-host-menu-popup]')?.id), anchor.control, 'the actual click must open its original host')
    const geometry = await page.eval(() => {
      const menu = document.querySelector('[data-host-menu-popup], .host-row-menu > .card'), r = menu.getBoundingClientRect()
      return { left: r.left, right: r.right, top: r.top, bottom: r.bottom, width: innerWidth, height: innerHeight,
        parent: menu.parentElement.tagName, controls: [...menu.querySelectorAll('button, select')].map(el => el.getBoundingClientRect().height) }
    })
    assert.ok(geometry.left >= 7 && geometry.right <= geometry.width - 7 && geometry.top >= 7 && geometry.bottom <= geometry.height - 7,
      'host menu must fit the mobile viewport: ' + JSON.stringify(geometry))
    assert.equal(geometry.parent, 'BODY', 'row overflow cannot clip the host menu')
    if (geometry.width < 640) assert.ok(geometry.controls.every(height => height >= 44), JSON.stringify(geometry))
    return geometry
  }
  await fresh()
  if (beforeFix) {
    assert.ok(await page.eval(() => document.querySelectorAll('#pool-group-filters button').length > 90))
    for (const width of [1440, 768, 390]) {
      await page.setViewport({ width, height: 900 }); await run(() => { window.poolFilterHarness.view().showGroupFilters = true })
      await picture('before-' + width)
    }
    pass('old top filter reproduces more than 90 flat region buttons')
  } else {
    await page.setViewport({ width: 390, height: 844 }); await fresh()
    await run(() => window.poolFilterHarness.theme.setTheme('dark'))
    await hostActions(); await picture('mobile-host-actions-dark')
    await key('Escape', 'Escape', 27)
    assert.equal(await page.eval(() => document.querySelector('[data-host-menu-popup]')), null)
    assert.equal(await page.eval(() => document.activeElement === window.poolMenuAnchor), true)
    pass('mobile host action popup stays wholly visible and Escape returns to its original host trigger')
    await hostActions()
    const targetId = await page.eval(() => window.poolFilterHarness.view().menuHostId)
    await click('[data-host-menu-popup] > button:first-of-type')
    await waitFor(() => !!document.querySelector('[role="dialog"][aria-labelledby="host-groups-title"]'), 'original host group action opens')
    assert.equal(await page.eval(() => document.querySelector('[data-host-menu-popup]')), null)
    assert.equal(await page.eval(() => window.poolFilterHarness.view().groupTargets[0].id), targetId)
    await click('[aria-labelledby="host-groups-title"] .modal-footer button[type="button"]')
    await page.setViewport({ width: 390, height: 240 }); await fresh(); await hostActions()
    const scrollBefore = await page.eval(() => window.scrollY)
    const menuWheel = await page.eval(() => {
      const menu = document.querySelector('[data-host-menu-popup]'), r = menu.getBoundingClientRect()
      return { x: r.left + r.width / 2, y: r.bottom - 16, height: menu.clientHeight, scroll: menu.scrollHeight }
    })
    assert.ok(menuWheel.scroll > menuWheel.height, 'short viewports must scroll the complete host action list')
    await page.send('Input.dispatchMouseEvent', { type: 'mouseWheel', deltaX: 0, deltaY: 400, x: menuWheel.x, y: menuWheel.y }); await sleep(220)
    assert.ok(await page.eval(() => document.querySelector('[data-host-menu-popup]')?.scrollTop > 0))
    assert.equal(await page.eval(() => window.scrollY), scrollBefore, 'host menu wheel scroll does not drag the page')
    const menuScroll = await page.eval(() => document.querySelector('[data-host-menu-popup]').scrollTop)
    await run(async () => { await window.poolFilterHarness.view().refresh() })
    assert.equal(await page.eval(() => document.querySelector('[data-host-menu-popup]')?.scrollTop), menuScroll, 'inventory refresh retains the active host menu and scroll')
    await page.setViewport({ width: 320, height: 640 }); await sleep(120)
    assert.equal(await page.eval(() => !!document.querySelector('[data-host-menu-popup]')), true, 'viewport resizing retains the menu')
    await run(() => { window.poolFilterHarness.active.value = false })
    assert.equal(await page.eval(() => document.querySelector('[data-host-menu-popup]')), null, 'cached inventory cannot leave a teleported host menu behind')
    pass('real group action keeps its host target, short-screen wheel stays inside, refresh/resize preserve the menu and cached views close it')
    await page.setViewport({ width: 1440, height: 900 }); await fresh()
    assert.equal(await page.eval(() => document.querySelectorAll('#pool-group-filters button').length), 4)
    if (!hostMenuOnly && !process.argv.includes('--visual-only')) {
      await open()
      assert.equal(await page.eval(() => document.activeElement?.getAttribute('role')), 'combobox')
      assert.equal((await ids()).length, 92)
      const tokyoE2 = await region(202, '东京'), tokyoArm = await region(101, '东京')
      for (const word of ['东京', '東京', 'Tokyo']) { await search(word); assert.deepEqual(await ids(), [tokyoArm, tokyoE2]) }
      await search('日本'); assert.equal((await ids()).length, 4)
      await search('Japan'); assert.equal((await ids()).length, 4)
      await search('E2 Tokyo'); assert.deepEqual(await ids(), [tokyoE2])
      assert.match(await page.eval(id => document.querySelector(`[data-region-id="${id}"]`).textContent, tokyoE2), /0/)
      await click(`[data-region-id="${tokyoE2}"]`)
      assert.deepEqual(await lastRead(), { page: 1, search: '', machineGroupId: 202, regionGroupId: tokyoE2 })
      assert.equal(await page.eval(() => window.poolFilterHarness.view().total), 10)
      assert.ok(await page.eval(() => document.activeElement.matches('[data-pool-region-trigger]')))
      await open(); await search('Tokyo'); assert.deepEqual(await ids(), [tokyoE2])
      await search('Japan'); assert.equal((await ids()).length, 2)
      await search(''); await click('[data-pool-region-list] [role="option"]:not([data-region-id])')
      assert.deepEqual(await lastRead(), { page: 1, search: '', machineGroupId: 202 })
      await machine(101); await open(); await search('Tokyo'); assert.deepEqual(await ids(), [tokyoArm])
      await click(`[data-region-id="${tokyoArm}"]`)
      assert.deepEqual(await lastRead(), { page: 1, search: '', machineGroupId: 101, regionGroupId: tokyoArm })
      pass('grouped multilingual city/country/machine search, duplicate names, original IDs and zero available stock')

      await fresh(); await open(); await click('[data-pool-region-popup] input[type="checkbox"]')
      assert.equal((await ids()).length, 94)
      await click('[data-pool-region-popup] input[type="checkbox"]'); assert.equal((await ids()).length, 92)
      await search('Empty'); assert.equal((await ids()).length, 2)
      const empty = await region(202, 'Empty'); await click(`[data-region-id="${empty}"]`)
      assert.equal(await page.eval(() => window.poolFilterHarness.view().total), 0)
      await open(); assert.ok((await ids()).includes(empty), 'selected empty region remains visible')
      await click('[data-pool-region-popup] button[aria-pressed]')
      assert.deepEqual(await lastRead(), { page: 1, search: '', machineGroupId: 202, regionGroupId: 0 })
      assert.equal(await page.eval(() => window.poolFilterHarness.view().total), 20)
      await machine(''); await open(); await click('[data-pool-region-popup] button[aria-pressed]')
      assert.deepEqual(await lastRead(), { page: 1, search: '', regionGroupId: 0 })
      assert.equal(await page.eval(() => window.poolFilterHarness.view().total), 40)
      await machine(0); await open(); assert.equal((await ids()).length, 0)
      await click('[data-pool-region-popup] button[aria-pressed]')
      assert.deepEqual(await lastRead(), { page: 1, search: '', machineGroupId: 0, regionGroupId: 0 })
      pass('all regions, ungrouped machine/region, explicit and searched empty regions keep the original filter semantics')

      await fresh(); await open(); await search('a'); await wheel(480)
      const steady = await snapshot(); assert.ok(steady.open && steady.scroll > 100 && steady.focus === 'combobox')
      await run(() => { const h = window.poolFilterHarness; h.state.hosts.find(host => host.stock === 'available').stock = 'assigned'; h.state.groups.reverse(); h.state.groups.forEach(group => group.regions.reverse()) })
      await waitFor(() => window.poolFilterHarness.state.reads.length >= 2, 'natural 15-second inventory poll', 20000)
      assert.deepEqual(await snapshot(), steady)
      assert.equal(await page.eval(() => window.poolFilterHarness.view().summary.available), 989)
      pass('real DOM wheel scroll and natural 15-second count refresh retain search, focus, active row, scroll and name order')
      await fresh(); await run(async () => { const h = window.poolFilterHarness; h.state.hosts[0].portProtocol = { status: 'pending', requested: 'tcp' }; await h.view().refresh() })
      await open(); await search('a'); await wheel(360); const pendingSteady = await snapshot()
      await waitFor(() => window.poolFilterHarness.state.reads.length >= 3, 'natural 3-second pending protocol poll', 6000)
      assert.deepEqual(await snapshot(), pendingSteady)
      await run(async () => { const h = window.poolFilterHarness; h.state.failNext = true; await h.view().refresh() })
      assert.equal(await page.eval(() => window.poolFilterHarness.view().failed), true)
      assert.deepEqual(await snapshot(), pendingSteady)
      pass('original 3-second pending-protocol poll and failed reads keep the interactive menu open')

      await fresh(); await open(); await key('PageDown', 'PageDown', 34)
      const down = await snapshot(); assert.ok(down.active && !down.active.endsWith('-all'))
      await key('PageUp', 'PageUp', 33)
      assert.notEqual((await snapshot()).active, down.active)
      await search('Tokyo')
      const readsBeforeIME = await page.eval(() => window.poolFilterHarness.state.reads.length)
      await run(() => document.querySelector('input[role="combobox"]').dispatchEvent(new KeyboardEvent('keydown', { key: 'Enter', isComposing: true, bubbles: true })))
      await run(() => document.querySelector('input[role="combobox"]').dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape', isComposing: true, bubbles: true })))
      assert.equal(await page.eval(() => window.poolFilterHarness.state.reads.length), readsBeforeIME)
      assert.equal((await snapshot()).open, true)
      await key('ArrowDown', 'ArrowDown', 40); await key('Enter', 'Enter', 13)
      assert.equal((await lastRead()).regionGroupId, tokyoE2)
      await open(); await search('zz-no-region'); const noMatchReads = await page.eval(() => window.poolFilterHarness.state.reads.length)
      await key('Enter', 'Enter', 13)
      assert.equal((await snapshot()).open, true); assert.equal(await page.eval(() => window.poolFilterHarness.state.reads.length), noMatchReads)
      await click('[data-pool-region-popup] button[aria-label]'); assert.equal((await snapshot()).query, '')
      await key('Escape', 'Escape', 27)
      assert.equal((await snapshot()).open, false)
      assert.ok(await page.eval(() => document.activeElement.matches('[data-pool-region-trigger]')))
      await open(); await click('h1'); assert.equal((await snapshot()).open, false)
      await open(); await run(() => document.querySelector('[data-pool-filters] select').focus()); assert.equal((await snapshot()).open, false)
      pass('Page/Arrow/Enter/Escape, IME confirmation, no-match Enter, clear, focus return and outside dismissal')

      await fresh(); await open(); await search('Tokyo')
      await key('ArrowDown', 'ArrowDown', 40)
      await run(async id => {
        const h = window.poolFilterHarness; window.removedRegionOption = document.querySelector(`[data-region-id="${id}"]`)
        h.state.groups.find(group => group.id === 202).regions = h.state.groups.find(group => group.id === 202).regions.filter(region => region.id !== id)
        await h.view().refresh()
      }, tokyoE2)
      const deletionReads = await page.eval(() => window.poolFilterHarness.state.reads.length)
      await run(() => window.removedRegionOption.click())
      await key('Enter', 'Enter', 13)
      assert.equal(await page.eval(() => window.poolFilterHarness.state.reads.length), deletionReads)
      assert.ok(await page.eval(() => document.querySelector('[data-pool-region-popup]').textContent.includes(window.poolFilterHarness.t('hostInventory.regionFilter.changed'))))
      await machine(101); assert.equal((await snapshot()).open, false)
      await open(); await run(() => { window.poolFilterHarness.active.value = false }); assert.equal((await snapshot()).open, false)
      await run(() => { window.poolFilterHarness.active.value = true }); await open()
      await run(() => { window.poolFilterHarness.mounted.value = false }); assert.equal((await snapshot()).open, false)
      await fresh(); await open(); await search('E2 Tokyo'); await click(`[data-region-id="${tokyoE2}"]`); await open()
      await run(async () => { const h = window.poolFilterHarness; h.state.groups = h.state.groups.filter(group => group.id !== 202); await h.view().refresh() })
      const missingMachineReads = await page.eval(() => window.poolFilterHarness.state.reads.length)
      await key('Enter', 'Enter', 13)
      assert.equal(await page.eval(() => window.poolFilterHarness.state.reads.length), missingMachineReads)
      assert.ok(await page.eval(() => document.querySelector('[data-pool-region-trigger]').textContent.includes('#')))
      pass('removed-region click cannot emit an obsolete ID, machine switch, KeepAlive and unmount close the menu')

      await fresh(); await run(() => { const h = window.poolFilterHarness; h.state.defer = true; void h.view().refresh() })
      await machine(101); assert.equal(await page.eval(() => window.poolFilterHarness.state.pending.length), 2)
      await run(() => window.poolFilterHarness.reply(1)); await open()
      await run(() => { const h = window.poolFilterHarness; h.reply(0, { ...h.response(h.state.pending[0].query), groups: [] }) })
      assert.equal(await page.eval(() => window.poolFilterHarness.view().groups.length), 2)
      assert.equal((await snapshot()).open, true)
      await fresh(); await run(() => { const v = window.poolFilterHarness.view(); v.changePage(2); v.selected = [1] })
      await run(() => { const input = document.querySelector('[data-pool-filters] input[type="search"]'); input.value = '  pool-host-0002  '; input.dispatchEvent(new Event('input', { bubbles: true })) })
      await click('[data-pool-filters] button[type="submit"]')
      assert.deepEqual(await lastRead(), { page: 1, search: 'pool-host-0002' })
      assert.deepEqual(await page.eval(() => [...window.poolFilterHarness.view().selected]), [])
      await run(() => { const el = document.querySelector('[data-pool-filters] select'); el.value = 'assigned'; el.dispatchEvent(new Event('change', { bubbles: true })) })
      assert.deepEqual(await lastRead(), { page: 1, search: 'pool-host-0002', stock: 'assigned' })
      pass('original request-sequence, trimmed host search, stock, page reset and selected-host clearing remain intact')
      await fresh(); await click('[data-host-hardening]')
      await waitFor(() => document.querySelector('dialog.hardening-details')?.open, 'existing hardening detail opens')
      assert.equal(await page.eval(() => window.poolFilterHarness.state.hardeningReads.at(-1)), 1)
      await key('Escape', 'Escape', 27)
      assert.equal(await page.eval(() => document.querySelector('dialog.hardening-details')), null)
      await run(() => document.querySelector('[data-host-hardening]').focus())
      assert.ok(await page.eval(() => document.activeElement.matches('[data-host-hardening]')))
      await key('Enter', 'Enter', 13)
      await waitFor(() => document.querySelector('dialog.hardening-details')?.open, 'keyboard opens existing hardening detail')
      await key('Escape', 'Escape', 27)
      pass('compact hardening row keeps mouse/keyboard detail entry with read-only status and normal close')
    }

    const measurements = []
    for (const locale of ['zh-CN', 'zh-TW', 'en']) for (const width of [1440, 768, 640, 390]) for (const theme of ['light', 'dark']) {
      await page.setViewport({ width, height: 900 }); await fresh()
      await run(({ locale, theme }) => { const h = window.poolFilterHarness; h.setLocale(locale); h.theme.setTheme(theme) }, { locale, theme })
      await sleep(180); await page.eval(() => document.fonts.ready.then(() => true))
      const closed = await page.eval(() => {
        const f = document.querySelector('[data-pool-filters]'), r = f.getBoundingClientRect()
        return { docWidth: document.documentElement.scrollWidth, formWidth: f.scrollWidth, formClientWidth: f.clientWidth,
          formHeight: r.height, triggerHeight: document.querySelector('[data-pool-region-trigger]').getBoundingClientRect().height }
      })
      assert.ok(closed.docWidth <= width + 1 && closed.formWidth <= closed.formClientWidth + 1, JSON.stringify({ locale, width, theme, closed }))
      assert.ok(closed.formHeight <= (width >= 1024 ? 44 : 98))
      if (width === 390) assert.ok(closed.triggerHeight >= 44)
      const status = await page.eval(() => {
        const column = document.querySelector('[data-host-stock-status]')
        const rows = [...column.children].map(el => el.getBoundingClientRect()).filter(r => r.height > 0)
        return { gaps: rows.slice(1).map((r, index) => r.top - rows[index].bottom),
          hardeningHeight: column.querySelector('[data-host-hardening]').getBoundingClientRect().height,
          textLineHeights: [...column.querySelectorAll(':scope > p')].map(el => getComputedStyle(el).lineHeight) }
      })
      assert.ok(status.gaps.every(gap => Math.abs(gap - 4) < 0.5), JSON.stringify(status))
      assert.ok(status.textLineHeights.every(height => height === '20px'))
      if (width === 1440) assert.ok(status.hardeningHeight <= (locale === 'en' ? 40 : 24), JSON.stringify(status))
      else assert.ok(status.hardeningHeight >= 44)
      if (locale === 'zh-CN' && width === 1440) await picture(`closed-${theme}-${width}`)
      await open()
      const menu = await page.eval(() => {
        const el = document.querySelector('[data-pool-region-popup]'), list = document.querySelector('[data-pool-region-list]'), r = el.getBoundingClientRect()
        const focus = getComputedStyle(document.querySelector('input[role="combobox"]'))
        return { left: r.left, top: r.top, right: r.right, bottom: r.bottom, listHeight: list.clientHeight,
          optionWidth: list.scrollWidth, listWidth: list.clientWidth, focus: document.activeElement?.getAttribute('role'),
          focusShadow: focus.boxShadow, focusOutlineWidth: focus.outlineWidth, focusOutlineStyle: focus.outlineStyle }
      })
      assert.ok(menu.left >= 7 && menu.right <= width - 7 && menu.top >= 7 && menu.bottom <= 893 && menu.listHeight <= 288, JSON.stringify(menu))
      assert.ok(menu.optionWidth <= menu.listWidth + 1 && menu.focus === 'combobox')
      assert.equal(menu.focusShadow, 'none'); assert.equal(menu.focusOutlineWidth, '2px'); assert.equal(menu.focusOutlineStyle, 'solid')
      measurements.push({ locale, width, theme, closed, menu, status })
      if (locale === 'zh-CN' || locale === 'en' && width === 390) await picture(`${locale}-${theme}-${width}`)
      await search('Tokyo'); assert.equal((await ids()).length, 2); await key('Escape', 'Escape', 27)
      await hostActions(); await key('Escape', 'Escape', 27)
    }
    await page.setViewport({ width: 390, height: 360 }); await fresh(); await open()
    await search('Tokyo')
    const short = await page.eval(() => {
      const r = document.querySelector('[data-pool-region-popup]').getBoundingClientRect(), t = document.querySelector('[data-pool-region-trigger]').getBoundingClientRect()
      return { top: r.top, bottom: r.bottom, triggerTop: t.top, triggerBottom: t.bottom }
    })
    assert.ok(short.top >= 7 && short.bottom <= 353, JSON.stringify(short))
    if (short.bottom < short.triggerTop) assert.ok(Math.abs(short.bottom - short.triggerTop + 6) < 1, 'short upwards menu stays anchored after search')
    writeFileSync(resolve(output, 'measurements.json'), JSON.stringify({ measurements, short }, null, 2))
    pass('24 locale/width/theme layouts including sidebar and 640px boundary, 44px phone trigger, bounded scrolling and short-viewport anchoring')
  }
  await readonly()
  assert.deepEqual(network.filter(item => !item.url.startsWith('http://127.0.0.1:19785/') && !item.url.startsWith('ws://127.0.0.1:19785/') && !item.url.startsWith('data:image/svg+xml,')), [])
  assert.deepEqual(network.filter(item => !['GET', 'HEAD'].includes(item.method)), [])
  assert.deepEqual(page.consoleErrors, [])
  pass('only local fixture reads, zero host/config writes, zero new unavailable hosts and zero browser exceptions')
  const report = { results, pictures, output }
  writeFileSync(resolve(output, 'result.json'), JSON.stringify(report, null, 2))
  writeFileSync(resolve(baseOutput, beforeFix ? 'before.json' : 'latest.json'), JSON.stringify(report, null, 2))
  console.log('Evidence: ' + output)
} catch (error) {
  writeFileSync(resolve(output, 'failure.txt'), error.stack || String(error))
  if (page) await page.screenshot({ path: resolve(output, 'failure.png'), format: 'png' }).catch(() => {})
  throw error
} finally { if (browser) await browser.close(); await server.close() }
