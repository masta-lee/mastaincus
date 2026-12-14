import assert from 'node:assert/strict'
import { createRequire } from 'node:module'
import { mkdirSync } from 'node:fs'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { resolve } from 'node:path'
import { Browser, sleep } from '../.agents/skills/design-taste-frontend/scripts/lib/cdp.mjs'
import { options } from './fixtures/host-replacement/data.js'

const root = fileURLToPath(new URL('..', import.meta.url)).replaceAll('\\', '/')
const require = createRequire(new URL('../client/package.json', import.meta.url))
const { createServer } = await import(pathToFileURL(require.resolve('vite')).href)
const { default: vue } = await import(pathToFileURL(require.resolve('@vitejs/plugin-vue')).href)
const beforeFix = process.argv.includes('--before-fix')
const output = resolve(root, 'logs/replace-host-region-selection/browser' + (beforeFix ? '-before' : ''))
mkdirSync(output, { recursive: true }); process.env.TASTE_SKILL_TMP = output
const fixtureRoot = root + '/scripts/fixtures/host-replacement'
const tailwind = require('tailwindcss/loadConfig')(root + '/client/tailwind.config.js')
tailwind.content = [root + '/client/src/**/*.{vue,js,ts}', fixtureRoot + '/*.js']
const server = await createServer({ configFile: false, cacheDir: resolve(output, 'vite-cache'), root: fixtureRoot,
  plugins: [vue()], resolve: { alias: [
    ...(beforeFix ? [{ find: /^@\/components\/host\/HostReplacementModal\.vue$/, replacement: root + '/logs/replace-host-region-selection/HostReplacementModal-before.vue' }] : []),
    { find: /^@\/api\/admin$/, replacement: fixtureRoot + '/api.js' },
    { find: '@fontsource-variable/inter', replacement: require.resolve('@fontsource-variable/inter') },
    { find: '@', replacement: root + '/client/src' },
    ...['vue', 'pinia', 'vue-i18n'].map(name => ({ find: name, replacement: require.resolve(name === 'vue' ? 'vue/dist/vue.esm-bundler.js' : name) }))
  ], dedupe: ['vue', 'pinia', 'vue-i18n'] },
  css: { postcss: { plugins: [require('tailwindcss')(tailwind), require('autoprefixer')()] } },
  server: { host: '127.0.0.1', port: 19782, strictPort: true, fs: { allow: [root] } }
})
const hosts = options.hosts
assert.equal(hosts.length, 1000)
let browser
try {
  await server.listen()
  if (process.argv.includes('--inspect-only')) { console.log('Local replacement fixture http://127.0.0.1:19782/'); await new Promise(() => {}) }
  browser = await Browser.launch(); const page = await browser.newPage({ reducedMotion: true })
  const waitFor = async (fn, label = 'browser condition', milliseconds = 10000) => {
    const until = Date.now() + milliseconds
    while (!await page.eval(fn)) { assert.ok(Date.now() < until, label + ': ' + await page.eval(() => document.body.innerText)); await sleep(50) }
  }
  const run = async (fn, arg) => { await page.eval(fn, arg); await sleep(50) }
  const last = kind => page.eval(kind => window.hostReplacementHarness.pending.findLastIndex(item => item.kind === kind), kind)
  const respond = (index, result = options) => run(({ index, result }) => window.hostReplacementHarness.respond(index, result), { index, result })
  const refresh = async () => { await run(() => window.hostReplacementHarness.refresh()); return last('options') }
  const choose = (index, value) => run(({ index, value }) => {
    const select = document.querySelectorAll('dialog select')[index]
    select.selectedIndex = [...select.options].findIndex(option => (option._value ?? option.value) === value)
    if (value === null) select.selectedIndex = [...select.options].findIndex(option => Object.hasOwn(option, '_value') && option._value === null)
    select.dispatchEvent(new Event('change', { bubbles: true }))
  }, { index, value })
  const click = async selector => {
    const box = await page.eval(selector => { const element = document.querySelector(selector); element.scrollIntoView({ block: 'center' }); const r = element.getBoundingClientRect(); return { x: r.x + r.width / 2, y: r.y + r.height / 2 } }, selector)
    await page.send('Input.dispatchMouseEvent', { type: 'mousePressed', button: 'left', clickCount: 1, ...box })
    await page.send('Input.dispatchMouseEvent', { type: 'mouseReleased', button: 'left', clickCount: 1, ...box })
    await sleep(100)
  }
  const key = async (key, code, windowsVirtualKeyCode) => {
    await page.send('Input.dispatchKeyEvent', { type: 'keyDown', key, code, windowsVirtualKeyCode })
    await page.send('Input.dispatchKeyEvent', { type: 'keyUp', key, code, windowsVirtualKeyCode })
    await sleep(60)
  }
  const fresh = async (allRegions = true) => {
    await page.goto('http://127.0.0.1:19782/', { settleMs: 200 })
    await waitFor(() => window.hostReplacementHarness?.pending.length === 1, 'initial replacement read')
    if (!allRegions) {
      await run(() => { window.hostReplacementHarness.state.visible = false }); await run(() => { window.hostReplacementHarness.state.allRegions = false; window.hostReplacementHarness.state.visible = true })
    }
    return last('options')
  }
  let initial = await fresh(); await respond(initial)
  if (beforeFix) {
    await choose(0, true); await respond(await last('options'))
  } else {
    assert.equal(await page.eval(() => window.hostReplacementHarness.pending[0].data.allRegions), true, 'administrator reads all eligible regions once')
    assert.equal(await page.eval(() => document.querySelectorAll('dialog select')[1].options.length), 1, 'hosts stay hidden until a concrete region is chosen')
    assert.equal(await page.eval(() => document.querySelectorAll('dialog select')[0].options.length), 5, 'Tokyo, Osaka, Sydney and ungrouped remain separate')
    await choose(0, 101)
    assert.equal(await page.eval(() => document.querySelectorAll('dialog select')[1].options.length), 601)
  }
  const hostSelector = 'dialog label:nth-of-type(2) select'
  await choose(1, 500); await click(hostSelector)
  assert.equal(await page.eval(() => document.querySelectorAll('dialog select')[1].matches(':open')), true, 'real native host popup opens')
  const requestCount = await page.eval(() => window.hostReplacementHarness.pending.length)
  const pollDeadline = Date.now() + 10000
  while (await page.eval(() => window.hostReplacementHarness.pending.length) === requestCount) {
    assert.ok(Date.now() < pollDeadline, 'the real four-second poll must start'); await sleep(100)
  }
  await page.screenshot({ path: resolve(output, 'native-popup-during-poll.png'), format: 'png' })
  assert.equal(await page.eval(() => document.querySelectorAll('dialog select')[1].disabled), false, 'polling must not disable a native host dropdown')
  assert.equal(await page.eval(() => document.querySelectorAll('dialog select')[1].matches(':open')), true, 'pending polling does not close the native popup')
  const polled = await last('options')
  const changed = { ...options, hosts: hosts.filter(host => host.id !== 600) }
  await respond(polled, changed)
  assert.equal(await page.eval(() => document.querySelectorAll('dialog select')[1].matches(':open')), true, 'a stock update leaves the native popup open')
  assert.equal(await page.eval(() => document.querySelectorAll('dialog select')[1].options.length), 601, 'focused options defer stock changes')
  assert.equal(await page.eval(() => document.querySelectorAll('dialog select')[1].value), '500', 'valid selection survives pending and completed polling')
  // CDP wheel events target the page widget, not the native popup widget.
  // Native wheel input is verified separately through the operating system.
  await key('PageDown', 'PageDown', 34)
  await page.screenshot({ path: resolve(output, 'native-popup-after-keyboard-scroll.png'), format: 'png' })
  assert.equal(await page.eval(() => document.querySelectorAll('dialog select')[1].matches(':open')), true, 'keyboard scrolling keeps the popup open')
  await key('Enter', 'Enter', 13)
  assert.equal(await page.eval(() => !!document.querySelector('dialog[open]')), true, 'accepting a native option keeps the replacement dialog open')
  assert.equal(await page.eval(() => { const selected = document.querySelectorAll('dialog select')[1].value; return Number(selected) >= 1 && Number(selected) <= 599 }), true, 'scrolling accepts only a current host in the chosen region')
  await run(() => document.querySelectorAll('dialog select')[1].blur())
  assert.equal(await page.eval(() => document.querySelectorAll('dialog select')[1].options.length), 600, 'leaving the dropdown applies the current stock')
  if (beforeFix) assert.fail('old source unexpectedly passed the four-second regression')
  console.log('PASS actual native popup: 600 hosts, four-second polling, deferred option changes and keyboard scrolling')

  await choose(0, 102)
  assert.equal(await page.eval(() => document.querySelectorAll('dialog select')[1].value), '', 'changing region clears the old host')
  assert.equal(await page.eval(() => document.querySelectorAll('dialog select')[1].options.length), 301)
  await run(() => document.querySelectorAll('dialog select')[1].focus()); await key('ArrowDown', 'ArrowDown', 40)
  assert.equal(await page.eval(() => document.querySelectorAll('dialog select')[1].value), '601', 'keyboard chooses a host only in Osaka')
  let pending = await refresh(); await respond(pending, changed)
  assert.equal(await page.eval(() => document.querySelectorAll('dialog select')[1].value), '601', 'keyboard selection survives refresh')
  await choose(0, null)
  assert.equal(await page.eval(() => document.querySelectorAll('dialog select')[1].options.length), 2, 'ungrouped hosts remain accessible without mixing regions')
  assert.equal(await page.eval(() => document.querySelectorAll('dialog select')[0].checkValidity()), true)

  await choose(0, 101); await choose(1, 500)
  await run(() => { document.querySelectorAll('dialog select')[1].blur(); document.querySelector('dialog input[type=checkbox]').click() })
  assert.equal(await page.eval(() => document.querySelector('.modal-footer .btn-primary').disabled), false)
  await run(() => document.querySelectorAll('dialog select')[1].focus())
  pending = await refresh(); await respond(pending, { ...options, hosts: hosts.filter(host => host.id !== 500) })
  assert.equal(await page.eval(() => document.querySelectorAll('dialog select')[1].value), '500', 'focused obsolete host does not close its popup')
  assert.equal(await page.eval(() => document.querySelector('.modal-footer .btn-primary').disabled), true, 'latest unavailable host cannot be submitted')
  await run(() => document.querySelectorAll('dialog select')[1].blur())
  assert.equal(await page.eval(() => document.querySelectorAll('dialog select')[1].value), '')
  pending = await refresh(); await respond(pending, { ...options, hosts: hosts.filter(host => host.regionGroupId !== 101) })
  assert.equal(await page.eval(() => document.querySelectorAll('dialog select')[0].value), '101', 'empty chosen region retains its identity')
  assert.equal(await page.eval(() => document.querySelectorAll('dialog select')[1].options.length), 1)
  assert.ok(await page.eval(() => document.body.innerText.includes('当前没有匹配的备用机器')))

  pending = await refresh(); await respond(pending)
  await choose(1, 1)
  pending = await refresh(); await run(index => window.hostReplacementHarness.fail(index), pending)
  assert.equal(await page.eval(() => document.querySelectorAll('dialog select')[1].value), '1', 'transport failure preserves valid choices')
  assert.equal(await page.eval(() => document.querySelectorAll('dialog select')[1].disabled), false)
  assert.equal(await page.eval(() => document.querySelector('.modal-footer .btn-primary').disabled), true, 'failed current read requires a successful retry')
  await click('[role=alert] button'); await respond(await last('options'))
  assert.equal(await page.eval(() => document.querySelector('.modal-footer .btn-primary').disabled), false)
  const older = await refresh(), newer = await refresh()
  await respond(newer); await respond(older, { hosts: [], backups: [], task: { id: 99, status: 'COMPLETED', progress: null, error: null } })
  assert.equal(await page.eval(() => document.querySelectorAll('dialog select')[1].value), '1', 'obsolete success cannot clear current candidates')
  assert.equal(await page.eval(() => window.hostReplacementHarness.events.length), 0, 'obsolete completion cannot emit changed')
  const staleFailure = await refresh(), current = await refresh(); await respond(current)
  await run(index => window.hostReplacementHarness.fail(index), staleFailure)
  assert.equal(await page.eval(() => document.querySelector('[role=alert]') === null), true, 'obsolete failure cannot replace a newer result')

  await choose(2, 7)
  pending = await refresh(); await respond(pending, { ...options, backups: [] })
  assert.equal(await page.eval(() => document.querySelector('dialog input[type=checkbox]').checked), false, 'expired backup requires a new explicit rebuild acknowledgement')
  assert.equal(await page.eval(() => document.querySelector('.modal-footer .btn-primary').disabled), true)
  await run(() => document.querySelector('dialog input[type=checkbox]').click())
  await run(() => { for (let i = 0; i < 10; i++) document.querySelector('dialog form').dispatchEvent(new Event('submit', { bubbles: true, cancelable: true })) })
  assert.equal(await page.eval(() => window.hostReplacementHarness.pending.filter(item => item.kind === 'replace').length), 1, 'repeated submission reserves once')
  const replacement = await last('replace')
  assert.deepEqual(await page.eval(index => window.hostReplacementHarness.pending[index].data, replacement), { targetHostId: 1, backupUploadId: null, acknowledgeRebuild: true, allRegions: true })
  await run(() => document.querySelector('dialog').dispatchEvent(new Event('cancel', { cancelable: true })))
  assert.equal(await page.eval(() => window.hostReplacementHarness.state.visible), true, 'saving keeps the dialog open')
  await run(index => window.hostReplacementHarness.fail(index), replacement)
  assert.equal(await page.eval(() => document.querySelectorAll('dialog select')[1].value), '1', 'failed replacement preserves the selected host')

  const completed = { ...options, task: { id: 80, status: 'COMPLETED', progress: null, error: null } }
  pending = await refresh(); await respond(pending, completed)
  pending = await refresh(); await respond(pending, completed)
  assert.equal(await page.eval(() => window.hostReplacementHarness.events.filter(event => event === 'changed').length), 1, 'completed task notifies once across polling')
  assert.equal(await page.eval(() => document.querySelector('[role=alert]') === null), true, 'a completed task supersedes the earlier submission error')
  console.log('PASS region identity/filtering, keyboard, stale candidates/backups, empty stock, transport retry, stale success/failure, duplicate submit and task receipts')

  for (const locale of ['zh-CN', 'zh-TW', 'en']) for (const width of [1440, 768, 390]) for (const dark of [false, true]) {
    await page.setViewport({ width, height: 900, mobile: width === 390 })
    await run(({ locale, dark }) => { window.hostReplacementHarness.setLocale(locale); window.hostReplacementHarness.theme.setTheme(dark ? 'dark' : 'light') }, { locale, dark })
    assert.equal(await page.eval(() => document.documentElement.scrollWidth <= innerWidth && document.querySelector('dialog').scrollWidth <= document.querySelector('dialog').clientWidth), true, 'replacement fits the viewport')
    assert.equal(await page.eval(() => document.body.innerText.includes('dedicated.replacement.')), false, 'replacement labels are translated')
    await page.screenshot({ path: resolve(output, `${locale}-${width}-${dark ? 'dark' : 'light'}.png`), format: 'png' })
  }
  pending = await refresh(); const eventsBeforeUnmount = await page.eval(() => window.hostReplacementHarness.events.length)
  await run(() => { window.hostReplacementHarness.state.visible = false }); await respond(pending, { ...completed, task: { ...completed.task, id: 81 } })
  assert.equal(await page.eval(() => window.hostReplacementHarness.events.length), eventsBeforeUnmount, 'unmounted request cannot notify or restart polling')
  initial = await fresh(false); await respond(initial, { ...options, hosts: hosts.filter(host => host.regionGroupId === 101) })
  assert.equal(await page.eval(() => document.querySelectorAll('dialog select').length), 2)
  assert.equal(await page.eval(() => window.hostReplacementHarness.pending.at(-1).data.allRegions), false, 'restricted caller retains same-region API policy')
  console.log('PASS 18 locale/theme/viewport combinations, unmount protection and original same-region caller. Actual local Vue/Chrome with 1000 synthetic candidates and deferred API; no account/backend or customer operation.')
} finally { if (browser) await browser.close(); await server.close() }
