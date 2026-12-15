import assert from 'node:assert/strict'
import { createRequire } from 'node:module'
import { mkdirSync, writeFileSync, readFileSync, statSync } from 'node:fs'
import { createServer as createHttpServer } from 'node:http'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { resolve, extname, sep } from 'node:path'
import { Browser, sleep } from '../.agents/skills/design-taste-frontend/scripts/lib/cdp.mjs'

const root = fileURLToPath(new URL('..', import.meta.url)).replaceAll('\\', '/')
const require = createRequire(new URL('../client/package.json', import.meta.url))
const { createServer } = await import(pathToFileURL(require.resolve('vite')).href)
const { default: vue } = await import(pathToFileURL(require.resolve('@vitejs/plugin-vue')).href)
const tailwind = require('tailwindcss/loadConfig')(root + '/client/tailwind.config.js')
tailwind.content = [root + '/client/src/**/*.{vue,ts,js}', root + '/scripts/fixtures/verification-hardening/*.js']
const output = resolve(root, 'logs/auth-mail-recharge-hardening/browser-' + process.pid)
mkdirSync(output, { recursive: true }); process.env.TASTE_SKILL_TMP = output
const server = await createServer({ configFile: false, root: root + '/scripts/fixtures/verification-hardening', cacheDir: resolve(output, 'vite-cache'),
  publicDir: root + '/client/public', plugins: [vue()], resolve: {
    alias: [{ find: /^@\/api(?:\/admin)?$/, replacement: root + '/scripts/fixtures/verification-hardening/api.js' }, { find: '@', replacement: root + '/client/src' },
      ...['vue', 'pinia', 'vue-router', 'vue-i18n'].map(name => ({ find: name, replacement: require.resolve(name === 'vue' ? 'vue/dist/vue.esm-bundler.js' : name) }))],
    dedupe: ['vue', 'pinia', 'vue-router', 'vue-i18n'] },
  css: { postcss: { plugins: [require('tailwindcss')(tailwind), require('autoprefixer')()] } },
  server: { host: '127.0.0.1', port: 0, fs: { allow: [root] } },
})
let browser, page, production
const run = async (fn, arg) => { const result = await page.eval(fn, arg); await sleep(30); return result }
const check = async (fn, message) => { for (let attempt = 0; attempt < 300; attempt++) { if (await page.eval(fn)) return; await sleep(50) } assert.fail(message) }
const fresh = async forgot => {
  await page.goto(server.resolvedUrls.local[0] + (forgot ? '?forgot' : ''), { settleMs: 150 })
  await check(() => !!window.verificationHarness?.view() && !window.verificationHarness.view().configLoading, 'actual verification view is ready')
}
const settle = async (kind, data, failed = false) => run(({ kind, data, failed }) => {
  const pending = window.verificationHarness.pending.findLast(item => item.kind === kind)
  if (!pending) throw Error('Expected pending verification call')
  failed ? pending.reject(data) : pending.resolve(data)
}, { kind, data, failed })
try {
  await server.listen(); browser = await Browser.launch(); page = await browser.newPage({ reducedMotion: true })
  await fresh(false)
  await run(() => { const view = window.verificationHarness.view(); view.form.email = 'alpha@example.test'; view.handleSendCodeClick() })
  assert.equal(await page.eval(() => window.verificationHarness.view().showEmailConfirmModal), true)
  await run(() => {
    const buttons = [...document.querySelectorAll('button')]
    const confirm = buttons.find(button => button.textContent.trim() === '确认发送')
    if (!confirm) throw Error('Email confirmation action missing')
    confirm.click(); window.verificationHarness.view().confirmSendCode()
  })
  assert.equal(await page.eval(() => window.verificationHarness.pending.length), 1, 'real confirmation and duplicate submission issue one request')
  await settle('register-code', { message: 'Verification request accepted', expiresAt: new Date(Date.now() + 600000).toISOString(), retryAfterSeconds: 120 })
  assert.ok(await page.eval(() => window.verificationHarness.view().codeCountdown >= 119))
  assert.ok(await page.eval(() => document.body.textContent.includes('验证请求已受理')))
  await run(() => { const view = window.verificationHarness.view(); view.handleSendCodeClick(); void view.sendVerificationCode() })
  assert.equal(await page.eval(() => window.verificationHarness.pending.length), 1)
  await run(() => { window.verificationHarness.view().form.email = 'beta@example.test' })
  assert.equal(await page.eval(() => window.verificationHarness.view().codeCountdown), 0)
  assert.equal(await page.eval(() => window.verificationHarness.view().codeSent), false)
  await run(() => { void window.verificationHarness.view().sendVerificationCode() })
  await settle('register-code', { code: 'TOO_MANY_VERIFICATION_REQUESTS', httpStatus: 429, retryAfterSeconds: 3599 }, true)
  assert.ok(await page.eval(() => window.verificationHarness.view().codeCountdown >= 3598))
  await run(() => { window.verificationHarness.view().form.email = 'alpha@example.test' })
  assert.ok(await page.eval(() => window.verificationHarness.view().codeCountdown >= 118))
  await run(() => { window.verificationHarness.advance(121) })
  assert.equal(await page.eval(() => window.verificationHarness.view().codeCountdown), 0)
  await run(() => { void window.verificationHarness.view().sendVerificationCode(); window.verificationHarness.view().form.email = 'gamma@example.test' })
  await settle('register-code', { retryAfterSeconds: 60 })
  assert.equal(await page.eval(() => window.verificationHarness.view().codeCountdown), 0, 'late response does not cool down a different current email')
  assert.equal(await page.eval(() => window.verificationHarness.view().codeSent), false)
  await run(() => { window.verificationHarness.view().form.email = 'alpha@example.test'; window.verificationHarness.advance(61) })
  assert.equal(await page.eval(() => window.verificationHarness.view().codeCountdown), 0, 'background-resume deadline is based on real elapsed time')
  await run(() => { void window.verificationHarness.view().sendVerificationCode() })
  await run(async () => { await window.verificationHarness.router.push('/login') })
  const intervals = await page.eval(() => window.verificationHarness.intervalCount())
  await settle('register-code', { retryAfterSeconds: 60 })
  assert.equal(await page.eval(() => window.verificationHarness.intervalCount()), intervals, 'unmounted request cannot restart its countdown timer')
  console.log('PASS real registration confirmation, duplicate/cooldown gate, server wait, email switching, stale response, tab resume and unmount cleanup')

  await fresh(true)
  await run(() => { const view = window.verificationHarness.view(); view.email = 'reset@example.test'; void view.sendVerificationCode(); void view.sendVerificationCode() })
  assert.equal(await page.eval(() => window.verificationHarness.pending.length), 1)
  await settle('reset-code', { retryAfterSeconds: 60 })
  assert.equal(await page.eval(() => window.verificationHarness.view().step), 'verify')
  assert.ok(await page.eval(() => [...document.querySelectorAll('button')].some(button => button.textContent.includes('s') && button.disabled)))
  await run(() => { const view = window.verificationHarness.view(); view.code = '123456'; view.password = 'FixtureAa9!'; view.confirmPassword = 'FixtureAa9!'; window.verificationHarness.advance(61) })
  await run(() => {
    const resend = [...document.querySelectorAll('button')].find(button => button.textContent.trim() === '重新发送')
    if (!resend) throw Error('Resend missing from verification step')
    resend.focus(); resend.click(); void window.verificationHarness.view().sendVerificationCode()
  })
  assert.equal(await page.eval(() => window.verificationHarness.pending.length), 2)
  await settle('reset-code', { code: 'VERIFICATION_SERVICE_BUSY', httpStatus: 503 }, true)
  assert.equal(await page.eval(() => window.verificationHarness.view().code), '123456')
  assert.equal(await page.eval(() => window.verificationHarness.view().password), 'FixtureAa9!')
  assert.ok(await page.eval(() => document.querySelector('[role="alert"]')?.textContent.includes('验证服务繁忙')))
  await run(() => { void window.verificationHarness.view().sendVerificationCode() })
  await settle('reset-code', { code: 'TOO_MANY_VERIFICATION_REQUESTS', httpStatus: 429, retryAfterSeconds: 120 }, true)
  assert.ok(await page.eval(() => window.verificationHarness.view().codeCountdown >= 119))
  await run(() => { window.verificationHarness.advance(121); void window.verificationHarness.view().sendVerificationCode(); window.verificationHarness.view().backToEmail() })
  await settle('reset-code', { retryAfterSeconds: 60 })
  assert.equal(await page.eval(() => window.verificationHarness.view().step), 'email', 'late resend cannot reopen a step the user left')
  console.log('PASS actual reset-step resend, duplicate gate, inline failure/retry, preserved fields, server 429 wait and back navigation isolation')

  let layouts = 0
  for (const forgot of [false, true]) for (const width of [390, 768, 1440]) for (const locale of ['zh-CN', 'zh-TW', 'en']) for (const theme of ['light', 'dark']) {
    await page.setViewport({ width, height: width === 390 ? 844 : 900, mobile: width === 390 })
    await fresh(forgot)
    await run(({ forgot, locale, theme }) => {
      const harness = window.verificationHarness, view = harness.view()
      harness.setLocale(locale); harness.theme.setTheme(theme)
      if (forgot) { view.email = 'display@example.test'; view.step = 'verify' }
      else view.form.email = 'display@example.test'
    }, { forgot, locale, theme })
    const geometry = await page.eval(() => ({ width: innerWidth, scroll: document.documentElement.scrollWidth,
      missing: /auth\.(?:resendCode|verificationRequested)|VERIFICATION_SERVICE_BUSY/.test(document.body.textContent),
      controls: [...document.querySelectorAll('button, input')].filter(element => element.offsetWidth && element.offsetHeight).map(element => {
        const rect = element.getBoundingClientRect(); return { left: rect.left, right: rect.right, width: rect.width, height: rect.height }
      }) }))
    assert.ok(geometry.scroll <= geometry.width + 1, 'no horizontal overflow in ' + [forgot, width, locale, theme].join('/'))
    assert.equal(geometry.missing, false)
    assert.ok(geometry.controls.every(control => control.left >= -1 && control.right <= geometry.width + 1 && control.width > 0))
    await page.screenshot({ path: resolve(output, `${forgot ? 'reset' : 'register'}-${width}-${locale}-${theme}.png`), format: 'png', fullPage: true })
    layouts++
  }
  console.log('PASS 36 actual Vue layouts across register/reset, three languages/widths and both themes; screenshots retained locally')

  const directory = resolve(root, 'client/dist/user')
  const mime = { '.js': 'text/javascript', '.css': 'text/css', '.html': 'text/html', '.svg': 'image/svg+xml', '.webp': 'image/webp', '.woff2': 'font/woff2' }
  const policies = [...readFileSync(resolve(root, 'deploy/nginx-split-intranet.conf.example'), 'utf8').matchAll(/add_header Content-Security-Policy "([^"\n]+)" always;/g)]
  assert.equal(policies.length, 2)
  let requests = 0
  production = createHttpServer(async (request, response) => {
    response.setHeader('Content-Security-Policy', policies[0][1]); response.setHeader('Cache-Control', 'no-store')
    const path = new URL(request.url, 'http://fixture.invalid').pathname
    if (path === '/api/auth/send-verification-code' || path === '/api/auth/forgot-password/send-code') {
      request.resume(); requests++
      response.setHeader('Content-Type', 'application/json')
      response.end(JSON.stringify({ message: 'Verification request accepted', expiresAt: new Date(Date.now() + 600000).toISOString(), retryAfterSeconds: 90 }))
      return
    }
    if (path.startsWith('/api/')) {
      response.setHeader('Content-Type', 'application/json')
      response.end(JSON.stringify(path.endsWith('/public') || path.includes('/config') ? { brandName: 'Incudal', registrationEnabled: true,
        requireInviteCode: false, turnstileEnabled: false, emailVerificationEnabled: true } : { providers: [], data: [], success: true }))
      return
    }
    try {
      const candidate = resolve(directory, '.' + decodeURIComponent(path))
      assert.ok(candidate === directory || candidate.startsWith(directory + sep))
      let file = candidate
      try { if (!statSync(file).isFile()) file = resolve(directory, 'index.html') }
      catch { file = resolve(directory, 'index.html') }
      response.setHeader('Content-Type', mime[extname(file)] || 'application/octet-stream'); response.end(readFileSync(file))
    } catch { response.writeHead(404); response.end() }
  })
  await new Promise(done => production.listen(0, '127.0.0.1', done))
  page = await browser.newPage({ reducedMotion: true })
  await page.send('Page.addScriptToEvaluateOnNewDocument', { source: `const q=new URL(location.href).searchParams;localStorage.setItem('locale',q.get('guardLocale'));localStorage.setItem('theme',q.get('guardTheme'));localStorage.removeItem('token');window.cspViolations=[];document.addEventListener('securitypolicyviolation',event=>window.cspViolations.push(event.effectiveDirective));` })
  let productionLayouts = 0
  for (const forgot of [false, true]) for (const width of [390, 1440]) for (const locale of ['zh-CN', 'zh-TW', 'en']) for (const theme of ['light', 'dark']) {
    await page.setViewport({ width, height: width === 390 ? 844 : 900, mobile: width === 390 })
    await page.goto(`http://127.0.0.1:${production.address().port}/${forgot ? 'forgot-password' : 'register'}?guardLocale=${locale}&guardTheme=${theme}`, { settleMs: 300 })
    await check(() => !!document.querySelector('form input[type="email"]'), 'shipped registration/reset view is ready')
    const before = requests
    await run(forgot => {
      const email = document.querySelector('form input[type="email"]')
      email.value = 'display@example.test'; email.dispatchEvent(new Event('input', { bubbles: true }))
      if (forgot) document.querySelector('form').requestSubmit()
    }, forgot)
    if (!forgot) {
      await run(() => {
        const send = document.querySelector('form .nimbus-field button')
        if (!send) throw Error('Shipped send-code action missing')
        send.click()
      })
      await check(() => !!document.querySelector('.modal-content .modal-footer .btn-primary'), 'shipped confirmation is ready')
      await run(() => { document.querySelector('.modal-content .modal-footer .btn-primary').click() })
    }
    await check(() => [...document.querySelectorAll('form button')].some(button => /^\d+s$/.test(button.textContent.trim())), 'shipped API receipt drives actual cooldown')
    assert.equal(requests, before + 1)
    if (!forgot) await run(() => { document.querySelector('form input[type="checkbox"]').click() })
    const paint = await page.eval(() => {
      const button = document.querySelector('form .nimbus-submit'), style = getComputedStyle(button)
      const input = [...document.querySelectorAll('form input')].find(input => !input.disabled), inputStyle = getComputedStyle(input)
      return { foreground: style.color, background: style.backgroundColor, inputForeground: inputStyle.color,
        width: innerWidth, scroll: document.documentElement.scrollWidth, violations: window.cspViolations.filter(value => /script|style/.test(value)),
        missing: /auth\.(?:resendCode|verificationRequested)/.test(document.body.textContent) }
    })
    const neutral = color => { const values = color.match(/[\d.]+/g).slice(0, 3).map(Number); return Math.max(...values) - Math.min(...values) <= 3 }
    writeFileSync(resolve(output, 'production-paint.json'), JSON.stringify({ forgot, width, locale, theme, paint }, null, 2))
    assert.ok(neutral(paint.foreground) && neutral(paint.background) && neutral(paint.inputForeground), 'shipped controls retain monochrome tokens')
    assert.ok(paint.scroll <= paint.width + 1); assert.deepEqual(paint.violations, []); assert.equal(paint.missing, false)
    await page.screenshot({ path: resolve(output, `production-${forgot ? 'reset' : 'register'}-${width}-${locale}-${theme}.png`), format: 'png', fullPage: true })
    productionLayouts++
  }
  writeFileSync(resolve(output, 'result.json'), JSON.stringify({ layouts, productionLayouts, controls: 'passed', credentials: 'isolated fixture only' }, null, 2))
  console.log('PASS 24 production-bundle register/reset layouts, actual API-wrapper cooldown and shipped CSP, language and monochrome controls')
} catch (error) {
  if (page) await page.screenshot({ path: resolve(output, 'failure.png'), format: 'png', fullPage: true }).catch(() => {})
  if (page) writeFileSync(resolve(output, 'failure.txt'), JSON.stringify(await page.eval(() => ({ title: document.title,
    path: location.pathname, scripts: [...document.scripts].map(script => new URL(script.src || location.href).pathname),
    body: document.body.textContent.slice(0, 1000) })).catch(() => ({ state: 'unavailable' })), null, 2))
  throw error
} finally { if (browser) await browser.close(); await server.close(); if (production) await new Promise(done => production.close(done)) }
