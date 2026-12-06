import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { createRequire } from 'node:module'
import { resolve } from 'node:path'
import { runInNewContext } from 'node:vm'
import { en, zhCN, zhTW } from '../../client/src/locales/api-credentials.ts'

// Compile the actual SFC in memory and execute it with Vue's real renderer,
// reactivity, i18n and KeepAlive. HTTP is a deferred fixture, not a real backend.
// This is not a browser layout test or a dual-dist build.
const root = resolve(import.meta.dirname, '../..')
const clientRequire = createRequire(resolve(root, 'client/package.json'))
const Vue = clientRequire('vue')
// Explicit .cjs avoids tsx rewriting the package's conditional index.js shim.
const VueI18n = clientRequire('vue-i18n/dist/vue-i18n.cjs')
const { parse, compileScript, compileTemplate } = clientRequire('vue/compiler-sfc')
const { transformSync } = createRequire(clientRequire.resolve('vite/package.json'))('esbuild')
const file = resolve(root, 'client/src/components/profile/ApiCredentialsSection.vue')
const source = readFileSync(file, 'utf8')
const { descriptor } = parse(source, { filename: file })
const script = compileScript(descriptor, { id: 'credential-guard' })
const template = compileTemplate({ source: descriptor.template.content, filename: file, id: 'credential-guard', compilerOptions: { bindingMetadata: script.bindings } })
assert.equal(template.errors.length, 0)
const scriptCode = transformSync(script.content, { loader: 'ts', format: 'cjs' }).code
const templateCode = transformSync(template.code, { format: 'cjs' }).code

type Pending = { method: string; id?: number; sid: string; userId: number; finished: boolean; resolve: (value: any) => void; reject: (error: Error) => void }
type Node = { tag: string; text: string; children: Node[]; parent: Node | null; props: Record<string, any> }
const node = (tag: string, text = ''): Node => ({ tag, text, children: [], parent: null, props: {} })
const renderer = Vue.createRenderer({
  createElement: (tag: string) => node(tag), createText: (text: string) => node('#text', text), createComment: (text: string) => node('#comment', text),
  setText: (target: Node, text: string) => { target.text = text },
  setElementText: (target: Node, text: string) => { target.text = text; target.children = [] },
  parentNode: (target: Node) => target.parent,
  nextSibling: (target: Node) => target.parent?.children[target.parent.children.indexOf(target) + 1] || null,
  patchProp: (target: Node, key: string, _previous: any, next: any) => { target.props[key] = next },
  insert: (target: Node, parent: Node, anchor: Node | null = null) => {
    if (target.parent) target.parent.children.splice(target.parent.children.indexOf(target), 1)
    target.parent = parent
    const position = anchor ? parent.children.indexOf(anchor) : -1
    if (position < 0) parent.children.push(target); else parent.children.splice(position, 0, target)
  },
  remove: (target: Node) => { if (target.parent) target.parent.children.splice(target.parent.children.indexOf(target), 1); target.parent = null }
})
const flush = async () => { await Promise.resolve(); await Vue.nextTick(); await Promise.resolve(); await Vue.nextTick() }
const jwt = (sid: string) => `fixture.${Buffer.from(JSON.stringify({ sid })).toString('base64url')}.fixture`
const timestamp = new Date().toISOString()
function token(id = 11, name = 'fixture-token') {
  return { id, name, tokenPrefix: 'pat_fixture01234', scopes: ['profile:read', 'services:operate'], lastUsedAt: null, revokedAt: null,
    expiresAt: new Date(Date.now() + 3600000).toISOString(), createdAt: timestamp, updatedAt: timestamp }
}
function authorization(id = 31, name = 'fixture-app') {
  return { id, app: { id: 1, name, clientId: 'fixture-client', enabled: true }, scopes: ['profile:read'], active: true,
    lastAuthorizedAt: timestamp, revokedAt: null, createdAt: timestamp, updatedAt: timestamp }
}
const revokedToken = (value = token()) => ({ ...value, revokedAt: timestamp })
const revokedAuthorization = (value = authorization()) => ({ ...value, active: false, revokedAt: timestamp })
const allRevoked = { revoked: true, counts: { apiTokens: 1, oauthGrants: 1, oauthAccessTokens: 1, oauthRefreshTokens: 1, oauthAuthorizationCodes: 1 } }
function finish(request: Pending, value: any, fail = false) {
  assert.ok(request && !request.finished, 'fixture must resolve the intended in-flight request')
  request.finished = true
  if (fail) request.reject(new Error('FIXTURE_REQUEST_FAILED')); else request.resolve(value)
}
async function harness() {
  const auth = Vue.reactive({ user: { id: 1, role: 'user' }, token: jwt('original') })
  const requests: Pending[] = [], intervals = new Set<number>()
  let intervalId = 0, approve: boolean | (() => boolean) = true
  function currentSid() { return JSON.parse(Buffer.from(auth.token.split('.')[1], 'base64url').toString()).sid }
  function request(method: string, id?: number) {
    return new Promise((resolve, reject) => { requests.push({ method, id, sid: currentSid(), userId: auth.user.id, finished: false, resolve, reject }) })
  }
  const api = { apiTokens: { list: () => request('tokens'), revoke: (id: number) => request('revokeToken', id), revokeAllCredentials: () => request('revokeAll') },
    oauthProvider: { listAuthorizations: () => request('authorizations'), revokeAuthorization: (id: number) => request('revokeAuthorization', id) } }
  const messages = Object.fromEntries(Object.entries({ en, 'zh-CN': zhCN, 'zh-TW': zhTW }).map(([locale, apiCredentials]) => [locale, { apiCredentials, common: { refresh: 'Refresh', loading: 'Loading' } }]))
  const i18n = VueI18n.createI18n({ legacy: false, locale: 'en', fallbackLocale: 'en', messages })
  const require = (name: string) => {
    if (name === 'vue') return Vue
    if (name === 'vue-i18n') return VueI18n
    if (name === '@/api') return { __esModule: true, default: api }
    if (name === '@/stores/auth') return { useAuthStore: () => auth }
    throw new Error('UNMODELED_COMPONENT_IMPORT')
  }
  function evaluate(code: string) {
    const module = { exports: {} as any }
    runInNewContext(code, { module, exports: module.exports, require,
      atob: (value: string) => Buffer.from(value, 'base64').toString('binary'),
      setInterval: () => { const id = ++intervalId; intervals.add(id); return id }, clearInterval: (id: number) => intervals.delete(id),
      window: { confirm: () => typeof approve === 'function' ? approve() : approve }, console })
    return module.exports
  }
  const component = evaluate(scriptCode).default
  component.render = evaluate(templateCode).render
  const shown = Vue.ref(true), instance = Vue.ref<any>(null), host = node('root')
  const Wrapper = Vue.defineComponent({ setup: () => () => Vue.h(Vue.KeepAlive, null, { default: () => shown.value ? Vue.h(component, { ref: instance }) : null }) })
  const app = renderer.createApp(Wrapper); app.use(i18n); app.mount(host)
  await flush()
  let cachedView = instance.value.$.setupState
  const view = () => { if (instance.value) cachedView = instance.value.$.setupState; return cachedView }
  const take = (method: string, sid = currentSid()) => requests.findLast(request => request.method === method && request.sid === sid && !request.finished)!
  async function loadCurrent(currentToken = token(), currentAuthorization = authorization()) {
    finish(take('tokens'), { tokens: [currentToken] }); finish(take('authorizations'), { authorizations: [currentAuthorization] }); await flush()
  }
  return { auth, requests, i18n, host, shown, view, take, loadCurrent,
    approval: (value: boolean | (() => boolean)) => { approve = value },
    replaceSession: (sid = 'replacement', id = 1, role = 'user') => { auth.user = { id, role }; auth.token = jwt(sid) },
    close: async (afterUnmount?: () => void) => { app.unmount(); await flush(); afterUnmount?.(); await flush(); for (const pending of requests.filter(request => !request.finished)) finish(pending, null, true); await flush(); assert.equal(intervals.size, 0, 'deactivation/unmount releases the expiry timer') }
  }
}
const text = (target: Node): string => target.text + target.children.filter(child => child.tag !== '#comment').map(text).join(' ')
let scenarios = 0
try {
  const initial = await harness()
  try {
    assert.equal(initial.view().tokensReady, false); assert.equal(initial.view().authorizationsReady, false)
    finish(initial.take('tokens'), { tokens: [{ ...token(), tokenPrefix: 'not-a-token-prefix' }] })
    finish(initial.take('authorizations'), { authorizations: [] })
    await flush()
    assert.ok(initial.view().tokensError); assert.equal(initial.view().tokensReady, false)
    assert.ok(!text(initial.host).includes(en.noTokens), 'read failure must never masquerade as an empty list')
    void initial.view().loadTokens(); finish(initial.take('tokens'), { tokens: [token()] }); await flush()
    assert.equal(initial.view().tokensError, ''); assert.equal(initial.view().tokensReady, true)
    initial.approval(false); await initial.view().revokeToken(initial.view().tokens[0]); assert.equal(initial.requests.filter(request => request.method === 'revokeToken').length, 0)
    initial.approval(true)
    const revoke = initial.view().revokeToken(initial.view().tokens[0]); finish(initial.take('revokeToken'), { apiToken: revokedToken() }); await revoke; await flush()
    assert.ok(initial.view().tokens[0].revokedAt); assert.equal(initial.view().pending, null); assert.equal(initial.view().success, en.tokenRevoked)
    scenarios++
  } finally { await initial.close() }

  const failures = await harness()
  try {
    await failures.loadCurrent()
    const wrong = failures.view().revokeAuthorization(failures.view().authorizations[0])
    finish(failures.take('revokeAuthorization'), { authorization: revokedAuthorization(authorization(99)) }); await wrong
    assert.equal(failures.view().authorizations[0].revokedAt, null); assert.equal(failures.view().success, ''); assert.equal(failures.view().actionError, en.revokeFailed)
    const failed = failures.view().revokeAuthorization(failures.view().authorizations[0]); finish(failures.take('revokeAuthorization'), null, true); await failed
    assert.equal(failures.view().authorizations[0].revokedAt, null)
    const good = failures.view().revokeAuthorization(failures.view().authorizations[0]); finish(failures.take('revokeAuthorization'), { authorization: revokedAuthorization() }); await good
    assert.equal(failures.view().success, en.authorizationRevoked)
    const badAll = failures.view().revokeAll(); finish(failures.take('revokeAll'), { revoked: true, counts: {} }); await badAll
    assert.equal(failures.view().tokens.length, 1, 'malformed all-revoked receipt must not erase current credentials')
    const all = failures.view().revokeAll(); finish(failures.take('revokeAll'), allRevoked); await all; await flush()
    assert.equal(failures.view().success, en.allRevoked); assert.equal(failures.view().tokensReady, false)
    finish(failures.take('tokens'), { tokens: [] }); finish(failures.take('authorizations'), { authorizations: [] }); await flush()
    assert.equal(failures.view().tokensReady, true); assert.equal(failures.view().authorizationsReady, true)
    scenarios++
  } finally { await failures.close() }

  for (const mode of ['tokens', 'authorizations', 'revokeToken', 'revokeAuthorization', 'revokeAll']) for (const error of [false, true]) {
    const h = await harness()
    try {
      let old: Pending, action: Promise<void> | null = null
      if (mode === 'tokens') { old = h.take('tokens'); finish(h.take('authorizations'), { authorizations: [authorization()] }); await flush() }
      else if (mode === 'authorizations') { old = h.take('authorizations'); finish(h.take('tokens'), { tokens: [token()] }); await flush() }
      else {
        await h.loadCurrent()
        action = mode === 'revokeToken' ? h.view().revokeToken(h.view().tokens[0]) : mode === 'revokeAuthorization' ? h.view().revokeAuthorization(h.view().authorizations[0]) : h.view().revokeAll()
        old = h.take(mode)
      }
      h.replaceSession(); await flush()
      const newerToken = token(21, 'replacement-token'), newerGrant = authorization(41, 'replacement-app')
      await h.loadCurrent(newerToken, newerGrant)
      let newerAction: Promise<void> | null = null
      if (action) newerAction = h.view().revokeToken(h.view().tokens[0])
      const response = mode === 'tokens' ? { tokens: [token()] } : mode === 'authorizations' ? { authorizations: [authorization()] }
        : mode === 'revokeToken' ? { apiToken: revokedToken() } : mode === 'revokeAuthorization' ? { authorization: revokedAuthorization() } : allRevoked
      finish(old!, response, error); if (action) await action; await flush()
      assert.equal(h.view().tokens[0].id, 21); assert.equal(h.view().authorizations[0].id, 41)
      assert.equal(h.view().success, ''); assert.equal(h.view().actionError, ''); assert.equal(h.view().tokensError, ''); assert.equal(h.view().authorizationsError, '')
      if (newerAction) {
        assert.equal(h.view().pending, 'pat:21', 'old finally must not release a replacement-session operation')
        finish(h.take('revokeToken'), { apiToken: revokedToken(newerToken) }); await newerAction
        assert.equal(h.view().pending, null)
      }
      scenarios++
    } finally { await h.close() }
  }

  for (const replacement of [{ id: 2, role: 'user' }, { id: 1, role: 'admin' }]) {
    const h = await harness()
    try {
      const old = h.take('tokens')
      h.replaceSession('other-principal', replacement.id, replacement.role); await flush(); await h.loadCurrent(token(21), authorization(41))
      finish(old, { tokens: [token()] }); await flush(); assert.equal(h.view().tokens[0].id, 21)
      scenarios++
    } finally { await h.close() }
  }
  const aba = await harness()
  try {
    const old = aba.take('tokens'); aba.replaceSession('intermediate'); aba.replaceSession('original'); await flush()
    await aba.loadCurrent(token(21), authorization(41)); finish(old, { tokens: [token()] }); await flush()
    assert.equal(aba.view().tokens[0].id, 21, 'same session string returning later cannot restore an old generation')
    scenarios++
  } finally { await aba.close() }

  for (const error of [false, true]) {
    const h = await harness()
    try {
      const old = h.take('tokens'); finish(h.take('authorizations'), { authorizations: [authorization()] }); await flush()
      h.shown.value = false; await flush()
      finish(old, { tokens: [token()] }, error); await flush()
      assert.equal(h.view().tokensReady, false); assert.equal(h.view().tokensError, '')
      h.shown.value = true; await flush(); await h.loadCurrent(token(21), authorization(41))
      assert.equal(h.view().tokens[0].id, 21)
      scenarios++
    } finally { await h.close() }
  }
  const confirmation = await harness()
  try {
    await confirmation.loadCurrent()
    confirmation.approval(() => { confirmation.replaceSession(); return true })
    await confirmation.view().revokeToken(confirmation.view().tokens[0]); await flush()
    assert.equal(confirmation.requests.filter(request => request.method === 'revokeToken').length, 0, 'confirmation bound to a replaced login cannot send a write')
    scenarios++
  } finally { await confirmation.close() }
  for (const error of [false, true]) {
    const unmounted = await harness()
    await unmounted.loadCurrent()
    const unmountedAction = unmounted.view().revokeToken(unmounted.view().tokens[0]), oldWrite = unmounted.take('revokeToken')
    const preservedView = unmounted.view()
    await unmounted.close(() => finish(oldWrite, { apiToken: revokedToken() }, error)); await unmountedAction
    assert.equal(oldWrite.finished, true); assert.equal(preservedView.actionError, ''); assert.equal(preservedView.success, '')
    scenarios++
  }
  for (const mode of ['revokeToken', 'revokeAuthorization']) {
    const independent = await harness()
    try {
      if (mode === 'revokeToken') finish(independent.take('tokens'), { tokens: [token()] })
      else finish(independent.take('authorizations'), { authorizations: [authorization()] })
      await flush()
      const mutation = mode === 'revokeToken' ? independent.view().revokeToken(independent.view().tokens[0]) : independent.view().revokeAuthorization(independent.view().authorizations[0])
      finish(independent.take(mode), mode === 'revokeToken' ? { apiToken: revokedToken() } : { authorization: revokedAuthorization() }); await mutation
      if (mode === 'revokeToken') finish(independent.take('authorizations'), { authorizations: [authorization()] })
      else finish(independent.take('tokens'), { tokens: [token()] })
      await flush()
      assert.equal(independent.view().tokensReady, true); assert.equal(independent.view().authorizationsReady, true)
      scenarios++
    } finally { await independent.close() }
  }

  const locales = await harness()
  try {
    await locales.loadCurrent({ ...token(), expiresAt: new Date(Date.now() - 1).toISOString() }, { ...authorization(), app: { ...authorization().app, enabled: false }, active: false })
    const keys = (value: any, path = ''): string[] => Object.entries(value).flatMap(([key, item]) => typeof item === 'string' ? [path + key] : keys(item, path + key + '.')).sort()
    assert.deepEqual(keys(zhCN), keys(en)); assert.deepEqual(keys(zhTW), keys(en))
    assert.deepEqual(Object.values(locales.view().scopeKeys).sort(), Object.keys(en.scopes).sort())
    for (const [locale, messages] of Object.entries({ en, 'zh-CN': zhCN, 'zh-TW': zhTW })) {
      locales.i18n.global.locale.value = locale; await flush()
      const rendered = text(locales.host)
      assert.ok(rendered.includes(messages.title) && rendered.includes(messages.status.expired) && rendered.includes(messages.status.disabled))
      assert.ok(!rendered.includes('apiCredentials.'), 'all credential labels resolve in each supported locale')
      assert.ok(messages.passwordRevocationHint.includes('SSH') && messages.twoFactorRevocationHint.includes('SSH'))
    }
    const passwordSource = readFileSync(resolve(root, 'client/src/components/profile/PasswordSection.vue'), 'utf8')
    const factorSource = readFileSync(resolve(root, 'client/src/components/profile/TwoFactorSection.vue'), 'utf8')
    assert.ok(passwordSource.includes("t('apiCredentials.passwordRevocationHint')") && factorSource.includes("t('apiCredentials.twoFactorRevocationHint')"))
    assert.ok(source.includes('min-height: 44px') && source.includes('overflow-wrap: anywhere') && !source.includes(':global(.dark) .'))
    scenarios++
  } finally { await locales.close() }
  console.log(`PASS real Vue SFC/runtime fixtures: ${scenarios} focused scenarios, own credential lists and revoke/error/receipt handling, current-session replacement/role/account/ABA, KeepAlive/unmount, confirmation/session binding and three locales. CSS sizing/dual-dist/browser/native PG remain separate verification.`)
} catch (error) { throw error }
process.exit(0)
