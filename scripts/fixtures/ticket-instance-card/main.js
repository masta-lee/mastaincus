import { createApp, defineAsyncComponent, reactive, watch } from 'vue'
import { createPinia } from 'pinia'
import { createRouter, createMemoryHistory } from 'vue-router'
import i18n, { setLocale } from '@/locales/index'
import { useAuthStore } from '@/stores/auth'
import { useThemeStore } from '@/stores/theme'
import { useToast } from '@/stores/toast'
import Card from '@/components/tickets/TicketInstanceOwnerCard.vue'
import { pending } from './deferred-api.js'
import '@/styles/main.css'
const state = reactive({ mounted: true, active: true, summary: { id: 1, name: 'Fixture instance', status: 'running' } })
const ticketId = new URLSearchParams(location.search).get('ticket')
const TicketsView = defineAsyncComponent(() => import('@/views/TicketsView.vue'))
const router = createRouter({ history: createMemoryHistory(), routes: ['/', '/admin/tickets'].map(path => ({ path, component: { template: '<p>Fixture</p>' } })) })
const jwt = (sid, iat = 1) => `fixture.${btoa(JSON.stringify({ sid, iat }))}.fixture`
const intervals = new Map(), originalSet = window.setInterval.bind(window), originalClear = window.clearInterval.bind(window)
window.setInterval = (fn, ms, ...args) => { const id = originalSet(fn, ms, ...args); if ([2000, 3000, 15000].includes(ms)) intervals.set(id, ms); return id }
window.clearInterval = id => { intervals.delete(id); originalClear(id) }
let cachedView
const app = createApp({ components: { Card, TicketsView }, setup() {
  const auth = useAuthStore(), theme = useThemeStore(), toast = useToast(), toasts = [], deleted = [], seen = new Set()
  auth.user = { id: 1, username: 'fixture', role: 'admin' }; auth.token = jwt('a'); localStorage.setItem('token', auth.token); setLocale('zh-CN'); theme.setTheme('light')
  watch(() => toast.toasts.value.map(item => ({ id: item.id, type: item.type, message: item.message })), items => {
    for (const item of items) if (!seen.has(item.id)) { seen.add(item.id); toasts.push(item) }
  }, { flush: 'sync' })
  window.cardHarness = { state, auth, theme, pending, toasts, deleted, intervals, setLocale,
    session(sid, iat = 1) { auth.token = sid ? jwt(sid, iat) : null; if (auth.token) localStorage.setItem('token', auth.token); else localStorage.removeItem('token') },
    view() {
      const current = [...document.querySelectorAll('#app main div')].map(node => node.__vueParentComponent?.setupState).find(view => view?.loadInstanceContext)
      if (current) cachedView = current
      return cachedView
    },
    ticketView() { return [...document.querySelectorAll('#app main div')].map(node => node.__vueParentComponent?.setupState).find(view => view?.onInstanceDeleted) },
  }
  return { state, ticketId, onDeleted: id => deleted.push(id) }
}, template: '<main class="max-w-6xl mx-auto p-4"><TicketsView v-if="ticketId"/><KeepAlive v-else-if="state.mounted"><Card v-if="state.active" :instance-summary="state.summary" @deleted="onDeleted"/></KeepAlive></main>' })
app.use(createPinia()); app.use(i18n); app.use(router)
void router.push(ticketId ? `/admin/tickets?ticket=${ticketId}&tab=host` : '/').then(() => router.isReady()).then(() => app.mount('#app'))
