import { createApp, nextTick, onMounted, ref } from 'vue'
import { createPinia } from 'pinia'
import { createRouter, createMemoryHistory } from 'vue-router'
import i18n, { setLocale } from '@/locales/index'
import { useThemeStore } from '@/stores/theme'
import { useAuthStore } from '@/stores/auth'
import HostInventoryPanel from '@/components/host/HostInventoryPanel.vue'
import { state, reply, response } from './api.js'
import '@fontsource-variable/inter'
import '@fontsource-variable/jetbrains-mono'
import '@/styles/main.css'

const router = createRouter({ history: createMemoryHistory(), routes: [{ path: '/', component: { template: '<div />' } }] })
createApp({ setup() {
  const component = ref(), active = ref(true), mounted = ref(true), auth = useAuthStore(), theme = useThemeStore()
  localStorage.setItem('token', 'fixture.' + btoa(JSON.stringify({ id: 1, sid: 'pool-filter-local', role: 'admin', exp: 9999999999 })) + '.fixture')
  auth.syncToken(); auth.user = { id: 1, username: 'local-admin', email: 'local@example.invalid', role: 'admin' }
  const params = new URLSearchParams(location.search)
  setLocale(['zh-CN', 'zh-TW', 'en'].includes(params.get('lang')) ? params.get('lang') : 'zh-CN')
  theme.setTheme(params.get('theme') === 'dark' ? 'dark' : 'light')
  onMounted(() => { void nextTick(() => {
    if (params.has('show-filters')) component.value.$.setupState.showGroupFilters = true
    if (params.has('menu')) document.querySelector('[data-pool-region-trigger]')?.click()
  }) })
  window.poolFilterHarness = { state, reply, response, active, mounted, theme, setLocale,
    t: (...args) => i18n.global.t(...args), view: () => component.value?.$?.setupState,
    region: (machine, name) => state.groups.find(group => group.id === machine)?.regions.find(region => region.name.includes(name)),
  }
  return { component, active, mounted }
}, components: { HostInventoryPanel }, template: `
  <div class="kawaii-app-shell flex min-h-screen text-themed">
    <aside data-fixture-sidebar class="hidden w-60 shrink-0 border-r border-themed bg-themed-surface p-6 md:block">
      <p class="mb-8 text-lg font-semibold">PayIncus</p><p class="mb-4 text-sm text-themed-muted">管理后台</p>
      <p class="mb-3 text-sm">网关</p><p class="rounded-md bg-gray-100 p-2 text-sm dark:bg-gray-800">机器池</p>
    </aside>
    <main class="min-w-0 flex-1 px-4 py-5 md:px-6 xl:px-10">
      <h1 class="mb-5 text-xl font-semibold">PayIncus · 机器池</h1>
      <KeepAlive v-if="mounted"><HostInventoryPanel v-if="active" ref="component"/></KeepAlive>
    </main>
  </div>` })
  .use(createPinia()).use(i18n).use(router).mount('#app')
