import { createApp, reactive } from 'vue'
import { createPinia } from 'pinia'
import i18n, { setLocale } from '@/locales/index'
import { useThemeStore } from '@/stores/theme'
import Replacement from '@/components/host/HostReplacementModal.vue'
import { pending } from './api.js'
import '@/styles/main.css'

const state = reactive({ visible: true, id: 10, name: '隔离验收实例', allRegions: true })
const events = []
function view() {
  let component = document.querySelector('dialog')?.__vueParentComponent
  while (component && !component.setupState?.refresh) component = component.parent
  return component?.setupState
}
const app = createApp({ components: { Replacement }, setup() {
  const theme = useThemeStore()
  setLocale('zh-CN'); theme.setTheme('light')
  window.hostReplacementHarness = { state, pending, events, setLocale, theme, view,
    refresh() { void view()?.refresh() },
    respond(index, result) { pending[index].resolve(structuredClone(result)) },
    fail(index) { pending[index].reject(new Error('Isolated fixture transport failure')) }
  }
  return { state, changed: () => events.push('changed'), close: () => { events.push('close'); state.visible = false } }
}, template: '<main class="p-6"><h1 class="text-xl">PayIncus · 本地隔离验收</h1><Replacement v-if="state.visible" :key="state.id" :instance-id="state.id" :instance-name="state.name" :allow-other-regions="state.allRegions" @changed="changed" @close="close"/></main>' })
app.use(createPinia()); app.use(i18n); app.mount('#app')
