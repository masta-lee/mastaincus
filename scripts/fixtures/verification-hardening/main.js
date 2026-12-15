import { createApp, nextTick, ref } from 'vue'
import { createPinia } from 'pinia'
import { createRouter, createMemoryHistory } from 'vue-router'
import i18n, { setLocale } from '@/locales/index'
import { useThemeStore } from '@/stores/theme'
import Register from '@/views/RegisterView.vue'
import ForgotPassword from '@/views/ForgotPasswordView.vue'
import { pending } from './api.js'
import '@/styles/main.css'

localStorage.removeItem('token')
const nativeNow = Date.now, nativeInterval = window.setInterval
let offset = 0, intervals = 0
Date.now = () => nativeNow() + offset
window.setInterval = (...args) => { intervals++; return nativeInterval(...args) }
const router = createRouter({ history: createMemoryHistory(), routes: [
  { path: '/register', name: 'register', component: Register },
  { path: '/forgot-password', name: 'forgot', component: ForgotPassword },
  { path: '/login', name: 'login', component: { template: '<p>Isolated sign in</p>' } },
] })
const app = createApp({ setup() {
  const component = ref(), theme = useThemeStore()
  setLocale('zh-CN'); theme.setTheme('light')
  window.verificationHarness = { pending, router, nextTick, setLocale, theme,
    view: () => component.value?.$?.setupState,
    intervalCount: () => intervals,
    advance: seconds => { offset += seconds * 1000; document.dispatchEvent(new Event('visibilitychange')) },
  }
  return { component }
}, template: '<RouterView v-slot="{ Component, route }"><component :is="Component" :key="route.name" ref="component"/></RouterView>' })
app.use(createPinia()); app.use(i18n); app.use(router)
await router.push(new URLSearchParams(location.search).has('forgot') ? '/forgot-password' : '/register')
await router.isReady(); app.mount('#app')
