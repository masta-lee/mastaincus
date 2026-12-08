<script setup lang="ts">
import { computed, onMounted, onUnmounted, ref, watch } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import { useI18n } from 'vue-i18n'
import { useAuthStore } from '@/stores/auth'
import { getSafeRedirectUrl } from '@/utils/validation'

const route = useRoute()
const router = useRouter()
const authStore = useAuthStore()
const { t } = useI18n()
const maxAttempts = 3
const attempts = ref(0)
const checking = ref(false)
const failed = ref(true)
let stopped = false
let retryTimer: ReturnType<typeof setTimeout> | undefined

const destination = computed(() => {
  const requested = typeof route.query.redirect === 'string' ? route.query.redirect : undefined
  const safe = getSafeRedirectUrl(requested, '/admin/users')
  return router.resolve(safe).name === 'admin-session-check' ? '/admin/users' : safe
})

function cancelRetry() {
  if (retryTimer !== undefined) clearTimeout(retryTimer)
  retryTimer = undefined
}

function scheduleRetry() {
  cancelRetry()
  if (!stopped && authStore.isAuthenticated && attempts.value < maxAttempts) {
    retryTimer = setTimeout(() => { void checkIdentity() }, 5000)
  }
}

async function checkIdentity(reset = false) {
  if (stopped || checking.value) return
  cancelRetry()
  if (reset) attempts.value = 0
  const session = authStore.captureAuthentication()
  checking.value = true
  attempts.value++
  try {
    await authStore.fetchCurrentUser()
    if (stopped || !session.current()) return
    if (authStore.user && authStore.isAdmin) {
      // The ordinary guard still applies current admin and recovery restrictions.
      await router.replace(destination.value)
    } else if (authStore.user || !authStore.isAuthenticated) {
      await router.replace({ name: 'login', query: { redirect: destination.value } })
    } else {
      failed.value = true
    }
  } catch {
    if (!stopped && session.current()) failed.value = true
  } finally {
    checking.value = false
    if (!stopped && authStore.isAuthenticated && !authStore.user) scheduleRetry()
  }
}

async function signOut() {
  cancelRetry()
  await authStore.logout()
  if (!stopped) await router.replace({ name: 'login', query: { redirect: destination.value } })
}

watch(() => authStore.token, () => {
  if (stopped) return
  cancelRetry()
  if (!authStore.isAuthenticated) {
    void router.replace({ name: 'login', query: { redirect: destination.value } })
  } else {
    attempts.value = 0
    if (!checking.value) scheduleRetry()
  }
})

onMounted(scheduleRetry)
onUnmounted(() => { stopped = true; cancelRetry() })
</script>

<template>
  <main class="admin-session-check flex min-h-screen items-center justify-center bg-white px-6 py-12 text-black dark:bg-black dark:text-white">
    <section class="w-full max-w-md space-y-6" aria-labelledby="session-check-title">
      <h1 id="session-check-title" class="text-2xl font-semibold tracking-tight">
        {{ t('auth.verifyingSession') }}
      </h1>
      <div class="space-y-3 text-sm leading-relaxed text-gray-600 dark:text-gray-400" role="status" aria-live="polite" :aria-busy="checking">
        <p>{{ checking ? t('auth.sessionChecking') : t('auth.sessionUnavailable') }}</p>
        <p v-if="failed && !checking">
          {{ attempts >= maxAttempts ? t('auth.sessionRetryStopped') : t('auth.sessionRetryScheduled') }}
        </p>
      </div>
      <div class="flex flex-wrap gap-3">
        <button class="btn-primary min-h-[44px]" type="button" :disabled="checking" @click="checkIdentity(true)">
          {{ t('common.retry') }}
        </button>
        <button class="btn-secondary min-h-[44px]" type="button" :disabled="checking" @click="signOut">
          {{ t('auth.logout') }}
        </button>
      </div>
    </section>
  </main>
</template>

<style scoped>
/* Legacy kawaii controls use important colors/shadows; override only this page. */
.admin-session-check .btn-primary {
  background: #000 !important;
  color: #fff !important;
  border: 1px solid #000 !important;
  box-shadow: none !important;
}
.admin-session-check .btn-secondary {
  background: transparent !important;
  color: inherit !important;
  border: 1px solid #d4d4d4 !important;
  box-shadow: none !important;
}
.admin-session-check button:hover {
  transform: none !important;
  filter: none !important;
  box-shadow: none !important;
}
.admin-session-check button:focus-visible {
  outline: 2px solid #000 !important;
  outline-offset: 3px;
}
.dark .admin-session-check .btn-primary {
  background: #fff !important;
  color: #000 !important;
  border-color: #fff !important;
}
.dark .admin-session-check .btn-secondary {
  border-color: #525252 !important;
}
.dark .admin-session-check button:focus-visible {
  outline-color: #fff !important;
}
</style>
