import { computed, onMounted, onUnmounted, ref, watch } from 'vue'

export function verificationRetrySeconds(value: unknown, fallback = 60): number {
  const record = value && typeof value === 'object' ? value as Record<string, unknown> : {}
  const seconds = record.retryAfterSeconds
  return typeof seconds === 'number' && Number.isFinite(seconds) && seconds > 0
    ? Math.min(3600, Math.max(1, Math.ceil(seconds))) : fallback
}

/** Keep each address's deadline when switching emails, and catch up after a
 * background tab resumes instead of counting delayed timer callbacks. */
export function useVerificationCooldown(email: () => string) {
  const clock = ref(Date.now())
  const deadlines = ref(new Map<string, number>())
  let timer: ReturnType<typeof setInterval> | undefined
  let disposed = false
  const key = () => email().trim().toLowerCase()
  const remainingSeconds = computed(() => Math.max(0,
    Math.ceil(((deadlines.value.get(key()) ?? 0) - clock.value) / 1000)))
  function start(seconds: number, address = email()) {
    if (disposed) return
    clock.value = Date.now()
    deadlines.value.set(address.trim().toLowerCase(), clock.value + verificationRetrySeconds({ retryAfterSeconds: seconds }) * 1000)
    if (timer) return
    timer = setInterval(() => {
      clock.value = Date.now()
      for (const [address, deadline] of deadlines.value) if (deadline <= clock.value) deadlines.value.delete(address)
      if (!deadlines.value.size) { clearInterval(timer); timer = undefined }
    }, 1000)
  }
  const refreshClock = () => { clock.value = Date.now() }
  watch(key, refreshClock, { flush: 'sync' })
  onMounted(() => document.addEventListener('visibilitychange', refreshClock))
  onUnmounted(() => {
    disposed = true
    if (timer) clearInterval(timer)
    document.removeEventListener('visibilitychange', refreshClock)
  })
  return { remainingSeconds, start }
}
