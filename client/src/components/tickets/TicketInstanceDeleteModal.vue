<script setup lang="ts">
import { computed, nextTick, onBeforeUnmount, onMounted, ref, watch } from 'vue'
import { useI18n } from 'vue-i18n'
import api from '@/api/admin'
import { assertTicketDeletionReceipt } from '@/api/ticket-delete-receipt'
import { useAuthStore } from '@/stores/auth'
import { translateError } from '@/utils/errorHandler'
import type { TicketDeletionReceipt, TicketRefundPreview } from '@/types/ticket-instance-delete'

const props = defineProps<{ instanceId: number; instanceName: string; ownerId: number | undefined;
  hostId: number | undefined; incusId: string | undefined; sessionKey: string }>()
const emit = defineEmits<{ close: []; busy: [value: boolean]; settled: [receipt: TicketDeletionReceipt, refund: boolean] }>()
const { t } = useI18n()
const auth = useAuthStore()
const dialog = ref<HTMLDialogElement | null>(null), heading = ref<HTMLElement | null>(null)
const onlyDelete = ref<HTMLInputElement | null>(null)
const refund = ref(false), reason = ref(''), loading = ref(false), saving = ref(false), uncertain = ref(false)
const quote = ref<TicketRefundPreview | null>(null), error = ref('')
let alive = true, generation = 0, controller: AbortController | undefined
const previousFocus = document.activeElement instanceof HTMLElement ? document.activeElement : null
const canSubmit = computed(() => !saving.value && !loading.value && !uncertain.value &&
  (!refund.value || !!quote.value && reason.value.trim().length >= 2))

function context() {
  controller?.abort(); controller = new AbortController()
  const session = auth.captureAuthentication(), version = ++generation
  const id = props.instanceId, ownerId = props.ownerId, hostId = props.hostId, incusId = props.incusId
  return { id, signal: controller.signal, current: () => alive && generation === version &&
    id === props.instanceId && ownerId === props.ownerId && hostId === props.hostId && incusId === props.incusId &&
    auth.isAdmin && !!auth.token && session.aligned && session.current() }
}
function matchesTarget(result: TicketRefundPreview) {
  return result.instanceId === props.instanceId && result.ownerId === props.ownerId &&
    result.hostId === props.hostId && result.incusId === props.incusId &&
    Number.isSafeInteger(result.version) && result.version >= 0 &&
    [result.monthlyPrice, result.remainingDays, result.maxRefundable, result.refundAmount].every(value => Number.isFinite(value) && value >= 0) &&
    result.refundAmount <= result.maxRefundable &&
    Math.abs(result.refundAmount * 100 - Math.round(result.refundAmount * 100)) < 1e-7
}
async function loadQuote() {
  if (saving.value || !refund.value) return
  const request = context()
  if (!request.current()) return
  quote.value = null; error.value = ''; loading.value = true
  try {
    const result = await api.admin.getTicketRefundPreview(request.id, request.signal)
    if (!request.current()) return
    if (!matchesTarget(result)) throw new Error('TICKET_DELETE_TARGET_CHANGED')
    quote.value = result
  } catch (failure) {
    if (request.current()) error.value = failure instanceof Error && failure.message === 'TICKET_DELETE_TARGET_CHANGED'
      ? t('tickets.instanceDelete.changed') : translateError(failure)
  } finally { if (request.current()) loading.value = false }
}
watch(refund, value => {
  generation++; controller?.abort(); quote.value = null; error.value = ''; loading.value = false
  if (value) void loadQuote()
})
function close() { if (!saving.value) emit('close') }
async function submit() {
  if (!canSubmit.value) return
  const request = context(), withRefund = refund.value, preview = quote.value
  if (!request.current() || withRefund && (!preview || !matchesTarget(preview))) return
  saving.value = true; error.value = ''; emit('busy', true)
  try {
    const result: unknown = withRefund
      ? await api.admin.deleteAndRefundInstance(request.id, 'daily', reason.value.trim(), false, preview!.version, request.signal)
      : await api.instances.delete(request.id, reason.value.trim() || undefined)
    if (!request.current()) return
    assertTicketDeletionReceipt(result, withRefund)
    emit('busy', false); emit('settled', result, withRefund); emit('close')
  } catch (failure) {
    if (!request.current()) return
    const value = failure as { httpStatus?: number; response?: { status?: number } }
    const status = value?.httpStatus ?? value?.response?.status
    uncertain.value = !status || status >= 500
    error.value = uncertain.value ? t('tickets.instanceDelete.unconfirmed') : translateError(failure)
  } finally {
    if (request.current()) { saving.value = false; emit('busy', false) }
  }
}
function onKeydown(event: KeyboardEvent) {
  if (event.key !== 'Tab' || !dialog.value) return
  const controls = [...dialog.value.querySelectorAll<HTMLElement>('button:not(:disabled), input:not(:disabled), textarea:not(:disabled)')]
    .filter(control => control.getClientRects().length > 0)
  const first = controls[0], last = controls.at(-1)
  if (!first || !last) { event.preventDefault(); heading.value?.focus(); return }
  if (event.shiftKey && (document.activeElement === first || !controls.includes(document.activeElement as HTMLElement))) {
    event.preventDefault(); last.focus()
  } else if (!event.shiftKey && (document.activeElement === last || !controls.includes(document.activeElement as HTMLElement))) {
    event.preventDefault(); first.focus()
  }
}
watch(() => [props.instanceId, props.ownerId, props.hostId, props.incusId, props.sessionKey, auth.user?.role], () => {
  generation++; controller?.abort(); quote.value = null; emit('close')
}, { flush: 'sync' })
onMounted(async () => { dialog.value?.showModal(); heading.value?.focus({ preventScroll: true }); await nextTick(); if (alive) onlyDelete.value?.focus() })
onBeforeUnmount(() => {
  alive = false; generation++; controller?.abort(); dialog.value?.close(); emit('busy', false)
  if (previousFocus?.isConnected) previousFocus.focus()
})
</script>

<template>
  <Teleport to="body">
    <dialog
      ref="dialog"
      class="ticket-delete-dialog"
      :aria-labelledby="`ticket-delete-title-${instanceId}`"
      :aria-describedby="`ticket-delete-warning-${instanceId}`"
      @cancel.prevent="close"
      @keydown="onKeydown"
    >
      <form class="space-y-5 p-5 sm:p-6" :aria-busy="loading || saving" @submit.prevent="submit">
        <header>
          <h2 :id="`ticket-delete-title-${instanceId}`" ref="heading" tabindex="-1" class="text-lg font-semibold outline-none">{{ t('tickets.instanceDelete.title') }}</h2>
          <p class="ticket-delete-muted mt-1 break-all text-sm">{{ instanceName }} · #{{ instanceId }}</p>
        </header>
        <p :id="`ticket-delete-warning-${instanceId}`" class="ticket-delete-muted text-sm">{{ t('tickets.instanceDelete.warning') }}</p>
        <fieldset :disabled="saving || uncertain">
          <legend class="sr-only">{{ t('tickets.instanceDelete.method') }}</legend>
          <div class="grid grid-cols-2 gap-3">
            <label class="ticket-delete-choice flex min-h-11 cursor-pointer items-center gap-2 rounded-lg p-3 text-sm">
              <input ref="onlyDelete" v-model="refund" type="radio" :name="`ticket-delete-method-${instanceId}`" :value="false" />
              <span>{{ t('tickets.instanceDelete.onlyDelete') }}</span>
            </label>
            <label class="ticket-delete-choice flex min-h-11 cursor-pointer items-center gap-2 rounded-lg p-3 text-sm">
              <input v-model="refund" type="radio" :name="`ticket-delete-method-${instanceId}`" :value="true" />
              <span>{{ t('tickets.instanceDelete.withRefund') }}</span>
            </label>
          </div>
        </fieldset>
        <div v-if="refund" class="space-y-3 text-sm">
          <p v-if="loading" role="status">{{ t('tickets.instanceDelete.loading') }}</p>
          <p v-if="quote" class="flex items-baseline justify-between gap-3"><span>{{ t('tickets.instanceDelete.estimate') }}</span><strong class="text-2xl font-semibold tabular-nums">¥{{ quote.refundAmount.toFixed(2) }}</strong></p>
        </div>
        <div>
          <label :for="`ticket-delete-reason-${instanceId}`" class="sr-only">{{ t('tickets.instanceDelete.reason') }}</label>
          <textarea
            :id="`ticket-delete-reason-${instanceId}`"
            v-model="reason"
            class="ticket-delete-reason w-full rounded-lg p-3 text-sm"
            rows="2"
            maxlength="500"
            :required="refund"
            :minlength="refund ? 2 : undefined"
            :disabled="saving || uncertain"
            :placeholder="t(refund ? 'tickets.instanceDelete.reason' : 'tickets.instanceDelete.optionalReason')"
          />
        </div>
        <div v-if="error" class="space-y-2 text-sm">
          <p class="text-rose-700 dark:text-rose-300" role="alert">{{ error }}</p>
          <button v-if="refund && !quote && !uncertain" type="button" class="ticket-delete-secondary min-h-11" :disabled="loading || saving" @click="loadQuote">{{ t('common.retry') }}</button>
        </div>
        <footer class="flex flex-wrap justify-end gap-3">
          <button type="button" class="ticket-delete-secondary min-h-11" :disabled="saving" @click="close">{{ t('common.cancel') }}</button>
          <button type="submit" class="ticket-delete-confirm min-h-11" :disabled="!canSubmit">{{ t(saving ? 'common.deleting' : refund ? 'tickets.instanceDelete.withRefund' : 'tickets.instanceDelete.onlyDelete') }}</button>
        </footer>
      </form>
    </dialog>
  </Teleport>
</template>

<style scoped>
.ticket-delete-dialog { --ticket-delete-bg: #fff; --ticket-delete-ink: #171717; --ticket-delete-muted: #606060; --ticket-delete-border: #d4d4d4; --ticket-delete-disabled: #f5f5f5; width: min(32rem, calc(100vw - 2rem)); max-height: calc(100dvh - 2rem); margin: auto; padding: 0; border: 1px solid var(--ticket-delete-border); border-radius: 1rem; background: var(--ticket-delete-bg); color: var(--ticket-delete-ink); overflow-y: auto; }
.ticket-delete-dialog::backdrop { background: rgb(0 0 0 / 45%); }
:global(.dark .ticket-delete-dialog) { --ticket-delete-bg: #171717; --ticket-delete-ink: #fafafa; --ticket-delete-muted: #b4b4b4; --ticket-delete-border: #525252; --ticket-delete-disabled: #262626; color-scheme: dark; }
.ticket-delete-dialog .ticket-delete-muted { color: var(--ticket-delete-muted); }
.ticket-delete-dialog .ticket-delete-choice, .ticket-delete-dialog .ticket-delete-reason { border: 1px solid var(--ticket-delete-border); background: var(--ticket-delete-bg); color: var(--ticket-delete-ink); }
.ticket-delete-dialog .ticket-delete-reason::placeholder { color: var(--ticket-delete-muted); opacity: 1; }
.ticket-delete-dialog .ticket-delete-choice:has(input:checked) { border-color: var(--ticket-delete-ink); background: var(--ticket-delete-disabled); }
.ticket-delete-dialog input { flex: none; width: 1rem; height: 1rem; accent-color: var(--ticket-delete-ink); }
.ticket-delete-dialog :is(button, input, textarea):focus-visible { outline: 2px solid currentColor; outline-offset: 3px; }
.ticket-delete-dialog button { padding: 0.5rem 1rem; border: 1px solid var(--ticket-delete-border); border-radius: 0.5rem; font-size: 0.875rem; font-weight: 500; }
.ticket-delete-dialog .ticket-delete-confirm { border-color: var(--ticket-delete-ink); background: var(--ticket-delete-ink); color: var(--ticket-delete-bg); }
.ticket-delete-dialog .ticket-delete-secondary { background: var(--ticket-delete-bg); color: var(--ticket-delete-ink); }
.ticket-delete-dialog button:disabled { background: var(--ticket-delete-disabled); color: var(--ticket-delete-muted); border-color: var(--ticket-delete-border); cursor: not-allowed; }
.ticket-delete-dialog fieldset:disabled label { cursor: default; }
</style>
