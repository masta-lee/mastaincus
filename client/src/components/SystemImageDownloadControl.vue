<script setup lang="ts">
import { computed } from 'vue'
import { useI18n } from 'vue-i18n'
import type { SystemImageDownloadStatus } from '@/types/api'

const props = defineProps<{ download?: SystemImageDownloadStatus; name: string; busy?: boolean }>()
const emit = defineEmits<{ download: [] }>()
const { t, locale } = useI18n()
const status = computed(() => props.download?.status || 'missing')
const running = computed(() => status.value === 'queued' || status.value === 'downloading')
const label = computed(() => ({
  ready: t('admin.images.cache.downloaded'), missing: t('admin.images.cache.missing'), partial: t('admin.images.cache.partial'),
  queued: t('admin.images.cache.queued'), downloading: t('admin.images.cache.downloading'), failed: t('admin.images.cache.failed'), unsupported: t('admin.images.cache.unsupported')
})[status.value])
const error = computed(() => {
  const code = props.download?.errorCode || ''
  if (/DISK_LOW/.test(code)) return t('admin.images.cache.errors.disk')
  if (/HASH|RECEIPT|STATE_INVALID|FILE_INVALID|DIRECTORY_INVALID|RESULT_MISMATCH/.test(code)) return t('admin.images.cache.errors.integrity')
  if (/TYPE_UNAVAILABLE|SYSTEM_IMAGE_UNAVAILABLE|RETIRED/.test(code)) return t('admin.images.cache.errors.unavailable')
  if (/INTERRUPTED|CANCELLED/.test(code)) return t('admin.images.cache.errors.interrupted')
  return t('admin.images.cache.errors.network')
})
const bytes = computed(() => {
  const value = props.download?.downloadedBytes || 0
  const units = ['B', 'KiB', 'MiB', 'GiB'], index = value > 0 ? Math.min(3, Math.floor(Math.log(value) / Math.log(1024))) : 0
  return new Intl.NumberFormat(locale.value, { maximumFractionDigits: index ? 1 : 0 }).format(value / 1024 ** index) + ' ' + units[index]
})
</script>

<template>
  <div class="flex min-w-0 flex-wrap items-center gap-x-2 gap-y-1" data-image-download>
    <span v-if="!running" class="inline-flex max-w-full items-start gap-1.5 text-xs font-medium text-themed" role="status">
      <span class="mt-1.5 h-1.5 w-1.5 shrink-0 rounded-full" aria-hidden="true"
        :class="status === 'ready' ? 'bg-green-600 dark:bg-green-400' : status === 'failed' ? 'bg-red-600 dark:bg-red-400' : 'bg-gray-400 dark:bg-gray-500'" />
      <span class="break-words">{{ label }}</span>
    </span>
    <span v-if="status === 'failed'" class="order-last basis-full break-words text-xs text-themed-muted">{{ error }}</span>
    <button v-if="status !== 'ready' && status !== 'unsupported'" type="button"
      class="inline-flex min-h-11 min-w-11 max-w-full items-center justify-center gap-1.5 rounded-md border border-themed bg-themed-surface px-2.5 py-2 text-xs font-medium text-themed transition-colors hover:bg-themed-hover focus-visible:outline focus-visible:outline-2 focus-visible:outline-offset-2 disabled:cursor-wait"
      :disabled="busy || running" :aria-busy="busy || running"
      :aria-label="running ? label + ' ' + name : t(status === 'failed' ? 'admin.images.cache.retryNamed' : 'admin.images.cache.downloadNamed', { name })"
      @click="emit('download')">
      <span v-if="running" class="h-1.5 w-1.5 shrink-0 rounded-full bg-amber-600 dark:bg-amber-400" aria-hidden="true" />
      {{ running ? label : status === 'failed' ? t('admin.images.cache.retry') : t('admin.images.cache.download') }}
    </button>
    <span v-if="status === 'downloading'" class="text-xs tabular-nums text-themed-muted">{{ bytes }}</span>
  </div>
</template>
