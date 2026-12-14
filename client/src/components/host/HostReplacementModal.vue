<script setup lang="ts">
import { ref, onMounted, onUnmounted, computed } from 'vue'
import { useI18n } from 'vue-i18n'
import api from '@/api/admin'
import { localizePoolRegionName } from '@/utils/poolRegionCatalog'

const props = defineProps<{ instanceId: number; instanceName: string; allowOtherRegions?: boolean }>()
const emit = defineEmits<{ close: []; changed: [] }>()
const { t, locale } = useI18n()
type ReplacementOptions = Awaited<ReturnType<typeof api.hostOnboarding.replacementOptions>>
type Region = { id: number | null; name: string; countryCode: string | null }
const hosts = ref<ReplacementOptions['hosts']>([])
const backups = ref<ReplacementOptions['backups']>([])
const latestOptions = ref<ReplacementOptions | null>(null)
const task = ref<ReplacementOptions['task']>(null)
const regionId = ref<number | null | ''>('')
const selectedRegion = ref<Region | null>(null)
const targetId = ref<number | ''>('')
const backupId = ref<number | ''>('')
const acknowledged = ref(false)
const saving = ref(false)
const error = ref('')
const loadError = ref('')
const allRegions = computed(() => props.allowOtherRegions === true)
const loading = ref(true)
const selecting = ref(false)
const dialog = ref<HTMLDialogElement | null>(null)
const busy = computed(() => saving.value || ['PENDING', 'PROCESSING'].includes(task.value?.status || ''))
const regions = computed(() => {
  const entries = new Map<number | null, Region>()
  for (const host of hosts.value) if (!entries.has(host.regionGroupId)) entries.set(host.regionGroupId, {
    id: host.regionGroupId, name: host.regionGroupEntry?.name || '', countryCode: host.countryCode
  })
  // Keep the chosen region visible if its final spare was sold during polling.
  if (selectedRegion.value && !entries.has(selectedRegion.value.id)) entries.set(selectedRegion.value.id, selectedRegion.value)
  return [...entries.values()].sort((a, b) => regionName(a).localeCompare(regionName(b), locale.value))
})
const visibleHosts = computed(() => allRegions.value ? hosts.value.filter(host => host.regionGroupId === regionId.value) : hosts.value)
const targetAvailable = computed(() => latestOptions.value?.hosts.some(host => host.id === targetId.value && (!allRegions.value || host.regionGroupId === regionId.value)))
let timer: ReturnType<typeof setTimeout> | undefined
let disposed = false
let loaded = false
let refreshSequence = 0
let notifiedTaskId: number | undefined
function regionName(region: Region) {
  return localizePoolRegionName(region.name, region.countryCode, locale.value) || t('dedicated.replacement.unassignedRegion')
}
function applyLatestOptions() {
  if (!latestOptions.value) return
  hosts.value = latestOptions.value.hosts; backups.value = latestOptions.value.backups
  if (!visibleHosts.value.some(host => host.id === targetId.value)) targetId.value = ''
  if (backupId.value && !backups.value.some(backup => backup.id === backupId.value)) { backupId.value = ''; acknowledged.value = false }
}
function finishSelection() { selecting.value = false; applyLatestOptions() }
function changeRegion() { selectedRegion.value = regions.value.find(region => region.id === regionId.value) || null; targetId.value = ''; error.value = '' }
async function refresh() {
  clearTimeout(timer)
  const sequence = ++refreshSequence
  if (!loaded) loading.value = true
  try {
    const result = await api.hostOnboarding.replacementOptions(props.instanceId, allRegions.value)
    if (disposed || sequence !== refreshSequence) return
    latestOptions.value = result; task.value = result.task; loadError.value = ''
    // Native menus close when disabled or when their option list is patched.
    // Poll tasks and stock, but apply choices after the focused menu is left.
    if (!loaded || !selecting.value) applyLatestOptions()
    loaded = true
    if (result.task?.status === 'COMPLETED' && notifiedTaskId !== result.task.id) {
      notifiedTaskId = result.task.id
      error.value = ''
      emit('changed')
    }
  } catch { if (!disposed && sequence === refreshSequence) loadError.value = t('dedicated.replacement.loadFailed') }
  finally { if (!disposed && sequence === refreshSequence) { loading.value = false; timer = setTimeout(() => void refresh(), 4000) } }
}
async function submit() {
  if (busy.value || loading.value || loadError.value || !targetId.value || (!backupId.value && !acknowledged.value)) return
  if (!targetAvailable.value) { finishSelection(); error.value = t('dedicated.replacement.targetUnavailable'); return }
  if (backupId.value && !latestOptions.value?.backups.some(backup => backup.id === backupId.value)) { finishSelection(); return }
  saving.value = true; error.value = ''
  try {
    await api.hostOnboarding.replaceHost(props.instanceId, { targetHostId: targetId.value, backupUploadId: backupId.value || null, acknowledgeRebuild: acknowledged.value, allRegions: allRegions.value })
    if (disposed) return
    clearTimeout(timer); await refresh(); if (!disposed) emit('changed')
  } catch (e: any) { if (!disposed) error.value = e?.response?.data?.error || e?.message || t('dedicated.replacement.failed') }
  finally { saving.value = false }
}
onMounted(() => { dialog.value?.showModal(); void refresh() })
onUnmounted(() => { disposed = true; clearTimeout(timer); dialog.value?.close() })
</script>

<template>
  <Teleport to="body">
    <dialog ref="dialog" class="replacement-dialog modal-content max-w-lg" aria-labelledby="replacement-title" aria-describedby="replacement-description" @cancel.prevent="!saving && emit('close')" @click="!saving && $event.target === dialog && emit('close')">
      <form :aria-busy="busy || loading" @submit.prevent="submit">
        <div class="modal-header"><h2 id="replacement-title" class="modal-title">{{ t(allowOtherRegions ? 'dedicated.replacement.manageTitle' : 'dedicated.replacement.title') }} · {{ instanceName }}</h2></div>
        <div class="modal-body space-y-4">
          <p id="replacement-description" class="text-sm text-themed-muted">{{ t(allowOtherRegions ? 'dedicated.replacement.manageDescription' : 'dedicated.replacement.description') }}</p>
          <p id="replacement-data" class="text-sm text-amber-600">{{ t('dedicated.replacement.dataBoundary') }}</p>
          <label v-if="allowOtherRegions" class="block text-sm text-themed">{{ t('dedicated.replacement.region') }}
            <select v-model="regionId" required class="input w-full mt-2" :disabled="busy || loading" @focus="selecting = true" @blur="finishSelection" @change="changeRegion"><option value="">{{ t('dedicated.replacement.chooseRegion') }}</option><option v-for="region in regions" :key="region.id ?? 'unassigned'" :value="region.id">{{ regionName(region) }}</option></select>
          </label>
          <label class="block text-sm text-themed">{{ t('dedicated.replacement.target') }}
            <select v-model="targetId" required class="input w-full mt-2" :disabled="busy || loading || (allRegions && regionId === '')" @focus="selecting = true" @blur="finishSelection"><option value="">{{ t(allRegions && regionId === '' ? 'dedicated.replacement.chooseRegion' : 'dedicated.replacement.choose') }}</option><option v-for="host in visibleHosts" :key="host.id" :value="host.id">{{ host.name }} · {{ host.natPublicIp }}</option></select>
          </label>
          <p v-if="loading" role="status" class="text-sm text-themed-muted">{{ t('common.loading') }}</p>
          <p v-else-if="!visibleHosts.length && !busy && !loadError && (!allRegions || regionId !== '' || !hosts.length)" class="text-sm text-amber-600">{{ t('dedicated.replacement.noStock') }}</p>
          <p v-else-if="targetId && !targetAvailable" role="status" class="text-sm text-amber-600">{{ t('dedicated.replacement.targetUnavailable') }}</p>
          <label class="block text-sm text-themed">{{ t('dedicated.replacement.restore') }}
            <select v-model="backupId" class="input w-full mt-2" :disabled="busy" aria-describedby="replacement-data" @focus="selecting = true" @blur="finishSelection"><option value="">{{ t('dedicated.replacement.rebuild') }}</option><option v-for="backup in backups" :key="backup.id" :value="backup.id">{{ backup.finishedAt }} · {{ backup.remoteFileName }}</option></select>
          </label>
          <label v-if="!backupId" class="flex gap-2 text-sm text-themed"><input v-model="acknowledged" type="checkbox" :disabled="busy" />{{ t('dedicated.replacement.acknowledge') }}</label>
          <p v-if="task" role="status" class="text-sm" :class="task.status === 'FAILED' ? 'text-red-600' : 'text-themed'">{{ t('dedicated.replacement.status.' + task.status) }}<span v-if="task.error">：{{ task.error }}</span></p>
          <p v-if="loadError" role="alert" class="text-sm text-red-600">{{ loadError }} <button type="button" class="underline" :disabled="busy || loading" @click="refresh">{{ t('common.retry') }}</button></p>
          <p v-if="error" role="alert" class="text-sm text-red-600">{{ error }}</p>
        </div>
        <div class="modal-footer"><button type="button" class="btn-secondary" :disabled="saving" @click="emit('close')">{{ t('common.close') }}</button><button type="submit" class="btn-primary" :disabled="busy || loading || !!loadError || !targetAvailable || (!backupId && !acknowledged)">{{ t('dedicated.replacement.submit') }}</button></div>
      </form>
    </dialog>
  </Teleport>
</template>

<style scoped>
.replacement-dialog { width: calc(100% - 2rem); margin: auto; max-height: calc(100dvh - 2rem); overflow-y: auto; }
.replacement-dialog::backdrop { background: rgb(0 0 0 / 55%); }
</style>
