<script setup lang="ts">
import { computed, nextTick, onDeactivated, onMounted, onUnmounted, ref, useId, watch } from 'vue'
import { Check, ChevronDown, Search, X } from 'lucide-vue-next'
import { useI18n } from 'vue-i18n'
import type { HostMachineGroup, HostStockCounts } from '@/types/host-pool'
import { localizePoolRegionName } from '@/utils/poolRegionCatalog'
import { getLocalizedCountryName } from '@/utils/countryDisplay'

const props = defineProps<{ groups: HostMachineGroup[]; machineGroup: number | ''; modelValue: number | '' }>()
const emit = defineEmits<{ select: [selection: { machineGroupId: number | ''; regionGroupId: number | '' }] }>()
const { t, locale } = useI18n()
const id = `pool-region-${useId()}`
const trigger = ref<HTMLButtonElement | null>(null)
const popup = ref<HTMLElement | null>(null)
const input = ref<HTMLInputElement | null>(null)
const open = ref(false)
const query = ref('')
const showEmpty = ref(false)
const activeKey = ref('')
const changed = ref(false)
const position = ref({ left: 0, top: 0, width: 360, maxHeight: 392, upward: false })
let disposed = false
type Candidate = { key: string; id: number; machineGroupId: number; machineName: string; label: string; search: string; counts: HostStockCounts }
const normalize = (value: string) => value.normalize('NFKD').replace(/[\u0300-\u036f]/g, '').toLowerCase().trim()
const allCandidates = computed<Candidate[]>(() => props.groups.flatMap(group => group.regions.map(region => ({
  key: `region-${region.id}`, id: region.id, machineGroupId: group.id, machineName: group.name,
  label: localizePoolRegionName(region.name, region.countryCode, locale.value),
  search: normalize([group.name, region.name, ...['zh-CN', 'zh-TW', 'en'].flatMap(language => [
    localizePoolRegionName(region.name, region.countryCode, language),
    getLocalizedCountryName(region.countryCode || '', language)
  ])].join(' ')),
  counts: region.counts || { total: 0, available: 0, assigned: 0, unavailable: 0 }
}))))
const candidates = computed(() => allCandidates.value.filter(region => props.machineGroup === '' || region.machineGroupId === props.machineGroup))
const emptyCount = computed(() => candidates.value.filter(region => region.counts.total === 0).length)
const tokens = computed(() => normalize(query.value).split(/\s+/).filter(Boolean))
const visible = computed(() => {
  const collator = new Intl.Collator(locale.value, { numeric: true, sensitivity: 'base' })
  return candidates.value.filter(region => (showEmpty.value || tokens.value.length > 0 || region.counts.total > 0 || region.id === props.modelValue) &&
    tokens.value.every(token => region.search.includes(token))).sort((a, b) =>
    (props.machineGroup === '' ? collator.compare(a.machineName, b.machineName) || a.machineGroupId - b.machineGroupId : 0) ||
    collator.compare(a.label, b.label) || a.id - b.id)
})
const sections = computed(() => {
  const groups = new Map<number, { id: number; name: string; regions: Candidate[] }>()
  for (const region of visible.value) {
    if (!groups.has(region.machineGroupId)) groups.set(region.machineGroupId, { id: region.machineGroupId, name: region.machineName, regions: [] })
    groups.get(region.machineGroupId)!.regions.push(region)
  }
  return [...groups.values()]
})
const choices = computed(() => [...(tokens.value.length ? [] : ['all']), ...visible.value.map(region => region.key)])
const selectedLabel = computed(() => props.modelValue === '' ? t('hostInventory.allRegions') : props.modelValue === 0 ? t('hostInventory.regionUnset') :
  allCandidates.value.find(region => region.id === props.modelValue)?.label || t('hostInventory.regionFilter.missing', { id: props.modelValue }))
const activeId = computed(() => open.value && choices.value.includes(activeKey.value) ? `${id}-${activeKey.value}` : undefined)

function place() {
  if (!open.value || !trigger.value) return
  const bounds = trigger.value.getBoundingClientRect()
  const viewport = window.visualViewport
  const top = viewport?.offsetTop || 0, left = viewport?.offsetLeft || 0
  const width = viewport?.width || window.innerWidth, height = viewport?.height || window.innerHeight
  if (bounds.bottom < top || bounds.top > top + height) { close(false); return }
  const below = top + height - bounds.bottom - 14, above = bounds.top - top - 14
  const downward = below >= Math.min(320, above)
  const available = downward ? below : above
  // If a keyboard leaves little room beside the trigger, use the visible viewport.
  const overlay = available < 220
  const maxHeight = Math.max(0, Math.min(392, height - 16, overlay ? height - 16 : available))
  const popupWidth = Math.min(Math.max(bounds.width, 360), width - 16)
  position.value = { left: Math.max(left + 8, Math.min(bounds.left, left + width - popupWidth - 8)),
    top: overlay ? top + 8 : downward ? bounds.bottom + 6 : bounds.top - 6,
    width: popupWidth, maxHeight, upward: !overlay && !downward }
}
function close(restoreFocus = false) {
  open.value = false; query.value = ''; activeKey.value = ''; changed.value = false
  if (restoreFocus) void nextTick(() => { if (!disposed) trigger.value?.focus({ preventScroll: true }) })
}
async function toggle() {
  if (open.value) { close(true); return }
  query.value = ''; changed.value = false; open.value = true
  activeKey.value = props.modelValue === '' ? 'all' : `region-${props.modelValue}`
  if (!choices.value.includes(activeKey.value)) activeKey.value = choices.value[0] || ''
  place(); await nextTick()
  if (!disposed && open.value) { input.value?.focus({ preventScroll: true }); scrollActive() }
}
function scrollActive() { document.getElementById(`${id}-${activeKey.value}`)?.scrollIntoView({ block: 'nearest' }) }
function choose(key: string) {
  if (key === 'all' || key === 'unset') {
    close(true); emit('select', { machineGroupId: props.machineGroup, regionGroupId: key === 'all' ? '' : 0 }); return
  }
  const region = candidates.value.find(region => region.key === key)
  if (!region) { changed.value = true; return }
  close(true); emit('select', { machineGroupId: region.machineGroupId, regionGroupId: region.id })
}
function keydown(event: KeyboardEvent) {
  if (event.isComposing || event.keyCode === 229) return
  if (event.key === 'Escape') { event.preventDefault(); event.stopPropagation(); close(true); return }
  if (event.key === 'Enter') { event.preventDefault(); event.stopPropagation(); if (activeKey.value) choose(activeKey.value); return }
  const step = event.key === 'ArrowDown' ? 1 : event.key === 'ArrowUp' ? -1 : event.key === 'PageDown' ? 6 : event.key === 'PageUp' ? -6 : 0
  if (!step) return
  event.preventDefault(); event.stopPropagation()
  const at = choices.value.indexOf(activeKey.value)
  activeKey.value = choices.value[Math.max(0, Math.min(choices.value.length - 1, at + step))] || ''
  void nextTick(scrollActive)
}
function outside(event: Event) {
  if (open.value && event.target instanceof Node && !popup.value?.contains(event.target) && !trigger.value?.contains(event.target)) close(false)
}
function scrolled(event: Event) {
  // Wheel input inside the menu must not reposition or dismiss its own popup.
  if (popup.value && event.target instanceof Node && popup.value.contains(event.target)) return
  place()
}
watch(query, () => { activeKey.value = choices.value[0] || ''; changed.value = false; void nextTick(scrollActive) })
watch(choices, values => {
  if (open.value && activeKey.value && !values.includes(activeKey.value)) {
    activeKey.value = ''; changed.value = true
  }
  // Counts refresh keeps keys/order, focus and scroll position intact.
})
onMounted(() => {
  document.addEventListener('pointerdown', outside, true); document.addEventListener('focusin', outside)
  window.addEventListener('scroll', scrolled, true); window.addEventListener('resize', place)
  window.visualViewport?.addEventListener('resize', place)
  window.visualViewport?.addEventListener('scroll', place)
})
onDeactivated(() => close(false))
onUnmounted(() => {
  disposed = true; close(false)
  document.removeEventListener('pointerdown', outside, true); document.removeEventListener('focusin', outside)
  window.removeEventListener('scroll', scrolled, true); window.removeEventListener('resize', place)
  window.visualViewport?.removeEventListener('resize', place)
  window.visualViewport?.removeEventListener('scroll', place)
})
</script>

<template>
  <div class="min-w-0">
    <button ref="trigger" type="button" data-pool-region-trigger class="input flex h-11 w-full items-center justify-between gap-2 text-left sm:h-10" :title="selectedLabel" :aria-label="t('hostInventory.regionFilter.choose') + ': ' + selectedLabel" aria-haspopup="dialog" :aria-expanded="open" :aria-controls="open ? id : undefined" @click="toggle" @keydown.down.prevent="!open && toggle()">
      <span class="truncate">{{ selectedLabel }}</span><ChevronDown class="h-4 w-4 shrink-0" aria-hidden="true" />
    </button>
    <Teleport to="body">
      <div v-if="open" :id="id" ref="popup" data-ui data-pool-region-popup role="dialog" :aria-label="t('hostInventory.regionFilter.choose')" class="fixed z-[70] flex flex-col overflow-hidden rounded-lg border border-themed bg-themed-surface text-themed shadow-lg" :style="{ left: position.left + 'px', top: position.top + 'px', width: position.width + 'px', maxHeight: position.maxHeight + 'px', transform: position.upward ? 'translateY(-100%)' : undefined }" @keydown.esc="keydown">
        <div data-ui class="flex shrink-0 items-center gap-2 border-b border-themed p-2">
          <Search class="h-4 w-4 shrink-0 text-themed-muted" aria-hidden="true" />
          <input ref="input" v-model="query" type="search" maxlength="100" role="combobox" :aria-label="t('hostInventory.regionFilter.search')" :placeholder="t('hostInventory.regionFilter.search')" :aria-controls="id + '-list'" :aria-expanded="open" :aria-activedescendant="activeId" aria-autocomplete="list" class="input h-10 min-w-0 flex-1" @keydown="keydown" />
          <button v-if="query" type="button" class="flex h-10 w-10 shrink-0 items-center justify-center rounded-md hover:bg-gray-50 dark:hover:bg-gray-800" :aria-label="t('hostInventory.regionFilter.clearSearch')" @click="query = ''; input?.focus({ preventScroll: true })"><X class="h-4 w-4" aria-hidden="true" /></button>
        </div>
        <div :id="id + '-list'" data-pool-region-list role="listbox" :aria-label="t('hostInventory.regionGroup')" class="min-h-0 max-h-72 overflow-y-auto overscroll-contain p-1">
          <button v-if="!tokens.length" :id="id + '-all'" type="button" role="option" tabindex="-1" :aria-selected="modelValue === ''" class="flex min-h-11 w-full items-center gap-2 rounded-md px-3 py-2 text-left text-sm sm:min-h-9" :class="activeKey === 'all' ? 'bg-gray-100 dark:bg-gray-800' : 'hover:bg-gray-50 dark:hover:bg-gray-800'" @pointermove="activeKey = 'all'" @click="choose('all')"><span class="flex-1">{{ t('hostInventory.allRegions') }}</span><Check v-if="modelValue === ''" class="h-4 w-4 shrink-0" aria-hidden="true" /></button>
          <div v-for="section in sections" :key="section.id" role="group" :aria-label="section.name">
            <p v-if="machineGroup === ''" class="px-3 pb-1 pt-3 text-xs font-medium text-themed-muted">{{ section.name }}</p>
            <button v-for="region in section.regions" :id="id + '-' + region.key" :key="region.id" type="button" role="option" tabindex="-1" :aria-selected="modelValue === region.id" :data-region-id="region.id" :aria-label="(machineGroup === '' ? region.machineName + ' · ' : '') + region.label + ' · ' + t('hostInventory.regionStockShort', { available: region.counts.available })" class="flex min-h-11 w-full items-center gap-2 rounded-md px-3 py-2 text-left text-sm sm:min-h-9" :class="activeKey === region.key ? 'bg-gray-100 dark:bg-gray-800' : 'hover:bg-gray-50 dark:hover:bg-gray-800'" @pointermove="activeKey = region.key" @click="choose(region.key)">
              <span class="min-w-0 flex-1 break-words">{{ region.label }}</span><span class="shrink-0 text-xs text-themed-muted">{{ t('hostInventory.regionStockShort', { available: region.counts.available }) }}</span><Check v-if="modelValue === region.id" class="h-4 w-4 shrink-0" aria-hidden="true" />
            </button>
          </div>
          <p v-if="!visible.length" role="status" class="px-3 py-4 text-sm text-themed-muted">{{ t('hostInventory.regionFilter.empty') }}</p>
        </div>
        <div data-ui class="flex shrink-0 flex-wrap items-center justify-between gap-2 border-t border-themed px-3 py-2 text-sm">
          <label v-if="emptyCount" class="flex min-h-9 items-center gap-2"><input v-model="showEmpty" type="checkbox" class="text-gray-900 focus:ring-gray-400 dark:text-gray-100" />{{ t('hostInventory.regionFilter.showEmpty', { count: emptyCount }) }}</label>
          <button type="button" class="min-h-9 rounded-md px-2 text-left hover:bg-gray-50 dark:hover:bg-gray-800" :aria-pressed="modelValue === 0" @click="choose('unset')">{{ t('hostInventory.regionUnset') }}</button>
        </div>
        <p v-if="changed" role="status" class="px-3 pb-2 text-sm text-themed-muted">{{ t('hostInventory.regionFilter.changed') }}</p>
      </div>
    </Teleport>
  </div>
</template>

<style scoped>
input.input:focus,
button.input:focus {
  border-color: var(--text-primary, #111) !important;
  box-shadow: none !important; /* taste-skill-ignore: removes the inherited blue focus shadow */
  outline: 2px solid var(--text-primary, #111);
  outline-offset: 1px;
}
button:focus-visible,
input[type='checkbox']:focus-visible {
  outline: 2px solid var(--text-primary, #111);
  outline-offset: 1px;
}
</style>
