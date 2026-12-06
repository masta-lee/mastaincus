<script setup lang="ts">
import { ref, onMounted, onActivated, onDeactivated, onBeforeUnmount, computed } from 'vue'
import { useI18n } from 'vue-i18n'
import api from '@/api/admin'
import { useToast } from '@/stores/toast'
import { useThemeStore } from '@/stores/theme'
import DistroIcon from '@/components/icons/DistroIcon.vue'
import SystemImageDownloadControl from '@/components/SystemImageDownloadControl.vue'
import { useAuthStore } from '@/stores/auth'
import type { SystemImage, CreateSystemImageRequest, UpdateSystemImageRequest } from '@/types/api'

const { t } = useI18n()
const toast = useToast()
const themeStore = useThemeStore()
const auth = useAuthStore()

// 状态
const loading = ref(true)
const saving = ref(false)
const images = ref<SystemImage[]>([])
const showModal = ref(false)
const editingImage = ref<SystemImage | null>(null)
const activeArchitecture = ref<'all' | 'x86_64' | 'aarch64'>('all')
const pendingDownloads = ref<Record<number, number>>({})
let active = true, viewGeneration = 0, listSequence = 0, downloadSequence = 0, refreshFailures = 0
let refreshTimer: ReturnType<typeof setTimeout> | undefined

function scheduleRefresh() {
  if (refreshTimer) clearTimeout(refreshTimer)
  refreshTimer = undefined
  if (!active || !images.value.some(image => ['queued', 'downloading'].includes(image.download?.status || ''))) return
  refreshTimer = setTimeout(() => {
    if (!active) return
    if (document.hidden) { scheduleRefresh(); return }
    void loadImages(true)
  }, Math.min(30000, 2000 * 2 ** Math.min(refreshFailures, 4)))
}

// 表单
interface ImageForm {
  name: string
  remoteAlias: string
  osType: string
  architecture: 'x86_64' | 'aarch64'
  instanceType: 'container' | 'vm' | 'both'
  icon: string
  sortOrder: number
  hidden: boolean
}

const form = ref<ImageForm>(getDefaultForm())

function getDefaultForm(): ImageForm {
  return {
    name: '',
    remoteAlias: '',
    osType: 'Linux',
    architecture: 'x86_64',
    instanceType: 'both',
    icon: '',
    sortOrder: 0,
    hidden: false
  }
}

// 常用图标列表
const iconOptions = [
  'almalinux', 'alpine', 'archlinux', 'centos', 'debian',
  'fedora', 'kali', 'opensuse', 'oracle', 'rockylinux', 'ubuntu'
]

const architectureOptions: Array<{ value: 'x86_64' | 'aarch64'; label: string }> = [
  { value: 'x86_64', label: 'x86_64' },
  { value: 'aarch64', label: 'aarch64' }
]

const architectureTabs: Array<{ value: 'all' | 'x86_64' | 'aarch64'; labelKey?: string; label?: string }> = [
  { value: 'all', labelKey: 'common.all' },
  { value: 'x86_64', label: 'x86_64' },
  { value: 'aarch64', label: 'aarch64' }
]

// 计算属性
const isEditMode = computed(() => editingImage.value !== null)
const modalTitle = computed(() => isEditMode.value 
  ? t('admin.images.edit') 
  : t('admin.images.create')
)
const filteredImages = computed(() => {
  if (activeArchitecture.value === 'all') {
    return images.value
  }
  return images.value.filter(image => image.architecture === activeArchitecture.value)
})

function getArchitectureCount(architecture: 'all' | 'x86_64' | 'aarch64'): number {
  if (architecture === 'all') {
    return images.value.length
  }
  return images.value.filter(image => image.architecture === architecture).length
}

function getArchitectureBadgeClass(architecture?: string): string {
  if (architecture === 'aarch64') {
    return 'bg-gray-100 text-gray-700 ring-1 ring-gray-200 dark:bg-gray-800 dark:text-gray-300 dark:ring-gray-700'
  }
  return 'bg-gray-100 text-gray-700 ring-1 ring-gray-200 dark:bg-gray-800 dark:text-gray-300 dark:ring-gray-700'
}

function getInstanceTypeBadgeClass(instanceType?: string): string {
  if (instanceType === 'container') {
    return 'bg-gray-100 text-gray-700 ring-1 ring-gray-200 dark:bg-gray-800 dark:text-gray-300 dark:ring-gray-700'
  }
  if (instanceType === 'vm') {
    return 'bg-gray-100 text-gray-700 ring-1 ring-gray-200 dark:bg-gray-800 dark:text-gray-300 dark:ring-gray-700'
  }
  return 'bg-gray-100 text-gray-700 ring-1 ring-gray-200 dark:bg-gray-800 dark:text-gray-300 dark:ring-gray-700'
}

const loadError = ref('')
// 加载镜像列表
async function loadImages(background = false): Promise<void> {
  const sequence = ++listSequence, generation = viewGeneration, context = auth.captureAuthentication()
  if (!active || !context.aligned || !auth.isAdmin || !auth.token) { loading.value = false; return }
  if (refreshTimer) clearTimeout(refreshTimer)
  refreshTimer = undefined
  if (!background && !images.value.length) loading.value = true
  try {
    const response = await api.images.list()
    if (!active || generation !== viewGeneration || sequence !== listSequence || !context.current() || !auth.isAdmin) return
    if (!response.success || !Array.isArray(response.images)) throw Error('IMAGE_LIST_INVALID')
    images.value = response.images || []
    loadError.value = ''
    refreshFailures = 0
  } catch (err: any) {
    if (!active || generation !== viewGeneration || sequence !== listSequence || !context.current()) return
    refreshFailures++
    const message = err?.message || t('admin.images.loadFailed')
    loadError.value = message
    if (!background) toast.error(message)
    if ([401, 403].includes(err.response?.status || err.status)) { pauseDownloads(); return }
  } finally {
    if (active && generation === viewGeneration && sequence === listSequence && context.current()) {
      loading.value = false
      scheduleRefresh()
    }
  }
}

async function downloadImage(image: SystemImage): Promise<void> {
  const context = auth.captureAuthentication(), generation = viewGeneration
  if (!active || !auth.isAdmin || !auth.token || !context.aligned || pendingDownloads.value[image.id] ||
    ['ready', 'queued', 'downloading', 'unsupported'].includes(image.download?.status || '')) return
  const request = ++downloadSequence
  pendingDownloads.value[image.id] = request
  listSequence++
  if (refreshTimer) clearTimeout(refreshTimer)
  refreshTimer = undefined
  const target = { id: image.id, remoteAlias: image.remoteAlias, architecture: image.architecture, instanceType: image.instanceType }
  try {
    const response = await api.images.download(image.id)
    if (!active || generation !== viewGeneration || !context.current() || !auth.isAdmin) return
    const current = images.value.find(row => row.id === target.id && row.remoteAlias === target.remoteAlias && row.architecture === target.architecture && row.instanceType === target.instanceType)
    if (current) current.download = response.download
    else await loadImages(true)
    scheduleRefresh()
  } catch {
    if (active && generation === viewGeneration && context.current() && auth.isAdmin) toast.error(t('admin.images.cache.failed'))
  } finally {
    if (pendingDownloads.value[image.id] === request) delete pendingDownloads.value[image.id]
    if (active && generation === viewGeneration && context.current()) scheduleRefresh()
  }
}

function pauseDownloads() {
  active = false; viewGeneration++; listSequence++
  if (refreshTimer) clearTimeout(refreshTimer)
  refreshTimer = undefined
  pendingDownloads.value = {}
}

// 打开创建弹窗
function openCreateModal(): void {
  editingImage.value = null
  const defaultForm = getDefaultForm()
  if (activeArchitecture.value !== 'all') {
    defaultForm.architecture = activeArchitecture.value
  }
  form.value = defaultForm
  showModal.value = true
}

// 打开编辑弹窗
function openEditModal(image: SystemImage): void {
  editingImage.value = image
  form.value = {
    name: image.name,
    remoteAlias: image.remoteAlias,
    osType: image.osType || 'Linux',
    architecture: image.architecture || 'x86_64',
    instanceType: image.instanceType || 'both',
    icon: image.icon,
    sortOrder: image.sortOrder || 0,
    hidden: image.hidden || false
  }
  showModal.value = true
}

// 保存镜像
async function saveImage(): Promise<void> {
  if (!form.value.name || !form.value.remoteAlias || !form.value.icon) {
    toast.error(t('admin.images.validation.requiredFields'))
    return
  }

  saving.value = true
  try {
    if (isEditMode.value && editingImage.value) {
      const data: UpdateSystemImageRequest = {
        name: form.value.name,
        remoteAlias: form.value.remoteAlias,
        osType: form.value.osType,
        architecture: form.value.architecture,
        instanceType: form.value.instanceType,
        icon: form.value.icon,
        sortOrder: form.value.sortOrder,
        hidden: form.value.hidden
      }
      await api.images.update(editingImage.value.id, data)
      toast.success(t('admin.images.updateSuccess'))
    } else {
      const data: CreateSystemImageRequest = {
        name: form.value.name,
        remoteAlias: form.value.remoteAlias,
        osType: form.value.osType,
        architecture: form.value.architecture,
        instanceType: form.value.instanceType,
        icon: form.value.icon,
        sortOrder: form.value.sortOrder,
        hidden: form.value.hidden
      }
      await api.images.create(data)
      toast.success(t('admin.images.createSuccess'))
    }
    showModal.value = false
    await loadImages()
  } catch (err: any) {
    toast.error(err.message || t('admin.images.saveFailed'))
  } finally {
    saving.value = false
  }
}

// 切换隐藏状态
async function toggleHidden(image: SystemImage): Promise<void> {
  try {
    await api.images.update(image.id, { hidden: !image.hidden })
    toast.success(image.hidden ? t('admin.images.shown') : t('admin.images.hidden'))
    await loadImages()
  } catch (err: any) {
    toast.error(err.message)
  }
}

// 删除镜像
async function deleteImage(image: SystemImage): Promise<void> {
  if (!confirm(t('admin.images.confirmDelete', { name: image.name }))) return
  
  try {
    await api.images.delete(image.id)
    toast.success(t('admin.images.deleteSuccess'))
    await loadImages()
  } catch (err: any) {
    toast.error(err.message || t('admin.images.deleteFailed'))
  }
}

onMounted(() => {
  loadImages()
})
onActivated(() => {
  if (active) return
  active = true
  void loadImages(true)
})
onDeactivated(pauseDownloads)
onBeforeUnmount(pauseDownloads)
</script>

<template>
  <div class="kawaii-page nimbus-view space-y-6">
    <!-- Header -->
    <header class="flex items-center justify-between gap-4 border-b border-themed pb-5">
      <h1 class="text-xl font-semibold text-themed sm:text-2xl">{{ t('admin.images.title') }}</h1>
      <button type="button" class="btn-primary min-h-11 shrink-0 whitespace-nowrap" @click="openCreateModal">
        <svg class="h-4 w-4" fill="none" stroke="currentColor" viewBox="0 0 24 24">
          <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M12 4v16m8-8H4" />
        </svg>
        {{ t('admin.images.create') }}
      </button>
    </header>

    <!-- Loading -->
    <div v-if="loading" class="card p-12 text-center">
      <div class="loading-spinner w-8 h-8 mx-auto"></div>
      <p class="text-themed-muted mt-4">{{ t('common.loading') }}</p>
    </div>

    <template v-else>
      <!-- Architecture Tabs -->
      <div class="flex flex-wrap gap-2">
        <button
          v-for="tab in architectureTabs"
          :key="tab.value"
          type="button"
          class="inline-flex min-h-11 items-center gap-2 rounded-lg border px-3.5 py-2 text-sm font-medium transition-colors"
          :class="activeArchitecture === tab.value
            ? 'border-gray-900 bg-gray-100 text-gray-950 dark:border-gray-100 dark:bg-gray-900 dark:text-gray-50'
            : 'border-themed bg-themed-surface text-themed-muted hover:bg-themed-hover hover:text-themed'"
          @click="activeArchitecture = tab.value"
        >
          <span>{{ tab.labelKey ? t(tab.labelKey) : tab.label }}</span>
          <span
            class="rounded-full px-1.5 py-0.5 font-mono text-2xs tabular-nums"
            :class="activeArchitecture === tab.value
              ? 'bg-themed-secondary text-themed'
              : 'bg-themed-secondary text-themed-muted'"
          >
            {{ getArchitectureCount(tab.value) }}
          </span>
        </button>
      </div>

      <!-- Images List -->
      <div v-if="loadError && images.length > 0" role="alert" class="card flex flex-wrap items-center justify-between gap-3 px-4 py-3 text-sm">
        <span class="text-rose-600 dark:text-rose-400">{{ loadError }}</span>
        <button type="button" class="btn-secondary min-h-11" @click="loadImages(false)">
          {{ t('common.retry') }}
        </button>
      </div>
      <div v-if="filteredImages.length === 0" class="card p-12 text-center text-themed-muted">
        <template v-if="loadError && images.length === 0">
          <p role="alert" class="text-sm font-medium text-rose-600 dark:text-rose-400">{{ loadError }}</p>
          <button type="button" class="btn-secondary mt-4 min-h-11" @click="loadImages(false)">
            {{ t('common.retry') }}
          </button>
        </template>
        <template v-else>
          <span class="mx-auto mb-3 flex h-11 w-11 items-center justify-center rounded-full bg-themed-secondary text-themed-faint">
            <svg class="h-5 w-5" fill="none" stroke="currentColor" viewBox="0 0 24 24">
              <path stroke-linecap="round" stroke-linejoin="round" stroke-width="1.5" d="M2.25 15.75l5.159-5.159a2.25 2.25 0 013.182 0l5.159 5.159m-1.5-1.5l1.409-1.409a2.25 2.25 0 013.182 0l2.909 2.909M18 15.75h.008v.008H18v-.008zM6 6h12a2.25 2.25 0 012.25 2.25v9A2.25 2.25 0 0118 19.5H6a2.25 2.25 0 01-2.25-2.25v-9A2.25 2.25 0 016 6z" />
            </svg>
          </span>
          {{ images.length === 0 ? t('admin.images.noImages') : t('admin.images.noImagesForArchitecture') }}
        </template>
      </div>

      <template v-else>
        <div class="space-y-3 lg:hidden">
          <div
            v-for="image in filteredImages"
            :key="image.id"
            class="card p-4"
          >
            <div class="flex items-start justify-between gap-3">
              <div class="flex min-w-0 items-center gap-3">
                <DistroIcon class="image-distro-icon" :distro="image.icon" :size="32" />
                <div class="min-w-0">
                  <div class="break-words text-sm font-medium text-themed" :title="image.name">{{ image.name }}</div>
                  <div class="truncate font-mono text-xs text-themed-muted" :title="image.remoteAlias">{{ image.remoteAlias }}</div>
                </div>
              </div>
              <span
                class="shrink-0 px-2 py-1 text-xs rounded-full"
                :class="themeStore.isDark ? 'bg-gray-800 text-gray-300' : 'bg-gray-100 text-gray-700'"
              >
                {{ image.hidden ? t('admin.images.statusHidden') : t('admin.images.statusVisible') }}
              </span>
            </div>

            <div class="mt-4 grid grid-cols-3 gap-2 text-sm">
              <div>
                <div class="text-xs text-themed-muted">{{ t('admin.images.fields.architecture') }}</div>
                <span
                  class="mt-1 inline-flex items-center rounded-full px-1.5 py-1 text-xs font-medium"
                  :class="getArchitectureBadgeClass(image.architecture)"
                >
                  {{ image.architecture }}
                </span>
              </div>
              <div>
                <div class="text-xs text-themed-muted">{{ t('admin.images.fields.instanceType') }}</div>
                <span
                  class="mt-1 inline-flex items-center rounded-full px-1.5 py-1 text-xs font-medium"
                  :class="getInstanceTypeBadgeClass(image.instanceType)"
                >
                  {{ image.instanceType === 'container' ? t('admin.images.typeContainer') : image.instanceType === 'vm' ? t('admin.images.typeVm') : t('admin.images.typeBoth') }}
                </span>
              </div>
              <div>
                <div class="text-xs text-themed-muted">{{ t('admin.images.fields.sortOrder') }}</div>
                <div class="mt-1 text-themed">{{ image.sortOrder }}</div>
              </div>
            </div>

            <div class="mt-4 flex items-start justify-between gap-3 border-t border-themed pt-3">
              <SystemImageDownloadControl class="min-w-0 flex-1" :download="image.download" :name="image.name" :busy="Boolean(pendingDownloads[image.id])" @download="downloadImage(image)" />
              <div class="flex shrink-0 items-center gap-1">
              <button
                type="button" class="inline-flex min-h-11 min-w-11 items-center justify-center rounded transition-colors"
                :class="themeStore.isDark ? 'hover:bg-gray-800' : 'hover:bg-gray-100'"
                :title="image.hidden ? t('admin.images.show') : t('admin.images.hide')"
                @click="toggleHidden(image)"
              >
                <svg v-if="image.hidden" class="w-4 h-4 text-themed-muted" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                  <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M15 12a3 3 0 11-6 0 3 3 0 016 0z" />
                  <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M2.458 12C3.732 7.943 7.523 5 12 5c4.478 0 8.268 2.943 9.542 7-1.274 4.057-5.064 7-9.542 7-4.477 0-8.268-2.943-9.542-7z" />
                </svg>
                <svg v-else class="w-4 h-4 text-themed-muted" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                  <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M13.875 18.825A10.05 10.05 0 0112 19c-4.478 0-8.268-2.943-9.543-7a9.97 9.97 0 011.563-3.029m5.858.908a3 3 0 114.243 4.243M9.878 9.878l4.242 4.242M9.88 9.88l-3.29-3.29m7.532 7.532l3.29 3.29M3 3l3.59 3.59m0 0A9.953 9.953 0 0112 5c4.478 0 8.268 2.943 9.543 7a10.025 10.025 0 01-4.132 5.411m0 0L21 21" />
                </svg>
              </button>
              <button
                type="button" class="inline-flex min-h-11 min-w-11 items-center justify-center rounded transition-colors"
                :class="themeStore.isDark ? 'hover:bg-gray-800' : 'hover:bg-gray-100'"
                :title="t('common.edit')"
                @click="openEditModal(image)"
              >
                <svg class="w-4 h-4 text-themed-muted" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                  <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M11 5H6a2 2 0 00-2 2v11a2 2 0 002 2h11a2 2 0 002-2v-5m-1.414-9.414a2 2 0 112.828 2.828L11.828 15H9v-2.828l8.586-8.586z" />
                </svg>
              </button>
              <button
                type="button" class="inline-flex min-h-11 min-w-11 items-center justify-center rounded transition-colors"
                :class="themeStore.isDark ? 'hover:bg-rose-900/50' : 'hover:bg-rose-50'"
                :title="t('common.delete')"
                @click="deleteImage(image)"
              >
                <svg class="w-4 h-4 text-error" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                  <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M19 7l-.867 12.142A2 2 0 0116.138 21H7.862a2 2 0 01-1.995-1.858L5 7m5 4v6m4-6v6m1-10V4a1 1 0 00-1-1h-4a1 1 0 00-1 1v3M4 7h16" />
                </svg>
              </button>
              </div>
            </div>
          </div>
        </div>

        <div class="card hidden overflow-hidden lg:block">
          <table class="w-full table-fixed">
            <thead>
              <!-- 6 + 22 + 12 + 10 + 18 + 6 + 8 + 18 = 100%. -->
              <tr class="border-b border-themed text-left text-xs font-medium text-themed-muted">
                <th scope="col" class="w-[6%] px-2 py-3">{{ t('admin.images.fields.icon') }}</th>
                <th scope="col" class="w-[22%] px-3 py-3">{{ t('admin.images.fields.name') }}</th>
                <th scope="col" class="w-[12%] px-2 py-3">{{ t('admin.images.fields.architecture') }}</th>
                <th scope="col" class="w-[10%] px-2 py-3">{{ t('admin.images.fields.instanceType') }}</th>
                <th scope="col" class="w-[18%] px-3 py-3">{{ t('admin.images.cache.title') }}</th>
                <th scope="col" class="w-[6%] px-2 py-3 text-right">{{ t('admin.images.fields.sortOrder') }}</th>
                <th scope="col" class="w-[8%] px-2 py-3">{{ t('admin.images.fields.status') }}</th>
                <th scope="col" class="w-[18%] px-3 py-3 text-right">{{ t('common.actions') }}</th>
              </tr>
            </thead>
            <tbody class="divide-y divide-themed">
              <tr
                v-for="image in filteredImages"
                :key="image.id"
                class="transition-colors hover:bg-themed-hover"
              >
                <td class="px-2 py-3">
                  <DistroIcon class="image-distro-icon" :distro="image.icon" :size="24" />
                </td>
                <td class="px-3 py-3">
                  <div class="truncate text-sm font-medium text-themed" :title="image.name">{{ image.name }}</div>
                  <div class="mt-1 truncate font-mono text-xs text-themed-muted" :title="image.remoteAlias">{{ image.remoteAlias }}</div>
                </td>
                <td class="px-2 py-3">
                  <span
                    class="text-xs text-themed-muted"
                  >
                    {{ image.architecture }}
                  </span>
                </td>
                <td class="px-2 py-3">
                  <span
                    class="text-xs text-themed-muted"
                  >
                    {{ image.instanceType === 'container' ? t('admin.images.typeContainer') : image.instanceType === 'vm' ? t('admin.images.typeVm') : t('admin.images.typeBoth') }}
                  </span>
                </td>
                <td class="px-3 py-3">
                  <SystemImageDownloadControl :download="image.download" :name="image.name" :busy="Boolean(pendingDownloads[image.id])" @download="downloadImage(image)" />
                </td>
                <td class="px-2 py-3 text-right text-sm tabular-nums text-themed-muted">{{ image.sortOrder }}</td>
                <td class="px-2 py-3">
                  <span
                    class="block truncate text-xs text-themed-muted"
                    :title="image.hidden ? t('admin.images.statusHidden') : t('admin.images.statusVisible')"
                  >
                    {{ image.hidden ? t('admin.images.statusHidden') : t('admin.images.statusVisible') }}
                  </span>
                </td>
                <td class="px-3 py-3 text-right">
                  <div class="flex flex-wrap items-center justify-end gap-1">
                    <button
                      type="button" class="inline-flex min-h-11 min-w-11 items-center justify-center rounded transition-colors"
                      :class="themeStore.isDark ? 'hover:bg-gray-800' : 'hover:bg-gray-100'"
                      :title="image.hidden ? t('admin.images.show') : t('admin.images.hide')"
                      @click="toggleHidden(image)"
                    >
                      <svg v-if="image.hidden" class="w-4 h-4 text-themed-muted" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                        <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M15 12a3 3 0 11-6 0 3 3 0 016 0z" />
                        <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M2.458 12C3.732 7.943 7.523 5 12 5c4.478 0 8.268 2.943 9.542 7-1.274 4.057-5.064 7-9.542 7-4.477 0-8.268-2.943-9.542-7z" />
                      </svg>
                      <svg v-else class="w-4 h-4 text-themed-muted" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                        <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M13.875 18.825A10.05 10.05 0 0112 19c-4.478 0-8.268-2.943-9.543-7a9.97 9.97 0 011.563-3.029m5.858.908a3 3 0 114.243 4.243M9.878 9.878l4.242 4.242M9.88 9.88l-3.29-3.29m7.532 7.532l3.29 3.29M3 3l3.59 3.59m0 0A9.953 9.953 0 0112 5c4.478 0 8.268 2.943 9.543 7a10.025 10.025 0 01-4.132 5.411m0 0L21 21" />
                      </svg>
                    </button>
                    <button
                      type="button" class="inline-flex min-h-11 min-w-11 items-center justify-center rounded transition-colors"
                      :class="themeStore.isDark ? 'hover:bg-gray-800' : 'hover:bg-gray-100'"
                      :title="t('common.edit')"
                      @click="openEditModal(image)"
                    >
                      <svg class="w-4 h-4 text-themed-muted" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                        <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M11 5H6a2 2 0 00-2 2v11a2 2 0 002 2h11a2 2 0 002-2v-5m-1.414-9.414a2 2 0 112.828 2.828L11.828 15H9v-2.828l8.586-8.586z" />
                      </svg>
                    </button>
                    <button
                      type="button" class="inline-flex min-h-11 min-w-11 items-center justify-center rounded transition-colors"
                      :class="themeStore.isDark ? 'hover:bg-rose-900/50' : 'hover:bg-rose-50'"
                      :title="t('common.delete')"
                      @click="deleteImage(image)"
                    >
                      <svg class="w-4 h-4 text-error" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                        <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M19 7l-.867 12.142A2 2 0 0116.138 21H7.862a2 2 0 01-1.995-1.858L5 7m5 4v6m4-6v6m1-10V4a1 1 0 00-1-1h-4a1 1 0 00-1 1v3M4 7h16" />
                      </svg>
                    </button>
                  </div>
                </td>
              </tr>
            </tbody>
          </table>
        </div>
      </template>
    </template>

    <!-- Modal -->
    <Teleport to="body">
      <div
        v-if="showModal"
        class="image-cache-editor fixed inset-0 z-50 flex items-center justify-center p-3 sm:p-4"
        @keydown.esc="!saving && (showModal = false)"
      >
        <div class="absolute inset-0 bg-black/50" @click="showModal = false"></div>
        <form
          class="image-cache-editor-dialog relative flex max-h-[calc(100dvh-1.5rem)] w-full max-w-lg flex-col overflow-hidden rounded-xl border border-themed bg-themed-surface shadow-2xl sm:max-h-[calc(100dvh-2rem)]"
          role="dialog"
          aria-modal="true"
          aria-labelledby="image-editor-modal-title"
          @submit.prevent="saveImage"
        >
          <div class="shrink-0 border-b border-themed px-4 py-3.5 sm:px-6 sm:py-4">
            <h3 id="image-editor-modal-title" class="text-base font-semibold text-themed">{{ modalTitle }}</h3>
          </div>

          <div class="image-cache-editor-body min-h-0 flex-1 space-y-4 overflow-y-auto overscroll-contain px-4 py-4 sm:px-6 sm:py-5">
            <div>
              <label class="block text-xs text-themed-muted mb-1.5">{{ t('admin.images.fields.name') }} *</label>
              <input v-model="form.name" type="text" class="input" :placeholder="t('admin.images.placeholder.name')" />
            </div>

            <div>
              <label class="block text-xs text-themed-muted mb-1.5">{{ t('admin.images.fields.remoteAlias') }} *</label>
              <input v-model="form.remoteAlias" type="text" class="input font-mono" :placeholder="t('admin.images.placeholder.remoteAlias')" />
              <p class="text-xs text-themed-muted mt-1">{{ t('admin.images.hint.remoteAlias') }}</p>
            </div>

            <div class="grid grid-cols-2 gap-4">
              <div class="min-w-0">
                <label class="block text-xs text-themed-muted mb-1.5">{{ t('admin.images.fields.osType') }}</label>
                <input v-model="form.osType" type="text" class="input" />
              </div>
              <div class="min-w-0">
                <label class="block text-xs text-themed-muted mb-1.5">{{ t('admin.images.fields.architecture') }}</label>
                <select v-model="form.architecture" class="input">
                  <option v-for="option in architectureOptions" :key="option.value" :value="option.value">
                    {{ option.label }}
                  </option>
                </select>
              </div>
            </div>

            <div>
              <label class="block text-xs text-themed-muted mb-1.5">{{ t('admin.images.fields.instanceType') }}</label>
              <select v-model="form.instanceType" class="input">
                <option value="both">{{ t('admin.images.typeBoth') }}</option>
                <option value="container">{{ t('admin.images.typeContainer') }}</option>
                <option value="vm">{{ t('admin.images.typeVm') }}</option>
              </select>
              <p class="text-xs text-themed-muted mt-1">{{ t('admin.images.hint.instanceType') }}</p>
            </div>

            <div>
              <label class="block text-xs text-themed-muted mb-1.5">{{ t('admin.images.fields.icon') }} *</label>
              <select v-model="form.icon" class="input">
                <option value="">{{ t('admin.images.placeholder.icon') }}</option>
                <option v-for="icon in iconOptions" :key="icon" :value="icon">{{ icon }}</option>
              </select>
            </div>

            <div>
              <label class="block text-xs text-themed-muted mb-1.5">{{ t('admin.images.fields.sortOrder') }}</label>
              <input v-model.number="form.sortOrder" type="number" class="input" min="0" />
              <p class="text-xs text-themed-muted mt-1">{{ t('admin.images.hint.sortOrder') }}</p>
            </div>

            <div class="flex items-center gap-2">
              <input :id="'hidden'" v-model="form.hidden" type="checkbox" class="w-4 h-4 rounded" />
              <label :for="'hidden'" class="text-sm text-themed-secondary cursor-pointer">{{ t('admin.images.fields.hidden') }}</label>
            </div>
          </div>

          <div class="flex shrink-0 justify-end gap-3 border-t border-themed bg-themed-surface px-4 py-3.5 sm:px-6 sm:py-4">
            <button type="button" class="btn-secondary min-h-11" @click="showModal = false">{{ t('common.cancel') }}</button>
            <button type="submit" class="btn-primary min-h-11" :disabled="saving">
              <span v-if="saving" class="loading-spinner w-4 h-4 mr-2"></span>
              {{ isEditMode ? t('common.save') : t('common.create') }}
            </button>
          </div>
        </form>
      </div>
    </Teleport>
  </div>
</template>

<style scoped>
:global(.kawaii-app-shell.kawaii-route-admin-images),
.image-cache-editor {
  --kawaii-bg: #ffffff;
  --kawaii-surface: #ffffff;
  --kawaii-surface-soft: #f5f5f5;
  --kawaii-line: #e5e5e5;
  --kawaii-line-strong: #d4d4d4;
  --kawaii-text: #111111;
  --kawaii-muted: #606060;
  --kawaii-faint: #666666;
  --kawaii-primary: #111111;
  --kawaii-primary-strong: #000000;
  --kawaii-lavender: var(--kawaii-primary);
  --kawaii-pink: var(--kawaii-primary);
  --kawaii-shadow: none;
}
:global(.dark .kawaii-app-shell.kawaii-route-admin-images),
:global(.dark .image-cache-editor) {
  --kawaii-bg: #000000;
  --kawaii-surface: #111111;
  --kawaii-surface-soft: #171717;
  --kawaii-line: #2e2e2e;
  --kawaii-line-strong: #444444;
  --kawaii-text: #ffffff;
  --kawaii-muted: #b4b4b4;
  --kawaii-faint: #949494;
  --kawaii-primary: #ffffff;
  --kawaii-primary-strong: #eeeeee;
}
:global(.kawaii-route-admin-images .kawaii-topbar.nimbus-topbar) {
  background: var(--kawaii-surface) !important;
  backdrop-filter: none !important;
  -webkit-backdrop-filter: none !important;
}
:global(.kawaii-route-admin-images .nimbus-brand-logo) {
  background: var(--kawaii-surface-soft) !important;
  box-shadow: none !important;
}
:global(.kawaii-route-admin-images .nimbus-footer) { padding-inline: 16px; }
:global(.kawaii-route-admin-images .nimbus-group-label) {
  font-family: inherit;
  letter-spacing: normal;
  color: var(--kawaii-muted);
}
.nimbus-view :deep(.card) {
  background: var(--kawaii-surface) !important;
  background-image: none !important;
  box-shadow: none !important;
  backdrop-filter: none !important;
  -webkit-backdrop-filter: none !important;
}
.nimbus-view :deep(thead) { background: none !important; }
.nimbus-view :deep(.card)::before,
.nimbus-view :deep(.card)::after { display: none !important; }
.nimbus-view :deep(.btn-primary),
.image-cache-editor :deep(.btn-primary) {
  color: var(--kawaii-surface) !important;
  background: var(--kawaii-text) !important;
  box-shadow: none !important;
}
.nimbus-view :deep(.btn-primary)::before,
.nimbus-view :deep(.btn-primary)::after,
.image-cache-editor :deep(.btn-primary)::before,
.image-cache-editor :deep(.btn-primary)::after { display: none !important; }
.image-cache-editor {
  height: 100vh;
  height: 100dvh;
  max-height: 100vh;
  max-height: 100dvh;
}
.image-cache-editor-dialog {
  max-height: calc(100vh - 1.5rem);
  max-height: calc(100dvh - 1.5rem);
}
@media (min-width: 640px) {
  .image-cache-editor-dialog {
    max-height: calc(100vh - 2rem);
    max-height: calc(100dvh - 2rem);
  }
}
.nimbus-view :deep(.image-distro-icon) { filter: grayscale(1); }
:global(.dark .kawaii-route-admin-images .image-distro-icon) { filter: grayscale(1) brightness(1.8); }
.nimbus-view h1 { font-weight: 600; }

@media (prefers-reduced-motion: reduce) {
  .nimbus-view *,
  .nimbus-view *::before,
  .nimbus-view *::after,
  .image-cache-editor *,
  .image-cache-editor *::before,
  .image-cache-editor *::after {
    transition-duration: 0.001ms !important;
    animation-duration: 0.001ms !important;
  }
}
</style>
