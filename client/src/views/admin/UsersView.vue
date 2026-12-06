<script setup>
import { ref, computed, onMounted, onActivated, onDeactivated, onUnmounted, watch } from 'vue'
import { useRouter } from 'vue-router'
import { useI18n } from 'vue-i18n'
import api from '@/api/admin'
import SkeletonLoader from '@/components/SkeletonLoader.vue'
import UserAvatar from '@/components/UserAvatar.vue'
import AdminUserEmailModal from '@/components/admin/AdminUserEmailModal.vue'
import VipLevelRulesEditor from '@/components/admin/VipLevelRulesEditor.vue'
import VipBenefitHallSettings from '@/components/admin/VipBenefitHallSettings.vue'
import { useToast } from '@/stores/toast'
import { useThemeStore } from '@/stores/theme'
import { useAuthStore } from '@/stores/auth'
import { normalizeCountryName } from '@/utils/countryDisplay'
import { instancesPath } from '@/utils/app-paths'

const { t } = useI18n()
const router = useRouter()
const toast = useToast()
const themeStore = useThemeStore()
const authStore = useAuthStore()
const normalizedCountryLabels = computed(() => ({
  mainlandChina: t('common.countries.cn'),
  hongKong: t('common.countries.hk'),
  macau: t('common.countries.mo'),
  taiwan: t('common.countries.tw')
}))

// Tab 切换
const activeTab = ref('users')

// 用户数据
const USER_SEARCH_FIELDS = ['username', 'id', 'email']
const USER_SEARCH_FIELD_OPTIONS = [
  { value: 'username', label: 'admin.users.searchFieldUsername' },
  { value: 'id', label: 'admin.users.searchFieldId' },
  { value: 'email', label: 'admin.users.searchFieldEmail' }
]
const users = ref([])
const usersLoading = ref(true)
const usersLoaded = ref(false)
const userSearch = ref('')
const userSearchFields = ref([...USER_SEARCH_FIELDS])
const userSearchExact = ref(false)
const userPage = ref(1)
const userPageSize = ref(100)
const userTotal = ref(0)
const userTotalPages = ref(0)

// 邀请码数据
const invites = ref([])
const invitesLoading = ref(false)
const invitesPage = ref(1)
const invitesPageSize = ref(100)
const invitesTotal = ref(0)
const invitesTotalPages = ref(1)
const inviteStatusFilter = ref('all')
const inviteStatusFilterOptions = computed(() => [
  { value: 'all', label: t('admin.users.inviteFilterAll') },
  { value: 'unused', label: t('admin.users.inviteFilterUnused') },
  { value: 'used', label: t('admin.users.inviteFilterUsed') }
])

// 生成邀请码弹窗
const showInviteModal = ref(false)
const showGenerateModal = ref(false)  // 生成前的配置弹窗
const showCreateUserModal = ref(false)
const createUserSubmitting = ref(false)
const createUserError = ref('')
const createUserForm = ref({ username: '', email: '', role: 'user', status: 'active', verifyEmail: true })
const createUserResult = ref(null)
const initialPasswordCopied = ref(false)
const inviteExpireDays = ref(7)  // 默认7天过期
const inviteCount = ref(1)  // 生成数量
const newInviteCode = ref('')
const newInviteCodes = ref([])  // 批量生成的邀请码
const newInviteExpiresAt = ref('')
const inviteGenerating = ref(false)
const copied = ref(false)

// 重置密码弹窗
const showResetPasswordModal = ref(false)
const resetPasswordUser = ref(null)
const resetPasswordForm = ref({ password: '', confirmPassword: '' })
const resetPasswordLoading = ref(false)

// 取消2FA弹窗
const showDisable2FAModal = ref(false)
const disable2FAUser = ref(null)
const disable2FALoading = ref(false)

// 解绑GitHub弹窗
const showUnbindGitHubModal = ref(false)
const unbindGitHubUser = ref(null)
const unbindGitHubLoading = ref(false)

// 登录记录弹窗
const showLoginRecordsModal = ref(false)
const loginRecordsUser = ref(null)
const loginRecords = ref([])
const loginRecordsLoading = ref(false)
const loginRecordsPage = ref(1)
const loginRecordsPageSize = ref(50)
const loginRecordsTotal = ref(0)
const loginRecordsTotalPages = ref(1)

// 发送站内信弹窗
const showSendMessageModal = ref(false)
const sendMessageUser = ref(null)
const sendMessageForm = ref({ title: '', content: '' })
const sendMessageLoading = ref(false)

// 用户余额详情弹窗（包含余额、明细、充值记录、调整余额）
const showBalanceModal = ref(false)
const balanceUser = ref(null)
const balanceTab = ref('overview')  // 'overview' | 'logs' | 'recharge' | 'adjust'
const balanceInfo = ref({ balance: 0, totalRecharge: 0, totalConsume: 0 })
const balanceInfoLoading = ref(false)
const balanceLogs = ref([])
const balanceLogsLoading = ref(false)
const balanceLogsPage = ref(1)
const balanceLogsPageSize = ref(100)
const balanceLogsTotal = ref(0)
const balanceLogsTotalPages = ref(1)
const balanceLogsShowLotteryGiftOnly = ref(false) // 抽奖赠送筛选
const rechargeRecords = ref([])
const rechargeRecordsLoading = ref(false)
const rechargeRecordsPage = ref(1)
const rechargeRecordsPageSize = ref(100)
const rechargeRecordsTotal = ref(0)
const rechargeRecordsTotalPages = ref(1)
const adjustBalanceForm = ref({
  type: 'add',  // 'add' | 'deduct'
  amount: '',
  reason: ''
})
const adjustBalanceLoading = ref(false)
const adjustBalanceError = ref('')

const dialogsActive = ref(false)
const dialogSession = computed(() => {
  if (!authStore.token || !authStore.isAdmin) return ''
  let identity = authStore.token
  try {
    const payload = JSON.parse(atob(identity.split('.')[1].replace(/-/g, '+').replace(/_/g, '/')))
    if (typeof payload.sid === 'string') identity = payload.sid
  } catch { /* Legacy tokens retain their complete identity. */ }
  return `${authStore.user?.id}:${identity}`
})
const dialogsAvailable = computed(() => dialogsActive.value && activeTab.value === 'users' && !!dialogSession.value)
const emailUser = ref(null)
watch([dialogsAvailable, dialogSession], () => { emailUser.value = null }, { flush: 'sync' })
function openEmailModal(user) {
  if (dialogsAvailable.value && user.id !== authStore.user?.id) emailUser.value = { id: user.id, username: user.username }
}
function emailChanged(result) {
  if (!dialogsAvailable.value || emailUser.value?.id !== result.userId) return
  const user = users.value.find(user => user.id === result.userId)
  if (user) user.email = result.email
  toast.success(t('adminUserEmail.success'))
  void loadUsers()
}
const balanceDialogGeneration = ref(0), loginDialogGeneration = ref(0)
const balanceContext = computed(() => [dialogsAvailable.value, dialogSession.value, showBalanceModal.value, balanceDialogGeneration.value, balanceUser.value?.id, balanceTab.value])
const loginContext = computed(() => [dialogsAvailable.value, dialogSession.value, showLoginRecordsModal.value, loginDialogGeneration.value, loginRecordsUser.value?.id, loginRecordsPage.value, loginRecordsPageSize.value])
onMounted(() => { dialogsActive.value = true })
onActivated(() => { dialogsActive.value = true })
onDeactivated(() => { dialogsActive.value = false })
onUnmounted(() => { dialogsActive.value = false; clearTimeout(searchTimer) })
watch([dialogsAvailable, dialogSession], () => { showBalanceModal.value = false; showLoginRecordsModal.value = false }, { flush: 'sync' })

// Every read owns its request sequence and current dialog context, including ABA changes.
function dialogReadState(context, loading, reset) {
  let requestId = 0
  const error = ref('')
  const key = computed(() => JSON.stringify(context()))
  watch(key, () => { requestId += 1; loading.value = false; error.value = ''; reset() }, { flush: 'sync' })
  return { error, async run(available, fetch, apply) {
    if (!available()) return
    const id = ++requestId, snapshot = key.value
    const current = () => available() && id === requestId && snapshot === key.value
    loading.value = true; error.value = ''
    try {
      const result = await fetch()
      if (current()) apply(result)
    } catch (err) {
      if (current()) error.value = err?.message || t('admin.users.loadFailed')
    } finally { if (current()) loading.value = false }
  } }
}
const balanceRead = dialogReadState(() => balanceContext.value, balanceInfoLoading, () => { balanceInfo.value = { balance: 0, totalRecharge: 0, totalConsume: 0 } })
const logsRead = dialogReadState(() => [...balanceContext.value, balanceLogsPage.value, balanceLogsPageSize.value, balanceLogsShowLotteryGiftOnly.value], balanceLogsLoading,
  () => { balanceLogs.value = []; balanceLogsTotal.value = 0; balanceLogsTotalPages.value = 1 })
const rechargeRead = dialogReadState(() => [...balanceContext.value, rechargeRecordsPage.value, rechargeRecordsPageSize.value], rechargeRecordsLoading,
  () => { rechargeRecords.value = []; rechargeRecordsTotal.value = 0; rechargeRecordsTotalPages.value = 1 })
const loginRead = dialogReadState(() => loginContext.value, loginRecordsLoading,
  () => { loginRecords.value = []; loginRecordsTotal.value = 0; loginRecordsTotalPages.value = 1 })
const balanceInfoError = balanceRead.error, balanceLogsError = logsRead.error, rechargeRecordsError = rechargeRead.error, loginRecordsError = loginRead.error
const validDialogUser = user => Number.isSafeInteger(user?.id) && user.id > 0
const balanceReadable = tab => dialogsAvailable.value && showBalanceModal.value && validDialogUser(balanceUser.value) && balanceTab.value === tab
const balanceWriteScope = computed(() => JSON.stringify([dialogsAvailable.value, dialogSession.value, showBalanceModal.value, balanceDialogGeneration.value, balanceUser.value?.id]))
let balanceWriteGeneration = 0, balanceDraftGeneration = 0
watch(balanceWriteScope, () => { balanceWriteGeneration += 1; adjustBalanceError.value = '' }, { flush: 'sync' })
watch(() => [balanceTab.value, adjustBalanceForm.value.type, adjustBalanceForm.value.amount, adjustBalanceForm.value.reason], () => {
  balanceDraftGeneration += 1; adjustBalanceError.value = ''
}, { flush: 'sync' })
const balanceAdjustment = computed(() => {
  const { type, amount, reason } = adjustBalanceForm.value
  const text = typeof amount === 'string' ? amount.trim() : typeof amount === 'number' ? String(amount) : ''
  const value = Number(text)
  if (!['add', 'deduct'].includes(type) || !/^(?:\d+(?:\.\d{1,2})?|\.\d{1,2})$/.test(text) || !Number.isFinite(value) || value < 0.01 || value > 99999999.99) return null
  if (typeof reason !== 'string' || !reason.trim() || reason.trim().length > 500) return null
  return { amount: type === 'add' ? value : -value, remark: reason.trim() }
})
const canAdjustBalance = computed(() => balanceReadable('adjust') && !adjustBalanceLoading.value && !!balanceAdjustment.value)
const loginReadable = () => dialogsAvailable.value && showLoginRecordsModal.value && validDialogUser(loginRecordsUser.value)
function validDialogList(result, field, errorKey) {
  if (!result || !Array.isArray(result[field]) || !Number.isSafeInteger(result.total) || result.total < 0 ||
    !Number.isSafeInteger(result.page) || result.page < 1 || !Number.isSafeInteger(result.pageSize) || result.pageSize < 1 ||
    result[field].some(item => !Number.isSafeInteger(item?.id) || item.id <= 0)) throw new Error(t(errorKey))
}

// 用户积分调整弹窗
const showPointsModal = ref(false)
const pointsUser = ref(null)
const adjustPointsForm = ref({
  amount: '',
  reason: ''
})
const adjustPointsLoading = ref(false)
const adjustPointsError = ref('')
const pointsDialogGeneration = ref(0)
const pointsWriteScope = computed(() => JSON.stringify([dialogsAvailable.value, dialogSession.value, showPointsModal.value, pointsDialogGeneration.value, pointsUser.value?.id]))
let pointsWriteGeneration = 0, pointsDraftGeneration = 0
watch(pointsWriteScope, () => { pointsWriteGeneration += 1; adjustPointsError.value = '' }, { flush: 'sync' })
watch(() => [adjustPointsForm.value.amount, adjustPointsForm.value.reason], () => {
  pointsDraftGeneration += 1; adjustPointsError.value = ''
}, { flush: 'sync' })
watch([dialogsAvailable, dialogSession], () => { showPointsModal.value = false }, { flush: 'sync' })
const pointsAdjustment = computed(() => {
  const { amount, reason } = adjustPointsForm.value
  const text = typeof amount === 'string' ? amount.trim() : typeof amount === 'number' ? String(amount) : ''
  const value = Number(text)
  if (!/^-?\d+$/.test(text) || !Number.isSafeInteger(value) || value === 0 || Math.abs(value) > 1000000 || typeof reason !== 'string' || !reason.trim() || reason.trim().length > 200) return null
  return { amount: value, remark: reason.trim() }
})
const canAdjustPoints = computed(() => dialogsAvailable.value && showPointsModal.value && validDialogUser(pointsUser.value) && !adjustPointsLoading.value && !!pointsAdjustment.value)

// 托管余额弹窗
const showHostingBalanceModal = ref(false)
const hostingBalanceUser = ref(null)
const hostingBalanceTab = ref('overview')  // 'overview' | 'logs' | 'adjust'
const hostingBalanceInfo = ref({ available: 0, frozen: 0 })
const hostingBalanceInfoLoading = ref(false)
const hostingBalanceLogs = ref([])
const hostingBalanceLogsLoading = ref(false)
const hostingBalanceLogsPage = ref(1)
const hostingBalanceLogsPageSize = ref(50)
const hostingBalanceLogsTotal = ref(0)
const hostingBalanceLogsTotalPages = ref(1)
const adjustHostingBalanceForm = ref({
  type: 'available',  // 'available' | 'frozen'
  operation: 'add',   // 'add' | 'deduct'
  amount: '',
  reason: ''
})
const adjustHostingBalanceLoading = ref(false)
const adjustHostingBalanceError = ref('')
const hostingDialogGeneration = ref(0)
const hostingReadContext = computed(() => [dialogsAvailable.value, dialogSession.value, showHostingBalanceModal.value, hostingDialogGeneration.value, hostingBalanceUser.value?.id, hostingBalanceTab.value])
const hostingReadable = () => dialogsAvailable.value && showHostingBalanceModal.value && validDialogUser(hostingBalanceUser.value)
const hostingInfoRead = dialogReadState(() => hostingReadContext.value, hostingBalanceInfoLoading, () => { hostingBalanceInfo.value = { available: 0, frozen: 0 } })
const hostingLogsRead = dialogReadState(() => [...hostingReadContext.value, hostingBalanceLogsPage.value, hostingBalanceLogsPageSize.value], hostingBalanceLogsLoading,
  () => { hostingBalanceLogs.value = []; hostingBalanceLogsTotal.value = 0; hostingBalanceLogsTotalPages.value = 1 })
const hostingBalanceInfoError = hostingInfoRead.error, hostingBalanceLogsError = hostingLogsRead.error
watch([dialogsAvailable, dialogSession], () => { showHostingBalanceModal.value = false }, { flush: 'sync' })
function validateHostingRead(res) {
  if (res?.user?.id !== hostingBalanceUser.value.id || !['available', 'frozen'].every(key => typeof res[key] === 'number' && Number.isFinite(res[key])) || res.frozen < 0) throw new Error(t('admin.users.loadHostingLogsFailed'))
}
const hostingWriteScope = computed(() => JSON.stringify([dialogsAvailable.value, dialogSession.value, showHostingBalanceModal.value, hostingDialogGeneration.value, hostingBalanceUser.value?.id]))
let hostingWriteGeneration = 0, hostingDraftGeneration = 0
watch(hostingWriteScope, () => { hostingWriteGeneration += 1; adjustHostingBalanceError.value = '' }, { flush: 'sync' })
watch(() => [hostingBalanceTab.value, adjustHostingBalanceForm.value.type, adjustHostingBalanceForm.value.operation, adjustHostingBalanceForm.value.amount, adjustHostingBalanceForm.value.reason], () => {
  hostingDraftGeneration += 1; adjustHostingBalanceError.value = ''
}, { flush: 'sync' })
const hostingAdjustment = computed(() => {
  const { type, operation, amount, reason } = adjustHostingBalanceForm.value
  const text = typeof amount === 'string' ? amount.trim() : typeof amount === 'number' ? String(amount) : ''
  const value = Number(text)
  if (!['available', 'frozen'].includes(type) || !['add', 'deduct'].includes(operation) || !/^(?:\d+(?:\.\d{1,2})?|\.\d{1,2})$/.test(text) || !Number.isFinite(value) || value < 0.01 || value > 99999999.99 || typeof reason !== 'string' || !reason.trim() || reason.trim().length > 200) return null
  return { type, amount: operation === 'add' ? value : -value, reason: reason.trim() }
})
const canAdjustHostingBalance = computed(() => hostingReadable() && hostingBalanceTab.value === 'adjust' && !adjustHostingBalanceLoading.value && !!hostingAdjustment.value)

// 关联账号检测
const linkedAccountsData = ref(null)
const linkedAccountsLoading = ref(false)
const linkedAccountsDays = ref(90)
const linkedAccountsExpandedIP = ref(new Set())
const linkedAccountsExpandedEmail = ref(new Set())
const linkedAccountsExpandedUsername = ref(new Set())

const customerBaseUrl = computed(() => {
  const configuredUrl = import.meta.env.VITE_CUSTOMER_BASE_URL?.trim()
  return (configuredUrl || window.location.origin).replace(/\/+$/, '')
})

// 计算注册链接
const registerLink = computed(() => {
  return `${customerBaseUrl.value}/register/${newInviteCode.value}`
})
const normalizedUserSearchFields = computed(() => {
  return USER_SEARCH_FIELDS.filter(field => userSearchFields.value.includes(field))
})
const userReadContext = computed(() => JSON.stringify([dialogsAvailable.value, dialogSession.value, userPage.value, userPageSize.value, userSearch.value, normalizedUserSearchFields.value, userSearchExact.value]))
let userReadSequence = 0
watch(userReadContext, () => { userReadSequence += 1; usersLoading.value = false }, { flush: 'sync' })

onMounted(async () => {
  await loadUsers()
})

// 搜索防抖
let searchTimer = null
watch([userSearch, userSearchExact, () => normalizedUserSearchFields.value.join(',')], () => {
  clearTimeout(searchTimer)
  searchTimer = setTimeout(() => {
    userPage.value = 1
    loadUsers()
  }, 300)
})

async function loadUsers(acceptReceipt = () => true, { background = false } = {}) {
  if (!dialogsAvailable.value) return
  // Template handlers may pass their click event instead of an explicit receipt guard.
  const accept = typeof acceptReceipt === 'function' ? acceptReceipt : () => true
  const sequence = ++userReadSequence, context = userReadContext.value
  const current = () => dialogsAvailable.value && sequence === userReadSequence && context === userReadContext.value && accept()
  usersLoading.value = !background || !usersLoaded.value
  try {
    const response = await api.users.list({
      page: userPage.value,
      pageSize: userPageSize.value,
      search: userSearch.value,
      searchFields: normalizedUserSearchFields.value.join(','),
      exact: userSearchExact.value
    })
    if (!current()) return
    const totalPages = response.totalPages || 1
    if (background && userPage.value > totalPages) {
      userPage.value = totalPages
      return await loadUsers(accept, { background: true })
    }
    users.value = response.users || []
    usersLoaded.value = true
    for (const user of users.value) { deletingUsers.value[user.id] = user.deleting === true; if (user.deleting) watchUserCleanup(user.id) }
    userTotal.value = response.total || 0
    userTotalPages.value = totalPages
  } catch (err) {
    if (current()) toast.error(t('admin.users.loadFailed') + ': ' + err.message)
  } finally {
    if (sequence === userReadSequence) usersLoading.value = false
  }
}

async function loadInvites() {
  invitesLoading.value = true
  try {
    const response = await api.auth.getInvites({
      page: invitesPage.value,
      pageSize: invitesPageSize.value,
      ...(inviteStatusFilter.value !== 'all' ? { status: inviteStatusFilter.value } : {})
    })
    invites.value = response.invites || []
    invitesTotal.value = response.total || 0
    invitesTotalPages.value = response.totalPages || 1
    if (invitesPage.value > invitesTotalPages.value && invitesTotalPages.value > 0) {
      invitesPage.value = invitesTotalPages.value
      await loadInvites()
    }
  } finally {
    invitesLoading.value = false
  }
}

function switchTab(tab) {
  activeTab.value = tab
  if (tab === 'invites' && invites.value.length === 0) {
    loadInvites()
  }
  if (tab === 'linkedAccounts' && !linkedAccountsData.value) {
    loadLinkedAccounts()
  }
}

function openGenerateModal() {
  inviteExpireDays.value = 7
  inviteCount.value = 1
  showGenerateModal.value = true
}

async function generateInvite() {
  inviteGenerating.value = true
  try {
    // 构建请求参数
    const payload = {
      ...(inviteExpireDays.value > 0 ? { expiresInDays: inviteExpireDays.value } : {}),
      count: inviteCount.value
    }
    const response = await api.auth.generateInvite(payload)
    
    // 处理单个或批量返回
    if (response.codes) {
      newInviteCodes.value = response.codes
      newInviteCode.value = ''
    } else {
      newInviteCode.value = response.code
      newInviteCodes.value = []
    }
    newInviteExpiresAt.value = response.expiresAt
    
    showGenerateModal.value = false
    showInviteModal.value = true
    if (activeTab.value === 'invites') {
      loadInvites()
    }
  } catch (err) {
    toast.error(t('admin.users.generateFailed') + ': ' + err.message)
  } finally {
    inviteGenerating.value = false
  }
}

function openCreateUserModal() {
  createUserForm.value = { username: '', email: '', role: 'user', status: 'active', verifyEmail: true }
  createUserError.value = ''
  createUserResult.value = null
  initialPasswordCopied.value = false
  showCreateUserModal.value = true
}

function closeCreateUserModal() {
  showCreateUserModal.value = false
  createUserError.value = ''
  createUserResult.value = null
  initialPasswordCopied.value = false
}

async function submitCreateUser() {
  if (createUserSubmitting.value) return
  createUserError.value = ''
  createUserSubmitting.value = true
  const verifyEmail = createUserForm.value.verifyEmail
  try {
    const response = await api.users.create({
      username: createUserForm.value.username.trim(),
      email: createUserForm.value.email.trim(),
      role: createUserForm.value.role,
      status: createUserForm.value.status,
      verifyEmail
    })
    await loadUsers()
    if (verifyEmail) {
      showCreateUserModal.value = false
      if (response.emailSent) {
        toast.success(t('admin.users.createUserVerifyEmailSent'))
      } else {
        toast.error(t('admin.users.createUserEmailFailed'))
      }
      return
    }
    createUserResult.value = { user: response.user, initialPassword: response.initialPassword || '' }
  } catch (err) {
    createUserError.value = err.message || t('admin.users.createUserFailed')
  } finally {
    createUserSubmitting.value = false
  }
}

async function copyInitialPassword() {
  const password = createUserResult.value?.initialPassword || ''
  if (!password) return
  try {
    await navigator.clipboard.writeText(password)
  } catch {
    const input = document.createElement('textarea')
    input.value = password
    document.body.appendChild(input)
    input.select()
    document.execCommand('copy')
    document.body.removeChild(input)
  }
  initialPasswordCopied.value = true
  setTimeout(() => (initialPasswordCopied.value = false), 2000)
}

async function deleteInvite(invite) {
  if (!confirm(t('admin.users.confirmDeleteInvite', { code: invite.code }))) return
  
  try {
    await api.auth.deleteInvite(invite.id)
    if (invites.value.length === 1 && invitesPage.value > 1) {
      invitesPage.value = invitesPage.value - 1
    }
    await loadInvites()
    toast.success(t('admin.users.inviteDeleted'))
  } catch (err) {
    toast.error(t('admin.users.deleteFailed') + ': ' + err.message)
  }
}

async function copyCode() {
  // 获取要复制的内容
  const textToCopy = newInviteCodes.value.length > 0 
    ? newInviteCodes.value.join('\n')
    : newInviteCode.value
  
  try {
    await navigator.clipboard.writeText(textToCopy)
    copied.value = true
    setTimeout(() => copied.value = false, 2000)
  } catch {
    const input = document.createElement('textarea')
    input.value = textToCopy
    document.body.appendChild(input)
    input.select()
    document.execCommand('copy')
    document.body.removeChild(input)
    copied.value = true
    setTimeout(() => copied.value = false, 2000)
  }
}

function copyLink() {
  navigator.clipboard.writeText(registerLink.value).then(() => {
    copied.value = true
    setTimeout(() => copied.value = false, 2000)
  })
}

// 切换用户状态（封禁/解封）
const deletingUsers = ref({})
const cleanupErrors = ref({})
const cleanupTimers = new Map()
function watchUserCleanup(id) {
  if (cleanupTimers.has(id)) return
  const session = dialogSession.value
  const poll = async () => {
    cleanupTimers.delete(id)
    if (!dialogsAvailable.value || session !== dialogSession.value) return
    try {
      const status = await api.users.cleanupStatus(id)
      if (!dialogsAvailable.value || session !== dialogSession.value) return
      cleanupErrors.value[id] = status.error ? t('admin.users.deleteRetry') : ''
      if (status.status === 'done') { deletingUsers.value[id] = false; cleanupErrors.value[id] = ''; await loadUsers(() => session === dialogSession.value, { background: true }); return }
    } catch { cleanupErrors.value[id] = t('admin.users.deleteRetry') }
    if (dialogsAvailable.value && session === dialogSession.value) cleanupTimers.set(id, setTimeout(poll, 5000))
  }
  cleanupTimers.set(id,setTimeout(poll,1000))
}
watch(() => dialogsAvailable.value, available => {
  if (!available) { for (const timer of cleanupTimers.values()) clearTimeout(timer); cleanupTimers.clear() }
})
onUnmounted(()=>{for(const timer of cleanupTimers.values())clearTimeout(timer);cleanupTimers.clear()})
async function deleteUserAccount(user) {
  if (!dialogsAvailable.value || user.role === 'admin' || deletingUsers.value[user.id] && !cleanupErrors.value[user.id]) return
  if (!window.confirm(t('admin.users.confirmDeleteAccount', {name:user.username}))) return
  const session=dialogSession.value
  deletingUsers.value[user.id] = true
  try {
    await api.users.cleanup(user.id)
    if(!dialogsAvailable.value||session!==dialogSession.value)return
    toast.success(t('admin.users.deleteAccepted'))
    watchUserCleanup(user.id)
    await loadUsers(() => session === dialogSession.value, { background: true })
    const status = await api.users.cleanupStatus(user.id)
    if (!dialogsAvailable.value || session !== dialogSession.value) return
    if (status.status === 'done') await loadUsers(() => session === dialogSession.value, { background: true })
  } catch(error) {
    if(!dialogsAvailable.value||session!==dialogSession.value)return
    deletingUsers.value[user.id] = false
    cleanupErrors.value[user.id] = error.code === 'USER_CLEANUP_OWNED_SERVICES' ? t('admin.users.deleteOwnedServices') : error.message
    toast.error(cleanupErrors.value[user.id])
  }
}
async function toggleUserStatus(user) {
  const newStatus = user.status === 'active' ? 'banned' : 'active'
  
  const confirmMsg = newStatus === 'banned' 
    ? t('admin.users.confirmBan', { name: user.username })
    : t('admin.users.confirmUnban', { name: user.username })
  
  if (!confirm(confirmMsg)) return

  try {
    await api.users.updateStatus(user.id, newStatus)
    // 立即更新本地状态，提供即时反馈
    const idx = users.value.findIndex(u => u.id === user.id)
    if (idx !== -1) {
      users.value[idx] = { ...users.value[idx], status: newStatus }
    }
    toast.success(newStatus === 'banned' ? t('admin.users.userBanned') : t('admin.users.userUnbanned'))
  } catch (err) {
    toast.error(err.message)
    // 失败时重新加载以恢复正确状态
    await loadUsers()
  }
}

// 切换用户管理员角色
async function toggleUserRole(user) {
  const newRole = user.role === 'admin' ? 'user' : 'admin'

  if (newRole === 'admin' && user.status !== 'active') {
    toast.error(t('admin.users.onlyActiveCanBeAdmin'))
    return
  }

  const confirmMsg = newRole === 'admin'
    ? t('admin.users.confirmPromoteAdmin', { name: user.username })
    : t('admin.users.confirmDemoteAdmin', { name: user.username })

  if (!confirm(confirmMsg)) return

  try {
    await api.users.updateRole(user.id, newRole)
    const idx = users.value.findIndex(u => u.id === user.id)
    if (idx !== -1) {
      users.value[idx] = { ...users.value[idx], role: newRole }
    }
    toast.success(newRole === 'admin' ? t('admin.users.userPromotedAdmin') : t('admin.users.userDemotedAdmin'))
  } catch (err) {
    toast.error(err.details || err.message)
    await loadUsers()
  }
}

// 查看用户实例
function viewUserInstances(user) {
  router.push({ path: instancesPath(), query: { userId: user.id } })
}

// 打开重置密码确认弹窗
function openResetPasswordModal(user) {
  resetPasswordUser.value = user
  resetPasswordForm.value = { password: '', confirmPassword: '' }
  showResetPasswordModal.value = true
}

// 重置密码
async function resetPassword() {
  if (!resetPasswordForm.value.password || resetPasswordForm.value.password !== resetPasswordForm.value.confirmPassword) {
    toast.error(t('auth.passwordMismatch'))
    return
  }

  resetPasswordLoading.value = true
  
  try {
    await api.users.resetPassword(resetPasswordUser.value.id, resetPasswordForm.value.password)
    resetPasswordForm.value = { password: '', confirmPassword: '' }
    showResetPasswordModal.value = false
    toast.success(t('admin.users.passwordResetSuccess'))
  } catch (err) {
    toast.error(err.message)
  } finally {
    resetPasswordLoading.value = false
  }
}

// 打开取消2FA弹窗
function openDisable2FAModal(user) {
  disable2FAUser.value = user
  showDisable2FAModal.value = true
}

// 取消2FA
async function disable2FA() {
  disable2FALoading.value = true
  
  try {
    await api.users.disable2FA(disable2FAUser.value.id)
    showDisable2FAModal.value = false
    toast.success(t('admin.users.twoFADisabled'))
    await loadUsers()
  } catch (err) {
    toast.error(err.message)
  } finally {
    disable2FALoading.value = false
  }
}

// 打开解绑GitHub弹窗
function openUnbindGitHubModal(user) {
  unbindGitHubUser.value = user
  showUnbindGitHubModal.value = true
}

// 解绑GitHub
async function unbindGitHub() {
  unbindGitHubLoading.value = true
  
  try {
    await api.users.unbindOAuth(unbindGitHubUser.value.id, 'github')
    showUnbindGitHubModal.value = false
    toast.success(t('admin.users.githubUnbound'))
    await loadUsers()
  } catch (err) {
    toast.error(err.message)
  } finally {
    unbindGitHubLoading.value = false
  }
}

// 打开登录记录弹窗
async function openLoginRecordsModal(user) {
  if (!dialogsAvailable.value || !validDialogUser(user)) return
  loginDialogGeneration.value += 1
  loginRecordsUser.value = user
  loginRecordsPage.value = 1
  loginRecords.value = []
  showLoginRecordsModal.value = true
  await loadLoginRecords()
}

// 加载登录记录
async function loadLoginRecords() {
  return loginRead.run(loginReadable, () => api.users.getLoginRecords(loginRecordsUser.value.id, {
    page: loginRecordsPage.value, pageSize: loginRecordsPageSize.value
  }), response => {
    validDialogList(response, 'records', 'admin.users.loadLoginRecordsFailed')
    loginRecords.value = response.records
    loginRecordsTotal.value = response.total
    loginRecordsTotalPages.value = Math.max(1, Math.ceil(response.total / response.pageSize))
  })
}

// 加载关联账号检测数据
async function loadLinkedAccounts() {
  linkedAccountsLoading.value = true
  try {
    const response = await api.users.detectLinkedAccounts(linkedAccountsDays.value)
    linkedAccountsData.value = response
    // 重置展开状态
    linkedAccountsExpandedIP.value = new Set()
    linkedAccountsExpandedEmail.value = new Set()
    linkedAccountsExpandedUsername.value = new Set()
  } catch (err) {
    toast.error(t('admin.users.loadLinkedAccountsFailed') + ': ' + err.message)
  } finally {
    linkedAccountsLoading.value = false
  }
}

// 切换IP组展开状态
function toggleIPGroup(ip) {
  if (linkedAccountsExpandedIP.value.has(ip)) {
    linkedAccountsExpandedIP.value.delete(ip)
  } else {
    linkedAccountsExpandedIP.value.add(ip)
  }
}

// 切换邮箱组展开状态
function toggleEmailGroup(pattern) {
  if (linkedAccountsExpandedEmail.value.has(pattern)) {
    linkedAccountsExpandedEmail.value.delete(pattern)
  } else {
    linkedAccountsExpandedEmail.value.add(pattern)
  }
}

// 切换用户名组展开状态
function toggleUsernameGroup(pattern) {
  if (linkedAccountsExpandedUsername.value.has(pattern)) {
    linkedAccountsExpandedUsername.value.delete(pattern)
  } else {
    linkedAccountsExpandedUsername.value.add(pattern)
  }
}

// 打开发送站内信弹窗
function openSendMessageModal(user) {
  sendMessageUser.value = user
  sendMessageForm.value = { title: '', content: '' }
  showSendMessageModal.value = true
}

// 发送站内信
async function sendMessage() {
  if (!sendMessageUser.value) return
  
  if (!sendMessageForm.value.title.trim()) {
    toast.error(t('admin.users.messageTitleRequired'))
    return
  }
  if (!sendMessageForm.value.content.trim()) {
    toast.error(t('admin.users.messageContentRequired'))
    return
  }

  sendMessageLoading.value = true
  try {
    await api.inbox.sendToUser(sendMessageUser.value.id, {
      title: sendMessageForm.value.title.trim(),
      content: sendMessageForm.value.content.trim()
    })
    toast.success(t('admin.users.messageSent'))
    showSendMessageModal.value = false
    sendMessageForm.value = { title: '', content: '' }
    sendMessageUser.value = null
  } catch (err) {
    toast.error(t('admin.users.messageSendFailed') + ': ' + err.message)
  } finally {
    sendMessageLoading.value = false
  }
}

// 打开用户余额详情弹窗
async function openBalanceModal(user) {
  if (adjustBalanceLoading.value || !dialogsAvailable.value || !validDialogUser(user)) return
  balanceDialogGeneration.value += 1
  balanceUser.value = user
  balanceTab.value = 'overview'
  balanceInfo.value = { balance: user.balance || 0, totalRecharge: 0, totalConsume: 0 }
  balanceLogs.value = []
  balanceLogsPage.value = 1
  balanceLogsShowLotteryGiftOnly.value = false // 重置抽奖筛选状态
  rechargeRecords.value = []
  rechargeRecordsPage.value = 1
  adjustBalanceForm.value = { type: 'add', amount: '', reason: '' }
  showBalanceModal.value = true
  await loadBalanceInfo()
}

// 加载用户余额信息
async function loadBalanceInfo() {
  return balanceRead.run(() => balanceReadable('overview'), () => api.admin.getUserBalance(balanceUser.value.id), res => {
    if (res?.userId !== balanceUser.value.id || !['balance', 'totalRecharge', 'totalConsume'].every(key => typeof res[key] === 'number' && Number.isFinite(res[key]))) {
      throw new Error(t('admin.users.loadBalanceFailed'))
    }
    balanceInfo.value = {
      balance: res.balance,
      totalRecharge: res.totalRecharge,
      totalConsume: res.totalConsume
    }
  })
}

// 加载余额明细
async function loadBalanceLogs() {
  return logsRead.run(() => balanceReadable('logs'), () => api.admin.getUserBalanceLogs(balanceUser.value.id, {
      page: balanceLogsPage.value,
      pageSize: balanceLogsPageSize.value,
      lotteryGift: balanceLogsShowLotteryGiftOnly.value ? 'only' : 'exclude'
    }), res => {
    validDialogList(res, 'logs', 'admin.users.loadBalanceLogsFailed')
    if (res.logs.some(item => !['amount', 'balanceBefore', 'balanceAfter'].every(key => typeof item[key] === 'number' && Number.isFinite(item[key])))) throw new Error(t('admin.users.loadBalanceLogsFailed'))
    balanceLogs.value = res.logs
    balanceLogsTotal.value = res.total
    balanceLogsTotalPages.value = Math.max(1, Math.ceil(res.total / res.pageSize))
  })
}

// 加载充值记录
async function loadRechargeRecords() {
  return rechargeRead.run(() => balanceReadable('recharge'), () => api.admin.getRechargeOrders({
      page: rechargeRecordsPage.value,
      pageSize: rechargeRecordsPageSize.value,
      userId: balanceUser.value.id
    }), res => {
    validDialogList(res, 'records', 'admin.users.loadRechargeRecordsFailed')
    if (res.records.some(item => item.userId !== balanceUser.value.id || typeof item.amount !== 'number' || !Number.isFinite(item.amount))) throw new Error(t('admin.users.loadRechargeRecordsFailed'))
    rechargeRecords.value = res.records
    rechargeRecordsTotal.value = res.total
    rechargeRecordsTotalPages.value = Math.max(1, Math.ceil(res.total / res.pageSize))
  })
}

// 切换余额弹窗TAB
function switchBalanceTab(tab) {
  if (adjustBalanceLoading.value || !['overview', 'logs', 'recharge', 'adjust'].includes(tab)) return
  balanceTab.value = tab
  if (tab === 'overview') loadBalanceInfo()
  else if (tab === 'logs' && balanceLogs.value.length === 0) {
    loadBalanceLogs()
  } else if (tab === 'recharge' && rechargeRecords.value.length === 0) {
    loadRechargeRecords()
  }
}

function closeBalanceModal() {
  if (!adjustBalanceLoading.value) showBalanceModal.value = false
}

// 提交调整余额
async function submitAdjustBalance() {
  if (!canAdjustBalance.value) return
  const userId = balanceUser.value.id, input = { ...balanceAdjustment.value }
  const generation = balanceWriteGeneration, draft = balanceDraftGeneration, scope = balanceWriteScope.value
  const currentScope = () => generation === balanceWriteGeneration && scope === balanceWriteScope.value && dialogsAvailable.value
  const current = () => currentScope() && draft === balanceDraftGeneration && balanceReadable('adjust')
  adjustBalanceLoading.value = true
  adjustBalanceError.value = ''
  try {
    const result = await api.admin.adjustUserBalance(userId, input.amount, input.remark)
    if (!current()) return
    const log = result?.balanceLog
    const money = value => typeof value === 'number' && Number.isFinite(value) && Math.abs(value) <= 99999999.99
    if (!money(result?.newBalance) || result.newBalance < 0 || !Number.isSafeInteger(log?.id) || log.id <= 0 || log.type !== 'admin_adjust' ||
      !['amount', 'balanceBefore', 'balanceAfter'].every(key => money(log[key])) || log.amount !== input.amount || log.balanceAfter !== result.newBalance ||
      Math.round(log.balanceAfter * 100) - Math.round(log.balanceBefore * 100) !== Math.round(input.amount * 100)) {
      throw new Error(t('admin.users.balanceReceiptInvalid'))
    }
    toast.success(t('admin.users.balanceAdjusted'))
    adjustBalanceForm.value = { type: 'add', amount: '', reason: '' }
    balanceTab.value = 'overview'
    // The write is confirmed. Auxiliary read errors retain their own result and cannot reclassify it.
    void loadBalanceInfo()
    void loadUsers(currentScope)
  } catch (err) {
    if (current()) adjustBalanceError.value = err?.message || t('admin.users.balanceAdjustFailed')
  } finally {
    // Keep the in-flight lock across session/dialog changes until this actual request finishes.
    adjustBalanceLoading.value = false
  }
}

// 打开积分调整弹窗
function openPointsModal(user) {
  if (adjustPointsLoading.value || !dialogsAvailable.value || !validDialogUser(user)) return
  pointsDialogGeneration.value += 1
  pointsUser.value = user
  adjustPointsForm.value = { amount: '', reason: '' }
  showPointsModal.value = true
}

function closePointsModal() {
  if (!adjustPointsLoading.value) showPointsModal.value = false
}

// 提交调整积分
async function submitAdjustPoints() {
  if (!canAdjustPoints.value) return
  const userId = pointsUser.value.id, input = { ...pointsAdjustment.value }
  const generation = pointsWriteGeneration, draft = pointsDraftGeneration, scope = pointsWriteScope.value
  const current = () => generation === pointsWriteGeneration && draft === pointsDraftGeneration && scope === pointsWriteScope.value && dialogsAvailable.value
  adjustPointsLoading.value = true
  adjustPointsError.value = ''
  try {
    const result = await api.entertainment.adminAdjustPoints(userId, input.amount, input.remark)
    if (!current()) return
    if (result?.success !== true || !Number.isSafeInteger(result.newPoints) || result.newPoints < 0 || result.newPoints > 2147483647) throw new Error(t('admin.users.pointsAdjustFailed'))
    toast.success(t('admin.users.pointsAdjusted'))
    showPointsModal.value = false
    const refreshGeneration = pointsWriteGeneration, refreshScope = pointsWriteScope.value
    void loadUsers(() => refreshGeneration === pointsWriteGeneration && refreshScope === pointsWriteScope.value)
  } catch (err) {
    if (current()) adjustPointsError.value = err?.message || t('admin.users.pointsAdjustFailed')
  } finally {
    adjustPointsLoading.value = false
  }
}

// 打开托管余额弹窗
async function openHostingBalanceModal(user) {
  if (adjustHostingBalanceLoading.value || !dialogsAvailable.value || !validDialogUser(user)) return
  hostingDialogGeneration.value += 1
  hostingBalanceUser.value = user
  hostingBalanceTab.value = 'overview'
  hostingBalanceInfo.value = { 
    available: user.hostingBalance || 0, 
    frozen: user.hostingBalanceFrozen || 0 
  }
  hostingBalanceLogs.value = []
  hostingBalanceLogsPage.value = 1
  adjustHostingBalanceForm.value = { type: 'available', operation: 'add', amount: '', reason: '' }
  showHostingBalanceModal.value = true
  // 加载详细信息
  await loadHostingBalanceInfo()
}

// 加载托管余额详情
async function loadHostingBalanceInfo() {
  return hostingInfoRead.run(() => hostingReadable() && ['overview', 'adjust'].includes(hostingBalanceTab.value),
    () => api.admin.getHostingBalanceLogs(hostingBalanceUser.value.id, { page: 1, pageSize: 1 }), res => {
    validateHostingRead(res)
    hostingBalanceInfo.value = {
      available: res.available,
      frozen: res.frozen
    }
  })
}

// 加载托管余额明细
async function loadHostingBalanceLogs() {
  return hostingLogsRead.run(() => hostingReadable() && hostingBalanceTab.value === 'logs',
    () => api.admin.getHostingBalanceLogs(hostingBalanceUser.value.id, {
      page: hostingBalanceLogsPage.value,
      pageSize: hostingBalanceLogsPageSize.value
    }), res => {
    validateHostingRead(res)
    validDialogList(res, 'logs', 'admin.users.loadHostingLogsFailed')
    if (res.logs.some(log => typeof log.amount !== 'number' || !Number.isFinite(log.amount) || typeof log.frozen !== 'boolean')) throw new Error(t('admin.users.loadHostingLogsFailed'))
    hostingBalanceLogs.value = res.logs
    hostingBalanceLogsTotal.value = res.total
    hostingBalanceLogsTotalPages.value = Math.max(1, Math.ceil(res.total / res.pageSize))
    // 同步更新余额信息
    hostingBalanceInfo.value = {
      available: res.available,
      frozen: res.frozen
    }
  })
}

// 切换托管余额弹窗TAB
function switchHostingBalanceTab(tab) {
  if (adjustHostingBalanceLoading.value || !['overview', 'logs', 'adjust'].includes(tab)) return
  hostingBalanceTab.value = tab
  if (tab === 'logs' && hostingBalanceLogs.value.length === 0) {
    hostingBalanceLogsPage.value = 1
    loadHostingBalanceLogs()
  } else if (tab === 'overview' || tab === 'adjust') loadHostingBalanceInfo()
}

function closeHostingBalanceModal() {
  if (!adjustHostingBalanceLoading.value) showHostingBalanceModal.value = false
}

// 托管余额明细翻页
function changeHostingBalanceLogsPage(page) {
  if (!hostingReadable() || hostingBalanceTab.value !== 'logs' || !Number.isSafeInteger(page) || page < 1 || page > hostingBalanceLogsTotalPages.value) return
  hostingBalanceLogsPage.value = page
  loadHostingBalanceLogs()
}

// 提交调整托管余额
async function submitAdjustHostingBalance() {
  if (!canAdjustHostingBalance.value) return
  const userId = hostingBalanceUser.value.id, input = { ...hostingAdjustment.value }
  const generation = hostingWriteGeneration, draft = hostingDraftGeneration, scope = hostingWriteScope.value
  const currentScope = () => generation === hostingWriteGeneration && scope === hostingWriteScope.value && dialogsAvailable.value
  const current = () => currentScope() && draft === hostingDraftGeneration && hostingBalanceTab.value === 'adjust'
  adjustHostingBalanceLoading.value = true
  adjustHostingBalanceError.value = ''
  try {
    const res = await api.admin.adjustHostingBalance(userId, input.type, input.amount, input.reason)
    if (!current()) return
    if (res?.success !== true || !['available', 'frozen'].every(key => typeof res[key] === 'number' && Number.isFinite(res[key])) || res.frozen < 0) throw new Error(t('admin.users.hostingBalanceAdjustFailed'))
    toast.success(t('admin.users.hostingBalanceAdjusted'))
    hostingBalanceTab.value = 'overview'
    // 更新显示
    hostingBalanceInfo.value = {
      available: res.available,
      frozen: res.frozen
    }
    // 重置表单
    adjustHostingBalanceForm.value = { type: 'available', operation: 'add', amount: '', reason: '' }
    void loadUsers(currentScope)
  } catch (err) {
    if (current()) {
      const errorMessage = err?.code ? t(`errors.${err.code}`) : err?.message
      adjustHostingBalanceError.value = errorMessage || t('admin.users.hostingBalanceAdjustFailed')
    }
  } finally {
    adjustHostingBalanceLoading.value = false
  }
}

// 获取托管余额记录类型标签
function getHostingLogTypeLabel(type, actionType) {
  if (actionType === 'admin_adjust') return t('admin.users.hostingLogType.admin_adjust')
  const labels = {
    income: t('admin.users.hostingLogType.income'),
    deduction: t('admin.users.hostingLogType.deduction'),
    unfreeze: t('admin.users.hostingLogType.unfreeze'),
    withdraw: t('admin.users.hostingLogType.withdraw')
  }
  return labels[type] || type
}

// 获取余额记录类型标签
function getBalanceLogTypeLabel(type) {
  const labels = {
    recharge: t('admin.users.balanceType.recharge'),
    consume: t('admin.users.balanceType.consume'),
    refund: t('admin.users.balanceType.refund'),
    admin_adjust: t('admin.users.balanceType.admin_adjust'),
    gift: t('admin.users.balanceType.gift'),
    transfer_fee: t('admin.users.balanceType.transfer_fee'),
    transfer_refund: t('admin.users.balanceType.transfer_refund')
  }
  return labels[type] || type
}

// 获取充值记录状态样式
function getRechargeStatusStyle(status) {
  const styles = {
    completed: 'badge-success',
    pending: 'badge-warning',
    failed: 'badge-error',
    cancelled: 'badge-default',
    expired: 'badge-default'
  }
  return styles[status] || 'badge-default'
}

function formatLocation(record) {
  const parts = [
    normalizeCountryName(record.country, normalizedCountryLabels.value),
    record.region,
    record.city
  ].filter(Boolean)
  return parts.length > 0 ? parts.join(', ') : '-'
}

// 解析 User-Agent 获取设备信息
function formatDevice(userAgent) {
  if (!userAgent) return '-'
  if (userAgent.includes('Windows')) return 'Windows'
  if (userAgent.includes('Mac OS')) return 'macOS'
  if (userAgent.includes('Linux') && !userAgent.includes('Android')) return 'Linux'
  if (userAgent.includes('Android')) return 'Android'
  if (userAgent.includes('iPhone')) return 'iPhone'
  if (userAgent.includes('iPad')) return 'iPad'
  return '-'
}

// 解析 User-Agent 获取浏览器信息
function formatBrowser(userAgent) {
  if (!userAgent) return '-'
  if (userAgent.includes('Edg')) return 'Edge'
  if (userAgent.includes('Chrome')) return 'Chrome'
  if (userAgent.includes('Firefox')) return 'Firefox'
  if (userAgent.includes('Safari') && !userAgent.includes('Chrome')) return 'Safari'
  if (userAgent.includes('Opera') || userAgent.includes('OPR')) return 'Opera'
  return '-'
}

function handleUserPageSizeChange() {
  userPage.value = 1
  loadUsers()
}

function handleInvitesPageSizeChange() {
  invitesPage.value = 1
  loadInvites()
}

function handleInviteStatusFilterChange(status) {
  if (inviteStatusFilter.value === status) return
  inviteStatusFilter.value = status
  invitesPage.value = 1
  loadInvites()
}

function getInviteStatus(invite) {
  if (invite.used_by || invite.usedBy) {
    return { label: t('admin.users.inviteUsed'), class: 'badge-success' }
  }
  if (invite.expires_at || invite.expiresAt) {
    const expiry = new Date(invite.expires_at || invite.expiresAt)
    if (expiry < new Date()) {
      return { label: t('admin.users.inviteExpired'), class: 'badge-error' }
    }
  }
  return { label: t('admin.users.inviteUnused'), class: 'badge-warning' }
}

function formatDate(dateStr) {
  if (!dateStr) return '-'
  const date = new Date(dateStr)
  return date.toLocaleDateString('zh-CN', { month: '2-digit', day: '2-digit', hour: '2-digit', minute: '2-digit' })
}

function formatRegisteredAge(createdAt) {
  if (!createdAt) return '-'
  const createdDate = new Date(createdAt)
  if (Number.isNaN(createdDate.getTime())) return '-'

  const today = new Date()
  const msPerDay = 24 * 60 * 60 * 1000
  const todayDay = Date.UTC(today.getFullYear(), today.getMonth(), today.getDate()) / msPerDay
  const createdDay = Date.UTC(createdDate.getFullYear(), createdDate.getMonth(), createdDate.getDate()) / msPerDay
  const days = Math.max(0, Math.floor(todayDay - createdDay))

  return days === 0
    ? t('admin.users.registeredNew')
    : t('admin.users.registeredDays', { days })
}

function _formatMemory(mb) {
  if (!mb) return '0'
  if (mb >= 1024) return (mb / 1024).toFixed(0) + ' GB'
  return mb + ' MB'
}

function _getQuotaPercent(used, limit) {
  if (!limit) return 0
  return Math.min(100, Math.round((used / limit) * 100))
}
</script>

<template>
  <div class="kawaii-page nimbus-view space-y-6 animate-fade-in">
    <!-- 页面头部 -->
    <div class="page-header flex-col sm:flex-row gap-4 sm:gap-0">
      <div>
        <h1 class="page-title">{{ t('admin.users.title') }}</h1>
        <p class="page-description">{{ t('admin.users.description') }}</p>
      </div>
      <div class="flex w-full flex-col gap-2 sm:w-auto sm:flex-row sm:items-center">
        <button class="btn-secondary w-full justify-center sm:w-auto" @click="openCreateUserModal">
          <svg class="w-4 h-4" fill="none" stroke="currentColor" viewBox="0 0 24 24">
            <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M18 9v3m0 0v3m0-3h3m-3 0h-3m-2-5a4 4 0 11-8 0 4 4 0 018 0zM3 20a6 6 0 0112 0v1H3v-1z" />
          </svg>
          {{ t('admin.users.create') }}
        </button>
        <button class="btn-primary w-full justify-center sm:w-auto" @click="openGenerateModal">
          <svg class="w-4 h-4" fill="none" stroke="currentColor" viewBox="0 0 24 24">
            <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M12 4v16m8-8H4" />
          </svg>
          {{ t('admin.users.generateInvite') }}
        </button>
      </div>
    </div>

    <!-- Tab 切换 -->
    <div class="border-b border-themed overflow-x-auto">
      <nav class="flex flex-nowrap gap-1 sm:gap-2 min-w-max">
        <button
          :class="[
            '-mb-px flex-shrink-0 whitespace-nowrap border-b-2 px-4 py-2.5 text-sm font-medium transition-colors',
            activeTab === 'users'
              ? 'border-primary-600 text-primary-600 dark:border-primary-400 dark:text-primary-400'
              : 'border-transparent text-themed-muted hover:text-themed'
          ]"
          @click="switchTab('users')"
        >
          {{ t('nav.users') }}
          <span class="ml-1.5 px-1.5 py-0.5 text-xs rounded count-badge">
            {{ userTotal }}
          </span>
        </button>
        <button
          :class="[
            '-mb-px flex-shrink-0 whitespace-nowrap border-b-2 px-4 py-2.5 text-sm font-medium transition-colors',
            activeTab === 'invites'
              ? 'border-primary-600 text-primary-600 dark:border-primary-400 dark:text-primary-400'
              : 'border-transparent text-themed-muted hover:text-themed'
          ]"
          @click="switchTab('invites')"
        >
          {{ t('admin.users.invites') }}
          <span v-if="invitesTotal" class="ml-1.5 px-1.5 py-0.5 text-xs rounded count-badge">
            {{ invitesTotal }}
          </span>
        </button>
        <button
          :class="[
            '-mb-px flex-shrink-0 whitespace-nowrap border-b-2 px-4 py-2.5 text-sm font-medium transition-colors',
            activeTab === 'linkedAccounts'
              ? 'border-primary-600 text-primary-600 dark:border-primary-400 dark:text-primary-400'
              : 'border-transparent text-themed-muted hover:text-themed'
          ]"
          @click="switchTab('linkedAccounts')"
        >
          {{ t('admin.users.linkedAccounts') }}
        </button>
        <button
          :class="[
            '-mb-px flex-shrink-0 whitespace-nowrap border-b-2 px-4 py-2.5 text-sm font-medium transition-colors',
            activeTab === 'userVipLevels'
              ? 'border-primary-600 text-primary-600 dark:border-primary-400 dark:text-primary-400'
              : 'border-transparent text-themed-muted hover:text-themed'
          ]"
          @click="switchTab('userVipLevels')"
        >
          {{ t('admin.users.userVipLevels') }}
        </button>
        <button
          :class="[
            '-mb-px flex-shrink-0 whitespace-nowrap border-b-2 px-4 py-2.5 text-sm font-medium transition-colors',
            activeTab === 'vipBenefits'
              ? 'border-primary-600 text-primary-600 dark:border-primary-400 dark:text-primary-400'
              : 'border-transparent text-themed-muted hover:text-themed'
          ]"
          @click="switchTab('vipBenefits')"
        >
          {{ t('admin.users.vipBenefits') }}
        </button>
      </nav>
    </div>

    <!-- 用户列表 -->
    <div v-if="activeTab === 'users'" class="space-y-4">
      <!-- 搜索栏 -->
      <div class="flex flex-col gap-3 xl:flex-row xl:items-center xl:justify-between">
        <div class="relative w-full xl:max-w-sm">
          <input 
            v-model="userSearch" 
            type="text" 
            :placeholder="t('admin.users.searchPlaceholder')" 
            class="input pl-9 w-full"
          />
          <svg class="w-4 h-4 absolute left-3 top-1/2 -translate-y-1/2 icon-themed" fill="none" stroke="currentColor" viewBox="0 0 24 24">
            <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M21 21l-6-6m2-5a7 7 0 11-14 0 7 7 0 0114 0z" />
          </svg>
        </div>
        <div class="flex flex-wrap items-center gap-4">
          <div class="flex flex-wrap items-center gap-3">
            <span class="text-sm text-themed-secondary whitespace-nowrap">{{ t('admin.users.searchRange') }}</span>
            <label
              v-for="field in USER_SEARCH_FIELD_OPTIONS"
              :key="field.value"
              class="inline-flex items-center gap-2 text-sm text-themed-secondary whitespace-nowrap cursor-pointer select-none"
            >
              <input
                v-model="userSearchFields"
                :value="field.value"
                type="checkbox"
                class="h-4 w-4 shrink-0 rounded border accent-accent focus:ring-2 focus:ring-accent/20 disabled:cursor-not-allowed disabled:opacity-50"
                :class="themeStore.isDark ? 'border-gray-700 bg-gray-900' : 'border-gray-300 bg-white'"
                :disabled="normalizedUserSearchFields.length === 1 && normalizedUserSearchFields.includes(field.value)"
              />
              <span>{{ t(field.label) }}</span>
            </label>
          </div>
          <label class="inline-flex items-center gap-2 text-sm text-themed-secondary whitespace-nowrap cursor-pointer select-none">
            <input
              v-model="userSearchExact"
              type="checkbox"
              class="h-4 w-4 shrink-0 rounded border accent-accent focus:ring-2 focus:ring-accent/20"
              :class="themeStore.isDark ? 'border-gray-700 bg-gray-900' : 'border-gray-300 bg-white'"
            />
            <span>{{ t('admin.users.exactMatch') }}</span>
          </label>
        </div>
      </div>

      <SkeletonLoader v-if="usersLoading" type="list" />
      
      <div v-else-if="users.length === 0" class="card p-8 text-center text-themed-muted text-sm">
        {{ userSearch ? t('admin.users.noMatchingUsers') : t('admin.users.noUsers') }}
      </div>
      
      <!-- 用户表格 -->
      <template v-else>
        <div class="space-y-3 lg:hidden">
          <div
            v-for="user in users"
            :key="user.id"
            class="card p-4"
          >
            <div class="flex items-start justify-between gap-3">
              <div class="flex min-w-0 items-center gap-3">
                <UserAvatar
                  :username="user.username"
                  :email="user.email"
                  :avatar-style="user.avatarStyle || 'bigSmile'"
                  :badge-id="user.avatarBadgeId || null"
                  :size="40"
                />
                <div class="min-w-0">
                  <div class="truncate text-sm font-medium text-themed">{{ user.username }}</div>
                  <div class="user-email-line flex min-w-0 items-center text-xs text-themed-muted">
                    <span class="truncate" :title="user.email || undefined">{{ user.email || t('admin.users.noEmail') }}</span>
                    <button v-if="authStore.isAdmin && user.id !== authStore.user?.id" type="button" class="user-email-edit" :title="t('adminUserEmail.edit')" :aria-label="t('adminUserEmail.edit') + ' · ' + user.username" @click="openEmailModal(user)">
                      <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="m16 4 4 4M4 20l4.5-1 11-11a2.83 2.83 0 0 0-4-4l-11 11L4 20Z" /></svg>
                    </button>
                  </div>
                  <div class="mt-1 font-mono tabular-nums text-xs text-themed-muted">#{{ user.id }}</div>
                </div>
              </div>
              <div class="flex shrink-0 flex-col items-end gap-1">
                <span :class="['badge whitespace-nowrap', user.role === 'admin' ? 'badge-default' : 'badge-default']">
                  {{ user.role === 'admin' ? t('admin.users.admin') : t('admin.users.user') }}
                </span>
                <span :class="['badge whitespace-nowrap', user.status === 'active' ? 'badge-success' : 'badge-error']">
                  {{ user.status === 'active' ? t('admin.users.active') : t('admin.users.banned') }}
                </span>
              </div>
            </div>

            <div class="mt-4 grid gap-2 text-xs text-themed-muted sm:grid-cols-2">
              <div class="rounded-md bg-themed-tertiary p-2">
                <div>{{ t('admin.users.balance') }}</div>
                <button
                  class="mt-1 text-left font-mono tabular-nums text-sm font-medium hover:text-primary"
                  :class="user.balance > 0 ? 'text-success' : 'text-themed-muted'"
                  :title="t('admin.users.viewBalance')"
                  @click="openBalanceModal(user)"
                >
                  ¥{{ (user.balance || 0).toFixed(2) }}
                </button>
                <div v-if="user.totalConsume > 0" class="mt-1">
                  {{ t('admin.users.consumed') }} ¥{{ (user.totalConsume || 0).toFixed(2) }}
                </div>
              </div>
              <div class="rounded-md bg-themed-tertiary p-2">
                <div>{{ t('admin.users.points') }}</div>
                <button
                  class="mt-1 text-left font-mono tabular-nums text-sm font-medium hover:text-primary"
                  :class="user.points > 0 ? 'text-themed' : 'text-themed-muted'"
                  :title="t('admin.users.adjustPoints')"
                  @click="openPointsModal(user)"
                >
                  {{ user.points || 0 }}
                </button>
                <div v-if="(user.totalEarnedPoints - user.points) > 0" class="mt-1">
                  {{ t('admin.users.spent') }} {{ user.totalEarnedPoints - user.points }}
                </div>
              </div>
              <div class="rounded-md bg-themed-tertiary p-2">
                <div>{{ t('admin.users.hostingBalance') }}</div>
                <button
                  class="mt-1 text-left font-mono tabular-nums text-sm font-medium hover:text-primary"
                  :class="user.hostingBalance > 0 ? 'text-success' : 'text-themed-muted'"
                  :title="t('admin.users.viewHostingBalance')"
                  @click="openHostingBalanceModal(user)"
                >
                  ¥{{ (user.hostingBalance || 0).toFixed(2) }}
                </button>
                <div v-if="user.hostingBalanceFrozen > 0" class="mt-1">
                  {{ t('admin.users.frozen') }} ¥{{ (user.hostingBalanceFrozen || 0).toFixed(2) }}
                </div>
              </div>
              <div class="rounded-md bg-themed-tertiary p-2">
                <div>{{ t('admin.users.allInstances') }}</div>
                <div class="mt-1 flex items-center gap-2 text-themed">
                  <span>{{ user.instanceCount || 0 }} {{ t('admin.users.instances') }}</span>
                  <button
                    v-if="user.instanceCount > 0"
                    class="btn-ghost btn-xs p-1 text-themed-muted hover:text-themed"
                    :title="t('admin.users.viewInstances')"
                    @click="viewUserInstances(user)"
                  >
                    <svg class="w-3.5 h-3.5" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                      <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M10 6H6a2 2 0 00-2 2v10a2 2 0 002 2h10a2 2 0 002-2v-4M14 4h6m0 0v6m0-6L10 14" />
                    </svg>
                  </button>
                </div>
              </div>
              <button
                class="rounded-md bg-themed-tertiary p-2 text-left sm:col-span-2"
                :title="t('admin.users.viewLoginRecords')"
                @click="openLoginRecordsModal(user)"
              >
                <div>{{ t('admin.users.userActivity') }}</div>
                <div class="mt-1 text-themed">
                  {{ formatRegisteredAge(user.createdAt) }}
                  <template v-if="user.lastLogin"> · {{ formatDate(user.lastLogin.createdAt) }}</template>
                </div>
                <div class="mt-1 truncate">{{ user.lastLogin?.ip || t('admin.users.noLoginRecord') }}</div>
              </button>
            </div>

            <div class="mt-4 flex flex-wrap justify-end gap-1 border-t border-themed pt-3">
              <button class="btn-ghost btn-sm" :title="t('admin.users.viewInstances')" @click="viewUserInstances(user)">
                <svg class="w-4 h-4" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                  <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M5 12h14M5 12a2 2 0 01-2-2V6a2 2 0 012-2h14a2 2 0 012 2v4a2 2 0 01-2 2M5 12a2 2 0 00-2 2v4a2 2 0 002 2h14a2 2 0 002-2v-4a2 2 0 00-2-2" />
                </svg>
              </button>
              <button
                v-if="user.id !== authStore.user?.id"
                class="btn-ghost btn-sm"
                :title="t('admin.users.sendMessage')"
                @click="openSendMessageModal(user)"
              >
                <svg class="w-4 h-4" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                  <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M3 8l7.89 5.26a2 2 0 002.22 0L21 8M5 19h14a2 2 0 002-2V7a2 2 0 00-2-2H5a2 2 0 00-2 2v10a2 2 0 002 2z" />
                </svg>
              </button>
              <button class="btn-ghost btn-sm" :title="t('admin.users.resetPassword')" @click="openResetPasswordModal(user)">
                <svg class="w-4 h-4" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                  <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M15 7a2 2 0 012 2m4 0a6 6 0 01-7.743 5.743L11 17H9v2H7v2H4a1 1 0 01-1-1v-2.586a1 1 0 01.293-.707l5.964-5.964A6 6 0 1121 9z" />
                </svg>
              </button>
              <button
                v-if="user.id !== authStore.user?.id"
                class="btn-ghost btn-sm"
                :class="user.role === 'admin' ? 'text-warning' : 'text-themed-muted'"
                :title="user.role === 'admin' ? t('admin.users.demoteAdmin') : t('admin.users.promoteAdmin')"
                @click="toggleUserRole(user)"
              >
                <svg v-if="user.role === 'admin'" class="w-4 h-4" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                  <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M18 12H6" />
                </svg>
                <svg v-else class="w-4 h-4" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                  <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M12 3.75l7.5 3v5.25c0 4.35-2.94 8.4-7.5 9.75-4.56-1.35-7.5-5.4-7.5-9.75V6.75l7.5-3z" />
                  <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M9.75 12.25l1.5 1.5 3.5-3.75" />
                </svg>
              </button>
              <button
                v-if="user.twoFAEnabled"
                class="btn-ghost btn-sm text-warning"
                :title="t('admin.users.disable2FA')"
                @click="openDisable2FAModal(user)"
              >
                <svg class="w-4 h-4" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                  <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M12 15v2m-6 4h12a2 2 0 002-2v-6a2 2 0 00-2-2H6a2 2 0 00-2 2v6a2 2 0 002 2zm10-10V7a4 4 0 00-8 0v4h8z" />
                </svg>
              </button>
              <button
                v-if="user.hasGithubBinding"
                class="btn-ghost btn-sm"
                :title="t('admin.users.unbindGitHub')"
                @click="openUnbindGitHubModal(user)"
              >
                <svg class="w-4 h-4" fill="currentColor" viewBox="0 0 24 24">
                  <path d="M12 0c-6.626 0-12 5.373-12 12 0 5.302 3.438 9.8 8.207 11.387.599.111.793-.261.793-.577v-2.234c-3.338.726-4.033-1.416-4.033-1.416-.546-1.387-1.333-1.756-1.333-1.756-1.089-.745.083-.729.083-.729 1.205.084 1.839 1.237 1.839 1.237 1.07 1.834 2.807 1.304 3.492.997.107-.775.418-1.305.762-1.604-2.665-.305-5.467-1.334-5.467-5.931 0-1.311.469-2.381 1.236-3.221-.124-.303-.535-1.524.117-3.176 0 0 1.008-.322 3.301 1.23.957-.266 1.983-.399 3.003-.404 1.02.005 2.047.138 3.006.404 2.291-1.552 3.297-1.23 3.297-1.23.653 1.653.242 2.874.118 3.176.77.84 1.235 1.911 1.235 3.221 0 4.609-2.807 5.624-5.479 5.921.43.372.823 1.102.823 2.222v3.293c0 .319.192.694.801.576 4.765-1.589 8.199-6.086 8.199-11.386 0-6.627-5.373-12-12-12z" />
                </svg>
              </button>
              <button
                v-if="user.role !== 'admin'"
                class="btn-ghost btn-sm"
                :class="user.status === 'active' ? 'text-warning' : 'text-success'"
                :title="user.status === 'active' ? t('admin.users.ban') : t('admin.users.unban')"
                @click="toggleUserStatus(user)"
              >
                <svg v-if="user.status === 'active'" class="w-4 h-4" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                  <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M18.364 18.364A9 9 0 005.636 5.636m12.728 12.728A9 9 0 015.636 5.636m12.728 12.728L5.636 5.636" />
                </svg>
                <svg v-else class="w-4 h-4" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                  <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M9 12l2 2 4-4m6 2a9 9 0 11-18 0 9 9 0 0118 0z" />
                </svg>
              </button>
              <button
                v-if="user.role !== 'admin'"
                type="button"
                class="btn-ghost btn-sm user-delete-action text-red-600 dark:text-red-400"
                :title="t('admin.users.deleteAccount')"
                :aria-label="t('admin.users.deleteAccount')"
                :aria-busy="!!(deletingUsers[user.id] && !cleanupErrors[user.id])"
                :disabled="deletingUsers[user.id] && !cleanupErrors[user.id]"
                @click="deleteUserAccount(user)"
              >
                <svg class="w-4 h-4" aria-hidden="true" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                  <path v-if="deletingUsers[user.id] && !cleanupErrors[user.id]" stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M5 3h14M5 21h14M7 3v4l5 5-5 5v4m10-18v4l-5 5 5 5v4" />
                  <path v-else stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M3 6h18M9 6V4a1 1 0 011-1h4a1 1 0 011 1v2M5 6l1 14a1 1 0 001 1h10a1 1 0 001-1l1-14M10 10v7m4-7v7" />
                </svg>
                <span v-if="deletingUsers[user.id] && !cleanupErrors[user.id]" class="sr-only" role="status">{{ t('admin.users.deleting') }}</span>
              </button>
              <p v-if="cleanupErrors[user.id]" class="text-xs text-amber-700 dark:text-amber-300" role="status">{{ cleanupErrors[user.id] }}</p>
            </div>
          </div>
        </div>

        <div class="card hidden overflow-x-auto lg:block">
          <table class="w-full min-w-[1100px]">
            <thead class="bg-themed-tertiary border-b border-themed">
              <tr>
                <th class="text-left text-[11px] font-mono font-medium text-themed-faint uppercase tracking-wider px-4 py-2.5 whitespace-nowrap">ID</th>
                <th class="text-left text-[11px] font-mono font-medium text-themed-faint uppercase tracking-wider px-4 py-2.5 whitespace-nowrap">{{ t('admin.users.userInfo') }}</th>
                <th class="text-left text-[11px] font-mono font-medium text-themed-faint uppercase tracking-wider px-4 py-2.5 whitespace-nowrap">{{ t('admin.users.role') }}</th>
                <th class="text-left text-[11px] font-mono font-medium text-themed-faint uppercase tracking-wider px-4 py-2.5 whitespace-nowrap">{{ t('admin.users.status') }}</th>
                <th class="text-left text-[11px] font-mono font-medium text-themed-faint uppercase tracking-wider px-4 py-2.5 whitespace-nowrap">{{ t('admin.users.balance') }}</th>
                <th class="text-left text-[11px] font-mono font-medium text-themed-faint uppercase tracking-wider px-4 py-2.5 whitespace-nowrap">{{ t('admin.users.points') }}</th>
                <th class="text-left text-[11px] font-mono font-medium text-themed-faint uppercase tracking-wider px-4 py-2.5 whitespace-nowrap">{{ t('admin.users.hostingBalance') }}</th>
                <th class="text-left text-[11px] font-mono font-medium text-themed-faint uppercase tracking-wider px-4 py-2.5 whitespace-nowrap">{{ t('admin.users.allInstances') }}</th>
                <th class="text-left text-[11px] font-mono font-medium text-themed-faint uppercase tracking-wider px-4 py-2.5 whitespace-nowrap">{{ t('admin.users.userActivity') }}</th>
                <th class="text-right text-[11px] font-mono font-medium text-themed-faint uppercase tracking-wider px-4 py-2.5 whitespace-nowrap">{{ t('common.actions') }}</th>
              </tr>
            </thead>
            <tbody class="divide-y divide-themed">
              <tr v-for="user in users" :key="user.id" class="hover:bg-themed-hover transition-colors">
                <!-- 用户 ID -->
                <td class="px-4 py-3 whitespace-nowrap">
                  <span class="text-sm font-mono tabular-nums text-themed-muted">#{{ user.id }}</span>
                </td>
                <!-- 用户信息 -->
                <td class="px-4 py-3 whitespace-nowrap">
                  <div class="flex items-center gap-3">
                    <UserAvatar 
                      :username="user.username" 
                      :email="user.email"
                      :avatar-style="user.avatarStyle || 'bigSmile'"
                      :badge-id="user.avatarBadgeId || null"
                      :size="36"
                    />
                    <div class="min-w-0">
                      <div class="text-sm font-medium text-themed truncate">{{ user.username }}</div>
                      <div class="user-email-line flex min-w-0 items-center text-xs text-themed-muted">
                        <span class="truncate" :title="user.email || undefined">{{ user.email || t('admin.users.noEmail') }}</span>
                        <button v-if="authStore.isAdmin && user.id !== authStore.user?.id" type="button" class="user-email-edit" :title="t('adminUserEmail.edit')" :aria-label="t('adminUserEmail.edit') + ' · ' + user.username" @click="openEmailModal(user)">
                          <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="m16 4 4 4M4 20l4.5-1 11-11a2.83 2.83 0 0 0-4-4l-11 11L4 20Z" /></svg>
                        </button>
                      </div>
                    </div>
                  </div>
                </td>
                <!-- 角色 -->
                <td class="px-4 py-3 whitespace-nowrap">
                  <span :class="['badge whitespace-nowrap', user.role === 'admin' ? 'badge-default' : 'badge-default']">
                    {{ user.role === 'admin' ? t('admin.users.admin') : t('admin.users.user') }}
                  </span>
                </td>
                <!-- 状态 -->
                <td class="px-4 py-3 whitespace-nowrap">
                  <span :class="['badge whitespace-nowrap', user.status === 'active' ? 'badge-success' : 'badge-error']">
                    {{ user.status === 'active' ? t('admin.users.active') : t('admin.users.banned') }}
                  </span>
                </td>
                <!-- 余额 -->
                <td class="px-4 py-3 whitespace-nowrap">
                  <div class="flex flex-col gap-0.5">
                    <button 
                      class="text-sm font-mono tabular-nums font-medium hover:text-primary transition-colors text-left"
                      :class="user.balance > 0 ? 'text-success' : 'text-themed-muted'"
                      :title="t('admin.users.viewBalance')"
                      @click="openBalanceModal(user)"
                    >
                      ¥{{ (user.balance || 0).toFixed(2) }}
                    </button>
                    <span 
                      v-if="user.totalConsume > 0" 
                      class="text-xs text-themed-muted"
                      :title="t('admin.users.totalConsumed')"
                    >
                      {{ t('admin.users.consumed') }} ¥{{ (user.totalConsume || 0).toFixed(2) }}
                    </span>
                  </div>
                </td>
                <!-- 积分 -->
                <td class="px-4 py-3 whitespace-nowrap">
                  <div class="flex flex-col gap-0.5">
                    <button 
                      class="text-sm font-mono tabular-nums font-medium hover:text-primary transition-colors text-left"
                      :class="user.points > 0 ? 'text-themed' : 'text-themed-muted'"
                      :title="t('admin.users.adjustPoints')"
                      @click="openPointsModal(user)"
                    >
                      {{ user.points || 0 }}
                    </button>
                    <span 
                      v-if="(user.totalEarnedPoints - user.points) > 0" 
                      class="text-xs text-themed-muted"
                      :title="t('admin.users.spentPoints')"
                    >
                      {{ t('admin.users.spent') }} {{ user.totalEarnedPoints - user.points }}
                    </span>
                  </div>
                </td>
                <!-- 托管余额 -->
                <td class="px-4 py-3 whitespace-nowrap">
                  <div class="flex flex-col gap-0.5">
                    <button 
                      class="text-sm font-mono tabular-nums font-medium hover:text-primary transition-colors text-left"
                      :class="user.hostingBalance > 0 ? 'text-success' : 'text-themed-muted'"
                      :title="t('admin.users.viewHostingBalance')"
                      @click="openHostingBalanceModal(user)"
                    >
                      ¥{{ (user.hostingBalance || 0).toFixed(2) }}
                    </button>
                    <span 
                      v-if="user.hostingBalanceFrozen > 0" 
                      class="text-xs text-themed-muted"
                      :title="t('admin.users.frozenHostingBalance')"
                    >
                      {{ t('admin.users.frozen') }} ¥{{ (user.hostingBalanceFrozen || 0).toFixed(2) }}
                    </span>
                  </div>
                </td>
                <!-- 所有实例 -->
                <td class="px-4 py-3 whitespace-nowrap">
                  <div v-if="user.quota" class="flex items-center gap-1.5">
                    <span class="text-sm text-themed-secondary">{{ user.instanceCount || 0 }} {{ t('admin.users.instances') }}</span>
                    <button 
                      v-if="user.instanceCount > 0"
                      class="btn-ghost btn-xs p-1 text-themed-muted hover:text-themed"
                      :title="t('admin.users.viewInstances')"
                      @click="viewUserInstances(user)"
                    >
                      <svg class="w-3.5 h-3.5" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                        <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M10 6H6a2 2 0 00-2 2v10a2 2 0 002 2h10a2 2 0 002-2v-4M14 4h6m0 0v6m0-6L10 14" />
                      </svg>
                    </button>
                  </div>
                  <span v-else class="text-sm text-themed-muted">-</span>
                </td>
                <!-- 用户活动 -->
                <td class="px-4 py-3 whitespace-nowrap align-middle">
                  <button 
                    v-if="user.lastLogin"
                    class="-mx-1.5 -my-0.5 flex min-h-[40px] w-full flex-col justify-center rounded px-1.5 py-0.5 text-left transition-colors hover:bg-themed-hover"
                    :title="t('admin.users.viewLoginRecords')"
                    @click="openLoginRecordsModal(user)"
                  >
                    <div class="flex items-center gap-1.5 text-xs leading-4 text-themed-secondary">
                      <span :title="t('admin.users.createdAt') + ' ' + formatDate(user.createdAt)">
                        {{ formatRegisteredAge(user.createdAt) }}
                      </span>
                      <span class="text-themed-muted">·</span>
                      <span>{{ formatDate(user.lastLogin.createdAt) }}</span>
                    </div>
                    <div class="text-xs text-themed-muted truncate max-w-[200px]" :title="user.lastLogin.ip">
                      {{ user.lastLogin.ip }}
                    </div>
                  </button>
                  <button 
                    v-else
                    class="-mx-1.5 -my-0.5 flex min-h-[40px] w-full flex-col justify-center rounded px-1.5 py-0.5 text-left transition-colors hover:bg-themed-hover"
                    :title="t('admin.users.viewLoginRecords')"
                    @click="openLoginRecordsModal(user)"
                  >
                    <span class="text-xs leading-4 text-themed-secondary" :title="t('admin.users.createdAt') + ' ' + formatDate(user.createdAt)">
                      {{ formatRegisteredAge(user.createdAt) }}
                    </span>
                    <span class="text-xs text-themed-muted">{{ t('admin.users.noLoginRecord') }}</span>
                  </button>
                </td>
                <!-- 操作 -->
                <td class="px-4 py-3 text-right whitespace-nowrap">
                  <div class="flex items-center justify-end gap-1">
                    <button class="btn-ghost btn-sm" :title="t('admin.users.viewInstances')" @click="viewUserInstances(user)">
                      <svg class="w-4 h-4" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                        <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M5 12h14M5 12a2 2 0 01-2-2V6a2 2 0 012-2h14a2 2 0 012 2v4a2 2 0 01-2 2M5 12a2 2 0 00-2 2v4a2 2 0 002 2h14a2 2 0 002-2v-4a2 2 0 00-2-2" />
                      </svg>
                    </button>
                    <!-- 发送站内信 -->
                    <button 
                      v-if="user.id !== authStore.user?.id"
                      class="btn-ghost btn-sm"
                      :title="t('admin.users.sendMessage')" 
                      @click="openSendMessageModal(user)"
                    >
                      <svg class="w-4 h-4" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                        <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M3 8l7.89 5.26a2 2 0 002.22 0L21 8M5 19h14a2 2 0 002-2V7a2 2 0 00-2-2H5a2 2 0 00-2 2v10a2 2 0 002 2z" />
                      </svg>
                    </button>
                    <!-- 重置密码 -->
                    <button class="btn-ghost btn-sm" :title="t('admin.users.resetPassword')" @click="openResetPasswordModal(user)">
                      <svg class="w-4 h-4" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                        <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M15 7a2 2 0 012 2m4 0a6 6 0 01-7.743 5.743L11 17H9v2H7v2H4a1 1 0 01-1-1v-2.586a1 1 0 01.293-.707l5.964-5.964A6 6 0 1121 9z" />
                      </svg>
                    </button>
                    <!-- 管理员角色 -->
                    <button
                      v-if="user.id !== authStore.user?.id"
                      class="btn-ghost btn-sm"
                      :class="user.role === 'admin' ? 'text-warning' : 'text-themed-muted'"
                      :title="user.role === 'admin' ? t('admin.users.demoteAdmin') : t('admin.users.promoteAdmin')"
                      @click="toggleUserRole(user)"
                    >
                      <svg v-if="user.role === 'admin'" class="w-4 h-4" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                        <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M18 12H6" />
                      </svg>
                      <svg v-else class="w-4 h-4" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                        <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M12 3.75l7.5 3v5.25c0 4.35-2.94 8.4-7.5 9.75-4.56-1.35-7.5-5.4-7.5-9.75V6.75l7.5-3z" />
                        <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M9.75 12.25l1.5 1.5 3.5-3.75" />
                      </svg>
                    </button>
                    <!-- 取消2FA -->
                    <button 
                      v-if="user.twoFAEnabled"
                      class="btn-ghost btn-sm text-warning" 
                      :title="t('admin.users.disable2FA')" 
                      @click="openDisable2FAModal(user)"
                    >
                      <svg class="w-4 h-4" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                        <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M12 15v2m-6 4h12a2 2 0 002-2v-6a2 2 0 00-2-2H6a2 2 0 00-2 2v6a2 2 0 002 2zm10-10V7a4 4 0 00-8 0v4h8z" />
                      </svg>
                    </button>
                    <!-- 解绑GitHub -->
                    <button 
                      v-if="user.hasGithubBinding"
                      class="btn-ghost btn-sm"
                      :title="t('admin.users.unbindGitHub')" 
                      @click="openUnbindGitHubModal(user)"
                    >
                      <svg class="w-4 h-4" fill="currentColor" viewBox="0 0 24 24">
                        <path d="M12 0c-6.626 0-12 5.373-12 12 0 5.302 3.438 9.8 8.207 11.387.599.111.793-.261.793-.577v-2.234c-3.338.726-4.033-1.416-4.033-1.416-.546-1.387-1.333-1.756-1.333-1.756-1.089-.745.083-.729.083-.729 1.205.084 1.839 1.237 1.839 1.237 1.07 1.834 2.807 1.304 3.492.997.107-.775.418-1.305.762-1.604-2.665-.305-5.467-1.334-5.467-5.931 0-1.311.469-2.381 1.236-3.221-.124-.303-.535-1.524.117-3.176 0 0 1.008-.322 3.301 1.23.957-.266 1.983-.399 3.003-.404 1.02.005 2.047.138 3.006.404 2.291-1.552 3.297-1.23 3.297-1.23.653 1.653.242 2.874.118 3.176.77.84 1.235 1.911 1.235 3.221 0 4.609-2.807 5.624-5.479 5.921.43.372.823 1.102.823 2.222v3.293c0 .319.192.694.801.576 4.765-1.589 8.199-6.086 8.199-11.386 0-6.627-5.373-12-12-12z" />
                      </svg>
                    </button>
                    <button 
                      v-if="user.role !== 'admin'"
                      class="btn-ghost btn-sm"
                      :class="user.status === 'active' ? 'text-warning' : 'text-success'"
                      :title="user.status === 'active' ? t('admin.users.ban') : t('admin.users.unban')"
                      @click="toggleUserStatus(user)"
                    >
                      <svg v-if="user.status === 'active'" class="w-4 h-4" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                        <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M18.364 18.364A9 9 0 005.636 5.636m12.728 12.728A9 9 0 015.636 5.636m12.728 12.728L5.636 5.636" />
                      </svg>
                      <svg v-else class="w-4 h-4" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                        <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M9 12l2 2 4-4m6 2a9 9 0 11-18 0 9 9 0 0118 0z" />
                      </svg>
                    </button>
                    <button
                      v-if="user.role !== 'admin'"
                      type="button"
                      class="btn-ghost btn-sm user-delete-action text-red-600 dark:text-red-400"
                      :title="t('admin.users.deleteAccount')"
                      :aria-label="t('admin.users.deleteAccount')"
                      :aria-busy="!!(deletingUsers[user.id] && !cleanupErrors[user.id])"
                      :disabled="deletingUsers[user.id] && !cleanupErrors[user.id]"
                      @click="deleteUserAccount(user)"
                    >
                      <svg class="w-4 h-4" aria-hidden="true" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                        <path v-if="deletingUsers[user.id] && !cleanupErrors[user.id]" stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M5 3h14M5 21h14M7 3v4l5 5-5 5v4m10-18v4l-5 5 5 5v4" />
                        <path v-else stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M3 6h18M9 6V4a1 1 0 011-1h4a1 1 0 011 1v2M5 6l1 14a1 1 0 001 1h10a1 1 0 001-1l1-14M10 10v7m4-7v7" />
                      </svg>
                      <span v-if="deletingUsers[user.id] && !cleanupErrors[user.id]" class="sr-only" role="status">{{ t('admin.users.deleting') }}</span>
                    </button>
                    <p v-if="cleanupErrors[user.id]" class="text-xs text-amber-700 dark:text-amber-300" role="status">{{ cleanupErrors[user.id] }}</p>
                  </div>
                </td>
              </tr>
            </tbody>
          </table>
        </div>
      </template>

      <!-- 分页 -->
      <div 
        v-if="userTotal > 0" 
        class="flex items-center justify-between px-4 py-3 border-t border-themed"
      >
        <div class="flex items-center gap-3">
          <span class="text-sm" :class="themeStore.isDark ? 'text-gray-500' : 'text-gray-500'">
            {{ t('admin.users.totalRecords', { count: userTotal }) }}
          </span>
          <select
            v-model="userPageSize"
            class="text-sm rounded-md border-0 py-1 pl-2 pr-7 ring-1 ring-inset focus:ring-2 focus:ring-primary cursor-pointer"
            :class="themeStore.isDark 
              ? 'bg-gray-800 text-gray-300 ring-gray-700' 
              : 'bg-gray-50 text-gray-700 ring-gray-200'"
            @change="handleUserPageSizeChange"
          >
            <option :value="10">10 / {{ t('common.page') }}</option>
            <option :value="30">30 / {{ t('common.page') }}</option>
            <option :value="50">50 / {{ t('common.page') }}</option>
            <option :value="100">100 / {{ t('common.page') }}</option>
          </select>
        </div>
        <div v-if="userTotalPages > 1" class="flex items-center gap-1">
          <button
            :disabled="userPage <= 1"
            class="inline-flex items-center justify-center w-8 h-8 rounded-md text-sm transition-colors"
            :class="[
              userPage <= 1 
                ? 'opacity-40 cursor-not-allowed' 
                : themeStore.isDark 
                  ? 'hover:bg-gray-800 text-gray-400' 
                  : 'hover:bg-gray-100 text-gray-600'
            ]"
            @click="userPage--; loadUsers()"
          >
            <svg class="w-4 h-4" fill="none" stroke="currentColor" viewBox="0 0 24 24">
              <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M15 19l-7-7 7-7" />
            </svg>
          </button>
          <div 
            class="flex items-center gap-1 px-3 py-1.5 rounded-md text-sm font-medium"
            :class="themeStore.isDark ? 'bg-gray-800 text-gray-300' : 'bg-gray-100 text-gray-700'"
          >
            <span>{{ userPage }}</span>
            <span :class="themeStore.isDark ? 'text-gray-600' : 'text-gray-400'">/</span>
            <span :class="themeStore.isDark ? 'text-gray-500' : 'text-gray-500'">{{ userTotalPages }}</span>
          </div>
          <button
            :disabled="userPage >= userTotalPages"
            class="inline-flex items-center justify-center w-8 h-8 rounded-md text-sm transition-colors"
            :class="[
              userPage >= userTotalPages 
                ? 'opacity-40 cursor-not-allowed' 
                : themeStore.isDark 
                  ? 'hover:bg-gray-800 text-gray-400' 
                  : 'hover:bg-gray-100 text-gray-600'
            ]"
            @click="userPage++; loadUsers()"
          >
            <svg class="w-4 h-4" fill="none" stroke="currentColor" viewBox="0 0 24 24">
              <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M9 5l7 7-7 7" />
            </svg>
          </button>
        </div>
      </div>
    </div>

    <!-- 邀请码列表 -->
    <div v-if="activeTab === 'invites'" class="space-y-4">
      <div class="flex justify-end">
        <div
          class="inline-flex items-center gap-1 rounded-lg p-1"
          :class="themeStore.isDark ? 'bg-gray-800' : 'bg-gray-100'"
        >
          <button
            v-for="option in inviteStatusFilterOptions"
            :key="option.value"
            type="button"
            :disabled="invitesLoading"
            class="px-3 py-1.5 rounded-md text-sm font-medium transition-colors disabled:cursor-not-allowed disabled:opacity-60"
            :class="inviteStatusFilter === option.value
              ? themeStore.isDark
                ? 'bg-gray-700 text-white shadow-sm'
                : 'bg-white text-gray-900 shadow-sm'
              : themeStore.isDark
                ? 'text-gray-400 hover:text-gray-200'
                : 'text-gray-600 hover:text-gray-900'"
            @click="handleInviteStatusFilterChange(option.value)"
          >
            {{ option.label }}
          </button>
        </div>
      </div>

      <SkeletonLoader v-if="invitesLoading" type="list" />
      
      <div v-else-if="invites.length === 0" class="card p-8 text-center text-themed-muted text-sm">
        {{ inviteStatusFilter === 'all' ? t('admin.users.noInvites') : t('admin.users.noMatchingInvites') }}
      </div>

      <template v-else>
        <div class="space-y-3 lg:hidden">
          <div
            v-for="invite in invites"
            :key="invite.id"
            class="card p-4"
          >
            <div class="flex items-start justify-between gap-3">
              <div class="min-w-0">
                <div class="font-mono tabular-nums text-sm font-medium text-themed break-all">{{ invite.code }}</div>
                <div class="mt-2">
                  <span :class="['badge whitespace-nowrap', getInviteStatus(invite).class]">{{ getInviteStatus(invite).label }}</span>
                </div>
              </div>
              <button
                class="btn-ghost btn-sm shrink-0 text-error"
                @click="deleteInvite(invite)"
              >
                {{ t('admin.users.deleteInvite') }}
              </button>
            </div>

            <div class="mt-4 grid grid-cols-1 gap-3 text-sm sm:grid-cols-2">
              <div>
                <div class="text-xs text-themed-muted">{{ t('admin.users.createdBy') }}</div>
                <div v-if="invite.createdByUsername" class="mt-1 flex min-w-0 items-center gap-2">
                  <UserAvatar
                    v-if="invite.createdByAvatarStyle"
                    :username="invite.createdByUsername"
                    :email="invite.createdByEmail"
                    :avatar-style="invite.createdByAvatarStyle"
                    :badge-id="invite.createdByAvatarBadgeId || null"
                    :size="24"
                  />
                  <span class="truncate text-themed">{{ invite.createdByUsername }}</span>
                </div>
                <span v-else class="mt-1 block text-themed-muted">-</span>
              </div>
              <div>
                <div class="text-xs text-themed-muted">{{ t('admin.users.usedBy') }}</div>
                <div v-if="invite.usedByUsername" class="mt-1 flex min-w-0 items-center gap-2">
                  <UserAvatar
                    v-if="invite.usedByAvatarStyle"
                    :username="invite.usedByUsername"
                    :email="invite.usedByEmail"
                    :avatar-style="invite.usedByAvatarStyle"
                    :badge-id="invite.usedByAvatarBadgeId || null"
                    :size="24"
                  />
                  <span class="truncate text-themed">{{ invite.usedByUsername }}</span>
                </div>
                <span v-else class="mt-1 block text-themed-muted">-</span>
              </div>
              <div>
                <div class="text-xs text-themed-muted">{{ t('admin.users.createdAt') }}</div>
                <div class="mt-1 text-themed-secondary">{{ formatDate(invite.createdAt) }}</div>
              </div>
              <div>
                <div class="text-xs text-themed-muted">{{ t('admin.users.usedExpireAt') }}</div>
                <div class="mt-1 text-themed-secondary">
                  <span v-if="invite.usedAt">{{ formatDate(invite.usedAt) }}</span>
                  <span v-else-if="invite.expiresAt">{{ formatDate(invite.expiresAt) }}</span>
                  <span v-else class="text-themed-faint">{{ t('admin.users.permanent') }}</span>
                </div>
              </div>
            </div>
          </div>
        </div>

        <div class="card hidden overflow-hidden lg:block">
          <table class="w-full table-fixed">
            <thead class="bg-themed-tertiary border-b border-themed">
              <tr>
                <th class="w-[18%] text-left text-[11px] font-mono font-medium text-themed-faint uppercase tracking-wider px-4 py-2.5">{{ t('admin.users.inviteCode') }}</th>
                <th class="w-[15%] text-left text-[11px] font-mono font-medium text-themed-faint uppercase tracking-wider px-4 py-2.5">{{ t('admin.users.createdBy') }}</th>
                <th class="w-[12%] text-left text-[11px] font-mono font-medium text-themed-faint uppercase tracking-wider px-4 py-2.5">{{ t('admin.users.inviteStatus') }}</th>
                <th class="w-[15%] text-left text-[11px] font-mono font-medium text-themed-faint uppercase tracking-wider px-4 py-2.5">{{ t('admin.users.usedBy') }}</th>
                <th class="w-[15%] text-left text-[11px] font-mono font-medium text-themed-faint uppercase tracking-wider px-4 py-2.5">{{ t('admin.users.createdAt') }}</th>
                <th class="w-[15%] text-left text-[11px] font-mono font-medium text-themed-faint uppercase tracking-wider px-4 py-2.5">{{ t('admin.users.usedExpireAt') }}</th>
                <th class="w-[10%] text-right text-[11px] font-mono font-medium text-themed-faint uppercase tracking-wider px-4 py-2.5">{{ t('common.actions') }}</th>
              </tr>
            </thead>
            <tbody class="divide-themed">
              <tr v-for="invite in invites" :key="invite.id" class="hover:bg-themed-hover">
                <td class="px-4 py-3 font-mono tabular-nums text-sm text-themed-secondary truncate" :title="invite.code">{{ invite.code }}</td>
                <td class="px-4 py-3 text-sm">
                  <div v-if="invite.createdByUsername" class="flex items-center gap-2">
                    <UserAvatar
                      v-if="invite.createdByAvatarStyle"
                      :username="invite.createdByUsername"
                      :email="invite.createdByEmail"
                      :avatar-style="invite.createdByAvatarStyle"
                      :badge-id="invite.createdByAvatarBadgeId || null"
                      :size="24"
                    />
                    <span class="truncate text-themed">{{ invite.createdByUsername }}</span>
                  </div>
                  <span v-else class="text-themed-muted">-</span>
                </td>
                <td class="px-4 py-3">
                  <span :class="['badge whitespace-nowrap', getInviteStatus(invite).class]">{{ getInviteStatus(invite).label }}</span>
                </td>
                <td class="px-4 py-3 text-sm">
                  <div v-if="invite.usedByUsername" class="flex items-center gap-2">
                    <UserAvatar
                      v-if="invite.usedByAvatarStyle"
                      :username="invite.usedByUsername"
                      :email="invite.usedByEmail"
                      :avatar-style="invite.usedByAvatarStyle"
                      :badge-id="invite.usedByAvatarBadgeId || null"
                      :size="24"
                    />
                    <span class="truncate text-themed">{{ invite.usedByUsername }}</span>
                  </div>
                  <span v-else class="text-themed-muted">-</span>
                </td>
                <td class="px-4 py-3 text-sm text-themed-muted whitespace-nowrap">{{ formatDate(invite.createdAt) }}</td>
                <td class="px-4 py-3 text-sm text-themed-muted whitespace-nowrap">
                  <span v-if="invite.usedAt">{{ formatDate(invite.usedAt) }}</span>
                  <span v-else-if="invite.expiresAt">{{ formatDate(invite.expiresAt) }}</span>
                  <span v-else class="text-themed-faint">{{ t('admin.users.permanent') }}</span>
                </td>
                <td class="px-4 py-3 text-right whitespace-nowrap">
                  <button 
                    class="btn-ghost btn-sm text-error"
                    @click="deleteInvite(invite)"
                  >
                    {{ t('admin.users.deleteInvite') }}
                  </button>
                </td>
              </tr>
            </tbody>
          </table>
        </div>
      </template>

      <div 
        v-if="invitesTotal > 0" 
        class="flex items-center justify-between px-4 py-3 border-t border-themed"
      >
        <div class="flex items-center gap-3">
          <span class="text-sm" :class="themeStore.isDark ? 'text-gray-500' : 'text-gray-500'">
            {{ t('admin.users.totalRecords', { count: invitesTotal }) }}
          </span>
          <select
            v-model="invitesPageSize"
            class="text-sm rounded-md border-0 py-1 pl-2 pr-7 ring-1 ring-inset focus:ring-2 focus:ring-primary cursor-pointer"
            :class="themeStore.isDark 
              ? 'bg-gray-800 text-gray-300 ring-gray-700' 
              : 'bg-gray-50 text-gray-700 ring-gray-200'"
            @change="handleInvitesPageSizeChange"
          >
            <option :value="10">10 / {{ t('common.page') }}</option>
            <option :value="30">30 / {{ t('common.page') }}</option>
            <option :value="50">50 / {{ t('common.page') }}</option>
            <option :value="100">100 / {{ t('common.page') }}</option>
          </select>
        </div>
        <div v-if="invitesTotalPages > 1" class="flex items-center gap-1">
          <button
            :disabled="invitesPage <= 1"
            class="inline-flex items-center justify-center w-8 h-8 rounded-md text-sm transition-colors"
            :class="[
              invitesPage <= 1 
                ? 'opacity-40 cursor-not-allowed' 
                : themeStore.isDark 
                  ? 'hover:bg-gray-800 text-gray-400' 
                  : 'hover:bg-gray-100 text-gray-600'
            ]"
            @click="invitesPage--; loadInvites()"
          >
            <svg class="w-4 h-4" fill="none" stroke="currentColor" viewBox="0 0 24 24">
              <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M15 19l-7-7 7-7" />
            </svg>
          </button>
          <div 
            class="flex items-center gap-1 px-3 py-1.5 rounded-md text-sm font-medium"
            :class="themeStore.isDark ? 'bg-gray-800 text-gray-300' : 'bg-gray-100 text-gray-700'"
          >
            <span>{{ invitesPage }}</span>
            <span :class="themeStore.isDark ? 'text-gray-600' : 'text-gray-400'">/</span>
            <span :class="themeStore.isDark ? 'text-gray-500' : 'text-gray-500'">{{ invitesTotalPages }}</span>
          </div>
          <button
            :disabled="invitesPage >= invitesTotalPages"
            class="inline-flex items-center justify-center w-8 h-8 rounded-md text-sm transition-colors"
            :class="[
              invitesPage >= invitesTotalPages 
                ? 'opacity-40 cursor-not-allowed' 
                : themeStore.isDark 
                  ? 'hover:bg-gray-800 text-gray-400' 
                  : 'hover:bg-gray-100 text-gray-600'
            ]"
            @click="invitesPage++; loadInvites()"
          >
            <svg class="w-4 h-4" fill="none" stroke="currentColor" viewBox="0 0 24 24">
              <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M9 5l7 7-7 7" />
            </svg>
          </button>
        </div>
      </div>
    </div>

    <!-- 关联账号检测 -->
    <div v-if="activeTab === 'linkedAccounts'" class="space-y-4">
      <!-- 操作栏 -->
      <div class="flex flex-col sm:flex-row items-stretch sm:items-center justify-between gap-3 sm:gap-4">
        <div class="flex items-center gap-3">
          <label class="text-sm text-themed-secondary whitespace-nowrap">{{ t('admin.users.detectDays') }}</label>
          <select v-model.number="linkedAccountsDays" class="input w-auto flex-1 sm:flex-none">
            <option :value="30">30 {{ t('admin.users.daysUnit') }}</option>
            <option :value="60">60 {{ t('admin.users.daysUnit') }}</option>
            <option :value="90">90 {{ t('admin.users.daysUnit') }}</option>
            <option :value="180">180 {{ t('admin.users.daysUnit') }}</option>
            <option :value="365">365 {{ t('admin.users.daysUnit') }}</option>
          </select>
        </div>
        <button 
          class="btn-primary w-full sm:w-auto justify-center" 
          :disabled="linkedAccountsLoading"
          @click="loadLinkedAccounts"
        >
          <svg v-if="linkedAccountsLoading" class="w-4 h-4 animate-spin mr-1" fill="none" viewBox="0 0 24 24">
            <circle class="opacity-25" cx="12" cy="12" r="10" stroke="currentColor" stroke-width="4"></circle>
            <path class="opacity-75" fill="currentColor" d="M4 12a8 8 0 018-8V0C5.373 0 0 5.373 0 12h4zm2 5.291A7.962 7.962 0 014 12H0c0 3.042 1.135 5.824 3 7.938l3-2.647z"></path>
          </svg>
          <svg v-else class="w-4 h-4 mr-1" fill="none" stroke="currentColor" viewBox="0 0 24 24">
            <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M21 21l-6-6m2-5a7 7 0 11-14 0 7 7 0 0114 0z" />
          </svg>
          {{ linkedAccountsLoading ? t('admin.users.detecting') : t('admin.users.startDetect') }}
        </button>
      </div>

      <!-- 加载中 -->
      <div v-if="linkedAccountsLoading" class="card p-8 text-center">
        <svg class="w-8 h-8 animate-spin mx-auto text-themed-muted" fill="none" viewBox="0 0 24 24">
          <circle class="opacity-25" cx="12" cy="12" r="10" stroke="currentColor" stroke-width="4"></circle>
          <path class="opacity-75" fill="currentColor" d="M4 12a8 8 0 018-8V0C5.373 0 0 5.373 0 12h4zm2 5.291A7.962 7.962 0 014 12H0c0 3.042 1.135 5.824 3 7.938l3-2.647z"></path>
        </svg>
        <p class="text-sm text-themed-muted mt-3">{{ t('admin.users.detectingHint') }}</p>
      </div>

      <!-- 未检测 -->
      <div v-else-if="!linkedAccountsData" class="card p-8 text-center text-themed-muted text-sm">
        <svg class="w-12 h-12 mx-auto mb-3 opacity-50" fill="none" stroke="currentColor" viewBox="0 0 24 24">
          <path stroke-linecap="round" stroke-linejoin="round" stroke-width="1.5" d="M17 20h5v-2a3 3 0 00-5.356-1.857M17 20H7m10 0v-2c0-.656-.126-1.283-.356-1.857M7 20H2v-2a3 3 0 015.356-1.857M7 20v-2c0-.656.126-1.283.356-1.857m0 0a5.002 5.002 0 019.288 0M15 7a3 3 0 11-6 0 3 3 0 016 0zm6 3a2 2 0 11-4 0 2 2 0 014 0zM7 10a2 2 0 11-4 0 2 2 0 014 0z" />
        </svg>
        {{ t('admin.users.clickToDetect') }}
      </div>

      <!-- 检测结果 -->
      <template v-else>
        <!-- 摘要信息 -->
        <div class="card p-4">
          <div class="flex flex-wrap items-center gap-4 text-sm">
            <div class="flex items-center gap-2">
              <span class="text-themed-muted">{{ t('admin.users.detectTime') }}:</span>
              <span class="text-themed-secondary">{{ formatDate(linkedAccountsData.detectedAt) }}</span>
            </div>
            <div class="flex items-center gap-2">
              <span class="text-themed-muted">{{ t('admin.users.detectDuration') }}:</span>
              <span class="text-themed-secondary">{{ linkedAccountsData.durationMs }}ms</span>
            </div>
            <div class="flex items-center gap-2">
              <span class="text-themed-muted">{{ t('admin.users.detectRange') }}:</span>
              <span class="text-themed-secondary">{{ linkedAccountsData.days }} {{ t('admin.users.daysUnit') }}</span>
            </div>
          </div>
          <div class="flex flex-wrap gap-4 mt-3 pt-3 border-t border-themed">
            <div class="flex items-center gap-2">
              <span class="badge badge-warning">{{ linkedAccountsData.summary.ipGroups }}</span>
              <span class="text-sm text-themed-secondary">{{ t('admin.users.ipGroupCount') }}</span>
            </div>
            <div class="flex items-center gap-2">
              <span class="badge badge-info">{{ linkedAccountsData.summary.emailGroups }}</span>
              <span class="text-sm text-themed-secondary">{{ t('admin.users.emailGroupCount') }}</span>
            </div>
            <div class="flex items-center gap-2">
              <span class="badge badge-default">{{ linkedAccountsData.summary.usernameGroups }}</span>
              <span class="text-sm text-themed-secondary">{{ t('admin.users.usernameGroupCount') }}</span>
            </div>
          </div>
        </div>

        <!-- IP 关联组 -->
        <div v-if="linkedAccountsData.ipGroups.length > 0" class="space-y-2">
          <h3 class="text-sm font-medium text-themed flex items-center gap-2">
            <svg class="w-4 h-4" fill="none" stroke="currentColor" viewBox="0 0 24 24">
              <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M21 12a9 9 0 01-9 9m9-9a9 9 0 00-9-9m9 9H3m9 9a9 9 0 01-9-9m9 9c1.657 0 3-4.03 3-9s-1.343-9-3-9m0 18c-1.657 0-3-4.03-3-9s1.343-9 3-9m-9 9a9 9 0 019-9" />
            </svg>
            {{ t('admin.users.ipLinkedGroups') }} ({{ linkedAccountsData.ipGroups.length }})
          </h3>
          <div class="space-y-2">
            <div 
              v-for="group in linkedAccountsData.ipGroups" 
              :key="group.ip" 
              class="card overflow-hidden"
            >
              <button 
                class="w-full px-4 py-3 flex items-center justify-between hover:bg-themed-hover transition-colors text-left"
                @click="toggleIPGroup(group.ip)"
              >
                <div class="flex items-center gap-3">
                  <span class="font-mono tabular-nums text-sm text-themed">{{ group.ip }}</span>
                  <span class="badge badge-warning">{{ group.userCount }} {{ t('admin.users.usersCount') }}</span>
                  <span class="text-xs text-themed-muted">{{ group.totalLogins }} {{ t('admin.users.loginsCount') }}</span>
                </div>
                <svg 
                  class="w-4 h-4 text-themed-muted transition-transform" 
                  :class="{ 'rotate-180': linkedAccountsExpandedIP.has(group.ip) }"
                  fill="none" stroke="currentColor" viewBox="0 0 24 24"
                >
                  <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M19 9l-7 7-7-7" />
                </svg>
              </button>
              <div v-if="linkedAccountsExpandedIP.has(group.ip)" class="border-t border-themed">
                <div class="divide-y divide-themed">
                  <div 
                    v-for="user in group.users" 
                    :key="user.id" 
                    class="px-4 py-2 flex flex-col sm:flex-row sm:items-center justify-between gap-1 sm:gap-3 text-sm hover:bg-themed-hover"
                  >
                    <div class="flex flex-wrap items-center gap-2 sm:gap-3">
                      <span class="font-mono tabular-nums text-themed-muted">#{{ user.id }}</span>
                      <span class="font-medium text-themed">{{ user.username }}</span>
                      <span v-if="user.email" class="text-themed-muted truncate max-w-[200px]">{{ user.email }}</span>
                      <span :class="['badge', user.status === 'active' ? 'badge-success' : 'badge-error']">{{ user.status === 'active' ? t('admin.users.active') : t('admin.users.banned') }}</span>
                    </div>
                    <div class="text-xs text-themed-muted whitespace-nowrap">
                      {{ user.loginCount }} {{ t('admin.users.loginsCount') }} · {{ t('admin.users.lastLoginAt') }} {{ formatDate(user.lastLogin) }}
                    </div>
                  </div>
                </div>
              </div>
            </div>
          </div>
        </div>

        <!-- 邮箱相似组 -->
        <div v-if="linkedAccountsData.emailGroups.length > 0" class="space-y-2">
          <h3 class="text-sm font-medium text-themed flex items-center gap-2">
            <svg class="w-4 h-4" fill="none" stroke="currentColor" viewBox="0 0 24 24">
              <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M3 8l7.89 5.26a2 2 0 002.22 0L21 8M5 19h14a2 2 0 002-2V7a2 2 0 00-2-2H5a2 2 0 00-2 2v10a2 2 0 002 2z" />
            </svg>
            {{ t('admin.users.emailSimilarGroups') }} ({{ linkedAccountsData.emailGroups.length }})
          </h3>
          <div class="space-y-2">
            <div 
              v-for="group in linkedAccountsData.emailGroups" 
              :key="group.pattern" 
              class="card overflow-hidden"
            >
              <button 
                class="w-full px-4 py-3 flex items-center justify-between hover:bg-themed-hover transition-colors text-left"
                @click="toggleEmailGroup(group.pattern)"
              >
                <div class="flex items-center gap-3">
                  <span class="font-mono text-sm text-themed">{{ group.pattern }}*</span>
                  <span class="badge badge-info">{{ group.userCount }} {{ t('admin.users.usersCount') }}</span>
                </div>
                <svg 
                  class="w-4 h-4 text-themed-muted transition-transform" 
                  :class="{ 'rotate-180': linkedAccountsExpandedEmail.has(group.pattern) }"
                  fill="none" stroke="currentColor" viewBox="0 0 24 24"
                >
                  <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M19 9l-7 7-7-7" />
                </svg>
              </button>
              <div v-if="linkedAccountsExpandedEmail.has(group.pattern)" class="border-t border-themed">
                <div class="divide-y divide-themed">
                  <div 
                    v-for="user in group.users" 
                    :key="user.id" 
                    class="px-4 py-2 flex flex-col sm:flex-row sm:items-center justify-between gap-1 sm:gap-3 text-sm hover:bg-themed-hover"
                  >
                    <div class="flex flex-wrap items-center gap-2 sm:gap-3">
                      <span class="font-mono tabular-nums text-themed-muted">#{{ user.id }}</span>
                      <span class="font-medium text-themed">{{ user.username }}</span>
                      <span class="text-themed-secondary truncate max-w-[200px]">{{ user.email }}</span>
                      <span :class="['badge', user.status === 'active' ? 'badge-success' : 'badge-error']">{{ user.status === 'active' ? t('admin.users.active') : t('admin.users.banned') }}</span>
                    </div>
                    <div class="text-xs text-themed-muted whitespace-nowrap">
                      {{ t('admin.users.createdAt') }} {{ formatDate(user.createdAt) }}
                    </div>
                  </div>
                </div>
              </div>
            </div>
          </div>
        </div>

        <!-- 用户名相似组 -->
        <div v-if="linkedAccountsData.usernameGroups.length > 0" class="space-y-2">
          <h3 class="text-sm font-medium text-themed flex items-center gap-2">
            <svg class="w-4 h-4" fill="none" stroke="currentColor" viewBox="0 0 24 24">
              <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M16 7a4 4 0 11-8 0 4 4 0 018 0zM12 14a7 7 0 00-7 7h14a7 7 0 00-7-7z" />
            </svg>
            {{ t('admin.users.usernameSimilarGroups') }} ({{ linkedAccountsData.usernameGroups.length }})
          </h3>
          <div class="space-y-2">
            <div 
              v-for="group in linkedAccountsData.usernameGroups" 
              :key="group.pattern" 
              class="card overflow-hidden"
            >
              <button 
                class="w-full px-4 py-3 flex items-center justify-between hover:bg-themed-hover transition-colors text-left"
                @click="toggleUsernameGroup(group.pattern)"
              >
                <div class="flex items-center gap-3">
                  <span class="font-mono text-sm text-themed">{{ group.pattern }}*</span>
                  <span class="badge badge-default">{{ group.userCount }} {{ t('admin.users.usersCount') }}</span>
                </div>
                <svg 
                  class="w-4 h-4 text-themed-muted transition-transform" 
                  :class="{ 'rotate-180': linkedAccountsExpandedUsername.has(group.pattern) }"
                  fill="none" stroke="currentColor" viewBox="0 0 24 24"
                >
                  <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M19 9l-7 7-7-7" />
                </svg>
              </button>
              <div v-if="linkedAccountsExpandedUsername.has(group.pattern)" class="border-t border-themed">
                <div class="divide-y divide-themed">
                  <div 
                    v-for="user in group.users" 
                    :key="user.id" 
                    class="px-4 py-2 flex flex-col sm:flex-row sm:items-center justify-between gap-1 sm:gap-3 text-sm hover:bg-themed-hover"
                  >
                    <div class="flex flex-wrap items-center gap-2 sm:gap-3">
                      <span class="font-mono tabular-nums text-themed-muted">#{{ user.id }}</span>
                      <span class="font-medium text-themed">{{ user.username }}</span>
                      <span v-if="user.email" class="text-themed-muted truncate max-w-[200px]">{{ user.email }}</span>
                      <span :class="['badge', user.status === 'active' ? 'badge-success' : 'badge-error']">{{ user.status === 'active' ? t('admin.users.active') : t('admin.users.banned') }}</span>
                    </div>
                    <div class="text-xs text-themed-muted whitespace-nowrap">
                      {{ t('admin.users.createdAt') }} {{ formatDate(user.createdAt) }}
                    </div>
                  </div>
                </div>
              </div>
            </div>
          </div>
        </div>

        <!-- 无检测结果 -->
        <div 
          v-if="linkedAccountsData.ipGroups.length === 0 && linkedAccountsData.emailGroups.length === 0 && linkedAccountsData.usernameGroups.length === 0" 
          class="card p-8 text-center text-themed-muted text-sm"
        >
          <svg class="w-12 h-12 mx-auto mb-3 text-success opacity-70" fill="none" stroke="currentColor" viewBox="0 0 24 24">
            <path stroke-linecap="round" stroke-linejoin="round" stroke-width="1.5" d="M9 12l2 2 4-4m6 2a9 9 0 11-18 0 9 9 0 0118 0z" />
          </svg>
          {{ t('admin.users.noLinkedAccounts') }}
        </div>
      </template>
    </div>

    <VipLevelRulesEditor v-if="activeTab === 'userVipLevels'" type="user" />
    <VipBenefitHallSettings v-if="activeTab === 'vipBenefits'" />

    <!-- 生成邀请码配置弹窗 -->
    <Teleport to="body">
      <Transition name="modal">
        <div v-if="showGenerateModal" class="modal-overlay">
          <div class="modal-backdrop" @click="showGenerateModal = false"></div>
          <div class="modal-content">
            <div class="modal-header">
              <h3 class="modal-title">{{ t('admin.users.generateInviteTitle') }}</h3>
              <button class="text-themed-muted hover:text-themed" @click="showGenerateModal = false">
                <svg class="w-5 h-5" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                  <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M6 18L18 6M6 6l12 12" />
                </svg>
              </button>
            </div>
            <div class="modal-body space-y-4">
              <div>
                <label class="block text-sm text-themed-secondary mb-2">{{ t('admin.users.inviteCount') }}</label>
                <select v-model.number="inviteCount" class="input">
                  <option :value="1">1 {{ t('admin.users.countUnit') }}</option>
                  <option :value="5">5 {{ t('admin.users.countUnit') }}</option>
                  <option :value="20">20 {{ t('admin.users.countUnit') }}</option>
                  <option :value="50">50 {{ t('admin.users.countUnit') }}</option>
                  <option :value="100">100 {{ t('admin.users.countUnit') }}</option>
                </select>
              </div>
              <div>
                <label class="block text-sm text-themed-secondary mb-2">{{ t('admin.users.expireDays') }}</label>
                <select v-model.number="inviteExpireDays" class="input">
                  <option :value="1">{{ t('admin.users.day1') }}</option>
                  <option :value="3">{{ t('admin.users.day3') }}</option>
                  <option :value="7">{{ t('admin.users.day7') }}</option>
                  <option :value="14">{{ t('admin.users.day14') }}</option>
                  <option :value="30">{{ t('admin.users.day30') }}</option>
                  <option :value="0">{{ t('admin.users.permanentValid') }}</option>
                </select>
                <p class="text-xs text-themed-muted mt-1.5">{{ t('admin.users.expireHint') }}</p>
              </div>
            </div>
            <div class="modal-footer">
              <button class="btn-secondary" @click="showGenerateModal = false">{{ t('common.cancel') }}</button>
              <button :disabled="inviteGenerating" class="btn-primary" @click="generateInvite">
                <svg v-if="inviteGenerating" class="w-4 h-4 animate-spin mr-1" fill="none" viewBox="0 0 24 24">
                  <circle class="opacity-25" cx="12" cy="12" r="10" stroke="currentColor" stroke-width="4"></circle>
                  <path class="opacity-75" fill="currentColor" d="M4 12a8 8 0 018-8V0C5.373 0 0 5.373 0 12h4zm2 5.291A7.962 7.962 0 014 12H0c0 3.042 1.135 5.824 3 7.938l3-2.647z"></path>
                </svg>
                {{ inviteGenerating ? t('admin.users.generating') : t('admin.users.generate') }}
              </button>
            </div>
          </div>
        </div>
      </Transition>
    </Teleport>

    <!-- 创建用户弹窗 -->
    <Teleport to="body">
      <Transition name="modal">
        <div v-if="showCreateUserModal" class="modal-overlay">
          <div class="modal-backdrop" @click="closeCreateUserModal"></div>
          <div class="modal-content">
            <div class="modal-header">
              <h3 class="modal-title">{{ createUserResult ? t('admin.users.createUserSuccessTitle') : t('admin.users.create') }}</h3>
              <button class="text-themed-muted hover:text-themed" @click="closeCreateUserModal">
                <svg class="w-5 h-5" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                  <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M6 18L18 6M6 6l12 12" />
                </svg>
              </button>
            </div>
            <div v-if="!createUserResult" class="modal-body space-y-4">
              <p class="text-sm text-themed-muted">{{ t('admin.users.createUserDesc') }}</p>
              <div>
                <label class="block text-sm text-themed-secondary mb-2">{{ t('admin.users.createUserUsername') }}</label>
                <input v-model="createUserForm.username" type="text" class="input" :placeholder="t('admin.users.createUserUsernamePlaceholder')" autocomplete="off" />
                <p class="text-xs text-themed-muted mt-1.5">{{ t('admin.users.createUserUsernameHint') }}</p>
              </div>
              <div>
                <label class="block text-sm text-themed-secondary mb-2">{{ t('admin.users.createUserEmail') }}</label>
                <input v-model="createUserForm.email" type="email" class="input" :placeholder="t('admin.users.createUserEmailPlaceholder')" autocomplete="off" />
              </div>
              <div class="grid grid-cols-1 gap-4 sm:grid-cols-2">
                <div>
                  <label class="block text-sm text-themed-secondary mb-2">{{ t('admin.users.role') }}</label>
                  <select v-model="createUserForm.role" class="input">
                    <option value="user">{{ t('admin.users.user') }}</option>
                    <option value="admin">{{ t('admin.users.admin') }}</option>
                  </select>
                </div>
                <div>
                  <label class="block text-sm text-themed-secondary mb-2">{{ t('admin.users.status') }}</label>
                  <select v-model="createUserForm.status" class="input">
                    <option value="active">{{ t('admin.users.active') }}</option>
                    <option value="banned">{{ t('admin.users.banned') }}</option>
                  </select>
                </div>
              </div>
              <label class="flex cursor-pointer items-start gap-3 rounded-lg border border-themed p-3">
                <input v-model="createUserForm.verifyEmail" type="checkbox" class="checkbox mt-0.5" />
                <span>
                  <span class="block text-sm text-themed-secondary">{{ t('admin.users.createUserVerifyEmail') }}</span>
                  <span class="mt-1 block text-xs text-themed-muted">{{ t('admin.users.createUserVerifyEmailHint') }}</span>
                </span>
              </label>
              <p v-if="createUserError" class="text-sm text-red-500">{{ createUserError }}</p>
            </div>
            <div v-else class="modal-body space-y-3">
              <p class="text-sm text-themed-secondary">{{ t('admin.users.createUserResultHint') }}</p>
              <div class="bg-themed-tertiary rounded-lg p-4 font-mono tabular-nums text-lg text-center text-themed tracking-wider">
                {{ createUserResult.initialPassword }}
              </div>
              <p class="text-xs text-themed-muted">{{ t('admin.users.initialPasswordHint') }}</p>
            </div>
            <div class="modal-footer">
              <template v-if="!createUserResult">
                <button class="btn-secondary" @click="closeCreateUserModal">{{ t('common.cancel') }}</button>
                <button :disabled="createUserSubmitting" class="btn-primary" @click="submitCreateUser">
                  {{ createUserSubmitting ? t('admin.users.creating') : t('admin.users.createUserSubmit') }}
                </button>
              </template>
              <button v-else class="btn-primary flex-1" @click="copyInitialPassword">
                {{ initialPasswordCopied ? t('admin.users.copied') : t('admin.users.initialPasswordCopy') }}
              </button>
            </div>
          </div>
        </div>
      </Transition>
    </Teleport>

    <!-- 邀请码生成结果弹窗 -->
    <Teleport to="body">
      <Transition name="modal">
        <div v-if="showInviteModal" class="modal-overlay">
          <div class="modal-backdrop" @click="showInviteModal = false"></div>
          <div class="modal-content" :class="{ 'max-w-lg': newInviteCodes.length > 0 }">
            <div class="modal-header">
              <h3 class="modal-title">
                {{ t('admin.users.inviteGenerated') }}
                <span v-if="newInviteCodes.length > 0" class="text-themed-muted font-normal text-sm ml-2">
                  ({{ newInviteCodes.length }} {{ t('admin.users.countUnit') }})
                </span>
              </h3>
              <button class="text-themed-muted hover:text-themed" @click="showInviteModal = false">
                <svg class="w-5 h-5" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                  <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M6 18L18 6M6 6l12 12" />
                </svg>
              </button>
            </div>
            <div class="modal-body">
              <!-- 单个邀请码 -->
              <template v-if="newInviteCode">
                <div class="bg-themed-tertiary rounded-lg p-4 font-mono tabular-nums text-lg text-center text-themed tracking-wider mb-3">
                  {{ newInviteCode }}
                </div>
              </template>
              <!-- 批量邀请码 -->
              <template v-else-if="newInviteCodes.length > 0">
                <div class="bg-themed-tertiary rounded-lg p-3 font-mono tabular-nums text-sm text-themed max-h-64 overflow-y-auto mb-3">
                  <div v-for="(code, index) in newInviteCodes" :key="code" class="py-1 px-2 hover:bg-themed-hover rounded flex items-center justify-between">
                    <span>{{ index + 1 }}. {{ code }}</span>
                  </div>
                </div>
              </template>
              <div v-if="newInviteExpiresAt" class="text-center text-sm text-themed-muted mb-4">
                {{ t('admin.users.validUntil') }}: {{ formatDate(newInviteExpiresAt) }}
              </div>
              <div v-else class="text-center text-sm text-themed-muted mb-4">{{ t('admin.users.permanentValid') }}</div>
              <div class="flex gap-2">
                <button class="btn-primary flex-1" @click="copyCode">
                  {{ copied ? t('admin.users.copied') : (newInviteCodes.length > 0 ? t('admin.users.copyAllCodes') : t('admin.users.copyCode')) }}
                </button>
                <button v-if="newInviteCode" class="btn-secondary flex-1" @click="copyLink">{{ t('admin.users.copyLink') }}</button>
              </div>
            </div>
          </div>
        </div>
      </Transition>
    </Teleport>

    <!-- 重置密码确认弹窗 -->
    <Teleport to="body">
      <Transition name="modal">
        <div v-if="showResetPasswordModal" class="modal-overlay">
          <div class="modal-backdrop" @click="showResetPasswordModal = false"></div>
          <div class="modal-content">
            <div class="modal-header">
              <h3 class="modal-title">{{ t('admin.users.resetPassword') }}</h3>
              <button class="text-themed-muted hover:text-themed" @click="showResetPasswordModal = false">
                <svg class="w-5 h-5" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                  <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M6 18L18 6M6 6l12 12" />
                </svg>
              </button>
            </div>
            <div class="modal-body">
              <p class="text-themed-secondary">
                {{ t('admin.users.resetPasswordConfirm', { name: resetPasswordUser?.username }) }}
              </p>
              <p class="text-sm text-themed-muted mt-2">{{ t('admin.users.resetPasswordHint') }}</p>
              <div class="mt-4 space-y-3">
                <div>
                  <label class="block text-sm font-medium text-themed mb-1">{{ t('auth.newPassword') }}</label>
                  <input
                    v-model="resetPasswordForm.password"
                    type="password"
                    class="form-input w-full"
                    autocomplete="new-password"
                  />
                </div>
                <div>
                  <label class="block text-sm font-medium text-themed mb-1">{{ t('auth.confirmPassword') }}</label>
                  <input
                    v-model="resetPasswordForm.confirmPassword"
                    type="password"
                    class="form-input w-full"
                    autocomplete="new-password"
                  />
                </div>
              </div>
            </div>
            <div class="modal-footer">
              <button class="btn-secondary" @click="showResetPasswordModal = false">{{ t('common.cancel') }}</button>
              <button :disabled="resetPasswordLoading" class="btn-primary" @click="resetPassword">
                <svg v-if="resetPasswordLoading" class="w-4 h-4 animate-spin mr-1" fill="none" viewBox="0 0 24 24">
                  <circle class="opacity-25" cx="12" cy="12" r="10" stroke="currentColor" stroke-width="4"></circle>
                  <path class="opacity-75" fill="currentColor" d="M4 12a8 8 0 018-8V0C5.373 0 0 5.373 0 12h4zm2 5.291A7.962 7.962 0 014 12H0c0 3.042 1.135 5.824 3 7.938l3-2.647z"></path>
                </svg>
                {{ resetPasswordLoading ? t('admin.users.resetting') : t('admin.users.confirmResetPassword') }}
              </button>
            </div>
          </div>
        </div>
      </Transition>
    </Teleport>

    <!-- 取消2FA确认弹窗 -->
    <Teleport to="body">
      <Transition name="modal">
        <div v-if="showDisable2FAModal" class="modal-overlay">
          <div class="modal-backdrop" @click="showDisable2FAModal = false"></div>
          <div class="modal-content">
            <div class="modal-header">
              <h3 class="modal-title">{{ t('admin.users.disable2FA') }}</h3>
              <button class="text-themed-muted hover:text-themed" @click="showDisable2FAModal = false">
                <svg class="w-5 h-5" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                  <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M6 18L18 6M6 6l12 12" />
                </svg>
              </button>
            </div>
            <div class="modal-body">
              <p class="text-themed-secondary">
                {{ t('admin.users.disable2FAConfirm', { name: disable2FAUser?.username }) }}
              </p>
              <p class="text-sm text-themed-muted mt-2">{{ t('admin.users.disable2FAWarning') }}</p>
            </div>
            <div class="modal-footer">
              <button class="btn-secondary" @click="showDisable2FAModal = false">{{ t('common.cancel') }}</button>
              <button :disabled="disable2FALoading" class="btn-danger" @click="disable2FA">
                {{ disable2FALoading ? t('admin.system.saving') : t('common.confirm') }}
              </button>
            </div>
          </div>
        </div>
      </Transition>
    </Teleport>

    <!-- 解绑GitHub确认弹窗 -->
    <Teleport to="body">
      <Transition name="modal">
        <div v-if="showUnbindGitHubModal" class="modal-overlay">
          <div class="modal-backdrop" @click="showUnbindGitHubModal = false"></div>
          <div class="modal-content">
            <div class="modal-header">
              <h3 class="modal-title">{{ t('admin.users.unbindGitHub') }}</h3>
              <button class="text-themed-muted hover:text-themed" @click="showUnbindGitHubModal = false">
                <svg class="w-5 h-5" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                  <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M6 18L18 6M6 6l12 12" />
                </svg>
              </button>
            </div>
            <div class="modal-body">
              <p class="text-themed-secondary">
                {{ t('admin.users.unbindGitHubConfirm', { name: unbindGitHubUser?.username }) }}
              </p>
              <p class="text-sm text-themed-muted mt-2">{{ t('admin.users.unbindGitHubWarning') }}</p>
            </div>
            <div class="modal-footer">
              <button class="btn-secondary" @click="showUnbindGitHubModal = false">{{ t('common.cancel') }}</button>
              <button :disabled="unbindGitHubLoading" class="btn-danger" @click="unbindGitHub">
                {{ unbindGitHubLoading ? t('admin.system.saving') : t('common.confirm') }}
              </button>
            </div>
          </div>
        </div>
      </Transition>
    </Teleport>

    <!-- 登录记录弹窗 -->
    <Teleport to="body">
      <Transition name="modal">
        <div v-if="showLoginRecordsModal" data-user-dialog="login" class="modal-overlay">
          <div class="modal-backdrop" @click="showLoginRecordsModal = false"></div>
          <div class="modal-content max-w-2xl">
            <div class="modal-header">
              <h3 class="modal-title">{{ t('admin.users.loginRecords') }} - {{ loginRecordsUser?.username }}</h3>
              <button class="text-themed-muted hover:text-themed" @click="showLoginRecordsModal = false">
                <svg class="w-5 h-5" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                  <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M6 18L18 6M6 6l12 12" />
                </svg>
              </button>
            </div>
            <div class="modal-body">
              <!-- 加载中 -->
              <div v-if="loginRecordsLoading" class="flex items-center justify-center py-8">
                <svg class="w-6 h-6 animate-spin text-themed-muted" fill="none" viewBox="0 0 24 24">
                  <circle class="opacity-25" cx="12" cy="12" r="10" stroke="currentColor" stroke-width="4"></circle>
                  <path class="opacity-75" fill="currentColor" d="M4 12a8 8 0 018-8V0C5.373 0 0 5.373 0 12h4zm2 5.291A7.962 7.962 0 014 12H0c0 3.042 1.135 5.824 3 7.938l3-2.647z"></path>
                </svg>
              </div>
              <div v-else-if="loginRecordsError" role="alert" class="text-sm text-rose-600 dark:text-rose-400 break-words">
                {{ loginRecordsError }} <button type="button" class="underline ml-2" @click="loadLoginRecords">{{ t('common.retry') }}</button>
              </div>
              <!-- 无记录 -->
              <div v-else-if="loginRecords.length === 0" class="text-center py-8 text-themed-muted text-sm">
                {{ t('admin.users.noLoginRecords') }}
              </div>
              <!-- 记录列表 -->
              <div v-else class="space-y-2 max-h-96 overflow-y-auto">
                <div 
                  v-for="record in loginRecords" 
                  :key="record.id" 
                  class="bg-themed-tertiary rounded-lg p-3 text-sm"
                >
                  <div class="flex items-start justify-between gap-4">
                    <div class="min-w-0 flex-1 space-y-1">
                      <!-- IP 地址 -->
                      <div class="font-mono tabular-nums text-themed">{{ record.ip }}</div>
                      <!-- 地理位置 -->
                      <div v-if="record.country" class="text-xs text-themed-muted">
                        {{ formatLocation(record) }}
                        <span v-if="record.isp" class="text-themed-faint"> · {{ record.isp }}</span>
                      </div>
                      <div v-else-if="record.isp" class="text-xs text-themed-muted">{{ record.isp }}</div>
                      <!-- 设备和浏览器 -->
                      <div v-if="record.userAgent" class="text-xs text-themed-faint">
                        {{ formatDevice(record.userAgent) }} · {{ formatBrowser(record.userAgent) }}
                      </div>
                    </div>
                    <div class="text-xs text-themed-muted whitespace-nowrap flex-shrink-0">
                      {{ formatDate(record.createdAt) }}
                    </div>
                  </div>
                </div>
              </div>
              <!-- 分页/记录数 -->
              <div v-if="loginRecords.length > 0" class="flex items-center justify-between text-sm text-themed-muted mt-4 pt-4 border-t border-themed">
                <span>{{ t('admin.users.totalRecords', { count: loginRecordsTotal }) }}</span>
                <div v-if="loginRecordsTotalPages > 1" class="flex items-center gap-2">
                  <button 
                    :disabled="loginRecordsPage <= 1" 
                    class="btn-ghost btn-sm"
                    @click="loginRecordsPage--; loadLoginRecords()"
                  >
                    {{ t('admin.users.prevPage') }}
                  </button>
                  <span>{{ loginRecordsPage }} / {{ loginRecordsTotalPages }}</span>
                  <button 
                    :disabled="loginRecordsPage >= loginRecordsTotalPages" 
                    class="btn-ghost btn-sm"
                    @click="loginRecordsPage++; loadLoginRecords()"
                  >
                    {{ t('admin.users.nextPage') }}
                  </button>
                </div>
              </div>
            </div>
            <div class="modal-footer">
              <button class="btn-secondary" @click="showLoginRecordsModal = false">{{ t('common.close') }}</button>
            </div>
          </div>
        </div>
      </Transition>
    </Teleport>

    <!-- 发送站内信弹窗 -->
    <Teleport to="body">
      <Transition name="modal">
        <div v-if="showSendMessageModal" class="modal-overlay">
          <div class="modal-backdrop" @click="showSendMessageModal = false"></div>
          <div class="modal-content max-w-lg">
            <div class="modal-header">
              <h3 class="modal-title">{{ t('admin.users.sendMessageTo', { username: sendMessageUser?.username }) }}</h3>
              <button class="modal-close" @click="showSendMessageModal = false">&times;</button>
            </div>
            <div class="modal-body space-y-4">
              <div>
                <label class="block text-sm text-themed-secondary mb-1.5">{{ t('admin.users.messageTitle') }}</label>
                <input 
                  v-model="sendMessageForm.title" 
                  type="text" 
                  class="input" 
                  :placeholder="t('admin.users.messageTitlePlaceholder')"
                  maxlength="200"
                />
                <p class="mt-1 text-xs text-themed-muted">{{ sendMessageForm.title.length }}/200</p>
              </div>
              <div>
                <label class="block text-sm text-themed-secondary mb-1.5">{{ t('admin.users.messageContent') }}</label>
                <textarea 
                  v-model="sendMessageForm.content" 
                  class="input min-h-[120px]" 
                  :placeholder="t('admin.users.messageContentPlaceholder')"
                  maxlength="5000"
                ></textarea>
                <p class="mt-1 text-xs text-themed-muted">{{ sendMessageForm.content.length }}/5000</p>
              </div>
            </div>
            <div class="modal-footer">
              <button class="btn-secondary" @click="showSendMessageModal = false">{{ t('common.cancel') }}</button>
              <button 
                class="btn-primary" 
                :disabled="sendMessageLoading || !sendMessageForm.title.trim() || !sendMessageForm.content.trim()"
                @click="sendMessage"
              >
                <svg v-if="sendMessageLoading" class="w-4 h-4 mr-1 animate-spin" fill="none" viewBox="0 0 24 24">
                  <circle class="opacity-25" cx="12" cy="12" r="10" stroke="currentColor" stroke-width="4"></circle>
                  <path class="opacity-75" fill="currentColor" d="M4 12a8 8 0 018-8V0C5.373 0 0 5.373 0 12h4z"></path>
                </svg>
                {{ sendMessageLoading ? t('common.sending') : t('common.send') }}
              </button>
            </div>
          </div>
        </div>
      </Transition>
    </Teleport>

    <!-- 用户余额详情弹窗 -->
    <Teleport to="body">
      <Transition name="modal">
        <div v-if="showBalanceModal" data-user-dialog="balance" class="modal-overlay">
          <div class="modal-backdrop" @click="closeBalanceModal"></div>
          <div class="modal-content max-w-2xl">
            <div class="modal-header">
              <h3 class="modal-title">{{ t('admin.users.balanceDetails') }} - {{ balanceUser?.username }}</h3>
              <button :disabled="adjustBalanceLoading" :aria-label="t('common.close')" class="text-themed-muted hover:text-themed" @click="closeBalanceModal">
                <svg class="w-5 h-5" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                  <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M6 18L18 6M6 6l12 12" />
                </svg>
              </button>
            </div>
            <!-- TAB 切换 -->
            <div class="grid grid-cols-2 sm:grid-cols-4 gap-1 border-b border-themed px-4">
              <button
                class="px-3 py-2 text-sm font-medium transition-colors border-b-2 -mb-px"
                :class="balanceTab === 'overview' ? 'border-primary-600 text-primary-600 dark:border-primary-400 dark:text-primary-400' : 'border-transparent text-themed-muted hover:text-themed'"
                :disabled="adjustBalanceLoading"
                @click="switchBalanceTab('overview')"
              >
                {{ t('admin.users.balanceOverview') }}
              </button>
              <button
                class="px-3 py-2 text-sm font-medium transition-colors border-b-2 -mb-px"
                :class="balanceTab === 'logs' ? 'border-primary-600 text-primary-600 dark:border-primary-400 dark:text-primary-400' : 'border-transparent text-themed-muted hover:text-themed'"
                :disabled="adjustBalanceLoading"
                @click="switchBalanceTab('logs')"
              >
                {{ t('admin.users.balanceLogs') }}
              </button>
              <button
                class="px-3 py-2 text-sm font-medium transition-colors border-b-2 -mb-px"
                :class="balanceTab === 'recharge' ? 'border-primary-600 text-primary-600 dark:border-primary-400 dark:text-primary-400' : 'border-transparent text-themed-muted hover:text-themed'"
                :disabled="adjustBalanceLoading"
                @click="switchBalanceTab('recharge')"
              >
                {{ t('admin.users.rechargeRecords') }}
              </button>
              <button
                class="px-3 py-2 text-sm font-medium transition-colors border-b-2 -mb-px"
                :class="balanceTab === 'adjust' ? 'border-primary-600 text-primary-600 dark:border-primary-400 dark:text-primary-400' : 'border-transparent text-themed-muted hover:text-themed'"
                :disabled="adjustBalanceLoading"
                @click="switchBalanceTab('adjust')"
              >
                {{ t('admin.users.adjustBalance') }}
              </button>
            </div>
            <div class="modal-body">
              <!-- 余额概览 TAB -->
              <div v-if="balanceTab === 'overview'">
                <div v-if="balanceInfoLoading" class="flex items-center justify-center py-8">
                  <svg class="w-6 h-6 animate-spin text-themed-muted" fill="none" viewBox="0 0 24 24">
                    <circle class="opacity-25" cx="12" cy="12" r="10" stroke="currentColor" stroke-width="4"></circle>
                    <path class="opacity-75" fill="currentColor" d="M4 12a8 8 0 018-8V0C5.373 0 0 5.373 0 12h4zm2 5.291A7.962 7.962 0 014 12H0c0 3.042 1.135 5.824 3 7.938l3-2.647z"></path>
                  </svg>
                </div>
                <div v-else-if="balanceInfoError" role="alert" class="text-sm text-rose-600 dark:text-rose-400 break-words">
                  {{ balanceInfoError }} <button type="button" class="underline ml-2" @click="loadBalanceInfo">{{ t('common.retry') }}</button>
                </div>
                <div v-else class="grid grid-cols-3 gap-4">
                  <div class="bg-themed-tertiary rounded-lg p-4 text-center">
                    <div class="font-mono text-2xl font-semibold tabular-nums" :class="balanceInfo.balance > 0 ? 'text-success' : 'text-themed'">
                      ¥{{ balanceInfo.balance.toFixed(2) }}
                    </div>
                    <div class="mt-2 text-[11px] font-medium uppercase tracking-wider text-themed-faint">{{ t('admin.users.currentBalance') }}</div>
                  </div>
                  <div class="bg-themed-tertiary rounded-lg p-4 text-center">
                    <div class="font-mono text-2xl font-semibold tabular-nums text-themed">
                      ¥{{ balanceInfo.totalRecharge.toFixed(2) }}
                    </div>
                    <div class="mt-2 text-[11px] font-medium uppercase tracking-wider text-themed-faint">{{ t('admin.users.totalRecharge') }}</div>
                  </div>
                  <div class="bg-themed-tertiary rounded-lg p-4 text-center">
                    <div class="font-mono text-2xl font-semibold tabular-nums text-warning">
                      ¥{{ balanceInfo.totalConsume.toFixed(2) }}
                    </div>
                    <div class="mt-2 text-[11px] font-medium uppercase tracking-wider text-themed-faint">{{ t('admin.users.totalConsume') }}</div>
                  </div>
                </div>
              </div>

              <!-- 余额明细 TAB -->
              <div v-if="balanceTab === 'logs'">
                <!-- 抽奖筛选按钮 -->
                <div class="flex justify-end mb-3">
                  <button
                    class="btn btn-xs"
                    :class="balanceLogsShowLotteryGiftOnly ? 'btn-primary' : 'btn-ghost'"
                    @click="balanceLogsShowLotteryGiftOnly = !balanceLogsShowLotteryGiftOnly; balanceLogsPage = 1; loadBalanceLogs()"
                  >
                    <svg class="w-3 h-3 mr-1" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                      <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M12 8c-1.657 0-3 .895-3 2s1.343 2 3 2 3 .895 3 2-1.343 2-3 2m0-8c1.11 0 2.08.402 2.599 1M12 8V7m0 1v8m0 0v1m0-1c-1.11 0-2.08-.402-2.599-1M21 12a9 9 0 11-18 0 9 9 0 0118 0z"></path>
                    </svg>
                    {{ balanceLogsShowLotteryGiftOnly ? t('wallet.showingLotteryGift') : t('wallet.showLotteryGift') }}
                  </button>
                </div>
                <div v-if="balanceLogsLoading" class="flex items-center justify-center py-8">
                  <svg class="w-6 h-6 animate-spin text-themed-muted" fill="none" viewBox="0 0 24 24">
                    <circle class="opacity-25" cx="12" cy="12" r="10" stroke="currentColor" stroke-width="4"></circle>
                    <path class="opacity-75" fill="currentColor" d="M4 12a8 8 0 018-8V0C5.373 0 0 5.373 0 12h4zm2 5.291A7.962 7.962 0 014 12H0c0 3.042 1.135 5.824 3 7.938l3-2.647z"></path>
                  </svg>
                </div>
                <div v-else-if="balanceLogsError" role="alert" class="text-sm text-rose-600 dark:text-rose-400 break-words">
                  {{ balanceLogsError }} <button type="button" class="underline ml-2" @click="loadBalanceLogs">{{ t('common.retry') }}</button>
                </div>
                <div v-else-if="balanceLogs.length === 0" class="text-center py-8 text-themed-muted text-sm">
                  {{ t('admin.users.noBalanceLogs') }}
                </div>
                <div v-else>
                  <div class="space-y-2 max-h-80 overflow-y-auto">
                    <div 
                      v-for="log in balanceLogs" 
                      :key="log.id" 
                      class="bg-themed-tertiary rounded-lg p-3 text-sm flex items-center justify-between"
                    >
                      <div class="min-w-0 flex-1">
                        <div class="flex items-center gap-2">
                          <span class="badge" :class="log.amount > 0 ? 'badge-success' : 'badge-error'">
                            {{ getBalanceLogTypeLabel(log.type) }}
                          </span>
                          <span class="font-mono tabular-nums font-medium" :class="log.amount > 0 ? 'text-success' : 'text-error'">
                            {{ log.amount > 0 ? '+' : '' }}¥{{ log.amount.toFixed(2) }}
                          </span>
                        </div>
                        <div v-if="log.remark" class="text-xs text-themed-muted mt-1 truncate">{{ log.remark }}</div>
                      </div>
                      <div class="text-xs text-themed-muted whitespace-nowrap ml-4">{{ formatDate(log.createdAt) }}</div>
                    </div>
                  </div>
                  <!-- 分页 -->
                  <div v-if="balanceLogsTotalPages > 1" class="flex items-center justify-between text-sm text-themed-muted mt-4 pt-4 border-t border-themed">
                    <span>{{ t('admin.users.totalRecords', { count: balanceLogsTotal }) }}</span>
                    <div class="flex items-center gap-2">
                      <button 
                        :disabled="balanceLogsPage <= 1" 
                        class="btn-ghost btn-sm"
                        @click="balanceLogsPage--; loadBalanceLogs()"
                      >
                        {{ t('admin.users.prevPage') }}
                      </button>
                      <span>{{ balanceLogsPage }} / {{ balanceLogsTotalPages }}</span>
                      <button 
                        :disabled="balanceLogsPage >= balanceLogsTotalPages" 
                        class="btn-ghost btn-sm"
                        @click="balanceLogsPage++; loadBalanceLogs()"
                      >
                        {{ t('admin.users.nextPage') }}
                      </button>
                    </div>
                  </div>
                </div>
              </div>

              <!-- 充值记录 TAB -->
              <div v-if="balanceTab === 'recharge'">
                <div v-if="rechargeRecordsLoading" class="flex items-center justify-center py-8">
                  <svg class="w-6 h-6 animate-spin text-themed-muted" fill="none" viewBox="0 0 24 24">
                    <circle class="opacity-25" cx="12" cy="12" r="10" stroke="currentColor" stroke-width="4"></circle>
                    <path class="opacity-75" fill="currentColor" d="M4 12a8 8 0 018-8V0C5.373 0 0 5.373 0 12h4zm2 5.291A7.962 7.962 0 014 12H0c0 3.042 1.135 5.824 3 7.938l3-2.647z"></path>
                  </svg>
                </div>
                <div v-else-if="rechargeRecordsError" role="alert" class="text-sm text-rose-600 dark:text-rose-400 break-words">
                  {{ rechargeRecordsError }} <button type="button" class="underline ml-2" @click="loadRechargeRecords">{{ t('common.retry') }}</button>
                </div>
                <div v-else-if="rechargeRecords.length === 0" class="text-center py-8 text-themed-muted text-sm">
                  {{ t('admin.users.noRechargeRecords') }}
                </div>
                <div v-else>
                  <div class="space-y-2 max-h-80 overflow-y-auto">
                    <div 
                      v-for="record in rechargeRecords" 
                      :key="record.id" 
                      class="bg-themed-tertiary rounded-lg p-3 text-sm flex items-center justify-between"
                    >
                      <div class="min-w-0 flex-1">
                        <div class="flex items-center gap-2">
                          <span class="font-mono tabular-nums font-medium text-themed">¥{{ record.amount.toFixed(2) }}</span>
                          <span :class="['badge', getRechargeStatusStyle(record.status)]">
                            {{ t('wallet.status.' + record.status) }}
                          </span>
                        </div>
                        <div class="text-xs text-themed-muted mt-1">
                          {{ record.orderNo }}
                          <span v-if="record.provider"> · {{ record.provider.name }}</span>
                        </div>
                      </div>
                      <div class="text-xs text-themed-muted whitespace-nowrap ml-4">{{ formatDate(record.createdAt) }}</div>
                    </div>
                  </div>
                  <!-- 分页 -->
                  <div v-if="rechargeRecordsTotalPages > 1" class="flex items-center justify-between text-sm text-themed-muted mt-4 pt-4 border-t border-themed">
                    <span>{{ t('admin.users.totalRecords', { count: rechargeRecordsTotal }) }}</span>
                    <div class="flex items-center gap-2">
                      <button 
                        :disabled="rechargeRecordsPage <= 1" 
                        class="btn-ghost btn-sm"
                        @click="rechargeRecordsPage--; loadRechargeRecords()"
                      >
                        {{ t('admin.users.prevPage') }}
                      </button>
                      <span>{{ rechargeRecordsPage }} / {{ rechargeRecordsTotalPages }}</span>
                      <button 
                        :disabled="rechargeRecordsPage >= rechargeRecordsTotalPages" 
                        class="btn-ghost btn-sm"
                        @click="rechargeRecordsPage++; loadRechargeRecords()"
                      >
                        {{ t('admin.users.nextPage') }}
                      </button>
                    </div>
                  </div>
                </div>
              </div>

              <!-- 调整余额 TAB -->
              <fieldset v-if="balanceTab === 'adjust'" :disabled="adjustBalanceLoading" class="space-y-4">
                <!-- 调整类型 -->
                <div>
                  <label class="block text-sm text-themed-secondary mb-2">{{ t('admin.users.adjustType') }}</label>
                  <div class="flex gap-3">
                    <label class="flex items-center gap-2 cursor-pointer">
                      <input 
                        v-model="adjustBalanceForm.type" 
                        type="radio" 
                        value="add" 
                        class="w-4 h-4 text-primary"
                      />
                      <span class="text-sm text-success">{{ t('admin.users.addBalance') }}</span>
                    </label>
                    <label class="flex items-center gap-2 cursor-pointer">
                      <input 
                        v-model="adjustBalanceForm.type" 
                        type="radio" 
                        value="deduct" 
                        class="w-4 h-4 text-primary"
                      />
                      <span class="text-sm text-error">{{ t('admin.users.deductBalance') }}</span>
                    </label>
                  </div>
                </div>
                <!-- 金额 -->
                <div>
                  <label class="block text-sm text-themed-secondary mb-1.5">{{ t('admin.users.amount') }}</label>
                  <div class="relative">
                    <span class="absolute left-3 top-1/2 -translate-y-1/2 text-themed-muted">¥</span>
                    <input 
                      v-model="adjustBalanceForm.amount" 
                      type="number" 
                      step="0.01"
                      min="0.01"
                      max="99999999.99"
                      class="input pl-8" 
                      :placeholder="t('admin.users.amountPlaceholder')"
                    />
                  </div>
                </div>
                <!-- 理由 -->
                <div>
                  <label class="block text-sm text-themed-secondary mb-1.5">{{ t('admin.users.adjustReason') }} <span class="text-error">*</span></label>
                  <textarea 
                    v-model="adjustBalanceForm.reason" 
                    class="input min-h-[80px]" 
                    :placeholder="t('admin.users.adjustReasonPlaceholder')"
                    maxlength="500"
                  ></textarea>
                  <p class="mt-1 text-xs text-themed-muted">{{ adjustBalanceForm.reason.length }}/500</p>
                </div>
                <p v-if="adjustBalanceError" role="alert" class="text-sm text-rose-600 dark:text-rose-400 break-words">{{ adjustBalanceError }}</p>
                <!-- 提交按钮 -->
                <div class="pt-2">
                  <button 
                    class="btn-primary w-full" 
                    :disabled="!canAdjustBalance"
                    @click="submitAdjustBalance"
                  >
                    <svg v-if="adjustBalanceLoading" class="w-4 h-4 mr-1 animate-spin" fill="none" viewBox="0 0 24 24">
                      <circle class="opacity-25" cx="12" cy="12" r="10" stroke="currentColor" stroke-width="4"></circle>
                      <path class="opacity-75" fill="currentColor" d="M4 12a8 8 0 018-8V0C5.373 0 0 5.373 0 12h4z"></path>
                    </svg>
                    {{ adjustBalanceLoading ? t('common.submitting') : t('common.confirm') }}
                  </button>
                </div>
              </fieldset>
            </div>
            <div class="modal-footer">
              <button :disabled="adjustBalanceLoading" class="btn-secondary" @click="closeBalanceModal">{{ t('common.close') }}</button>
            </div>
          </div>
        </div>
      </Transition>
    </Teleport>
    
    <!-- 积分调整弹窗 -->
    <Teleport to="body">
      <Transition
        enter-active-class="transition-opacity duration-200"
        leave-active-class="transition-opacity duration-200"
        enter-from-class="opacity-0"
        leave-to-class="opacity-0"
      >
        <div 
          v-if="showPointsModal"
          data-user-dialog="points"
          class="fixed inset-0 bg-black/50 flex items-center justify-center z-50 p-4"
          @click.self="closePointsModal"
        >
          <div class="card p-6 w-full max-w-md">
            <h3 class="text-lg font-semibold text-themed mb-4">
              {{ t('admin.users.adjustPoints') }} - {{ pointsUser?.username }}
            </h3>
            <fieldset :disabled="adjustPointsLoading" class="space-y-4">
              <!-- 当前积分 -->
              <div class="flex items-center justify-between py-2 px-3 bg-themed-tertiary rounded-lg">
                <span class="text-sm text-themed-muted">{{ t('admin.users.currentPoints') }}</span>
                <span class="font-mono tabular-nums text-lg font-semibold text-themed">{{ pointsUser?.points || 0 }}</span>
              </div>
              <!-- 调整数量 -->
              <div>
                <label class="block text-sm text-themed-secondary mb-1.5">
                  {{ t('admin.users.pointsAmount') }}
                  <span class="text-themed-muted text-xs">({{ t('admin.users.pointsAmountHint') }})</span>
                </label>
                <input 
                  v-model="adjustPointsForm.amount" 
                  type="number"
                  step="1"
                  min="-1000000"
                  max="1000000"
                  class="input" 
                  :placeholder="t('admin.users.pointsAmountPlaceholder')"
                />
              </div>
              <!-- 理由 -->
              <div>
                <label class="block text-sm text-themed-secondary mb-1.5">
                  {{ t('admin.users.adjustReason') }} <span class="text-error">*</span>
                </label>
                <textarea 
                  v-model="adjustPointsForm.reason" 
                  class="input min-h-[80px]" 
                  :placeholder="t('admin.users.pointsReasonPlaceholder')"
                  maxlength="200"
                ></textarea>
              </div>
              <p v-if="adjustPointsError" role="alert" class="text-sm text-rose-600 dark:text-rose-400 break-words">{{ adjustPointsError }}</p>
              <!-- 按钮 -->
              <div class="flex justify-end gap-2 pt-2">
                <button class="btn btn-ghost" @click="closePointsModal">{{ t('common.cancel') }}</button>
                <button 
                  class="btn btn-primary" 
                  :disabled="!canAdjustPoints"
                  @click="submitAdjustPoints"
                >
                  <svg v-if="adjustPointsLoading" class="w-4 h-4 mr-1 animate-spin" fill="none" viewBox="0 0 24 24">
                    <circle class="opacity-25" cx="12" cy="12" r="10" stroke="currentColor" stroke-width="4"></circle>
                    <path class="opacity-75" fill="currentColor" d="M4 12a8 8 0 018-8V0C5.373 0 0 5.373 0 12h4z"></path>
                  </svg>
                  {{ adjustPointsLoading ? t('common.submitting') : t('common.confirm') }}
                </button>
              </div>
            </fieldset>
          </div>
        </div>
      </Transition>
    </Teleport>

    <!-- 托管余额弹窗 -->
    <Teleport to="body">
      <Transition name="modal">
        <div v-if="showHostingBalanceModal" data-user-dialog="hosting" class="modal-overlay">
          <div class="modal-backdrop" @click="closeHostingBalanceModal"></div>
          <div class="modal-content max-w-2xl">
            <div class="modal-header">
              <h3 class="modal-title">{{ t('admin.users.hostingBalanceDetails') }} - {{ hostingBalanceUser?.username }}</h3>
              <button :disabled="adjustHostingBalanceLoading" :aria-label="t('common.close')" class="text-themed-muted hover:text-themed" @click="closeHostingBalanceModal">
                <svg class="w-5 h-5" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                  <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M6 18L18 6M6 6l12 12" />
                </svg>
              </button>
            </div>
            <!-- TAB 切换 -->
            <div class="grid grid-cols-1 sm:grid-cols-3 gap-1 border-b border-themed px-4">
              <button
                class="px-3 py-2 text-sm font-medium transition-colors border-b-2 -mb-px"
                :class="hostingBalanceTab === 'overview' ? 'border-primary-600 text-primary-600 dark:border-primary-400 dark:text-primary-400' : 'border-transparent text-themed-muted hover:text-themed'"
                :disabled="adjustHostingBalanceLoading" @click="switchHostingBalanceTab('overview')"
              >
                {{ t('admin.users.hostingBalanceOverview') }}
              </button>
              <button
                class="px-3 py-2 text-sm font-medium transition-colors border-b-2 -mb-px"
                :class="hostingBalanceTab === 'logs' ? 'border-primary-600 text-primary-600 dark:border-primary-400 dark:text-primary-400' : 'border-transparent text-themed-muted hover:text-themed'"
                :disabled="adjustHostingBalanceLoading" @click="switchHostingBalanceTab('logs')"
              >
                {{ t('admin.users.hostingBalanceLogs') }}
              </button>
              <button
                class="px-3 py-2 text-sm font-medium transition-colors border-b-2 -mb-px"
                :class="hostingBalanceTab === 'adjust' ? 'border-primary-600 text-primary-600 dark:border-primary-400 dark:text-primary-400' : 'border-transparent text-themed-muted hover:text-themed'"
                :disabled="adjustHostingBalanceLoading" @click="switchHostingBalanceTab('adjust')"
              >
                {{ t('admin.users.adjustHostingBalance') }}
              </button>
            </div>
            <div class="modal-body">
              <!-- 概览 TAB -->
              <div v-if="hostingBalanceTab === 'overview'">
                <div v-if="hostingBalanceInfoLoading" class="flex items-center justify-center py-8">
                  <svg class="w-6 h-6 animate-spin text-themed-muted" fill="none" viewBox="0 0 24 24">
                    <circle class="opacity-25" cx="12" cy="12" r="10" stroke="currentColor" stroke-width="4"></circle>
                    <path class="opacity-75" fill="currentColor" d="M4 12a8 8 0 018-8V0C5.373 0 0 5.373 0 12h4zm2 5.291A7.962 7.962 0 014 12H0c0 3.042 1.135 5.824 3 7.938l3-2.647z"></path>
                  </svg>
                </div>
                <div v-else-if="hostingBalanceInfoError" role="alert" class="text-sm text-rose-600 dark:text-rose-400 break-words">
                  {{ hostingBalanceInfoError }} <button type="button" class="underline ml-2" @click="loadHostingBalanceInfo">{{ t('common.retry') }}</button>
                </div>
                <div v-else class="grid grid-cols-2 gap-4">
                  <div class="bg-themed-tertiary rounded-lg p-4 text-center">
                    <div class="font-mono text-2xl font-semibold tabular-nums" :class="hostingBalanceInfo.available > 0 ? 'text-success' : 'text-themed'">
                      ¥{{ hostingBalanceInfo.available.toFixed(2) }}
                    </div>
                    <div class="mt-2 text-[11px] font-medium uppercase tracking-wider text-themed-faint">{{ t('admin.users.availableBalance') }}</div>
                  </div>
                  <div class="bg-themed-tertiary rounded-lg p-4 text-center">
                    <div class="font-mono text-2xl font-semibold tabular-nums text-warning">
                      ¥{{ hostingBalanceInfo.frozen.toFixed(2) }}
                    </div>
                    <div class="mt-2 text-[11px] font-medium uppercase tracking-wider text-themed-faint">{{ t('admin.users.frozenBalance') }}</div>
                  </div>
                </div>
              </div>
              <!-- 明细 TAB -->
              <div v-else-if="hostingBalanceTab === 'logs'">
                <div v-if="hostingBalanceLogsLoading" class="flex items-center justify-center py-8">
                  <svg class="w-6 h-6 animate-spin text-themed-muted" fill="none" viewBox="0 0 24 24">
                    <circle class="opacity-25" cx="12" cy="12" r="10" stroke="currentColor" stroke-width="4"></circle>
                    <path class="opacity-75" fill="currentColor" d="M4 12a8 8 0 018-8V0C5.373 0 0 5.373 0 12h4zm2 5.291A7.962 7.962 0 014 12H0c0 3.042 1.135 5.824 3 7.938l3-2.647z"></path>
                  </svg>
                </div>
                <div v-else-if="hostingBalanceLogsError" role="alert" class="text-sm text-rose-600 dark:text-rose-400 break-words">
                  {{ hostingBalanceLogsError }} <button type="button" class="underline ml-2" @click="loadHostingBalanceLogs">{{ t('common.retry') }}</button>
                </div>
                <div v-else-if="hostingBalanceLogs.length === 0" class="text-center py-8 text-themed-muted">
                  {{ t('common.noData') }}
                </div>
                <div v-else>
                  <div class="space-y-3 lg:hidden">
                    <div
                      v-for="log in hostingBalanceLogs"
                      :key="log.id"
                      class="rounded-lg border border-themed p-3"
                    >
                      <div class="flex items-start justify-between gap-3">
                        <div class="min-w-0">
                          <span class="badge badge-default">{{ getHostingLogTypeLabel(log.type, log.actionType) }}</span>
                          <div class="mt-2 text-xs text-themed-muted">{{ new Date(log.createdAt).toLocaleString() }}</div>
                        </div>
                        <div
                          class="shrink-0 text-right font-mono text-sm font-semibold tabular-nums"
                          :class="log.type === 'income' || log.type === 'unfreeze' ? 'text-success' : 'text-error'"
                        >
                          {{ log.type === 'income' || log.type === 'unfreeze' ? '+' : '-' }}¥{{ Math.abs(log.amount).toFixed(2) }}
                        </div>
                      </div>
                      <div class="mt-3 flex items-center justify-between gap-3">
                        <span v-if="log.frozen" class="badge badge-warning">{{ t('admin.users.frozen') }}</span>
                        <span v-else class="badge badge-success">{{ t('admin.users.available') }}</span>
                        <span class="min-w-0 truncate text-sm text-themed-muted" :title="log.description">{{ log.description || '-' }}</span>
                      </div>
                    </div>
                  </div>

                  <div class="hidden overflow-hidden rounded-lg border border-themed lg:block">
                    <table class="w-full table-fixed text-sm">
                      <thead class="text-[11px] font-mono uppercase tracking-wider text-themed-faint border-b border-themed">
                        <tr>
                          <th class="w-[24%] text-left py-2.5 px-2 font-medium">{{ t('admin.users.logTime') }}</th>
                          <th class="w-[18%] text-left py-2.5 px-2 font-medium">{{ t('admin.users.logType') }}</th>
                          <th class="w-[16%] text-right py-2.5 px-2 font-medium">{{ t('admin.users.logAmount') }}</th>
                          <th class="w-[14%] text-left py-2.5 px-2 font-medium">{{ t('admin.users.logStatus') }}</th>
                          <th class="w-[28%] text-left py-2.5 px-2 font-medium">{{ t('admin.users.logDescription') }}</th>
                        </tr>
                      </thead>
                      <tbody class="divide-y divide-themed">
                        <tr v-for="log in hostingBalanceLogs" :key="log.id" class="hover:bg-themed-tertiary">
                          <td class="py-2 px-2 whitespace-nowrap text-themed-muted">
                            {{ new Date(log.createdAt).toLocaleString() }}
                          </td>
                          <td class="py-2 px-2 whitespace-nowrap">
                            <span class="badge badge-default">{{ getHostingLogTypeLabel(log.type, log.actionType) }}</span>
                          </td>
                          <td class="py-2 px-2 text-right whitespace-nowrap font-mono tabular-nums" :class="log.type === 'income' || log.type === 'unfreeze' ? 'text-success' : 'text-error'">
                            {{ log.type === 'income' || log.type === 'unfreeze' ? '+' : '-' }}¥{{ Math.abs(log.amount).toFixed(2) }}
                          </td>
                          <td class="py-2 px-2 whitespace-nowrap">
                            <span v-if="log.frozen" class="badge badge-warning">{{ t('admin.users.frozen') }}</span>
                            <span v-else class="badge badge-success">{{ t('admin.users.available') }}</span>
                          </td>
                          <td class="py-2 px-2 text-themed-muted max-w-xs truncate" :title="log.description">
                            {{ log.description || '-' }}
                          </td>
                        </tr>
                      </tbody>
                    </table>
                  </div>
                  <!-- 分页 -->
                  <div v-if="hostingBalanceLogsTotalPages > 1" class="flex justify-center mt-4 gap-1">
                    <button 
                      class="btn btn-xs btn-ghost" 
                      :disabled="hostingBalanceLogsPage <= 1"
                      @click="changeHostingBalanceLogsPage(hostingBalanceLogsPage - 1)"
                    >
                      {{ t('common.prev') }}
                    </button>
                    <span class="px-2 text-sm text-themed-muted">
                      {{ hostingBalanceLogsPage }} / {{ hostingBalanceLogsTotalPages }}
                    </span>
                    <button 
                      class="btn btn-xs btn-ghost" 
                      :disabled="hostingBalanceLogsPage >= hostingBalanceLogsTotalPages"
                      @click="changeHostingBalanceLogsPage(hostingBalanceLogsPage + 1)"
                    >
                      {{ t('common.next') }}
                    </button>
                  </div>
                </div>
              </div>
              <!-- 调整 TAB -->
              <fieldset v-else-if="hostingBalanceTab === 'adjust'" :disabled="adjustHostingBalanceLoading" class="space-y-4">
                <!-- 当前余额 -->
                <p v-if="hostingBalanceInfoLoading" class="text-sm text-themed-muted">{{ t('common.loading') }}</p>
                <div v-else-if="hostingBalanceInfoError" role="alert" class="text-sm text-rose-600 dark:text-rose-400 break-words">
                  {{ hostingBalanceInfoError }} <button type="button" class="underline ml-2" @click="loadHostingBalanceInfo">{{ t('common.retry') }}</button>
                </div>
                <div v-else class="grid grid-cols-2 gap-4 py-2 px-3 bg-themed-tertiary rounded-lg">
                  <div class="text-center">
                    <div class="font-mono text-lg font-semibold tabular-nums text-success">¥{{ hostingBalanceInfo.available.toFixed(2) }}</div>
                    <div class="text-xs text-themed-muted">{{ t('admin.users.availableBalance') }}</div>
                  </div>
                  <div class="text-center">
                    <div class="font-mono text-lg font-semibold tabular-nums text-warning">¥{{ hostingBalanceInfo.frozen.toFixed(2) }}</div>
                    <div class="text-xs text-themed-muted">{{ t('admin.users.frozenBalance') }}</div>
                  </div>
                </div>
                <!-- 调整类型 -->
                <div>
                  <label class="block text-sm text-themed-secondary mb-1.5">{{ t('admin.users.adjustType') }}</label>
                  <div class="flex gap-4">
                    <label class="flex items-center gap-2 cursor-pointer">
                      <input v-model="adjustHostingBalanceForm.type" type="radio" value="available" class="radio" />
                      <span class="text-sm">{{ t('admin.users.availableBalance') }}</span>
                    </label>
                    <label class="flex items-center gap-2 cursor-pointer">
                      <input v-model="adjustHostingBalanceForm.type" type="radio" value="frozen" class="radio" />
                      <span class="text-sm">{{ t('admin.users.frozenBalance') }}</span>
                    </label>
                  </div>
                </div>
                <!-- 操作类型 -->
                <div>
                  <label class="block text-sm text-themed-secondary mb-1.5">{{ t('admin.users.operation') }}</label>
                  <div class="flex gap-4">
                    <label class="flex items-center gap-2 cursor-pointer">
                      <input v-model="adjustHostingBalanceForm.operation" type="radio" value="add" class="radio" />
                      <span class="text-sm text-success">{{ t('admin.users.operationAdd') }}</span>
                    </label>
                    <label class="flex items-center gap-2 cursor-pointer">
                      <input v-model="adjustHostingBalanceForm.operation" type="radio" value="deduct" class="radio" />
                      <span class="text-sm text-error">{{ t('admin.users.operationDeduct') }}</span>
                    </label>
                  </div>
                </div>
                <!-- 金额 -->
                <div>
                  <label class="block text-sm text-themed-secondary mb-1.5">{{ t('admin.users.amount') }} <span class="text-error">*</span></label>
                  <input 
                    v-model="adjustHostingBalanceForm.amount" 
                    type="number" 
                    step="0.01"
                    min="0.01" max="99999999.99"
                    class="input" 
                    :placeholder="t('admin.users.amountPlaceholder')"
                  />
                </div>
                <!-- 理由 -->
                <div>
                  <label class="block text-sm text-themed-secondary mb-1.5">{{ t('admin.users.adjustReason') }} <span class="text-error">*</span></label>
                  <textarea 
                    v-model="adjustHostingBalanceForm.reason" 
                    class="input min-h-[80px]" 
                    :placeholder="t('admin.users.hostingReasonPlaceholder')"
                    maxlength="200"
                  ></textarea>
                  <p class="mt-1 text-xs text-themed-muted">{{ adjustHostingBalanceForm.reason.length }}/200</p>
                </div>
                <p v-if="adjustHostingBalanceError" role="alert" class="text-sm text-rose-600 dark:text-rose-400 break-words">{{ adjustHostingBalanceError }}</p>
                <!-- 按钮 -->
                <div class="flex justify-end gap-2 pt-2">
                  <button class="btn btn-ghost" @click="switchHostingBalanceTab('overview')">{{ t('common.cancel') }}</button>
                  <button 
                    class="btn btn-primary" 
                    :disabled="!canAdjustHostingBalance"
                    @click="submitAdjustHostingBalance"
                  >
                    <svg v-if="adjustHostingBalanceLoading" class="w-4 h-4 mr-1 animate-spin" fill="none" viewBox="0 0 24 24">
                      <circle class="opacity-25" cx="12" cy="12" r="10" stroke="currentColor" stroke-width="4"></circle>
                      <path class="opacity-75" fill="currentColor" d="M4 12a8 8 0 018-8V0C5.373 0 0 5.373 0 12h4z"></path>
                    </svg>
                    {{ adjustHostingBalanceLoading ? t('common.submitting') : t('common.confirm') }}
                  </button>
                </div>
              </fieldset>
            </div>
            <div class="modal-footer">
              <button :disabled="adjustHostingBalanceLoading" class="btn-secondary" @click="closeHostingBalanceModal">{{ t('common.close') }}</button>
            </div>
          </div>
        </div>
      </Transition>
    </Teleport>
  </div>
  <AdminUserEmailModal v-if="emailUser && dialogsAvailable" :user-id="emailUser.id" :username="emailUser.username" :session-key="dialogSession" @close="emailUser = null" @changed="emailChanged" />
</template>

<style scoped>
.user-delete-action { flex-shrink: 0; }
@media (pointer: coarse), (max-width: 1023px) { .user-delete-action { min-width: 44px; min-height: 44px; } }
.user-email-line { max-width: 18rem; }
.user-email-edit { display: inline-flex; align-items: center; justify-content: flex-start; flex-shrink: 0; width: 24px; height: 24px; padding: 4px; margin-left: 2px; border: 0; border-radius: 4px; background: transparent; color: inherit; cursor: pointer; }
.user-email-edit:hover { color: var(--text-primary, #171717); }
.user-email-edit:focus-visible { outline: 2px solid currentColor; outline-offset: 1px; }
:is(:global(.dark)) .user-email-edit:hover { color: #fafafa; }
@media (pointer: coarse), (max-width: 639px) { .user-email-edit { width: 44px; height: 44px; } }
@media (prefers-reduced-motion: reduce) {
  *,
  ::before,
  ::after {
    animation-duration: 0.001ms !important;
    transition-duration: 0.001ms !important;
  }
}
</style>
