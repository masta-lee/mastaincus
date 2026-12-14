import type { ProxySiteView, ProxySiteOperationRequest, ProxySiteMutationResult, ProxySiteDnsResult } from '@/types/proxy-sites'
import type { InstanceExpirySnapshot } from '@/types/instance-expiry'
import type { AdminUserEmailSnapshot } from '@/types/admin-user-email'
import type { HostSshConnection, OnboardingCredentials, CreateOnboardingRequest, OnboardingListResponse, OnboardingGatewayStatus, HostRegionGroup, HostMachineGroup, HostInventoryResponse, HostInventoryQuery, UpdateHostGroupsRequest, HostPoolPrice, HostPoolPriceInput, HostPoolInventoryRow } from '@/types/host-pool'
import axios, { type AxiosInstance } from 'axios'
import type { HostAbuseOverview, HostAbusePolicy } from '@/types/host-abuse-policy'
import type { GatewayDomainStatus } from '@/types/management-gateway'
import type { AdminInstancePushPreview, AdminInstancePushTarget } from '@/types/instance-push'
import type { OssConfig, OssTask, OssBackup, OssDirectory } from '@/types/aliyun-oss'
import type { GatewayManagementList, GatewayInspectionInput, GatewayInspectionResult, GatewayManagementTask, GatewayInstallationInput, GatewayInstallationConfirmation, GatewayBootstrapAuthorization, GatewayBootstrapMaterial, RemoteGatewaySetupInput } from '@/types/management-gateway'
import type { ExpiryEnforcementStatus, ExpiryHistoryQuery, ExpiryHistoryResponse } from '@/types/expiry-enforcement'
import type {GatewayEndpointStatus, GatewayDnsHost, GatewaySetupProgress } from '@/types/gateway-endpoint'
import { bindAuthSession } from './auth-session'
import type { SystemImageDownloadStatus } from '@/types/api'
import { buildApiUrl } from '@/utils/api-url'
import type { LoginRequest, LoginResponse, UpdateUserResponse, GenerateInviteRequest, InviteListResponse, User, BadgeCatalogItem, BadgeSeriesItem, UserQuota, UpdateUserRequest, Instance, InstanceWithDetails, InstanceStats, CreateInstanceRequest, CreateInstanceResponse, UpdateInstanceRequest, ChangeHostOptionsResponse, PortMapping, CreatePortMappingRequest, IpAddress, Ipv6Subnet, HostAgentStatusResponse, HostAgentInstallCommandResponse, HostAgentUpgradeRequestResponse, Snapshot, Backup, CreateSnapshotRequest, CreateBackupRequest, SnapshotPolicy, BackupPolicy, UpdateSnapshotPolicyRequest, UpdateBackupPolicyRequest, Host, HostWithDetails, AvailableHost, CreateHostRequest, UpdateHostRequest, Package, CreatePackageRequest, UpdatePackageRequest, SshKey, CreateSshKeyRequest, NotificationChannel, CreateNotificationChannelRequest, UpdateNotificationChannelRequest, OAuthConfig, UpdateOAuthConfigRequest, OAuthClientApp, AdminOAuthAuthorization, UpsertOAuthClientAppRequest, HelpArticle, CreateHelpArticleRequest, UpdateHelpArticleRequest, HostImagePolicy, SystemImage, CreateSystemImageRequest, UpdateSystemImageRequest, Log, PaginatedResponse, Ticket, TicketMessage, TicketStatus, TicketObjectLink, TicketObjectLinkType, TicketSupportContext, TicketInternalNote, CreateTicketRequest, PaginatedTickets, PaginatedTicketMessages, TerminalSavedCommand, CreateTerminalSavedCommandRequest, UpdateTerminalSavedCommandRequest, TelegramBindingStatus, TelegramBindTokenResponse, TelegramAdminBindingsResponse, TelegramWebhookDeleteResponse, TelegramWebhookInfoResponse, TelegramWebhookSetupResponse, VersionMetadata, SystemUpdateCheckResult, SystemUpdateTask, PublicApiScopeMetadata, CreateGiftCardBatchRequest, CreateGiftCardRequest, GiftCardListResponse, GiftCardRecord, GiftCardStats } from '@/types/api.js'

export type VipRuleType = 'user' | 'hosting'
export type VipConditionMode = 'any' | 'all'
export type UserVipMetric = 'totalRecharge' | 'totalConsume'

export interface VipBadgeStyle {
  backgroundColor: string
  textColor: string
}

export interface VipBenefitHallConfig {
  balance?: {
    enabled?: boolean
    amount?: number
  }
  points?: {
    enabled?: boolean
    amount?: number
  }
  instance?: {
    enabled?: boolean
    packageId?: number | null
    packageName?: string | null
    planId?: number | null
    planName?: string | null
    days?: number | null
    quantity?: number | null
  }
}

export type FinancialReconciliationStatus = 'normal' | 'discrepancy' | 'confirmed' | 'ignored'
export type FinancialReconciliationItemType =
  | 'recharge_missing_balance_log'
  | 'orphan_balance_log'
  | 'delivered_instance_missing_billing'
  | 'approved_adjustment_missing_balance_log'

export interface FinancialReconciliationItem {
  id: number
  itemKey: string
  itemType: FinancialReconciliationItemType
  status: FinancialReconciliationStatus
  sourceType: string
  sourceId: number | null
  userId: number | null
  user: { id: number; username: string } | null
  amount: number | null
  title: string
  detail: Record<string, unknown> | null
  note: string | null
  handledBy: { id: number; username: string } | null
  handledAt: string | null
  createdAt: string | null
  updatedAt: string | null
}

export interface FinancialReconciliationRun {
  id: number
  date: string
  status: FinancialReconciliationStatus
  summary: {
    timezone?: string
    recharge?: { count: number; amount: number; fee: number }
    balanceLogs?: { count: number; amount: number }
    instanceBilling?: { count: number; amount: number }
    approvedAdjustments?: { count: number; amount: number }
    hostingIncome?: { count: number; amount: number }
    discrepancies?: { total: number; byType: Record<string, number> }
  }
  createdBy: { id: number; username: string } | null
  updatedBy: { id: number; username: string } | null
  createdAt: string | null
  updatedAt: string | null
  items: FinancialReconciliationItem[]
}

export interface VipLevelRule {
  id?: number
  type: VipRuleType
  level: number
  enabled: boolean
  conditionMode: VipConditionMode
  userMetric?: UserVipMetric
  minRecharge: number | null
  minConsume: number | null
  minHostingIncome: number | null
  minHostingInstances: number | null
  benefits?: Record<string, unknown> & {
    badgeStyle?: VipBadgeStyle
    benefitHall?: VipBenefitHallConfig
  }
  badgeStyle?: VipBadgeStyle
}

export interface VipLevelRulesResponse {
  type: VipRuleType
  maxLevel: number
  userMetric?: UserVipMetric
  rules: VipLevelRule[]
}

export type VipProgressMetric = 'totalRecharge' | 'totalConsume' | 'totalHostingIncome' | 'instanceCount'

export interface VipProgressCondition {
  metric: VipProgressMetric
  current: number
  target: number
  remaining: number
  matched: boolean
  progress: number
}

export interface VipLevelProgress {
  currentLevel: number
  nextLevel: number | null
  conditionMode: VipConditionMode | null
  userMetric?: UserVipMetric | null
  progress: number
  isMaxLevel: boolean
  conditions: VipProgressCondition[]
}

export interface VipOverviewResponse {
  userVipLevel: number
  hostingVipLevel: number
  userVipBadgeStyle?: VipBadgeStyle | null
  hostingVipBadgeStyle?: VipBadgeStyle | null
  userVipMetric?: UserVipMetric
  userStats: {
    totalRecharge: number
    totalConsume: number
  }
  hostingStats: {
    totalHostingIncome: number
    instanceCount: number
  }
  userVipProgress?: VipLevelProgress
  hostingVipProgress?: VipLevelProgress
}

export type VipBenefitRewardType = 'balance' | 'points' | 'instance'
export type VipBenefitClaimStatus = 'delivered' | 'pending'
export type VipBenefitRewardState = 'claimable' | 'claimed' | 'locked' | 'blocked'

export interface VipBenefitRewardConfig {
  amount?: number
  packageId?: number | null
  packageName?: string | null
  planId?: number | null
  planName?: string | null
  days?: number
  quantity?: number
}

export interface VipBenefitClaim {
  id: number
  rewardId: number
  level: number
  status: VipBenefitClaimStatus
  claimNo: number
  snapshot: Record<string, unknown>
  deliveredAt: string | null
  createdAt: string
}

export interface VipBenefitReward {
  id: number
  level: number
  type: VipBenefitRewardType
  title: string
  description: string | null
  claimLimit: number
  sortOrder: number
  enabled: boolean
  config: VipBenefitRewardConfig
  createdAt?: string
  updatedAt?: string
  claimedCount?: number
  remainingClaims?: number
  state?: VipBenefitRewardState
  blockedByLevel?: number | null
  claims?: VipBenefitClaim[]
}

export interface VipBenefitRewardInput {
  level: number
  type: VipBenefitRewardType
  title: string
  description?: string | null
  claimLimit?: number
  sortOrder?: number
  enabled?: boolean
  config: VipBenefitRewardConfig
}

export interface VipBenefitAmountSummary {
  balanceAmount: number
  pointsAmount: number
  instanceQuantity: number
}

export interface VipBenefitOverviewResponse {
  currentLevel: number
  userVipMetric: UserVipMetric
  userStats: {
    totalRecharge: number
    totalConsume: number
  }
  userVipBadgeStyle?: VipBadgeStyle | null
  rewards: VipBenefitReward[]
  summary: {
    totalRewards: number
    unlockedRewards: number
    claimableRewards: number
    claimedRewards: number
    lockedRewards: number
    blockedRewards: number
    pendingRewards: number
    entitlement: VipBenefitAmountSummary
    remaining: VipBenefitAmountSummary
  }
}

// API 超时配置（毫秒）
const TIMEOUT = {
  DEFAULT: 30000,           // 30秒 - 普通请求
  MEDIUM: 60000,            // 60秒 - 中等耗时操作
  LONG: 120000,             // 120秒 - 较长操作（启动/停止/重启，需等待IP获取）
  SNAPSHOT: 180000,         // 3分钟 - 快照/备份操作
  REBUILD: 300000,          // 5分钟 - 重装系统
  CLONE: 600000,            // 10分钟 - 复制实例
  BATCH: 900000,            // 15分钟 - 批量操作
}

function buildTicketFormData(
  data: CreateTicketRequest | { content: string; attachments?: File[] }
): FormData {
  const formData = new FormData()

  if ('instanceId' in data && data.instanceId !== undefined && data.instanceId !== null) {
    formData.append('instanceId', String(data.instanceId))
  }
  if ('subject' in data) {
    formData.append('subject', data.subject)
  }
  if ('category' in data && data.category) {
    formData.append('category', data.category)
  }
  if ('priority' in data && data.priority) {
    formData.append('priority', data.priority)
  }

  formData.append('content', data.content ?? '')

  for (const file of data.attachments || []) {
    formData.append('images', file)
  }

  return formData
}

const API_BASE_URL = import.meta.env.VITE_API_BASE_URL || '/api'

// 创建 axios 实例
const http: AxiosInstance = axios.create({
  baseURL: API_BASE_URL,
  withCredentials: true,
  timeout: TIMEOUT.DEFAULT,
  headers: {
    'Content-Type': 'application/json'
  }
})

const ADMIN_LOGIN_PATH = '/admin/login'

bindAuthSession(http, () => {
  if (!window.location.pathname.startsWith(ADMIN_LOGIN_PATH)) window.location.href = ADMIN_LOGIN_PATH
})

// API 模块
const api = {
  checkout: {
    refunds: (): Promise<{ refunds: Array<{ id: string; orderId: string; amountCents: number; reason: string; createdAt: string; order: { userId: number }; payment: { providerName: string; method: string }; receipt: { tradeNo: string; amountCents: number; currency: string } }> }> => http.get('/checkout-admin/refunds'),
    completeRefund: (id: string, receipt: string): Promise<{ success: true }> =>
      http.post(`/checkout-admin/refunds/${encodeURIComponent(id)}/complete`, { receipt })
  },
  aliyunOss: {
    recoveryReadiness: (): Promise<import('@/types/aliyun-oss').RecoveryReadiness> => http.get('/admin/aliyun-oss/recovery-review/readiness'),
    recoveryEvidence: (data: unknown) => http.post('/admin/aliyun-oss/recovery-review/evidence', data),
    recoveryOrder: (id: string): Promise<import('@/types/aliyun-oss').RecoveryOrderReview> => http.get(`/admin/aliyun-oss/recovery-review/orders/${encodeURIComponent(id)}`),
    recoveryResolveOrder: (data: unknown) => http.post('/admin/aliyun-oss/recovery-review/orders/resolve', data),
    recoveryAccess: (page = 1): Promise<import('@/types/aliyun-oss').RecoveryAccessPage> => http.get('/admin/aliyun-oss/recovery-review/access', { params: { page } }),
    recoverySaveAccess: (data: unknown) => http.post('/admin/aliyun-oss/recovery-review/access', data),
    recoveryGateway: (data: unknown) => http.post('/admin/aliyun-oss/recovery-review/gateway', data, { timeout: 70000 }),
    recoveryGatewayStatus: (): Promise<{host:string;endpoint:string;local:boolean;helperReady:boolean;reachable:boolean;
      helper:{status:'pending'|'dispatched'|'retry'|'blocked'|'verified';attempt:number;nextAt:string;code:string|null}|null;
      mapping:{address:string;status:'pending'|'dispatched'|'retry'|'blocked'|'verified';attempt:number;nextAt:string;code:string|null}|null}> => http.get('/admin/aliyun-oss/recovery-review/gateway', { timeout: 45000 }),
    recoveryGatewayMap: (data:unknown): Promise<{id:string;queued:boolean}> => http.post('/admin/aliyun-oss/recovery-review/gateway/map',data),
    recoveryLegacyLinks: (data:unknown) => http.post('/admin/aliyun-oss/recovery-review/orders/legacy-links',data),
    recoveryBillingLinks: (data:unknown) => http.post('/admin/aliyun-oss/recovery-review/orders/billing-links',data),
    recoveryGatewayHelper: (data:unknown) => http.post('/admin/aliyun-oss/recovery-review/gateway/helper',data,{timeout:70000}),
    recoveryRegister: (data: unknown) => http.post('/admin/aliyun-oss/recovery-review/register', data, { timeout: 70000 }),
    recoveryRegisterAccount: (data: unknown): Promise<{userId:number;replayed:boolean}> => http.post('/admin/aliyun-oss/recovery-review/register-account',data),
    recoveryInstance: (id:number): Promise<{id:number;name:string;hostId:number;userId:number;uuid:string|null;createdAt:string|null;sourceHash:string;status:string}> => http.get(`/admin/aliyun-oss/recovery-review/instances/${id}`),
    recoveryInstanceEvidence: (data:unknown) => http.post('/admin/aliyun-oss/recovery-review/instance-evidence',data,{timeout:70000}),
    recoveryRegisterRecharge: (data: unknown) => http.post('/admin/aliyun-oss/recovery-review/register-recharge',data),
    retryRecoveryHosts: (batchId:string): Promise<{queued:number}> => http.post('/admin/aliyun-oss/recovery-review/hosts/retry',{batchId}),
    recoveryReview: (section: import('@/types/aliyun-oss').RecoveryReviewSection = 'balances', page = 1, hostPage = 1): Promise<import('@/types/aliyun-oss').RecoveryReviewReport> => http.get('/admin/aliyun-oss/recovery-review', { params: { section, page, hostPage } }),
    recoveryCorrectionAccount: (id: number): Promise<import('@/types/aliyun-oss').RecoveryCorrectionAccount> => http.get(`/admin/aliyun-oss/recovery-review/accounts/${id}`),
    reconcileRecovery: (correction: import('@/types/aliyun-oss').RecoveryCorrection, password: string, totpCode?: string): Promise<import('@/types/aliyun-oss').RecoveryCorrectionResponse> => http.post('/admin/aliyun-oss/recovery-review/reconcile', { correction, password, ...(totpCode ? { totpCode } : {}) }, { timeout: 30000 }),
    recoveryReconciliations: (page = 1): Promise<import('@/types/aliyun-oss').RecoveryReconciliationHistory> => http.get('/admin/aliyun-oss/recovery-review/reconciliations', { params: { page } }),
    probeRecoveryHost: (id: number): Promise<import('@/types/aliyun-oss').RecoveryHostProbe | {queued:true}> => http.post(`/admin/aliyun-oss/recovery-review/hosts/${id}/probe`, {}, { timeout: 70000 }),
    config: (): Promise<{ config: OssConfig | null; runtimeReady: boolean; recoveryHeld: boolean; activeTask: OssTask | null }> => http.get('/admin/aliyun-oss/config'),
    save: (data: Record<string, unknown>): Promise<{ config: OssConfig }> => http.put('/admin/aliyun-oss/config', data),
    test: (): Promise<{ config: OssConfig }> => http.post('/admin/aliyun-oss/test-connection', {}, { timeout: 180000 }),
    regions: (): Promise<{ regions: Array<{ id: string; name: string }> }> => http.get('/admin/aliyun-oss/regions'),
    buckets: (cursor?: string): Promise<{ buckets: Array<{ name: string; region: string; creationDate: string }>; nextCursor: string | null }> => http.get('/admin/aliyun-oss/buckets', { params: { cursor } }),
    createBucket: (region: string, name: string) => http.post('/admin/aliyun-oss/buckets', { region, name }),
    deleteBucket: (region: string, name: string, confirmation: string) => http.delete(`/admin/aliyun-oss/buckets/${encodeURIComponent(name)}`, { data: { region, confirmation } }),
    objects: (params: { region: string; bucket: string; prefix: string; cursor?: string }): Promise<OssDirectory> => http.get('/admin/aliyun-oss/objects', { params }),
    backups: (prefix?: string,cursor?:string): Promise<{ backups: OssBackup[];issues?:Array<{prefix:string;code:string}>;nextCursor?:string|null }> => http.get('/admin/aliyun-oss/backups', { params: { prefix,cursor }, timeout: 180000 }),
    tasks: (): Promise<{ tasks: OssTask[]; activeTask: OssTask | null; recoveryHeld: boolean; autoResume?:boolean; automaticRestore?:import('@/types/aliyun-oss').AutomaticRestore|null; continuationFailure?: {error:string;updatedAt:string} | null }> => http.get('/admin/aliyun-oss/tasks'),
    automaticRestore: (data:{id:string;prefix:string;password?:string}):Promise<{operation:import('@/types/aliyun-oss').AutomaticRestore}> => http.post('/admin/aliyun-oss/automatic-restores',data),
    backup: (): Promise<{ task: OssTask }> => http.post('/admin/aliyun-oss/backups'),
    preview: (prefix: string, password: string): Promise<{ task: OssTask }> => http.post('/admin/aliyun-oss/restore-previews', { prefix, password }),
    restore: (previewId: string, confirmation: string): Promise<{ task: OssTask }> => http.post('/admin/aliyun-oss/restores', { previewId, confirmation }),
    resume: (confirmation: string): Promise<{ task: OssTask }> => http.post('/admin/aliyun-oss/resume', { confirmation }),
    rollback: (confirmation: string): Promise<{ task: OssTask }> => http.post('/admin/aliyun-oss/rollback', { confirmation })
  },
  // 认证
  auth: {
    check2FA: (username: string): Promise<{ requires2FA: boolean }> =>
      http.post('/auth/check-2fa', { username }),
    login: (username: string, password: string, totpCode?: string, recoveryCode?: string, turnstileToken?: string): Promise<LoginResponse> =>
      http.post('/auth/login', { username, password, totpCode, recoveryCode, turnstileToken } as LoginRequest & { totpCode?: string; recoveryCode?: string; turnstileToken?: string }),
    me: (): Promise<{ user: User }> => http.get('/auth/me'),
    logout: (): Promise<void> => http.post('/auth/logout'),
    generateInvite: (data: GenerateInviteRequest = {}): Promise<{ code: string; codes?: string[]; count?: number; expiresAt?: string; url?: string }> =>
      http.post('/auth/invite', data),
    getInvites: (params: { page?: number; pageSize?: number; status?: 'used' | 'unused' } = {}): Promise<InviteListResponse> =>
      http.get('/auth/invites', { params }),
    deleteInvite: (id: number): Promise<void> => http.delete(`/auth/invites/${id}`),
    // 双因素认证
    get2FAStatus: (): Promise<{ enabled: boolean }> => http.get('/auth/2fa/status'),
    setup2FA: (): Promise<{ secret: string; qrCode: string; recoveryCodes: string[] }> =>
      http.post('/auth/2fa/setup'),
    enable2FA: (code: string): Promise<{ message: string }> =>
      http.post('/auth/2fa/enable', { code }),
    disable2FA: (password: string, code: string): Promise<{ message: string }> =>
      http.post('/auth/2fa/disable', { password, code }),
    getRecoveryCodes: (): Promise<{ total: number; remaining: number; used: number }> =>
      http.get('/auth/2fa/recovery-codes'),
    regenerateRecoveryCodes: (password: string, code: string): Promise<{ recoveryCodes: string[] }> =>
      http.post('/auth/2fa/regenerate-recovery-codes', { password, code }),
    // 登录历史
    getLoginHistory: (params?: { page?: number; pageSize?: number }): Promise<{
      records: Array<{
        id: number
        ip: string
        country: string | null
        region: string | null
        city: string | null
        isp: string | null
        timezone: string | null
        userAgent: string | null
        createdAt: string
      }>
      total: number
      page: number
      pageSize: number
      totalPages: number
    }> => http.get('/auth/login-history', { params })
  },

  // 用户管理
  users: {
    getEmail: (id: number, signal?: AbortSignal): Promise<AdminUserEmailSnapshot> => http.get(`/users/${id}/admin-email`, { signal }),
    setEmail: (id: number, data: { email: string; revision: string }, signal?: AbortSignal): Promise<AdminUserEmailSnapshot> => http.put(`/users/${id}/admin-email`, data, { signal }),
    list: (params: Record<string, unknown> = {}): Promise<PaginatedResponse<User>> =>
      http.get('/users', { params }),
    get: (id: number): Promise<{ user: User & { quota?: UserQuota } }> => http.get(`/users/${id}`),
    create: (data: { username: string; email: string; role: 'admin' | 'user'; status: 'active' | 'banned'; verifyEmail: boolean }): Promise<{ success: boolean; user: { id: number; username: string; email: string | null; role: 'admin' | 'user'; status: 'active' | 'banned' }; initialPassword?: string; emailSent?: boolean }> =>
      http.post('/users', data),
    update: (id: number, data: UpdateUserRequest): Promise<UpdateUserResponse> =>
      http.patch(`/users/${id}`, data),
    sendChangeEmailCode: (id: number, email: string): Promise<{ message: string; expiresAt: string }> =>
      http.post(`/users/${id}/change-email/send-code`, { email }),
    increaseQuota: (quota: { hostLimit?: number; friendLimit?: number }): Promise<{ message: string }> =>
      http.post('/users/me/quota/increase', quota),
    updateRole: (id: number, role: 'admin' | 'user'): Promise<{ message: string; role: 'admin' | 'user'; revokedSessions?: number }> =>
      http.patch(`/users/${id}/role`, { role }),
    updateStatus: (id: number, status: 'active' | 'banned', reason?: string): Promise<User> =>
      http.patch(`/users/${id}/status`, { status, reason }),
    recalculateQuota: (id: number): Promise<UserQuota> =>
      http.post(`/users/${id}/quota/recalculate`),
    delete: (id: number): Promise<void> => http.delete(`/users/${id}`),
    cleanup: (id: number): Promise<{accepted:boolean;pending:boolean}> => http.post(`/users/${id}/cleanup`, {confirm:true}),
    cleanupStatus: (id: number): Promise<{status:string;stage?:string;error?:string;remainingInstances?:number}> => http.get(`/users/${id}/cleanup`),
    // 管理员重置用户密码
    resetPassword: (id: number, password: string): Promise<{ message: string; username: string }> =>
      http.post(`/users/${id}/reset-password`, { password }),
    // 管理员取消用户 2FA
    disable2FA: (id: number): Promise<{ message: string }> =>
      http.post(`/users/${id}/disable-2fa`),
    // 管理员解绑用户 OAuth
    unbindOAuth: (userId: number, provider: 'github' | 'google'): Promise<{ message: string }> =>
      http.delete(`/users/${userId}/oauth/${provider}`),
    // 管理员获取用户登录记录
    getLoginRecords: (userId: number, params: { page?: number; pageSize?: number } = {}): Promise<{
      records: Array<{
        id: number
        ip: string
        country: string | null
        region: string | null
        city: string | null
        isp: string | null
        timezone: string | null
        userAgent: string | null
        createdAt: string
      }>
      total: number
      page: number
      pageSize: number
      totalPages: number
    }> => http.get(`/users/${userId}/login-records`, { params }),
    // 管理员检测关联账号
    detectLinkedAccounts: (days: number = 90): Promise<{
      detectedAt: string
      durationMs: number
      days: number
      summary: {
        ipGroups: number
        emailGroups: number
        usernameGroups: number
      }
      ipGroups: Array<{
        ip: string
        userCount: number
        totalLogins: number
        users: Array<{
          id: number
          username: string
          email: string | null
          status: string
          loginCount: number
          lastLogin: string
        }>
      }>
      emailGroups: Array<{
        pattern: string
        userCount: number
        users: Array<{
          id: number
          username: string
          email: string
          status: string
          createdAt: string
        }>
      }>
      usernameGroups: Array<{
        pattern: string
        userCount: number
        users: Array<{
          id: number
          username: string
          email: string | null
          status: string
          createdAt: string
        }>
      }>
    }> => http.get('/users/detect-linked-accounts', { params: { days } })
  },

  // 终端快捷命令
  terminalSavedCommands: {
    list: (): Promise<{ commands: TerminalSavedCommand[] }> =>
      http.get('/terminal-saved-commands'),
    create: (data: CreateTerminalSavedCommandRequest): Promise<{ message: string; command: TerminalSavedCommand }> =>
      http.post('/terminal-saved-commands', data),
    update: (id: number, data: UpdateTerminalSavedCommandRequest): Promise<{ message: string; command: TerminalSavedCommand }> =>
      http.put(`/terminal-saved-commands/${id}`, data),
    delete: (id: number): Promise<{ message: string }> =>
      http.delete(`/terminal-saved-commands/${id}`)
  },

  adminInstancePush: {
    preview: (id: number): Promise<AdminInstancePushPreview> => http.get(`/admin/instance-push/${id}`),
    target: (id: number, username: string): Promise<{ user: AdminInstancePushTarget }> =>
      http.get(`/admin/instance-push/${id}/target`, { params: { username } }),
    create: (id: number, data: { targetUsername: string; expectedOwnerId: number; expectedFee: number; acknowledge: boolean; remark?: string }):
      Promise<{ message: string; transfer: { id: number; status: string; toUser: AdminInstancePushTarget } }> =>
      http.post(`/admin/instance-push/${id}`, data)
  },

  // 实例管理
  instances: {
    list: (params: Record<string, unknown> = {}): Promise<PaginatedResponse<InstanceWithDetails> & { availableCountries?: string[] }> =>
      http.get('/instances', { params }),
    get: (id: number): Promise<InstanceWithDetails> => http.get(`/instances/${id}`),
    getPassword: (id: number): Promise<{ rootPassword: string | null }> => http.get(`/instances/${id}/password`),
    getStats: (id: number): Promise<InstanceStats & { status?: string }> => http.get(`/instances/${id}/stats`),
    create: (data: CreateInstanceRequest): Promise<CreateInstanceResponse> => http.post('/instances', data),
    getAvailableHosts: (params: Record<string, unknown> = {}): Promise<AvailableHost[]> =>
      http.get('/instances/available-hosts', { params }),
    getChangeHostOptions: (id: number): Promise<ChangeHostOptionsResponse> =>
      http.get(`/instances/${id}/change-host-options`),
    changeHost: (id: number, data: { targetHostId: number; sshKeyId: number }): Promise<{ message: string; taskId: number; status: string }> =>
      http.post(`/instances/${id}/change-host`, data),
    createTerminalTicket: (id: number): Promise<{ ticket: string; expiresIn: number }> =>
      http.post(`/ws/instances/${id}/terminal-ticket`, {}),
    updateOrder: (id: number, action: 'top' | 'up' | 'down' | 'bottom'): Promise<{ message: string; updated: number }> =>
      http.patch(`/instances/${id}/order`, { action }),
    delete: (id: number, reason?: string): Promise<{ message: string; refundAmount?: number }> =>
      http.delete(`/instances/${id}`, { data: reason ? { reason } : {}, timeout: TIMEOUT.LONG }),
    // 实例操作任务（异步模式）
    start: (id: number): Promise<{ message: string; taskId: number; status: string }> =>
      http.post(`/instances/${id}/start`, {}),
    stop: (id: number): Promise<{ message: string; taskId: number; status: string }> =>
      http.post(`/instances/${id}/stop`, {}),
    restart: (id: number): Promise<{ message: string; taskId: number; status: string }> =>
      http.post(`/instances/${id}/restart`, {}),
    // 获取实例的活跃任务
    getActiveTask: (id: number): Promise<{
      task: {
        id: number
        taskType: string
        status: string
        progress?: string | null
        error?: string | null
        queuePosition: number
        createdAt: string
        startedAt?: string | null
        finishedAt?: string | null
      } | null
    }> => http.get(`/instances/${id}/task`),
    // 获取任务详情
    getTaskById: (taskId: number): Promise<{
      task: {
        id: number
        instanceId: number
        instanceName?: string | null
        taskType: string
        status: string
        progress?: string | null
        error?: string | null
        queuePosition: number
        createdAt: string
        startedAt?: string | null
        finishedAt?: string | null
        newInstanceId?: number | null
      }
    }> => http.get(`/instances/tasks/${taskId}`),
    rebuild: (id: number, data: { image: string; sshKeyId?: number; customInitCommandIds?: number[] }): Promise<{ message: string; taskId: number; status: string }> =>
      http.post(`/instances/${id}/rebuild`, data),
    recreate: (id: number, data: { image: string; sshKeyId?: number; customInitCommandIds?: number[] }): Promise<{ message: string; taskId: number; status: string }> =>
      http.post(`/instances/${id}/recreate`, data),
    addPort: (id: number, data: CreatePortMappingRequest): Promise<PortMapping> =>
      http.post(`/instances/${id}/ports`, data),
    addPortBatch: (id: number, data: {
      protocol: 'tcp' | 'udp' | 'both'
      privatePortStart: number
      privatePortEnd: number
      publicPortStart?: number
      publicPortEnd?: number
      remark?: string
      portMappings?: Array<{ privatePort: number; publicPort: number }>
    }): Promise<{
      message: string
      mappings: Array<{ id: number; protocol: string; publicPort: number; privatePort: number }>
      count: number
    } | {
      error: string
      message: string
      conflicts: Array<{ publicPort: number; suggestedPort: number | null }>
      availableCount: number
    }> => http.post(`/instances/${id}/ports/batch`, data),
    deletePort: (id: number, portId: number): Promise<void> =>
      http.delete(`/instances/${id}/ports/${portId}`),
    // 快照
    getSnapshots: (id: number): Promise<Snapshot[]> => http.get(`/instances/${id}/snapshots`),
    createSnapshot: (id: number, data: CreateSnapshotRequest): Promise<{ message: string; snapshot: { id: number; name: string; incusName: string; description?: string; stateful: boolean } }> =>
      http.post(`/instances/${id}/snapshots`, data, { timeout: TIMEOUT.SNAPSHOT }),
    deleteSnapshot: (id: number, snapshotId: number): Promise<{ message: string }> =>
      http.delete(`/instances/${id}/snapshots/${snapshotId}`, { timeout: TIMEOUT.MEDIUM }),
    restoreSnapshot: (id: number, snapshotId: number): Promise<{ message: string }> =>
      http.post(`/instances/${id}/snapshots/${snapshotId}/restore`, {}, { timeout: TIMEOUT.SNAPSHOT }),
    getSnapshotPolicy: (id: number): Promise<SnapshotPolicy> =>
      http.get(`/instances/${id}/snapshot-policy`),
    retrySnapshotOperation: (id: number, operationId: string): Promise<{ operation: SnapshotPolicy['operation'] }> =>
      http.post(`/instances/${id}/snapshot-policy/operations/${operationId}/retry`, {}, { timeout: TIMEOUT.SNAPSHOT }),
    updateSnapshotPolicy: (id: number, data: UpdateSnapshotPolicyRequest): Promise<{ message: string }> =>
      http.put(`/instances/${id}/snapshot-policy`, data),
    // 备份
    getBackups: (id: number): Promise<Backup[]> => http.get(`/instances/${id}/backups`),
    createBackup: (id: number, data: CreateBackupRequest): Promise<Backup> =>
      http.post(`/instances/${id}/backups`, data, { timeout: TIMEOUT.SNAPSHOT }),
    deleteBackup: (id: number, backupId: number): Promise<void> =>
      http.delete(`/instances/${id}/backups/${backupId}`, { timeout: TIMEOUT.MEDIUM }),
    getBackupPolicy: (id: number): Promise<BackupPolicy> =>
      http.get(`/instances/${id}/backup-policy`),
    updateBackupPolicy: (id: number, data: UpdateBackupPolicyRequest): Promise<BackupPolicy> =>
      http.put(`/instances/${id}/backup-policy`, data),
    // 备份导出
    exportBackup: (id: number, backupId: number): Promise<{ taskId: string; status: string; expiresAt: string; downloadUrl: string }> =>
      http.post(`/instances/${id}/backups/${backupId}/export`, {}),
    getExportStatus: (id: number, taskId: string): Promise<{ taskId: string; status: string; error?: string; expiresAt: string }> =>
      http.get(`/instances/${id}/backups/export/${taskId}/status`),
    // 获取一次性下载 token（安全改进：使用短期 token 替代 JWT URL 参数）
    getDownloadToken: (id: number, taskId: string): Promise<{ downloadUrl: string; expiresIn: number }> =>
      http.post(`/instances/${id}/backups/export/${taskId}/download-token`, {}),
    // 已废弃：直接获取下载 URL（不安全，保留用于向后兼容）
    // @deprecated 使用 getDownloadToken 替代
    getExportDownloadUrl: (id: number, taskId: string): string =>
      buildApiUrl(`/instances/${id}/backups/export/${taskId}/download`),
    // 备份恢复
    restoreBackup: (id: number, backupId: number): Promise<{ taskId: string; status: string; message: string }> =>
      http.post(`/instances/${id}/restore/${backupId}`, {}, { timeout: TIMEOUT.SNAPSHOT }),
    getRestoreStatus: (id: number, taskId: string): Promise<{
      taskId: string
      status: string
      error?: string
      queuePosition: number
      duration: number | null
      createdAt: string
      startedAt: string | null
      finishedAt: string | null
    }> =>
      http.get(`/instances/${id}/restore/${taskId}`),
    rollbackRestore: (id: number, taskId: string): Promise<{ success: boolean; message: string }> =>
      http.post(`/instances/${id}/restore/${taskId}/rollback`, {}, { timeout: TIMEOUT.SNAPSHOT }),
    // 备份上传到远程存储
    uploadBackupRemote: (id: number, backupId: number, storageConfigId?: number): Promise<{
      taskId: number
      status: string
      queuePosition: number
      storageName: string
      message: string
    }> => http.post(`/instances/${id}/backups/${backupId}/upload-remote`, { storageConfigId }),
    getUploadTaskStatus: (id: number, taskId: number): Promise<{
      taskId: number
      status: 'PENDING' | 'PROCESSING' | 'COMPLETED' | 'FAILED'
      error?: string
      remoteFileName?: string
      fileSize?: string
      storageName?: string
      storageType?: string
      queuePosition: number
      duration: number | null
      createdAt: string
      startedAt: string | null
      finishedAt: string | null
    }> => http.get(`/instances/${id}/upload-tasks/${taskId}`),
    cancelUploadTask: (id: number, taskId: number): Promise<{ success: boolean; message: string }> =>
      http.delete(`/instances/${id}/upload-tasks/${taskId}`),
    getActiveUploadTask: (id: number): Promise<{
      task: {
        taskId: number
        backupId: number
        status: 'PENDING' | 'PROCESSING'
        storageName?: string
        storageType?: string
        queuePosition: number
        duration: number | null
        createdAt: string
        startedAt: string | null
        finishedAt: string | null
      } | null
    }> => http.get(`/instances/${id}/upload-tasks/active`),
    // 配额
    updateQuota: (id: number, data: UpdateInstanceRequest): Promise<Instance> =>
      http.patch(`/instances/${id}/quota`, data),
    // 重命名
    rename: (id: number, name: string): Promise<{ message: string; name: string }> =>
      http.patch(`/instances/${id}/rename`, { name }),
    // 更新配置（CPU、内存、磁盘）
    updateConfig: (id: number, data: { cpu?: number; memory?: number; disk?: number; monthlyTrafficLimit?: string | null }): Promise<{
      message: string
      instance: { id: number; cpu: number; memory: number; disk: number }
    }> => http.patch(`/instances/${id}/config`, data),
    // 复制实例
    clone: (id: number): Promise<{ message: string; taskId: number; status: string }> =>
      http.post(`/instances/${id}/clone`, {}),
    // 实例配置
    getConfig: (id: number): Promise<{
      config: {
        limits_read: string
        limits_write: string
        limits_read_iops: number
        limits_write_iops: number
        limits_ingress: string
        limits_egress: string
        limits_processes: number
        limits_cpu_priority: number
        boot_autostart: boolean
        boot_autostart_priority: number
        boot_autostart_delay: number
        boot_host_shutdown_timeout: number
      }
      overrides: Record<string, boolean>
      packageDefaults: {
        limits_read: string
        limits_write: string
        limits_read_iops: number
        limits_write_iops: number
        limits_ingress: string
        limits_egress: string
        limits_processes: number
        limits_cpu_priority: number
        boot_autostart: boolean
        boot_autostart_priority: number
        boot_autostart_delay: number
        boot_host_shutdown_timeout: number
      }
      ioLimitMode: 'throughput' | 'iops'
      swap: {
        available: boolean
        enabled: boolean
        sizeMb: number
        kind: 'container' | 'vm'
        requiresRunning: boolean
      }
    }> => http.get(`/instances/${id}/config`),
    enableSwap: (id: number): Promise<{ message: string; swapEnabled: boolean; swapSize: number }> =>
      http.post(`/instances/${id}/swap/enable`, {}),
    disableSwap: (id: number): Promise<{ message: string; swapEnabled: boolean; swapSize: number }> =>
      http.post(`/instances/${id}/swap/disable`, {}),
    updateInstanceConfig: (id: number, data: {
      limitsRead?: string | null
      limitsWrite?: string | null
      limitsReadIops?: number | null
      limitsWriteIops?: number | null
      limitsIngress?: string | null
      limitsEgress?: string | null
      limitsProcesses?: number | null
      limitsCpuPriority?: number | null
      bootAutostart?: boolean | null
      bootAutostartPriority?: number | null
      bootAutostartDelay?: number | null
      bootHostShutdownTimeout?: number | null
    }): Promise<{ message: string }> => http.patch(`/instances/${id}/advanced-config`, data),
    // 提升进程数限制
    boostProcesses: (id: number): Promise<{ message: string; newLimit: number }> =>
      http.post(`/instances/${id}/boost-processes`, {}),
    // IP 地址管理
    getIpAddresses: (id: number): Promise<{ ipAddresses: IpAddress[] }> =>
      http.get(`/instances/${id}/ips`),
    addIpAddress: (id: number, customAddress?: string): Promise<{ success: boolean; ipAddress: IpAddress }> =>
      http.post(`/instances/${id}/ips`, customAddress ? { customAddress } : {}, { timeout: TIMEOUT.MEDIUM }),
    deleteIpAddress: (id: number, ipId: number): Promise<{ success: boolean }> =>
      http.delete(`/instances/${id}/ips/${ipId}`, { timeout: TIMEOUT.MEDIUM }),
    // IPv6 地址管理 (新双网卡架构)
    setCustomIpv6: (id: number, ipId: number, address: string): Promise<{ success: boolean; ipAddress: IpAddress }> =>
      http.put(`/instances/${id}/ips/${ipId}/custom`, { address }, { timeout: TIMEOUT.MEDIUM }),
    // IPv6 网段管理
    getIpv6Subnets: (id: number): Promise<{ subnets: Ipv6Subnet[] }> =>
      http.get(`/instances/${id}/subnets`),
    allocateIpv6Subnet: (id: number, prefix: 112 | 120 | 124): Promise<{ success: boolean; subnet: Ipv6Subnet }> =>
      http.post(`/instances/${id}/subnet`, { prefix }, { timeout: TIMEOUT.MEDIUM }),
    deleteIpv6Subnet: (id: number, subnetId: number): Promise<{ success: boolean }> =>
      http.delete(`/instances/${id}/subnet/${subnetId}`, { timeout: TIMEOUT.MEDIUM }),
    // 站点管理
    getSites: (id: number): Promise<{
      sites: ProxySiteView[]
      caddyEnabled: boolean
      dnsRecordType: 'A' | 'AAAA' | 'CNAME' | null
      dnsRecordValue: string | null
      siteQuota: {
        used: number
        limit: number  // 0 = 不限制
      }
      canManageSites?: boolean
    }> => http.get(`/instances/${id}/sites`),
    addSite: (id: number, data: { domain: string; targetPort: number; httpsEnabled?: boolean; remark?: string }): Promise<{
      success: boolean
      site: { id: number; domain: string; targetPort: number; httpsEnabled: boolean; status: string }
      dnsHint: {
        type: 'A' | 'AAAA' | 'CNAME'
        host: string
        value: string
      }
    }> => http.post(`/instances/${id}/sites`, data),
    deleteSite: (id: number, siteId: number, data: ProxySiteOperationRequest): Promise<ProxySiteMutationResult> =>
      http.delete(`/instances/${id}/sites/${siteId}`, { data, timeout: TIMEOUT.LONG }),
    updateSite: (id: number, siteId: number, data: ProxySiteOperationRequest & { targetPort?: number; httpsEnabled?: boolean; remark?: string }): Promise<ProxySiteMutationResult> =>
      http.patch(`/instances/${id}/sites/${siteId}`, data, { timeout: TIMEOUT.LONG }),
    refreshSite: (id: number, siteId: number, data: ProxySiteOperationRequest): Promise<ProxySiteMutationResult> =>
      http.post(`/instances/${id}/sites/${siteId}/refresh`, data, { timeout: TIMEOUT.LONG }),
    retrySite: (id: number, siteId: number, data: ProxySiteOperationRequest): Promise<ProxySiteMutationResult> =>
      http.post(`/instances/${id}/sites/${siteId}/retry`, data, { timeout: TIMEOUT.LONG }),
    checkDns: (id: number, siteId: number, data: ProxySiteOperationRequest): Promise<ProxySiteDnsResult> =>
      http.post(`/instances/${id}/sites/${siteId}/check-dns`, data, { timeout: TIMEOUT.LONG }),
    toggleSite: (id: number, siteId: number, data: ProxySiteOperationRequest & { enabled: boolean }): Promise<ProxySiteMutationResult> =>
      http.post(`/instances/${id}/sites/${siteId}/toggle`, data, { timeout: TIMEOUT.LONG }),
    getCertificateStatus: (id: number, siteId: number): Promise<{
      httpsEnabled: boolean
      status: 'disabled' | 'valid' | 'pending' | 'dns_error' | 'connection_refused' | 'timeout' | 'cert_pending' | 'error'
      message?: string
      error?: string
      hint?: string
      certificate?: {
        valid: boolean
        issuer: string
        subject: string
        validFrom: string
        validTo: string
        daysRemaining: number
      }
    }> => http.get(`/instances/${id}/sites/${siteId}/certificate`),
    // Cloud-init 状态检查
    checkCloudInitStatus: (id: number): Promise<import('@/types/api').CloudInitStatusResponse> =>
      http.get(`/instances/${id}/cloud-init-status`),
    manualCompleteCloudInit: (id: number): Promise<import('@/types/api').CloudInitStatusResponse> =>
      http.post(`/instances/${id}/cloud-init-status/manual-complete`, {}),
    // 封停/解封实例（仅宿主机所有者和管理员）
    suspend: (id: number, reason?: string): Promise<{ message: string }> =>
      http.post(`/instances/${id}/suspend`, { reason }),
    unsuspend: (id: number): Promise<{ message: string }> =>
      http.post(`/instances/${id}/unsuspend`, {}),
    // 同步实例状态（从 Incus 获取实际状态并更新数据库）
    syncStatus: (id: number): Promise<{
      success: boolean
      statusChanged: boolean
      from?: string
      to?: string
      currentStatus: string
      ipv4Changed?: boolean
      oldIpv4?: string
      newIpv4?: string
      proxySitesUpdated?: number
    }> => http.post(`/instances/${id}/sync-status`, {}),
    // 重新分配 IPv6 地址（仅 nat_ipv6 模式）
    reassignIpv6: (id: number): Promise<{ message: string; oldIpv6: string | null; newIpv6: string }> =>
      http.post(`/instances/${id}/reassign-ipv6`, {})
  },

  // SSH 密钥
  sshKeys: {
    list: (): Promise<{ keys: SshKey[] }> => http.get('/ssh-keys'),
    create: (data: CreateSshKeyRequest): Promise<{ message: string; key: SshKey }> => http.post('/ssh-keys', data),
    delete: (id: number): Promise<{ message: string }> => http.delete(`/ssh-keys/${id}`),
    generate: (): Promise<{ message: string; privateKey: string; key: { id: number; name: string; fingerprint: string; publicKeyPreview: string } }> =>
      http.post('/ssh-keys/generate')
  },

  // 通知管理
  notifications: {
    list: (): Promise<{ channels: NotificationChannel[] }> => http.get('/notifications'),
    get: (id: number): Promise<NotificationChannel> => http.get(`/notifications/${id}`),
    create: (data: CreateNotificationChannelRequest): Promise<NotificationChannel> =>
      http.post('/notifications', data),
    update: (id: number, data: UpdateNotificationChannelRequest): Promise<NotificationChannel> =>
      http.patch(`/notifications/${id}`, data),
    delete: (id: number): Promise<void> => http.delete(`/notifications/${id}`),
    test: (id: number): Promise<void> => http.post(`/notifications/${id}/test`),
    toggle: (id: number): Promise<NotificationChannel> => http.post(`/notifications/${id}/toggle`),
    // 通知历史
    getLogs: (params: { page?: number; pageSize?: number; status?: 'pending' | 'sent' | 'failed' } = {}): Promise<{
      logs: Array<{
        id: number
        channelId: number
        channelName: string
        channelType: string
        eventType: string
        message: string
        status: string
        error: string | null
        createdAt: string
      }>
      total: number
      page: number
      pageSize: number
    }> => http.get('/notifications/logs', { params }),
    getStats: (): Promise<{
      stats: {
        total: number
        sent: number
        failed: number
        pending: number
      }
    }> => http.get('/notifications/stats'),
    // 获取管理员创建的全局通知渠道（供托管用户绑定套餐使用）
    getGlobalChannels: (): Promise<{
      channels: Array<{ id: number; name: string; type: string; configPreview: string }>
    }> => http.get('/notifications/global-channels')
  },

  // Telegram 专用机器人绑定
  telegram: {
    getBinding: (): Promise<TelegramBindingStatus> => http.get('/telegram/binding'),
    createBindToken: (): Promise<TelegramBindTokenResponse> => http.post('/telegram/bind-token'),
    unlink: (): Promise<{ message: string }> => http.delete('/telegram/binding'),
    setNotification: (enabled: boolean): Promise<{ message: string; notifyEnabled: boolean }> =>
      http.put('/telegram/notification', { enabled }),
    getWebhookInfo: (): Promise<TelegramWebhookInfoResponse> => http.get('/telegram/admin/webhook/info'),
    setupWebhook: (data: { baseUrl?: string } = {}): Promise<TelegramWebhookSetupResponse> =>
      http.post('/telegram/admin/webhook/setup', data),
    deleteWebhook: (): Promise<TelegramWebhookDeleteResponse> =>
      http.post('/telegram/admin/webhook/delete', {}),
    listBindings: (params?: { page?: number; pageSize?: number; search?: string }): Promise<TelegramAdminBindingsResponse> =>
      http.get('/telegram/admin/bindings', { params }),
    unlinkAdminBinding: (id: number): Promise<{ message: string }> =>
      http.delete(`/telegram/admin/bindings/${id}`)
  },

  // 管理员全局通知渠道管理
  adminNotificationChannels: {
    list: (scope?: 'alert'): Promise<{
      channels: Array<{ id: number; name: string; type: string; enabled: boolean; alertCategory?: string | null; boundPackages: number; configPreview: string; createdAt: string }>
    }> => scope ? http.get('/admin/notification-channels', { params: { scope } }) : http.get('/admin/notification-channels'),
    get: (id: number): Promise<{
      channel: { id: number; name: string; type: string; enabled: boolean; alertCategory?: string | null; config: Record<string, unknown>; createdAt: string }
    }> => http.get(`/admin/notification-channels/${id}`),
    create: (data: { name: string; botToken: string; chatId: string; enabled?: boolean; alertCategory?: string }): Promise<{ message: string; channel: { id: number; name: string } }> =>
      http.post('/admin/notification-channels', data),
    update: (id: number, data: { name?: string; botToken?: string; chatId?: string; enabled?: boolean }): Promise<{ message: string }> =>
      http.patch(`/admin/notification-channels/${id}`, data),
    delete: (id: number): Promise<{ message: string }> =>
      http.delete(`/admin/notification-channels/${id}`),
    test: (id: number): Promise<{ message: string }> =>
      http.post(`/admin/notification-channels/${id}/test`)
  },

  // 主机管理
  hosts: {
    abusePolicy: (params: { page?: number; search?: string; state?: string } = {}): Promise<HostAbuseOverview> => http.get('/hosts/abuse-policy', { params }),
    saveAbusePolicy: (policy: HostAbusePolicy): Promise<HostAbusePolicy> => http.put('/hosts/abuse-policy', policy),
    retryAbusePolicy: (revision: number): Promise<{ queued: number; failed: number; results: Array<{ id: number; success: boolean; code?: string }> }> => http.post('/hosts/abuse-policy/retry', { revision }),
    list: (params: Record<string, unknown> = {}): Promise<{ hosts: HostWithDetails[]; total: number; page: number; pageSize: number; totalPages: number }> =>
      http.get('/hosts', { params }),
    // 管理员专用：获取托管节点列表
    listHosted: (params: { userId?: number; page?: number; pageSize?: number; search?: string } = {}): Promise<{ hosts: HostWithDetails[]; total: number; page: number; pageSize: number; totalPages: number }> =>
      http.get('/hosts', { params: { ...params, scope: 'hosted' } }),
    get: (id: number): Promise<HostWithDetails> => http.get(`/hosts/${id}`),
    lookupGiftTargetUser: (hostId: number, username: string): Promise<{
      user: {
        id: number
        username: string
        status: string
        hasSshKey: boolean
      }
    }> => http.get(`/hosts/${hostId}/users/lookup`, { params: { username } }),
    getImagePolicy: (id: number): Promise<HostImagePolicy> => http.get(`/hosts/${id}/images`),
    updateImagePolicy: (id: number, data: { useDefault: boolean; imageIds?: number[] }): Promise<HostImagePolicy & { message: string }> =>
      http.put(`/hosts/${id}/images`, data),
    create: (data: CreateHostRequest): Promise<Host> => http.post('/hosts', data),
    update: (id: number, data: UpdateHostRequest): Promise<Host> =>
      http.patch(`/hosts/${id}`, data),
    delete: (id: number): Promise<{ message: string }> => http.delete(`/hosts/${id}`),
    test: (id: number): Promise<{ success: boolean; message?: string }> =>
      http.post(`/hosts/${id}/test`, {}, { timeout: TIMEOUT.MEDIUM }),
    takeoverOfficial: (id: number): Promise<{
      success: boolean
      summary: {
        hostId: number
        previousOwnerId: number
        previousOwnerUsername: string
        instanceCount: number
        transferredPackageCount: number
        detachedPackageCount: number
        transferredPackageNames: string[]
        detachedPackageNames: string[]
        hostRenamed: boolean
        oldHostName: string
        newHostName: string
      }
    }> => http.post(`/hosts/${id}/takeover-official`, {}),
    verify: (id: number): Promise<{ success: boolean; message?: string; resources?: { cpuTotal: number; memoryTotalGB: number; diskTotalGB: number } }> =>
      http.post(`/hosts/${id}/verify`, {}, { timeout: TIMEOUT.MEDIUM }),
    regenerateInstall: (id: number): Promise<{ success: boolean; installCommand: string; installToken?: string; message: string }> =>
      http.post(`/hosts/${id}/regenerate-install`, {}),
    getAgentStatus: (id: number): Promise<HostAgentStatusResponse> =>
      http.get(`/agent/hosts/${id}/status`),
    generateAgentInstallCommand: (id: number): Promise<HostAgentInstallCommandResponse> =>
      http.post(`/agent/hosts/${id}/install-command`, {}),
    requestAgentUpgrade: (id: number): Promise<HostAgentUpgradeRequestResponse> =>
      http.post(`/agent/hosts/${id}/upgrade`, {}),
    sync: (id: number): Promise<void> => http.post(`/hosts/${id}/sync`, {}, { timeout: TIMEOUT.LONG }),
    setMaintenance: (id: number, enabled: boolean): Promise<Host> =>
      http.post(`/hosts/${id}/maintenance`, { enabled }),
    // 存储池管理
    getStoragePools: (id: number): Promise<{ pools: Array<{ name: string; driver: string; description: string; status: string; purpose?: 'instance_data' | 'instance_storage' | null; config: Record<string, string>; usedBy: number; space?: { used: number; total: number } | null }> }> =>
      http.get(`/hosts/${id}/storage-pools`),
    createStoragePool: (id: number, data: {
      name: string
      driver?: 'zfs' | 'lvm' | 'btrfs' | 'dir'  // 使用已有池时可不传
      source?: string
      size?: string
      useLoop?: boolean
      zfsPoolName?: string
      lvmVgName?: string
      lvmUseThinpool?: boolean
      description?: string
      purpose?: 'instance_data' | 'instance_storage'
      useExisting?: boolean  // 使用/导入已有存储池模式
      existingSource?: string  // 底层已存在的存储源名称（如 ZFS 池名、LVM VG 名）
    }): Promise<{ success: boolean; message: string; imported?: boolean }> =>
      http.post(`/hosts/${id}/storage-pools`, data),
    deleteStoragePool: (id: number, poolName: string): Promise<{ success: boolean; message: string }> =>
      http.delete(`/hosts/${id}/storage-pools/${poolName}`),
    updateStoragePool: (id: number, poolName: string, data: {
      size?: string
      description?: string
      purpose?: 'instance_data' | 'instance_storage'
    }): Promise<{ success: boolean; message: string }> =>
      http.patch(`/hosts/${id}/storage-pools/${poolName}`, data),
    getPublicIpv4Pools: (id: number): Promise<{ pools: Array<{
      id: number
      name: string
      cidr: string | null
      gateway: string
      prefixLength: number
      dns: string[]
      enabled: boolean
      notes: string | null
      stats: { total: number; free: number; assigned: number; disabled: number }
      addresses: Array<{ id: number; address: string; prefixLength: number; gateway: string | null; dns: string[]; status: 'free' | 'assigned' | 'disabled'; instanceId: number | null; assignedAt: string | null; releasedAt: string | null; notes: string | null }>
    }> }> => http.get(`/hosts/${id}/public-ipv4/pools`),
    createPublicIpv4Pool: (id: number, data: { name: string; cidr?: string; gateway: string; prefixLength: number; dns?: string[] | string; notes?: string; addresses?: string[] | string }): Promise<{ message: string; id: number }> =>
      http.post(`/hosts/${id}/public-ipv4/pools`, data),
    addPublicIpv4Addresses: (id: number, poolId: number, data: { addresses: string[] | string }): Promise<{ message: string; count: number }> =>
      http.post(`/hosts/${id}/public-ipv4/pools/${poolId}/addresses`, data),
    updatePublicIpv4AddressStatus: (id: number, addressId: number, status: 'free' | 'disabled'): Promise<{ message: string }> =>
      http.patch(`/hosts/${id}/public-ipv4/addresses/${addressId}`, { status }),
    deletePublicIpv4Address: (id: number, addressId: number): Promise<{ message: string }> =>
      http.delete(`/hosts/${id}/public-ipv4/addresses/${addressId}`),
    // Caddy 管理
    getCaddy: (id: number): Promise<{
      enabled: boolean
      username: string | null
      port: number
      hasPassword: boolean
      natPublicIp: string | null
      sitesCount: number
    }> => http.get(`/hosts/${id}/caddy`),
    generateCaddyCommand: (id: number): Promise<{
      installCommand: string
      username: string
      password: string
      port: number
      isNewCredentials: boolean
    }> => http.post(`/hosts/${id}/caddy/generate`),
    resetCaddyCredentials: (id: number): Promise<{
      installCommand: string
      username: string
      password: string
      port: number
    }> => http.post(`/hosts/${id}/caddy/reset`),
    confirmCaddyInstalled: (id: number): Promise<{ message: string }> =>
      http.post(`/hosts/${id}/caddy/confirm`),
    testCaddyConnection: (id: number): Promise<{
      connected: boolean
      sitesCount: number
      dnsRecordType: 'A' | 'AAAA' | 'CNAME'
      dnsRecordValue: string
    }> => http.post(`/hosts/${id}/caddy/test`, {}, { timeout: TIMEOUT.MEDIUM }),
    getCaddySites: (id: number, params: { page?: number; pageSize?: number } = {}): Promise<{
      sites: Array<{
        id: number
        domain: string
        targetPort: number
        httpsEnabled: boolean
        status: 'pending' | 'active' | 'error'
        enabled: boolean
        error: string | null
        createdAt: string
        instance: {
          id: number
          name: string
          ipv4: string | null
          status: string
        } | null
      }>
      total: number
      page: number
      pageSize: number
      totalPages: number
    }> => http.get(`/hosts/${id}/caddy/sites`, { params }),
    // 批量删除实例预览（计算退款信息）
    batchDeleteInstancesPreview: (hostId: number, instanceIds: number[]): Promise<{
      instances: Array<{
        id: number
        name: string
        username: string
        userId: number
        isOwnInstance: boolean
        isPaid: boolean
        remainingDays: number
        refundAmount: number
      }>
      totalRefundAmount: number
    }> => http.post(`/hosts/${hostId}/instances/batch-delete-preview`, { instanceIds }),
    // 批量删除实例
    batchDeleteInstances: (hostId: number, instanceIds: number[], reason?: string, databaseOnly?: boolean, refund?: boolean): Promise<{
      message: string
      results: Array<{ id: number; name: string; success: boolean; pending?: boolean; error?: string; refundAmount?: number }>
      successCount: number
      pendingCount?: number
      failedCount: number
      totalRefundAmount: number
    }> => http.delete(`/hosts/${hostId}/instances/batch`, { data: { instanceIds, reason, databaseOnly, refund }, timeout: TIMEOUT.BATCH }),
    // 批量赠送时长
    giftDays: (hostId: number, instanceIds: number[], days: number): Promise<{
      message: string
      results: Array<{ instanceId: number; instanceName: string; success: boolean; error?: string; newExpiresAt?: string }>
      successCount: number
      failedCount: number
      skippedCount: number
    }> => http.post(`/hosts/${hostId}/instances/gift-days`, { instanceIds, days }),
    createInstanceForUser: (hostId: number, data: {
      username: string
      name: string
      packageId: number
      image: string
      cpu?: number
      memory?: number
      disk?: number
      planId?: number
      giftDays?: number
    }): Promise<{
      message: string
      instance: {
        id: number
        name: string
        incusId: string
        host: string
        status: string
        user: { id: number; username: string }
        isPaid: boolean
        planName: string | null
        charged: boolean
        amount: number
        expiresAt: string | null
        giftDays?: number | null
      }
    }> => http.post(`/hosts/${hostId}/instances/create-for-user`, data),
    // 批量同步实例状态
    batchSyncInstanceStatus: (hostId: number, instanceIds: number[]): Promise<{
      message: string
      results: Array<{ id: number; name: string; success: boolean; from?: string; to?: string; ipv4Changed?: boolean; oldIpv4?: string; newIpv4?: string; proxySitesUpdated?: number; error?: string }>
      syncedCount: number
      changedCount: number
      ipv4ChangedCount: number
      failedCount: number
    }> => http.post(`/hosts/${hostId}/instances/sync-status`, { instanceIds }, { timeout: TIMEOUT.MEDIUM }),
    // 资源校对：重新计算宿主机资源使用量，并将配额对齐到已用配额
    recalculateResources: (hostId: number): Promise<{
      message: string
      hasChanges: boolean
      before: { cpuUsed: number; memoryUsed: number; diskUsed: number; natPortsUsedCount: number; cpuAllowanceMax: number; memoryMax: number }
      after: { cpuUsed: number; memoryUsed: number; diskUsed: number; natPortsUsedCount: number; cpuAllowanceMax: number; memoryMax: number }
      diff: { cpuUsed: number; memoryUsed: number; diskUsed: number; natPortsUsedCount: number; cpuAllowanceMax: number; memoryMax: number }
    }> => http.post(`/hosts/${hostId}/recalculate-resources`),
    // 批量封停实例
    batchSuspendInstances: (hostId: number, instanceIds: number[], reason?: string): Promise<{
      message: string
      results: Array<{ id: number; name: string; success: boolean; error?: string }>
      successCount: number
      failedCount: number
    }> => http.post(`/hosts/${hostId}/instances/suspend`, { instanceIds, reason }, { timeout: TIMEOUT.BATCH }),
    // 批量解封实例
    batchUnsuspendInstances: (hostId: number, instanceIds: number[]): Promise<{
      message: string
      results: Array<{ id: number; name: string; success: boolean; error?: string }>
      successCount: number
      failedCount: number
    }> => http.post(`/hosts/${hostId}/instances/unsuspend`, { instanceIds }, { timeout: TIMEOUT.BATCH }),
    // 批量为节点下所有付费实例免费延期（仅管理员）
    batchExtendAll: (hostId: number, days: number): Promise<{
      success: boolean
      message: string
      extendedCount: number
    }> => http.post(`/hosts/${hostId}/extend-all`, { days }),
    // 批量迁移实例到其他节点（仅管理员）
    migrateInstances: (hostId: number, instanceIds: number[], targetHostId: number, targetImage: string, targetPlanId?: number): Promise<{
      message: string
      results: Array<{ id: number; name: string; success: boolean; error?: string; newInstanceId?: number }>
      successCount: number
      failedCount: number
    }> => http.post(`/hosts/${hostId}/instances/migrate`, { instanceIds, targetHostId, targetImage, targetPlanId }, { timeout: TIMEOUT.BATCH }),
    // 获取节点绑定的套餐方案（用于改节点）
    getHostPlans: (hostId: number): Promise<{
      plans: Array<{
        id: number
        name: string
        packageId: number
        packageName: string
        price: number
        billingCycle: number
      }>
    }> => http.get(`/hosts/${hostId}/plans`),
        // 批量修改实例配置
        batchUpdateConfig: (hostId: number, data: {
          instanceIds: number[]
          config: Record<string, unknown>
        }): Promise<{
          success: boolean
          totalCount: number
          successCount: number
          failedCount: number
          failedItems: Array<{
            instanceId: number
            incusId: string
            name: string
            error?: string
          }>
          retryPayload?: {
            instanceIds: number[]
            config: Record<string, unknown>
          }
        }> => http.post(`/hosts/${hostId}/instances/batch-config`, data, { timeout: TIMEOUT.BATCH }),
    // 兑换码管理
    getRedeemCodes: (hostId: number, params: { limit?: number; offset?: number; enabled?: boolean } = {}): Promise<{
      codes: Array<{
        id: number
        code: string
        codeType: 'c' | 'r' | 'd' | 't'
        codeValue: number
        maxUses: number
        usedCount: number
        expiresAt: string | null
        enabled: boolean
        remark: string | null
        batchId: string | null
        createdAt: string
      }>
      total: number
    }> => http.get(`/hosts/${hostId}/redeem-codes`, { params }),
    createRedeemCode: (hostId: number, data: {
      codeType: 'c' | 'r' | 'd' | 't'
      codeValue: number
      maxUses?: number
      expiresAt?: string | null
      remark?: string
      batchCount?: number
    }): Promise<{ message: string; code?: string; id?: number; codes?: string[]; batchId?: string; count?: number }> =>
      http.post(`/hosts/${hostId}/redeem-codes`, data),
    updateRedeemCode: (hostId: number, codeId: number, data: {
      enabled?: boolean
      remark?: string
      maxUses?: number
      expiresAt?: string | null
    }): Promise<{ message: string }> =>
      http.patch(`/hosts/${hostId}/redeem-codes/${codeId}`, data),
    deleteRedeemCode: (hostId: number, codeId: number): Promise<{ message: string }> =>
      http.delete(`/hosts/${hostId}/redeem-codes/${codeId}`),
    batchDeleteRedeemCodes: (hostId: number, ids: number[]): Promise<{ message: string; count: number }> =>
      http.post(`/hosts/${hostId}/redeem-codes/batch-delete`, { ids }),
    getRedeemCodeUsages: (hostId: number, codeId: number, params: { limit?: number; offset?: number } = {}): Promise<{
      usages: Array<{
        id: number
        user: { id: number; username: string }
        instance: { id: number; name: string }
        usedAt: string
      }>
      total: number
    }> => http.get(`/hosts/${hostId}/redeem-codes/${codeId}/usages`, { params }),
    getRedeemCodeOptions: (): Promise<{
      types: Array<{ value: string; label: string; unit: string }>
      ranges: Record<string, { min: number; max: number; unit: string }>
    }> => http.get('/redeem-code-options'),
    opsDiscover: (hostId: number): Promise<{
      managed: Array<{ incusName: string; incusType: string; incusStatus: string; dbId: number; dbStatus: string; userId: number }>
      orphaned: Array<{ incusName: string; incusType: string; incusStatus: string }>
      missing: Array<{ dbId: number; dbName: string; incusId: string; dbStatus: string }>
      summary: {
        totalIncus: number
        totalDb: number
        managedCount: number
        orphanedCount: number
        missingCount: number
      }
    }> => http.post(`/hosts/${hostId}/ops/discover`),
    opsBaselineSync: (hostId: number): Promise<{
      message: string
      resources: {
        cpuUsed: number
        memoryUsed: number
        diskUsed: number
      }
      instanceSync: {
        total: number
        synced: number
        ipChanged: number
      }
    }> => http.post(`/hosts/${hostId}/ops/baseline-sync`),
    opsNetworkRepair: (hostId: number): Promise<{
      message: string
      results: Array<{
        id: number
        name: string
        success: boolean
        statusChanged?: boolean
        oldStatus?: string
        newStatus?: string
        ipv4Changed?: boolean
        oldIpv4?: string | null
        newIpv4?: string | null
        ipv6Changed?: boolean
        oldIpv6?: string | null
        newIpv6?: string | null
        error?: string
      }>
      summary: {
        total: number
        success: number
        failed: number
        changed: number
      }
    }> => http.post(`/hosts/${hostId}/ops/network-repair`),
    opsInstanceSshKeys: (hostId: number, instanceId: number): Promise<{
      keys: SshKey[]
    }> => http.get(`/hosts/${hostId}/ops/instances/${instanceId}/ssh-keys`),
    opsInstanceInitCommands: (hostId: number, instanceId: number, distro: string): Promise<{
      commands: Array<{
        id: number
        name: string
        commandLineCount: number
        distros: string[]
        description: string | null
      }>
    }> => http.get(`/hosts/${hostId}/ops/instances/${instanceId}/init-commands`, { params: { distro } }),
    opsInstancePreview: (hostId: number, instanceId: number): Promise<{
      instanceId: number
      instanceName: string
      incusId: string
      instanceStatus: string
      hostName: string
      hostId: number
      imageAlias?: string | null
      canSync: boolean
      canRestart: boolean
      canForceRestart: boolean
      canRebuild: boolean
      canRecreate: boolean
      activeTask?: {
        id: number
        taskType: string
        status: string
      } | null
      risk: {
        status: string
        isStopped: boolean
        hasActiveTask: boolean
        suggestedAction: 'rebuild' | 'recreate' | 'sync' | 'restart' | 'none'
        notes: string[]
      }
    }> => http.post(`/hosts/${hostId}/ops/instances/${instanceId}/preview`),
    opsInstanceSync: (hostId: number, instanceId: number): Promise<{
      success: boolean
      message: string
      statusChanged?: boolean
      from?: string
      to?: string
      currentStatus?: string
      ipv4Changed?: boolean
      oldIpv4?: string | null
      newIpv4?: string | null
      ipv6Changed?: boolean
      oldIpv6?: string | null
      newIpv6?: string | null
    }> => http.post(`/hosts/${hostId}/ops/instances/${instanceId}/sync`),
    opsInstanceRestart: (hostId: number, instanceId: number, force: boolean): Promise<{
      success: boolean
      message: string
    }> => http.post(`/hosts/${hostId}/ops/instances/${instanceId}/restart`, { force }),
    opsInstanceDangerousAction: (hostId: number, instanceId: number, data: {
      action: 'rebuild' | 'recreate'
      imageAlias: string
      sshKeyId?: number
      customInitCommandIds?: number[]
      confirmationText: string
      riskConfirmed: boolean
    }): Promise<{
      success: boolean
      message: string
      taskId: number
      status: string
    }> => http.post(`/hosts/${hostId}/ops/instances/${instanceId}/dangerous-action`, data),
    opsInstanceAuditScan: (hostId: number, instanceId: number): Promise<{
      success: boolean
      scanId: number
      scannedAt: string
      capability: string
      instance: {
        id: number
        name: string
        incusId: string
        type: string
        status: string
      }
      summary: {
        riskLevel: 'info' | 'low' | 'medium' | 'high'
        processCount: number
        connectionCount: number
        listeningCount: number
        startupItemCount: number
        findingCount: number
      }
      ignoredCount?: number
      rules?: Array<{
        id: string
        source: 'builtin' | 'custom'
        name: string
        category: string
        severity: 'info' | 'low' | 'medium' | 'high'
        targetTypes: Array<'process' | 'network' | 'startup'>
        matchType: 'contains' | 'regex' | 'exact'
        pattern: string
        caseSensitive: boolean
        recommendation?: string | null
        enabled: boolean
      }>
      findings: Array<{
        id: string
        severity: 'info' | 'low' | 'medium' | 'high'
        category: string
        title: string
        detail: string
        targetType: 'process' | 'network' | 'startup' | 'capability'
        ruleId?: string
        ruleName?: string
        ruleSource?: 'builtin' | 'custom'
        matchedText?: string
        recommendation?: string | null
        pid?: number
        evidence: string
        ignored?: boolean
        ignoreReason?: string | null
      }>
      processes: Array<{
        pid: number
        ppid: number | null
        user: string
        stat: string
        cpuPercent: number | null
        memoryPercent: number | null
        elapsed: string
        command: string
        args: string
        raw: string
        findings: string[]
      }>
      connections: Array<{
        protocol: string
        state: string
        local: string
        peer: string
        process: string | null
        pid: number | null
        raw: string
      }>
      startupItems: Array<{
        source: string
        command: string
        raw: string
        findings: string[]
      }>
      stderr?: string[]
    }> => http.post(`/hosts/${hostId}/ops/instances/${instanceId}/audit/scan`),
    opsInstanceAuditKillProcess: (hostId: number, instanceId: number, data: {
      pid: number
      signal?: 'TERM' | 'KILL'
      reason: string
      confirmationText: string
      scanId?: number
      expectedCommand?: string
    }): Promise<{
      success: boolean
      message: string
      pid: number
      signal: 'TERM' | 'KILL'
      stdout?: string
      stderr?: string
    }> => http.post(`/hosts/${hostId}/ops/instances/${instanceId}/audit/kill-process`, data),
    opsAuditRules: (hostId: number): Promise<{
      builtin: Array<any>
      custom: Array<any>
      canCreateGlobal: boolean
    }> => http.get(`/hosts/${hostId}/ops/audit/rules`),
    opsAuditCreateRule: (hostId: number, data: Record<string, unknown>): Promise<any> =>
      http.post(`/hosts/${hostId}/ops/audit/rules`, data),
    opsAuditUpdateRule: (hostId: number, ruleId: number, data: Record<string, unknown>): Promise<any> =>
      http.patch(`/hosts/${hostId}/ops/audit/rules/${ruleId}`, data),
    opsAuditDeleteRule: (hostId: number, ruleId: number): Promise<{ success: boolean }> =>
      http.delete(`/hosts/${hostId}/ops/audit/rules/${ruleId}`),
    opsAuditUpdateBuiltinRule: (hostId: number, ruleId: string, data: Record<string, unknown>): Promise<any> =>
      http.patch(`/hosts/${hostId}/ops/audit/builtin-rules/${encodeURIComponent(ruleId)}`, data),
    opsAuditResetBuiltinRule: (hostId: number, ruleId: string): Promise<{ success: boolean }> =>
      http.delete(`/hosts/${hostId}/ops/audit/builtin-rules/${encodeURIComponent(ruleId)}`),
    opsAuditIgnores: (hostId: number, params?: { instanceId?: number }): Promise<{ ignores: Array<any> }> =>
      http.get(`/hosts/${hostId}/ops/audit/ignores`, { params }),
    opsAuditCreateIgnore: (hostId: number, data: Record<string, unknown>): Promise<any> =>
      http.post(`/hosts/${hostId}/ops/audit/ignores`, data),
    opsAuditDeleteIgnore: (hostId: number, ignoreId: number): Promise<{ success: boolean }> =>
      http.delete(`/hosts/${hostId}/ops/audit/ignores/${ignoreId}`),
    opsAuditHistory: (hostId: number, params?: { instanceId?: number; pageSize?: number }): Promise<{
      scans: Array<any>
      actions: Array<any>
    }> => http.get(`/hosts/${hostId}/ops/audit/history`, { params })
  ,

},

  // 套餐管理
  packages: {
    // 需要登录的 API
    list: (options?: { all?: boolean; source?: 'official' | 'market'; scope?: 'mine' | 'official' | 'hosted' }): Promise<{ packages: Package[]; total: number }> => {
      const params = new URLSearchParams()
      if (options?.all) params.append('all', 'true')
      if (options?.source) params.append('source', options.source)
      if (options?.scope) params.append('scope', options.scope)
      const queryString = params.toString()
      return http.get(queryString ? `/packages?${queryString}` : '/packages')
    },
    // 管理员专用：获取托管套餐列表
    listHosted: (params: { userId?: number } = {}): Promise<{ packages: Package[] }> =>
      http.get('/packages', { params: { ...params, scope: 'hosted' } }),
    get: (id: number): Promise<Package> => http.get(`/packages/${id}`),
    create: (data: CreatePackageRequest): Promise<Package> => http.post('/packages', data),
    update: (id: number, data: UpdatePackageRequest): Promise<Package> =>
      http.patch(`/packages/${id}`, data),
    delete: (id: number): Promise<void> => http.delete(`/packages/${id}`),
    // 资源释放功能
    getHostsDetail: (packageId: number): Promise<{
      hosts: Array<{
        id: number
        name: string
        countryCode: string
        cpuAllowanceMax: number
        memoryMax: number
        cpuUsed: number
        memoryUsed: number
      }>
      packageName: string
      cpuMax: number
      memoryMax: number
    }> => http.get(`/packages/${packageId}/hosts-detail`),

    releaseQuota: (packageId: number, data: {
      hostIds: number[]
      cpuAdd: number
      memoryAdd: number
      notify?: boolean
    }): Promise<{
      message: string
      results: Array<{
        hostId: number
        hostName: string
        countryCode: string
        cpuAllowanceMax: number
        memoryMax: number
        cpuAvailable: number
        memoryAvailable: number
      }>
    }> => http.post(`/packages/${packageId}/release-quota`, data),

    // 套餐方案管理
    getPlans: (packageId: number, options?: { activeOnly?: boolean }): Promise<{
      plans: Array<{
        id: number
        name: string
        description: string | null
        cpu: number
        memory: number
        disk: number
        portLimit: number
        snapshotLimit: number
        backupLimit: number
        siteLimit: number
        swapSize: number
        trafficLimit: string
        trafficLimitSpeed: string
        price: number
        trafficResetPrice: number | null
        billingCycle: number
        setupFee: number
        monthlyPrice: number
        isActive: boolean
        isSoldOut: boolean
        sortOrder: number
        slaGuarantee: number | null
      }>
    }> => http.get(`/packages/${packageId}/plans`, { params: options }),

    createPlan: (packageId: number, data: {
      name: string
      description?: string
      cpu: number
      memory: number
      disk: number
      portLimit: number
      snapshotLimit: number
      backupLimit: number
      siteLimit: number
      swapSize: number
      trafficLimit: string
      trafficLimitSpeed?: string
      price: number
      trafficResetPrice?: number | null
      billingCycle?: number
      setupFee?: number
      isActive?: boolean
      isSoldOut?: boolean
      sortOrder?: number
      slaGuarantee?: number | null
    }): Promise<{ id: number; name: string; message: string }> =>
      http.post(`/packages/${packageId}/plans`, data),

    updatePlan: (packageId: number, planId: number, data: {
      name?: string
      description?: string
      cpu?: number
      memory?: number
      disk?: number
      portLimit?: number
      snapshotLimit?: number
      backupLimit?: number
      siteLimit?: number
      swapSize?: number
      trafficLimit?: string
      trafficLimitSpeed?: string
      price?: number
      trafficResetPrice?: number | null
      billingCycle?: number
      setupFee?: number
      isActive?: boolean
      isSoldOut?: boolean
      sortOrder?: number
      slaGuarantee?: number | null
    }): Promise<{ id: number; name: string; message: string }> =>
      http.put(`/packages/${packageId}/plans/${planId}`, data),

    deletePlan: (packageId: number, planId: number): Promise<{ message: string }> =>
      http.delete(`/packages/${packageId}/plans/${planId}`),

    // 获取可用地区列表（拥有付费方案的套餐所在的国家/地区）
    getRegions: (params?: { source?: 'official' | 'market' }): Promise<{
      regions: Array<{
        code: string
        name: string
        packageCount: number
        packageIds: number[]  // 该地区包含的套餐 ID 列表
      }>
    }> => http.get('/packages/regions', { params }),
  },

  // OAuth 配置（管理员）
  oauth: {
    getConfigs: (): Promise<OAuthConfig[]> => http.get('/oauth/configs'),
    updateConfig: (provider: 'github' | 'google', data: UpdateOAuthConfigRequest): Promise<OAuthConfig> =>
      http.put(`/oauth/configs/${provider}`, data),
    deleteConfig: (provider: 'github' | 'google'): Promise<void> =>
      http.delete(`/oauth/configs/${provider}`),
    getProviders: (): Promise<{ providers: string[] }> => http.get('/oauth/providers'),
    getBindings: (): Promise<{ bindings: Array<{ provider: string; username?: string | null; email?: string | null; avatar?: string | null; boundAt: string }> }> => http.get('/oauth/bindings'),
    unbind: (provider: 'github' | 'google'): Promise<void> =>
      http.delete(`/oauth/bindings/${provider}`),
    createBindTicket: (): Promise<{ ticket: string; expiresIn: number }> =>
      http.post('/oauth/bind-ticket', {}),
    // 交换 OAuth 登录码获取 Token（安全改进）
    exchangeCode: (code: string): Promise<{ token: string; user: { id: number; username: string; role: string } }> =>
      http.post('/oauth/exchange-code', { code })
  },

  oauthApps: {
    listScopes: (): Promise<{ scopes: PublicApiScopeMetadata[]; updatedAt: string }> =>
      http.get('/oauth-provider/scopes'),
    list: (): Promise<{ apps: OAuthClientApp[] }> =>
      http.get('/admin/oauth-apps'),
    listAuthorizations: (params?: {
      appId?: number | null
      user?: string
      status?: 'all' | 'active' | 'revoked' | 'disabled'
      page?: number
      pageSize?: number
    }): Promise<{
      authorizations: AdminOAuthAuthorization[]
      total: number
      page: number
      pageSize: number
      totalPages: number
    }> => http.get('/admin/oauth-apps/authorizations', { params }),
    revokeAuthorization: (id: number): Promise<{ authorization: AdminOAuthAuthorization }> =>
      http.delete(`/admin/oauth-apps/authorizations/${id}`),
    create: (data: UpsertOAuthClientAppRequest): Promise<{ app: OAuthClientApp; clientSecret: string }> =>
      http.post('/admin/oauth-apps', data),
    update: (id: number, data: UpsertOAuthClientAppRequest): Promise<{ app: OAuthClientApp }> =>
      http.put(`/admin/oauth-apps/${id}`, data),
    rotateSecret: (id: number): Promise<{ app: OAuthClientApp; clientSecret: string }> =>
      http.post(`/admin/oauth-apps/${id}/rotate-secret`, {}),
    delete: (id: number): Promise<{ message: string }> =>
      http.delete(`/admin/oauth-apps/${id}`)
  },

  // 帮助文章（公开）
  help: {
    list: (params: Record<string, unknown> = {}): Promise<PaginatedResponse<HelpArticle>> =>
      http.get('/help', { params }),
    pinned: (limit?: number): Promise<{ articles: Array<Pick<HelpArticle, 'id' | 'title' | 'slug' | 'category'>> }> =>
      http.get('/help/pinned', { params: limit ? { limit } : {} }),
    categories: (): Promise<{ categories: Array<{ category: string; count: number }> }> => http.get('/help/categories'),
    categoryConfig: (): Promise<{ categories: Array<{ id: string; name: string; color: string }> }> =>
      http.get('/help/category-config'),
    getBySlug: (slug: string): Promise<HelpArticle> => http.get(`/help/article/${slug}`),
    // 管理员接口
    adminList: (params: Record<string, unknown> = {}): Promise<PaginatedResponse<HelpArticle>> =>
      http.get('/help/admin', { params }),
    adminGet: (id: number): Promise<HelpArticle> => http.get(`/help/admin/${id}`),
    create: (data: CreateHelpArticleRequest): Promise<HelpArticle> => http.post('/help/admin', data),
    update: (id: number, data: UpdateHelpArticleRequest): Promise<HelpArticle> =>
      http.patch(`/help/admin/${id}`, data),
    delete: (id: number): Promise<void> => http.delete(`/help/admin/${id}`),
    saveCategoryConfig: (categories: Array<{ id: string; name: string; color: string }>): Promise<{ message: string }> =>
      http.put('/help/admin/category-config', { categories })
  },

  // 镜像管理
  images: {
    // 获取系统预定义镜像列表（用户端）
    // @param type - 可选，按实例类型过滤 (container/vm)
    // @param memory - 可选，内存大小(MB)，128MB 时只返回 Alpine/Debian
    getSystemImages: (type?: 'container' | 'vm', memory?: number, hostId?: number): Promise<{ success: boolean; images: SystemImage[] }> => {
      const params: Record<string, string> = {}
      if (type) params.type = type
      if (memory !== undefined) params.memory = String(memory)
      if (hostId !== undefined) params.hostId = String(hostId)
      return http.get('/images/system', { params })
    },
    // 管理员：获取所有镜像列表
    list: (): Promise<{ success: boolean; images: SystemImage[] }> =>
      http.get('/images/admin'),
    download: (id: number): Promise<{ success: boolean; download: SystemImageDownloadStatus }> =>
      http.post(`/images/admin/${id}/download`),
    // 管理员：创建镜像
    create: (data: CreateSystemImageRequest): Promise<{ success: boolean; image: SystemImage }> =>
      http.post('/images/admin', data),
    // 管理员：更新镜像
    update: (id: number, data: UpdateSystemImageRequest): Promise<{ success: boolean; image: SystemImage }> =>
      http.patch(`/images/admin/${id}`, data),
    // 管理员：删除镜像
    delete: (id: number): Promise<{ success: boolean }> =>
      http.delete(`/images/admin/${id}`)
  },

  // 日志管理
  logs: {
    list: (params: Record<string, unknown> = {}): Promise<PaginatedResponse<Log>> =>
      http.get('/logs', { params }),
    getModules: (): Promise<string[]> => http.get('/logs/modules')
  },

  // 健康检查
  health: (): Promise<{ status: string; timestamp: string }> => http.get('/health'),

  // 系统配置（管理员）
  systemConfig: {
    // 公开配置（无需登录）
    getPublic: (): Promise<{
      registrationEnabled: boolean
      requireInviteCode: boolean
      turnstileEnabled?: boolean
      turnstileSiteKey?: string | null
      ticketEnabled?: boolean
      freeSiteMode?: boolean
      mailAvailable?: boolean
      avatarApiBase?: string
      emailVerificationEnabled?: boolean
      emailDomainWhitelistEnabled?: boolean
      allowedEmailDomains?: string[] | null
      transferFee?: number
      footerContactEmail?: string | null
      footerTelegramLink?: string | null
      hostingMarketEntryEnabled?: boolean
      hostingNotice?: string | null
      brandName?: string | null
      brandSubtitle?: string | null
      brandLogoUrl?: string | null
      popupAnnouncement?: string | null
      popupAnnouncementUpdatedAt?: string | null
      popupPromoImageUrl?: string | null
      popupPromoPackage?: {
        id: number
        name: string
        description: string | null
        source: 'official' | 'market'
        plans: Array<{
          id: number
          name: string
          description: string | null
          cpu: number
          memory: number
          disk: number
          trafficLimit: string
          price: number
          billingCycle: number
          isSoldOut: boolean
        }>
      } | null
      popupPromoUpdatedAt?: string | null
    }> =>
      http.get('/system-config/public'),
    // 测试 SMTP 连接
    testSmtp: (): Promise<{ success: boolean; message?: string; error?: string }> =>
      http.post('/system-config/smtp/test'),
    // 发送测试邮件
    sendTestEmail: (to: string): Promise<{
      success: boolean
      message?: string
      error?: string
      providerMessageId?: string
      acceptedRecipientCount?: number
      rejectedRecipientCount?: number
      pendingRecipientCount?: number
      providerResponse?: string
    }> =>
      http.post('/system-config/smtp/send-test', { to }),
    list: (): Promise<{ configs: Array<{ id: number; key: string; value: string; type: string; label: string | null; description: string | null }> }> =>
      http.get('/system-config'),
    getDefaultQuota: (): Promise<{ quota: { hostLimit: number; friendLimit: number; packageLimit: number } }> =>
      http.get('/system-config/default-quota'),
    update: (configs: Array<{ key: string; value: string }>): Promise<{ message: string }> =>
      http.put('/system-config', { configs })
  },

  systemUpdate: {
    getVersion: (): Promise<{ version: VersionMetadata }> =>
      http.get('/admin/system-update/version'),
    check: (): Promise<SystemUpdateCheckResult> =>
      http.get('/admin/system-update/check'),
    listTasks: (): Promise<{ tasks: SystemUpdateTask[] }> =>
      http.get('/admin/system-update/tasks'),
    getTask: (id: number): Promise<{ task: SystemUpdateTask }> =>
      http.get(`/admin/system-update/tasks/${id}`),
    getTaskLogs: (id: number): Promise<{ logs: string }> =>
      http.get(`/admin/system-update/tasks/${id}/logs`),
    start: (targetVersion: string): Promise<{ task: SystemUpdateTask }> =>
      http.post('/admin/system-update/start', { targetVersion }, { timeout: TIMEOUT.LONG }),
    rollback: (id: number): Promise<{ taskId: number; logPath: string }> =>
      http.post(`/admin/system-update/tasks/${id}/rollback`, {}, { timeout: TIMEOUT.LONG }),
    cancel: (id: number): Promise<{ task: SystemUpdateTask }> =>
      http.post(`/admin/system-update/tasks/${id}/cancel`, {}, { timeout: TIMEOUT.LONG })
  },

  // Storage Configs (远程存储配置)
  storageConfigs: {
    list: (): Promise<Array<{
      id: number
      name: string
      type: 'WEBDAV' | 'FTP' | 'SFTP' | 'S3'
      host: string
      port: number | null
      username: string | null
      basePath: string | null
      isDefault: boolean
      createdAt: string
      updatedAt: string
    }>> => http.get('/storage-configs'),

    create: (data: {
      name: string
      type: 'WEBDAV' | 'FTP' | 'SFTP' | 'S3'
      host: string
      port?: number
      username?: string
      password?: string
      basePath?: string
      isDefault?: boolean
    }): Promise<{ id: number }> => http.post('/storage-configs', data),

    update: (id: number, data: {
      name?: string
      type?: 'WEBDAV' | 'FTP' | 'SFTP' | 'S3'
      host?: string
      port?: number | null
      username?: string | null
      password?: string | null
      basePath?: string | null
      isDefault?: boolean
    }): Promise<{ id: number }> => http.patch(`/storage-configs/${id}`, data),

    delete: (id: number): Promise<void> => http.delete(`/storage-configs/${id}`),

    test: (id: number): Promise<{ success: boolean; message?: string }> =>
      http.post(`/storage-configs/${id}/test`),

    setDefault: (id: number): Promise<{ success: boolean }> =>
      http.post(`/storage-configs/${id}/set-default`)
  },

  // Traffic (流量统计)
  traffic: {
    // 获取当前用户流量
    getMyTraffic: (): Promise<{
      monthlyUsed: string
      monthlyUsedFormatted: string
      monthlyLimit: string | null
      monthlyLimitFormatted: string | null
      extraQuota: string
      trafficStatus: 'NORMAL' | 'WARNING' | 'LIMITED'
      percentage: number
    }> => http.get('/me/traffic'),

    // 获取指定用户流量（管理员）
    getUserTraffic: (userId: number): Promise<{
      monthlyUsed: string
      monthlyUsedFormatted: string
      monthlyLimit: string | null
      monthlyLimitFormatted: string | null
      extraQuota: string
      trafficStatus: 'NORMAL' | 'WARNING' | 'LIMITED'
      percentage: number
    }> => http.get(`/users/${userId}/traffic`),

    // 更新用户流量限额（管理员）
    updateUserTrafficLimit: (userId: number, monthlyLimit: string | null): Promise<{ success: boolean }> =>
      http.put(`/users/${userId}/traffic/limit`, { monthlyLimit }),

    // 获取实例流量
    getInstanceTraffic: (instanceId: number): Promise<{
      monthlyUsed: string
      monthlyUsedFormatted: string
      monthlyLimit: string | null
      monthlyLimitFormatted: string | null
      trafficStatus: 'NORMAL' | 'WARNING' | 'LIMITED'
      percentage: number
      trafficResetDay: number
      periodStart: string
      periodEnd: string
    }> => http.get(`/instances/${instanceId}/traffic`),

    // 获取实例流量历史
    getInstanceTrafficHistory: (instanceId: number, days?: number): Promise<{
      trafficResetDay: number
      periodStart: string
      periodEnd: string
      data: Array<{
        date: string
        rxTotal: string
        txTotal: string
        rxFormatted: string
        txFormatted: string
        total: string
        totalFormatted: string
      }>
    }> => http.get(`/instances/${instanceId}/traffic/history`, { params: { days } }),

    // 更新实例流量限额（管理员）
    updateInstanceTrafficLimit: (instanceId: number, monthlyLimit: string | null): Promise<{ success: boolean }> =>
      http.put(`/instances/${instanceId}/traffic/limit`, { monthlyLimit }),

    // 重置实例月度流量（宿主机所有者）
    resetInstanceTraffic: (instanceId: number): Promise<{ success: boolean; message: string; price?: number }> =>
      http.post(`/instances/${instanceId}/traffic/reset`),

    // 手动触发流量采集（管理员）
    triggerCollection: (): Promise<{ success: boolean; message: string }> =>
      http.post('/traffic/collect'),

    // 同步套餐流量限额到所有实例（管理员）
    syncPackageLimits: (): Promise<{ success: boolean; message: string; updatedCount: number }> =>
      http.post('/traffic/sync-package-limits'),

    // 获取节点流量统计（管理员）
    getHostTrafficHistory: (hostId: number): Promise<{
      trafficResetDay: number
      periodStart: string
      periodEnd: string
      data: Array<{
        date: string
        rxTotal: string
        txTotal: string
        rxFormatted: string
        txFormatted: string
        total: string
        totalFormatted: string
      }>
      summary: {
        totalUsed: string
        totalUsedFormatted: string
        totalLimit: string
        totalLimitFormatted: string
      }
    }> => http.get(`/hosts/${hostId}/traffic/history`)
  },

  // 敏感操作二次验证
  verification: {
    // 请求验证码
    request: (operationType: string, resourceId?: number): Promise<{
      message: string
      success?: boolean
      required?: boolean
      channel: 'email' | 'telegram' | 'discord' | 'webhook'
      target?: string
      maskedTarget?: string
      expiresAt?: string
      expiresIn?: number
      operationName?: string
    }> => http.post('/verification/request', { operationType, resourceId }),

    // 验证码校验
    verify: (operationType: string, code: string, resourceId?: number): Promise<{
      message: string
      verified: boolean
    }> => http.post('/verification/verify', { operationType, code, resourceId }),

    // 检查是否已验证
    check: (operationType: string, resourceId?: number): Promise<{
      verified: boolean
      expiresAt?: string
    }> => http.get('/verification/check', { params: { operationType, resourceId } }),

    // 获取支持的操作类型
    getOperationTypes: (): Promise<{
      operationTypes: Array<{ type: string; name: string; requiresResource: boolean }>
    }> => http.get('/verification/operation-types')
  },

  // 站内信
  inbox: {
    // 获取消息列表
    list: (params?: { page?: number; pageSize?: number; isRead?: boolean }): Promise<{
      messages: Array<{
        id: number
        userId: number
        eventType: string
        title: string
        content: string
        isRead: boolean
        data: Record<string, unknown> | null
        createdAt: string
      }>
      total: number
      page: number
      pageSize: number
      totalPages: number
    }> => http.get('/inbox', { params }),

    // 获取未读数量
    getUnreadCount: (): Promise<{ count: number }> => http.get('/inbox/unread-count'),

    // 标记单条已读
    markAsRead: (id: number): Promise<{ success: boolean }> => http.post(`/inbox/${id}/read`),

    // 全部标记已读
    markAllAsRead: (): Promise<{ success: boolean; count: number }> => http.post('/inbox/read-all'),

    // 删除单条消息
    delete: (id: number): Promise<{ success: boolean }> => http.delete(`/inbox/${id}`),

    // 清空已读消息
    deleteRead: (): Promise<{ success: boolean; count: number }> => http.delete('/inbox/read'),

    // 管理员发送全站站内信
    broadcast: (data: { title: string; content: string }): Promise<{ success: boolean; count: number }> =>
      http.post('/inbox/admin/broadcast', data),

    // 管理员发送站内信给特定用户
    sendToUser: (userId: number, data: { title: string; content: string }): Promise<{ success: boolean }> =>
      http.post(`/inbox/admin/send/${userId}`, data),

    // 节点所有者通知实例用户
    notifyHostUsers: (
      hostId: number,
      data: { title: string; content: string; instanceIds?: number[]; sendEmail?: boolean }
    ): Promise<{
      success: boolean
      count: number
      email?: {
        requested: boolean
        mode: 'none' | 'direct' | 'queued'
        sentCount: number
        queuedCount: number
        skippedCount: number
        failedCount: number
      }
    }> =>
      http.post(`/inbox/hosts/${hostId}/notify`, data),

    // 节点所有者发送站内信给特定实例用户
    notifyInstanceUser: (instanceId: number, data: { title: string; content: string }): Promise<{ success: boolean }> =>
      http.post(`/inbox/instances/${instanceId}/notify`, data)
  },

  // 公告/通知历史
  announcements: {
    // 获取公告历史列表（管理员）
    list: (params?: { page?: number; pageSize?: number; type?: string }): Promise<{
      items: Array<{
        id: number
        type: 'system_broadcast' | 'host_broadcast' | 'admin_message' | 'host_message'
        title: string
        content: string
        recipientCount: number
        hostId: number | null
        targetUserId: number | null
        instanceId: number | null
        createdAt: string
        sender: { id: number; username: string }
        host: { id: number; name: string } | null
      }>
      total: number
      page: number
      pageSize: number
      totalPages: number
    }> => http.get('/announcements', { params }),

    // 获取宿主机所有者的公告历史
    listMy: (params?: { page?: number; pageSize?: number; hostId?: number }): Promise<{
      items: Array<{
        id: number
        type: 'host_broadcast' | 'host_message'
        title: string
        content: string
        recipientCount: number
        hostId: number | null
        targetUserId: number | null
        instanceId: number | null
        createdAt: string
        host: { id: number; name: string } | null
      }>
      total: number
      page: number
      pageSize: number
      totalPages: number
    }> => http.get('/announcements/my', { params }),

    // 获取公告详情
    get: (id: number): Promise<{
      id: number
      type: 'system_broadcast' | 'host_broadcast' | 'admin_message' | 'host_message'
      title: string
      content: string
      recipientCount: number
      hostId: number | null
      targetUserId: number | null
      instanceId: number | null
      createdAt: string
      sender: { id: number; username: string }
      host: { id: number; name: string } | null
    }> => http.get(`/announcements/${id}`)
  },

  // 工单系统
  tickets: {
    // 创建工单
    create: (data: CreateTicketRequest): Promise<{ message: string; ticket: { id: number; messageId: number } }> =>
      (data.attachments && data.attachments.length > 0)
        ? http.post('/tickets', buildTicketFormData(data), { headers: { 'Content-Type': 'multipart/form-data' }, timeout: TIMEOUT.MEDIUM })
        : http.post('/tickets', {
            instanceId: data.instanceId,
            subject: data.subject,
            category: data.category,
            priority: data.priority,
            content: data.content
          }),

    // 获取我的工单列表（支持 active 状态筛选和搜索）
    list: (params?: { status?: TicketStatus | 'active'; search?: string; page?: number; pageSize?: number }): Promise<PaginatedTickets> =>
      http.get('/tickets', { params }),

    // 获取工单详情
    get: (id: number): Promise<{ ticket: Ticket; isOwner: boolean; isCreator: boolean }> =>
      http.get(`/tickets/${id}`),

    // 获取工单消息列表
    getMessages: (id: number, params?: { page?: number; pageSize?: number }): Promise<PaginatedTicketMessages> =>
      http.get(`/tickets/${id}/messages`, { params }),

    // 获取后台客服工作台上下文（仅管理员）
    getSupportContext: (id: number): Promise<TicketSupportContext> =>
      http.get(`/tickets/${id}/support-context`),

    createInternalNote: (id: number, content: string): Promise<{ note: TicketInternalNote }> =>
      http.post(`/tickets/${id}/internal-notes`, { content }),

    // 关联客服处理对象（仅管理员）
    linkObject: (id: number, objectType: TicketObjectLinkType, objectId: number): Promise<{ link: TicketObjectLink }> =>
      http.post(`/tickets/${id}/links`, { objectType, objectId }),

    // 从客服工作台发送用户通知（仅管理员）
    notifyUser: (id: number, content: string): Promise<{ message: string }> =>
      http.post(`/tickets/${id}/notify`, { content }),

    // 回复工单
    reply: (id: number, content: string, attachments?: File[]): Promise<{ message: string; data: TicketMessage }> =>
      (attachments && attachments.length > 0)
        ? http.post(`/tickets/${id}/messages`, buildTicketFormData({ content, attachments }), { headers: { 'Content-Type': 'multipart/form-data' }, timeout: TIMEOUT.MEDIUM })
        : http.post(`/tickets/${id}/messages`, { content }),

    // 读取工单图片内容
    getAttachmentContent: (attachmentId: number): Promise<Blob> =>
      http.get(`/tickets/attachments/${attachmentId}/content`, { responseType: 'blob', timeout: TIMEOUT.MEDIUM }),

    // 删除工单消息（仅管理员）
    deleteMessage: (ticketId: number, messageId: number): Promise<{ message: string }> =>
      http.delete(`/tickets/${ticketId}/messages/${messageId}`),

    // 更新工单状态（宿主机所有者）
    updateStatus: (id: number, status: TicketStatus): Promise<{ message: string; status: TicketStatus }> =>
      http.patch(`/tickets/${id}/status`, { status }),

    // 关闭工单
    close: (id: number): Promise<{ message: string }> =>
      http.post(`/tickets/${id}/close`),

    // 获取宿主机收到的工单列表（支持 active 状态筛选和搜索）
    getHostTickets: (hostId: number, params?: { status?: TicketStatus | 'active'; search?: string; page?: number; pageSize?: number }): Promise<PaginatedTickets> =>
      http.get(`/tickets/hosts/${hostId}`, { params }),

    // 获取所有宿主机的工单（汇总视图，支持 active 状态筛选和搜索）
    getMyHostTickets: (params?: { status?: TicketStatus | 'active'; hostId?: number; sourceType?: 'all' | 'user' | 'official' | 'hosted'; queue?: 'pending' | 'due_soon' | 'overdue' | 'waiting_user' | 'waiting_internal'; search?: string; page?: number; pageSize?: number }): Promise<PaginatedTickets> =>
      http.get('/tickets/my-hosts', { params }),

    // 获取待处理工单数量
    getPendingCount: (): Promise<{ userTickets: number; hostTickets: number; total: number; isHostOwner: boolean }> =>
      http.get('/tickets/pending-count')
  },

  // 用户自定义初始化命令
  initCommands: {
    // 获取用户的所有初始化命令模板
    list: (): Promise<{
      commands: Array<{
        id: number
        name: string
        commandPreview: string
        commandLineCount: number
        distros: string[]
        description: string | null
        enabled: boolean
        createdAt: string
        updatedAt: string
      }>
    }> => http.get('/init-commands'),

    // 获取适配指定发行版的命令列表（创建/重装时使用）
    getAvailable: (distro: string): Promise<{
      commands: Array<{
        id: number
        name: string
        commandLineCount: number
        distros: string[]
        description: string | null
      }>
    }> => http.get('/init-commands/available', { params: { distro } }),

    // 获取单个命令详情
    get: (id: number): Promise<{
      command: {
        id: number
        name: string
        command: string
        distros: string[]
        description: string | null
        enabled: boolean
        createdAt: string
        updatedAt: string
      }
    }> => http.get(`/init-commands/${id}`),

    // 创建初始化命令模板
    create: (data: {
      name: string
      command: string
      distros: string[]
      description?: string
    }): Promise<{ message: string; id: number }> => http.post('/init-commands', data),

    // 更新初始化命令模板
    update: (id: number, data: {
      name?: string
      command?: string
      distros?: string[]
      description?: string | null
      enabled?: boolean
    }): Promise<{ message: string }> => http.put(`/init-commands/${id}`, data),

    // 删除初始化命令模板
    delete: (id: number): Promise<{ message: string }> => http.delete(`/init-commands/${id}`),

    // 获取可用的发行版列表（名称由前端翻译）
    getDistros: (): Promise<{
      distros: Array<{
        id: string
        icon: string
      }>
    }> => http.get('/init-commands/distros')
  },

  // 管理员 API
  admin: {
    // ==================== 支付渠道管理 ====================

    // 获取支付渠道列表
    getPaymentProviders: (): Promise<{
      providers: Array<{
        id: number
        name: string
        type: string
        status: string
        config: Record<string, unknown>
        methods: string[]
        methodFees?: Record<string, { feeRate: number; feeFixed?: number }>
        minAmount: number
        maxAmount: number | null
        feeRate: number
        feeFixed: number
        sortOrder: number
        createdAt: string
        updatedAt: string
      }>
    }> => http.get('/admin/payment-providers'),

    // 创建支付渠道
    createPaymentProvider: (data: {
      name: string
      type: string
      config?: Record<string, unknown>
      methods?: string[]
      minAmount?: number
      maxAmount?: number | null
      feeRate?: number
      feeFixed?: number
      sortOrder?: number
    }): Promise<{
      provider: { id: number; name: string; type: string; status: string }
      message: string
    }> => http.post('/admin/payment-providers', data),

    // 更新支付渠道
    updatePaymentProvider: (id: number, data: {
      name?: string
      config?: Record<string, unknown>
      methods?: string[]
      minAmount?: number
      maxAmount?: number | null
      feeRate?: number
      feeFixed?: number
      sortOrder?: number
    }): Promise<{
      provider: { id: number; name: string; type: string; status: string }
      message: string
    }> => http.put(`/admin/payment-providers/${id}`, data),

    // 更新支付渠道状态
    updatePaymentProviderStatus: (id: number, status: string): Promise<{
      message: string
    }> => http.patch(`/admin/payment-providers/${id}/status`, { status }),

    // 删除支付渠道
    deletePaymentProvider: (id: number): Promise<{
      message: string
    }> => http.delete(`/admin/payment-providers/${id}`),

    // ==================== 统计 ====================

    getStatisticsOverview: (): Promise<{
      meta: {
        timezone: string
        dailyDays: number
        monthlyMonths: number
      }
      users: {
        total: number
        dailyNewUsers: Array<{ label: string; value: number }>
        monthlyNewUsers: Array<{ label: string; value: number }>
      }
      instances: {
        total: number
        active: number
        paid: number
        free: number
        dailyCreatedInstances: Array<{ label: string; value: number }>
        monthlyCreatedInstances: Array<{ label: string; value: number }>
      }
      billing: {
        totals: {
          recharge: number
          consume: number
          aff: number
          destroyFee: number
        }
        dailyRecharge: Array<{ label: string; value: number }>
        monthlyRecharge: Array<{ label: string; value: number }>
        dailyConsume: Array<{ label: string; value: number }>
        monthlyConsume: Array<{ label: string; value: number }>
        dailyAff: Array<{ label: string; value: number }>
        monthlyAff: Array<{ label: string; value: number }>
        dailyDestroyFee: Array<{ label: string; value: number }>
        monthlyDestroyFee: Array<{ label: string; value: number }>
      }
      operations: {
        revenue: {
          today: number
          yesterday: number
          last7Days: number
          last30Days: number
        }
        orders: {
          todayTotal: number
          todaySuccess: number
          todayFailed: number
          todayPending: number
          needsAttention: number
        }
        users: {
          newToday: number
          activeToday: number
          paidTotal: number
        }
        instances: {
          newToday: number
          running: number
          abnormal: number
          expiringSoon: number
        }
        delivery: {
          pendingTasks: number
          failedTasks24h: number
        }
        infrastructure: {
          hostsTotal: number
          hostsOnline: number
          agentsOnline: number
          agentsStale: number
        }
        support: {
          openTickets: number
          unreadInboxMessages: number
          failedNotifications24h: number
          failedEmails24h: number
        }
        risks: Array<{
          key: string
          severity: 'info' | 'warning' | 'critical'
          count: number
        }>
      }
    }> => http.get('/admin/statistics/overview'),

    // ==================== VIP 等级规则 ====================

    getVipLevelRules: (type: VipRuleType): Promise<VipLevelRulesResponse> =>
      http.get(`/admin/vip-levels/${type}`),

    updateVipLevelRules: (type: VipRuleType, rules: VipLevelRule[], options?: { userMetric?: UserVipMetric }): Promise<VipLevelRulesResponse> =>
      http.put(`/admin/vip-levels/${type}`, { rules, ...options }),

    getVipBenefitRewards: (): Promise<{ rewards: VipBenefitReward[] }> =>
      http.get('/admin/vip-benefits/rewards'),

    createVipBenefitReward: (data: VipBenefitRewardInput): Promise<{ reward: VipBenefitReward }> =>
      http.post('/admin/vip-benefits/rewards', data),

    updateVipBenefitReward: (id: number, data: VipBenefitRewardInput): Promise<{ reward: VipBenefitReward }> =>
      http.put(`/admin/vip-benefits/rewards/${id}`, data),

    deleteVipBenefitReward: (id: number): Promise<{ success: boolean }> =>
      http.delete(`/admin/vip-benefits/rewards/${id}`),

    // ==================== 托管管理 ====================

    getHostingOwners: (params?: {
      page?: number
      pageSize?: number
      search?: string
      sortBy?: 'vipLevel' | 'hostingBalance' | 'frozenBalance' | 'totalIncome' | 'hostCount' | 'packageCount' | 'instanceCount'
      sortOrder?: 'asc' | 'desc'
    }): Promise<{
      owners: Array<{
        id: number
        username: string
        email: string | null
        status: string
        avatarStyle: string
        avatarBadgeId?: string | null
        vipLevel: number
        vipBadgeStyle?: VipBadgeStyle | null
        hostingBalance: {
          available: number
          frozen: number
          total: number
          historicalTotal: number
        }
        hostCount: number
        listedPackageCount: number
        instanceCount: number
        createdAt: string
        hostingZoneId: number | null
      }>
      summary: {
        totalHosts: number
        totalListedPackages: number
        totalInstances: number
        totalAvailableBalance: number
        totalFrozenBalance: number
        totalHostingIncome: number
      }
      total: number
      page: number
      pageSize: number
      totalPages: number
    }> => http.get('/admin/hosting/owners', { params }),
    getHostingZones: (): Promise<{
      zones: Array<{
        id: number
        name: string
        logoUrl: string
        active: boolean
        sortOrder: number
        createdAt: string
        updatedAt: string
        listedPackageCount: number
        hostCount: number
        owner: {
          id: number
          username: string
          email: string | null
          avatarStyle: string
          avatarBadgeId?: string | null
        }
      }>
    }> => http.get('/admin/hosting/zones'),
    createHostingZone: (data: { name: string; ownerId: number; logoUrl: string }): Promise<{
      zone: {
        id: number
        name: string
        logoUrl: string
        active: boolean
        sortOrder: number
        createdAt: string
        updatedAt: string
        listedPackageCount: number
        hostCount: number
        owner: {
          id: number
          username: string
          email: string | null
          avatarStyle: string
          avatarBadgeId?: string | null
        }
      }
      message: string
    }> => http.post('/admin/hosting/zones', data),
    deleteHostingZone: (id: number): Promise<{ message: string }> =>
      http.delete(`/admin/hosting/zones/${id}`),

    // ==================== 计费管理 ====================
    getInstanceExpiry: (id: number, signal?: AbortSignal): Promise<InstanceExpirySnapshot> => http.get(`/admin/instances/${id}/expiry`, { signal }),
    setInstanceExpiry: (id: number, data: { expiresAt: string; revision: string }, signal?: AbortSignal): Promise<InstanceExpirySnapshot> => http.put(`/admin/instances/${id}/expiry`, data, { signal }),
    expiryEnforcementStatus: (signal?: AbortSignal): Promise<ExpiryEnforcementStatus> => http.get('/admin/billing/expiry-enforcement', { signal }),
    expiryEnforcementHistory: (params: ExpiryHistoryQuery = {}, signal?: AbortSignal): Promise<ExpiryHistoryResponse> => http.get('/admin/billing/expiry-enforcement/logs', { params, signal }),
    startExpiryEnforcement: (): Promise<ExpiryEnforcementStatus> => http.post('/admin/billing/expiry-enforcement/start', {}),
    runExpiryEnforcement: (): Promise<ExpiryEnforcementStatus> => http.post('/admin/billing/expiry-enforcement/run', {}),

    // 获取计费概览
    getBillingOverview: (): Promise<{
      overview: {
        totalRevenue: number
        thisMonthRevenue: number
        lastMonthRevenue: number
        todayRevenue: number
        totalRefunds: number
        netRevenue: number
        paidInstancesCount: number
        activePaidInstancesCount: number
        suspendedCount: number
        expiringCount: number
        revenueMix: {
          direct: {
            totalAmount: number
            thisMonthAmount: number
            todayAmount: number
          }
          hosted: {
            totalAmount: number
            thisMonthAmount: number
            todayAmount: number
          }
        }
        recharge: {
          totalAmount: number
          totalCount: number
          thisMonthAmount: number
          thisMonthCount: number
          todayAmount: number
          todayCount: number
        }
        aff: {
          totalCommission: number
          totalOrders: number
          thisMonthCommission: number
          totalConverted: number
          pendingConvertCount: number
        }
      }
    }> => http.get('/admin/billing/overview'),

    // 获取扣费记录
    getBillingRecords: (params?: { page?: number; pageSize?: number; type?: string; userId?: number; instanceId?: number }): Promise<{
      records: Array<{
        id: number
        type: string
        amount: number
        months: number | null
        periodStart: string | null
        periodEnd: string | null
        remark: string | null
        createdAt: string
        instance: { id: number; name: string } | null
        user: { id: number; username: string } | null
      }>
      total: number
      page: number
      pageSize: number
    }> => http.get('/admin/billing/records', { params }),

    getFinancialReconciliation: (params?: { date?: string }): Promise<{
      run: FinancialReconciliationRun | null
      date: string
      exports: string[]
    }> => http.get('/admin/billing/reconciliation', { params }),

    runFinancialReconciliation: (date: string): Promise<{ run: FinancialReconciliationRun }> =>
      http.post('/admin/billing/reconciliation/run', { date }),

    updateFinancialReconciliationItem: (
      id: number,
      data: { status: FinancialReconciliationStatus; note?: string | null }
    ): Promise<{ item: FinancialReconciliationItem; runStatus: FinancialReconciliationStatus }> =>
      http.patch(`/admin/billing/reconciliation/items/${id}`, data),

    exportFinancialReconciliationCsv: (
      date: string,
      type: 'orders' | 'balance_logs' | 'hosting_income' | 'adjustments'
    ): Promise<Blob> => http.get('/admin/billing/reconciliation/export', {
      params: { date, type },
      responseType: 'blob',
      timeout: TIMEOUT.MEDIUM
    }),

    // 获取付费实例列表
    getBillingInstances: (params?: { page?: number; pageSize?: number; status?: string; expiring?: boolean; hostId?: number | ''; search?: string }): Promise<{
      instances: Array<{
        id: number
        incusId: string
        name: string
        status: string
        user: { id: number; username: string }
        host: { id: number; name: string; instanceType?: string } | null
        package: { id: number; name: string } | null
        packagePlan: { id: number; name: string } | null
        packagePlanId: number | null
        billingPrice: number | null
        billingCycle: number | null
        expiresAt: string | null
        createdAt: string
        remainingDays: number | null
        instanceTypeLabel: string
        autoRenew: boolean
        suspendedAt: string | null
        suspendReason: string | null
      }>
      total: number
      page: number
      pageSize: number
      hosts: Array<{ id: number; name: string }>  // 有付费实例的节点列表
    }> => http.get('/admin/billing/instances', { params }),

    // 管理员封停实例
    suspendInstance: (instanceId: number, reason?: string): Promise<{
      success: boolean
      message: string
    }> => http.post(`/admin/instances/${instanceId}/suspend`, { reason }),

    // 管理员解封实例
    unsuspendInstance: (instanceId: number): Promise<{
      success: boolean
      message: string
    }> => http.post(`/admin/instances/${instanceId}/unsuspend`),

    // 管理员延期实例
    extendInstance: (instanceId: number, days: number, reason?: string, freeExtend?: boolean): Promise<{
      success: boolean
      message: string
      amount: number
      newExpiresAt: string
    }> => http.post(`/admin/instances/${instanceId}/extend`, { days, reason, freeExtend }),

    // 管理员退款
    refundInstance: (instanceId: number, amount: number, reason: string): Promise<{
      success: boolean
      message: string
      amount: number
      maxRefundable: number
    }> => http.post(`/admin/instances/${instanceId}/refund`, { amount, reason }),

    // 管理员删除并退款
    getTicketRefundPreview: (instanceId: number, signal?: AbortSignal): Promise<import('@/types/ticket-instance-delete').TicketRefundPreview> =>
      http.get(`/admin/instances/${instanceId}/ticket-refund-preview`, { signal }),
    getTicketDeletionResult: (instanceId: number): Promise<import('@/types/ticket-instance-delete').TicketDeletionReceipt & { instanceId: number; refundRequested: boolean }> =>
      http.get(`/admin/instances/${instanceId}/deletion-result`),

    deleteAndRefundInstance: (instanceId: number, refundType: 'remaining' | 'full' | 'daily', reason: string, databaseOnly: boolean = false, expectedVersion?: number, signal?: AbortSignal): Promise<{
      success: boolean
      pending?: boolean
      refundPending?: boolean
      message: string
      refundAmount: number
      refundType: string
    }> => http.post(`/admin/instances/${instanceId}/delete-and-refund`, { refundType, reason, databaseOnly, expectedVersion }, { signal, timeout: TIMEOUT.LONG }),

    // 为实例应用AFF优惠码
    applyAffCode: (instanceId: number, affCode: string): Promise<{
      success: boolean
      message: string
      discountRate: number
    }> => http.post(`/admin/instances/${instanceId}/apply-aff`, { affCode }),

    getInstanceRenewalPrice: (instanceId: number, signal?: AbortSignal): Promise<import('@/types/instance-renewal-price').InstanceRenewalPriceSnapshot> =>
      http.get(`/admin/instances/${instanceId}/renewal-price`, { signal }),
    setInstanceRenewalPrice: (instanceId: number, data: { price: string; revision: string }, signal?: AbortSignal): Promise<import('@/types/instance-renewal-price').InstanceRenewalPriceSnapshot> =>
      http.put(`/admin/instances/${instanceId}/renewal-price`, data, { signal }),

    // 修改实例专属价格
    updateInstancePrice: (instanceId: number, newPrice: number, settleBalance: boolean, expectedVersion?: number): Promise<{
      success: boolean
      message: string
      oldPrice: number
      newPrice: number
      priceDiff: number
      remainingDays: number
      billingCycle: number
    }> => http.post(`/admin/instances/${instanceId}/update-price`, { newPrice, settleBalance, expectedVersion }),

    previewInstancePriceUpdate: (instanceId: number, newPrice: number, settleBalance: boolean): Promise<{
      oldPrice: number
      newPrice: number
      billingCycle: number
      remainingDays: number
      priceDiff: number
      discountRate: number
      userBalance: number
      instanceVersion: number
    }> => http.post(`/admin/instances/${instanceId}/update-price/preview`, { newPrice, settleBalance }),

    previewBatchInstancePriceUpdate: (instanceIds: number[], newPrice: number, settleBalance: boolean): Promise<{
      summary: {
        selectedCount: number
        validCount: number
        changedCount: number
        unchangedCount: number
        failedCount: number
        totalCharge: number
        totalRefund: number
        netAmount: number
      }
      canSubmit: boolean
      items: Array<{
        id: number
        name: string | null
        user: { id: number; username: string; balance: number } | null
        oldPrice: number | null
        newPrice: number
        billingCycle: number | null
        remainingDays: number
        priceDiff: number
        discountRate: number
        status: 'ready' | 'unchanged' | 'failed'
        error?: string
        instanceVersion?: number
      }>
      userImpacts: Array<{
        userId: number
        username: string
        balanceBefore: number
        balanceAfter: number
        totalCharge: number
        totalRefund: number
        netDiff: number
        insufficientBalance: boolean
      }>
    }> => http.post('/admin/instances/batch-update-price/preview', { instanceIds, newPrice, settleBalance }, { timeout: TIMEOUT.MEDIUM }),

    updateBatchInstancePrice: (instanceIds: number[], newPrice: number, settleBalance: boolean, expectations?: Array<{ instanceId: number; version: number }>): Promise<{
      success: boolean
      message: string
      preview: {
        summary: {
          selectedCount: number
          validCount: number
          changedCount: number
          unchangedCount: number
          failedCount: number
          totalCharge: number
          totalRefund: number
          netAmount: number
        }
        canSubmit: boolean
        items: Array<{
          id: number
          name: string | null
          user: { id: number; username: string; balance: number } | null
          oldPrice: number | null
          newPrice: number
          billingCycle: number | null
          remainingDays: number
          priceDiff: number
          discountRate: number
          status: 'ready' | 'unchanged' | 'failed'
          error?: string
          instanceVersion?: number
        }>
        userImpacts: Array<{
          userId: number
          username: string
          balanceBefore: number
          balanceAfter: number
          totalCharge: number
          totalRefund: number
          netDiff: number
          insufficientBalance: boolean
        }>
      }
    }> => http.post('/admin/instances/batch-update-price', { instanceIds, newPrice, settleBalance, expectations }, { timeout: TIMEOUT.MEDIUM }),

    // 获取可升级的方案列表
    getAvailablePlans: (instanceId: number): Promise<{
      currentPlan: {
        id: number
        name: string
        price: number
        billingCycle: number
        monthlyPrice: number
        cpu: number
        memory: number
        disk: number
      }
      remainingDays: number
      availablePlans: Array<{
        id: number
        name: string
        description: string | null
        price: number
        billingCycle: number
        monthlyPrice: number
        priceDiff: number
        cpu: number
        memory: number
        disk: number
        portLimit: number
        snapshotLimit: number
        backupLimit: number
        siteLimit: number
        swapSize: number
        trafficLimit: string
        isSoldOut: boolean
        slaGuarantee: number | null
        canUpgrade?: boolean
        cannotUpgradeReason?: string | null
        resourceWarnings?: string[] | null
      }>
      userBalance: number
    }> => http.get(`/admin/instances/${instanceId}/available-plans`),

    // 升级实例方案
    upgradePlan: (instanceId: number, newPlanId: number): Promise<{
      success: boolean
      message: string
      priceDifference: number
      oldPlan: { id: number; name: string }
      newPlan: { id: number; name: string }
      resourcesSynced: boolean
    }> => http.post(`/admin/instances/${instanceId}/upgrade-plan`, { newPlanId }),

    // ==================== 充值记录管理 ====================

    // 获取充值记录列表
    getRechargeRecords: (params?: { page?: number; pageSize?: number; status?: string; userId?: number }): Promise<{
      records: Array<{
        id: number
        orderNo: string
        userId: number
        user: { id: number; username: string }
        amount: number
        payableAmount: number
        actualAmount: number | null
        fee: number
        status: string
          cancelReason: string | null
        payMethod: string | null
        actualPaymentMethod: string | null
        paymentCurrency: string | null
        paymentNetwork: string | null
        paymentUuid: string | null
        paymentTxid: string | null
        invoiceCurrency: string | null
        gatewayStatus: string | null
        gatewayStatusDescription: string | null
        provider: { id: number; name: string; displayName: string; type: string } | null
        tradeNo: string | null
        createdAt: string
        paidAt: string | null
        completedAt: string | null
        expiresAt: string | null
      }>
      total: number
      page: number
      pageSize: number
    }> => http.get('/admin/billing/recharge-records', { params }),

    // 同步充值订单状态
    getLatePayments: (params: { page: number; status: string }): Promise<{ records: import('@/components/admin/late-payment-types').LatePayment[]; total: number }> => http.get('/admin/billing/late-payments', { params }),
    resolveLatePayment: (id: number, action: 'credit' | 'resolve', note: string): Promise<{ message: string }> => http.post(`/admin/billing/late-payments/${id}/resolve`, { action, note }),
    syncRechargeRecord: (id: number): Promise<{
      success: boolean
      synced: boolean
      status: string
      message: string
    }> => http.post(`/admin/billing/recharge-records/${id}/sync`),

    // 获取充值订单列表
    getRechargeOrders: (params?: { page?: number; pageSize?: number; status?: string; userId?: number }): Promise<{
      records: Array<{
        id: number
        orderNo: string
        userId: number
        amount: number
        actualAmount: number | null
        fee: number
        status: string
        provider: { id: number; name: string; type: string } | null
        createdAt: string
        completedAt: string | null
      }>
      total: number
      page: number
      pageSize: number
    }> => http.get('/admin/recharge/orders', { params }),

    // 获取充值统计
    getRechargeStats: (): Promise<{
      stats: {
        todayAmount: number
        todayCount: number
        thisMonthAmount: number
        thisMonthCount: number
        totalAmount: number
        totalCount: number
      }
    }> => http.get('/admin/recharge/stats'),

    // 手动完成充值订单
    completeRechargeOrder: (orderNo: string, tradeNo?: string, actualAmount?: number): Promise<{
      success: boolean
      message: string
    }> => http.post(`/admin/recharge/orders/${orderNo}/complete`, { tradeNo, actualAmount }),

    // 手动失败充值订单
    failRechargeOrder: (orderNo: string, reason: string): Promise<{
      success: boolean
      message: string
    }> => http.post(`/admin/recharge/orders/${orderNo}/fail`, { reason }),

    // ==================== 用户余额管理 ====================

    // 获取用户余额
    getUserBalance: (userId: number): Promise<{
      userId: number
      username: string
      balance: number
      totalRecharge: number
      totalConsume: number
      totalRefund: number
    }> => http.get(`/balance/admin/${userId}`),

    // 获取用户余额日志
    getUserBalanceLogs: (userId: number, params?: { page?: number; pageSize?: number; type?: string; lotteryGift?: 'exclude' | 'only' }): Promise<{
      logs: Array<{
        id: number
        type: string
        amount: number
        balanceBefore: number
        balanceAfter: number
        orderId: string | null
        instanceId: number | null
        remark: string | null
        createdAt: string
      }>
      total: number
      page: number
      pageSize: number
    }> => http.get(`/balance/admin/${userId}/logs`, { params }),

    // 调整用户余额
    adjustUserBalance: (userId: number, amount: number, remark: string): Promise<{
      message: string
      newBalance: number
      balanceLog: {
        id: number
        type: string
        amount: number
        balanceBefore: number
        balanceAfter: number
      } | null
    }> => http.post(`/balance/admin/${userId}/adjust`, { amount, remark }),

    // 创建余额调账审批申请
    createBalanceAdjustmentRequest: (
      userId: number,
      data: {
        amount: number
        reason: string
        requestType?: 'manual_adjust' | 'refund'
        sourceType?: string
        sourceId?: number
        orderNo?: string
      }
    ): Promise<{
      message: string
      request: {
        id: number
        userId: number
        user: { id: number; username: string; email: string | null }
        requestedBy: { id: number; username: string }
        reviewedBy: { id: number; username: string } | null
        amount: number
        requestType: string
        status: string
        sourceType: string | null
        sourceId: number | null
        orderNo: string | null
        reason: string
        reviewRemark: string | null
        balanceLogId: number | null
        balanceLog: {
          id: number
          type: string
          amount: number
          balanceBefore: number
          balanceAfter: number
        } | null
        createdAt: string
        updatedAt: string
        reviewedAt: string | null
      }
    }> => http.post(`/balance/admin/${userId}/adjustment-requests`, data),

    // 获取余额调账审批列表
    getBalanceAdjustmentRequests: (params?: { page?: number; pageSize?: number; status?: string; userId?: number }): Promise<{
      requests: Array<{
        id: number
        userId: number
        user: { id: number; username: string; email: string | null }
        requestedBy: { id: number; username: string }
        reviewedBy: { id: number; username: string } | null
        amount: number
        requestType: string
        status: string
        sourceType: string | null
        sourceId: number | null
        orderNo: string | null
        reason: string
        reviewRemark: string | null
        balanceLogId: number | null
        balanceLog: {
          id: number
          type: string
          amount: number
          balanceBefore: number
          balanceAfter: number
        } | null
        createdAt: string
        updatedAt: string
        reviewedAt: string | null
      }>
      total: number
      page: number
      pageSize: number
    }> => http.get('/balance/admin/adjustment-requests', { params }),

    // 审批通过余额调账申请
    approveBalanceAdjustmentRequest: (requestId: number, remark?: string): Promise<{
      message: string
      newBalance: number
      request: any
    }> => http.post(`/balance/admin/adjustment-requests/${requestId}/approve`, { remark }),

    // 驳回余额调账申请
    rejectBalanceAdjustmentRequest: (requestId: number, remark: string): Promise<{
      message: string
      request: any
    }> => http.post(`/balance/admin/adjustment-requests/${requestId}/reject`, { remark }),

    // 赠送用户余额
    giftUserBalance: (userId: number, amount: number, remark?: string): Promise<{
      message: string
      newBalance: number
    }> => http.post(`/balance/admin/${userId}/gift`, { amount, remark }),

    // 获取用户托管余额明细
    getHostingBalanceLogs: (userId: number, params?: { page?: number; pageSize?: number }): Promise<{
      user: { id: number; username: string }
      available: number
      frozen: number
      logs: Array<{
        id: number
        type: string
        actionType: string | null
        amount: number
        frozen: boolean
        unfreezeAt: string | null
        description: string | null
        createdAt: string
      }>
      total: number
      page: number
      pageSize: number
      totalPages: number
    }> => http.get(`/users/${userId}/hosting-balance/logs`, { params }),

    // 调整用户托管余额
    adjustHostingBalance: (userId: number, type: 'available' | 'frozen', amount: number, reason: string): Promise<{
      success: boolean
      available: number
      frozen: number
    }> => http.post(`/users/${userId}/hosting-balance/adjust`, { type, amount, reason }),

    // ==================== 用户管理 ====================

    // 获取用户列表（搜索）
    getUsers: (params?: {
      search?: string
      searchFields?: string
      exact?: boolean
      page?: number
      pageSize?: number
    }): Promise<{
      users: Array<{
        id: number
        username: string
        email: string
        role: string
        status: string
        createdAt: string
      }>
      total: number
      page: number
      pageSize: number
    }> => http.get('/users', { params }),

    // 按用户名精确查找用户
    lookupUser: (username: string): Promise<{
      user: {
        id: number
        username: string
        email: string | null
        role: string
        status: string
      }
    }> => http.get('/users/lookup', { params: { username } }),

    // ==================== 实例管理 ====================

    // 管理员创建实例（支持免费赠送或付费实例）
    createInstance: (data: {
      username: string
      name: string
      packageId: number
      image: string
      cpu?: number              // 免费实例自定义配置
      memory?: number           // 免费实例自定义配置
      disk?: number             // 免费实例自定义配置
      hostId?: number
      customInitCommandIds?: number[]
      planId?: number           // 付费方案ID（传入则创建付费实例）
      chargeFirstMonth?: boolean // 是否扣除首月费用（默认 true）
    }): Promise<{
      message: string
      instance: {
        id: number
        name: string
        incusId: string
        host: string
        status: string
        user: { id: number; username: string }
        sshPort: number
        rootPassword: string
        isPaid: boolean
        planName: string | null
        charged: boolean
        amount: number
        expiresAt: string | null
      }
    }> => http.post('/admin/instances/create', data)
  },

  // ==================== AFF 推荐计划 ====================
  aff: {
    // 管理员：获取所有转化申请
    adminGetWithdrawals: (params?: { page?: number; pageSize?: number; status?: string }): Promise<{
      withdrawals: Array<{
        id: number
        userId: number
        username: string
        userAffBalance: number
        amount: number
        status: string
        rejectReason: string | null
        reviewedBy: number | null
        reviewedAt: string | null
        createdAt: string
      }>
      total: number
      page: number
      pageSize: number
    }> => http.get('/aff/admin/withdrawals', { params }),

    // 管理员：审核通过
    adminApprove: (withdrawalId: number): Promise<{ message: string }> =>
      http.post(`/aff/admin/withdrawals/${withdrawalId}/approve`),

    // 管理员：审核拒绝
    adminReject: (withdrawalId: number, reason: string): Promise<{ message: string }> =>
      http.post(`/aff/admin/withdrawals/${withdrawalId}/reject`, { reason })
  },

  giftCards: {
    stats: (): Promise<GiftCardStats> => http.get('/gift-cards/admin/stats'),
    list: (params?: {
      page?: number
      pageSize?: number
      status?: string
      batchId?: string
      revealCode?: boolean
    }): Promise<GiftCardListResponse> => http.get('/gift-cards/admin/list', { params }),
    generate: (data: CreateGiftCardRequest): Promise<{ giftCard: GiftCardRecord }> =>
      http.post('/gift-cards/admin/generate', data),
    batch: (data: CreateGiftCardBatchRequest): Promise<{
      batchId: string
      count: number
      codes: GiftCardRecord[]
    }> => http.post('/gift-cards/admin/batch', data),
    enable: (id: number): Promise<{ success: boolean }> =>
      http.patch(`/gift-cards/admin/${id}/enable`, {}),
    disable: (id: number): Promise<{ success: boolean }> =>
      http.patch(`/gift-cards/admin/${id}/disable`, {}),
    delete: (id: number): Promise<{ success: boolean }> =>
      http.delete(`/gift-cards/admin/${id}`),
    batchDisable: (ids: number[]): Promise<{ success: boolean; count: number }> =>
      http.post('/gift-cards/admin/batch-disable', { ids }),
    batchDelete: (ids: number[]): Promise<{ success: boolean; count: number }> =>
      http.post('/gift-cards/admin/batch-delete', { ids })
  },

  // ==================== 娱乐系统 ====================
  entertainment: {
    // 获取所有抽奖列表
    adminGetLotteries: (params?: { page?: number; pageSize?: number; isActive?: boolean }): Promise<{
      lotteries: Array<{
        id: number
        name: string
        description: string | null
        costPoints: number
        isActive: boolean
        startAt: string | null
        endAt: string | null
        totalDraws: number
        prizesCount: number
        recordsCount: number
        createdAt: string
        prizes: Array<{
          id: number
          name: string
          type: string
          value: number
          probability: number
          totalQuantity: number | null
          remainQuantity: number | null
          revision: number
          displayOrder: number
          instanceDesc: string | null
        }>
      }>
      total: number
      page: number
      pageSize: number
    }> => http.get('/admin/entertainment/lotteries', { params }),

    // 创建抽奖
    adminCreateLottery: (data: {
      name: string
      description?: string
      costPoints: number
      isActive?: boolean
      startAt?: string
      endAt?: string
    }): Promise<{ success: boolean; lottery: { id: number; name: string } }> =>
      http.post('/admin/entertainment/lotteries', data),

    // 更新抽奖
    adminUpdateLottery: (id: number, data: {
      name?: string
      description?: string
      costPoints?: number
      isActive?: boolean
      startAt?: string | null
      endAt?: string | null
    }): Promise<{ success: boolean }> =>
      http.put(`/admin/entertainment/lotteries/${id}`, data),

    // 删除抽奖
    adminDeleteLottery: (id: number): Promise<{ success: boolean }> =>
      http.delete(`/admin/entertainment/lotteries/${id}`),

    // 获取抽奖详情
    adminGetLottery: (id: number): Promise<{
      lottery: {
        id: number
        name: string
        description: string | null
        costPoints: number
        isActive: boolean
        startAt: string | null
        endAt: string | null
        totalDraws: number
        createdAt: string
        prizes: Array<{
          id: number
          name: string
          type: string
          value: number
          probability: number
          totalQuantity: number | null
          remainQuantity: number | null
          revision: number
          displayOrder: number
          instanceDesc: string | null
        }>
        notificationConfig: {
          enabled: boolean
          type: string
          config: Record<string, unknown>
          notifyBalance: boolean
          notifyInstance: boolean
        } | null
        stats: {
          totalDraws: number
          prizeStats: Array<{ type: string; count: number }>
        }
      }
    }> => http.get(`/admin/entertainment/lotteries/${id}`),

    // 添加奖品
    adminCreatePrize: (lotteryId: number, data: {
      name: string
      type: string
      value?: number
      probability: number
      totalQuantity?: number
      displayOrder?: number
      instanceDesc?: string
    }): Promise<{ success: boolean; prize: { id: number; name: string } }> =>
      http.post(`/admin/entertainment/lotteries/${lotteryId}/prizes`, data),

    // 更新奖品
    adminUpdatePrize: (prizeId: number, data: {
      name?: string
      type?: string
      value?: number
      probability?: number
      totalQuantity?: number | null
      replenishAmount?: number
      expectedRevision: number
      displayOrder?: number
      instanceDesc?: string | null
    }): Promise<{ success: boolean }> =>
      http.put(`/admin/entertainment/prizes/${prizeId}`, data),

    // 删除奖品
    adminDeletePrize: (prizeId: number): Promise<{ success: boolean }> =>
      http.delete(`/admin/entertainment/prizes/${prizeId}`),

    // 更新抽奖通知配置
    adminUpdateNotification: (lotteryId: number, data: {
      enabled: boolean
      type: string
      config: Record<string, unknown>
      notifyBalance: boolean
      notifyInstance: boolean
    }): Promise<{ success: boolean }> =>
      http.put(`/admin/entertainment/lotteries/${lotteryId}/notification`, data),

    adminGetBadgeCatalog: (): Promise<{
      series: BadgeSeriesItem[]
      badges: BadgeCatalogItem[]
    }> => http.get('/admin/entertainment/badges/catalog'),

    adminCreateBadgeSeries: (data: {
      id: string
      title: string
      nameZh: string
      nameEn?: string | null
      description: string
      sourceId?: string | null
      sourceLabel?: string | null
      displayOrder?: number
      isActive?: boolean
    }): Promise<{ success: boolean; series: BadgeSeriesItem }> =>
      http.post('/admin/entertainment/badges/series', data),

    adminUpdateBadgeSeries: (id: string, data: {
      title?: string
      nameZh?: string
      nameEn?: string | null
      description?: string
      sourceId?: string | null
      sourceLabel?: string | null
      displayOrder?: number
      isActive?: boolean
    }): Promise<{ success: boolean }> =>
      http.put(`/admin/entertainment/badges/series/${id}`, data),

    adminDeleteBadgeSeries: (id: string): Promise<{ success: boolean }> =>
      http.delete(`/admin/entertainment/badges/series/${id}`),

    adminCreateBadge: (data: {
      id: string
      name: string
      nameEn?: string | null
      fullLabel: string
      seriesId: string
      sourceId?: string | null
      sourceLabel?: string | null
      assetUrl: string
      assetUrlDark?: string | null
      assetUrlLight?: string | null
      displayOrder?: number
      isActive?: boolean
    }): Promise<{ success: boolean; badge: BadgeCatalogItem }> =>
      http.post('/admin/entertainment/badges', data),

    adminUpdateBadge: (id: string, data: {
      name?: string
      nameEn?: string | null
      fullLabel?: string
      seriesId?: string
      sourceId?: string | null
      sourceLabel?: string | null
      assetUrl?: string
      assetUrlDark?: string | null
      assetUrlLight?: string | null
      displayOrder?: number
      isActive?: boolean
    }): Promise<{ success: boolean }> =>
      http.put(`/admin/entertainment/badges/${id}`, data),

    adminDeleteBadge: (id: string): Promise<{ success: boolean }> =>
      http.delete(`/admin/entertainment/badges/${id}`),

    // 获取所有中奖记录
    adminGetLotteryRecords: (params?: {
      page?: number
      pageSize?: number
      lotteryId?: number
      prizeType?: string
      status?: string
      search?: string
    }): Promise<{
      records: Array<{
        id: number
        lotteryId: number
        lotteryName: string
        userId: number
        username: string
        userAvatar: string
        prizeType: string
        prizeName: string
        prizeValue: number
        status: string
        pointsSpent: number
        deliveredAt: string | null
        deliveredBy: number | null
        ticketId: number | null
        createdAt: string
      }>
      total: number
      page: number
      pageSize: number
    }> => http.get('/admin/entertainment/lottery-records', { params }),

    // 标记实例奖励为已发放
    adminDeliverPrize: (recordId: number, ticketId?: number): Promise<{ success: boolean }> =>
      http.post(`/admin/entertainment/lottery-records/${recordId}/deliver`, { ticketId }),

    // 获取所有用户积分列表
    adminGetUserPoints: (params?: {
      page?: number
      pageSize?: number
      search?: string
      orderBy?: string
      order?: string
    }): Promise<{
      records: Array<{
        userId: number
        username: string
        userAvatar: string
        points: number
        totalEarned: number
        totalSpent: number
        convertedConsume: number
        lastConvertedAt: string | null
        updatedAt: string
      }>
      total: number
      page: number
      pageSize: number
    }> => http.get('/admin/entertainment/user-points', { params }),

    // 调整用户积分
    adminAdjustPoints: (userId: number, amount: number, remark: string): Promise<{
      success: boolean
      newPoints: number
    }> => http.post(`/admin/entertainment/user-points/${userId}/adjust`, { amount, remark }),

    // 获取用户积分详情
    adminGetUserPointsDetail: (userId: number): Promise<{
      user: { id: number; username: string; avatarStyle: string; avatarBadgeId?: string | null }
      points: number
      totalEarned: number
      totalSpent: number
      convertedConsume: number
      lastConvertedAt: string | null
      totalConsume: number
      convertibleAmount: number
      convertiblePoints: number
    }> => http.get(`/admin/entertainment/user-points/${userId}`),

    // 获取用户积分日志
    adminGetUserPointsLogs: (userId: number, params?: { page?: number; pageSize?: number }): Promise<{
      logs: Array<{
        id: number
        type: string
        amount: number
        pointsBefore: number
        pointsAfter: number
        remark: string | null
        createdAt: string
      }>
      total: number
      page: number
      pageSize: number
    }> => http.get(`/admin/entertainment/user-points/${userId}/logs`, { params }),

    adminGetCheckinSettings: (): Promise<{
      enabled: boolean
      minPoints: number
      maxPoints: number
      requireInstance: boolean
    }> => http.get(['/admin/entertainment', 'checkin', 'settings'].join('/')),

    adminUpdateCheckinSettings: (data: {
      enabled: boolean
      minPoints: number
      maxPoints: number
      requireInstance: boolean
    }): Promise<{
      enabled: boolean
      minPoints: number
      maxPoints: number
      requireInstance: boolean
    }> => http.put(['/admin/entertainment', 'checkin', 'settings'].join('/'), data),

    adminGetCheckinLogs: (params?: {
      page?: number
      pageSize?: number
      search?: string
      dateKey?: string
    }): Promise<{
      records: Array<{
        id: number
        userId: number
        username: string
        userAvatar: string
        dateKey: string
        points: number
        streakDays: number
        ipAddress: string | null
        userAgent: string | null
        createdAt: string
      }>
      total: number
      page: number
      pageSize: number
    }> => http.get(['/admin/entertainment', 'checkin', 'logs'].join('/'), { params })
  },

  // 域名邮箱
  orders: {
    list: (params?: {
      page?: number
      pageSize?: number
      type?: string
      status?: string
      userId?: number
      keyword?: string
      createdFrom?: string
      createdTo?: string
    }): Promise<{
      orders: Array<{
        id: string
        sourceType: 'recharge' | 'instance_billing'
        sourceId: number
        orderNo: string
        title: string
        status: string
        rawStatus: string
        amount: number
        actualAmount: number | null
        fee: number
        userId: number
        user: { id: number; username: string; email: string } | null
        provider: { id: number; name: string; type: string } | null
        providerStatusSummary: any | null
        paymentMethod: string | null
        tradeNo: string | null
        failReason: string | null
        instance: any | null
        months: number | null
        periodStart: string | null
        periodEnd: string | null
        remark: string | null
        createdAt: string
        completedAt: string | null
        expiredAt: string | null
      }>
      total: number
      page: number
      pageSize: number
    }> => http.get('/admin/orders', { params }),

    detail: (sourceType: 'recharge' | 'instance_billing', sourceId: number): Promise<{ order: any }> =>
      http.get(`/admin/orders/${sourceType}/${sourceId}`),

    recordOperation: (
      sourceType: 'recharge' | 'instance_billing',
      sourceId: number,
      data: {
        status: 'pending_review' | 'confirmed' | 'compensated' | 'closed'
        reason: string
        result?: string
        refundAmount?: number
        createRefundRequest?: boolean
      }
    ): Promise<{
      message: string
      operationCase: any
      adjustmentRequest: any | null
    }> => http.post(`/admin/orders/${sourceType}/${sourceId}/operation`, data)
  },

  mail: {
    // 获取所有邮箱源
    adminGetSources: (): Promise<{
      sources: Array<{
        id: number
        name: string
        code: string
        apiUrl: string
        apiKey: string
        smarterMailUrl: string
        enabled: boolean
        sortOrder: number
        planCount: number
        subscriptionCount: number
        domainCount: number
        createdAt: string
        updatedAt: string
      }>
    }> => http.get('/mail/admin/sources'),

    // 创建邮箱源
    adminCreateSource: (data: {
      name: string
      code: string
      apiUrl: string
      apiKey: string
      smarterMailUrl: string
      enabled?: boolean
      sortOrder?: number
    }): Promise<{ source: any }> => http.post('/mail/admin/sources', data),

    // 更新邮箱源
    adminUpdateSource: (id: number, data: {
      name?: string
      code?: string
      apiUrl?: string
      apiKey?: string
      smarterMailUrl?: string
      enabled?: boolean
      sortOrder?: number
    }): Promise<{ source: any }> => http.put(`/mail/admin/sources/${id}`, data),

    // 删除邮箱源
    adminDeleteSource: (id: number): Promise<{ success: boolean }> =>
      http.delete(`/mail/admin/sources/${id}`),

    // 获取所有方案
    adminGetPlans: (): Promise<{
      plans: Array<{
        id: number
        sourceId: number
        name: string
        description: string | null
        domainLimit: number
        diskLimitGb: number
        billingCycle: 'monthly' | 'yearly'
        price: string
        enabled: boolean
        sortOrder: number
        source: { id: number; name: string; code: string }
        createdAt: string
        updatedAt: string
      }>
    }> => http.get('/mail/admin/plans'),

    // 创建方案
    adminCreatePlan: (data: {
      sourceId: number
      name: string
      description?: string
      domainLimit: number
      diskLimitGb: number
      billingCycle: 'monthly' | 'yearly'
      price: number
      enabled?: boolean
      sortOrder?: number
    }): Promise<{ plan: any }> => http.post('/mail/admin/plans', data),

    // 更新方案
    adminUpdatePlan: (id: number, data: {
      name?: string
      description?: string
      domainLimit?: number
      diskLimitGb?: number
      billingCycle?: 'monthly' | 'yearly'
      price?: number
      enabled?: boolean
      sortOrder?: number
    }): Promise<{ plan: any }> => http.put(`/mail/admin/plans/${id}`, data),

    // 删除方案
    adminDeletePlan: (id: number): Promise<{ success: boolean }> =>
      http.delete(`/mail/admin/plans/${id}`),

    // 获取所有订阅
    adminGetSubscriptions: (params?: {
      sourceId?: number
      status?: string
      search?: string
      page?: number
      pageSize?: number
    }): Promise<{
      subscriptions: Array<any>
      total: number
    }> => http.get('/mail/admin/subscriptions', { params }),

    // 获取所有域名
    adminGetDomains: (params?: {
      sourceId?: number
      status?: string
      search?: string
      page?: number
      pageSize?: number
    }): Promise<{
      domains: Array<any>
      total: number
    }> => http.get('/mail/admin/domains', { params }),

    // 管理员退订
    adminCancelSubscription: (id: number, data: {
      refundType: 'none' | 'full' | 'remaining'
      reason?: string
    }): Promise<{
      success: boolean
      refundAmount: number
      refundType: string
    }> => http.post(`/mail/admin/subscriptions/${id}/cancel`, data)
  }
,
hostOnboarding: {
    checkAddress: (address: string): Promise<import('@/types/host-pool').OnboardingAddressCheck> => http.get('/host-onboarding/address-check', { params: { address } }),
    managementGateways: (): Promise<GatewayManagementList> => http.get('/host-onboarding/management-gateways'),
    gatewayDomain: (id: string): Promise<GatewayDomainStatus> => http.get(`/host-onboarding/management-gateways/${id}/domain`),
    changeGatewayDomain: (id: string, input: { hostname: string; expectedHostname: string; requestId: string; credentials?: { password: string } }): Promise<GatewayDomainStatus> => http.put(`/host-onboarding/management-gateways/${id}/domain`, input),
    restartGatewayCandidate: (id: string): Promise<{ retired: true }> => http.post(`/host-onboarding/management-gateways/${id}/restart-candidate`, {}),
    inspectGateway: (data: GatewayInspectionInput): Promise<GatewayInspectionResult> => http.post('/host-onboarding/management-gateways/inspect', data, { timeout: 65000 }),
    gatewayTask: (id: string): Promise<GatewayManagementTask> => http.get(`/host-onboarding/management-gateways/tasks/${id}`),
    prepareGatewayInstallation: (data: GatewayInstallationInput): Promise<GatewayManagementTask> => http.post('/host-onboarding/management-gateways/installations', data),
    prepareRemoteGateway: (data: RemoteGatewaySetupInput): Promise<{ gatewayId: string; task: GatewayManagementTask }> => http.post('/host-onboarding/management-gateways/remote', data, { timeout: 100000 }),
    confirmGatewayInstallation: (id: string, data: GatewayInstallationConfirmation): Promise<GatewayManagementTask> => http.post(`/host-onboarding/management-gateways/tasks/${id}/confirm`, data),
    cancelGatewayInstallation: (id: string): Promise<GatewayManagementTask> => http.post(`/host-onboarding/management-gateways/tasks/${id}/cancel`, {}),
    retrieveGatewayBootstrap: (id: string, data: GatewayBootstrapAuthorization): Promise<GatewayBootstrapMaterial> => http.post(`/host-onboarding/management-gateways/tasks/${id}/bootstrap`, data),
    syncIpv6: (id: number): Promise<import('@/types/host-pool').HostPublicIpv6Sync> => http.post(`/host-onboarding/inventory/${id}/ipv6/sync`, {}, { timeout: 150000 }),
    getPublicIp: (id: number): Promise<import('@/types/host-pool').HostPublicIpSync> => http.get(`/host-onboarding/inventory/${id}/public-ip`),
    syncPublicIp: (id: number, settings?: import('@/types/host-pool').HostPublicIpSettings): Promise<import('@/types/host-pool').HostPublicIpSync> => http.post(`/host-onboarding/inventory/${id}/public-ip/sync`, { settings }, { timeout: 150000 }),
    inspectRecovery: (id: number): Promise<import('@/types/host-pool').HostRecoveryReport> => http.get(`/host-onboarding/inventory/${id}/recovery`, { timeout: 65000 }),
    checkRecoveryNow: (id: number): Promise<{accepted:true}> => http.post(`/host-onboarding/inventory/${id}/recovery/check`),
    retryCleanup: (id: number): Promise<{ success: true }> => http.post(`/host-onboarding/inventory/${id}/retry-cleanup`),
    recover: (id: number, data: { confirmation: string; acknowledgeCleanup: boolean }): Promise<{ success: boolean }> => http.post(`/host-onboarding/inventory/${id}/recover`, data, { timeout: 65000 }),
    replacementOptions: (id: number, allRegions = false): Promise<{ hosts: Array<{ id: number; name: string; natPublicIp: string | null; countryCode: string | null; regionGroupId: number | null; regionGroupEntry: { name: string } | null }>; backups: Array<{ id: number; remoteFileName: string | null; finishedAt: string | null }>; task: { id: number; status: string; progress: string | null; error: string | null } | null }> => http.get(`/instances/${id}/replacement-options`, { params: { allRegions } }),
    replaceHost: (id: number, data: { targetHostId: number; backupUploadId: number | null; acknowledgeRebuild: boolean; allRegions?: boolean }): Promise<{ taskId: number }> => http.post(`/instances/${id}/replace-host`, data),
    setProtocol: (id: number, protocol: "tcp" | "tcp_udp"): Promise<unknown> => http.patch(`/hosts/${id}/port-protocol`, { protocol }),
    setProtocols: (hostIds: number[], protocol: 'tcp' | 'tcp_udp'): Promise<{ results: Array<{ id: number; success: boolean; code?: string; protocol?: { requested: 'tcp' | 'tcp_udp'; applied: 'tcp' | 'tcp_udp'; status: 'pending' | 'applied' | 'failed' } }> }> =>
      http.patch('/hosts/port-protocol/batch', { hostIds, protocol }, { timeout: 65000 }),
    getSsh: (id: number): Promise<HostSshConnection> => http.get(`/host-onboarding/inventory/${id}/ssh`),
    setSsh: (id: number, data: { host: string; port: number; username: string }): Promise<{ success: boolean }> => http.patch(`/host-onboarding/inventory/${id}/ssh`, data),
    deleteHost: (id: number): Promise<{ success: boolean }> => http.delete(`/host-onboarding/inventory/${id}`),
    groups: (): Promise<{ groups: HostMachineGroup[] }> => http.get('/host-onboarding/groups'),
    createMachineGroup: (name: string): Promise<HostMachineGroup> => http.post('/host-onboarding/groups/machines', { name }),
    renameMachineGroup: (id: number, name: string): Promise<HostMachineGroup> => http.patch(`/host-onboarding/groups/machines/${id}`, { name }),
    deleteMachineGroup: (id: number): Promise<{ success: boolean }> => http.delete(`/host-onboarding/groups/machines/${id}`),
    createRegionGroup: (data: { machineGroupId: number; name: string; countryCode?: string | null }): Promise<HostRegionGroup> => http.post('/host-onboarding/groups/regions', data),
    renameRegionGroup: (id: number, data: { name: string; countryCode?: string | null }): Promise<HostRegionGroup> => http.patch(`/host-onboarding/groups/regions/${id}`, data),
    deleteRegionGroup: (id: number): Promise<{ success: boolean }> => http.delete(`/host-onboarding/groups/regions/${id}`),
    inventory: (params: HostInventoryQuery = {}): Promise<HostInventoryResponse> => http.get('/host-onboarding/inventory', { params }),
    alerts: (params: import('@/types/host-pool').HostAlertQuery = {}): Promise<import('@/types/host-pool').HostAlertResponse> => http.get('/host-onboarding/inventory/alerts', { params }),
    securityHardening: (id: number): Promise<import('@/types/security-hardening').HardeningView & { hostId: number }> => http.get(`/hosts/${id}/security-hardening`),
    retryMaintenanceInstruction: (id: number): Promise<{ hostId: number; queued: boolean }> => http.post(`/hosts/${id}/security-hardening/instruction-retry`, {}),
    updateGroups: (data: UpdateHostGroupsRequest): Promise<{ success: boolean; updated: number }> => http.patch('/host-onboarding/inventory/groups', data),
    // 给已接入的机器补设规格（机型/核心 + 磁盘档），配额按预设自动算
    updateSpec: (data: { hostIds: number[]; resourcePreset: string; customerDiskGiB: number }): Promise<{ success: boolean; updated: number }> =>
      http.patch('/host-onboarding/inventory/spec', data),
    gateway: (): Promise<OnboardingGatewayStatus> => http.get('/host-onboarding/gateway'),
    gatewayEndpoint: (): Promise<GatewayEndpointStatus> => http.get('/host-onboarding/gateway/endpoint'),
    saveGatewayEndpoint: (endpoint: { hostname: string; port?: number; expectedHostname?: string; credentials?: { password: string } }): Promise<GatewayEndpointStatus> => http.put('/host-onboarding/gateway/endpoint', endpoint),
    gatewayDnsHosts: (): Promise<{ hosts: GatewayDnsHost[] }> => http.get('/host-onboarding/gateway/endpoint/hosts'),
    installGatewayDnsHost: (id: string): Promise<{ queued: number }> => http.post(`/host-onboarding/gateway/endpoint/hosts/${id}`, {}),
    synchronizeGatewayDnsHosts: (failedOnly = false): Promise<{ queued: number }> => http.post('/host-onboarding/gateway/endpoint/hosts', { failedOnly }),
    gatewaySetupStatus: (): Promise<{ available: boolean; latest: GatewaySetupProgress | null; gateway: OnboardingGatewayStatus | null }> => http.get('/host-onboarding/gateway/setup'),
    checkControllerGateway: (): Promise<OnboardingGatewayStatus> => http.get('/host-onboarding/gateway/setup/check'),
    configureControllerGateway: (input: { requestId: string }): Promise<GatewaySetupProgress> => http.post('/host-onboarding/gateway/setup', input),
    controllerGatewayTask: (id: string): Promise<GatewaySetupProgress> => http.get(`/host-onboarding/gateway/setup/${id}`),
    confirmControllerGateway: (id: string, planHash: string, hostname?: string): Promise<GatewaySetupProgress> => http.post(`/host-onboarding/gateway/setup/${id}/confirm`, { planHash, hostname }),
    list: (params: { page?: number; search?: string } = {}): Promise<OnboardingListResponse> => http.get('/host-onboarding', { params }),
    create: (data: CreateOnboardingRequest): Promise<{ id: string }> => http.post('/host-onboarding', data),
    retry: (id: string, credentials: OnboardingCredentials): Promise<{ success: boolean }> => http.post(`/host-onboarding/nodes/${id}/retry`, credentials),
    cancel: (id: string): Promise<{ success: boolean }> => http.post(`/host-onboarding/nodes/${id}/cancel`),
    deleteTask: (id: string): Promise<{ success: boolean }> => http.delete(`/host-onboarding/nodes/${id}`)
  },

hostPools: {
    catalog: (): Promise<{ regions: import('@/utils/poolCatalog').PoolCatalogRegion[] }> => http.get('/host-pools/public/catalog'),
    createForUser: (data: { requestId: string; username: string; name: string; poolPriceId: number; image: string;
      expectedTotal: number; billing: 'free' | 'paid'; chargeFirstMonth: boolean }): Promise<{ instances: Array<{ id: number; status: string; refundPending: boolean }> }> =>
      http.post('/instances/admin/pool-create', data, { timeout: TIMEOUT.BATCH }),
    // 池子定价表。resourcePreset 用 string 而不是 ResourcePreset：服务端有 enum 校验，
    // 这里不引入额外的类型导入依赖。
    prices: (params: { machineGroupId?: number; resourcePreset?: string } = {}): Promise<{ prices: HostPoolPrice[] }> =>
      http.get('/host-pools/prices', { params }),
    savePrices: (items: HostPoolPriceInput[], removeIds: number[] = []): Promise<{ saved: number; ids: number[] }> =>
      http.post('/host-pools/prices/batch', { items, removeIds }),
    deletePrice: (id: number): Promise<{ success: boolean }> => http.delete(`/host-pools/prices/${id}`),
    inventory: (): Promise<{
      pools: HostPoolInventoryRow[]
      unspecified: Array<{ id: number; name: string; architecture: string; machineGroupId: number | null; regionGroupId: number | null; machineGroup: string | null; regionGroup: string | null }>
    }> => http.get('/host-pools/inventory')
  },
}

export default api

// 导出各模块方便单独使用
export const authApi = api.auth
export const usersApi = api.users
export const instancesApi = api.instances
