export interface OnboardingCredentials {
  password?: string
  privateKey?: string
}
export type ResourcePreset = 'E2' | 'ARM1C' | 'ARM2C' | 'ARM3C' | 'ARM4C'
export interface OnboardingResourceInput {
  resourcePreset?: ResourcePreset | null
  customerDiskGiB?: number
  machineGroupId?: number | null
  regionGroupId?: number | null
}
export interface ResolvedHostResources {
  version: 1
  detectedAt: string
  probe: { architecture: 'x86_64' | 'aarch64'; cpuCount: number; memoryMiB: number; diskTotalBytes: string; diskAvailableBytes: string; diskSwapMiB: number }
  resourcePreset: ResourcePreset | null
  cpuAllowanceMax: number
  memoryMax: number
  customerDiskGiB: number | null
  storageSize: number
  memoryReserveMiB: number
  diskReserveGiB: number
}
export interface OnboardingInputNode extends OnboardingCredentials, OnboardingResourceInput {
  name: string
  publicIp: string
  sshPort?: number
  sshFingerprint?: string
  machineGroup?: string
  regionGroup?: string
  countryCode?: string
}
export interface OnboardingDefaults extends OnboardingResourceInput {
  countryCode: string
  portProtocol?: 'tcp' | 'tcp_udp'
  machineGroup?: string
  regionGroup?: string
  storageSize?: number
  cpuAllowanceMax?: number
  memoryMax?: number
}
export interface CreateOnboardingRequest {
  requestId: string
  name: string
  accountLabel: string
  defaults: OnboardingDefaults
  credentials: OnboardingCredentials
  nodes: OnboardingTargetInput[]
}
export type OnboardingTargetInput = Omit<OnboardingInputNode, 'publicIp'> & (
  { publicIp: string; address?: never } | { address: string; publicIp?: never }
)
export type OnboardingStatus = 'queued' | 'running' | 'succeeded' | 'failed' | 'cancelled'
export interface OnboardingNode {
  id: string
  name: string
  publicIp: string
  currentPublicIp?: string | null
  machineGroup: string | null
  regionGroup: string | null
  countryCode: string | null
  sshPort: number
  sshFingerprint: string | null
  managementIp: string | null
  machineGroupId: number | null
  regionGroupId: number | null
  resourcePreset: ResourcePreset | null
  customerDiskGiB: number | null
  resolvedResources: ResolvedHostResources | null
  hostId: number | null
  status: OnboardingStatus
  step: string
  errorCode: string | null
  attempt: number
  createdAt: string
  updatedAt: string
  completedAt: string | null
  host: { status: string; isInstalled: boolean; architecture: string; agent: { lastSeenAt: string | null } | null;
    securityHardening?: import('./security-hardening').HardeningView } | null
}
export interface OnboardingBatch {
  id: string
  name: string
  accountLabel: string
  defaults: OnboardingDefaults
  createdAt: string
  nodes: OnboardingNode[]
}
export interface OnboardingListResponse {
  batches: OnboardingBatch[]
  total: number
  page: number
  pageSize: number
  gatewaySshHost: string | null
  retirementTotal?: number
  retirements?: Array<{ id: string; name: string; publicIp: string; status: 'pending' | 'blocked' | 'done'; attempts: number; nextAttemptAt: string; error: string | null }>
}
export interface OnboardingGatewayStatus {
  setupAllowed?: boolean
  setupBlockedCode?: string | null
  local?: boolean
  target?: string
  ready: boolean
  code?: string
  gateway?: { controlIp: string; network: string; sshHost: string }
}
export interface OnboardingAddressCheck {
  publicIp: string
  conflict: { code: string; publicIp: string; host?: { id: number; name: string; status: string; isInstalled: boolean }; node?: { id: string; batchId: string; status: string } } | null
}

export interface ManagedHost {
  securityHardening?: import('./security-hardening').HardeningView
  managementRepair?: { status: 'retry' | 'waiting-heartbeat' | 'done' | 'blocked'; attempts: number; checkedAt: string | null; nextAttemptAt: string | null; error: string | null } | null
  publicIpSync?: HostPublicIpSync
  publicIpv6Sync?: HostPublicIpv6Sync
  poolFaulted?: boolean
  portProtocol?: { requested: "tcp" | "tcp_udp"; applied: "tcp" | "tcp_udp"; status: "pending" | "applied" | "failed" }
  id: number
  name: string
  accountLabel: string | null
  publicIp: string | null
  managementAddress: string
  countryCode: string
  machineGroup: string | null
  regionGroup: string | null
  architecture: string
  status: string
  isInstalled: boolean
  instanceCount: number
  agentLastSeenAt: string | null
  machineGroupId: number | null
  regionGroupId: number | null
  resourcePreset: ResourcePreset | null
  customerDiskGiB: number | null
  cpuAllowanceMax: number
  memoryMax: number
  storageSize: number
  resourceSnapshot: ResolvedHostResources | null
  singleTenant: boolean
  stock: 'available' | 'assigned' | 'unavailable'
  /** 不可售原因（可售时为 null）：assigned/no-spec/not-single-tenant/not-ready/no-price */
  sellReason?: string | null
  instances: Array<{ id: number; name: string; status: string; cpu: number; memory: number; disk: number; user: { id: number; username: string } }>
}
export interface HostPublicIpv6Sync {
  supported?: boolean
  addresses: string[]
  primary: string | null
  status: 'idle' | 'synced' | 'pending' | 'failed'
  checkedAt: string | null
  changedAt: string | null
  error: string | null
}
export interface HostRecoveryReport {
  automaticSourceRecovery?: { status: 'pending' | 'retry' | 'done'; nextAttemptAt?: string; error?: string }
  automaticCleanup?: { status: 'pending' | 'retry' | 'blocked' | 'done'; kind?: string; attempts: number; nextAttemptAt?: string; error?: string }
  mode?: 'empty' | 'preserve'
  hostId: number
  quarantined: boolean
  checkedAt: string
  blockers: string[]
  instances: Array<{ name: string; status: string; removable: boolean }>
  forwardCount: number
  needsCleanup: boolean
  canRecover: boolean
  confirmation: string
}
export interface HostStockCounts { total: number; available: number; assigned: number; unavailable: number }
export interface HostRegionGroup { id: number; machineGroupId: number; name: string; countryCode: string | null; counts?: HostStockCounts }
export interface HostMachineGroup { id: number; name: string; regions: HostRegionGroup[]; counts?: HostStockCounts }
export interface HostInventoryResponse {
  hosts: ManagedHost[]
  total: number
  page: number
  pageSize: number
  machineGroups: string[]
  regionGroups: string[]
  groups: HostMachineGroup[]
  summary: HostStockCounts
  ungrouped: HostStockCounts
  /** 真正可售台数（与客户公开目录同一套判据） */
  sellable: number
}
export interface HostInventoryQuery {
  page?: number
  search?: string
  machineGroup?: string
  regionGroup?: string
  machineGroupId?: number
  regionGroupId?: number
  stock?: ManagedHost['stock']
}
export type HostAlertFilter = 'open' | 'history' | 'delivery'
export interface HostAlertQuery { page?: number; filter?: HostAlertFilter; search?: string }
export interface HostAlertSummary {
  scanStatus: 'pending' | 'ok' | 'failed'
  lastScanAt: string | null
  scanError: string | null
  unresolved: number
  recovering: number
  affectedInstances: number | null
  deliveryFailures: number
  oldestDetectedAt: string | null
}
export interface HostAlertIncident {
  id: number
  hostId: number
  hostName: string
  hostPresent: boolean
  ownerLabel: string
  regionGroup: string | null
  status: 'offline' | 'recovering' | 'recovered' | 'unmonitored' | 'removed'
  detectedAt: string
  lastHeartbeatAt: string | null
  recoveryCandidateAt: string | null
  endedAt: string | null
  endReason: string | null
  instanceCount: number | null
}
export interface HostAlertDelivery {
  targetKey: string
  channelId: number
  channelName: string
  active: boolean
  pending: boolean
  noticeAttempts: number
  noticeNextAttemptAt: string | null
  lastError: string | null
  boardAttempts: number
  boardNextAttemptAt: string | null
  boardError: string | null
  lastSentAt: string | null
}
export interface HostAlertResponse {
  summary: HostAlertSummary
  incidents: HostAlertIncident[]
  deliveries: HostAlertDelivery[]
  total: number
  page: number
  pageSize: 20
}
export interface UpdateHostGroupsRequest {
  hostIds: number[]
  machineGroup?: string | null
  regionGroup?: string | null
  machineGroupId?: number | null
  regionGroupId?: number | null
}

// ==================== 一机一卖：池子定价 ====================
// 池子 = 机型分组 + 核心数 + 地区 + 磁盘档；一行 = 一个可售商品，没有行 = 不卖。
// 价格单位是「分」，与后端 PackagePlan.price 一致。
export interface HostPoolPrice {
  id: number
  machineGroupId: number
  resourcePreset: ResourcePreset
  regionGroupId: number
  diskGiB: number
  name: string | null
  monthlyPrice: number
  setupFee: number
  active: boolean
  sortOrder: number
  regionGroup?: { id: number; name: string; countryCode: string | null }
  machineGroup?: { id: number; name: string }
}
export interface HostPoolPriceInput {
  machineGroupId: number
  resourcePreset: ResourcePreset
  regionGroupId: number
  diskGiB: number
  name?: string | null
  monthlyPrice: number
  setupFee: number
  active?: boolean
  sortOrder?: number
}
export interface HostPoolInventoryRow {
  machineGroupId: number
  resourcePreset: string | null
  regionGroupId: number | null
  diskGiB: number | null
  total: number
  idle: number
}
/** 没设规格的单租户机器：不属于任何池子，定价页要亮出来并就地补规格 */
export interface HostPoolUnspecifiedHost {
  id: number
  name: string
  architecture: string
  machineGroupId: number | null
  regionGroupId: number | null
  machineGroup: string | null
  regionGroup: string | null
}
export interface UpdateHostSpecRequest {
  hostIds: number[]
  resourcePreset: ResourcePreset
  customerDiskGiB: number
}


export interface HostSshConnection {
  host: string | null
  port: number | null
  username: string | null
  command: string | null
  gatewayCommand: string | null
  viaGateway: boolean
}

export interface PoolCheckoutResult {
  batchId: string
  total: number
  instances: Array<{ id: number; name: string; incusId: string; host: string | null; status: string; refunded: boolean; refundPending: boolean; refundedToBalance?: boolean; publicIpUpdating?: boolean; sshPort: number | null; rootPassword: string | null; publicIpv6Addresses?: string[]; publicIpv6Status?: string }>
}

export interface HostPublicIpSettings {
  mode: 'auto' | 'manual'
  publicIp: string | null
  bindIp: string | null
  sshPort: number
}
export interface HostPublicIpSync {
  hostId: number
  supported: boolean
  currentIp: string | null
  confirmedIp: string | null
  currentBindIp: string | null
  blocked: boolean
  settings: HostPublicIpSettings
  status: 'idle' | 'synced' | 'pending' | 'failed'
  candidateIp: string | null
  candidateBindIp: string | null
  bindAddresses: string[]
  checkedAt: string | null
  changedAt: string | null
  previousIp: string | null
  observedIp: string | null
  managementCheckedAt: string | null
  verifiedAt: string | null
  nextCheckAt: string | null
  error: string | null
}
