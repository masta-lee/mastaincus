import { OnboardingError } from './host-onboarding.js'
import { hardeningContention } from './security-hardening.js'

/** Only operations with original identity/remote journal replay guards may
 * resume automatically. Unknown installer errors must not rerun an installer. */
export const ONBOARDING_RETRY_CODES = [
  'SSH_CONNECT_FAILED', 'SSH_DISCONNECTED', 'SSH_COMMAND_TIMEOUT', 'ONBOARDING_DATABASE_BUSY',
  'HOST_DEPENDENCIES_PENDING', 'HOST_SSH_ADMISSION_PENDING', 'HOST_PROVISIONING_TOOLS_PENDING', 'HOST_TIME_SYNC_PENDING', 'HOST_BBR_PENDING', 'HOST_SWAP_PENDING',
  'INSTALL_DOWNLOAD_FAILED', 'INSTALL_DEPENDENCIES_PENDING', 'INSTALL_BUSY', 'GATEWAY_RECOVERY_BUSY', 'MANAGEMENT_UNREACHABLE', 'AGENT_NOT_READY', 'POOL_DISK_ISOLATION_PENDING'
] as const
export function onboardingRetryDelay(attempt: number): number {
  return Math.min(300000, 15000 * 2 ** Math.min(Math.max(attempt - 1, 0), 5))
}
export function canAutomaticallyResumeOnboarding(node: {
  errorCode?: string | null; credentialsEncrypted: string | null; credentialsExpireAt: Date;
  deletedAt: Date | null; status: string
}, code: string): boolean {
  return !node.deletedAt && node.status === 'running' && Boolean(node.credentialsEncrypted) &&
    node.credentialsExpireAt > new Date() && (ONBOARDING_RETRY_CODES as readonly string[]).includes(code)
}

/** Normalize only safe, public codes. Unknown hardening failures resume with
 * a fresh read-only inspection; detached installers retain their own journal. */
export function onboardingFailureCode(error: unknown, step: string): string {
  if (hardeningContention(error)) return step === 'hardening' ? 'HARDENING_BUSY' : 'ONBOARDING_DATABASE_BUSY'
  if (error instanceof Error && /^POOL_DISK_/.test(error.message)) return 'POOL_DISK_ISOLATION_PENDING'
  if (error instanceof OnboardingError) {
    if (error.code === 'GATEWAY_DNS_HOST_IDENTITY_UNCONFIRMED') return step === 'hardening' ? 'HARDENING_SSH_IDENTITY_PENDING' : 'MANAGEMENT_UNREACHABLE'
    if (['GATEWAY_DNS_HOST_UNREACHABLE', 'GATEWAY_RECOVERY_HOST_UNREACHABLE'].includes(error.code)) return step === 'hardening' ? 'HARDENING_OFFLINE' : 'MANAGEMENT_UNREACHABLE'
    if (step === 'hardening' && error.code === 'GATEWAY_RECOVERY_BUSY') return 'HARDENING_REMOTE_BUSY'
    if (step === 'hardening' && error.code === 'GATEWAY_DNS_HOST_IDENTITY_CHANGED') return 'HARDENING_IDENTITY_CHANGED'
    return error.code
  }
  if (error instanceof Error && /^(?:HARDENING_[A-Z_]+|WORKER_INTERRUPTED)$/.test(error.message)) return error.message
  return step === 'hardening' ? 'HARDENING_CHECK_FAILED' : 'ONBOARDING_STEP_FAILED'
}
