import { probeGatewayHost } from './onboarding-ssh.js'
import { HOST_KERNEL_CHANNEL_UPGRADE_REQUIRED } from '../lib/host-kernel-maintenance-plan.js'

type Target = { onboardingNode: { id: string; sshPort: number; sshFingerprint: string | null; nodePublicKey: string | null } | null }

/** Admission before any new reboot intent; no stock/identity/customer writes. */
export async function verifyHostManagementNetwork(host: Target): Promise<void> {
  const node = host.onboardingNode
  if (!node?.sshFingerprint || !node.nodePublicKey) throw Error(HOST_KERNEL_CHANNEL_UPGRADE_REQUIRED)
  await probeGatewayHost(node.id, { sshPort: node.sshPort, sshFingerprint: node.sshFingerprint, nodePublicKey: node.nodePublicKey, networkContinuity: true })
}
