import { hostLiveStatus } from './host-live-status.js'
import { publicIpFailureCode } from './host-public-ip.js'

/** A failed management read does not prove that the customer guest has failed.
 * Keep its last confirmed state while a recent authenticated heartbeat is live.
 * Offline/disabled agents and identity/unknown failures remain visible faults. */
export function instanceMetricsFault(host: { status: string; agent: Parameters<typeof hostLiveStatus>[1] } | null, error: unknown): boolean {
  return !host || !host.agent || hostLiveStatus(host.status, host.agent) !== 'online' || publicIpFailureCode(error) !== 'IP_MANAGEMENT_OFFLINE'
}
