export type HardeningCheckView = { status: string; reason: string | null }
/** Read-only machine-pool snapshots; never infer these from hardening timestamps. */
export type HardeningHeartbeatContext = { lastSeenAt: string | null; status: string; observedAt: string }
export type HardeningReadinessContext = { stock: 'available' | 'assigned' | 'unavailable'; observedAt: string }
export type HardeningHeartbeatRound = { startedAt:string; channel:string; attempts:number; totalMs:number; failureStage?:string; failureCode?:string;
  attemptDetails:Array<{attempt:number;channel:string;startedAt:string;statusCode:number;connectionReused:boolean;requestId?:string;failureStage?:string;failureCode?:string;
    timings:{dnsMs:number;tcpMs:number;tlsMs:number;firstByteMs:number;readMs:number;totalMs:number}}>; retryAfterMs?:number;retryAt?:string }
export type HardeningHeartbeatDiagnostics = { version:1;consecutiveFailures:number;last:HardeningHeartbeatRound;lastFailure?:HardeningHeartbeatRound;lastSuccessAt?:string;
  lastServer?:{version:1;requestId:string;timings:Record<string,number>} }
export type HardeningInstructionQueue = { status:string;observedAt:string;attempts:number|null;requestedAt:string|null;startedAt:string|null;
  nextAttemptAt:string|null;reason:string|null;history:Array<{kind:'blocked'|'retry'|'resumed';at:string;attempts:number|null;reason:string}> }
export type HardeningView = {
  heartbeat?: HardeningHeartbeatContext
  readiness?: HardeningReadinessContext
  heartbeatDiagnostics?: HardeningHeartbeatDiagnostics|null
  instructionQueue?: HardeningInstructionQueue|null
  revision: string | null; status: string; fresh: boolean; phase: string | null; checkedAt: string | null; nextCheckAt: string | null
  attempts: number; updateAttempts: number
  host: { preflight: HardeningCheckView; apparmor: HardeningCheckView; ssh: HardeningCheckView } | null
  instances: Array<{ instanceId: number; isolation: HardeningCheckView; ssh: HardeningCheckView }>
  environment: { architecture: string | null; pageSize: number | null; memoryAvailableKiB: number | null; memoryPressure: number | null;
    rootAvailableBytes: number | null; rootAvailableInodes: number | null; rootReadonly: boolean | null; packageBusy: boolean | null;
    apparmorKernelSupport: boolean | null; apparmorBootDisabled: boolean | null; apparmorActive: boolean | null; bootloader: string } | null
  diagnostic: { phase: string; reason: string; action: string; instanceId: number | null;
    source?: 'maintenance' | 'kernel' | 'compatibility' | 'inspection'; kind?: 'waiting' | 'failure'; nextActionKey?: string } | null
  maintenanceBlocked?: boolean
  maintenance?: {phase:string;startedAt:string|null;deadline:string|null;rebootIssued:boolean;reason:string|null;history?:Array<{phase:string;at:string;reason:string|null}>;
    finalization?:{status:'pending'|'released';checkedAt:string|null}}|null
  kernel?: {status:string;reason:string|null;checkedAt:string|null;nextCheckAt:string|null;runningRelease:string|null;candidateRelease:string|null}|null
  compatibility?: {phase:string;reason:string|null}|null
}
