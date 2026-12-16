package main

import (
	"context"
	"flag"
	"log"
	"os"
	"os/signal"
	"sync/atomic"
	"syscall"
	"time"

	"incudal-agent/internal/abuse"
	"incudal-agent/internal/config"
	"incudal-agent/internal/dedicatedipv6"
	"incudal-agent/internal/guestguard"
	"incudal-agent/internal/ingress"
	"incudal-agent/internal/memorybudget"
	"incudal-agent/internal/panel"
	"incudal-agent/internal/performance"
	"incudal-agent/internal/provisioning"
	"incudal-agent/internal/report"
	"incudal-agent/internal/upgrade"
)

var version = "dev"
var lastPortProtocolStatus *ingress.Status
var abusePolicy = abuse.New()
var guestProtection = guestguard.New()
var tcpPerformance = performance.New()
var provisioningTools = provisioning.New()

func main() {
	if handled, err := provisioning.ResourceMountHelper(); handled {
		if err != nil {
			log.Fatal(err)
		}
		return
	}
	memorybudget.Configure()
	configPath := flag.String("config", "/etc/incudal-agent/config.yaml", "agent config file")
	once := flag.Bool("once", false, "send one heartbeat and exit")
	restoreIngress := flag.Bool("restore-port-protocol", false, "restore saved ingress policy")
	restoreGuest := flag.Bool("restore-guest-guard", false, "restore saved customer network protection")
	syncGuest := flag.Bool("sync-guest-guard", false, "reconcile customer network protection")
	restoreAbuse := flag.Bool("restore-abuse-policy", false, "restore saved customer abuse policy")
	syncIPv6 := flag.Bool("sync-dedicated-ipv6", false, "reconcile managed dedicated IPv6 networking")
	flag.Parse()
	if *restoreGuest {
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		if err := guestProtection.RestoreAtBoot(ctx); err != nil {
			log.Fatal(err)
		}
		return
	}
	if *restoreAbuse {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		if err := abusePolicy.Restore(ctx); err != nil {
			log.Fatal(err)
		}
		return
	}
	if *syncIPv6 {
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		if err := dedicatedipv6.Reconcile(ctx); err != nil {
			log.Fatal(err)
		}
		return
	}
	if *restoreIngress {
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		if err := ingress.Restore(ctx); err != nil {
			log.Fatal(err)
		}
		if err := dedicatedipv6.Restore(ctx); err != nil {
			log.Fatal(err)
		}
		return
	}

	cfg, err := config.Load(*configPath)
	if err != nil {
		log.Fatalf("load config: %v", err)
	}
	if cfg.HeartbeatFallbackURL == "" {
		if _, err := os.Lstat(config.HeartbeatFallbackState); err == nil {
			if prepared, err := config.LoadPreparedHeartbeatFallback(cfg); err == nil {
				cfg = prepared
			} else {
				log.Printf("HEARTBEAT_FALLBACK_TRUST_UNCONFIRMED")
			}
		}
	}
	if previous, err := panel.LoadHeartbeatDiagnostics(); err == nil {
		lastHeartbeatDiagnostics = previous
	}
	// Enrolled hosts need fresh security receipts even when an older config
	// requested sparse monitoring. Report the interval actually used.
	if _, enrolled := os.Stat("/etc/incudal-onboarding-id"); enrolled == nil && cfg.HeartbeatInterval > time.Minute {
		cfg.HeartbeatInterval = time.Minute
		cfg.HeartbeatIntervalSeconds = 60
	}
	if *syncGuest {
		ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
		defer cancel()
		if err := guestProtection.Sync(ctx, cfg.PanelURL); err != nil {
			log.Fatal(err)
		}
		return
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := guestProtection.Restore(ctx); err != nil {
		log.Printf("restore customer network protection failed")
	}
	// Upgrade applies protection to existing managed hosts without restarting
	// Incus/guests, and reconciliation continues during control-plane outages.
	go reconcileGuestProtection(ctx, cfg.PanelURL)
	// Pool scope arrives on heartbeat for legacy hosts without a marker.
	go tcpPerformance.Run(ctx)
	go provisioningTools.Run(ctx)

	if err := ingress.Restore(ctx); err != nil {
		log.Printf("restore ingress: %v", err)
	}
	if err := dedicatedipv6.Restore(ctx); err != nil {
		log.Printf("restore dedicated IPv6: %v", err)
	}
	if err := abusePolicy.Restore(ctx); err != nil {
		log.Printf("restore abuse policy: %v", err)
	}
	// IPv6 recovery must work even while the panel or heartbeat is unavailable.
	go reconcileIPv6(ctx)
	go reconcileAbuse(ctx)
	client := panel.New(cfg)
	if *once {
		if _, err := sendHeartbeat(ctx, client, cfg.HeartbeatIntervalSeconds); err != nil {
			log.Fatalf("heartbeat: %v", err)
		}
		return
	}

	go client.WatchPublicAddresses(ctx)

	log.Printf("incudal-agent started: panel=%s interval=%s", cfg.PanelURL, cfg.HeartbeatInterval)
	upgradeRunner := upgrade.DefaultRunner(cfg)
	upgradeRunner.ConfigPath = *configPath
	var upgradeInProgress atomic.Bool
	heartbeatLogState := newHeartbeatLogState()
	if result, err := sendHeartbeat(ctx, client, cfg.HeartbeatIntervalSeconds); err != nil {
		heartbeatLogState.logFailure(err)
	} else {
		heartbeatLogState.logSuccess(result)
		recordUpgradeHealth(upgradeRunner, cfg, result)
		scheduleAgentUpgrade(ctx, upgradeRunner, result, &upgradeInProgress)
	}

	ticker := time.NewTicker(cfg.HeartbeatInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			log.Printf("incudal-agent stopped")
			return
		case <-ticker.C:
			if result, err := sendHeartbeat(ctx, client, cfg.HeartbeatIntervalSeconds); err != nil {
				heartbeatLogState.logFailure(err)
			} else {
				heartbeatLogState.logSuccess(result)
				recordUpgradeHealth(upgradeRunner, cfg, result)
				scheduleAgentUpgrade(ctx, upgradeRunner, result, &upgradeInProgress)
			}
		}
	}
}

func reconcileGuestProtection(ctx context.Context, panelURL string) {
	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()
	for {
		bootCtx, bootCancel := context.WithTimeout(ctx, 60*time.Second)
		err := guestProtection.RecoverBoot(bootCtx)
		bootCancel()
		applyCtx, cancel := context.WithTimeout(ctx, 25*time.Second)
		if err == nil {
			err = guestProtection.Sync(applyCtx, panelURL)
		}
		cancel()
		if err != nil && ctx.Err() == nil {
			log.Printf("customer network protection pending")
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

func reconcileIPv6(ctx context.Context) {
	ticker := time.NewTicker(15 * time.Second)
	defer ticker.Stop()
	for {
		applyCtx, cancel := context.WithTimeout(ctx, 12*time.Second)
		err := dedicatedipv6.Reconcile(applyCtx)
		cancel()
		if err != nil && ctx.Err() == nil {
			log.Printf("dedicated IPv6 reconciliation: %v", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

func reconcileAbuse(ctx context.Context) {
	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			abusePolicy.Sync(ctx, nil)
		}
	}
}

var lastHeartbeatDiagnostics *panel.HeartbeatDiagnosticsSnapshot

func sendHeartbeat(ctx context.Context, client *panel.Client, heartbeatIntervalSeconds int) (panel.HeartbeatResult, error) {
	payload := report.HeartbeatPayload(ctx, version, heartbeatIntervalSeconds)
	payload["guestProtectionStatus"] = guestProtection.Status()
	payload["runtime"].(map[string]any)["bbr"] = tcpPerformance.Status()
	payload["runtime"].(map[string]any)["agentUpgradeSupervisor"] = upgrade.InstalledSupervisorCapability()
	payload["hostProvisioningStatus"] = provisioningTools.Status()
	if lastHeartbeatDiagnostics != nil {
		payload["heartbeatDiagnostics"] = lastHeartbeatDiagnostics
	}
	if status := abusePolicy.Sync(ctx, nil); status != nil {
		payload["abusePolicyStatus"] = *status
	}
	if lastPortProtocolStatus != nil {
		payload["portProtocolStatus"] = *lastPortProtocolStatus
	}
	result, err := client.Heartbeat(ctx, payload)
	if snapshot, advanceErr := panel.AdvanceHeartbeatDiagnostics(lastHeartbeatDiagnostics, result); advanceErr == nil {
		lastHeartbeatDiagnostics = snapshot
		if panel.SaveHeartbeatDiagnostics(snapshot) != nil {
			log.Printf("HEARTBEAT_DIAGNOSTICS_UNAVAILABLE")
		}
	}
	if result.Diagnostics.FailureStage == panel.HeartbeatStageTLS || result.Diagnostics.FailureStage == panel.HeartbeatStageAuthentication || result.Diagnostics.FailureStage == panel.HeartbeatStageResponseMAC || result.Diagnostics.FailureStage == panel.HeartbeatStageResponseDecode {
		provisioningTools.InvalidateMaintenancePermits()
	}
	if err != nil {
		return result, err
	}
	if result.HeartbeatFallback != nil {
		if client.AdoptHeartbeatFallback(result) != nil || config.SavePreparedHeartbeatFallback(result.HeartbeatFallback, result.HeartbeatFallback.AgentID) != nil {
			log.Printf("HEARTBEAT_FALLBACK_TRUST_UNCONFIRMED")
		}
	}
	if result.PoolHostBBR != nil {
		provisioningTools.SetMaintenanceCoordination(result.MaintenanceCoordination != nil && result.MaintenanceCoordination.Version == 2)
		provisioningTools.SetCompatBaselineSupport(result.Authenticated && result.MaintenanceCoordination != nil &&
			result.MaintenanceCoordination.IncusCompatBaselineVersion == 1)
		tcpPerformance.SetPoolHost(*result.PoolHostBBR)
		provisioningTools.SetPoolHost(*result.PoolHostBBR)
		provisioningTools.SetGuests(result.ResourceGuests)
		status, _ := payload["hostProvisioningStatus"].(provisioning.Status)
		provisioningTools.SetCompatPermit(provisioning.BindHeartbeatCompatPermit(result.IncusCompat, status.CompatHash, result.Authenticated))
		provisioningTools.SetLegacyWorldPermit(result.LegacyWorld)
	}
	abusePolicy.Sync(ctx, result.AbusePolicy)
	if result.PortProtocol != nil {
		applyCtx, cancel := context.WithTimeout(ctx, 20*time.Second)
		status := ingress.Apply(applyCtx, *result.PortProtocol)
		cancel()
		lastPortProtocolStatus = &status
		if !status.Applied {
			log.Printf("apply ingress: %s", status.Error)
		}
	}
	return result, nil
}

type heartbeatLogState struct {
	successCount   int64
	failureCount   int64
	lastSuccessLog time.Time
	lastFailureLog time.Time
}

func newHeartbeatLogState() *heartbeatLogState {
	return &heartbeatLogState{}
}

func (state *heartbeatLogState) logSuccess(result panel.HeartbeatResult) {
	state.successCount++
	upgradeAvailable := result.Upgrade != nil && result.Upgrade.Available
	now := time.Now()
	if state.successCount == 1 || upgradeAvailable || now.Sub(state.lastSuccessLog) >= 10*time.Minute {
		log.Printf("heartbeat ok: status=%d latencyMs=%d upgrade=%t count=%d", result.StatusCode, result.LatencyMs, upgradeAvailable, state.successCount)
		state.lastSuccessLog = now
	}
}

func (state *heartbeatLogState) logFailure(err error) {
	state.failureCount++
	now := time.Now()
	if state.failureCount == 1 || now.Sub(state.lastFailureLog) >= time.Minute {
		log.Printf("heartbeat failed: %v count=%d", err, state.failureCount)
		state.lastFailureLog = now
	}
}

func recordUpgradeHealth(runner *upgrade.Runner, cfg config.Config, result panel.HeartbeatResult) {
	if err := runner.RecordHealthy(cfg, version, result); err != nil {
		log.Printf("agent upgrade health receipt pending")
	}
}

func scheduleAgentUpgrade(ctx context.Context, runner *upgrade.Runner, result panel.HeartbeatResult, upgradeInProgress *atomic.Bool) {
	if result.Upgrade == nil || !result.Upgrade.Available || !upgrade.ShouldUpgrade(version, result.Upgrade.Version) {
		return
	}
	if !upgradeInProgress.CompareAndSwap(false, true) {
		log.Printf("agent upgrade already scheduled: version=%s", result.Upgrade.Version)
		return
	}

	instruction := *result.Upgrade
	log.Printf("agent upgrade scheduled: version=%s", instruction.Version)
	go func() {
		defer upgradeInProgress.Store(false)

		if delay := upgrade.RandomJitter(5 * time.Minute); delay > 0 {
			timer := time.NewTimer(delay)
			select {
			case <-ctx.Done():
				timer.Stop()
				return
			case <-timer.C:
			}
		}

		upgradeCtx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
		defer cancel()
		if err := runner.Apply(upgradeCtx, instruction, version); err != nil {
			log.Printf("agent upgrade failed: version=%s error=%v", instruction.Version, err)
			return
		}
		log.Printf("agent upgrade supervision accepted: version=%s (activation pending)", instruction.Version)
	}()
}
