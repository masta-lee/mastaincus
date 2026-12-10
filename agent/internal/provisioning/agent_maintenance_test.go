package provisioning

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"
)

func agentReceiptFixture(t *testing.T, phase string) agentMaintenanceReceipt {
	t.Helper()
	plan, _ := json.Marshal(map[string]any{"observationHash": strings.Repeat("a", 64), "pending": []string{"clock"}})
	r := agentMaintenanceReceipt{Version: 2, Kind: "services", RequestID: maintenanceTestRequest, IdentityHash: strings.Repeat("c", 64), BootID: maintenanceTestBoot,
		NodeID: maintenanceTestNode, Architecture: "amd64", Phase: phase, Plan: plan}
	r.PrepareHash = agentMaintenanceHash(r)
	return r
}

func TestAgentWriterProductionConstructorForToolsAndPackages(t *testing.T) {
	hash := strings.Repeat("a", 64)
	tools := map[string]any{"operation": "provisioning-tools", "baselineHash": hash, "targets": []string{"apparmor-utils", "tar", "lxcfs"},
		"cacheId": ".tool-packages-123", "cacheHash": hash, "expectedHash": hash}
	packages := agentPackagePlan{Before: map[string]string{"python3": "3.14.11-r0", "gdbm": "1.26-r0"},
		Expected:    map[string]string{"python3": "3.14.11-r0", "gdbm": "1.26-r0", "python3-ndbm": "3.14.11-r0"},
		Constraints: []agentPackageConstraint{{"/etc/alpine-release", hash, 0644}, {"/etc/apk/repositories", hash, 0644}, {"/etc/apk/world", hash, 0644}},
		CacheID:     ".security-packages-123", CacheFiles: map[string]string{"repositories": hash, "APKINDEX.a123.tar.gz": hash, "python3-ndbm-3.14.11-r0.abcdef.apk": hash}, Targets: []string{"openssl"}}
	for kind, plan := range map[string]any{"tools": tools, "packages": packages} {
		for _, architecture := range []string{"amd64", "arm64"} {
			receipt, err := buildAgentMaintenanceReceipt(kind, maintenanceTestRequest, hash, maintenanceTestNode, maintenanceTestBoot, architecture, plan)
			if err != nil {
				t.Fatal("production writer constructor rejected a complete plan", kind, architecture, err)
			}
			data, _ := json.Marshal(receipt)
			if _, err := parseAgentMaintenanceReceipt(data); err != nil {
				t.Fatal(err)
			}
		}
	}
}

func TestAgentWriterSelectsOneOriginalSignedCacheArchive(t *testing.T) {
	hash := strings.Repeat("a", 64)
	plain, cached := "python3-ndbm-3.14.11-r0.apk", "python3-ndbm-3.14.11-r0.0abc12ef.apk"
	for _, leaf := range []string{plain, cached} {
		files := map[string]string{leaf: hash, "APKINDEX.0abc12ef.tar.gz": hash, "other-3.14.11-r0.apk": hash}
		if got, err := agentPackageCacheArchive(files, "python3-ndbm", "3.14.11-r0"); err != nil || got != leaf {
			t.Fatal("original signed archive unavailable", err)
		}
	}
	for _, files := range []map[string]string{{}, {plain: hash, cached: hash}, {plain: "bad"},
		{"python3-ndbm-3.14.11-r0.0abc12ef123.apk": hash}, {"python3-ndbm-3.14.11-r0.0ABC12EF.apk": hash},
		{"../" + plain: hash}, {"python3-ndbm-3.14.12-r0.apk": hash}, {"python3-ndbm-3.14.11-r0.0abc12eg.apk": hash},
		{plain: hash, "python3-ndbm-3.14.11-r0.0abc12ef123.apk": hash}} {
		if _, err := agentPackageCacheArchive(files, "python3-ndbm", "3.14.11-r0"); err == nil {
			t.Fatal("missing, ambiguous or unbound cache archive accepted")
		}
	}
}

func TestAgentWriterCacheNamesRemainFixedWithAPKInstalledIndex(t *testing.T) {
	for _, name := range []string{"repositories", "installed", "APKINDEX.0abc12ef.tar.gz", "python3-ndbm-3.14.11-r0.0abc12ef.apk"} {
		if !regexpMaintenanceCacheFile.MatchString(name) {
			t.Fatal("known signed-cache member rejected", name)
		}
	}
	for _, name := range []string{"installed.new", "../installed", "/installed", "installed/entry", "APKINDEX.unknown.tar.gz", "future-helper.py"} {
		if regexpMaintenanceCacheFile.MatchString(name) {
			t.Fatal("unknown cache member accepted", name)
		}
	}
}

func TestAgentWriterPersistsUntilProvenTerminalAndExactResume(t *testing.T) {
	for _, phase := range []string{"applying", "verifying", "unknown", "blocked", "finished"} {
		r := agentReceiptFixture(t, phase)
		data := maintenanceTestJSON(t, r)
		parsed, err := parseAgentMaintenanceReceipt(data)
		if err != nil {
			t.Fatal(err)
		}
		err = agentMaintenanceAllows(data, nil)
		if phase == "finished" {
			if err != nil {
				t.Fatal(err)
			}
		} else if !errors.Is(err, errMaintenancePending) {
			t.Fatal("nonterminal writer was released", phase, err)
		}
		if err := agentMaintenanceAllows(data, parsed); err != nil {
			t.Fatal("exact original resume denied", err)
		}
		foreign := *parsed
		foreign.RequestID = maintenanceTestBoot
		if phase != "finished" && !errors.Is(agentMaintenanceAllows(data, &foreign), errMaintenancePending) {
			t.Fatal("other writer bypassed journal")
		}
	}
	if err := agentMaintenanceAllows(nil, nil); err != nil {
		t.Fatal("proven absence refused", err)
	}
	if _, err := parseAgentMaintenanceReceipt([]byte{}); !errors.Is(err, errMaintenanceUnknown) {
		t.Fatal("empty file became absence")
	}
}

func TestAgentWriterRejectsVersionHashPathsAndUnknownMetadata(t *testing.T) {
	r := agentReceiptFixture(t, "applying")
	for _, change := range []func(*agentMaintenanceReceipt){func(r *agentMaintenanceReceipt) { r.Version = 1 }, func(r *agentMaintenanceReceipt) { r.Kind = "kernel" }, func(r *agentMaintenanceReceipt) { r.Phase = "verified" }, func(r *agentMaintenanceReceipt) { r.NodeID = "unknown" }, func(r *agentMaintenanceReceipt) { r.PrepareHash = strings.Repeat("d", 64) }, func(r *agentMaintenanceReceipt) {
		r.Plan = json.RawMessage(`{"observationHash":"bad","pending":["clock"]}`)
	}} {
		copy := r
		change(&copy)
		if _, err := parseAgentMaintenanceReceipt(maintenanceTestJSON(t, copy)); !errors.Is(err, errMaintenanceUnknown) {
			t.Fatal("unsafe writer accepted", err)
		}
	}
	data := string(maintenanceTestJSON(t, r))
	for _, raw := range []string{strings.Replace(data, `"version":2`, `"version":2,"version":2`, 1), strings.TrimSuffix(data, "}") + `,"secret":"private-sentinel"}`, strings.Replace(data, `"version":2`, `"version":true`, 1)} {
		if _, err := parseAgentMaintenanceReceipt([]byte(raw)); !errors.Is(err, errMaintenanceUnknown) {
			t.Fatal("unknown/duplicate field accepted", err)
		}
	}
	constraints := []agentPackageConstraint{{Path: "/etc/alpine-release", Hash: strings.Repeat("a", 64), Mode: 0644}, {Path: "/etc/apk/repositories", Hash: strings.Repeat("b", 64), Mode: 0644}, {Path: "/etc/apk/world", Hash: strings.Repeat("c", 64), Mode: 0644}}
	plan := agentPackagePlan{Before: map[string]string{"libseccomp": "2.6.1-r0"}, Expected: map[string]string{"libseccomp": "2.6.2-r0"}, Constraints: constraints,
		CacheID: ".security-packages-123", CacheFiles: map[string]string{"repositories": strings.Repeat("a", 64), "libseccomp-2.6.2-r0.apk": strings.Repeat("b", 64)}, Targets: []string{"libseccomp"}}
	for _, unsafe := range []bool{false, true} {
		copy := r
		copy.Kind = "packages"
		if unsafe {
			plan.CacheID = "../escape"
		}
		copy.Plan = maintenanceTestJSON(t, plan)
		copy.PrepareHash = agentMaintenanceHash(copy)
		_, err := parseAgentMaintenanceReceipt(maintenanceTestJSON(t, copy))
		if !unsafe && err != nil || unsafe && !errors.Is(err, errMaintenanceUnknown) {
			t.Fatal("package plan/cache validation", unsafe, err)
		}
	}
}

func TestServiceCrashRecoveryKeepsOriginalAuthorityAndNeverReapplies(t *testing.T) {
	schedule, actions, _, _, applied := serviceCycleFixture(t)
	observations := 0
	actions.observe = func(context.Context) ([]string, string, error) {
		observations++
		if observations == 1 {
			return []string{"clock"}, strings.Repeat("a", 64), nil
		}
		return nil, "", errors.New("reply lost after activation")
	}
	permit := &CompatPermit{RequestID: maintenanceTestRequest, HostIdentity: strings.Repeat("c", 64), Purpose: "host-service-security", ObservationHash: strings.Repeat("a", 64)}
	if err := advanceServiceSecurityWith(context.Background(), &schedule, nil, permit, "verified", actions); err != nil {
		t.Fatal(err)
	}
	if schedule.ServiceIntent == nil || schedule.ServiceSecurity.AppliedObservationHash != "" || *applied != 1 {
		t.Fatal("unknown completion association or barrier lost")
	}
	// Reload the original durable checkpoint. No renewed write permit is needed
	// to read back and close an already completed original operation.
	restarted, err := parseMaintenanceCheckSchedule(maintenanceTestJSON(t, schedule))
	if err != nil {
		t.Fatal(err)
	}
	actions.observe = func(context.Context) ([]string, string, error) { return []string{}, strings.Repeat("b", 64), nil }
	completed := 0
	actions.complete = func(_ context.Context, intent *agentServiceIntent, current string) error {
		completed++
		if intent.RequestID != maintenanceTestRequest || intent.HostIdentity != permit.HostIdentity || intent.ObservationHash != permit.ObservationHash || current != strings.Repeat("b", 64) {
			t.Fatal("completion replaced original authority")
		}
		return nil
	}
	if err := advanceServiceSecurityWith(context.Background(), &restarted, nil, nil, "verified", actions); err != nil {
		t.Fatal(err)
	}
	if *applied != 1 || completed != 1 || restarted.ServiceIntent != nil || restarted.ServiceSecurity.AppliedObservationHash != permit.ObservationHash || restarted.ServiceSecurity.State != "checked" {
		t.Fatal("crash completion re-applied or lost original link")
	}
}

func TestServiceUnknownCrashCannotResetAttemptsOrForgeCompletion(t *testing.T) {
	for _, pending := range []bool{false, true} {
		schedule, actions, _, _, applied := serviceCycleFixture(t)
		schedule.ServiceAttempts = 2
		schedule.ServiceIntent = &agentServiceIntent{RequestID: maintenanceTestRequest, HostIdentity: strings.Repeat("c", 64), ObservationHash: strings.Repeat("a", 64)}
		schedule.ServiceSecurity.NextCheckAt = time.Now().Add(time.Hour).UTC().Format(time.RFC3339Nano)
		actions.observe = func(context.Context) ([]string, string, error) {
			if pending {
				return []string{"clock"}, strings.Repeat("b", 64), nil
			}
			return []string{}, strings.Repeat("b", 64), nil
		}
		actions.complete = func(context.Context, *agentServiceIntent, string) error { return errMaintenanceConflict }
		if err := advanceServiceSecurityWith(context.Background(), &schedule, nil, &CompatPermit{RequestID: maintenanceTestRequest, HostIdentity: strings.Repeat("c", 64), Purpose: "host-service-security", ObservationHash: strings.Repeat("b", 64)}, "verified", actions); err != nil {
			t.Fatal(err)
		}
		if *applied != 0 || schedule.ServiceIntent == nil || schedule.ServiceAttempts != 2 || schedule.ServiceSecurity.State == "checked" || schedule.ServiceSecurity.AppliedObservationHash != "" {
			t.Fatal("unknown original completion became new authority", pending)
		}
	}
}

func TestServiceOriginalIntentIsSeparateFromCurrentObservation(t *testing.T) {
	intent := &agentServiceIntent{RequestID: maintenanceTestRequest, HostIdentity: strings.Repeat("c", 64), ObservationHash: strings.Repeat("a", 64)}
	current := ServiceSecurityStatus{Version: 1, State: "unknown", ObservationHash: strings.Repeat("b", 64), Pending: []string{"dns"}}
	status := serviceStatusWithOriginalIntent(current, intent, true)
	if status.OriginalObservationHash != intent.ObservationHash || status.ObservationHash != current.ObservationHash || status.AppliedObservationHash != "" || current.OriginalObservationHash != "" {
		t.Fatal("original in-flight intent replaced the actual observation or claimed completion")
	}
	if serviceStatusWithOriginalIntent(current, intent, false).OriginalObservationHash != "" || serviceStatusWithOriginalIntent(current, nil, true).OriginalObservationHash != "" {
		t.Fatal("legacy controller or absent writer received continuation authority")
	}
	current.State = "checked"
	if serviceStatusWithOriginalIntent(current, intent, true).OriginalObservationHash != "" {
		t.Fatal("completed service retained write continuation")
	}
}
