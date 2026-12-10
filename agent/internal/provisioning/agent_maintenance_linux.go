//go:build linux

package provisioning

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"syscall"
)

type maintenanceResumeKey struct{}

func readAgentMaintenanceReceipt() (*agentMaintenanceReceipt, error) {
	if _, err := os.Lstat(maintenanceRoot); os.IsNotExist(err) {
		return nil, nil
	}
	directory, err := openMaintenanceDirectory(maintenanceRoot, false, true)
	if err != nil {
		return nil, err
	}
	defer directory.Close()
	data, err := readMaintenanceFile(directory, agentMaintenanceJournal, 2*1024*1024)
	if err != nil || data == nil {
		return nil, err
	}
	receipt, err := parseAgentMaintenanceReceipt(data)
	if err != nil {
		return nil, err
	}
	node, _, err := readLegacyWorldFile("/etc/incudal-onboarding-id", false)
	if err != nil || strings.TrimSpace(string(node)) != receipt.NodeID || receipt.Architecture != runtime.GOARCH {
		return nil, errMaintenanceConflict
	}
	return receipt, nil
}

func saveAgentMaintenanceReceipt(ctx context.Context, receipt agentMaintenanceReceipt) error {
	held, ok := ctx.Value(maintenanceContextKey{}).(*maintenanceHeld)
	if !ok || !held.active.Load() || ctx.Err() != nil {
		return errMaintenanceUnknown
	}
	data, err := json.Marshal(receipt)
	if err != nil {
		return errMaintenanceUnknown
	}
	if _, err := parseAgentMaintenanceReceipt(data); err != nil {
		return err
	}
	directory, err := openMaintenanceDirectory(maintenanceRoot, false, true)
	if err != nil {
		return err
	}
	defer directory.Close()
	previous, err := readMaintenanceFile(directory, agentMaintenanceJournal, 2*1024*1024)
	if err != nil {
		return err
	}
	if previous != nil {
		current, err := parseAgentMaintenanceReceipt(previous)
		if err != nil {
			return err
		}
		if current.Phase != "finished" && (current.PrepareHash != receipt.PrepareHash || current.RequestID != receipt.RequestID) {
			return errMaintenanceConflict
		}
	}
	var nonce [16]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return errMaintenanceUnknown
	}
	name := fmt.Sprintf(".agent-maintenance-%x", nonce)
	fd, err := syscall.Openat(int(directory.Fd()), name, syscall.O_WRONLY|syscall.O_CREAT|syscall.O_EXCL|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0600)
	if err != nil {
		return errMaintenanceUnknown
	}
	file := os.NewFile(uintptr(fd), "agent-maintenance-checkpoint")
	defer os.Remove(filepath.Join(maintenanceRoot, name))
	_, err = file.Write(data)
	if err == nil {
		err = file.Sync()
	}
	if closeErr := file.Close(); err == nil {
		err = closeErr
	}
	if err == nil {
		err = syscall.Renameat(int(directory.Fd()), name, int(directory.Fd()), agentMaintenanceJournal)
	}
	if err == nil {
		err = directory.Sync()
	}
	if err != nil {
		return errMaintenanceUnknown
	}
	return nil
}

func newAgentMaintenanceReceipt(kind, requestID, identity string, plan any) (agentMaintenanceReceipt, error) {
	node, _, err := readLegacyWorldFile("/etc/incudal-onboarding-id", false)
	if err != nil {
		return agentMaintenanceReceipt{}, fmt.Errorf("maintenance writer node read: %w", errMaintenanceUnknown)
	}
	boot, err := os.ReadFile("/proc/sys/kernel/random/boot_id")
	if err != nil {
		return agentMaintenanceReceipt{}, fmt.Errorf("maintenance writer boot read: %w", errMaintenanceUnknown)
	}
	return buildAgentMaintenanceReceipt(kind, requestID, identity, strings.TrimSpace(string(node)), strings.TrimSpace(string(boot)), runtime.GOARCH, plan)
}

func agentPackageConstraints(constraints []securityPackageConstraint) []agentPackageConstraint {
	result := []agentPackageConstraint{}
	for _, c := range constraints {
		result = append(result, agentPackageConstraint{Path: c.Path, Hash: legacyWorldHash(string(c.Data)), Mode: uint32(c.Mode.Perm())})
	}
	return result
}

func startAgentPackageMaintenance(ctx context.Context, before, expected map[string]string, constraints []securityPackageConstraint, cache string, targets []string) (*agentMaintenanceReceipt, error) {
	if resume, ok := ctx.Value(maintenanceResumeKey{}).(*agentMaintenanceReceipt); ok && resume.Kind == "services" {
		return nil, nil
	}
	files, err := securityRuntimeCacheSnapshot(ctx, cache)
	if err != nil {
		return nil, err
	}
	var id [16]byte
	if _, err := rand.Read(id[:]); err != nil {
		return nil, err
	}
	id[6], id[8] = id[6]&0x0f|0x40, id[8]&0x3f|0x80
	requestID := fmt.Sprintf("%x-%x-%x-%x-%x", id[:4], id[4:6], id[6:8], id[8:10], id[10:])
	plan := agentPackagePlan{Before: before, Expected: expected, Constraints: agentPackageConstraints(constraints), CacheID: filepath.Base(cache), CacheFiles: files, Targets: append([]string(nil), targets...)}
	receipt, err := newAgentMaintenanceReceipt("packages", requestID, legacyWorldHash(maintenanceScheduleIdentity()+"/"+runtime.GOARCH), plan)
	if err != nil {
		return nil, err
	}
	if err := saveAgentMaintenanceReceipt(ctx, receipt); err != nil {
		return nil, err
	}
	return &receipt, nil
}

func confirmAgentPackageMaintenance(ctx context.Context, receipt *agentMaintenanceReceipt) error {
	if receipt == nil {
		return nil
	} // a surrounding service writer owns it
	var plan agentPackagePlan
	if json.Unmarshal(receipt.Plan, &plan) != nil {
		return errMaintenanceUnknown
	}
	files, err := securityRuntimeCacheSnapshot(ctx, filepath.Join("/var/lib/incudal-agent", plan.CacheID))
	if err != nil || !reflect.DeepEqual(files, plan.CacheFiles) {
		return errMaintenanceConflict
	}
	constraints, err := readSecurityPackageConstraints("/etc/alpine-release", "/etc/apk/repositories", "/etc/apk/world")
	if err != nil || !reflect.DeepEqual(agentPackageConstraints(constraints), plan.Constraints) {
		return errMaintenanceConflict
	}
	output, err := runSecurityPackageCommand(ctx, "original-writer-inventory", "info", "-v")
	if err != nil {
		return err
	}
	current, err := securityInstalledPackages(string(output))
	if err != nil || !reflect.DeepEqual(current, plan.Expected) {
		return errMaintenancePending
	}
	if err := verifyAgentPackagePayloads(ctx, plan); err != nil {
		return err
	}
	if err := verifySecurityPackageConstraints(constraints); err != nil {
		return err
	}
	output, err = runSecurityPackageCommand(ctx, "original-writer-final-inventory", "info", "-v")
	if err != nil {
		return err
	}
	current, err = securityInstalledPackages(string(output))
	if err != nil || !reflect.DeepEqual(current, plan.Expected) {
		return errMaintenanceConflict
	}
	receipt.Phase = "finished"
	return saveAgentMaintenanceReceipt(ctx, *receipt)
}

// Recovery is read-only until the original signed payload and complete current
// installation are proved. Partial/unknown installation is never replanned.
func resumeAgentPackageMaintenance(ctx context.Context) error {
	if receipt, ok := ctx.Value(maintenanceResumeKey{}).(*agentMaintenanceReceipt); ok && receipt.Kind == "services" {
		return nil
	}
	receipt, err := readAgentMaintenanceReceipt()
	if err != nil || receipt == nil || receipt.Phase == "finished" {
		return err
	}
	if receipt.Kind != "packages" {
		return errMaintenancePending
	}
	ctx = context.WithValue(ctx, maintenanceResumeKey{}, receipt)
	ctx, release, err := lockMaintenanceTools(ctx)
	if err != nil {
		return err
	}
	defer release()
	return confirmAgentPackageMaintenance(ctx, receipt)
}

func applyAgentServiceMaintenance(ctx context.Context, permit *CompatPermit, pending []string) error {
	if !validCompatPermit(permit) || permit.Purpose != "host-service-security" {
		return errMaintenanceUnknown
	}
	receipt, err := newAgentMaintenanceReceipt("services", permit.RequestID, permit.HostIdentity, map[string]any{"observationHash": permit.ObservationHash, "pending": pending})
	if err != nil {
		return err
	}
	receipt.Phase = "preparing"
	current, release, err := acquireMaintenance(ctx)
	if err != nil {
		return fmt.Errorf("%w: %w", errServiceMaintenanceNotStarted, err)
	}
	if err = saveAgentMaintenanceReceipt(current, receipt); err != nil {
		release()
		return err
	}
	release() // network preparation never holds the execution flock
	ctx = context.WithValue(ctx, maintenanceResumeKey{}, &receipt)
	if err := repairRequiredHostServiceSecurity(ctx, permit, pending); err != nil {
		if receipt.Phase == "preparing" {
			// No write stage acquired its execution lock. Keep the original
			// scheduling/fence, but close this proven no-write preparation.
			current, release, lockErr := acquireMaintenance(context.WithValue(context.WithoutCancel(ctx), maintenanceResumeKey{}, &receipt))
			if lockErr != nil {
				return err
			}
			receipt.Phase = "finished"
			saveErr := saveAgentMaintenanceReceipt(current, receipt)
			release()
			if saveErr != nil {
				return saveErr
			}
			return fmt.Errorf("%w: %w", errServiceMaintenanceNotStarted, err)
		}
		return err
	}
	current, release, err = acquireMaintenance(ctx)
	if err != nil {
		return err
	}
	defer release()
	receipt.Phase = "verifying"
	return saveAgentMaintenanceReceipt(current, receipt)
}

func completeAgentServiceMaintenance(ctx context.Context, intent *agentServiceIntent, observation string) error {
	if err := validateServiceIntent(intent); err != nil {
		return err
	}
	receipt, err := readAgentMaintenanceReceipt()
	if err != nil || !serviceIntentMatches(receipt, intent) {
		return errMaintenanceConflict
	}
	ctx = context.WithValue(ctx, maintenanceResumeKey{}, receipt)
	ctx, release, err := acquireMaintenance(ctx)
	if err != nil {
		return err
	}
	defer release()
	pending, current, err := readbackHostServiceSecurity(ctx)
	if err != nil || len(pending) != 0 || current != observation {
		return errMaintenancePending
	}
	receipt.Phase = "finished"
	return saveAgentMaintenanceReceipt(ctx, *receipt)
}

// Only the already persisted Incus reload inside the original service writer
// can be resumed. This never repeats package, clock, DNS or LXCFS operations.
func resumeAgentServiceIncusMaintenance(ctx context.Context, intent *agentServiceIntent, permit *CompatPermit) error {
	if err := validateServiceIntent(intent); err != nil {
		return err
	}
	receipt, err := readAgentMaintenanceReceipt()
	if err != nil {
		return err
	}
	data, _, err := readLegacyWorldFile(compatJournalPath, false)
	if err != nil || len(data) > 65536 {
		return errMaintenanceUnknown
	}
	value, err := maintenanceJSON(data)
	if err != nil {
		return err
	}
	if _, ok := maintenanceObject(value, "Version OldHash NewHash OldVersion NewVersion PID ProcessStart RequestID HostIdentity Phase Guests", ""); !ok {
		return errMaintenanceUnknown
	}
	var journal compatJournal
	if json.Unmarshal(data, &journal) != nil {
		return errMaintenanceUnknown
	}
	boot, err := os.ReadFile("/proc/sys/kernel/random/boot_id")
	if err != nil || !serviceIncusResumeTarget(journal, receipt, intent, permit, strings.TrimSpace(string(boot))) {
		return errMaintenanceConflict
	}
	return prepareIncusCompatibility(context.WithValue(ctx, maintenanceResumeKey{}, receipt), permit)
}

func serviceIncusResumeTarget(journal compatJournal, receipt *agentMaintenanceReceipt, intent *agentServiceIntent, permit *CompatPermit, boot string) bool {
	if !serviceIntentMatches(receipt, intent) {
		return false
	}
	var plan struct {
		Pending []string `json:"pending"`
	}
	if json.Unmarshal(receipt.Plan, &plan) != nil {
		return false
	}
	wanted := false
	for _, pending := range plan.Pending {
		wanted = wanted || pending == "dns" || pending == "packages"
	}
	return wanted && validateServiceIntent(intent) == nil && receipt.Version == 2 && (receipt.Phase == "applying" || receipt.Phase == "verifying") &&
		receipt.Architecture == runtime.GOARCH && receipt.BootID == boot && validCompatPermit(permit) &&
		permit.Purpose == "host-service-security" && len(permit.Guests) == 0 &&
		permit.RequestID == intent.RequestID && permit.HostIdentity == intent.HostIdentity && permit.ObservationHash == intent.ObservationHash &&
		journal.Version == 1 && journal.Phase == "reloading" && journal.RequestID == intent.RequestID && journal.HostIdentity == intent.HostIdentity &&
		maintenanceHash.MatchString(journal.OldHash) && maintenanceHash.MatchString(journal.NewHash) && permit.BinaryHash == journal.NewHash &&
		journal.PID > 1 && len(journal.ProcessStart) > 0 && len(journal.ProcessStart) <= 24 && strings.Trim(journal.ProcessStart, "0123456789") == "" && len(journal.Guests) == 0
}

func startAgentToolsMaintenance(ctx context.Context, operation, baseline string, targets []string, evidence ...map[string]string) (*agentMaintenanceReceipt, error) {
	var id [16]byte
	if _, err := rand.Read(id[:]); err != nil {
		return nil, err
	}
	id[6], id[8] = id[6]&0x0f|0x40, id[8]&0x3f|0x80
	requestID := fmt.Sprintf("%x-%x-%x-%x-%x", id[:4], id[4:6], id[6:8], id[8:10], id[10:])
	plan := map[string]any{"operation": operation, "baselineHash": baseline, "targets": targets}
	if len(evidence) == 1 {
		for key, value := range evidence[0] {
			plan[key] = value
		}
	}
	r, err := newAgentMaintenanceReceipt("tools", requestID, legacyWorldHash(maintenanceScheduleIdentity()+"/"+runtime.GOARCH), plan)
	if err != nil {
		return nil, err
	}
	if err = saveAgentMaintenanceReceipt(ctx, r); err != nil {
		return nil, err
	}
	return &r, nil
}
func finishAgentToolsMaintenance(ctx context.Context, receipt *agentMaintenanceReceipt) error {
	receipt.Phase = "finished"
	return saveAgentMaintenanceReceipt(ctx, *receipt)
}
func readAgentMaintenanceSafety(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	receipt, err := readAgentMaintenanceReceipt()
	if err != nil {
		return err
	}
	if receipt != nil && receipt.Phase != "finished" {
		return errMaintenancePending
	}
	return nil
}

func toolPackageCacheEvidence(ctx context.Context, directory string) (string, error) {
	info, err := os.Lstat(directory)
	if err != nil || !info.IsDir() || info.Mode().Perm() != 0700 || info.Sys().(*syscall.Stat_t).Uid != 0 {
		return "", fmt.Errorf("maintenance tools cache directory metadata: %w", errMaintenanceUnknown)
	}
	entries, err := os.ReadDir(directory)
	if err != nil || len(entries) > 256 {
		return "", fmt.Errorf("maintenance tools cache inventory: %w", errMaintenanceUnknown)
	}
	files := map[string]string{}
	var total int64
	for _, entry := range entries {
		if !regexpMaintenanceCacheFile.MatchString(entry.Name()) || !entry.Type().IsRegular() {
			kind := "unknown"
			if entry.Name() == "installed" {
				kind = "installed-index"
			} else if strings.HasPrefix(entry.Name(), "APKINDEX.") {
				kind = "apk-index"
			} else if strings.HasSuffix(entry.Name(), ".apk") {
				kind = "apk-archive"
			} else if entry.Name() == "tmp" {
				kind = "apk-temporary-directory"
			}
			return "", fmt.Errorf("maintenance tools cache %s entry regular=%t: %w", kind, entry.Type().IsRegular(), errMaintenanceUnknown)
		}
		hash, size, err := hashSecurityRuntimeCacheFile(ctx, filepath.Join(directory, entry.Name()))
		total += size
		if err != nil || total > 256*1024*1024 {
			return "", fmt.Errorf("maintenance tools cache content: %w", errMaintenanceUnknown)
		}
		files[entry.Name()] = hash
	}
	return maintenancePackageHash(files), nil
}
