//go:build linux

package provisioning

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"sync/atomic"
	"syscall"
	"time"
)

const maintenanceRoot = "/var/lib/incudal-hardening"
const maintenanceSchedulePath = "/var/lib/incudal-agent/provisioning-maintenance-v1.json"

// This key/token is private to provisioning, never decoded from a permit or
// remote context. A released token cannot bypass a subsequent flock/journal
// check. It marks only the root lock, not reentrant ownership of the tools lock.
type maintenanceContextKey struct{}
type maintenanceHeld struct{ active atomic.Bool }

func openMaintenanceDirectory(path string, create, private bool) (*os.File, error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return nil, errMaintenanceUnknown
	}
	fd, err := syscall.Open("/", syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, errMaintenanceUnknown
	}
	current := os.NewFile(uintptr(fd), "maintenance-directory")
	for index, name := range append([]string{""}, strings.Split(strings.TrimPrefix(path, "/"), "/")...) {
		if index > 0 {
			next, err := syscall.Openat(int(current.Fd()), name, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
			if errors.Is(err, syscall.ENOENT) && create && index == len(strings.Split(strings.TrimPrefix(path, "/"), "/")) {
				if err = syscall.Mkdirat(int(current.Fd()), name, 0700); err == nil || errors.Is(err, syscall.EEXIST) {
					if err = current.Sync(); err == nil {
						next, err = syscall.Openat(int(current.Fd()), name, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
					}
				}
			}
			current.Close()
			if err != nil {
				return nil, errMaintenanceUnknown
			}
			current = os.NewFile(uintptr(next), "maintenance-directory")
		}
		info, err := current.Stat()
		if err != nil {
			current.Close()
			return nil, errMaintenanceUnknown
		}
		stat, ok := info.Sys().(*syscall.Stat_t)
		last := index == len(strings.Split(strings.TrimPrefix(path, "/"), "/"))
		if !ok || stat.Uid != 0 || !info.IsDir() || info.Mode()&0022 != 0 || last && private && info.Mode()&0077 != 0 {
			current.Close()
			return nil, errMaintenanceUnknown
		}
	}
	return current, nil
}

func readMaintenanceFile(directory *os.File, name string, limit int64) ([]byte, error) {
	fd, err := syscall.Openat(int(directory.Fd()), name, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	if errors.Is(err, syscall.ENOENT) {
		return nil, nil
	}
	if err != nil {
		return nil, errMaintenanceUnknown
	}
	file := os.NewFile(uintptr(fd), "maintenance-receipt")
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return nil, errMaintenanceUnknown
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || stat.Uid != 0 || stat.Gid != 0 || stat.Nlink != 1 || !info.Mode().IsRegular() || info.Mode()&0077 != 0 || info.Size() > limit {
		return nil, errMaintenanceUnknown
	}
	data, err := io.ReadAll(io.LimitReader(file, limit+1))
	if err != nil || int64(len(data)) > limit {
		return nil, errMaintenanceUnknown
	}
	if data == nil {
		data = []byte{}
	} // nil alone means proven absence.
	return data, nil
}

func checkMaintenanceJournals(directory *os.File, resume ...*agentMaintenanceReceipt) error {
	owner, err := readMaintenanceFile(directory, "maintenance-owner.json", 4096)
	if err != nil {
		return err
	}
	kernel, err := readMaintenanceFile(directory, "kernel-maintenance.json", 32*1024*1024)
	if err != nil {
		return err
	}
	apparmor, err := readMaintenanceFile(directory, "maintenance.json", 131072)
	if err != nil {
		return err
	}
	if err := maintenanceWriteAllowed(owner, kernel, apparmor); err != nil {
		return err
	}
	agent, err := readMaintenanceFile(directory, agentMaintenanceJournal, 2*1024*1024)
	if err != nil {
		return err
	}
	var continuation *agentMaintenanceReceipt
	if len(resume) == 1 {
		continuation = resume[0]
	}
	if err := agentMaintenanceAllows(agent, continuation); err != nil {
		return err
	}
	if agent != nil {
		receipt, err := parseAgentMaintenanceReceipt(agent)
		node, _, identityErr := readLegacyWorldFile("/etc/incudal-onboarding-id", false)
		if err != nil || identityErr != nil || receipt.NodeID != strings.TrimSpace(string(node)) || receipt.Architecture != runtime.GOARCH {
			return errMaintenanceConflict
		}
	}
	if kernel != nil || apparmor != nil {
		// A historical terminal on a re-enrolled/different machine is not an
		// ownership release. Do not compare its original boot to today's boot.
		node, _, err := readLegacyWorldFile("/etc/incudal-onboarding-id", false)
		if err != nil {
			return errMaintenanceUnknown
		}
		architecture := map[string]string{"amd64": "x86_64", "arm64": "aarch64"}[runtime.GOARCH]
		for kind, data := range map[string][]byte{"kernel": kernel, "apparmor": apparmor} {
			if data == nil {
				continue
			}
			journal, err := parseCoordinatedJournal(kind, data)
			if err != nil || journal.NodeID != strings.TrimSpace(string(node)) || journal.Architecture != architecture {
				return errMaintenanceConflict
			}
		}
	}
	return nil
}

func acquireMaintenance(ctx context.Context) (context.Context, func(), error) {
	if err := ctx.Err(); err != nil {
		return ctx, nil, err
	}
	if held, ok := ctx.Value(maintenanceContextKey{}).(*maintenanceHeld); ok && held.active.Load() {
		return ctx, func() {}, nil
	}
	if os.Geteuid() != 0 {
		return ctx, nil, errMaintenanceUnknown
	}
	directory, err := openMaintenanceDirectory(maintenanceRoot, true, true)
	if err != nil {
		return ctx, nil, err
	}
	defer directory.Close()
	fd, err := syscall.Openat(int(directory.Fd()), "maintenance.lock", syscall.O_CREAT|syscall.O_RDWR|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0600)
	if err != nil {
		return ctx, nil, errMaintenanceUnknown
	}
	file := os.NewFile(uintptr(fd), "maintenance-lock")
	info, err := file.Stat()
	if err != nil {
		file.Close()
		return ctx, nil, errMaintenanceUnknown
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || stat.Uid != 0 || stat.Gid != 0 || stat.Nlink != 1 || !info.Mode().IsRegular() || info.Mode().Perm() != 0600 || info.Size() != 0 {
		file.Close()
		return ctx, nil, errMaintenanceUnknown
	}
	if err := syscall.Flock(fd, syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		file.Close()
		if errors.Is(err, syscall.EWOULDBLOCK) {
			return ctx, nil, errMaintenancePending
		}
		return ctx, nil, errMaintenanceUnknown
	}
	resume, _ := ctx.Value(maintenanceResumeKey{}).(*agentMaintenanceReceipt)
	if err := checkMaintenanceJournals(directory, resume); err != nil {
		_ = syscall.Flock(fd, syscall.LOCK_UN)
		file.Close()
		return ctx, nil, err
	}
	held := &maintenanceHeld{}
	held.active.Store(true)
	return context.WithValue(ctx, maintenanceContextKey{}, held), func() {
		if held.active.Swap(false) {
			_ = syscall.Flock(fd, syscall.LOCK_UN)
			_ = file.Close()
		}
	}, nil
}

func lockMaintenanceTools(ctx context.Context) (context.Context, func(), error) {
	current, release, err := acquireMaintenance(ctx)
	if err != nil {
		return ctx, nil, fmt.Errorf("maintenance root acquisition: %w", err)
	}
	unlock, err := lockTools()
	if err != nil {
		release()
		return ctx, nil, err
	}
	if original, ok := ctx.Value(maintenanceResumeKey{}).(*agentMaintenanceReceipt); ok && original.Kind == "services" && original.Phase == "preparing" {
		original.Phase = "applying"
		if err := saveAgentMaintenanceReceipt(current, *original); err != nil {
			unlock()
			release()
			return ctx, nil, err
		}
	}
	return current, func() { unlock(); release() }, nil
}

func maintenanceScheduleIdentity() string {
	if node, _, err := readLegacyWorldFile("/etc/incudal-onboarding-id", false); err == nil && maintenanceUUID.MatchString(strings.TrimSpace(string(node))) {
		return strings.TrimSpace(string(node))
	}
	// No identity is sent anywhere. Bootstrap still uses a stable per-host slot.
	name, _ := os.Hostname()
	return name
}

func loadMaintenanceCheckSchedule() (maintenanceCheckSchedule, error) {
	directory, err := openMaintenanceDirectory(filepath.Dir(maintenanceSchedulePath), true, true)
	if err != nil {
		return maintenanceCheckSchedule{}, err
	}
	defer directory.Close()
	data, err := readMaintenanceFile(directory, filepath.Base(maintenanceSchedulePath), 16384)
	if err != nil {
		return maintenanceCheckSchedule{}, err
	}
	if data == nil {
		schedule := newMaintenanceCheckSchedule(time.Now(), maintenanceScheduleIdentity())
		return schedule, saveMaintenanceCheckSchedule(schedule)
	}
	return parseMaintenanceCheckSchedule(data)
}

func saveMaintenanceCheckSchedule(schedule maintenanceCheckSchedule) error {
	data, err := json.Marshal(schedule)
	if err != nil {
		return errMaintenanceUnknown
	}
	if _, err := parseMaintenanceCheckSchedule(data); err != nil {
		return err
	}
	directory, err := openMaintenanceDirectory(filepath.Dir(maintenanceSchedulePath), true, true)
	if err != nil {
		return err
	}
	defer directory.Close()
	previous, err := readMaintenanceFile(directory, filepath.Base(maintenanceSchedulePath), 16384)
	if err != nil {
		return err
	}
	if previous != nil {
		if _, err := parseMaintenanceCheckSchedule(previous); err != nil {
			return err
		}
	}
	// The directory is root-only with every ancestor opened NOFOLLOW. This is a
	// new checkpoint, not a replacement/renewal of any maintenance receipt.
	file, err := os.CreateTemp(filepath.Dir(maintenanceSchedulePath), ".provisioning-maintenance-*")
	if err != nil {
		return errMaintenanceUnknown
	}
	defer os.Remove(file.Name())
	if err = file.Chmod(0600); err == nil {
		_, err = file.Write(data)
	}
	if err == nil {
		err = file.Sync()
	}
	if closeErr := file.Close(); err == nil {
		err = closeErr
	}
	if err == nil {
		err = os.Rename(file.Name(), maintenanceSchedulePath)
	}
	if err == nil {
		err = directory.Sync()
	}
	if err != nil {
		return errMaintenanceUnknown
	}
	return nil
}

// This read-only restriction avoids requesting an inventory fence for a known
// outstanding root transaction. It never grants write authority: the real
// execution path must still acquire flock and reread these journals.
func readMaintenanceWriteDeferral(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if _, err := os.Lstat(maintenanceRoot); os.IsNotExist(err) {
		parent, err := openMaintenanceDirectory(filepath.Dir(maintenanceRoot), false, false)
		if err != nil {
			return err
		}
		parent.Close()
		return nil
	} else if err != nil {
		return errMaintenanceUnknown
	}
	directory, err := openMaintenanceDirectory(maintenanceRoot, false, true)
	if err != nil {
		return err
	}
	defer directory.Close()
	return checkMaintenanceJournals(directory)
}

func advanceServiceSecurity(ctx context.Context, schedule *maintenanceCheckSchedule, guests []Guest, permit *CompatPermit, compatibility string) error {
	return advanceServiceSecurityWith(ctx, schedule, guests, permit, compatibility, serviceSecurityActions{
		now: time.Now, save: saveMaintenanceCheckSchedule, observe: observeHostServiceSecurity,
		apply: applyAgentServiceMaintenance, complete: completeAgentServiceMaintenance, authorize: authorizeEmptySecurityHost,
		validPermit: validCompatPermit, coordination: readMaintenanceWriteDeferral, identity: maintenanceScheduleIdentity(),
	})
}

// Package/version observation fetches signed indexes into a private scratch
// cache only. It never takes a tools/maintenance fence, runs add/upgrade for real,
// changes world, or claims a missing/unreadable index is a successful check.
func observeServiceSecurityPackages(ctx context.Context) (bool, string, error) {
	release, _, err := readLegacyWorldFile("/etc/alpine-release", false)
	if os.IsNotExist(err) {
		return false, "not-alpine", nil
	}
	if err != nil {
		return false, "", err
	}
	repositories, _, err := readLegacyWorldFile("/etc/apk/repositories", false)
	if err != nil {
		return false, "", err
	}
	reviewed, err := reviewedSecurityRepositories(string(release), string(repositories))
	if err != nil {
		return false, "", err
	}
	directory, err := openMaintenanceDirectory("/var/lib/incudal-agent", true, true)
	if err != nil {
		return false, "", err
	}
	directory.Close()
	cache, err := os.MkdirTemp("/var/lib/incudal-agent", ".service-security-check-*")
	if err != nil {
		return false, "", err
	}
	defer os.RemoveAll(cache)
	path := filepath.Join(cache, "repositories")
	if err := os.WriteFile(path, []byte(reviewed), 0600); err != nil {
		return false, "", err
	}
	constraints, err := readSecurityPackageConstraints("/etc/alpine-release", "/etc/apk/repositories", "/etc/apk/world")
	if err != nil || string(constraints[0].Data) != string(release) || string(constraints[1].Data) != string(repositories) {
		return false, "", errMaintenanceUnknown
	}
	output, err := runSecurityPackageCommand(ctx, "installed-inventory", "info", "-v")
	if err != nil {
		return false, "", err
	}
	before, err := securityInstalledPackages(string(output))
	if err != nil {
		return false, "", err
	}
	targets := append([]string{"lxcfs", "lxcfs-openrc", "fuse3-libs", "dnsmasq", "chrony", "chrony-common", "chrony-openrc"}, securityMuslGroup...)
	requested := []string{}
	for _, target := range targets {
		if before[target] != "" {
			requested = append(requested, target)
		}
	}
	if len(requested) == 0 {
		return false, "", fmt.Errorf("service package inventory unavailable")
	}
	base := []string{"--repositories-file", path, "--cache-dir", cache, "--cache-max-age", "60", "--wait", "5", "--timeout", "15"}
	if _, err := runSecurityPackageCommand(ctx, "signed-index-update", append(append([]string{}, base...), "update")...); err != nil {
		return false, "", err
	}
	args := append(append([]string{}, base...), "--simulate", "--no-network", "upgrade")
	plan, err := runSecurityPackageCommand(ctx, "first-plan", append(args, requested...)...)
	if err != nil {
		return false, "", err
	}
	if err := safeSecurityPackagePlanFor(string(plan), before, targets); err != nil {
		return false, "", err
	}
	if err := verifySecurityPackageConstraints(constraints); err != nil {
		return false, "", err
	}
	output, err = runSecurityPackageCommand(ctx, "confirm-inventory", "info", "-v")
	if err != nil {
		return false, "", err
	}
	after, err := securityInstalledPackages(string(output))
	if err != nil || maintenancePackageHash(after) != maintenancePackageHash(before) {
		return false, "", errMaintenanceUnknown
	}
	expected := securityExpectedPackages(before, string(plan))
	hash := maintenancePackageHash(expected) + maintenancePackageHash(before)
	return maintenancePackageHash(expected) != maintenancePackageHash(before), hash, nil
}

func maintenancePackageHash(packages map[string]string) string {
	value := map[string]any{}
	for name, version := range packages {
		value[name] = version
	}
	return maintenanceJSONHash(value, true)
}

func observeHostServiceSecurity(ctx context.Context) ([]string, string, error) {
	pending := []string{}
	proof := map[string]any{}
	lxcfs, hash, err := observeLxcfsSecurity(ctx)
	if err != nil {
		return nil, "", err
	}
	proof["lxcfs"] = hash
	if lxcfs {
		pending = append(pending, "lxcfs")
	}
	clock, hash, err := observeHostClockSecurity(ctx)
	if err != nil {
		return nil, "", err
	}
	proof["clock"] = hash
	if clock {
		pending = append(pending, "clock")
	}
	dns, err := managedDNSActivationPending(ctx, "/var/lib/incus/networks", "/proc")
	if err != nil {
		return nil, "", err
	}
	proof["dns"] = dns
	if dns {
		pending = append(pending, "dns")
	}
	packages, hash, err := observeServiceSecurityPackages(ctx)
	if err != nil {
		return nil, "", err
	}
	proof["packages"] = hash
	if packages {
		pending = append(pending, "packages")
	}
	return pending, maintenanceJSONHash(proof, true), nil
}

// Final readback downloads no indexes under the execution flock. The preceding
// observation has already checked them; this verifies the current local state.
func readbackHostServiceSecurity(ctx context.Context) ([]string, string, error) {
	pending := []string{}
	proof := map[string]any{}
	lxcfs, hash, err := observeLxcfsSecurity(ctx)
	if err != nil {
		return nil, "", err
	}
	proof["lxcfs"] = hash
	if lxcfs {
		pending = append(pending, "lxcfs")
	}
	clock, hash, err := observeHostClockSecurity(ctx)
	if err != nil {
		return nil, "", err
	}
	proof["clock"] = hash
	if clock {
		pending = append(pending, "clock")
	}
	dns, err := managedDNSActivationPending(ctx, "/var/lib/incus/networks", "/proc")
	if err != nil {
		return nil, "", err
	}
	proof["dns"] = dns
	if dns {
		pending = append(pending, "dns")
	}
	output, err := runSecurityPackageCommand(ctx, "service-original-readback", "info", "-v")
	if err != nil {
		return nil, "", err
	}
	installed, err := securityInstalledPackages(string(output))
	if err != nil {
		return nil, "", err
	}
	proof["packages"] = maintenancePackageHash(installed) + maintenancePackageHash(installed)
	runtimeReceipt, err := readSecurityRuntimeReceipt(securityRuntimeReceiptPath)
	if err != nil {
		return nil, "", err
	}
	if runtimeReceipt != nil && runtimeReceipt.Phase == "prepared" {
		return nil, "", errMaintenancePending
	}
	if runtimeReceipt != nil && runtimeReceipt.CacheID != "" {
		if _, err := verifySecurityRuntimeCache(ctx, runtimeReceipt); err != nil {
			return nil, "", err
		}
		if !reflect.DeepEqual(installed, runtimeReceipt.Expected) {
			return nil, "", errMaintenanceConflict
		}
		if err := verifyAgentPackagePayloads(ctx, agentPackagePlan{Before: runtimeReceipt.Before, Expected: runtimeReceipt.Expected, CacheID: runtimeReceipt.CacheID, CacheFiles: runtimeReceipt.CacheFiles}); err != nil {
			return nil, "", err
		}
	}
	return pending, maintenanceJSONHash(proof, true), nil
}

func readProvisioningResourceVisibility(ctx context.Context) error {
	if _, err := systemTool("lxcfs"); err != nil {
		return err
	}
	for _, path := range []string{"/var/lib/lxcfs/proc/meminfo", "/usr/share/lxc/config/common.conf.d/00-lxcfs.conf"} {
		info, err := os.Stat(path)
		if err != nil {
			return err
		}
		if !info.Mode().IsRegular() {
			return fmt.Errorf("LXCFS resource visibility is not ready")
		}
	}
	return ctx.Err()
}

func ensureCoordinatedDiskSupport(ctx context.Context) error {
	if _, first := os.Stat("/sys/module/btrfs"); first == nil {
		if _, second := os.Stat("/sys/module/dm_thin_pool"); second == nil {
			return nil
		}
	}
	current, unlock, err := lockMaintenanceTools(ctx)
	if err != nil {
		return err
	}
	defer unlock()
	return ensureDiskSupport(current)
}

func readOnlyProvisioningDiskSupport(ctx context.Context) error {
	for _, path := range []string{"/sys/module/btrfs", "/sys/module/dm_thin_pool"} {
		if info, err := os.Stat(path); err != nil || !info.IsDir() {
			return errMaintenancePending
		}
	}
	return ctx.Err()
}
