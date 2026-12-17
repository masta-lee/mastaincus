//go:build linux

package provisioning

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestCompatibilityStartingDaemonRequiresCurrentExecutable(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("root-owned service receipt; native CI")
	}
	ctx := context.Background()
	pidPath := filepath.Join(t.TempDir(), "incusd.pid")
	binary, err := os.Readlink("/proc/self/exe")
	if err != nil {
		t.Fatal(err)
	}
	f, err := os.Open("/proc/self/exe")
	if err != nil {
		t.Fatal(err)
	}
	hash, err := hashCompatReader(ctx, f)
	f.Close()
	if err != nil {
		t.Fatal(err)
	}
	if pid, err := compatStartingDaemon(ctx, pidPath, binary, hash); err != nil || pid != 0 {
		t.Fatal("absent PID", pid, err)
	}
	if err := os.WriteFile(pidPath, []byte(strconv.Itoa(os.Getpid())), 0600); err != nil {
		t.Fatal(err)
	}
	if pid, err := compatStartingDaemon(ctx, pidPath, binary, hash); err != nil || pid != os.Getpid() {
		t.Fatal("current process lost", pid, err)
	}
	if _, err := compatStartingDaemon(ctx, pidPath, binary, strings.Repeat("0", 64)); err == nil {
		t.Fatal("wrong content accepted")
	}
	if _, err := compatStartingDaemon(ctx, pidPath, "/unexpected", hash); err == nil {
		t.Fatal("reused PID accepted as daemon")
	}
	if err := os.Chmod(pidPath, 0666); err != nil {
		t.Fatal(err)
	}
	if _, err := compatStartingDaemon(ctx, pidPath, binary, hash); err == nil {
		t.Fatal("unsafe service receipt accepted")
	}
	ctx, cancel := context.WithCancel(ctx)
	cancel()
	if err := waitCompatReady(ctx, hash); err == nil {
		t.Fatal("cancelled readiness accepted")
	}
}

func TestCompatibilityObservationLocksRejectBusyOrUnsafeFiles(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("root-owned read-only locks; native CI")
	}
	directory, err := os.MkdirTemp("/root", "incudal-compat-observation-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(directory)
	path := filepath.Join(directory, "original.lock")
	if release, err := readOnlyCompatibilityLock(directory, "original.lock"); err == nil || release != nil {
		t.Fatal("missing observation lock accepted")
	}
	if _, err := os.Lstat(path); !os.IsNotExist(err) {
		t.Fatal("read-only observation created a lock", err)
	}
	if err = os.WriteFile(path, nil, 0600); err != nil {
		t.Fatal(err)
	}
	release, err := readOnlyCompatibilityLock(directory, "original.lock")
	if err != nil {
		t.Fatal(err)
	}
	if extra, err := readOnlyCompatibilityLock(directory, "original.lock"); err == nil || extra != nil {
		t.Fatal("busy maintenance lock accepted")
	}
	release()
	if err = os.Chmod(path, 0644); err != nil {
		t.Fatal(err)
	}
	if extra, err := readOnlyCompatibilityLock(directory, "original.lock"); err == nil || extra != nil {
		t.Fatal("publicly readable lock accepted")
	}
	if err = os.Chmod(path, 0600); err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(path, []byte("occupied"), 0600); err != nil {
		t.Fatal(err)
	}
	if extra, err := readOnlyCompatibilityLock(directory, "original.lock"); err == nil || extra != nil {
		t.Fatal("nonempty lock accepted")
	}
	if err = os.WriteFile(path, nil, 0600); err != nil {
		t.Fatal(err)
	}
	if err = os.Link(path, filepath.Join(directory, "alias.lock")); err != nil {
		t.Fatal(err)
	}
	if extra, err := readOnlyCompatibilityLock(directory, "original.lock"); err == nil || extra != nil {
		t.Fatal("multiply linked lock accepted")
	}
	if err = os.Remove(filepath.Join(directory, "alias.lock")); err != nil {
		t.Fatal(err)
	}
	if err = os.Symlink(path, filepath.Join(directory, "symlink.lock")); err != nil {
		t.Fatal(err)
	}
	if extra, err := readOnlyCompatibilityLock(directory, "symlink.lock"); err == nil || extra != nil {
		t.Fatal("symlink lock accepted")
	}
}

func TestCompatibilityServiceContinuationRetainsOriginalGeneration(t *testing.T) {
	journal := compatJournal{Version: 1, Phase: "verified", RequestID: "original", HostIdentity: "host", NewHash: strings.Repeat("a", 64)}
	receipt := agentMaintenanceReceipt{Version: 2, Kind: "services", Phase: "applying", RequestID: journal.RequestID, IdentityHash: journal.HostIdentity, Architecture: runtime.GOARCH}
	for _, phase := range []string{"preparing", "applying", "verifying"} {
		receipt.Phase = phase
		if !compatibilityServiceTarget(journal, &receipt) {
			t.Fatal("original service generation lost during Agent replacement")
		}
	}
	for _, change := range []agentMaintenanceReceipt{{}, {Version: 2, Kind: "packages", Phase: "applying"}, {Version: 2, Kind: "services", Phase: "finished"},
		{Version: 2, Kind: "services", Phase: "unknown"}, {Version: 2, Kind: "services", Phase: "applying", RequestID: "different", IdentityHash: "host", Architecture: runtime.GOARCH},
		{Version: 2, Kind: "services", Phase: "applying", RequestID: "original", IdentityHash: "different", Architecture: runtime.GOARCH}} {
		if compatibilityServiceTarget(journal, &change) {
			t.Fatal("unrelated or completed owner retained an old generation")
		}
	}
	if compatibilityServiceTarget(journal, nil) {
		t.Fatal("absent service owner acquired authority")
	}
}
func TestCompatibilityRejectsPublishedBinaryWithOldRunningInode(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("root-owned process evidence")
	}
	directory := t.TempDir()
	binary, pidPath := filepath.Join(directory, "incusd"), filepath.Join(directory, "incusd.pid")
	old, err := os.ReadFile("/bin/sleep")
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(binary, old, 0755); err != nil {
		t.Fatal(err)
	}
	process := exec.Command(binary, "30")
	// Alpine's /bin/sleep is a BusyBox applet selected by argv[0]. Retain
	// that identity after copying it to the disposable Incus-named fixture.
	process.Args[0] = "sleep"
	if err = process.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = process.Process.Kill(); _ = process.Wait() }()
	if err = os.WriteFile(pidPath, []byte(strconv.Itoa(process.Process.Pid)), 0600); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if pid, err := compatStartingDaemon(ctx, pidPath, binary, compatHash(old)); err != nil || pid != process.Process.Pid {
		t.Fatal("original running inode not confirmed", pid, err)
	}
	newBytes, err := os.ReadFile("/bin/true")
	if err != nil {
		t.Fatal(err)
	}
	if compatHash(newBytes) == compatHash(old) {
		newBytes = append(newBytes, []byte("changed fixture bytes")...)
	}
	staged := filepath.Join(directory, "staged")
	if err = os.WriteFile(staged, newBytes, 0755); err != nil {
		t.Fatal(err)
	}
	if err = os.Rename(staged, binary); err != nil {
		t.Fatal(err)
	}
	if _, err = compatStartingDaemon(ctx, pidPath, binary, compatHash(newBytes)); err == nil {
		t.Fatal("installed new bytes must not attest to the old running executable")
	}
}

func TestCompatibilityRetiresOnlyExitedPIDReceipt(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("root-owned service receipt; native CI")
	}
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "incusd.pid")
	if err := retireExitedCompatPID(ctx, path, strings.Repeat("0", 64)); err != nil {
		t.Fatal("absent receipt", err)
	}
	if err := os.WriteFile(path, []byte(strconv.Itoa(os.Getpid())), 0600); err != nil {
		t.Fatal(err)
	}
	if err := retireExitedCompatPID(ctx, path, strings.Repeat("0", 64)); err == nil {
		t.Fatal("live reused PID receipt removed")
	}
	command := exec.Command("/bin/true")
	if err := command.Start(); err != nil {
		t.Fatal(err)
	}
	defer command.Wait()
	deadline := time.Now().Add(5 * time.Second)
	for {
		stat, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", command.Process.Pid))
		if err != nil {
			t.Fatal(err)
		}
		at := strings.LastIndex(string(stat), ") ")
		if at >= 0 && strings.HasPrefix(string(stat)[at+2:], "Z ") {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("fixture child did not become zombie")
		}
		time.Sleep(10 * time.Millisecond)
	}
	if err := os.WriteFile(path, []byte(strconv.Itoa(command.Process.Pid)), 0600); err != nil {
		t.Fatal(err)
	}
	if err := retireExitedCompatPID(ctx, path, strings.Repeat("0", 64)); err != nil {
		t.Fatal("unchanged zombie receipt blocked service restart", err)
	}
	if _, err := os.Lstat(path); !os.IsNotExist(err) {
		t.Fatal("zombie receipt retained", err)
	}
	if err := os.WriteFile(path, []byte(strconv.Itoa(command.Process.Pid)), 0666); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0666); err != nil {
		t.Fatal(err)
	}
	if err := retireExitedCompatPID(ctx, path, strings.Repeat("0", 64)); err == nil {
		t.Fatal("unsafe exited receipt removed")
	}
}

func TestCompatPermitAndGuestIdentity(t *testing.T) {
	for _, versions := range [][2]string{{"7.0.1", "7.6.0"}, {"7.0.2", "7.6.0"}, {"", ""}, {"7.6.0", "7.0.1"}, {"7.6.0", "7.0.2"}} {
		if compatRollbackSafe(compatJournal{OldVersion: versions[0], NewVersion: versions[1]}) {
			t.Fatal("unsafe schema downgrade accepted", versions)
		}
	}
	if !compatRollbackSafe(compatJournal{OldVersion: "7.6.0", NewVersion: "7.6.0"}) {
		t.Fatal("same-version rollback refused")
	}
	if !compatSourceVersion("7.6") || !compatRollbackSafe(compatJournal{OldVersion: "7.6", NewVersion: "7.6.0"}) || compatSourceVersion("7.6.1") {
		t.Fatal("exact upstream version alias must retain same-version rollback without accepting unknown patches")
	}
	if !compatSourceVersion("7.0.2") || compatSourceVersion("7.0.3") || compatSourceVersion("7.1.0") {
		t.Fatal("reviewed stable Alpine source must not accept an unvalidated Incus series")
	}
	good := &CompatPermit{RequestID: "11111111-1111-4111-8111-111111111111", HostIdentity: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", ExpiresAt: time.Now().Add(60 * time.Second).UTC().Format(time.RFC3339Nano)}
	if !validCompatPermit(good) || validCompatPermit(nil) {
		t.Fatal("permit validation")
	}
	for _, v := range []CompatPermit{{}, {RequestID: good.RequestID, HostIdentity: good.HostIdentity, ExpiresAt: time.Now().Add(-time.Second).Format(time.RFC3339Nano)}} {
		if validCompatPermit(&v) {
			t.Fatal("expired/missing permit accepted")
		}
	}
	a := []compatGuest{{Name: "one", Status: "Running", Config: map[string]string{"volatile.uuid": "original"}}}
	if !sameCompatGuests(a, a) || sameCompatGuests(a, []compatGuest{{Name: "one", Status: "Running", Config: map[string]string{"volatile.uuid": "other"}}}) {
		t.Fatal("guest identity must be preserved")
	}
	if !compatibleCurrentGuests(a, []compatGuest{{Name: "one", Status: "Stopped", Config: map[string]string{"volatile.uuid": "original"}}}) || compatibleCurrentGuests([]compatGuest{{Name: "one", Status: "Stopped", Config: map[string]string{"volatile.uuid": "original"}}}, a) {
		t.Fatal("new expiry stop respected without resurrecting guest")
	}
	if _, e := compatProcessStart(os.Getpid()); e != nil {
		t.Fatal(e)
	}
}
func TestEmbeddedCompatibilityPayload(t *testing.T) {
	if os.Getenv("INCUDAL_COMPAT_PAYLOAD_TEST") != "1" {
		t.Skip("release payload only")
	}
	b, e := compatibilityBinary()
	if e != nil || len(b) < 1000000 {
		t.Fatal("payload", e)
	}
}
func TestCompatibilityEmptyAndActiveOperations(t *testing.T) {
	for _, response := range []string{`{"type":"sync","status_code":200,"metadata":{}}`, `{"type":"sync","status_code":200,"metadata":{"success":[{"status":"Success"}]}}`} {
		if !compatOperationsIdle([]byte(response)) {
			t.Fatal("idle response rejected")
		}
	}
	for _, response := range []string{"", `{}`, `{"type":"error","status_code":500,"metadata":{}}`, `{"type":"sync","status_code":200,"metadata":null}`, `{"type":"sync","status_code":200,"metadata":{"running":[{"status":"Running"}]}}`, `{"type":"sync","status_code":200,"metadata":{"unknown":[{}]}}`} {
		if compatOperationsIdle([]byte(response)) {
			t.Fatal("unconfirmed response accepted")
		}
	}
}
func TestNativeCompatibilityAutomaticReload(t *testing.T) {
	if os.Getenv("INCUDAL_SYSINFO_COMPAT_TEST") != "disposable" {
		t.Skip("disposable Alpine root only")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 240*time.Second)
	defer cancel()
	before, e := compatGuests(ctx)
	if e != nil || len(before) != 1 || before[0].Name != "native-sysinfo" {
		t.Fatal("disposable guest scope", e)
	}
	if empty, err := localHostMaintenanceEmpty(ctx); err != nil || empty {
		t.Fatal("actual occupied all-project inventory cannot request empty-host maintenance", err)
	}
	// The fixture launched a real original daemon rather than OpenRC. Record
	// that actual PID as an installed service would, without replacing the guest.
	raw, e := os.ReadFile("/run/incus/incusd.pid")
	if e != nil {
		t.Fatal(e)
	}
	part := strings.TrimSpace(string(raw))
	pid, e := strconv.Atoi(part)
	exe, _ := os.Readlink("/proc/" + part + "/exe")
	cgroup, _ := os.ReadFile("/proc/" + part + "/cgroup")
	var state struct {
		PID int `json:"pid"`
	}
	data, readErr := run(ctx, "incus", "query", "/1.0/instances/native-sysinfo/state")
	if e != nil || pid < 2 || exe != "/usr/sbin/incusd" || readErr != nil || json.Unmarshal(data, &state) != nil || pid == state.PID || strings.Contains(string(cgroup), "lxc.monitor.") {
		t.Fatal("original daemon pid")
	}
	if e = os.MkdirAll("/var/lib/incudal-agent", 0700); e != nil {
		t.Fatal(e)
	}
	if e = os.WriteFile("/run/incus/incusd.pid", []byte(strconv.Itoa(pid)), 0600); e != nil {
		t.Fatal(e)
	}
	p := &CompatPermit{RequestID: "11111111-1111-4111-8111-111111111111", HostIdentity: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", ExpiresAt: time.Now().Add(240 * time.Second).UTC().Format(time.RFC3339Nano)}
	for _, g := range before {
		p.Guests = append(p.Guests, CompatGuestPermit{Name: g.Name, UUID: g.Config["volatile.uuid"], State: g.Status})
	}
	if os.Getenv("INCUDAL_COMPAT_RELOAD_SCENARIO") == "previous-generation" {
		original, readErr := os.ReadFile("/usr/sbin/incusd")
		start, startErr := compatProcessStart(pid)
		if readErr != nil || startErr != nil {
			t.Fatal("previous generation fixture", readErr, startErr)
		}
		if e = os.WriteFile(compatBackupPath, original, 0700); e != nil {
			t.Fatal(e)
		}
		j := compatJournal{Version: 1, OldHash: compatHash(original), NewHash: compatHash(original), PID: pid, ProcessStart: start, RequestID: p.RequestID, HostIdentity: p.HostIdentity, Phase: "verified", Guests: before}
		if e = saveCompatJournal(j); e != nil {
			t.Fatal(e)
		}
		beforeLegacy, readErr := os.ReadFile(compatJournalPath)
		legacy := *p
		legacy.BinaryHash = j.NewHash
		if readErr != nil {
			t.Fatal(readErr)
		}
		if e = prepareIncusCompatibility(ctx, &legacy); e != nil {
			t.Fatal("old controller's exact installed-generation recovery", e)
		}
		afterLegacy, readErr := os.ReadFile(compatJournalPath)
		if readErr != nil || string(beforeLegacy) != string(afterLegacy) {
			t.Fatal("same-generation recovery rewrote the original journal")
		}
		if current, readErr := os.ReadFile("/run/incus/incusd.pid"); readErr != nil || strings.TrimSpace(string(current)) != strconv.Itoa(pid) {
			t.Fatal("old generation recovery changed the running original daemon")
		}
		if current, err := compatProcessStart(pid); err != nil || current != start {
			t.Fatal("old generation recovery replaced the original process identity", err)
		}
	}
	if os.Getenv("INCUDAL_COMPAT_RELOAD_SCENARIO") == "prepared-resume" {
		original, readErr := os.ReadFile("/usr/sbin/incusd")
		fixed, payloadErr := compatibilityBinary()
		start, startErr := compatProcessStart(pid)
		if readErr != nil || payloadErr != nil || startErr != nil {
			t.Fatal("prepared fixture", readErr, payloadErr, startErr)
		}
		if e = os.WriteFile(compatBackupPath, original, 0700); e != nil {
			t.Fatal(e)
		}
		j := compatJournal{Version: 1, OldHash: compatHash(original), NewHash: compatHash(fixed), PID: pid, ProcessStart: start, RequestID: p.RequestID, HostIdentity: p.HostIdentity, Phase: "prepared", Guests: before}
		if e = saveCompatJournal(j); e != nil {
			t.Fatal(e)
		}
		if e = replaceCompatBinary(fixed); e != nil {
			t.Fatal(e)
		}
		if e = prepareIncusCompatibility(ctx, p); e != nil {
			t.Fatal("prepared recovery", e)
		}
		current, _ := os.ReadFile("/usr/sbin/incusd")
		if compatHash(current) != j.OldHash {
			t.Fatal("prepared recovery did not restore original binary")
		}
	}
	if os.Getenv("INCUDAL_COMPAT_RELOAD_SCENARIO") == "rollback-retry" {
		// Fail the actual OpenRC start_pre hook once. An already-started network
		// dependency can ignore a missing interfaces file and is not a reliable
		// failure injection. Restore the exact original script before retry.
		path := "/etc/init.d/incusd"
		original, readErr := os.ReadFile(path)
		if readErr != nil {
			t.Fatal(readErr)
		}
		if e = os.WriteFile(path, append(append([]byte{}, original...), []byte("\nstart_pre() { return 1; }\n")...), 0755); e != nil {
			t.Fatal(e)
		}
		e = prepareIncusCompatibility(ctx, p)
		if restoreErr := os.WriteFile(path, original, 0755); restoreErr != nil {
			t.Fatal(restoreErr)
		}
		if e == nil {
			t.Fatal("failed service startup reported success")
		}
		t.Log("injected startup result", e)
		journalData, readErr := os.ReadFile(compatJournalPath)
		var j compatJournal
		if readErr != nil || json.Unmarshal(journalData, &j) != nil || j.Phase != "rolling-back" && j.Phase != "reloading" {
			t.Fatal("failed service lost durable reload intent", readErr)
		}
		if compatRollbackSafe(j) {
			if e = prepareIncusCompatibility(ctx, p); e == nil || !strings.Contains(e.Error(), "rolled back; retry pending") {
				t.Fatal("automatic rollback", e)
			}
			current, _ := os.ReadFile("/usr/sbin/incusd")
			if compatHash(current) != j.OldHash {
				t.Fatal("rollback binary not restored")
			}
		} else {
			current, _ := os.ReadFile("/usr/sbin/incusd")
			if compatHash(current) != j.NewHash {
				t.Fatal("cross-version retry lost verified candidate")
			}
			if e = prepareIncusCompatibility(ctx, p); e != nil {
				t.Fatal("schema-safe forward retry", e)
			}
		}
		restored, readErr := compatGuests(ctx)
		if readErr != nil || !sameCompatGuests(before, restored) {
			t.Fatal("rollback changed guest", readErr)
		}
	}
	for {
		e = prepareIncusCompatibility(ctx, p)
		if e == nil || !strings.Contains(e.Error(), "waits for active operations") {
			break
		}
		// A recovered original daemon can still be settling its real Incus
		// operations. Exercise the same bounded retry as the Agent; do not
		// cancel operations or waive the product's idle requirement.
		select {
		case <-ctx.Done():
			diagnosticCtx, stop := context.WithTimeout(context.Background(), 5*time.Second)
			operations, _ := run(diagnosticCtx, "incus", "query", "/1.0/operations?recursion=1&all-projects=true")
			stop()
			t.Log("disposable operations", string(operations))
			t.Fatal("automatic reload did not become idle", ctx.Err())
		case <-time.After(time.Second):
		}
	}
	if e != nil {
		t.Fatal("automatic reload", e)
	}
	after, e := compatGuests(ctx)
	if e != nil || !sameCompatGuests(before, after) {
		t.Fatal("guest changed", e)
	}
	if e = prepareIncusCompatibility(ctx, p); e != nil {
		t.Fatal("idempotency", e)
	}
	if os.Getenv("INCUDAL_COMPAT_RELOAD_SCENARIO") == "previous-generation" {
		previous, readErr := os.ReadFile(compatBackupPath)
		if readErr != nil {
			t.Fatal(readErr)
		}
		archived, readErr := os.ReadFile(compatBackupPath + "." + compatHash(previous))
		if readErr != nil || compatHash(archived) != compatHash(previous) {
			t.Fatal("previous rollback archive not preserved", readErr)
		}
	}
}
func TestNativeCompatibilityEmptyPoolReload(t *testing.T) {
	if os.Getenv("INCUDAL_SYSINFO_COMPAT_TEST") != "disposable" || os.Getenv("INCUDAL_COMPAT_RELOAD_SCENARIO") != "empty-pool" {
		t.Skip("disposable empty pool only")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
	defer cancel()
	rows, err := compatGuests(ctx)
	if err != nil || len(rows) != 0 {
		t.Fatal("pool not empty", err)
	}
	for {
		raw, queryErr := run(ctx, "incus", "query", "--raw", "/1.0/operations?recursion=1&all-projects=true")
		if queryErr != nil {
			t.Fatal(queryErr)
		}
		var response struct {
			Metadata map[string][]json.RawMessage `json:"metadata"`
		}
		if json.Unmarshal(raw, &response) != nil {
			t.Fatal("empty-pool response invalid")
		}
		if len(response.Metadata) == 0 {
			if !compatOperationsIdle(raw) {
				t.Fatal("real empty envelope rejected")
			}
			plain, queryErr := run(ctx, "incus", "query", "/1.0/operations?recursion=1&all-projects=true")
			if queryErr != nil || len(strings.TrimSpace(string(plain))) != 0 {
				t.Fatal("real suppressed empty query response", queryErr)
			}
			break
		}
		select {
		case <-ctx.Done():
			t.Fatal("fixture setup operations did not settle")
		case <-time.After(time.Second):
		}
	}
	p := &CompatPermit{RequestID: "11111111-1111-4111-8111-111111111111", HostIdentity: strings.Repeat("a", 64), ExpiresAt: time.Now().Add(240 * time.Second).UTC().Format(time.RFC3339Nano)}
	oldBinary, err := os.ReadFile("/usr/sbin/incusd")
	if err != nil {
		t.Fatal(err)
	}
	newBinary, err := compatibilityBinary()
	if err != nil {
		t.Fatal(err)
	}
	if compatHash(oldBinary) != compatHash(newBinary) {
		// Model an atomic publication that never reloaded the original daemon.
		// No customer is created and no database migration has been performed.
		if err = replaceCompatBinary(newBinary); err != nil {
			t.Fatal(err)
		}
		refusal := prepareIncusCompatibility(ctx, p)
		restore := replaceCompatBinary(oldBinary)
		if restore != nil {
			t.Fatal("restore unpublished fixture binary", restore)
		}
		if refusal == nil {
			t.Fatal("old running daemon accepted as activated new binary")
		}
		if _, err = os.Lstat(compatJournalPath); !os.IsNotExist(err) {
			t.Fatal("unloaded binary must not mint a verified compatibility journal", err)
		}
		t.Log("PASS real Incus: published candidate with original running inode is refused before activation receipt")
	}
	if err = prepareIncusCompatibility(ctx, p); err != nil {
		t.Fatal("empty pool automatic reload", err)
	}
	if err = prepareIncusCompatibility(ctx, p); err != nil {
		t.Fatal("empty pool idempotency", err)
	}
	status, request, _ := incusCompatibilityStatus(ctx)
	if status != "verified" || request != p.RequestID {
		t.Fatal("empty pool receipt missing")
	}
	if empty, err := localHostMaintenanceEmpty(ctx); err != nil || !empty {
		t.Fatal("actual all-projects empty inventory", err)
	}
	manifest, err := compatibilityMetadata()
	if err != nil {
		t.Fatal(err)
	}
	pid, err := compatStartingDaemon(ctx, "/run/incus/incusd.pid", "/usr/sbin/incusd", manifest.SHA256)
	if err != nil || pid < 2 {
		t.Fatal("exact activated daemon unavailable", pid, err)
	}
	beforeReceipt, err := os.ReadFile(compatJournalPath)
	if err != nil {
		t.Fatal(err)
	}
	verified := incusCompatibilityVerified(ctx)
	if verified == nil || verified.Version != 1 || verified.Phase != "verified" || verified.RequestID != p.RequestID || verified.HostIdentity != p.HostIdentity ||
		verified.BinaryHash != manifest.SHA256 || len(verified.Guests) != 0 {
		t.Fatal("read-only installed generation proof missing", verified)
	}
	afterReceipt, err := os.ReadFile(compatJournalPath)
	if err != nil || string(beforeReceipt) != string(afterReceipt) {
		t.Fatal("read-only observation rewrote the original journal")
	}
	for _, lock := range [][2]string{{maintenanceRoot, "maintenance.lock"}, {"/var/lib/incudal-agent", "provisioning-tools.lock"}} {
		release, err := readOnlyCompatibilityLock(lock[0], lock[1])
		if err != nil {
			t.Fatal("observation fixture lock", err)
		}
		proof := incusCompatibilityVerified(ctx)
		release()
		if proof != nil {
			t.Fatal("busy operation minted a baseline proof")
		}
	}
	wrongTarget := *p
	wrongTarget.BinaryHash = strings.Repeat("f", 64)
	if err = prepareIncusCompatibility(ctx, &wrongTarget); err == nil {
		t.Fatal("wrong explicit target was installed")
	}
	afterReceipt, err = os.ReadFile(compatJournalPath)
	if err != nil || string(beforeReceipt) != string(afterReceipt) {
		t.Fatal("wrong target rewrote the original maintenance journal")
	}
	var invalidReceipt compatJournal
	if err = json.Unmarshal(beforeReceipt, &invalidReceipt); err != nil {
		t.Fatal(err)
	}
	for _, phase := range []string{"prepared", "reloading", "rolling-back", "rolled-back"} {
		invalidReceipt.Phase = phase
		if err = saveCompatJournal(invalidReceipt); err != nil {
			t.Fatal(err)
		}
		if incusCompatibilityVerified(ctx) != nil {
			t.Fatal("uncompleted generation received a verified observation", phase)
		}
	}
	invalidReceipt.Phase, invalidReceipt.OldHash = "rolled-back", manifest.SHA256
	if err = saveCompatJournal(invalidReceipt); err != nil {
		t.Fatal(err)
	}
	rolledBack := incusCompatibilityVerified(ctx)
	if rolledBack == nil || rolledBack.Phase != "rolled-back" || rolledBack.BinaryHash != manifest.SHA256 {
		t.Fatal("verified rolled-back executable baseline missing", rolledBack)
	}
	if err = os.WriteFile(compatJournalPath, beforeReceipt, 0600); err != nil {
		t.Fatal(err)
	}
	canceled, cancelObservation := context.WithCancel(ctx)
	cancelObservation()
	if incusCompatibilityVerified(canceled) != nil {
		t.Fatal("canceled observation received authority")
	}
	start, err := compatProcessStart(pid)
	if err != nil {
		t.Fatal(err)
	}
	process, err := os.FindProcess(pid)
	if err != nil {
		t.Fatal(err)
	}
	if err = process.Signal(syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	if err = waitCompatDaemonExit(ctx, pid, start); err != nil {
		t.Fatal(err)
	}
	status, request, _ = incusCompatibilityStatus(ctx)
	if status == "verified" || request != p.RequestID {
		t.Fatal("dead daemon inherited verified status", status, request)
	}
	if err = prepareIncusCompatibility(ctx, p); err != nil {
		t.Fatal("later daemon exit automatic recovery", err)
	}
	status, request, _ = incusCompatibilityStatus(ctx)
	if status != "verified" || request != p.RequestID {
		t.Fatal("same-permit daemon recovery not verified")
	}
	t.Log("PASS later exact daemon exit: stale status refused, original permit restarts same binary and verifies empty pool")
	// Replace only the same bytes of a real mapped host library in this
	// disposable root. The old daemon retains its deleted mapping until the
	// authorized graceful reload; no guest or library content is changed.
	library, err := filepath.EvalSymlinks("/usr/lib/liblxc.so.1")
	if err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(library)
	if err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(library)
	if err != nil {
		t.Fatal(err)
	}
	file, err := os.CreateTemp(filepath.Dir(library), ".incudal-library-fixture-*")
	if err != nil {
		t.Fatal(err)
	}
	if err = file.Chmod(info.Mode().Perm()); err == nil {
		_, err = file.Write(data)
	}
	if err == nil {
		err = file.Sync()
	}
	closeErr := file.Close()
	if err != nil || closeErr != nil {
		t.Fatal("library fixture publication", err, closeErr)
	}
	if err = os.Rename(file.Name(), library); err != nil {
		t.Fatal(err)
	}
	status, request, _ = incusCompatibilityStatus(ctx)
	if status != "needed" || request != p.RequestID {
		t.Fatal("old mapped host library accepted as activated", status)
	}
	if baseline := incusCompatibilityVerified(ctx); baseline == nil || baseline.BinaryHash != manifest.SHA256 {
		t.Fatal("pending library activation must not hide the exact installed generation")
	}
	if err = prepareIncusCompatibility(ctx, p); err != nil {
		t.Fatal("mapped host library reload checkpoint", err)
	}
	// Model an Agent process exit after the original service writer checkpointed
	// the same-binary Incus reload. The resume must use that writer, not reapply
	// service operations or switch to an unrelated candidate.
	identityPath := "/etc/incudal-onboarding-id"
	if _, err := os.Lstat(identityPath); os.IsNotExist(err) {
		if err := os.WriteFile(identityPath, []byte(maintenanceTestNode+"\n"), 0600); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Remove(identityPath) })
	}
	ownerPath := filepath.Join(maintenanceRoot, agentMaintenanceJournal)
	originalOwner, ownerErr := os.ReadFile(ownerPath)
	if ownerErr != nil && !os.IsNotExist(ownerErr) {
		t.Fatal(ownerErr)
	}
	servicePermit := *p
	servicePermit.Purpose, servicePermit.BinaryHash, servicePermit.ObservationHash = "host-service-security", manifest.SHA256, strings.Repeat("b", 64)
	servicePermit.ExpiresAt = time.Now().Add(time.Minute).UTC().Format(time.RFC3339Nano)
	receipt, err := newAgentMaintenanceReceipt("services", p.RequestID, p.HostIdentity,
		map[string]any{"observationHash": servicePermit.ObservationHash, "pending": []string{"dns"}})
	if err != nil {
		t.Fatal(err)
	}
	held, release, err := acquireMaintenance(ctx)
	if err != nil {
		t.Fatal(err)
	}
	err = saveAgentMaintenanceReceipt(held, receipt)
	release()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		current, err := readAgentMaintenanceReceipt()
		if err != nil || current == nil || current.PrepareHash != receipt.PrepareHash {
			t.Error("native fixture writer changed unexpectedly", err)
			return
		}
		if os.IsNotExist(ownerErr) {
			_ = os.Remove(ownerPath)
		} else if err := os.WriteFile(ownerPath, originalOwner, 0600); err != nil {
			t.Error("restore original disposable owner", err)
		}
	})
	intent := &agentServiceIntent{RequestID: p.RequestID, HostIdentity: p.HostIdentity, ObservationHash: servicePermit.ObservationHash}
	if err = resumeAgentServiceIncusMaintenance(ctx, intent, &servicePermit); err != nil {
		t.Fatal("original interrupted service Incus reload", err)
	}
	retained, err := readAgentMaintenanceReceipt()
	if err != nil || retained.Phase != "applying" || retained.PrepareHash != receipt.PrepareHash || string(retained.Plan) != string(receipt.Plan) {
		t.Fatal("Incus resume replanned or falsely completed the original services writer", err)
	}
	status, request, _ = incusCompatibilityStatus(ctx)
	if status != "verified" || request != p.RequestID {
		t.Fatal("mapped library reload not confirmed", status)
	}
	t.Log("PASS actual mapped LXC library replacement: original interrupted service writer resumes only its exact Incus reload; loaded code confirmed, original service checkpoint retained")
}
