//go:build linux

package provisioning

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"syscall"
	"testing"
	"time"
)

func nativeGatewayDNSFixtureProcessDiagnostic(pid int) string {
	result := fmt.Sprintf("pid=%d", pid)
	for _, part := range []string{"stat", "wchan"} {
		data, err := os.ReadFile(fmt.Sprintf("/proc/%d/%s", pid, part))
		result += fmt.Sprintf(" %s=%q error=%v", part, data, err)
	}
	return result
}

func reapNativeGatewayDNSFixtureProcess(ctx context.Context, pid int, start string) error {
	return reapNativeGatewayDNSFixtureProcessWithReader(ctx, pid, start, compatProcessStart)
}

func reapNativeGatewayDNSFixtureProcessWithReader(ctx context.Context, pid int, start string, readStart func(int) (string, error)) error {
	for {
		current, err := readStart(pid)
		// /proc can open successfully, then fail its read with ESRCH after the
		// supervisor reaps this exact child. Re-observe its identity once; a
		// valid changed start is never retried or reaped.
		if err != nil && !os.IsNotExist(err) {
			current, err = readStart(pid)
		}
		if os.IsNotExist(err) {
			return nil // The original supervisor already reaped its own child.
		}
		if err != nil || current != start {
			return fmt.Errorf("fixture process identity changed before reaping: pid=%d expected=%q current=%q read-error=%v", pid, start, current, err)
		}
		var status syscall.WaitStatus
		waited, err := syscall.Wait4(pid, &status, syscall.WNOHANG, nil)
		if err == syscall.EINTR {
			continue
		}
		if err == nil && waited == pid {
			return nil
		}
		if err != nil && err != syscall.ECHILD {
			return err
		}
		// ECHILD is expected while Python is still owned by the supervisor.
		// Once stop exits that parent, this subreaper adopts the exact child.
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(5 * time.Millisecond):
		}
	}
}

func TestNativeGatewayDNSFixtureProcReadAfterExit(t *testing.T) {
	binary, err := exec.LookPath("sleep")
	if err != nil {
		t.Fatal(err)
	}
	pid, err := syscall.ForkExec(binary, []string{binary, "60"}, &syscall.ProcAttr{Env: os.Environ(), Files: []uintptr{0, 1, 2}})
	if err != nil {
		t.Fatal(err)
	}
	start, err := compatProcessStart(pid)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if current, err := compatProcessStart(pid); err == nil && current == start {
			_ = syscall.Kill(pid, syscall.SIGKILL)
			var status syscall.WaitStatus
			_, _ = syscall.Wait4(pid, &status, 0, nil)
		}
	})
	handle, err := os.Open(fmt.Sprintf("/proc/%d/stat", pid))
	if err != nil {
		t.Fatal(err)
	}
	defer handle.Close()
	if err := syscall.Kill(pid, syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	var status syscall.WaitStatus
	if waited, err := syscall.Wait4(pid, &status, 0, nil); err != nil || waited != pid {
		t.Fatal("original parent did not reap its own child", waited, err)
	}
	_, readError := io.ReadAll(handle)
	if readError == nil || os.IsNotExist(readError) {
		t.Fatal("expected the actual opened /proc read-after-reap race", readError)
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	reads := 0
	readStart := func(pid int) (string, error) {
		reads++
		if reads == 1 {
			return "", readError
		}
		return compatProcessStart(pid)
	}
	if err := reapNativeGatewayDNSFixtureProcessWithReader(ctx, pid, start, readStart); err != nil || reads != 2 {
		t.Fatal("verified original exit was rejected", reads, err)
	}
}

func TestNativeGatewayDNSFixtureReadFailureIdentity(t *testing.T) {
	for _, scenario := range []string{"changed-start", "persistent-error", "live-cancelled"} {
		t.Run(scenario, func(t *testing.T) {
			binary, err := exec.LookPath("sleep")
			if err != nil {
				t.Fatal(err)
			}
			pid, err := syscall.ForkExec(binary, []string{binary, "60"}, &syscall.ProcAttr{Env: os.Environ(), Files: []uintptr{0, 1, 2}})
			if err != nil {
				t.Fatal(err)
			}
			start, err := compatProcessStart(pid)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				if current, err := compatProcessStart(pid); err == nil && current == start {
					_ = syscall.Kill(pid, syscall.SIGKILL)
					var status syscall.WaitStatus
					_, _ = syscall.Wait4(pid, &status, 0, nil)
				}
			})
			reads := 0
			readStart := func(pid int) (string, error) {
				reads++
				if reads == 1 || scenario == "persistent-error" {
					return "", syscall.ESRCH
				}
				if scenario == "changed-start" {
					return start + "0", nil
				}
				return compatProcessStart(pid)
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			if scenario == "live-cancelled" {
				cancel()
			}
			if err := reapNativeGatewayDNSFixtureProcessWithReader(ctx, pid, start, readStart); err == nil || syscall.Kill(pid, 0) != nil {
				t.Fatal("unproven identity or cancellation touched a live child", reads, err)
			}
		})
	}
}

func TestNativeGatewayDNSFixtureReapsOnlyPinnedChildren(t *testing.T) {
	for _, scenario := range []string{"exited", "changed-start", "cancelled"} {
		t.Run(scenario, func(t *testing.T) {
			binary, err := exec.LookPath("sleep")
			if err != nil {
				t.Fatal(err)
			}
			pid, err := syscall.ForkExec(binary, []string{binary, "60"}, &syscall.ProcAttr{Env: os.Environ(), Files: []uintptr{0, 1, 2}})
			if err != nil {
				t.Fatal(err)
			}
			start, err := compatProcessStart(pid)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				if current, err := compatProcessStart(pid); err == nil && current == start {
					_ = syscall.Kill(pid, syscall.SIGKILL)
					var status syscall.WaitStatus
					_, _ = syscall.Wait4(pid, &status, 0, nil)
				}
			})
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			defer cancel()
			requested := start
			if scenario == "exited" {
				if err := syscall.Kill(pid, syscall.SIGTERM); err != nil {
					t.Fatal(err)
				}
			} else if scenario == "changed-start" {
				requested += "0"
			} else {
				cancel()
			}
			err = reapNativeGatewayDNSFixtureProcess(ctx, pid, requested)
			if scenario == "exited" {
				if err != nil {
					t.Fatal(err)
				}
				var status syscall.WaitStatus
				if _, err := syscall.Wait4(pid, &status, syscall.WNOHANG, nil); err != syscall.ECHILD {
					t.Fatal("original child was not reaped", err)
				}
			} else if err == nil || syscall.Kill(pid, 0) != nil {
				t.Fatal("changed identity or cancellation touched a live child", err)
			}
		})
	}
}

func TestGatewayDNSOnlyReviewedHistoricalSources(t *testing.T) {
	for _, hash := range []string{gatewayDNSSecurityHelperHash, gatewayDNSLegacyHelperHash} {
		if !reviewedGatewayDNSHelper(hash) {
			t.Fatal("original reviewed source refused")
		}
	}
	for _, hash := range []string{"", gatewayDNSLegacyHelperHash[:63], "f" + gatewayDNSLegacyHelperHash[1:]} {
		if reviewedGatewayDNSHelper(hash) {
			t.Fatal("unknown or tampered helper accepted")
		}
	}
}

func TestNativeGatewayDNSPythonSecurityActivation(t *testing.T) {
	if os.Getenv("INCUDAL_SYSINFO_COMPAT_TEST") != "disposable" || os.Getenv("INCUDAL_COMPAT_RELOAD_SCENARIO") != "empty-pool" {
		t.Skip("disposable original OpenRC gateway DNS service only")
	}
	// The preceding package and clock fixtures retain completed writers for this
	// same node. Changing its identity would invalidate those original records.
	node, _, err := readLegacyWorldFile("/etc/incudal-onboarding-id", false)
	if err != nil || string(node) != "11111111-1111-4111-8111-111111111111\n" {
		t.Fatal("original empty-host fixture identity unavailable", err)
	}
	helperPath := "/out/gateway-dns-helper"
	expectedHelperHash := gatewayDNSSecurityHelperHash
	if os.Getenv("INCUDAL_GATEWAY_DNS_LEGACY_TEST") == "1" {
		helperPath = "/out/gateway-dns-legacy-helper"
		expectedHelperHash = gatewayDNSLegacyHelperHash
	}
	helper, err := os.ReadFile(helperPath)
	if err != nil {
		t.Fatal(err)
	}
	helperHash := sha256.Sum256(helper)
	if hex.EncodeToString(helperHash[:]) != expectedHelperHash {
		t.Fatal("native fixture is not the exact selected historical source")
	}
	for _, dir := range []string{"/usr/local/libexec", "/etc/wireguard"} {
		if err = os.MkdirAll(dir, 0755); err != nil {
			t.Fatal(err)
		}
	}
	// A literal endpoint never invokes wg set in this fixture. The original
	// daemon and supervisor are real; all private identity files stay unchanged.
	config := "[Interface]\nAddress = 10.253.240.2/32\nPrivateKey = AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=\n[Peer]\nPublicKey = AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI=\nAllowedIPs = 10.253.240.1/32\nEndpoint = 8.8.4.4:51820\nPersistentKeepalive = 25\n"
	for path, data := range map[string]string{"/usr/local/libexec/incudal-gateway-dns": string(helper), "/etc/init.d/incudal-gateway-dns": gatewayDNSSecurityUnit, "/etc/wireguard/incudal-mgmt.conf": config, "/etc/incudal-gateway-dns.json": "{}\n"} {
		mode := os.FileMode(0600)
		if path == "/usr/local/libexec/incudal-gateway-dns" || path == "/etc/init.d/incudal-gateway-dns" {
			mode = 0755
		}
		if err = os.WriteFile(path, []byte(data), mode); err != nil {
			t.Fatal(err)
		}
	}
	// Need net is a deployment dependency; this disposable loopback network is
	// already configured by the enclosing original runtime fixture.
	// OpenRC forks its supervisor. This dedicated test process must adopt and
	// reap that exact child so stop can finish before the next historical helper.
	if _, _, errno := syscall.Syscall6(syscall.SYS_PRCTL, 36, 1, 0, 0, 0, 0); errno != 0 {
		t.Fatal("fixture child-subreaper unavailable", errno)
	}
	cmd := exec.Command("/sbin/rc-service", "incudal-gateway-dns", "start")
	cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
	if err = cmd.Run(); err != nil {
		t.Fatal(err)
	}
	ownedSupervisor := 0
	ownedSupervisorStart := ""
	ownedPython, ownedPythonStart := 0, ""
	defer func() {
		// OpenRC 0.63.2 sleeps through signals for the original 10s respawn
		// delay plus 128ms per restart. Keep exact stop/reaping assertions
		// and the enclosing repeated native test's original 60s limit.
		cleanup, cancel := context.WithTimeout(context.Background(), 12*time.Second)
		defer cancel()
		reaped := make(chan error, 2)
		pending := 0
		for _, identity := range []struct {
			pid   int
			start string
		}{{ownedSupervisor, ownedSupervisorStart}, {ownedPython, ownedPythonStart}} {
			if identity.pid > 1 {
				pending++
				go func(pid int, start string) {
					reaped <- reapNativeGatewayDNSFixtureProcess(cleanup, pid, start)
				}(identity.pid, identity.start)
			}
		}
		cmd := exec.CommandContext(cleanup, "/sbin/rc-service", "incudal-gateway-dns", "stop")
		cmd.WaitDelay = time.Second
		if err := cmd.Run(); err != nil {
			supervisorStart, supervisorErr := compatProcessStart(ownedSupervisor)
			pythonStart, pythonErr := compatProcessStart(ownedPython)
			t.Logf("native stop process ancestry: self=%d supervisor=%s Python=%s", os.Getpid(), nativeGatewayDNSFixtureProcessDiagnostic(ownedSupervisor), nativeGatewayDNSFixtureProcessDiagnostic(ownedPython))
			t.Errorf("original fixture service stop failed: %v; supervisor %d start %q (%v); Python %d start %q (%v)", err, ownedSupervisor, supervisorStart, supervisorErr, ownedPython, pythonStart, pythonErr)
		}
		deadline := time.NewTimer(time.Second)
		defer deadline.Stop()
		for pending > 0 {
			select {
			case err := <-reaped:
				pending--
				if err != nil {
					t.Error("original fixture process not reaped", err)
				}
			case <-deadline.C:
				t.Error("original fixture owned processes still pending")
				return
			}
		}
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 40*time.Second)
	defer cancel()
	before, err := managedGatewayDNSProcess(ctx)
	if err != nil || before.pending {
		t.Fatal("original supervised Python identity unavailable", err)
	}
	ownedSupervisor = before.supervisor
	ownedSupervisorStart = before.supervisorStart
	ownedPython, ownedPythonStart = before.pid, before.start
	python, err := filepath.EvalSymlinks("/usr/bin/python3")
	if err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(python)
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(python+".security-test", data, 0755); err != nil {
		t.Fatal(err)
	}
	if err = os.Rename(python+".security-test", python); err != nil {
		t.Fatal(err)
	}
	if err = repairGatewayDNSPythonSecurity(ctx); err != nil {
		t.Fatal(err)
	}
	after, err := managedGatewayDNSProcess(ctx)
	if err != nil || after.pending || after.pid == before.pid || after.supervisor != before.supervisor || !reflect.DeepEqual(after.files, before.files) {
		t.Fatal("original supervisor did not load installed interpreter", err)
	}
	ownedPython, ownedPythonStart = after.pid, after.start
	if err = repairGatewayDNSPythonSecurity(ctx); err != nil {
		t.Fatal("idempotent current service", err)
	}
	if err = os.WriteFile("/usr/local/libexec/incudal-gateway-dns", append(append([]byte{}, helper...), []byte("# custom\n")...), 0755); err != nil {
		t.Fatal(err)
	}
	if err = repairGatewayDNSPythonSecurity(ctx); err == nil {
		t.Fatal("unknown helper source accepted")
	}
	if err = os.WriteFile("/usr/local/libexec/incudal-gateway-dns", helper, 0755); err != nil {
		t.Fatal(err)
	}
	unchanged, err := managedGatewayDNSProcess(ctx)
	if err != nil || unchanged.pid != after.pid {
		t.Fatal("refused helper touched running child", err)
	}
	unit, err := os.ReadFile("/etc/init.d/incudal-gateway-dns")
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile("/etc/init.d/incudal-gateway-dns", append(unit, []byte("# custom\n")...), 0755); err != nil {
		t.Fatal(err)
	}
	if err = repairGatewayDNSPythonSecurity(ctx); err == nil {
		t.Fatal("changed administrator service accepted")
	}
	if err = os.WriteFile("/etc/init.d/incudal-gateway-dns", unit, 0755); err != nil {
		t.Fatal(err)
	}
	final, err := managedGatewayDNSProcess(ctx)
	if err != nil || final.pid != after.pid {
		t.Fatal("refused custom service touched running child", err)
	}
	t.Log("PASS actual OpenRC supervised DNS: exact source", expectedHelperHash, "same supervisor, installed Python, original identity/network configuration, idempotency, unknown-helper and custom-unit rejection")
}
