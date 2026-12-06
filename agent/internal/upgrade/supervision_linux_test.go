//go:build linux

package upgrade

import (
	"bufio"
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

func TestNativeProcessEvidenceChild(t *testing.T) {
	if os.Getenv("O10_NATIVE_PROCESS_CHILD") == "" {
		return
	}
	fmt.Println("native-process-ready")
	<-time.After(30 * time.Second)
}

func TestNativeProcessEvidenceRequiresLiveInstalledExecutableInode(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "native-agent")
	original, err := os.ReadFile(os.Args[0])
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, original, 0750); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
	defer cancel()
	child := exec.CommandContext(ctx, path, "-test.run=^TestNativeProcessEvidenceChild$")
	child.Env = append(os.Environ(), "O10_NATIVE_PROCESS_CHILD=1")
	stdout, err := child.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := child.Start(); err != nil {
		t.Fatal(err)
	}
	waited := false
	defer func() {
		_ = child.Process.Kill()
		if !waited {
			_ = child.Wait()
		}
	}()
	line, err := bufio.NewReader(stdout).ReadString('\n')
	if err != nil || line != "native-process-ready\n" {
		t.Fatalf("native child did not start: %q %v", line, err)
	}
	identity, err := processIdentity(child.Process.Pid, path)
	if err != nil || identity.SHA256 != sha256HexBytes(original) || identity.StartID == "" {
		t.Fatalf("real executable evidence missing: %v", err)
	}
	replacement := filepath.Join(dir, "replacement")
	if err := os.WriteFile(replacement, original, 0750); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(replacement, path); err != nil {
		t.Fatal(err)
	}
	if _, err := processIdentity(child.Process.Pid, path); err == nil {
		t.Fatal("same bytes on a different installed inode accepted as the running candidate")
	}
	if err := child.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	_ = child.Wait()
	waited = true
	if _, err := processIdentity(child.Process.Pid, path); err == nil {
		t.Fatal("exited native PID accepted")
	}
}

func TestNativeOriginalPermissionsAndOwnershipSurviveRollback(t *testing.T) {
	fixture := newSupervisedFixture(t, "exit-after-health")
	if err := os.Chmod(fixture.cfg.Binary, 0750); err != nil {
		t.Fatal(err)
	}
	if os.Geteuid() == 0 {
		if err := os.Chown(fixture.cfg.Binary, 0, 1234); err != nil {
			t.Fatal(err)
		}
	}
	before, err := snapshot(fixture.cfg.Binary, defaultMaxDownloadBytes)
	if err != nil {
		t.Fatal(err)
	}
	if err := fixture.runner.Apply(context.Background(), fixture.instruction, "v1.0.17"); err != nil {
		t.Fatal(err)
	}
	result := fixture.awaitResult(t)
	after, err := snapshot(fixture.cfg.Binary, defaultMaxDownloadBytes)
	if err != nil || !sameBinary(before, after) || result.Phase != "restored-running" {
		t.Fatal("original bytes/mode/UID/GID not restored")
	}
}

func TestNativeUnsafeOwnershipModesAndParentLinksNeverStartSupervisor(t *testing.T) {
	for _, kind := range []string{"binary-writable", "setuid", "config-readable", "state-readable", "parent-link", "foreign-owner"} {
		t.Run(kind, func(t *testing.T) {
			fixture := newSupervisedFixture(t, kind)
			switch kind {
			case "binary-writable":
				if err := os.Chmod(fixture.cfg.Binary, 0777); err != nil {
					t.Fatal(err)
				}
			case "setuid":
				if err := os.Chmod(fixture.cfg.Binary, 0750|os.ModeSetuid); err != nil {
					t.Fatal(err)
				}
			case "config-readable":
				if err := os.Chmod(fixture.cfg.Config, 0644); err != nil {
					t.Fatal(err)
				}
			case "state-readable":
				if err := os.Chmod(fixture.cfg.State, 0755); err != nil {
					t.Fatal(err)
				}
			case "parent-link":
				link := filepath.Join(filepath.Dir(fixture.cfg.Binary), "linked-parent")
				if err := os.Symlink(fixture.cfg.State, link); err != nil {
					t.Fatal(err)
				}
				fixture.runner.StateDir = filepath.Join(link, "nested")
			case "foreign-owner":
				if os.Geteuid() != 0 {
					t.Skip("foreign-owner test requires isolated root")
				}
				if err := os.Chown(fixture.cfg.Binary, 1234, 1234); err != nil {
					t.Fatal(err)
				}
			}
			if err := fixture.runner.Apply(context.Background(), fixture.instruction, "v1.0.17"); err == nil {
				t.Fatal("unsafe native path/mode/owner accepted")
			}
			fixture.controller.mu.Lock()
			actions := fixture.controller.restarts != 0 || fixture.controller.helper != nil
			fixture.controller.mu.Unlock()
			if actions {
				t.Fatal("unsafe native path caused a service action")
			}
		})
	}
}

func TestNativeProcessEvidenceNeverSignalsUnrelatedPID(t *testing.T) {
	// Read-only rejection of invalid PIDs cannot terminate or signal anything.
	for _, pid := range []int{-1, 0, 1} {
		if _, err := processIdentity(pid, os.Args[0]); err == nil {
			t.Fatal("non-service PID accepted")
		}
	}
}
