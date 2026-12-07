//go:build linux

package upgrade

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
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

func TestNativeSupervisionStateReadReopensOnlyRetiredInode(t *testing.T) {
	for _, kind := range []string{"valid", "hard-link", "symlink", "readable", "writable", "setuid", "foreign-owner", "empty", "oversized", "invalid-json", "trailing-json"} {
		t.Run(kind, func(t *testing.T) {
			if kind == "foreign-owner" && os.Geteuid() != 0 {
				t.Skip("foreign-owner test requires isolated root")
			}
			path := filepath.Join(t.TempDir(), "active.json")
			if err := writeJSON(path, map[string]string{"phase": "prepared"}); err != nil {
				t.Fatal(err)
			}
			var opened []*os.File
			var state map[string]string
			err := readJSONWithOpener(path, &state, func(name string) (*os.File, error) {
				file, err := openRegularNoFollow(name)
				if err != nil {
					return nil, err
				}
				opened = append(opened, file)
				if len(opened) != 1 {
					return file, nil
				}
				// Replace synchronously AFTER open and BEFORE the reader's fstat.
				// No sleeps, polling, or probabilistic repeated executions.
				if err := writeJSON(name, map[string]string{"phase": "ready"}); err != nil {
					t.Fatal(err)
				}
				info, err := file.Stat()
				if err != nil || info.Sys().(*syscall.Stat_t).Nlink != 0 {
					t.Fatalf("original state FD was not retired: %v", err)
				}
				switch kind {
				case "hard-link":
					err = os.Link(name, name+".alias")
				case "symlink":
					if err = os.Rename(name, name+".target"); err == nil {
						err = os.Symlink(name+".target", name)
					}
				case "readable":
					err = os.Chmod(name, 0644)
				case "writable":
					err = os.Chmod(name, 0666)
				case "setuid":
					err = os.Chmod(name, 0600|os.ModeSetuid)
				case "foreign-owner":
					err = os.Chown(name, 1234, 1234)
				case "empty":
					err = os.WriteFile(name, nil, 0600)
				case "oversized":
					err = os.WriteFile(name, []byte(strings.Repeat(" ", maxStateBytes+1)), 0600)
				case "invalid-json":
					err = os.WriteFile(name, []byte("not-json"), 0600)
				case "trailing-json":
					err = os.WriteFile(name, []byte(`{"phase":"ready"} {}`), 0600)
				}
				if err != nil {
					t.Fatal(err)
				}
				return file, nil
			})
			if (err == nil) != (kind == "valid") {
				t.Fatalf("replacement %s accepted=%t: %v", kind, err == nil, err)
			}
			if kind == "valid" && (state["phase"] != "ready" || len(opened) != 2) {
				t.Fatalf("retired state was read: state=%v opens=%d", state, len(opened))
			}
			if kind != "valid" && (len(opened) > 2 || state["phase"] == "prepared") {
				t.Fatal("unsafe replacement was retried or retired state was decoded")
			}
			for _, file := range opened {
				if _, err := file.Stat(); !errors.Is(err, os.ErrClosed) {
					t.Fatal("state reader retained an opened FD")
				}
			}
		})
	}
}

func TestNativeSupervisionStateReadReplacementLimit(t *testing.T) {
	path := filepath.Join(t.TempDir(), "active.json")
	if err := writeJSON(path, map[string]string{"phase": "prepared"}); err != nil {
		t.Fatal(err)
	}
	var opened []*os.File
	var state map[string]string
	err := readJSONWithOpener(path, &state, func(name string) (*os.File, error) {
		file, err := openRegularNoFollow(name)
		if err != nil {
			return nil, err
		}
		opened = append(opened, file)
		if err := writeJSON(name, map[string]string{"phase": "ready"}); err != nil {
			t.Fatal(err)
		}
		return file, nil
	})
	if !errors.Is(err, errReplacedStateFile) || len(opened) != 3 || state != nil {
		t.Fatalf("replacement limit/state: opens=%d state=%v err=%v", len(opened), state, err)
	}
	for _, file := range opened {
		if _, err := file.Stat(); !errors.Is(err, os.ErrClosed) {
			t.Fatal("replacement limit leaked an FD")
		}
	}
}

func TestNativeSupervisionStateReadUnsafeRetiredFDNeverRetries(t *testing.T) {
	for _, kind := range []string{"readable", "writable", "setuid", "hard-link", "foreign-owner", "missing-replacement"} {
		t.Run(kind, func(t *testing.T) {
			if kind == "foreign-owner" && os.Geteuid() != 0 {
				t.Skip("foreign-owner test requires isolated root")
			}
			path := filepath.Join(t.TempDir(), "active.json")
			if err := writeJSON(path, map[string]string{"phase": "prepared"}); err != nil {
				t.Fatal(err)
			}
			var file *os.File
			calls := 0
			var state map[string]string
			err := readJSONWithOpener(path, &state, func(name string) (*os.File, error) {
				calls++
				var err error
				file, err = openRegularNoFollow(name)
				if err != nil {
					return nil, err
				}
				switch kind {
				case "readable":
					err = file.Chmod(0644)
				case "writable":
					err = file.Chmod(0666)
				case "setuid":
					err = file.Chmod(0600 | os.ModeSetuid)
				case "foreign-owner":
					err = file.Chown(1234, 1234)
				case "hard-link":
					if err = os.Link(name, name+".alias1"); err == nil {
						err = os.Link(name, name+".alias2")
					}
				}
				if err != nil {
					t.Fatal(err)
				}
				// Use a separate valid inode, without writeJSON's prior-file check,
				// so the read itself must reject the unsafe FD rather than the writer.
				if err := os.WriteFile(name+".next", []byte(`{"phase":"ready"}`), 0600); err != nil {
					t.Fatal(err)
				}
				if kind == "missing-replacement" {
					err = os.Remove(name)
				} else {
					err = os.Rename(name+".next", name)
				}
				if err != nil {
					t.Fatal(err)
				}
				return file, nil
			})
			if err == nil || calls != 1 || state != nil {
				t.Fatalf("unsafe FD was retried/decoded: kind=%s calls=%d err=%v", kind, calls, err)
			}
			if _, err := file.Stat(); !errors.Is(err, os.ErrClosed) {
				t.Fatal("unsafe state FD was not closed")
			}
		})
	}
}
