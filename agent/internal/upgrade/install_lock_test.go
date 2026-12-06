package upgrade

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"runtime"
	"testing"
	"time"
)

func TestSupervisorInstallLockChild(t *testing.T) {
	path := os.Getenv("O10_INSTALL_LOCK_CHILD")
	if path == "" {
		return
	}
	unlock, err := acquireSupervisorInstallLock(path)
	if err != nil {
		t.Fatal(err)
	}
	defer unlock()
	fmt.Println("supervisor-install-lock-held")
	done := make(chan struct{})
	go func() { _, _ = io.Copy(io.Discard, os.Stdin); close(done) }()
	select {
	case <-done:
	case <-time.After(30 * time.Second):
	}
}

func TestSupervisorInstallLockBusyBlocksPreparationButNotPureProbe(t *testing.T) {
	fixture := newSupervisedFixture(t, "success")
	path := fixture.runner.supervisorInstallLockPath()
	child := exec.Command(os.Args[0], "-test.run=^TestSupervisorInstallLockChild$")
	child.Env = append(os.Environ(), "O10_INSTALL_LOCK_CHILD="+path)
	input, err := child.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	output, err := child.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := child.Start(); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- child.Wait(); close(done) }()
	t.Cleanup(func() {
		_ = input.Close()
		select {
		case <-done:
		case <-time.After(3 * time.Second):
			_ = child.Process.Kill()
		}
	}) // Only this owned child.
	line, err := bufio.NewReader(output).ReadString('\n')
	if err != nil || line != "supervisor-install-lock-held\n" {
		t.Fatalf("owned installer child did not hold its lock: %q %v", line, err)
	}
	before, _ := os.Stat(path)
	if err := fixture.runner.Apply(context.Background(), fixture.instruction, "v1.0.17"); !errors.Is(err, ErrSupervisorInstallInProgress) {
		t.Fatalf("prepare did not reject live installation: %v", err)
	}
	fixture.controller.mu.Lock()
	actions := fixture.controller.helper != nil || fixture.controller.restarts != 0
	fixture.controller.mu.Unlock()
	if actions {
		t.Fatal("busy installation allowed active helper or restart")
	}
	if _, err := os.Lstat(fixture.runner.activePath()); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("busy installation published an active transaction")
	}
	if !fixture.runner.SupervisorCapability().Verified {
		t.Fatal("pure installed capability unexpectedly acquires installation lock")
	}
	// Probe itself must remain callable by an installer already holding its FD.
	childEvidence := fixture.runner.processEvidence
	_ = emptyLockFixtureProof(t, fixture) // Controlled self/executable evidence; no lock mutation.
	if _, err := fixture.runner.ProbeSupervisor(); err != nil {
		t.Fatalf("pure probe blocked by installation lock: %v", err)
	}
	fixture.runner.processEvidence = childEvidence
	fixture.assertPreserved(t)
	if err := input.Close(); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(4 * time.Second):
		t.Fatal("owned installer did not release on EOF")
	}
	if runtime.GOOS == "linux" {
		after, _ := os.Stat(path)
		if !os.SameFile(before, after) {
			t.Fatal("install-lock release replaced its persistent inode")
		}
	}
	if err := fixture.runner.Apply(context.Background(), fixture.instruction, "v1.0.17"); err != nil {
		t.Fatalf("released installation still blocks preparation: %v", err)
	}
	if result := fixture.awaitResult(t); result.Phase != "succeeded" {
		t.Fatal("released installation failed supervised activation")
	}
}

type installWindowManager struct {
	ServiceManager
	runner  *Runner
	checked bool
}

func (manager *installWindowManager) StartSupervisor(ctx context.Context) error {
	unlock, err := acquireSupervisorInstallLock(manager.runner.supervisorInstallLockPath())
	if err == nil {
		unlock()
		return errors.New("prepare released install lock before active/ready handoff")
	}
	if !errors.Is(err, ErrSupervisorInstallInProgress) {
		return err
	}
	if _, err := os.Lstat(manager.runner.activePath()); err != nil {
		return errors.New("helper launch preceded durable active publication")
	}
	manager.checked = true
	return manager.ServiceManager.StartSupervisor(ctx)
}

func TestPrepareHoldsInstallLockThroughActivePublicationAndReady(t *testing.T) {
	fixture := newSupervisedFixture(t, "success")
	manager := &installWindowManager{ServiceManager: fixture.runner.manager(), runner: fixture.runner}
	fixture.runner.Manager = manager
	if err := fixture.runner.Apply(context.Background(), fixture.instruction, "v1.0.17"); err != nil {
		t.Fatal(err)
	}
	if !manager.checked {
		t.Fatal("active publication/install-lock boundary was not actually exercised")
	}
	unlock, err := acquireSupervisorInstallLock(fixture.runner.supervisorInstallLockPath())
	if err != nil {
		t.Fatal("ready handoff did not release installation lock")
	}
	unlock()
	if result := fixture.awaitResult(t); result.Phase != "succeeded" {
		t.Fatal("install-lock handshake deadlocked independent supervision")
	}
}

func TestSupervisorInstallLockMetadataAndUnknownFilesStayRejected(t *testing.T) {
	for _, body := range []string{supervisorInstallLockMarker + "creator_pid=123\n", "", "incudal-agent-upgrade-flock-v1\ncreator_pid=123\n", supervisorInstallLockMarker,
		supervisorInstallLockMarker + "creator_pid=0\n", supervisorInstallLockMarker + "creator_pid=-1\n", supervisorInstallLockMarker + "creator_pid=001\n", supervisorInstallLockMarker + "creator_pid=123\nextra=1\n"} {
		if validSupervisorInstallLockMetadata([]byte(body)) != (body == supervisorInstallLockMarker+"creator_pid=123\n") {
			t.Fatalf("invalid complete install marker check: %q", body)
		}
	}
	for _, kind := range []string{"empty", "wrong-marker", "hard-link", "symlink"} {
		t.Run(kind, func(t *testing.T) {
			fixture := newSupervisedFixture(t, kind)
			path := fixture.runner.supervisorInstallLockPath()
			body := []byte(supervisorInstallLockMarker + "creator_pid=123\n")
			if kind == "empty" {
				body = nil
			}
			if kind == "wrong-marker" {
				body = []byte("legacy-owner\n")
			}
			if err := os.WriteFile(path, body, 0600); err != nil {
				t.Fatal(err)
			}
			if kind == "hard-link" {
				if err := os.Link(path, path+".alias"); err != nil {
					t.Skip("hard links unavailable")
				}
			}
			if kind == "symlink" {
				if err := os.Symlink(path, path+".alias"); err != nil {
					t.Skip("symbolic links unavailable")
				}
				if _, err := acquireSupervisorInstallLock(path + ".alias"); err == nil {
					t.Fatal("symlink installation lock accepted")
				}
				return
			}
			before, _ := os.Stat(path)
			if _, err := acquireSupervisorInstallLock(path); err == nil {
				t.Fatal("unknown existing install-lock content/link was claimed")
			}
			after, _ := os.Stat(path)
			actual, _ := os.ReadFile(path)
			if !os.SameFile(before, after) || string(actual) != string(body) {
				t.Fatal("unknown install lock was rewritten or replaced")
			}
		})
	}
}
