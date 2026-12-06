//go:build linux

package upgrade

import (
	"context"
	"errors"
	"os"
	"strings"
	"syscall"
	"testing"
)

func nativeEmptyLockProof(t *testing.T, fixture *supervisedFixture) *BootstrapEmptyLockProof {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("restricted migration requires isolated Linux root")
	}
	if err := os.WriteFile(fixture.cfg.Lock, nil, 0600); err != nil {
		t.Fatal(err)
	}
	proof := emptyLockFixtureProof(t, fixture)
	var stat syscall.Stat_t
	if err := syscall.Lstat(fixture.cfg.Lock, &stat); err != nil {
		t.Fatal(err)
	}
	proof.Device, proof.Inode, proof.Mode, proof.GID = uint64(stat.Dev), stat.Ino, stat.Mode&0777, stat.Gid
	return proof
}

func TestNativeEmptyLockProofPreservesOriginalInodeAndKeepsKernelLock(t *testing.T) {
	fixture := newSupervisedFixture(t, "empty-proof")
	proof := nativeEmptyLockProof(t, fixture)
	before, _ := os.Stat(fixture.cfg.Lock)
	if _, err := acquireLock(fixture.cfg.Lock); err == nil {
		t.Fatal("ordinary acquisition accepted the empty historical inode")
	}
	unlock, err := acquireBootstrapEmptyLock(context.Background(), fixture.runner, proof, "v1.0.17")
	if err != nil {
		t.Fatal(err)
	}
	defer unlock()
	after, _ := os.Stat(fixture.cfg.Lock)
	body, _ := os.ReadFile(fixture.cfg.Lock)
	if !os.SameFile(before, after) || before.Mode() != after.Mode() || !strings.HasPrefix(string(body), upgradeLockMarker) {
		t.Fatal("historical inode or original permission changed during migration")
	}
	if _, err := acquireLock(fixture.cfg.Lock); !errors.Is(err, ErrUpgradeInProgress) {
		t.Fatal("migration released its kernel FD before handoff")
	}
	unlock()
	second, err := acquireLock(fixture.cfg.Lock)
	if err != nil {
		t.Fatal("normal acquisition cannot use the migrated original inode")
	}
	second()
	// A retry of the authenticated request remains idempotent on that exact
	// inode, while still requiring the same publisher-verified live old service.
	retry, err := acquireBootstrapEmptyLock(context.Background(), fixture.runner, proof, "v1.0.17")
	if err != nil {
		t.Fatal(err)
	}
	retry()
	final, _ := os.Stat(fixture.cfg.Lock)
	if !os.SameFile(before, final) {
		t.Fatal("repeated bootstrap replaced the historical inode")
	}
}

func TestNativePrepareFileMigratesKnownEmptyLockAndSupervisesCandidate(t *testing.T) {
	fixture := newSupervisedFixture(t, "success")
	childEvidence := fixture.runner.processEvidence
	proof := nativeEmptyLockProof(t, fixture)
	selfEvidence := fixture.runner.processEvidence
	fixture.runner.processEvidence = func(pid int, path string) (ProcessIdentity, error) {
		if pid == os.Getpid() {
			return selfEvidence(pid, path)
		}
		return childEvidence(pid, path)
	}
	before, _ := os.Stat(fixture.cfg.Lock)
	requestPath := fixture.cfg.Lock + ".request.json"
	if err := writeJSON(requestPath, BootstrapRequest{CurrentVersion: "v1.0.17", ExpectedCurrentSHA256: fixture.cfg.OldHash, Instruction: fixture.instruction, EmptyLockProof: proof}); err != nil {
		t.Fatal(err)
	}
	if err := fixture.runner.PrepareFile(context.Background(), requestPath); err != nil {
		t.Fatalf("restricted prepare: %v; helper: %s", err, fixture.helperDiagnostic())
	}
	result := fixture.awaitResult(t)
	if result.Phase != "succeeded" || !result.AuthenticatedHealth {
		t.Fatal("known empty inode bootstrap did not reach real candidate health")
	}
	after, _ := os.Stat(fixture.cfg.Lock)
	if !os.SameFile(before, after) {
		t.Fatal("complete bootstrap/upgrade replaced the historical lock inode")
	}
	fixture.assertPreserved(t)
}

func TestNativeEmptyLockProofRejectsBusyAndUnprovenPathsWithoutWriting(t *testing.T) {
	for _, mode := range []string{"busy", "inode", "device", "permissions", "hard-link", "symlink", "legacy", "pid", "signature", "active"} {
		t.Run(mode, func(t *testing.T) {
			fixture := newSupervisedFixture(t, mode)
			proof := nativeEmptyLockProof(t, fixture)
			var ownedFD int = -1
			switch mode {
			case "busy":
				fd, err := syscall.Open(fixture.cfg.Lock, syscall.O_RDWR|syscall.O_CLOEXEC, 0)
				if err != nil {
					t.Fatal(err)
				}
				ownedFD = fd
				if err := syscall.Flock(fd, syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
					t.Fatal(err)
				}
				defer syscall.Close(fd)
			case "inode":
				proof.Inode++
			case "device":
				proof.Device++
			case "permissions":
				if err := os.Chmod(fixture.cfg.Lock, 0666); err != nil {
					t.Fatal(err)
				}
			case "hard-link":
				if err := os.Link(fixture.cfg.Lock, fixture.cfg.Lock+".alias"); err != nil {
					t.Fatal(err)
				}
			case "symlink":
				if err := os.Symlink(fixture.cfg.Lock, fixture.cfg.Lock+".alias"); err != nil {
					t.Fatal(err)
				}
				fixture.runner.LockPath = fixture.cfg.Lock + ".alias"
			case "legacy":
				if err := os.WriteFile(fixture.cfg.Lock, []byte("unverified-legacy-owner\n"), 0600); err != nil {
					t.Fatal(err)
				}
			case "pid":
				proof.CurrentProcess.PID++
			case "signature":
				proof.CurrentSignature = "invalid"
			case "active":
				if err := os.WriteFile(fixture.runner.activePath(), []byte("{}"), 0600); err != nil {
					t.Fatal(err)
				}
			}
			before, _ := os.Stat(fixture.cfg.Lock)
			bodyBefore, _ := os.ReadFile(fixture.cfg.Lock)
			if _, err := acquireBootstrapEmptyLock(context.Background(), fixture.runner, proof, "v1.0.17"); err == nil {
				t.Fatal("unproven empty/legacy inode accepted")
			}
			after, _ := os.Stat(fixture.cfg.Lock)
			bodyAfter, _ := os.ReadFile(fixture.cfg.Lock)
			if !os.SameFile(before, after) || string(bodyBefore) != string(bodyAfter) {
				t.Fatal("rejected proof replaced or rewrote its inode")
			}
			if ownedFD >= 0 {
				_ = syscall.Flock(ownedFD, syscall.LOCK_UN)
			}
		})
	}
}
