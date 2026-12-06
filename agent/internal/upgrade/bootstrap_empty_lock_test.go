package upgrade

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"os"
	"runtime"
	"strings"
	"testing"
)

func emptyLockFixtureProof(t *testing.T, fixture *supervisedFixture) *BootstrapEmptyLockProof {
	t.Helper()
	helper, err := snapshot(fixture.cfg.Helper, defaultMaxDownloadBytes)
	if err != nil {
		t.Fatal(err)
	}
	fixture.runner.processEvidence = func(pid int, path string) (ProcessIdentity, error) {
		if pid != os.Getpid() || path != fixture.cfg.Helper {
			return ProcessIdentity{}, os.ErrPermission
		}
		return ProcessIdentity{PID: pid, StartID: "bound-test-helper", SHA256: helper.SHA256}, nil
	}
	process, err := fixture.runner.manager().Observe(context.Background(), fixture.cfg.Binary)
	if err != nil {
		t.Fatal(err)
	}
	fixture.runner.ExpectedCurrentSHA256 = fixture.cfg.OldHash
	return &BootstrapEmptyLockProof{Protocol: emptyLockBootstrapProtocol, Device: 1, Inode: 1, Mode: 0600, CurrentProcess: process,
		CurrentSignature: base64.StdEncoding.EncodeToString(ed25519.Sign(fixture.private, []byte("payincus/agent-package/v1\n1.0.17\nlinux-"+runtime.GOARCH+"\n"+fixture.cfg.OldHash)))}
}

// On Windows this exercises the trust/identity boundary with controlled real
// children, not native Linux FD migration. The Linux-only tests exercise flock,
// inode preservation and marker publication when isolated Linux root is used.
func TestEmptyLockBootstrapRequiresPublisherAndLiveOriginalProof(t *testing.T) {
	fixture := newSupervisedFixture(t, "proof-only")
	valid := emptyLockFixtureProof(t, fixture)
	for _, mode := range []string{"valid", "protocol", "inode", "permissions", "version", "pid", "start", "hash", "signature", "active"} {
		proof, version := *valid, "v1.0.17"
		switch mode {
		case "protocol":
			proof.Protocol = "unknown"
		case "inode":
			proof.Inode = 0
		case "permissions":
			proof.Mode = 0666
		case "version":
			version = "v1.0.16"
		case "pid":
			proof.CurrentProcess.PID++
		case "start":
			proof.CurrentProcess.StartID += "-reused"
		case "hash":
			proof.CurrentProcess.SHA256 = strings.Repeat("0", 64)
		case "signature":
			proof.CurrentSignature = base64.StdEncoding.EncodeToString(make([]byte, ed25519.SignatureSize))
		case "active":
			if err := os.WriteFile(fixture.runner.activePath(), []byte("{}"), 0600); err != nil {
				t.Fatal(err)
			}
		}
		if err := fixture.runner.verifyEmptyLockBootstrapContext(context.Background(), &proof, version); (err == nil) != (mode == "valid") {
			t.Fatalf("proof %s: %v", mode, err)
		}
		if mode == "active" {
			_ = os.Remove(fixture.runner.activePath())
		}
	}
	fixture.assertPreserved(t)
}

func TestNonLinuxBootstrapProofNeverPretendsToMigrateKernelInode(t *testing.T) {
	if runtime.GOOS == "linux" {
		t.Skip("covered by native Linux FD tests")
	}
	fixture := newSupervisedFixture(t, "non-linux-proof")
	proof := emptyLockFixtureProof(t, fixture)
	if err := os.WriteFile(fixture.cfg.Lock, nil, 0600); err != nil {
		t.Fatal(err)
	}
	before, _ := os.Stat(fixture.cfg.Lock)
	path := fixture.cfg.Lock + ".request.json"
	if err := writeJSON(path, BootstrapRequest{CurrentVersion: "v1.0.17", ExpectedCurrentSHA256: fixture.cfg.OldHash, Instruction: fixture.instruction, EmptyLockProof: proof}); err != nil {
		t.Fatal(err)
	}
	if err := fixture.runner.PrepareFile(context.Background(), path); err == nil {
		t.Fatal("non-Linux claimed native migration acceptance")
	}
	after, _ := os.Stat(fixture.cfg.Lock)
	body, _ := os.ReadFile(fixture.cfg.Lock)
	if !os.SameFile(before, after) || len(body) != 0 {
		t.Fatal("non-Linux bootstrap modified the historical empty inode")
	}
}

func TestOrdinaryApplyCannotClaimUnknownEmptyLock(t *testing.T) {
	fixture := newSupervisedFixture(t, "ordinary-empty")
	if err := os.WriteFile(fixture.cfg.Lock, nil, 0600); err != nil {
		t.Fatal(err)
	}
	before, err := os.Stat(fixture.cfg.Lock)
	if err != nil {
		t.Fatal(err)
	}
	if err := fixture.runner.Apply(context.Background(), fixture.instruction, "v1.0.17"); err == nil {
		t.Fatal("ordinary Apply claimed an unknown empty inode")
	}
	after, err := os.Stat(fixture.cfg.Lock)
	body, _ := os.ReadFile(fixture.cfg.Lock)
	if err != nil || !os.SameFile(before, after) || len(body) != 0 {
		t.Fatal("ordinary Apply replaced or rewrote the unknown inode")
	}
	fixture.controller.mu.Lock()
	actions := fixture.controller.helper != nil || fixture.controller.restarts != 0
	fixture.controller.mu.Unlock()
	if actions {
		t.Fatal("unknown empty lock started supervision or restart")
	}
}
