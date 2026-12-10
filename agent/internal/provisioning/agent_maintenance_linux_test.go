//go:build linux

package provisioning

import (
	"bytes"
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestServiceIncusResumeKeepsOriginalWriterTargetAndBoot(t *testing.T) {
	r := agentReceiptFixture(t, "applying")
	r.Plan = maintenanceTestJSON(t, map[string]any{"observationHash": strings.Repeat("a", 64), "pending": []string{"dns"}})
	r.PrepareHash = agentMaintenanceHash(r)
	r.Architecture = runtime.GOARCH
	r.PrepareHash = agentMaintenanceHash(r)
	i := agentServiceIntent{RequestID: r.RequestID, HostIdentity: r.IdentityHash, ObservationHash: strings.Repeat("a", 64)}
	p := CompatPermit{RequestID: i.RequestID, HostIdentity: i.HostIdentity, ObservationHash: i.ObservationHash,
		Purpose: "host-service-security", BinaryHash: strings.Repeat("b", 64), ExpiresAt: time.Now().Add(time.Minute).UTC().Format(time.RFC3339Nano)}
	j := compatJournal{Version: 1, OldHash: strings.Repeat("c", 64), NewHash: p.BinaryHash, PID: 123, ProcessStart: "456",
		RequestID: i.RequestID, HostIdentity: i.HostIdentity, Phase: "reloading"}
	if !serviceIncusResumeTarget(j, &r, &i, &p, r.BootID) {
		t.Fatal("original in-flight same-binary service reload could not resume")
	}
	for name, change := range map[string]func(*compatJournal, *agentMaintenanceReceipt, *agentServiceIntent, *CompatPermit){
		"new-candidate": func(_ *compatJournal, _ *agentMaintenanceReceipt, _ *agentServiceIntent, p *CompatPermit) {
			p.BinaryHash = strings.Repeat("d", 64)
		},
		"missing-hash": func(_ *compatJournal, _ *agentMaintenanceReceipt, _ *agentServiceIntent, p *CompatPermit) {
			p.BinaryHash = ""
		},
		"new-request": func(_ *compatJournal, _ *agentMaintenanceReceipt, _ *agentServiceIntent, p *CompatPermit) {
			p.RequestID = maintenanceTestNode
		},
		"new-observation": func(_ *compatJournal, _ *agentMaintenanceReceipt, _ *agentServiceIntent, p *CompatPermit) {
			p.ObservationHash = strings.Repeat("d", 64)
		},
		"new-identity": func(_ *compatJournal, _ *agentMaintenanceReceipt, _ *agentServiceIntent, p *CompatPermit) {
			p.HostIdentity = strings.Repeat("d", 64)
		},
		"other-purpose": func(_ *compatJournal, _ *agentMaintenanceReceipt, _ *agentServiceIntent, p *CompatPermit) {
			p.Purpose = "incus-compat"
		},
		"expired": func(_ *compatJournal, _ *agentMaintenanceReceipt, _ *agentServiceIntent, p *CompatPermit) {
			p.ExpiresAt = time.Now().Add(-time.Second).UTC().Format(time.RFC3339Nano)
		},
		"occupied": func(_ *compatJournal, _ *agentMaintenanceReceipt, _ *agentServiceIntent, p *CompatPermit) {
			p.Guests = []CompatGuestPermit{{Name: "ser-test", UUID: maintenanceTestNode, State: "Running"}}
		},
		"unknown-writer": func(_ *compatJournal, r *agentMaintenanceReceipt, _ *agentServiceIntent, _ *CompatPermit) {
			r.Phase = "unknown"
		},
		"preparation-only": func(_ *compatJournal, r *agentMaintenanceReceipt, _ *agentServiceIntent, _ *CompatPermit) {
			r.Phase = "preparing"
		},
		"finished-writer": func(_ *compatJournal, r *agentMaintenanceReceipt, _ *agentServiceIntent, _ *CompatPermit) {
			r.Phase = "finished"
		},
		"wrong-architecture": func(_ *compatJournal, r *agentMaintenanceReceipt, _ *agentServiceIntent, _ *CompatPermit) {
			r.Architecture = "unknown"
		},
		"new-intent": func(_ *compatJournal, _ *agentMaintenanceReceipt, i *agentServiceIntent, _ *CompatPermit) {
			i.ObservationHash = strings.Repeat("d", 64)
		},
		"other-service": func(_ *compatJournal, r *agentMaintenanceReceipt, _ *agentServiceIntent, _ *CompatPermit) {
			r.Plan = maintenanceTestJSON(t, map[string]any{"observationHash": strings.Repeat("a", 64), "pending": []string{"clock"}})
		},
		"other-journal": func(j *compatJournal, _ *agentMaintenanceReceipt, _ *agentServiceIntent, _ *CompatPermit) {
			j.RequestID = maintenanceTestNode
		},
		"new-transaction": func(j *compatJournal, _ *agentMaintenanceReceipt, _ *agentServiceIntent, _ *CompatPermit) {
			j.Phase = "prepared"
		},
		"guest-baseline": func(j *compatJournal, _ *agentMaintenanceReceipt, _ *agentServiceIntent, _ *CompatPermit) {
			j.Guests = []compatGuest{{Name: "ser-test"}}
		},
	} {
		t.Run(name, func(t *testing.T) {
			jc, rc, ic, pc := j, r, i, p
			change(&jc, &rc, &ic, &pc)
			if serviceIncusResumeTarget(jc, &rc, &ic, &pc, r.BootID) {
				t.Fatal("unproven service write resumed")
			}
		})
	}
	if serviceIncusResumeTarget(j, &r, &i, &p, maintenanceTestNode) || serviceIncusResumeTarget(j, nil, &i, &p, r.BootID) || serviceIncusResumeTarget(j, &r, nil, &p, r.BootID) {
		t.Fatal("missing writer, intent or changed boot inherited service authority")
	}
}

// Exact fixed paths are tested only on a new disposable Linux host. Never
// replace an existing enrollment, installation or hardening journal.
func agentWriterDisposableFixture(t *testing.T) {
	t.Helper()
	maintenanceDisposableSharedRoot(t)
	for _, path := range []string{"/opt/incudal", "/etc/incudal-onboarding-id"} {
		if _, err := os.Lstat(path); !os.IsNotExist(err) {
			t.Fatal("disposable fixture contains an existing installation or identity")
		}
	}
	if err := os.WriteFile("/etc/incudal-onboarding-id", []byte(maintenanceTestNode+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Remove("/etc/incudal-onboarding-id") })
}

func TestAgentWriterNativeProcessContinuation(t *testing.T) {
	if mode := os.Getenv("INCUDAL_AGENT_WRITER_CHILD"); mode != "" {
		if os.Geteuid() != 0 || os.Getenv("INCUDAL_MAINTENANCE_COORDINATION_TEST") != "disposable" {
			t.Fatal("child requires original disposable authority")
		}
		receipt, err := readAgentMaintenanceReceipt()
		if err != nil || receipt == nil {
			t.Fatal("original persistent writer missing", err)
		}
		if _, release, err := acquireMaintenance(context.Background()); !errors.Is(err, errMaintenancePending) {
			if release != nil {
				release()
			}
			t.Fatal("new process bypassed persistent/live ownership", err)
		}
		if mode == "continue" {
			ctx, release, err := acquireMaintenance(context.WithValue(context.Background(), maintenanceResumeKey{}, receipt))
			if err != nil {
				t.Fatal(err)
			}
			defer release()
			receipt.Phase = "verifying"
			if err := saveAgentMaintenanceReceipt(ctx, *receipt); err != nil {
				t.Fatal(err)
			}
		}
		return
	}
	agentWriterDisposableFixture(t)
	receipt := agentReceiptFixture(t, "applying")
	receipt.Architecture = runtime.GOARCH
	receipt.PrepareHash = agentMaintenanceHash(receipt)
	ctx, release, err := acquireMaintenance(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if err := saveAgentMaintenanceReceipt(ctx, receipt); err != nil {
		release()
		t.Fatal(err)
	}
	path := filepath.Join(maintenanceRoot, agentMaintenanceJournal)
	original, err := os.ReadFile(path)
	if err != nil {
		release()
		t.Fatal(err)
	}
	child := func(mode string) {
		t.Helper()
		binary, err := os.Executable()
		if err != nil {
			t.Fatal(err)
		}
		command := exec.Command(binary, "-test.run=^TestAgentWriterNativeProcessContinuation$", "-test.timeout=20s")
		command.Env = append(os.Environ(), "INCUDAL_AGENT_WRITER_CHILD="+mode)
		if output, err := command.CombinedOutput(); err != nil {
			t.Fatalf("original process continuation failed: %v %s", err, output)
		}
	}
	child("blocked")
	if current, _ := os.ReadFile(path); !bytes.Equal(current, original) {
		release()
		t.Fatal("independent writer changed original evidence")
	}
	release()
	child("blocked")
	child("continue")
	continued, err := readAgentMaintenanceReceipt()
	if err != nil || continued.Phase != "verifying" || continued.PrepareHash != receipt.PrepareHash || continued.RequestID != receipt.RequestID || !bytes.Equal(continued.Plan, receipt.Plan) {
		t.Fatal("process exit lost/replaced original binding or plan", err)
	}
	if _, release, err := acquireMaintenance(context.Background()); !errors.Is(err, errMaintenancePending) {
		if release != nil {
			release()
		}
		t.Fatal("read-only continuation released active writer", err)
	}
	if err := os.WriteFile("/etc/incudal-onboarding-id", []byte(maintenanceTestBoot), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := readAgentMaintenanceReceipt(); !errors.Is(err, errMaintenanceConflict) {
		t.Fatal("changed enrollment inherited old writer", err)
	}
}

func TestAgentWriterNativeUnknownOrForeignRecordCannotBeOverwritten(t *testing.T) {
	agentWriterDisposableFixture(t)
	receipt := agentReceiptFixture(t, "unknown")
	receipt.Architecture = runtime.GOARCH
	receipt.PrepareHash = agentMaintenanceHash(receipt)
	ctx, release, err := acquireMaintenance(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if err := saveAgentMaintenanceReceipt(ctx, receipt); err != nil {
		release()
		t.Fatal(err)
	}
	release()
	foreign := receipt
	foreign.RequestID = maintenanceTestBoot
	foreign.PrepareHash = agentMaintenanceHash(foreign)
	if _, release, err := acquireMaintenance(context.WithValue(context.Background(), maintenanceResumeKey{}, &foreign)); !errors.Is(err, errMaintenancePending) {
		if release != nil {
			release()
		}
		t.Fatal("foreign resume replaced active unknown writer", err)
	}
	ctx, release, err = acquireMaintenance(context.WithValue(context.Background(), maintenanceResumeKey{}, &receipt))
	if err != nil {
		t.Fatal(err)
	}
	receipt.Phase = "finished" // journal/lock semantics only, no service success claim
	if err := saveAgentMaintenanceReceipt(ctx, receipt); err != nil {
		release()
		t.Fatal(err)
	}
	release()
	_, release, err = acquireMaintenance(context.Background())
	if err != nil {
		t.Fatal("proven terminal writer did not release the execution lane", err)
	}
	release()
	path := filepath.Join(maintenanceRoot, agentMaintenanceJournal)
	if err := os.Chmod(path, 0644); err != nil {
		t.Fatal(err)
	}
	if _, release, err := acquireMaintenance(context.Background()); !errors.Is(err, errMaintenanceUnknown) {
		if release != nil {
			release()
		}
		t.Fatal("unsafe terminal file became a write permission", err)
	}
}
