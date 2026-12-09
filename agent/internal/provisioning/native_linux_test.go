//go:build linux

package provisioning

import (
	"context"
	"os"
	"testing"
	"time"
)

// Only run in a disposable container selected explicitly by the CI workflow.
func TestNativeRepairAndDrift(t *testing.T) {
	if os.Getenv("INCUDAL_PROVISIONING_NATIVE_TEST") != "disposable" {
		t.Skip("disposable Linux only")
	}
	// The normal host installer supplies this protected enrollment before the
	// Agent may own package writes. A fresh container must establish that same
	// input, without replacing any existing management state or bypassing locks.
	nativePackageMaintenanceEnrollment(t)
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	if err := repair(ctx); err != nil {
		t.Fatal("automatic package preparation", err)
	}
	world, err := os.ReadFile("/etc/apk/world")
	alpine := err == nil
	if err != nil && !os.IsNotExist(err) {
		t.Fatal(err)
	}
	if os.Getenv("INCUDAL_PROVISIONING_VISIBILITY_TEST") == "1" {
		if err := ensureResourceVisibility(ctx); err != nil {
			out, _ := run(ctx, "rc-service", "lxcfs", "status")
			t.Log("LXCFS service status:", string(out))
			out, _ = run(ctx, "rc-service", "lxcfs", "start")
			t.Log("LXCFS start diagnostic:", string(out))
			t.Fatal("native LXCFS service and packaged hook", err)
		}
	}
	if err := check(ctx); err != nil {
		t.Fatal("executable readiness", err)
	}
	p, err := systemTool("aa-exec")
	if err != nil {
		t.Fatal(err)
	}
	// A package can remain installed while its binary was lost. It must be
	// repaired automatically, not report ready or loop forever on apk add.
	if err = os.Remove(p); err != nil {
		t.Fatal(err)
	}
	if err = check(ctx); err == nil {
		t.Fatal("missing aa-exec accepted")
	}
	if err = repair(ctx); err != nil {
		t.Fatal("automatic drift repair", err)
	}
	if err = check(ctx); err != nil {
		t.Fatal("drift repair readiness", err)
	}
	if alpine {
		currentWorld, err := os.ReadFile("/etc/apk/world")
		if err != nil || string(world) != string(currentWorld) {
			t.Fatal("file drift repair changed administrator package constraints", err)
		}
	}
	if err = repair(ctx); err != nil {
		t.Fatal("idempotent preparation", err)
	}
}
