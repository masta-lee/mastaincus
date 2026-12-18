//go:build linux

package provisioning

import (
	"context"
	"os"
	"syscall"
	"testing"
	"time"
)

// This only observes the opted-in memory fixture after its original readiness
// assertion has failed. It never grants maintenance or changes a receipt.
func TestNativeMemoryReadinessDiagnostics(t *testing.T) {
	if os.Getenv("INCUDAL_MEMORY_PRESSURE_TEST") != "disposable" {
		t.Skip("disposable memory fixture diagnostics only")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	for _, item := range []struct {
		name string
		read func(context.Context) error
	}{{"executables", check}, {"resources", readProvisioningResourceVisibility}, {"disk", readOnlyProvisioningDiskSupport}, {"maintenance", readAgentMaintenanceSafety}} {
		t.Log("native readiness", item.name, item.read(ctx))
	}
	status, request, hash := incusCompatibilityStatus(ctx)
	t.Log("native compatibility status", status, "requestPresent", request != "", "hashPresent", hash != "")
	_, err := compatibilityMetadata()
	t.Log("native compatibility metadata", err)
	_, err = releaseFile()
	t.Log("native distribution metadata", err)
	for _, path := range []string{"/etc/os-release", "/etc/incudal-onboarding-id", "/var/lib/incudal-agent", maintenanceSchedulePath, maintenanceRoot, compatJournalPath} {
		info, err := os.Lstat(path)
		if err != nil {
			t.Log("native protected metadata", path, err)
			continue
		}
		st := info.Sys().(*syscall.Stat_t)
		t.Log("native protected metadata", path, "mode", info.Mode(), "uid", st.Uid, "gid", st.Gid, "links", st.Nlink, "bytes", info.Size())
	}
	if data, err := os.ReadFile(maintenanceSchedulePath); err == nil {
		_, err := parseMaintenanceCheckSchedule(data)
		t.Log("native existing schedule parse", err)
	}
}
