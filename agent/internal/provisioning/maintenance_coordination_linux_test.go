//go:build linux

package provisioning

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

func maintenanceRootFileFixture(t *testing.T) string {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("Linux native root-owned file validation required")
	}
	root, err := os.MkdirTemp("/root", "incudal-maintenance-files-*")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(root) })
	return root
}

func TestMaintenanceNativeRootDirectoryIsValidatedWithoutAnEmptyChild(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("Linux native root-owned file validation required")
	}
	root, err := openMaintenanceDirectory("/", false, false)
	if err != nil {
		t.Fatal("root parent of a signed package directory rejected", err)
	}
	actual, statErr := root.Stat()
	root.Close()
	expected, err := os.Stat("/")
	if statErr != nil || err != nil || !os.SameFile(actual, expected) {
		t.Fatal("root descriptor did not preserve the actual directory")
	}
	if root, err := openMaintenanceDirectory("/", false, true); !errors.Is(err, errMaintenanceUnknown) {
		if root != nil {
			root.Close()
		}
		t.Fatal("public root accepted as a private receipt directory", err)
	}
}

func TestMaintenanceNativeRootFilesRejectUnsafeOwnersAndLinks(t *testing.T) {
	root := maintenanceRootFileFixture(t)
	directory, err := openMaintenanceDirectory(root, false, true)
	if err != nil {
		t.Fatal(err)
	}
	defer directory.Close()
	path := filepath.Join(root, "owner.json")
	data := maintenanceTestJSON(t, maintenanceTestOwner("kernel", "verified", string(bytes.Repeat([]byte("a"), 64))))
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	if got, err := readMaintenanceFile(directory, "owner.json", 4096); err != nil || !bytes.Equal(got, data) {
		t.Fatal("root file rejected", err)
	}
	if got, err := readMaintenanceFile(directory, "missing.json", 4096); err != nil || got != nil {
		t.Fatal("proven absence not distinguished", err)
	}
	if err := os.Symlink(path, filepath.Join(root, "symlink.json")); err != nil {
		t.Fatal(err)
	}
	if _, err := readMaintenanceFile(directory, "symlink.json", 4096); !errors.Is(err, errMaintenanceUnknown) {
		t.Fatal("symlink accepted", err)
	}
	if err := os.Link(path, filepath.Join(root, "hardlink.json")); err != nil {
		t.Fatal(err)
	}
	if _, err := readMaintenanceFile(directory, "owner.json", 4096); !errors.Is(err, errMaintenanceUnknown) {
		t.Fatal("multiple links accepted", err)
	}
	os.Remove(filepath.Join(root, "hardlink.json"))
	if err := os.Chmod(path, 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := readMaintenanceFile(directory, "owner.json", 4096); !errors.Is(err, errMaintenanceUnknown) {
		t.Fatal("public receipt accepted", err)
	}
	os.Chmod(path, 0600)
	if err := os.Chown(path, 65534, 0); err != nil {
		t.Fatal(err)
	}
	if _, err := readMaintenanceFile(directory, "owner.json", 4096); !errors.Is(err, errMaintenanceUnknown) {
		t.Fatal("nonroot owner accepted", err)
	}
	os.Chown(path, 0, 0)
	if err := os.WriteFile(path, make([]byte, 4097), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := readMaintenanceFile(directory, "owner.json", 4096); !errors.Is(err, errMaintenanceUnknown) {
		t.Fatal("oversize receipt accepted", err)
	}
	if err := syscall.Mkfifo(filepath.Join(root, "fifo"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := readMaintenanceFile(directory, "fifo", 4096); !errors.Is(err, errMaintenanceUnknown) {
		t.Fatal("FIFO accepted", err)
	}
	if err := os.Mkdir(filepath.Join(root, "directory"), 0700); err != nil {
		t.Fatal(err)
	}
	if _, err := readMaintenanceFile(directory, "directory", 4096); !errors.Is(err, errMaintenanceUnknown) {
		t.Fatal("directory accepted", err)
	}
}

func TestMaintenanceNativeParentsRejectWritableAndSymlinkComponents(t *testing.T) {
	root := maintenanceRootFileFixture(t)
	parent := filepath.Join(root, "parent")
	if err := os.Mkdir(parent, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(parent, "leaf"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(parent, 0777); err != nil {
		t.Fatal(err)
	}
	if directory, err := openMaintenanceDirectory(filepath.Join(parent, "leaf"), false, true); err == nil {
		directory.Close()
		t.Fatal("writable parent accepted")
	}
	os.Chmod(parent, 0700)
	if err := os.Symlink(parent, filepath.Join(root, "alias")); err != nil {
		t.Fatal(err)
	}
	if directory, err := openMaintenanceDirectory(filepath.Join(root, "alias", "leaf"), false, true); err == nil {
		directory.Close()
		t.Fatal("symlink parent accepted")
	}
}

// The fixed shared root can only be touched on a fresh, explicitly disposable
// native host. These tests are not emulated with NT permissions/flock stubs.
func maintenanceDisposableSharedRoot(t *testing.T) {
	t.Helper()
	if os.Geteuid() != 0 || os.Getenv("INCUDAL_MAINTENANCE_COORDINATION_TEST") != "disposable" {
		t.Skip("fresh disposable Linux root host with explicit coordination flag only")
	}
	if _, err := os.Lstat(maintenanceRoot); !os.IsNotExist(err) {
		t.Fatal("fixture must not contain any existing hardening state")
	}
	t.Cleanup(func() { _ = os.RemoveAll(maintenanceRoot) })
}

func TestMaintenanceNativeSharedLockZeroLengthAndPrivateReentry(t *testing.T) {
	maintenanceDisposableSharedRoot(t)
	ctx, release, err := acquireMaintenance(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	path := filepath.Join(maintenanceRoot, "maintenance.lock")
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0600 || info.Size() != 0 || info.Sys().(*syscall.Stat_t).Nlink != 1 {
		t.Fatal("unsafe shared lock", err)
	}
	if _, unlock, err := acquireMaintenance(context.Background()); !errors.Is(err, errMaintenancePending) {
		if unlock != nil {
			unlock()
		}
		t.Fatal("independent writer bypassed live lock", err)
	}
	_, nested, err := acquireMaintenance(ctx)
	if err != nil {
		t.Fatal("private same-flow context self-locked", err)
	}
	nested()
	if _, unlock, err := acquireMaintenance(context.Background()); !errors.Is(err, errMaintenancePending) {
		if unlock != nil {
			unlock()
		}
		t.Fatal("nested release unlocked original writer", err)
	}
	release()
	_, fresh, err := acquireMaintenance(ctx)
	if err != nil {
		t.Fatal("released private token bypassed revalidation", err)
	}
	fresh()
	if err := os.WriteFile(path, []byte("must-not-truncate"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, unlock, err := acquireMaintenance(context.Background()); !errors.Is(err, errMaintenanceUnknown) {
		if unlock != nil {
			unlock()
		}
		t.Fatal("nonzero lock accepted", err)
	}
	data, _ := os.ReadFile(path)
	if string(data) != "must-not-truncate" {
		t.Fatal("unsafe lock contents modified")
	}
}

func TestMaintenanceNativePersistentJournalsOutliveExecutionLock(t *testing.T) {
	maintenanceDisposableSharedRoot(t)
	_, release, err := acquireMaintenance(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	release()
	path := filepath.Join(maintenanceRoot, "kernel-maintenance.json")
	data := maintenanceTestJSON(t, maintenanceTestKernel("prepared"))
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ {
		if _, unlock, err := acquireMaintenance(context.Background()); !errors.Is(err, errMaintenancePending) {
			if unlock != nil {
				unlock()
			}
			t.Fatal("persistent original preparation released after flock/process ended", err)
		}
	}
	current, _ := os.ReadFile(path)
	if !bytes.Equal(current, data) {
		t.Fatal("old journal/hash/budget mutated")
	}
	if err := os.WriteFile(filepath.Join(maintenanceRoot, "maintenance-owner.json"), []byte(`{"version":1}`), 0600); err != nil {
		t.Fatal(err)
	}
	if _, unlock, err := acquireMaintenance(context.Background()); !errors.Is(err, errMaintenanceUnknown) {
		if unlock != nil {
			unlock()
		}
		t.Fatal("unknown owner silently cleared", err)
	}
	current, _ = os.ReadFile(path)
	if !bytes.Equal(current, data) {
		t.Fatal("conflicting owner rewrote original journal")
	}
}
