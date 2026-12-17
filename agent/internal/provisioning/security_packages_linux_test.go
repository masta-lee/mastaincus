//go:build linux

package provisioning

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"sort"
	"strings"
	"testing"
	"time"
)

func TestNativeSecurityPackageInventoryAndUpdate(t *testing.T) {
	if os.Getenv("INCUDAL_SYSINFO_COMPAT_TEST") != "disposable" {
		t.Skip("disposable Alpine root only")
	}
	nativePackageMaintenanceEnrollment(t)
	ctx, cancel := context.WithTimeout(context.Background(), 180*time.Second)
	defer cancel()
	world, err := os.ReadFile("/etc/apk/world")
	if err != nil {
		t.Fatal(err)
	}
	beforeOutput, err := run(ctx, "apk", "info", "-v")
	if err != nil {
		t.Fatal(err)
	}
	before, err := securityInstalledPackages(string(beforeOutput))
	if err != nil || len(before) == 0 {
		t.Fatal("actual apk inventory invalid", err)
	}
	if err = nativeSecurityPackagePass(ctx); err != nil {
		t.Fatal("signed bounded leaf update", err)
	}
	repositories, err := os.ReadFile("/etc/apk/repositories")
	if err != nil {
		t.Fatal(err)
	}
	legacy := strings.ReplaceAll(string(repositories), "https://cdn.alpinelinux.org/v3.25/", "https://dl-cdn.alpinelinux.org/alpine/v3.25/")
	legacy = strings.ReplaceAll(legacy, "https://dl-cdn.alpinelinux.org/", "http://dl-cdn.alpinelinux.org/")
	if err = os.WriteFile("/etc/apk/repositories", []byte(legacy), 0644); err != nil {
		t.Fatal(err)
	}
	defer os.WriteFile("/etc/apk/repositories", repositories, 0644)
	if err = nativeSecurityPackagePass(ctx); err != nil {
		t.Fatal("legacy official HTTP settings must use independent signed HTTPS transaction", err)
	}
	retained, err := os.ReadFile("/etc/apk/repositories")
	if err != nil || string(retained) != legacy {
		t.Fatal("security patch rewrote the original administrator repository file", err)
	}
	afterOutput, err := run(ctx, "apk", "info", "-v")
	if err != nil {
		t.Fatal(err)
	}
	after, err := securityInstalledPackages(string(afterOutput))
	if err != nil {
		t.Fatal(err)
	}
	allowed := map[string]bool{}
	for _, name := range securityLeaves {
		allowed[name] = true
	}
	for name, version := range after {
		if before[name] == "" && !securityPythonSplit(map[string]string{"python3": after["python3"]}, name, version) && !(name == "gdbm" && version == "1.26-r0" && after["python3-ndbm"] == "3.14.10-r3") {
			t.Fatal("leaf update added an unreviewed package")
		}
	}
	for name, version := range before {
		python := false
		for _, target := range securityPythonGroup {
			if target == name {
				python = reviewedSecurityPython(version) && after[name] == "3.14.10-r2"
				if name == "python3-ndbm" {
					python = version == "3.14.10-r2" && after[name] == "3.14.10-r3"
				}
			}
		}
		if after[name] != version && !allowed[name] && !python {
			t.Fatal("unrelated installed package changed")
		}
	}
	currentWorld, err := os.ReadFile("/etc/apk/world")
	if err != nil || string(currentWorld) != string(world) {
		t.Fatal("administrator world constraints changed", err)
	}
	if after["python3-ndbm"] != "" {
		if _, err = run(ctx, "python3", "-c", "import dbm.ndbm"); err != nil {
			t.Fatal("installed split module must actually import", err)
		}
	}
	t.Log("PASS actual Alpine apk: complete installed inventory, signed leaf update and unrelated package preservation")
}

func TestSecurityPythonOldGroupRequiresCompleteAlignedPlan(t *testing.T) {
	for _, old := range []string{"3.14.8-r0", "3.14.10-r1"} {
		before := map[string]string{"python3": old, "pyc": old, "python3-pyc": old, "python3-pycache-pyc0": old, "openssl": "3.5.9-r1"}
		plan := "Installing python3-ndbm (3.14.10-r2)\n"
		for _, name := range []string{"python3", "pyc", "python3-pyc", "python3-pycache-pyc0"} {
			plan += fmt.Sprintf("Upgrading %s (%s -> 3.14.10-r2)\n", name, old)
		}
		if err := safeSecurityPackagePlan(plan, before); err != nil {
			t.Fatal("reviewed complete Python split rejected", err)
		}
		for _, name := range []string{"python3", "pyc", "python3-pyc", "python3-pycache-pyc0"} {
			if safeSecurityPackagePlan(strings.ReplaceAll(plan, fmt.Sprintf("Upgrading %s (%s -> 3.14.10-r2)\n", name, old), ""), before) == nil {
				t.Fatal("partial interpreter group accepted", name)
			}
		}
		for _, bad := range []string{plan + "Installing gdbm (1.26-r0)", strings.ReplaceAll(plan, "3.14.10-r2", "3.14.12-r0"), strings.ReplaceAll(plan, "3.14.10-r2", "3.15.0-r0")} {
			if safeSecurityPackagePlan(bad, before) == nil {
				t.Fatal("unreviewed Python split accepted")
			}
		}
	}
}

func TestSecurityPythonSeparateCompanionRevisionBindsCompleteDependencyPlan(t *testing.T) {
	for _, old := range []string{"3.14.8-r0", "3.14.10-r1", "3.14.10-r2"} {
		before := map[string]string{"python3": old, "pyc": old, "python3-pyc": old, "python3-pycache-pyc0": old}
		plan := "Installing python3-ndbm (3.14.10-r3)\nInstalling gdbm (1.26-r0)\n"
		if old != "3.14.10-r2" {
			for _, name := range []string{"python3", "pyc", "python3-pyc", "python3-pycache-pyc0"} {
				plan += fmt.Sprintf("Upgrading %s (%s -> 3.14.10-r2)\n", name, old)
			}
		}
		if err := safeSecurityPackagePlan(plan, before); err != nil {
			t.Fatal("reviewed independently rebuilt module rejected", old, err)
		}
		for _, bad := range []string{strings.ReplaceAll(plan, "Installing gdbm (1.26-r0)\n", ""), strings.ReplaceAll(plan, "1.26-r0", "1.27-r0"), strings.ReplaceAll(plan, "3.14.10-r3", "3.14.11-r0"), plan + "Installing gdbm (1.26-r0)\n", plan + "Installing unexpected (1-r0)\n", strings.ReplaceAll(plan, "3.14.10-r2", "3.15.0-r0")} {
			if bad != plan && safeSecurityPackagePlan(bad, before) == nil {
				t.Fatal("incomplete or expanded dependency plan accepted", old, bad)
			}
		}
	}
	before := map[string]string{"python3": "3.14.10-r2", "python3-ndbm": "3.14.10-r2"}
	plan := "Upgrading python3-ndbm (3.14.10-r2 -> 3.14.10-r3)\nInstalling gdbm (1.26-r0)\n"
	if err := safeSecurityPackagePlan(plan, before); err != nil {
		t.Fatal("existing split companion security rebuild rejected", err)
	}
	after := securityExpectedPackages(before, plan)
	if err := safeSecurityPackagePlan("", after); err != nil {
		t.Fatal("current separate revisions must be idempotent", err)
	}
}

func TestNativeSecurityOldPythonSplit(t *testing.T) {
	if os.Getenv("INCUDAL_SECURITY_OLD_PYTHON_TEST") != "disposable" {
		t.Skip("official old Alpine cloud root only")
	}
	nativePackageMaintenanceEnrollment(t)
	ctx, cancel := context.WithTimeout(context.Background(), 180*time.Second)
	defer cancel()
	output, err := run(ctx, "apk", "info", "-v")
	before, parseErr := securityInstalledPackages(string(output))
	if err != nil || parseErr != nil || !reviewedSecurityPython(before["python3"]) || before["python3"] == "3.14.10-r2" || before["python3-ndbm"] != "" {
		t.Fatal("old signed root fixture required", err, parseErr)
	}
	world, err := os.ReadFile("/etc/apk/world")
	if err != nil {
		t.Fatal(err)
	}
	if err = nativeSecurityPackagePass(ctx); err != nil {
		t.Fatal("old interpreter split alignment failed", err)
	}
	output, err = run(ctx, "apk", "info", "-v")
	after, parseErr := securityInstalledPackages(string(output))
	if err != nil || parseErr != nil || !reviewedSecurityPythonCompanion(after["python3"], after["python3-ndbm"]) || len(after) != len(before)+1 && !(len(after) == len(before)+2 && securityPythonRequiresGdbm(after["python3-ndbm"]) && before["gdbm"] == "" && after["gdbm"] == "1.26-r0") {
		t.Fatal("old interpreter complete split not confirmed", err, parseErr)
	}
	allowed := map[string]bool{}
	for _, n := range append(append([]string{}, securityLeaves...), securityPythonGroup...) {
		allowed[n] = true
	}
	for n, v := range before {
		if after[n] != v && !allowed[n] {
			t.Fatal("unrelated package changed", n)
		}
	}
	for n, v := range after {
		if before[n] == "" && n != "python3-ndbm" && !(n == "gdbm" && v == "1.26-r0" && securityPythonRequiresGdbm(after["python3-ndbm"])) {
			t.Fatal("unrelated package added", n)
		}
	}
	current, err := os.ReadFile("/etc/apk/world")
	if err != nil || string(current) != string(world) {
		t.Fatal("old interpreter alignment changed world")
	}
	if err = nativeSecurityPackagePass(ctx); err != nil {
		t.Fatal("old interpreter repaired repeat failed", err)
	}
	output, err = run(ctx, "apk", "info", "-v")
	again, parseErr := securityInstalledPackages(string(output))
	if err != nil || parseErr != nil || !reflect.DeepEqual(after, again) {
		t.Fatal("repeat changed complete inventory")
	}
	fmt.Println("PASS official old Python root: signed complete group alignment, real dbm import, unchanged world and repeat")
	if _, err = run(ctx, "python3", "-c", "import dbm.ndbm"); err != nil {
		t.Fatal("real split module import", err)
	}
}

func nativeSecurityPackagePass(ctx context.Context) error {
	pass, done := context.WithTimeout(ctx, 60*time.Second)
	defer done()
	return repairSecurityPackages(pass)
}

func nativePackageMaintenanceEnrollment(t *testing.T) {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Fatal("native package fixture requires disposable root")
	}
	for _, path := range []string{"/opt/incudal", maintenanceRoot, "/etc/incudal-onboarding-id"} {
		if _, err := os.Lstat(path); !os.IsNotExist(err) {
			t.Fatal("native package fixture contains existing management state")
		}
	}
	if err := os.WriteFile("/etc/incudal-onboarding-id", []byte(maintenanceTestNode+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Remove("/etc/incudal-onboarding-id"); _ = os.RemoveAll(filepath.Clean(maintenanceRoot)) })
	t.Cleanup(func() {
		if !t.Failed() {
			return
		}
		node, _, nodeErr := readLegacyWorldFile("/etc/incudal-onboarding-id", false)
		boot, bootErr := os.ReadFile("/proc/sys/kernel/random/boot_id")
		t.Log("native writer identity facts", "nodeReadable", nodeErr == nil, "nodeUUID", maintenanceUUID.MatchString(strings.TrimSpace(string(node))),
			"bootReadable", bootErr == nil, "bootUUID", maintenanceUUID.MatchString(strings.TrimSpace(string(boot))))
		_, constructorErr := newAgentMaintenanceReceipt("tools", maintenanceTestRequest, strings.Repeat("a", 64),
			map[string]any{"operation": "provisioning-tools", "baselineHash": strings.Repeat("b", 64), "targets": []string{"tar"}})
		t.Log("native independent constructor", constructorErr)
		_, release, acquisitionErr := acquireMaintenance(context.Background())
		if release != nil {
			release()
		}
		t.Log("native independent root acquisition", acquisitionErr)
		if receipt, receiptErr := readAgentMaintenanceReceipt(); receiptErr == nil && receipt != nil && receipt.Kind == "packages" {
			var plan agentPackagePlan
			if json.Unmarshal(receipt.Plan, &plan) == nil {
				names := []string{}
				for name, version := range plan.Expected {
					if plan.Before[name] != version {
						names = append(names, name)
					}
				}
				sort.Strings(names)
				for _, name := range names {
					leaf, err := agentPackageCacheArchive(plan.CacheFiles, name, plan.Expected[name])
					t.Log("native original archive binding", name, plan.Expected[name], leaf, err)
					if err != nil {
						continue
					}
					file, err := os.Open(filepath.Join("/var/lib/incudal-agent", plan.CacheID, leaf))
					if err != nil {
						t.Log("native original archive unreadable", name)
						continue
					}
					manifest, formatErr := agentPackageManifest(context.Background(), file, name, plan.Expected[name], map[string]string{"amd64": "x86_64", "arm64": "aarch64"}[runtime.GOARCH])
					file.Close()
					t.Log("native original archive format", name, len(manifest), formatErr)
					if formatErr == nil {
						t.Log("native original archive file readback", name, verifyAgentPackageManifest(context.Background(), manifest))
					}
				}
			}
		}
		for _, path := range []string{"/var", "/var/lib", "/var/lib/incudal-agent", maintenanceRoot} {
			info, err := os.Lstat(path)
			if err == nil {
				t.Log("native protected directory", path, info.Mode().String())
			}
		}
	})
}

func TestSecurityPythonSplitOnlyAdoptsMatchingReviewedCompanion(t *testing.T) {
	before := map[string]string{"python3": "3.14.10-r2", "openssl": "3.5.7-r0", "linux-virt": "6.12.1-r0"}
	plan := "(1/2) Upgrading openssl (3.5.7-r0 -> 3.5.9-r0)\n(2/2) Installing python3-ndbm (3.14.10-r2)\nOK: 220 packages"
	if err := safeSecurityPackagePlan(plan, before); err != nil {
		t.Fatal(err)
	}
	expected := securityExpectedPackages(before, plan)
	if expected["python3-ndbm"] != before["python3"] || expected["linux-virt"] != before["linux-virt"] || len(expected) != len(before)+1 || before["python3-ndbm"] != "" {
		t.Fatal("split must preserve complete original inventory")
	}
	for _, change := range []string{"Installing python3-ndbm (3.14.10-r1)", "Installing python3-ndbm (3.14.11-r0)", "Installing python3-pyc (3.14.10-r2)", "Installing python3-ndbm (3.14.10-r2)\nInstalling python3-ndbm (3.14.10-r2)", plan + "\nInstalling gdbm (1.26-r0)", plan + "\nUpgrading python3 (3.14.10-r2 -> 3.14.11-r0)", plan + "\nRemoving linux-virt"} {
		if safeSecurityPackagePlan(change, before) == nil {
			t.Fatal("unreviewed dependency accepted", change)
		}
	}
	for _, version := range []string{"", "3.14.10-r1", "3.14.11-r0"} {
		if safeSecurityPackagePlan(plan, map[string]string{"python3": version, "openssl": "3.5.7-r0"}) == nil {
			t.Fatal("different interpreter accepted", version)
		}
	}
	if safeSecurityPackagePlan(plan, map[string]string{"python3": "3.14.10-r2", "python3-ndbm": "3.14.10-r2", "openssl": "3.5.7-r0"}) == nil {
		t.Fatal("existing companion reinstall accepted")
	}
}

func TestNativeSecurityPythonSplitRecovery(t *testing.T) {
	if os.Getenv("INCUDAL_SYSINFO_COMPAT_TEST") != "disposable" {
		t.Skip("disposable Alpine root only")
	}
	nativePackageMaintenanceEnrollment(t)
	ctx, cancel := context.WithTimeout(context.Background(), 180*time.Second)
	defer cancel()
	output, err := run(ctx, "apk", "info", "-v")
	before, parseErr := securityInstalledPackages(string(output))
	if err != nil || parseErr != nil || !reviewedSecurityPythonCompanion(before["python3"], before["python3-ndbm"]) {
		t.Fatal("native split fixture requires exact signed Python group", err, parseErr)
	}
	world, err := os.ReadFile("/etc/apk/world")
	if err != nil {
		t.Fatal(err)
	}
	// Reproduce the observed installed DB after an interrupted dependency
	// split in this throwaway root. Product code never edits APK's database.
	database := "/lib/apk/db/installed"
	data, err := os.ReadFile(database)
	if err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(database)
	if err != nil {
		t.Fatal(err)
	}
	entries := strings.Split(string(data), "\n\n")
	kept := []string{}
	removed := 0
	for _, entry := range entries {
		if strings.Contains("\n"+entry+"\n", "\nP:python3-ndbm\n") {
			removed++
			continue
		}
		kept = append(kept, entry)
	}
	if removed != 1 {
		t.Fatal("ambiguous split fixture")
	}
	if err = os.WriteFile(database, []byte(strings.Join(kept, "\n\n")), info.Mode().Perm()); err != nil {
		t.Fatal(err)
	}
	output, err = run(ctx, "apk", "info", "-v")
	missing, parseErr := securityInstalledPackages(string(output))
	if err != nil || parseErr != nil || missing["python3-ndbm"] != "" || len(missing) != len(before)-1 {
		t.Fatal("split fixture not established")
	}
	if err = nativeSecurityPackagePass(ctx); err != nil {
		t.Fatal("reviewed split recovery failed", err)
	}
	output, err = run(ctx, "apk", "info", "-v")
	after, parseErr := securityInstalledPackages(string(output))
	if err != nil || parseErr != nil || !reflect.DeepEqual(before, after) {
		t.Fatal("split must restore exact complete inventory", err, parseErr)
	}
	current, err := os.ReadFile("/etc/apk/world")
	if err != nil || string(current) != string(world) {
		t.Fatal("split changed original world")
	}
	if err = nativeSecurityPackagePass(ctx); err != nil {
		t.Fatal("repeated repaired transaction", err)
	}
	fmt.Println("PASS real signed APK split recovery and repeated maintenance preserve world and complete inventory")
}

func TestSecurityPythonReviewed311GroupRequiresCompletePlan(t *testing.T) {
	for _, old := range []string{"3.14.8-r0", "3.14.10-r1", "3.14.10-r2"} {
		before := map[string]string{"python3": old, "pyc": old, "python3-pyc": old, "python3-pycache-pyc0": old, "linux-virt": "6.18.58-r0"}
		plan := "Installing python3-ndbm (3.14.11-r0)\nInstalling gdbm (1.26-r0)\n"
		for _, name := range []string{"python3", "pyc", "python3-pyc", "python3-pycache-pyc0"} {
			plan += fmt.Sprintf("Upgrading %s (%s -> 3.14.11-r0)\n", name, old)
		}
		if err := safeSecurityPackagePlan(plan, before); err != nil {
			t.Fatal("complete reviewed 3.14.11 patch group refused", old, err)
		}
		for _, bad := range []string{
			strings.ReplaceAll(plan, "Installing gdbm (1.26-r0)\n", ""),
			strings.ReplaceAll(plan, "1.26-r0", "1.27-r0"),
			strings.ReplaceAll(plan, "Installing python3-ndbm (3.14.11-r0)", "Installing python3-ndbm (3.14.10-r3)"),
			strings.ReplaceAll(plan, fmt.Sprintf("Upgrading python3-pyc (%s -> 3.14.11-r0)\n", old), ""),
			strings.ReplaceAll(plan, "3.14.11-r0", "3.14.12-r0"),
			plan + "Installing unrelated (1-r0)\n", plan + "Removing linux-virt\n",
		} {
			if safeSecurityPackagePlan(bad, before) == nil {
				t.Fatal("partial, mixed, future or expanded Python group accepted", old, bad)
			}
		}
	}
	current := map[string]string{"python3": "3.14.11-r0", "gdbm": "1.26-r0"}
	if err := safeSecurityPackagePlan("Installing python3-ndbm (3.14.11-r0)\n", current); err != nil {
		t.Fatal("same reviewed interpreter companion recovery refused", err)
	}
	for _, version := range []string{"3.14.10-r2", "3.14.10-r3", "3.14.12-r0", "3.15.0-r0"} {
		if safeSecurityPackagePlan("Installing python3-ndbm ("+version+")\n", current) == nil {
			t.Fatal("different interpreter companion accepted", version)
		}
	}
}

func TestSecurityPackageCompleteInventoryAndPinnedInstall(t *testing.T) {
	seen := map[string]bool{}
	for _, name := range securityLeaves {
		if seen[name] {
			t.Fatal("duplicate security target", name)
		}
		seen[name] = true
	}
	before, err := securityInstalledPackages("openssl-3.5.7-r0\nlibssl3-3.5.7-r0\nlinux-virt-6.12.1-r0\n")
	if err != nil || before["linux-virt"] != "6.12.1-r0" || before["libssl3"] != "3.5.7-r0" {
		t.Fatal(before, err)
	}
	for _, output := range []string{"openssl-3.5.7-r0\nopenssl-3.5.9-r0", "WARNING: ignored inventory", "invalid-package"} {
		if _, err := securityInstalledPackages(output); err == nil {
			t.Fatal("ambiguous inventory accepted")
		}
	}
	plan := "Upgrading openssl (3.5.7-r0 -> 3.5.9-r0)"
	expected := securityExpectedPackages(before, plan)
	if before["openssl"] != "3.5.7-r0" || expected["openssl"] != "3.5.9-r0" {
		t.Fatal("baseline mutated")
	}
	for _, delta := range []string{"openssl-3.5.9-r0\nlibssl3-3.5.7-r0", "openssl-3.5.9-r0\nlibssl3-3.5.9-r0\nlinux-virt-6.12.1-r0", "openssl-3.5.9-r0\nlibssl3-3.5.7-r0\nlinux-virt-6.12.1-r0\nextra-1.0-r0"} {
		after, err := securityInstalledPackages(delta)
		if err != nil || reflect.DeepEqual(expected, after) {
			t.Fatal("unreviewed install/removal/dependency accepted")
		}
	}
}

func TestNativeAlpinePackageInventorySeparatesIndexDiagnostics(t *testing.T) {
	if os.Getenv("INCUDAL_PROVISIONING_NATIVE_TEST") != "disposable" {
		t.Skip("native Alpine package manager")
	}
	if _, err := os.Stat("/etc/alpine-release"); err != nil {
		t.Skip("Alpine APK inventory only")
	}
	output, err := run(context.Background(), "apk", "info", "-v")
	if err != nil {
		t.Fatal(err)
	}
	packages, err := securityInstalledPackages(string(output))
	if err != nil || len(packages) == 0 || packages["apk-tools"] == "" {
		t.Fatal("real installed database must remain valid even without cached repository indexes", err)
	}
}

func TestSecurityPackagePlanRejectsUnrelatedRemovalAndMajorChange(t *testing.T) {
	for _, pair := range [][3]string{{"ca-certificates", "20261020-r0", "20261120-r0"}, {"libintl", "1-r0", "1-r1"}} {
		if !securitySameSeries(pair[0], pair[1], pair[2]) {
			t.Fatal("signed revision rejected", pair)
		}
	}
	for _, pair := range [][3]string{{"openssl", "3.5.9-r0", "4.0.0-r0"}, {"ca-certificates", "20261020-r0", "unknown"}, {"libintl", "1-r0", "2-r0"}} {
		if securitySameSeries(pair[0], pair[1], pair[2]) {
			t.Fatal("unreviewed series accepted", pair)
		}
	}
	before := map[string]string{"openssl": "3.5.7-r0", "curl": "8.16.0-r0"}
	if err := safeSecurityPackagePlan("(1/1) Upgrading openssl (3.5.7-r0 -> 3.5.9-r0)", before); err != nil {
		t.Fatal(err)
	}
	if err := safeSecurityPackagePlan("Upgrading lxc-libs (7.0.0-r0 -> 7.0.1-r0)\nUpgrading sqlite-libs (3.53.3-r0 -> 3.53.4-r0)", map[string]string{"lxc-libs": "7.0.0-r0", "sqlite-libs": "3.53.3-r0"}); err != nil {
		t.Fatal("actual daemon runtime dependencies excluded", err)
	}
	paired := map[string]string{"rsync": "3.5.0-r0", "rsync-openrc": "3.5.0-r0", "linux-virt": "6.12.1-r0"}
	pairedPlan := "Upgrading rsync (3.5.0-r0 -> 3.5.2-r1)\nUpgrading rsync-openrc (3.5.0-r0 -> 3.5.2-r1)"
	if err := safeSecurityPackagePlan(pairedPlan, paired); err != nil {
		t.Fatal("installed same-series rsync companion must not block the entire signed patch plan", err)
	}
	expectedPair := securityExpectedPackages(paired, pairedPlan)
	if expectedPair["rsync-openrc"] != "3.5.2-r1" || expectedPair["linux-virt"] != paired["linux-virt"] || paired["rsync"] != "3.5.0-r0" {
		t.Fatal("paired update failed to preserve the original full inventory")
	}
	for _, unreviewed := range []string{"Upgrading rsync-openrc (3.5.0-r0 -> 4.0.0-r0)", "Installing rsync-openrc (3.5.2-r1)", pairedPlan + "\nUpgrading linux-virt (6.12.1-r0 -> 6.12.2-r0)"} {
		if safeSecurityPackagePlan(unreviewed, paired) == nil {
			t.Fatal("companion acceptance loosened unrelated installation or series guards", unreviewed)
		}
	}
	if err := safeSecurityPackagePlan("Upgrading musl (1.2.5-r0 -> 1.2.5-r1)", map[string]string{"musl": "1.2.5-r0"}); err == nil {
		t.Fatal("unreviewed libc maintenance allowed")
	}
	for _, output := range []string{"Removing openssl", "Upgrading openssl (4.0.0-r0)", "Upgrading linux-virt (6.20.1-r0)", "Installing unknown (1.0-r0)", "Downgrading curl (8.0-r0)", "UNTRUSTED"} {
		if safeSecurityPackagePlan(output, before) == nil {
			t.Fatal(output)
		}
	}
	for _, duplicate := range []string{
		"Upgrading openssl (3.5.7-r0 -> 3.5.9-r0)\nUpgrading openssl (3.5.7-r0 -> 3.5.9-r0)",
		"Upgrading openssl (3.5.7-r0 -> 3.5.9-r0)\nUpgrading openssl (3.5.7-r0 -> 3.5.10-r0)",
	} {
		if safeSecurityPackagePlan(duplicate, before) == nil {
			t.Fatal("repeated or conflicting package targets must be refused")
		}
	}
}
