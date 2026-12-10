package provisioning

import (
	"reflect"
	"strings"
	"testing"
)

func TestHeartbeatCompatibilityPermitBindsAuthenticatedTarget(t *testing.T) {
	hash := strings.Repeat("a", 64)
	permit := &CompatPermit{RequestID: "11111111-1111-4111-8111-111111111111", Guests: []CompatGuestPermit{{Name: "original", UUID: "original"}}}
	for _, authenticated := range []bool{false, true} {
		for _, reported := range []string{"", "invalid", strings.ToUpper(hash), hash} {
			bound := BindHeartbeatCompatPermit(permit, reported, authenticated)
			if authenticated && reported == hash {
				if bound == nil || bound.BinaryHash != hash || bound.RequestID != permit.RequestID {
					t.Fatal("original nonce-authenticated target was not bound")
				}
				bound.Guests[0].Name = "changed"
				if permit.Guests[0].Name != "original" || permit.BinaryHash != "" {
					t.Fatal("binding mutated the original response")
				}
			} else if bound != nil {
				t.Fatal("unauthenticated or invalid target received a permit")
			}
		}
	}
	for _, explicit := range []string{"invalid", strings.Repeat("b", 64), hash} {
		permit.BinaryHash = explicit
		bound := BindHeartbeatCompatPermit(permit, hash, true)
		if (bound != nil) != (explicit == hash) {
			t.Fatal("explicit target mismatch was not refused", explicit)
		}
	}
	if BindHeartbeatCompatPermit(nil, hash, true) != nil {
		t.Fatal("absent permission was invented")
	}
}

func TestCompatibilityGenerationForOldAndNewControllers(t *testing.T) {
	baseline := &CompatVerifiedStatus{Version: 1, Phase: "verified", RequestID: "original", BinaryHash: strings.Repeat("a", 64)}
	status := Status{IncusCompat: "needed", CompatRequest: "original", CompatHash: strings.Repeat("b", 64), CompatVerified: baseline}
	for _, ready := range []bool{false, true} {
		modern := reportCompatibilityGeneration(status, true, ready)
		if modern.CompatHash != status.CompatHash || modern.IncusCompat != "needed" {
			t.Fatal("new controller lost the explicit candidate")
		}
		legacy := reportCompatibilityGeneration(status, false, ready)
		if legacy.CompatHash != baseline.BinaryHash || legacy.CompatRequest != baseline.RequestID || (legacy.IncusCompat == "verified") != ready {
			t.Fatal("old controller received an uninstalled target or unactivated libraries")
		}
	}
	if status.CompatHash != strings.Repeat("b", 64) || baseline.BinaryHash != strings.Repeat("a", 64) {
		t.Fatal("wire selection rewrote the original evidence")
	}
}

func TestToolDriftSelectsOnlyBrokenOwnerPackages(t *testing.T) {
	if !reflect.DeepEqual(brokenToolPackages([]string{"aa-exec"}, true), []string{"apparmor-utils"}) || !reflect.DeepEqual(brokenToolPackages([]string{"aa-exec"}, false), []string{"apparmor"}) {
		t.Fatal("one AppArmor tool drift reinstalled unrelated LXCFS/storage services")
	}
	if !reflect.DeepEqual(brokenToolPackages([]string{"btrfs", "btrfstune", "mkfs.btrfs"}, false), []string{"btrfs-progs"}) {
		t.Fatal("duplicate owners in repair transaction")
	}
}

func TestDistributionPackages(t *testing.T) {
	for _, release := range []string{"ID=alpine\nVERSION_ID=3.22.2", "ID=\"alpine\"\nVERSION_ID=3.24.3", "ID=debian", "ID=ubuntu"} {
		p, err := packagesFor(release)
		if err != nil || len(p) < 7 {
			t.Fatalf("missing tools: %v", err)
		}
		if p[0] != "apparmor" && p[0] != "apparmor-utils" {
			t.Fatal(p)
		}
	}
	if _, err := packagesFor("ID=unknown"); err == nil {
		t.Fatal("unsupported distribution accepted")
	}
}
