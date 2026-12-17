package provisioning

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"runtime"
	"strings"
	"testing"
	"time"
)

const maintenanceTestRequest = "11111111-1111-4111-8111-111111111111"
const maintenanceTestBoot = "22222222-2222-4222-8222-222222222222"
const maintenanceTestNode = "33333333-3333-4333-8333-333333333333"

func maintenanceTestJSON(t *testing.T, value any) []byte {
	t.Helper()
	data, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return data
}
func maintenanceTestOwner(kind, phase, prepare string) map[string]any {
	return map[string]any{"version": json.Number("1"), "kind": kind, "requestId": maintenanceTestRequest, "identityHash": strings.Repeat("a", 64), "bootId": maintenanceTestBoot, "phase": phase, "prepareHash": prepare, "updatedAt": json.Number("1")}
}
func maintenanceTestAppArmor(phase string) map[string]any {
	identity := map[string]any{"nodeId": maintenanceTestNode, "requestId": maintenanceTestRequest, "identityHash": strings.Repeat("a", 64), "bootId": maintenanceTestBoot, "recipe": "alpine-apparmor-extlinux-v1", "architecture": "x86_64", "customers": []any{}}
	state := map[string]any{"version": json.Number("1"), "identity": identity, "phase": phase, "beforeHash": strings.Repeat("b", 64), "afterHash": strings.Repeat("c", 64), "customerBoot": []any{}, "runlevelBefore": false, "bootMode": json.Number("420")}
	state["prepareHash"] = maintenanceJSONHash([]any{identity, state["beforeHash"], state["afterHash"], false, json.Number("420"), nil}, false)
	if phase == "rolled-back" {
		state["rolledBackAt"] = json.Number("1")
	}
	return state
}
func maintenanceTestKernel(phase string) map[string]any {
	proof := map[string]any{"sha256": strings.Repeat("b", 64), "size": json.Number("1"), "mode": json.Number("420"), "uid": json.Number("0"), "gid": json.Number("0")}
	artifacts := map[string]any{"/boot/extlinux.conf": proof, "/boot/vmlinuz-virt": proof, "/boot/initramfs-virt": proof}
	baseline := map[string]any{"bootloader": "extlinux", "config": "/boot/extlinux.conf", "arguments": []any{"root=UUID=fixed"}, "artifacts": artifacts, "controls": map[string]any{"/etc/apk/world": proof}, "tools": map[string]any{"apk": map[string]any{"path": "/sbin/apk", "proof": proof}}, "modules": map[string]any{"modules.dep": proof}, "identity": map[string]any{"/etc/incudal-onboarding-id": proof}, "cmdline": "root=UUID=fixed"}
	plan := map[string]any{"status": "available", "branch": "3.24", "flavor": "linux-virt", "bootloader": "extlinux", "runningRelease": "6.18.58-0-virt", "installedVersion": "6.18.58-r0", "candidateVersion": "6.18.66-r0", "candidateRelease": "6.18.66-0-virt", "planHash": nil, "reason": nil}
	transaction := map[string]any{"plan": plan, "context": map[string]any{"/etc/apk/world": proof}, "installed": map[string]any{"linux-virt": "6.18.58-r0", "incus": "6.21-r0"}, "expectedInstalled": map[string]any{"linux-virt": "6.18.66-r0", "incus": "6.21-r0"}, "baseline": baseline, "cache": map[string]any{"package.apk": proof}, "payload": map[string]any{"/boot/vmlinuz-virt": proof}, "reactivation": false, "staging": map[string]any{"started": true}, "candidateArtifacts": artifacts, "candidateModules": map[string]any{"modules.dep": proof}}
	original := map[string]any{}
	for key, value := range transaction {
		if key != "staging" && key != "candidateArtifacts" && key != "candidateModules" {
			original[key] = value
		}
	}
	plan["planHash"] = maintenanceJSONHash(original, true)
	identity := map[string]any{"nodeId": maintenanceTestNode, "requestId": maintenanceTestRequest, "identityHash": strings.Repeat("a", 64), "bootId": maintenanceTestBoot, "recipe": "alpine-kernel-patch-v1", "architecture": "x86_64", "expectedPlanHash": plan["planHash"]}
	state := map[string]any{"version": json.Number("1"), "identity": identity, "phase": phase, "plan": plan, "transaction": transaction, "reboot": map[string]any{"issuedAt": json.Number("1"), "originalBootId": maintenanceTestBoot}, "rolledBackAt": nil}
	state["prepareHash"] = maintenanceJSONHash([]any{identity, plan["planHash"], transaction["expectedInstalled"], artifacts, artifacts, transaction["candidateModules"]}, true)
	if phase == "rolled-back" {
		state["rolledBackAt"] = json.Number("2")
	}
	return state
}

func maintenanceTestKernelBranch(phase, branch, architecture string) map[string]any {
	state := maintenanceTestKernel(phase)
	plan := state["plan"].(map[string]any)
	plan["branch"] = branch
	plan["runningRelease"], plan["installedVersion"] = "7.3.1-0-virt", "7.3.1-r0"
	plan["candidateRelease"], plan["candidateVersion"] = "7.3.9-0-virt", "7.3.9-r0"
	plan["planHash"] = nil
	transaction := state["transaction"].(map[string]any)
	transaction["installed"].(map[string]any)["linux-virt"] = "7.3.1-r0"
	transaction["expectedInstalled"].(map[string]any)["linux-virt"] = "7.3.9-r0"
	original := map[string]any{}
	for key, value := range transaction {
		if key != "staging" && key != "candidateArtifacts" && key != "candidateModules" {
			original[key] = value
		}
	}
	plan["planHash"] = maintenanceJSONHash(original, true)
	identity := state["identity"].(map[string]any)
	identity["expectedPlanHash"], identity["architecture"] = plan["planHash"], architecture
	state["prepareHash"] = maintenanceJSONHash([]any{identity, plan["planHash"], transaction["expectedInstalled"],
		transaction["baseline"].(map[string]any)["artifacts"], transaction["candidateArtifacts"], transaction["candidateModules"]}, true)
	return state
}

func TestMaintenanceStable325RestoredKernelKeepsOriginalOwner(t *testing.T) {
	for _, architecture := range []string{"x86_64", "aarch64"} {
		for _, phase := range []string{"activated", "rolled-back"} {
			state := maintenanceTestKernelBranch(phase, "3.25", architecture)
			data := maintenanceTestJSON(t, state)
			original := append([]byte(nil), data...)
			ownerPhase := "verified"
			if phase == "rolled-back" {
				ownerPhase = "rolled-back"
			}
			owner := maintenanceTestOwner("kernel", ownerPhase, state["prepareHash"].(string))
			if err := maintenanceWriteAllowed(maintenanceTestJSON(t, owner), data, nil); err != nil {
				t.Fatal("restored stable 3.25 verified journal rejected", architecture, phase, err)
			}
			if err := maintenanceWriteAllowed(nil, data, nil); !errors.Is(err, errMaintenanceLegacyTerminal) {
				t.Fatal("restored journal released without its original complete hook", err)
			}
			owner["requestId"] = maintenanceTestNode
			if err := maintenanceWriteAllowed(maintenanceTestJSON(t, owner), data, nil); !errors.Is(err, errMaintenanceConflict) {
				t.Fatal("stable 3.25 accepted another recovery request", err)
			}
			if !bytes.Equal(data, original) {
				t.Fatal("restored original journal bytes changed")
			}
			unknown := maintenanceTestKernelBranch(phase, "3.26", architecture)
			owner = maintenanceTestOwner("kernel", ownerPhase, unknown["prepareHash"].(string))
			if err := maintenanceWriteAllowed(maintenanceTestJSON(t, owner), maintenanceTestJSON(t, unknown), nil); !errors.Is(err, errMaintenanceUnknown) {
				t.Fatal("unreviewed branch accepted", err)
			}
		}
	}
}

func TestMaintenanceOwnerStrictSchemaAndPhases(t *testing.T) {
	good := maintenanceTestOwner("kernel", "verified", strings.Repeat("b", 64))
	if _, err := parseMaintenanceOwner(maintenanceTestJSON(t, good)); err != nil {
		t.Fatal(err)
	}
	for key, values := range map[string][]any{
		"version":      {true, json.Number("1.0"), json.Number("2"), "1"},
		"kind":         {"service", "Kernel", nil},
		"requestId":    {"unsafe", []any{maintenanceTestRequest}},
		"identityHash": {strings.Repeat("A", 64), strings.Repeat("a", 63)},
		"bootId":       {"unsafe", nil},
		"phase":        {"expired", "prepared|reboot-intent", "", []any{"verified"}},
		"prepareHash":  {nil, strings.Repeat("a", 65)},
		"updatedAt":    {json.Number("0"), json.Number("-1"), json.Number("1.5"), true, json.Number("999999999999999999999999")},
	} {
		for _, bad := range values {
			copy := maintenanceTestOwner("kernel", "verified", strings.Repeat("b", 64))
			copy[key] = bad
			if _, err := parseMaintenanceOwner(maintenanceTestJSON(t, copy)); err == nil {
				t.Fatalf("accepted unsafe %s=%v", key, bad)
			}
		}
	}
	for key := range good {
		copy := maintenanceTestOwner("kernel", "verified", strings.Repeat("b", 64))
		delete(copy, key)
		if _, err := parseMaintenanceOwner(maintenanceTestJSON(t, copy)); err == nil {
			t.Fatalf("accepted missing %s", key)
		}
	}
	good["unknown"] = "field"
	if _, err := parseMaintenanceOwner(maintenanceTestJSON(t, good)); err == nil {
		t.Fatal("extra field accepted")
	}
	for _, raw := range []string{`null`, `[]`, `{}`, `{"version":1,"version":1}`, `{"outer":{"phase":"a","phase":"b"}}`, `{} {}`, strings.Repeat("[", 66) + strings.Repeat("]", 66)} {
		if _, err := parseMaintenanceOwner([]byte(raw)); err == nil {
			t.Fatalf("unsafe JSON accepted: %.100s", raw)
		}
	}
	if _, err := maintenanceJSON([]byte(`{"outer":{"phase":"a","phase":"b"}}`)); err == nil {
		t.Fatal("nested duplicate key became last-key-wins")
	}
}

func TestMaintenanceKernelOwnerRequiresSameRequestAndCompleteHook(t *testing.T) {
	kernel := maintenanceTestKernel("activated")
	data := maintenanceTestJSON(t, kernel)
	original := append([]byte{}, data...)
	owner := maintenanceTestOwner("kernel", "verified", kernel["prepareHash"].(string))
	if err := maintenanceWriteAllowed(maintenanceTestJSON(t, owner), data, nil); err != nil {
		t.Fatal("trusted complete hook rejected", err)
	}
	if err := maintenanceWriteAllowed(nil, data, nil); !errors.Is(err, errMaintenanceLegacyTerminal) {
		t.Fatal("legacy activated receipt released without full acceptance", err)
	}
	owner["phase"] = "activated"
	if err := maintenanceWriteAllowed(maintenanceTestJSON(t, owner), data, nil); !errors.Is(err, errMaintenancePending) {
		t.Fatal("activated released persistent ownership", err)
	}
	for _, field := range []string{"requestId", "identityHash", "bootId", "prepareHash"} {
		bad := maintenanceTestOwner("kernel", "verified", kernel["prepareHash"].(string))
		if field == "requestId" || field == "bootId" {
			bad[field] = maintenanceTestNode
		} else {
			bad[field] = strings.Repeat("d", 64)
		}
		if err := maintenanceWriteAllowed(maintenanceTestJSON(t, bad), data, nil); !errors.Is(err, errMaintenanceConflict) {
			t.Fatal("different original identity accepted", field, err)
		}
	}
	if err := maintenanceWriteAllowed(maintenanceTestJSON(t, maintenanceTestOwner("kernel", "verified", kernel["prepareHash"].(string))), nil, nil); !errors.Is(err, errMaintenanceConflict) {
		t.Fatal("orphan owner released", err)
	}
	for _, phase := range []string{"prepared-artifacts", "packages-installed", "boot-staged", "prepared", "reboot-intent"} {
		state := maintenanceTestKernel(phase)
		if err := maintenanceWriteAllowed(nil, maintenanceTestJSON(t, state), nil); err == nil {
			t.Fatal("nonterminal released after process/reboot", phase)
		}
	}
	for _, mutation := range []func(map[string]any){
		func(s map[string]any) { s["phase"] = "verified" },
		func(s map[string]any) { s["reboot"] = nil },
		func(s map[string]any) { s["transaction"].(map[string]any)["staging"] = nil },
		func(s map[string]any) { s["transaction"].(map[string]any)["candidateModules"] = nil },
		func(s map[string]any) { s["transaction"].(map[string]any)["expectedInstalled"] = nil },
		func(s map[string]any) { s["plan"].(map[string]any)["planHash"] = strings.Repeat("f", 64) },
		func(s map[string]any) { s["unknown"] = true },
	} {
		state := maintenanceTestKernel("activated")
		mutation(state)
		if err := maintenanceWriteAllowed(maintenanceTestJSON(t, maintenanceTestOwner("kernel", "verified", state["prepareHash"].(string))), maintenanceTestJSON(t, state), nil); err == nil {
			t.Fatal("malformed terminal released")
		}
	}
	rollback := maintenanceTestKernel("rolled-back")
	if err := maintenanceWriteAllowed(maintenanceTestJSON(t, maintenanceTestOwner("kernel", "rolled-back", rollback["prepareHash"].(string))), maintenanceTestJSON(t, rollback), nil); err != nil {
		t.Fatal("confirmed rollback rejected", err)
	}
	if !bytes.Equal(data, original) {
		t.Fatal("check rewrote original journal bytes")
	}
}

func TestMaintenanceLegacyAppArmorTerminalIsStrictAndPreserved(t *testing.T) {
	for _, phase := range []string{"customers-restored", "rolled-back"} {
		state := maintenanceTestAppArmor(phase)
		data := maintenanceTestJSON(t, state)
		original := append([]byte{}, data...)
		if err := maintenanceWriteAllowed(nil, nil, data); err != nil {
			t.Fatal("complete historical AppArmor terminal rejected", phase, err)
		}
		if !bytes.Equal(data, original) {
			t.Fatal("legacy terminal mutated")
		}
	}
	for _, mutation := range []func(map[string]any){
		func(s map[string]any) { s["phase"] = "prepared" },
		func(s map[string]any) { s["phase"] = "unknown" },
		func(s map[string]any) { s["prepareHash"] = strings.Repeat("0", 64) },
		func(s map[string]any) { s["customerBoot"] = nil },
		func(s map[string]any) { s["runlevelBefore"] = json.Number("1") },
		func(s map[string]any) { s["dependencyPlan"] = nil },
		func(s map[string]any) { s["grubDefaults"] = nil },
		func(s map[string]any) { s["preparationRetries"] = json.Number("3") },
		func(s map[string]any) { s["unknown"] = true },
	} {
		state := maintenanceTestAppArmor("customers-restored")
		mutation(state)
		if err := maintenanceWriteAllowed(nil, nil, maintenanceTestJSON(t, state)); err == nil {
			t.Fatal("incomplete historical terminal accepted")
		}
	}
	kernel := maintenanceTestKernel("activated")
	owner := maintenanceTestOwner("kernel", "verified", kernel["prepareHash"].(string))
	active := maintenanceTestAppArmor("prepared")
	if err := maintenanceWriteAllowed(maintenanceTestJSON(t, owner), maintenanceTestJSON(t, kernel), maintenanceTestJSON(t, active)); err == nil {
		t.Fatal("one complete recipe released another active journal")
	}
}

func TestMaintenanceCanonicalHashesKeepOriginalPythonSeparators(t *testing.T) {
	// Independently captured Python json.dumps(sort_keys=True, ensure_ascii=True).
	value, err := maintenanceJSON([]byte(`{"z":"<>&\n中😀","a":[1,true,null]}`))
	if err != nil {
		t.Fatal(err)
	}
	for _, item := range []struct {
		compact bool
		hash    string
	}{
		{true, "2786627d529d3a9bb452d8623f68c8ae0ca8d09696c60e3e5f87dac23c987629"},
		{false, "7229348fdf57f7e1eeef2b93906e5c1a22922689994f1821b3f9e26deb6c37ca"},
	} {
		if got := maintenanceJSONHash(value, item.compact); got != item.hash {
			t.Fatal("original Python hash serialization changed", got)
		}
	}
}

func TestMaintenanceScheduleSurvivesRestartAndRejectsUnknown(t *testing.T) {
	now := time.Now().UTC()
	schedule := newMaintenanceCheckSchedule(now, maintenanceTestNode)
	data := maintenanceTestJSON(t, schedule)
	restarted, err := parseMaintenanceCheckSchedule(data)
	if err != nil || restarted.SecurityNextCheckAt != schedule.SecurityNextCheckAt || restarted.ServiceSecurity.NextCheckAt != schedule.ServiceSecurity.NextCheckAt {
		t.Fatal("durable deadline lost", err)
	}
	if maintenanceCheckDue(restarted.ServiceSecurity.NextCheckAt, now) || maintenanceCheckDue(restarted.SecurityNextCheckAt, now) {
		t.Fatal("restart made all maintenance immediately due")
	}
	if maintenanceCheckDue("invalid", now) {
		t.Fatal("unknown deadline granted a maintenance pass")
	}
	distinct := map[time.Duration]bool{}
	for _, node := range []string{maintenanceTestNode, maintenanceTestRequest, maintenanceTestBoot, "fourth", "fifth"} {
		offset := maintenanceCheckOffset(node, "services")
		if offset < 30*time.Second || offset >= 330*time.Second {
			t.Fatal("unbounded slot")
		}
		distinct[offset] = true
	}
	if len(distinct) < 3 {
		t.Fatal("host slots not distributed")
	}
	schedule.ServiceSecurity.State = "checked"
	if _, err := parseMaintenanceCheckSchedule(maintenanceTestJSON(t, schedule)); err == nil {
		t.Fatal("checked without actual timestamp/hash accepted")
	}
}

func serviceCycleFixture(t *testing.T) (maintenanceCheckSchedule, serviceSecurityActions, *[]maintenanceCheckSchedule, *int, *int) {
	t.Helper()
	now := time.Now().UTC()
	schedule := newMaintenanceCheckSchedule(now, maintenanceTestNode)
	schedule.ServiceSecurity.NextCheckAt = now.Format(time.RFC3339Nano)
	saved := []maintenanceCheckSchedule{}
	observed, applied := 0, 0
	actions := serviceSecurityActions{complete: func(context.Context, *agentServiceIntent, string) error { return nil }, now: func() time.Time { return now }, identity: maintenanceTestNode, validPermit: func(p *CompatPermit) bool { return p != nil }, authorize: func(context.Context, *CompatPermit) error { return nil }}
	actions.save = func(s maintenanceCheckSchedule) error {
		copy, err := parseMaintenanceCheckSchedule(maintenanceTestJSON(t, s))
		if err != nil {
			t.Fatal("invalid persisted checkpoint", err)
		}
		saved = append(saved, copy)
		return nil
	}
	actions.observe = func(context.Context) ([]string, string, error) {
		observed++
		return []string{}, strings.Repeat("a", 64), nil
	}
	actions.apply = func(context.Context, *CompatPermit, []string) error {
		applied++
		if len(saved) == 0 || saved[len(saved)-1].ServiceSecurity.Reason != "HOST_SERVICE_SECURITY_APPLY_INTERRUPTED" || saved[len(saved)-1].ServiceAttempts == 0 || maintenanceCheckDue(saved[len(saved)-1].ServiceSecurity.NextCheckAt, now) {
			t.Fatal("applied without durable restart/backoff barrier")
		}
		return nil
	}
	return schedule, actions, &saved, &observed, &applied
}

func TestMaintenanceServiceCycleNoChangeNeverRequestsFence(t *testing.T) {
	schedule, actions, saved, observed, applied := serviceCycleFixture(t)
	authorized := 0
	actions.authorize = func(context.Context, *CompatPermit) error { authorized++; return nil }
	if err := advanceServiceSecurityWith(context.Background(), &schedule, nil, &CompatPermit{RequestID: maintenanceTestRequest, HostIdentity: strings.Repeat("c", 64), Purpose: "host-service-security", ObservationHash: strings.Repeat("a", 64)}, "verified", actions); err != nil {
		t.Fatal(err)
	}
	if *observed != 1 || *applied != 0 || authorized != 0 || len(*saved) != 2 || schedule.ServiceSecurity.State != "checked" || len(schedule.ServiceSecurity.Pending) != 0 {
		t.Fatal("read-only unchanged check entered maintenance", *observed, *applied, authorized)
	}
	if err := advanceServiceSecurityWith(context.Background(), &schedule, nil, &CompatPermit{RequestID: maintenanceTestRequest, HostIdentity: strings.Repeat("c", 64), Purpose: "host-service-security", ObservationHash: strings.Repeat("a", 64)}, "verified", actions); err != nil {
		t.Fatal(err)
	}
	if *observed != 1 || *applied != 0 {
		t.Fatal("restart/deadline bypassed")
	}
}

func TestMaintenanceServiceCycleUnknownAndWithheldNeverAuthorize(t *testing.T) {
	for _, scenario := range []string{"nil-permit", "withheld-occupied", "visible-guest", "invalid-permit", "not-compatible", "read-failed"} {
		t.Run(scenario, func(t *testing.T) {
			schedule, actions, _, _, applied := serviceCycleFixture(t)
			permit := &CompatPermit{RequestID: maintenanceTestRequest, HostIdentity: strings.Repeat("c", 64), Purpose: "host-service-security", ObservationHash: strings.Repeat("b", 64)}
			guests := []Guest(nil)
			compat := "verified"
			authorized := 0
			actions.observe = func(context.Context) ([]string, string, error) {
				return []string{"lxcfs"}, strings.Repeat("b", 64), nil
			}
			actions.authorize = func(context.Context, *CompatPermit) error { authorized++; return nil }
			switch scenario {
			case "nil-permit":
				permit = nil
			case "withheld-occupied":
				permit.Guests = []CompatGuestPermit{{Name: "paid", UUID: maintenanceTestRequest, State: "Stopped"}}
			case "visible-guest":
				guests = []Guest{{Name: "paid", UUID: maintenanceTestRequest}}
			case "invalid-permit":
				actions.validPermit = func(*CompatPermit) bool { return false }
			case "not-compatible":
				compat = "pending"
			case "read-failed":
				actions.observe = func(context.Context) ([]string, string, error) { return nil, "", errors.New("unreadable") }
			}
			if err := advanceServiceSecurityWith(context.Background(), &schedule, guests, permit, compat, actions); err != nil {
				t.Fatal(err)
			}
			if *applied != 0 || authorized != 0 || schedule.ServiceSecurity.State == "checked" {
				t.Fatal("unknown/withheld became empty authority", *applied, authorized)
			}
			if scenario == "read-failed" && schedule.ServiceSecurity.State != "unknown" {
				t.Fatal("read failure falsely verified")
			}
		})
	}
}

func TestMaintenanceServiceCyclePersistsBeforeApplyAndBoundsRepeats(t *testing.T) {
	schedule, actions, _, _, applied := serviceCycleFixture(t)
	observed := 0
	actions.observe = func(context.Context) ([]string, string, error) {
		observed++
		if observed == 1 {
			return []string{"clock"}, strings.Repeat("a", 64), nil
		}
		return []string{}, strings.Repeat("b", 64), nil
	}
	if err := advanceServiceSecurityWith(context.Background(), &schedule, nil, &CompatPermit{RequestID: maintenanceTestRequest, HostIdentity: strings.Repeat("c", 64), Purpose: "host-service-security", ObservationHash: strings.Repeat("a", 64)}, "verified", actions); err != nil {
		t.Fatal(err)
	}
	if *applied != 1 || schedule.ServiceSecurity.State != "checked" || schedule.ServiceAttempts != 0 {
		t.Fatal("real activation did not verify")
	}
	if schedule.ServiceSecurity.AppliedObservationHash != strings.Repeat("a", 64) || schedule.ServiceSecurity.ObservationHash != strings.Repeat("b", 64) {
		t.Fatal("completion lost the original permitted observation")
	}
	failed, failActions, _, _, failApplied := serviceCycleFixture(t)
	failed.ServiceSecurity.ObservationHash = strings.Repeat("a", 64)
	failed.ServiceAttempts = 2
	failActions.observe = func(context.Context) ([]string, string, error) {
		return []string{"clock"}, strings.Repeat("a", 64), nil
	}
	if err := advanceServiceSecurityWith(context.Background(), &failed, nil, &CompatPermit{RequestID: maintenanceTestRequest, HostIdentity: strings.Repeat("c", 64), Purpose: "host-service-security", ObservationHash: strings.Repeat("a", 64)}, "verified", failActions); err != nil {
		t.Fatal(err)
	}
	if *failApplied != 0 || failed.ServiceSecurity.Reason != "HOST_SERVICE_SECURITY_REPEAT_BLOCKED" {
		t.Fatal("same unresolved observation repeatedly fenced stock")
	}
	blocked, blockActions, _, blockObserved, blockApplied := serviceCycleFixture(t)
	failure := errors.New("checkpoint unavailable")
	blockActions.save = func(maintenanceCheckSchedule) error { return failure }
	if err := advanceServiceSecurityWith(context.Background(), &blocked, nil, &CompatPermit{RequestID: maintenanceTestRequest, HostIdentity: strings.Repeat("c", 64), Purpose: "host-service-security", ObservationHash: strings.Repeat("a", 64)}, "verified", blockActions); !errors.Is(err, failure) {
		t.Fatal(err)
	}
	if *blockObserved != 0 || *blockApplied != 0 {
		t.Fatal("checkpoint failure entered a host write")
	}
}

func TestMaintenanceServiceAppliedAssociationRequiresFinalVerification(t *testing.T) {
	for _, scenario := range []string{"apply-failed", "verify-failed", "still-pending"} {
		t.Run(scenario, func(t *testing.T) {
			schedule, actions, _, _, _ := serviceCycleFixture(t)
			observed := 0
			actions.observe = func(context.Context) ([]string, string, error) {
				observed++
				if observed == 1 {
					return []string{"clock"}, strings.Repeat("a", 64), nil
				}
				if scenario == "verify-failed" {
					return nil, "", errors.New("verification unavailable")
				}
				return []string{"clock"}, strings.Repeat("a", 64), nil
			}
			if scenario == "apply-failed" {
				actions.apply = func(context.Context, *CompatPermit, []string) error { return errors.New("installation unknown") }
			}
			if err := advanceServiceSecurityWith(context.Background(), &schedule, nil, &CompatPermit{RequestID: maintenanceTestRequest, HostIdentity: strings.Repeat("c", 64), Purpose: "host-service-security", ObservationHash: strings.Repeat("a", 64)}, "verified", actions); err != nil {
				t.Fatal(err)
			}
			if schedule.ServiceSecurity.AppliedObservationHash != "" || schedule.ServiceSecurity.State == "checked" {
				t.Fatal("failed/unknown pass forged original completion association")
			}
		})
	}
}

func TestMaintenanceServicePermitPurposeAndCurrentObservationAreRequired(t *testing.T) {
	for _, scenario := range []string{"legacy-purpose", "wrong-purpose", "unknown-purpose", "missing-hash", "wrong-hash", "invalid-hash", "changed-observation"} {
		t.Run(scenario, func(t *testing.T) {
			schedule, actions, _, _, applied := serviceCycleFixture(t)
			authorized := 0
			actions.authorize = func(context.Context, *CompatPermit) error { authorized++; return nil }
			actions.observe = func(context.Context) ([]string, string, error) {
				return []string{"clock"}, strings.Repeat("a", 64), nil
			}
			permit := &CompatPermit{RequestID: maintenanceTestRequest, HostIdentity: strings.Repeat("c", 64), Purpose: "host-service-security", ObservationHash: strings.Repeat("a", 64)}
			switch scenario {
			case "legacy-purpose":
				permit.Purpose = ""
			case "wrong-purpose":
				permit.Purpose = "incus-compat"
			case "unknown-purpose":
				permit.Purpose = "other-service"
			case "missing-hash":
				permit.ObservationHash = ""
			case "wrong-hash":
				permit.ObservationHash = strings.Repeat("b", 64)
			case "invalid-hash":
				permit.ObservationHash = strings.Repeat("A", 64)
			case "changed-observation":
				schedule.ServiceSecurity.State = "activation-required"
				schedule.ServiceSecurity.Pending = []string{"clock"}
				schedule.ServiceSecurity.ObservationHash = strings.Repeat("a", 64)
				schedule.ServiceSecurity.NextCheckAt = time.Now().Add(time.Minute).UTC().Format(time.RFC3339Nano)
				actions.observe = func(context.Context) ([]string, string, error) {
					return []string{"clock"}, strings.Repeat("b", 64), nil
				}
			}
			if err := advanceServiceSecurityWith(context.Background(), &schedule, nil, permit, "verified", actions); err != nil {
				t.Fatal(err)
			}
			if *applied != 0 || authorized != 0 || schedule.ServiceSecurity.State != "activation-required" {
				t.Fatal("service permit granted another purpose/hash", scenario)
			}
		})
	}
	if !validCompatPermitPurpose(&CompatPermit{}) || !validCompatPermitPurpose(&CompatPermit{RequestID: maintenanceTestRequest, HostIdentity: strings.Repeat("c", 64), Purpose: "incus-compat"}) || validCompatPermitPurpose(&CompatPermit{RequestID: maintenanceTestRequest, HostIdentity: strings.Repeat("c", 64), Purpose: "unknown"}) || validCompatPermitPurpose(&CompatPermit{RequestID: maintenanceTestRequest, HostIdentity: strings.Repeat("c", 64), Purpose: "host-service-security"}) {
		t.Fatal("legacy Incus or strict purpose contract changed")
	}
}

func TestMaintenanceServiceCycleCoordinationAndCancellationDoNotFence(t *testing.T) {
	for _, failure := range []error{errMaintenancePending, errMaintenanceUnknown, errMaintenanceLegacyTerminal} {
		schedule, actions, _, _, applied := serviceCycleFixture(t)
		authorized := 0
		actions.observe = func(context.Context) ([]string, string, error) {
			return []string{"lxcfs"}, strings.Repeat("a", 64), nil
		}
		actions.coordination = func(context.Context) error { return failure }
		actions.authorize = func(context.Context, *CompatPermit) error { authorized++; return nil }
		if err := advanceServiceSecurityWith(context.Background(), &schedule, nil, &CompatPermit{RequestID: maintenanceTestRequest, HostIdentity: strings.Repeat("c", 64), Purpose: "host-service-security", ObservationHash: strings.Repeat("a", 64)}, "verified", actions); err != nil {
			t.Fatal(err)
		}
		if *applied != 0 || authorized != 0 || schedule.ServiceAttempts != 0 || schedule.ServiceSecurity.Reason != failure.Error() {
			t.Fatal("known root maintenance repeatedly requested stock", failure)
		}
	}
	schedule, actions, saved, observed, applied := serviceCycleFixture(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := advanceServiceSecurityWith(ctx, &schedule, nil, &CompatPermit{RequestID: maintenanceTestRequest, HostIdentity: strings.Repeat("c", 64), Purpose: "host-service-security", ObservationHash: strings.Repeat("a", 64)}, "verified", actions); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	if len(*saved) != 0 || *observed != 0 || *applied != 0 {
		t.Fatal("cancelled cycle continued")
	}
}

func TestMaintenanceLinuxNativeBoundary(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("Linux/root flock, NOFOLLOW and native activation tests cannot run on Windows")
	}
	if os.Geteuid() != 0 {
		t.Skip("real root-owned filesystem evidence requires Linux root")
	}
}

func TestMaintenanceServiceContractDoesNotRewriteCompatibility(t *testing.T) {
	data, err := os.ReadFile("tools.go")
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(data, []byte(`compatStatus = "needed"`)) {
		t.Fatal("service timer still rewrites verified Incus compatibility")
	}
	if !bytes.Contains(data, []byte("advanceServiceSecurity(c, &schedule, guests, permit, compatStatus)")) || !bytes.Contains(data, []byte("readProvisioningResourceVisibility(c)")) {
		t.Fatal("real Run bypasses observation/activation separation")
	}
	status := Status{Version: 1, Ready: true, ServiceSecurity: &ServiceSecurityStatus{Version: 1, State: "activation-required", NextCheckAt: time.Now().Add(time.Minute).UTC().Format(time.RFC3339Nano), Pending: []string{"dns"}, ObservationHash: strings.Repeat("a", 64)}}
	encoded := maintenanceTestJSON(t, status)
	if !bytes.Contains(encoded, []byte(`"serviceSecurity"`)) || !bytes.Contains(encoded, []byte(`"pending":["dns"]`)) || !bytes.Contains(encoded, []byte(`"version":1`)) {
		t.Fatal("additive status contract changed")
	}
}
