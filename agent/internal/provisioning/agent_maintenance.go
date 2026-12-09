package provisioning

import (
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"regexp"
	"strings"
)

// A separate versioned writer journal preserves the exact v1 kernel/AppArmor
// owner and hashes. Both root executors inspect it under the same flock.
const agentMaintenanceJournal = "agent-maintenance-v2.json"

var errServiceMaintenanceNotStarted = errors.New("HOST_SERVICE_SECURITY_NOT_STARTED")

var regexpMaintenancePackage = regexp.MustCompile(`^[a-zA-Z0-9+_.-]{1,128}$`)
var regexpMaintenanceVersion = regexp.MustCompile(`^[0-9][a-zA-Z0-9+_.~-]{0,127}$`)
var regexpMaintenanceCache = regexp.MustCompile(`^\.security-packages-[0-9]+$`)
var regexpMaintenanceCacheFile = regexp.MustCompile(`^(?:repositories|installed|APKINDEX\.[a-f0-9]+\.tar\.gz|[a-zA-Z0-9+_.-]+-[0-9][a-zA-Z0-9+_.~-]*\.apk)$`)

type agentMaintenanceReceipt struct {
	Version      int             `json:"version"`
	Kind         string          `json:"kind"`
	RequestID    string          `json:"requestId"`
	IdentityHash string          `json:"identityHash"`
	BootID       string          `json:"bootId"`
	NodeID       string          `json:"nodeId"`
	Architecture string          `json:"architecture"`
	PrepareHash  string          `json:"prepareHash"`
	Phase        string          `json:"phase"`
	Plan         json.RawMessage `json:"plan"`
}

type agentServiceIntent struct {
	RequestID       string `json:"requestId"`
	HostIdentity    string `json:"hostIdentity"`
	ObservationHash string `json:"observationHash"`
}

type agentPackageConstraint struct {
	Path string `json:"path"`
	Hash string `json:"hash"`
	Mode uint32 `json:"mode"`
}

type agentPackagePlan struct {
	Before      map[string]string        `json:"before"`
	Expected    map[string]string        `json:"expected"`
	Constraints []agentPackageConstraint `json:"constraints"`
	CacheID     string                   `json:"cacheId"`
	CacheFiles  map[string]string        `json:"cacheFiles"`
	Targets     []string                 `json:"targets"`
}

// APK's signed cache uses a checksum suffix, while apk fetch produces the
// plain filename. Choose exactly one original hash-bound archive; ambiguity
// is never resolved by accepting the first directory entry.
func agentPackageCacheArchive(files map[string]string, name, version string) (string, error) {
	if !regexpMaintenancePackage.MatchString(name) || !regexpMaintenanceVersion.MatchString(version) {
		return "", errMaintenanceUnknown
	}
	plain, cached := name+"-"+version+".apk", name+"-"+version+"."
	selected := ""
	for leaf, digest := range files {
		matches := leaf == plain
		if !matches && strings.HasPrefix(leaf, cached) && strings.HasSuffix(leaf, ".apk") {
			suffix := strings.TrimSuffix(strings.TrimPrefix(leaf, cached), ".apk")
			if len(suffix) != 8 || strings.Trim(suffix, "0123456789abcdef") != "" {
				return "", errMaintenanceUnknown
			}
			matches = true
		}
		if !matches {
			continue
		}
		if selected != "" || !maintenanceHash.MatchString(digest) {
			return "", errMaintenanceUnknown
		}
		selected = leaf
	}
	if selected == "" {
		return "", errMaintenanceUnknown
	}
	return selected, nil
}

func agentMaintenanceHash(receipt agentMaintenanceReceipt) string {
	receipt.Phase, receipt.PrepareHash = "", ""
	data, _ := json.Marshal(receipt)
	value, _ := maintenanceJSON(data)
	return maintenanceJSONHash(value, true)
}

// The same constructor used after protected Linux identity reads is testable
// independently of a root filesystem. No wire input can call this function.
func buildAgentMaintenanceReceipt(kind, requestID, identity, node, boot, architecture string, plan any) (agentMaintenanceReceipt, error) {
	data, err := json.Marshal(plan)
	if err != nil {
		return agentMaintenanceReceipt{}, fmt.Errorf("maintenance writer plan encoding: %w", errMaintenanceUnknown)
	}
	r := agentMaintenanceReceipt{Version: 2, Kind: kind, RequestID: requestID, IdentityHash: identity, BootID: boot, NodeID: node, Architecture: architecture, Phase: "applying", Plan: data}
	r.PrepareHash = agentMaintenanceHash(r)
	body, _ := json.Marshal(r)
	if _, err := parseAgentMaintenanceReceipt(body); err != nil {
		return agentMaintenanceReceipt{}, fmt.Errorf("maintenance writer schema: %w", err)
	}
	return r, nil
}

func parseAgentMaintenanceReceipt(data []byte) (*agentMaintenanceReceipt, error) {
	if len(data) > 2*1024*1024 {
		return nil, errMaintenanceUnknown
	}
	value, err := maintenanceJSON(data)
	if err != nil {
		return nil, err
	}
	r, ok := maintenanceObject(value, "version kind requestId identityHash bootId nodeId architecture prepareHash phase plan", "")
	v, valid := maintenanceInteger(r["version"])
	if !ok || !valid || v != 2 {
		return nil, errMaintenanceUnknown
	}
	var receipt agentMaintenanceReceipt
	if json.Unmarshal(data, &receipt) != nil || !maintenanceUUID.MatchString(receipt.RequestID) || !maintenanceUUID.MatchString(receipt.BootID) || !maintenanceUUID.MatchString(receipt.NodeID) ||
		!maintenanceHash.MatchString(receipt.IdentityHash) || !maintenanceHash.MatchString(receipt.PrepareHash) || receipt.Architecture != "amd64" && receipt.Architecture != "arm64" ||
		receipt.Kind != "packages" && receipt.Kind != "services" && receipt.Kind != "tools" || !strings.Contains(" preparing applying verifying finished unknown blocked ", " "+receipt.Phase+" ") ||
		agentMaintenanceHash(receipt) != receipt.PrepareHash {
		return nil, errMaintenanceUnknown
	}
	if receipt.Kind == "services" {
		plan, ok := maintenanceObject(r["plan"], "observationHash pending", "")
		pending, list := plan["pending"].([]any)
		seen := map[string]bool{}
		if !ok || !list || len(pending) == 0 || len(pending) > 4 || !maintenanceHash.MatchString(maintenanceString(plan["observationHash"])) {
			return nil, errMaintenanceUnknown
		}
		for _, item := range pending {
			name := maintenanceString(item)
			if seen[name] || name != "lxcfs" && name != "clock" && name != "dns" && name != "packages" {
				return nil, errMaintenanceUnknown
			}
			seen[name] = true
		}
	} else if receipt.Kind == "tools" {
		plan, ok := maintenanceObject(r["plan"], "operation baselineHash targets", "cacheId cacheHash expectedHash")
		targets, list := plan["targets"].([]any)
		if !ok || !list || len(targets) == 0 || len(targets) > 128 || plan["operation"] != "provisioning-tools" && plan["operation"] != "legacy-world" || !maintenanceHash.MatchString(maintenanceString(plan["baselineHash"])) {
			return nil, errMaintenanceUnknown
		}
		seen := map[string]bool{}
		for _, item := range targets {
			name := maintenanceString(item)
			if !regexpMaintenancePackage.MatchString(name) || seen[name] {
				return nil, errMaintenanceUnknown
			}
			seen[name] = true
		}
		if len(plan) != 3 && (len(plan) != 6 || !regexp.MustCompile(`^\.tool-packages-[0-9]+$`).MatchString(maintenanceString(plan["cacheId"])) || !maintenanceHash.MatchString(maintenanceString(plan["cacheHash"])) || !maintenanceHash.MatchString(maintenanceString(plan["expectedHash"]))) {
			return nil, fmt.Errorf("maintenance tools cache binding: %w", errMaintenanceUnknown)
		}
	} else {
		plan, ok := maintenanceObject(r["plan"], "before expected constraints cacheId cacheFiles targets", "")
		if !ok {
			return nil, errMaintenanceUnknown
		}
		for _, key := range []string{"before", "expected"} {
			packages, valid := plan[key].(map[string]any)
			if !valid || len(packages) == 0 || len(packages) > 4096 {
				return nil, fmt.Errorf("maintenance package inventory shape: %w", errMaintenanceUnknown)
			}
			for name, version := range packages {
				if !regexpMaintenancePackage.MatchString(name) || !regexpMaintenanceVersion.MatchString(maintenanceString(version)) {
					return nil, fmt.Errorf("maintenance package inventory values: %w", errMaintenanceUnknown)
				}
			}
		}
		constraints, valid := plan["constraints"].([]any)
		if !valid || len(constraints) != 3 {
			return nil, errMaintenanceUnknown
		}
		for i, raw := range constraints {
			constraint, valid := maintenanceObject(raw, "path hash mode", "")
			mode, integer := maintenanceInteger(constraint["mode"])
			if !valid || constraint["path"] != []string{"/etc/alpine-release", "/etc/apk/repositories", "/etc/apk/world"}[i] || !maintenanceHash.MatchString(maintenanceString(constraint["hash"])) || !integer || mode < 0 || mode > 0777 || mode&0022 != 0 {
				return nil, fmt.Errorf("maintenance package constraints: %w", errMaintenanceUnknown)
			}
		}
		if !regexpMaintenanceCache.MatchString(maintenanceString(plan["cacheId"])) {
			return nil, fmt.Errorf("maintenance package cache binding: %w", errMaintenanceUnknown)
		}
		files, valid := plan["cacheFiles"].(map[string]any)
		if !valid || len(files) < 2 || len(files) > 256 || !maintenanceHash.MatchString(maintenanceString(files["repositories"])) {
			return nil, fmt.Errorf("maintenance package cache shape: %w", errMaintenanceUnknown)
		}
		for name, digest := range files {
			if !regexpMaintenanceCacheFile.MatchString(name) || !maintenanceHash.MatchString(maintenanceString(digest)) {
				return nil, fmt.Errorf("maintenance package cache entries: %w", errMaintenanceUnknown)
			}
		}
		targets, valid := plan["targets"].([]any)
		seen := map[string]bool{}
		if !valid || len(targets) == 0 || len(targets) > 128 {
			return nil, errMaintenanceUnknown
		}
		for _, raw := range targets {
			name := maintenanceString(raw)
			if !regexpMaintenancePackage.MatchString(name) || seen[name] {
				return nil, errMaintenanceUnknown
			}
			seen[name] = true
		}
	}
	return &receipt, nil
}

func agentMaintenanceAllows(data []byte, resume *agentMaintenanceReceipt) error {
	if data == nil {
		return nil
	}
	current, err := parseAgentMaintenanceReceipt(data)
	if err != nil {
		return err
	}
	if current.Phase == "finished" {
		return nil
	}
	if resume != nil && current.RequestID == resume.RequestID && current.PrepareHash == resume.PrepareHash && reflect.DeepEqual(current, resume) {
		return nil
	}
	return errMaintenancePending
}

func serviceIntentMatches(receipt *agentMaintenanceReceipt, intent *agentServiceIntent) bool {
	if receipt == nil || intent == nil || receipt.Kind != "services" || receipt.RequestID != intent.RequestID || receipt.IdentityHash != intent.HostIdentity {
		return false
	}
	var plan struct {
		ObservationHash string `json:"observationHash"`
	}
	return json.Unmarshal(receipt.Plan, &plan) == nil && plan.ObservationHash == intent.ObservationHash
}

func validateServiceIntent(intent *agentServiceIntent) error {
	if intent == nil || !maintenanceUUID.MatchString(intent.RequestID) || !maintenanceHash.MatchString(intent.HostIdentity) || !maintenanceHash.MatchString(intent.ObservationHash) {
		return fmt.Errorf("HOST_SERVICE_SECURITY_ORIGINAL_AUTHORITY_UNKNOWN")
	}
	return nil
}
