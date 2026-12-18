// Package provisioning repairs Incus image tools and LXCFS resource visibility.
// Its scoped compatibility reload preserves running customers and host identity.
package provisioning

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf16"
	"unicode/utf8"
)

type Status struct {
	SecurityPackages string                 `json:"securityPackages,omitempty"`
	LegacyWorld      string                 `json:"legacyWorld,omitempty"`
	Version          int                    `json:"version"`
	Ready            bool                   `json:"ready"`
	CheckedAt        string                 `json:"checkedAt"`
	Error            string                 `json:"error,omitempty"`
	IncusCompat      string                 `json:"incusCompat,omitempty"`
	CompatRequest    string                 `json:"compatRequest,omitempty"`
	CompatHash       string                 `json:"compatHash,omitempty"`
	CompatVerified   *CompatVerifiedStatus  `json:"compatVerified,omitempty"`
	CompatError      string                 `json:"compatError,omitempty"`
	DiskTools        bool                   `json:"diskTools,omitempty"`
	ServiceSecurity  *ServiceSecurityStatus `json:"serviceSecurity,omitempty"`
}

// A prior installed daemon can still be verified while a newer Agent embeds
// another candidate. This observation finishes only the original hash-bound
// fence; it never attests that the candidate has been installed.
type CompatVerifiedStatus struct {
	Version      int                 `json:"version"`
	Phase        string              `json:"phase"`
	RequestID    string              `json:"requestId"`
	HostIdentity string              `json:"hostIdentity"`
	BinaryHash   string              `json:"binaryHash"`
	CheckedAt    string              `json:"checkedAt"`
	Guests       []CompatGuestPermit `json:"guests"`
}

// Service observations do not grant maintenance authority or rewrite Incus's
// compatibility receipt. Only the existing signed, empty-host lane can apply.
type ServiceSecurityStatus struct {
	Version                 int      `json:"version"`
	State                   string   `json:"state"`
	CheckedAt               string   `json:"checkedAt,omitempty"`
	NextCheckAt             string   `json:"nextCheckAt"`
	Pending                 []string `json:"pending"`
	Reason                  string   `json:"reason,omitempty"`
	ObservationHash         string   `json:"observationHash,omitempty"`
	AppliedObservationHash  string   `json:"appliedObservationHash,omitempty"`
	OriginalObservationHash string   `json:"originalObservationHash,omitempty"`
}

type maintenanceCheckSchedule struct {
	Version             int                   `json:"version"`
	SecurityPackages    string                `json:"securityPackages"`
	SecurityNextCheckAt string                `json:"securityNextCheckAt"`
	LegacyWorld         string                `json:"legacyWorld"`
	WorldNextCheckAt    string                `json:"worldNextCheckAt"`
	ServiceSecurity     ServiceSecurityStatus `json:"serviceSecurity"`
	ServiceAttempts     int                   `json:"serviceAttempts"`
	ServiceIntent       *agentServiceIntent   `json:"serviceIntent,omitempty"`
}
type Engine struct {
	mu                      sync.Mutex
	enabled                 *bool
	status                  Status
	guests                  []Guest
	compatPermit            *CompatPermit
	worldPermit             *LegacyWorldPermit
	activeMaintenanceCancel context.CancelFunc
	permitGeneration        uint64
	maintenanceCoordinated  bool
	compatBaselineSupported bool
}
type Guest struct {
	Name      string `json:"name"`
	UUID      string `json:"uuid"`
	MemoryMiB int    `json:"memoryMiB"`
}
type CompatPermit struct {
	BinaryHash      string              `json:"binaryHash,omitempty"`
	RequestID       string              `json:"requestId"`
	ExpiresAt       string              `json:"expiresAt"`
	HostIdentity    string              `json:"hostIdentity"`
	Guests          []CompatGuestPermit `json:"guests"`
	Purpose         string              `json:"purpose,omitempty"`
	ObservationHash string              `json:"observationHash,omitempty"`
}
type CompatGuestPermit struct {
	Name  string `json:"name"`
	UUID  string `json:"uuid"`
	State string `json:"state"`
}
type LegacyWorldPermit struct {
	Node      string `json:"node"`
	Recipe    string `json:"recipe"`
	ExpiresAt string `json:"expiresAt"`
}

func (e *Engine) SetLegacyWorldPermit(p *LegacyWorldPermit) {
	e.mu.Lock()
	e.worldPermit = p
	e.mu.Unlock()
}

func (e *Engine) SetCompatPermit(p *CompatPermit) { e.mu.Lock(); e.compatPermit = p; e.mu.Unlock() }

// Older controllers bind their permission to this exact nonce-authenticated
// heartbeat's compatHash. Copy that binding before a later engine cycle can
// report a different target; an unauthenticated reply grants no permission.
func BindHeartbeatCompatPermit(p *CompatPermit, reportedHash string, authenticated bool) *CompatPermit {
	if p == nil || !authenticated || !maintenanceHash.MatchString(reportedHash) {
		return nil
	}
	copy := *p
	copy.Guests = append([]CompatGuestPermit(nil), p.Guests...)
	if copy.BinaryHash == "" {
		copy.BinaryHash = reportedHash
	}
	if copy.BinaryHash != reportedHash {
		return nil
	}
	return &copy
}

func (e *Engine) SetCompatBaselineSupport(supported bool) {
	e.mu.Lock()
	e.compatBaselineSupported = supported
	e.mu.Unlock()
}

func reportCompatibilityGeneration(status Status, supported, installedReady bool) Status {
	if !supported && status.CompatVerified != nil {
		status.IncusCompat, status.CompatRequest, status.CompatHash = "needed", status.CompatVerified.RequestID, status.CompatVerified.BinaryHash
		if installedReady {
			status.IncusCompat = "verified"
		}
	}
	return status
}

func (e *Engine) InvalidateMaintenancePermits() {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.compatPermit, e.worldPermit = nil, nil
	e.permitGeneration++
	if e.activeMaintenanceCancel != nil {
		e.activeMaintenanceCancel()
	}
}

func (e *Engine) SetMaintenanceCoordination(value bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	previous := e.maintenanceCoordinated
	e.maintenanceCoordinated = value
	if !value {
		e.compatPermit = nil
		if previous && e.activeMaintenanceCancel != nil {
			e.activeMaintenanceCancel()
		}
	}
}

func New() *Engine                   { return &Engine{} }
func (e *Engine) SetPoolHost(v bool) { e.mu.Lock(); e.enabled = &v; e.mu.Unlock() }
func (e *Engine) SetGuests(v []Guest) {
	e.mu.Lock()
	e.guests = append([]Guest(nil), v...)
	e.mu.Unlock()
}
func (e *Engine) Status() Status { e.mu.Lock(); defer e.mu.Unlock(); return e.status }

// A withheld resource instruction list during maintenance is not proof that
// the host is empty. The signed compatibility permit retains real occupancy.
func emptyHostServiceCandidate(guests []Guest, permit *CompatPermit) bool {
	return len(guests) == 0 && (permit == nil || len(permit.Guests) == 0)
}
func (e *Engine) Run(ctx context.Context) {
	previousMemoryError := ""
	schedule := maintenanceCheckSchedule{}
	scheduleErr := errMaintenanceUnknown
	scheduleRetry := time.Time{}
	securityState, worldState := "pending", ""
	loadedChecked := time.Time{}
	for ctx.Err() == nil {
		e.mu.Lock()
		enabled := e.enabled != nil && *e.enabled
		guests := append([]Guest(nil), e.guests...)
		permit := e.compatPermit
		worldPermit := e.worldPermit
		generation := e.permitGeneration
		coordinated := e.maintenanceCoordinated
		baselineSupported := e.compatBaselineSupported
		if !coordinated {
			permit = nil
		}
		e.mu.Unlock()
		if enabled {
			if scheduleErr != nil && !time.Now().Before(scheduleRetry) {
				schedule, scheduleErr = loadMaintenanceCheckSchedule()
				scheduleRetry = time.Now().Add(5 * time.Minute)
				if scheduleErr == nil {
					securityState, worldState = schedule.SecurityPackages, schedule.LegacyWorld
				}
			}
			if coordinated && scheduleErr == nil && worldPermit != nil && maintenanceCheckDue(schedule.WorldNextCheckAt, time.Now()) {
				// Persist the retry deadline before any write. A crash/restart cannot
				// turn an interrupted pass into a new immediately due transaction.
				schedule.LegacyWorld = "retry"
				schedule.WorldNextCheckAt = time.Now().Add(5*time.Minute + maintenanceCheckOffset(worldPermit.Node, "legacy-world")).UTC().Format(time.RFC3339Nano)
				if scheduleErr = saveMaintenanceCheckSchedule(schedule); scheduleErr == nil {
					worldContext, done := context.WithTimeout(ctx, 30*time.Second)
					if err := migrateLegacyAlpineWorld(worldContext, worldPermit); err == nil {
						schedule.LegacyWorld = "checked"
						schedule.WorldNextCheckAt = time.Now().Add(6 * time.Hour).UTC().Format(time.RFC3339Nano)
					}
					done()
					worldState = schedule.LegacyWorld
					scheduleErr = saveMaintenanceCheckSchedule(schedule)
				}
			}
			if coordinated && scheduleErr == nil && maintenanceCheckDue(schedule.SecurityNextCheckAt, time.Now()) {
				schedule.SecurityPackages = "retry"
				schedule.SecurityNextCheckAt = time.Now().Add(5 * time.Minute).UTC().Format(time.RFC3339Nano)
				if scheduleErr = saveMaintenanceCheckSchedule(schedule); scheduleErr == nil {
					securityContext, done := context.WithTimeout(ctx, 60*time.Second)
					if err := repairSecurityPackages(securityContext); err == nil {
						schedule.SecurityPackages = "checked"
						schedule.SecurityNextCheckAt = time.Now().Add(6 * time.Hour).UTC().Format(time.RFC3339Nano)
					}
					done()
					securityState = schedule.SecurityPackages
					scheduleErr = saveMaintenanceCheckSchedule(schedule)
				}
			}
			if (securityState == "checked" || securityState == "activation-required" || securityState == "verification-pending") && time.Since(loadedChecked) >= 5*time.Minute {
				activationContext, activated := context.WithTimeout(ctx, 30*time.Second)
				if coordinated {
					_ = repairGatewayDNSPythonSecurity(activationContext)
				}
				activated()
				checkContext, done := context.WithTimeout(ctx, 5*time.Second)
				state, err := securityLoadedState(checkContext, "/proc")
				if err != nil {
					securityState = "verification-pending"
				} else {
					securityState = state
				}
				done()
				loadedChecked = time.Now()
			}
			c, cancel := context.WithTimeout(ctx, 180*time.Second)
			e.mu.Lock()
			e.activeMaintenanceCancel = cancel
			if generation != e.permitGeneration {
				cancel()
				permit = nil
			}
			e.mu.Unlock()
			compatStatus, compatRequest, compatHashValue := incusCompatibilityStatus(c)
			var compatError error
			if compatStatus == "needed" || compatStatus == "pending" {
				compatError = readMaintenanceWriteDeferral(c)
				if coordinated && validCompatPermit(permit) {
					if permit.Purpose == "" || permit.Purpose == "incus-compat" {
						compatError = prepareIncusCompatibility(c, permit)
					} else if permit.Purpose == "host-service-security" && compatStatus == "pending" && scheduleErr == nil && schedule.ServiceIntent != nil {
						compatError = resumeAgentServiceIncusMaintenance(c, schedule.ServiceIntent, permit)
					}
					compatStatus, compatRequest, compatHashValue = incusCompatibilityStatus(c)
				}
			}
			if scheduleErr == nil {
				scheduleErr = advanceServiceSecurity(c, &schedule, guests, permit, compatStatus)
				// An actual DNS activation may have reloaded Incus. A timer,
				// missing permit or failed read-only check never changes its receipt.
				compatStatus, compatRequest, compatHashValue = incusCompatibilityStatus(c)
			}
			serviceState := serviceStatusWithOriginalIntent(schedule.ServiceSecurity, schedule.ServiceIntent, baselineSupported)
			if scheduleErr != nil {
				serviceState = ServiceSecurityStatus{Version: 1, State: "unknown", Pending: []string{}, Reason: "HOST_SERVICE_SECURITY_CHECKPOINT_UNSAFE", NextCheckAt: scheduleRetry.UTC().Format(time.RFC3339Nano)}
			}
			if compatStatus == "verified" {
				memoryError := ""
				if err := reconcileMemoryWatermark(c); err != nil && c.Err() == nil {
					memoryError = err.Error()
				}
				if memoryError != "" && memoryError != previousMemoryError {
					log.Printf("optional host memory reserve: %s", memoryError)
				}
				previousMemoryError = memoryError
			}
			err := check(c)
			if coordinated {
				err = repair(c)
			}
			if err == nil {
				// Resource visibility is read-only here. Starting/reloading LXCFS
				// belongs to the concrete, authorized service activation above.
				err = readProvisioningResourceVisibility(c)
			}
			if err == nil {
				err = repairGuestVisibility(c, guests)
			}
			diskReady := err == nil && readOnlyProvisioningDiskSupport(c) == nil
			if coordinated {
				diskReady = err == nil && ensureCoordinatedDiskSupport(c) == nil
			}
			if err == nil {
				err = readAgentMaintenanceSafety(c)
			}
			var compatVerified *CompatVerifiedStatus
			if compatStatus == "needed" {
				compatVerified = incusCompatibilityVerified(c)
			}
			installedReady := false
			if !baselineSupported && compatVerified != nil {
				installedReady, _ = compatReadyOnce(c, compatVerified.BinaryHash)
			}
			cancel()
			e.mu.Lock()
			e.activeMaintenanceCancel = nil
			e.mu.Unlock()
			s := Status{Version: 1, Ready: err == nil, DiskTools: diskReady, CheckedAt: time.Now().UTC().Format(time.RFC3339), IncusCompat: compatStatus, CompatRequest: compatRequest, CompatHash: compatHashValue}
			s.CompatVerified = compatVerified
			// A controller predating the separate baseline protocol must keep
			// seeing the healthy installed generation, not a new build target.
			s = reportCompatibilityGeneration(s, baselineSupported, installedReady)
			if compatStatus == "needed" || compatStatus == "pending" {
				if compatError != nil {
					s.CompatError = compatibilityFailureReason(compatError)
				} else if permit == nil {
					s.CompatError = "HOST_INCUS_COMPATIBILITY_WAITING_AUTHORITY"
				}
			}
			if err != nil {
				s.Error = "HOST_PROVISIONING_TOOLS_PENDING"
			}
			s.SecurityPackages = securityState
			s.LegacyWorld = worldState
			s.ServiceSecurity = &serviceState
			e.mu.Lock()
			e.status = s
			e.mu.Unlock()
		}
		timer := time.NewTimer(30 * time.Second)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		}
	}
}
func packagesFor(release string) ([]string, error) {
	fields := map[string]string{}
	for _, l := range strings.Split(release, "\n") {
		k, v, ok := strings.Cut(l, "=")
		if ok {
			fields[k] = strings.Trim(v, "\"'")
		}
	}
	switch fields["ID"] {
	case "alpine":
		return []string{"apparmor-utils", "tar", "gzip", "xz", "squashfs-tools", "rsync", "lxcfs", "lxcfs-openrc", "util-linux", "lvm2", "lvm2-extra", "device-mapper", "btrfs-progs", "btrfs-progs-extra"}, nil
	case "debian", "ubuntu":
		return []string{"apparmor", "tar", "gzip", "xz-utils", "squashfs-tools", "rsync", "lxcfs", "util-linux", "lvm2", "thin-provisioning-tools", "btrfs-progs"}, nil
	default:
		return nil, fmt.Errorf("host distribution unsupported")
	}
}

var required = []string{"aa-exec", "tar", "gzip", "xz", "unsquashfs", "rsync", "nsenter", "lvm", "btrfs", "btrfstune", "mkfs.btrfs"}

func brokenToolPackages(tools []string, alpine bool) []string {
	owners := map[string][]string{"aa-exec": {"apparmor"}, "tar": {"tar"}, "gzip": {"gzip"}, "xz": {"xz-utils"},
		"unsquashfs": {"squashfs-tools"}, "rsync": {"rsync"}, "nsenter": {"util-linux"}, "lvm": {"lvm2", "thin-provisioning-tools"},
		"btrfs": {"btrfs-progs"}, "btrfstune": {"btrfs-progs"}, "mkfs.btrfs": {"btrfs-progs"}, "lxcfs": {"lxcfs"}}
	if alpine {
		owners["aa-exec"], owners["xz"], owners["lvm"], owners["lxcfs"] = []string{"apparmor-utils"}, []string{"xz"}, []string{"lvm2", "lvm2-extra", "device-mapper"}, []string{"lxcfs", "lxcfs-openrc"}
		for _, name := range []string{"btrfs", "btrfstune", "mkfs.btrfs"} {
			owners[name] = []string{"btrfs-progs", "btrfs-progs-extra"}
		}
	}
	seen, packages := map[string]bool{}, []string{}
	for _, name := range tools {
		for _, owner := range owners[name] {
			if !seen[owner] {
				seen[owner] = true
				packages = append(packages, owner)
			}
		}
	}
	return packages
}

func releaseFile() (string, error) { b, e := os.ReadFile("/etc/os-release"); return string(b), e }

var maintenanceUUID = regexp.MustCompile(`^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$`)
var maintenanceHash = regexp.MustCompile(`^[a-f0-9]{64}$`)
var errMaintenanceUnknown = fmt.Errorf("HOST_MAINTENANCE_JOURNAL_UNKNOWN")
var errMaintenanceConflict = fmt.Errorf("HOST_MAINTENANCE_JOURNAL_CONFLICT")
var errMaintenancePending = fmt.Errorf("HOST_MAINTENANCE_COORDINATION_PENDING")
var errMaintenanceLegacyTerminal = fmt.Errorf("HOST_MAINTENANCE_LEGACY_TERMINAL_UNCONFIRMED")

func compatibilityFailureReason(err error) string {
	for _, known := range []error{errMaintenanceUnknown, errMaintenanceConflict, errMaintenancePending, errMaintenanceLegacyTerminal} {
		if errors.Is(err, known) {
			return known.Error()
		}
	}
	return "HOST_INCUS_COMPATIBILITY_CHECK_FAILED"
}

type maintenanceOwner struct {
	Kind, RequestID, IdentityHash, BootID, Phase, PrepareHash string
}
type coordinatedJournal struct {
	maintenanceOwner
	NodeID, Architecture string
}

// Decode once with exact, case-sensitive keys, including nested duplicate-key
// rejection. encoding/json's normal last-key-wins behaviour is not authority.
func maintenanceJSON(data []byte) (any, error) {
	if len(data) == 0 || len(data) > 32*1024*1024 || !utf8.Valid(data) {
		return nil, errMaintenanceUnknown
	}
	decoder := json.NewDecoder(strings.NewReader(string(data)))
	decoder.UseNumber()
	budget := 1000000
	var read func(int) (any, error)
	read = func(depth int) (any, error) {
		budget--
		if depth > 64 || budget < 0 {
			return nil, errMaintenanceUnknown
		}
		token, err := decoder.Token()
		if err != nil {
			return nil, errMaintenanceUnknown
		}
		if delim, ok := token.(json.Delim); ok {
			switch delim {
			case '{':
				value := map[string]any{}
				for decoder.More() {
					key, err := decoder.Token()
					name, ok := key.(string)
					if err != nil || !ok {
						return nil, errMaintenanceUnknown
					}
					if _, exists := value[name]; exists {
						return nil, errMaintenanceUnknown
					}
					field, err := read(depth + 1)
					if err != nil {
						return nil, err
					}
					value[name] = field
				}
				end, err := decoder.Token()
				if err != nil || end != json.Delim('}') {
					return nil, errMaintenanceUnknown
				}
				return value, nil
			case '[':
				value := []any{}
				for decoder.More() {
					field, err := read(depth + 1)
					if err != nil {
						return nil, err
					}
					value = append(value, field)
				}
				end, err := decoder.Token()
				if err != nil || end != json.Delim(']') {
					return nil, errMaintenanceUnknown
				}
				return value, nil
			default:
				return nil, errMaintenanceUnknown
			}
		}
		return token, nil
	}
	value, err := read(0)
	if err != nil {
		return nil, err
	}
	if _, err := decoder.Token(); err != io.EOF {
		return nil, errMaintenanceUnknown
	}
	return value, nil
}
func maintenanceObject(value any, required, optional string) (map[string]any, bool) {
	object, ok := value.(map[string]any)
	if !ok {
		return nil, false
	}
	allowed := map[string]bool{}
	for _, key := range strings.Fields(required) {
		allowed[key] = true
		if _, exists := object[key]; !exists {
			return nil, false
		}
	}
	for _, key := range strings.Fields(optional) {
		allowed[key] = true
	}
	for key := range object {
		if !allowed[key] {
			return nil, false
		}
	}
	return object, true
}
func maintenanceString(value any) string { text, _ := value.(string); return text }
func maintenanceInteger(value any) (int64, bool) {
	number, ok := value.(json.Number)
	if !ok {
		return 0, false
	}
	result, err := strconv.ParseInt(string(number), 10, 64)
	return result, err == nil
}
func maintenancePositive(value any) bool {
	number, ok := maintenanceInteger(value)
	return ok && number > 0
}
func maintenanceVersion(value any) bool {
	number, ok := maintenanceInteger(value)
	return ok && number == 1
}
func maintenancePhase(kind, phase string) bool {
	phases := ""
	if kind == "kernel" {
		phases = "prepared-artifacts packages-installed boot-staged prepared reboot-intent activated verified rolled-back blocked unknown"
	} else if kind == "apparmor" {
		phases = "preparing prepared reboot-intent customers-restored verified rolled-back blocked unknown"
	}
	for _, allowed := range strings.Fields(phases) {
		if phase == allowed {
			return true
		}
	}
	return false
}
func parseMaintenanceOwner(data []byte) (*maintenanceOwner, error) {
	if len(data) > 4096 {
		return nil, errMaintenanceUnknown
	}
	value, err := maintenanceJSON(data)
	if err != nil {
		return nil, err
	}
	object, ok := maintenanceObject(value, "version kind requestId identityHash bootId phase prepareHash updatedAt", "")
	if !ok || !maintenanceVersion(object["version"]) || !maintenancePositive(object["updatedAt"]) {
		return nil, errMaintenanceUnknown
	}
	owner := &maintenanceOwner{Kind: maintenanceString(object["kind"]), RequestID: maintenanceString(object["requestId"]), IdentityHash: maintenanceString(object["identityHash"]), BootID: maintenanceString(object["bootId"]), Phase: maintenanceString(object["phase"]), PrepareHash: maintenanceString(object["prepareHash"])}
	if !maintenanceUUID.MatchString(owner.RequestID) || !maintenanceUUID.MatchString(owner.BootID) || !maintenanceHash.MatchString(owner.IdentityHash) || !maintenanceHash.MatchString(owner.PrepareHash) || !maintenancePhase(owner.Kind, owner.Phase) {
		return nil, errMaintenanceUnknown
	}
	return owner, nil
}

// Python's original journals hash sorted ensure_ascii JSON. Keep both original
// separators (AppArmor's spaced JSON and kernel's compact JSON); never rewrite
// or re-sign a journal to fit Go's encoder.
func maintenanceJSONHash(value any, compact bool) string {
	var out strings.Builder
	var encode func(any)
	quote := func(text string) {
		out.WriteByte('"')
		for _, r := range text {
			switch r {
			case '"', '\\':
				out.WriteByte('\\')
				out.WriteRune(r)
			case '\b':
				out.WriteString(`\b`)
			case '\f':
				out.WriteString(`\f`)
			case '\n':
				out.WriteString(`\n`)
			case '\r':
				out.WriteString(`\r`)
			case '\t':
				out.WriteString(`\t`)
			default:
				if r < 32 || r >= 127 {
					if r > 65535 {
						for _, code := range utf16.Encode([]rune{r}) {
							fmt.Fprintf(&out, `\u%04x`, code)
						}
					} else {
						fmt.Fprintf(&out, `\u%04x`, r)
					}
				} else {
					out.WriteRune(r)
				}
			}
		}
		out.WriteByte('"')
	}
	separator := ","
	colon := ":"
	if !compact {
		separator = ", "
		colon = ": "
	}
	encode = func(value any) {
		switch value := value.(type) {
		case nil:
			out.WriteString("null")
		case bool:
			out.WriteString(strconv.FormatBool(value))
		case json.Number:
			out.WriteString(string(value))
		case string:
			quote(value)
		case []any:
			out.WriteByte('[')
			for i, item := range value {
				if i != 0 {
					out.WriteString(separator)
				}
				encode(item)
			}
			out.WriteByte(']')
		case map[string]any:
			keys := make([]string, 0, len(value))
			for key := range value {
				keys = append(keys, key)
			}
			sort.Strings(keys)
			out.WriteByte('{')
			for i, key := range keys {
				if i != 0 {
					out.WriteString(separator)
				}
				quote(key)
				out.WriteString(colon)
				encode(value[key])
			}
			out.WriteByte('}')
		}
	}
	encode(value)
	hash := sha256.Sum256([]byte(out.String()))
	return hex.EncodeToString(hash[:])
}

func parseCoordinatedJournal(kind string, data []byte) (*coordinatedJournal, error) {
	if kind == "apparmor" && len(data) > 131072 {
		return nil, errMaintenanceUnknown
	}
	value, err := maintenanceJSON(data)
	if err != nil {
		return nil, err
	}
	required, optional := "version identity phase prepareHash plan transaction reboot rolledBackAt", ""
	identityKeys := "nodeId requestId identityHash bootId recipe architecture expectedPlanHash"
	if kind == "apparmor" {
		required, optional = "version identity phase beforeHash afterHash customerBoot runlevelBefore bootMode prepareHash", "grubDefaults dependencyPlan rolledBackAt preparationRetries"
		identityKeys = "nodeId requestId identityHash bootId recipe architecture customers"
	}
	object, ok := maintenanceObject(value, required, optional)
	if !ok || !maintenanceVersion(object["version"]) {
		return nil, errMaintenanceUnknown
	}
	identity, ok := maintenanceObject(object["identity"], identityKeys, "")
	if !ok {
		return nil, errMaintenanceUnknown
	}
	journal := &coordinatedJournal{maintenanceOwner: maintenanceOwner{Kind: kind, RequestID: maintenanceString(identity["requestId"]), IdentityHash: maintenanceString(identity["identityHash"]), BootID: maintenanceString(identity["bootId"]), Phase: maintenanceString(object["phase"]), PrepareHash: maintenanceString(object["prepareHash"])}, NodeID: maintenanceString(identity["nodeId"]), Architecture: maintenanceString(identity["architecture"])}
	if !maintenanceUUID.MatchString(journal.NodeID) || !maintenanceUUID.MatchString(journal.RequestID) || !maintenanceUUID.MatchString(journal.BootID) || !maintenanceHash.MatchString(journal.IdentityHash) || !maintenanceHash.MatchString(journal.PrepareHash) || journal.Architecture != "x86_64" && journal.Architecture != "aarch64" {
		return nil, errMaintenanceUnknown
	}
	if kind == "kernel" {
		if maintenanceString(identity["recipe"]) != "alpine-kernel-patch-v1" || !maintenanceHash.MatchString(maintenanceString(identity["expectedPlanHash"])) || !strings.Contains("|prepared-artifacts|packages-installed|boot-staged|prepared|reboot-intent|activated|rolled-back|", "|"+journal.Phase+"|") || journal.Phase == "" {
			return nil, errMaintenanceUnknown
		}
		if journal.Phase == "activated" || journal.Phase == "rolled-back" {
			if !kernelCoordinationTerminal(object, identity) {
				return nil, errMaintenanceUnknown
			}
		}
	} else {
		if !strings.Contains("|preparing|prepared|reboot-intent|customers-restored|rolled-back|", "|"+journal.Phase+"|") || journal.Phase == "" || !apparmorCoordinationJournal(object, identity) {
			return nil, errMaintenanceUnknown
		}
	}
	return journal, nil
}

func kernelCoordinationTerminal(state, identity map[string]any) bool {
	// This is correlation, not Linux module/DTB acceptance. Only a trusted
	// companion's complete/rollback hook can attest the rest of a kernel terminal.
	plan, ok := maintenanceObject(state["plan"], "status branch flavor bootloader runningRelease installedVersion candidateVersion candidateRelease planHash reason", "")
	if !ok || plan["status"] != "available" || plan["reason"] != nil || plan["planHash"] != identity["expectedPlanHash"] || plan["branch"] != "3.22" && plan["branch"] != "3.23" && plan["branch"] != "3.24" && plan["branch"] != "3.25" || plan["flavor"] != "linux-virt" && plan["flavor"] != "linux-lts" || plan["bootloader"] != "grub" && plan["bootloader"] != "extlinux" {
		return false
	}
	for _, key := range []string{"runningRelease", "installedVersion", "candidateVersion", "candidateRelease"} {
		if maintenanceString(plan[key]) == "" {
			return false
		}
	}
	transaction, ok := maintenanceObject(state["transaction"], "plan context installed expectedInstalled baseline cache payload reactivation staging candidateArtifacts candidateModules", "")
	if !ok || maintenanceJSONHash(transaction["plan"], true) != maintenanceJSONHash(plan, true) {
		return false
	}
	if _, ok := transaction["reactivation"].(bool); !ok {
		return false
	}
	for _, key := range []string{"context", "installed", "expectedInstalled", "baseline", "cache", "payload"} {
		object, ok := transaction[key].(map[string]any)
		if !ok || len(object) == 0 {
			return false
		}
	}
	baseline, ok := maintenanceObject(transaction["baseline"], "bootloader config arguments artifacts controls tools modules identity cmdline", "packageMetadata deviceTree")
	if !ok {
		return false
	}
	artifacts, ok := baseline["artifacts"].(map[string]any)
	if !ok || len(artifacts) < 3 {
		return false
	}
	original := map[string]any{}
	for key, field := range transaction {
		if key != "staging" && key != "candidateArtifacts" && key != "candidateModules" {
			original[key] = field
		}
	}
	originalPlan := map[string]any{}
	for key, field := range plan {
		originalPlan[key] = field
	}
	originalPlan["planHash"] = nil
	original["plan"] = originalPlan
	if maintenanceJSONHash(original, true) != plan["planHash"] {
		return false
	}
	before := transaction["installed"].(map[string]any)
	expected := map[string]any{}
	for key, field := range before {
		expected[key] = field
	}
	expected[maintenanceString(plan["flavor"])] = plan["candidateVersion"]
	if before[maintenanceString(plan["flavor"])] != plan["installedVersion"] || maintenanceJSONHash(expected, true) != maintenanceJSONHash(transaction["expectedInstalled"], true) {
		return false
	}
	if state["reboot"] != nil {
		reboot, ok := maintenanceObject(state["reboot"], "issuedAt originalBootId", "")
		if !ok || !maintenancePositive(reboot["issuedAt"]) || reboot["originalBootId"] != identity["bootId"] {
			return false
		}
	}
	zero := strings.Repeat("0", 64)
	if state["phase"] == "activated" && (state["reboot"] == nil || state["prepareHash"] == zero || state["rolledBackAt"] != nil) {
		return false
	}
	if state["phase"] == "rolled-back" && (!maintenancePositive(state["rolledBackAt"]) || state["reboot"] != nil && state["prepareHash"] == zero) {
		return false
	}
	if state["prepareHash"] != zero {
		staging, ok := maintenanceObject(transaction["staging"], "started", "")
		if !ok || staging["started"] != true {
			return false
		}
		for _, key := range []string{"candidateArtifacts", "candidateModules"} {
			object, ok := transaction[key].(map[string]any)
			if !ok || len(object) == 0 {
				return false
			}
		}
		hash := maintenanceJSONHash([]any{identity, plan["planHash"], transaction["expectedInstalled"], artifacts, transaction["candidateArtifacts"], transaction["candidateModules"]}, true)
		if hash != state["prepareHash"] {
			return false
		}
	}
	return true
}

func apparmorCoordinationJournal(state, identity map[string]any) bool {
	recipe := identity["recipe"]
	if recipe != "alpine-apparmor-extlinux-v1" && recipe != "alpine-apparmor-grub-v1" {
		return false
	}
	customers, ok := identity["customers"].([]any)
	if !ok || len(customers) > 1 {
		return false
	}
	records, ok := state["customerBoot"].([]any)
	if !ok || len(records) != len(customers) {
		return false
	}
	namePattern := regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,62}$`)
	for i, value := range customers {
		customer, ok := maintenanceObject(value, "name uuid attempt state autostart", "")
		if !ok || !namePattern.MatchString(maintenanceString(customer["name"])) || !maintenanceUUID.MatchString(maintenanceString(customer["uuid"])) || !maintenanceUUID.MatchString(maintenanceString(customer["attempt"])) || customer["state"] != "running" && customer["state"] != "stopped" && customer["state"] != "suspended" {
			return false
		}
		if customer["autostart"] != nil && customer["autostart"] != "true" && customer["autostart"] != "false" && customer["autostart"] != "0" && customer["autostart"] != "1" {
			return false
		}
		record, ok := maintenanceObject(records[i], "name guardHash", "")
		if !ok || record["name"] != customer["name"] || !maintenanceHash.MatchString(maintenanceString(record["guardHash"])) {
			return false
		}
	}
	if _, ok := state["runlevelBefore"].(bool); !ok {
		return false
	}
	mode, ok := maintenanceInteger(state["bootMode"])
	if !ok || mode != 0600 && mode != 0640 && mode != 0644 && mode != 0700 {
		return false
	}
	for _, key := range []string{"beforeHash", "afterHash", "prepareHash"} {
		if !maintenanceHash.MatchString(maintenanceString(state[key])) {
			return false
		}
	}
	defaults, hasDefaults := state["grubDefaults"]
	if (recipe == "alpine-apparmor-grub-v1") != hasDefaults {
		return false
	}
	if hasDefaults {
		object, ok := maintenanceObject(defaults, "beforeHash afterHash mode", "")
		if !ok {
			return false
		}
		mode, ok := maintenanceInteger(object["mode"])
		if !ok || mode != 0600 && mode != 0640 && mode != 0644 || !maintenanceHash.MatchString(maintenanceString(object["beforeHash"])) || !maintenanceHash.MatchString(maintenanceString(object["afterHash"])) {
			return false
		}
	}
	if maintenanceJSONHash([]any{identity, state["beforeHash"], state["afterHash"], state["runlevelBefore"], state["bootMode"], defaults}, false) != state["prepareHash"] {
		return false
	}
	if value, present := state["preparationRetries"]; present {
		retries, ok := maintenanceInteger(value)
		if !ok || retries < 0 || retries > 2 {
			return false
		}
	}
	if value, present := state["rolledBackAt"]; present && !maintenancePositive(value) {
		return false
	}
	if state["phase"] == "rolled-back" && !maintenancePositive(state["rolledBackAt"]) {
		return false
	}
	if value, present := state["dependencyPlan"]; present {
		plan, ok := maintenanceObject(value, "packages installed", "phase worldBefore worldAfter")
		if !ok {
			return false
		}
		if phase, present := plan["phase"]; present && phase != "planned" && phase != "installed" && phase != "verified" {
			return false
		}
		for _, field := range []struct {
			key, pattern string
			max          int
		}{{"packages", `^[a-zA-Z0-9+_.-]+=[0-9][a-zA-Z0-9+_.~-]*$`, 20}, {"installed", `^[a-zA-Z0-9+_.-]+-[0-9][a-zA-Z0-9+_.~-]*$`, 8192}} {
			list, ok := plan[field.key].([]any)
			if !ok || len(list) == 0 || len(list) > field.max {
				return false
			}
			seen := map[string]bool{}
			pattern := regexp.MustCompile(field.pattern)
			for _, entry := range list {
				text := maintenanceString(entry)
				key := text
				if field.key == "packages" {
					key, _, _ = strings.Cut(text, "=")
				}
				if !pattern.MatchString(text) || seen[key] {
					return false
				}
				seen[key] = true
			}
		}
		if _, exists := plan["worldAfter"]; exists {
			if _, before := plan["worldBefore"]; !before {
				return false
			}
		}
		for _, key := range []string{"worldBefore", "worldAfter"} {
			if value, present := plan[key]; present {
				text, ok := value.(string)
				if !ok || len(text) > 65536 || strings.ContainsAny(text, "\x00\r") {
					return false
				}
			}
		}
	}
	return true
}

func maintenanceWriteAllowed(ownerData, kernelData, apparmorData []byte) error {
	journals := map[string]*coordinatedJournal{}
	for kind, data := range map[string][]byte{"kernel": kernelData, "apparmor": apparmorData} {
		if data != nil {
			journal, err := parseCoordinatedJournal(kind, data)
			if err != nil {
				return err
			}
			journals[kind] = journal
		}
	}
	var owner *maintenanceOwner
	if ownerData != nil {
		var err error
		owner, err = parseMaintenanceOwner(ownerData)
		if err != nil {
			return err
		}
	}
	if owner != nil {
		journal := journals[owner.Kind]
		if journal == nil || journal.RequestID != owner.RequestID || journal.IdentityHash != owner.IdentityHash || journal.BootID != owner.BootID || journal.PrepareHash != owner.PrepareHash {
			return errMaintenanceConflict
		}
		expected := owner.Phase
		if expected == "verified" {
			if owner.Kind == "kernel" {
				expected = "activated"
			} else {
				expected = "customers-restored"
			}
		}
		if journal.Phase != expected {
			return errMaintenanceConflict
		}
		if owner.Phase != "verified" && owner.Phase != "rolled-back" {
			return errMaintenancePending
		}
	}
	for kind, journal := range journals {
		if journal.Phase != "activated" && journal.Phase != "customers-restored" && journal.Phase != "rolled-back" {
			return errMaintenancePending
		}
		if owner != nil && (journal.IdentityHash != owner.IdentityHash || journal.NodeID != journals[owner.Kind].NodeID || journal.Architecture != journals[owner.Kind].Architecture) {
			return errMaintenanceConflict
		}
		// A kernel activated receipt alone is not controller final readiness.
		// Do not duplicate/relax Python's full DTB/module/rollback validator here.
		if kind == "kernel" && (owner == nil || owner.Kind != kind) {
			return errMaintenanceLegacyTerminal
		}
	}
	return nil
}

func maintenanceCheckDue(next string, now time.Time) bool {
	at, err := time.Parse(time.RFC3339Nano, next)
	return err == nil && !now.Before(at)
}
func maintenanceCheckOffset(identity, lane string) time.Duration {
	hash := sha256.Sum256([]byte(identity + "/" + lane))
	return time.Duration(30+(int(hash[0])<<8|int(hash[1]))%300) * time.Second
}
func newMaintenanceCheckSchedule(now time.Time, identity string) maintenanceCheckSchedule {
	next := func(lane string) string {
		return now.Add(maintenanceCheckOffset(identity, lane)).UTC().Format(time.RFC3339Nano)
	}
	return maintenanceCheckSchedule{Version: 1, SecurityPackages: "pending", SecurityNextCheckAt: next("packages"), WorldNextCheckAt: next("legacy-world"), ServiceSecurity: ServiceSecurityStatus{Version: 1, State: "unknown", NextCheckAt: next("services"), Pending: []string{}, Reason: "HOST_SERVICE_SECURITY_CHECK_PENDING"}}
}
func validCompatPermitPurpose(permit *CompatPermit) bool {
	if permit == nil {
		return false
	}
	switch permit.Purpose {
	case "", "incus-compat":
		return true
	case "host-service-security":
		return maintenanceHash.MatchString(permit.ObservationHash)
	default:
		return false
	}
}
func servicePermitMatchesObservation(permit *CompatPermit, observation string) bool {
	return permit != nil && permit.Purpose == "host-service-security" && maintenanceHash.MatchString(observation) && maintenanceHash.MatchString(permit.ObservationHash) && permit.ObservationHash == observation
}
func serviceMaintenanceAuthorized(pending []string, guests []Guest, permit *CompatPermit, valid bool) bool {
	return len(pending) > 0 && valid && permit != nil && len(permit.Guests) == 0 && len(guests) == 0
}

func parseMaintenanceCheckSchedule(data []byte) (maintenanceCheckSchedule, error) {
	if len(data) > 16384 {
		return maintenanceCheckSchedule{}, errMaintenanceUnknown
	}
	value, err := maintenanceJSON(data)
	if err != nil {
		return maintenanceCheckSchedule{}, err
	}
	object, ok := maintenanceObject(value, "version securityPackages securityNextCheckAt legacyWorld worldNextCheckAt serviceSecurity serviceAttempts", "serviceIntent")
	if !ok || !maintenanceVersion(object["version"]) {
		return maintenanceCheckSchedule{}, errMaintenanceUnknown
	}
	if raw, exists := object["serviceIntent"]; exists {
		intent, valid := maintenanceObject(raw, "requestId hostIdentity observationHash", "")
		if !valid || !maintenanceUUID.MatchString(maintenanceString(intent["requestId"])) || !maintenanceHash.MatchString(maintenanceString(intent["hostIdentity"])) || !maintenanceHash.MatchString(maintenanceString(intent["observationHash"])) {
			return maintenanceCheckSchedule{}, errMaintenanceUnknown
		}
	}
	service, ok := maintenanceObject(object["serviceSecurity"], "version state nextCheckAt pending", "checkedAt reason observationHash appliedObservationHash")
	if !ok || !maintenanceVersion(service["version"]) {
		return maintenanceCheckSchedule{}, errMaintenanceUnknown
	}
	states := map[string]bool{"checked": true, "activation-required": true, "waiting": true, "retry": true, "unknown": true}
	if !states[maintenanceString(service["state"])] {
		return maintenanceCheckSchedule{}, errMaintenanceUnknown
	}
	packageStates := map[string]bool{"pending": true, "retry": true, "checked": true, "activation-required": true, "verification-pending": true}
	if !packageStates[maintenanceString(object["securityPackages"])] {
		return maintenanceCheckSchedule{}, errMaintenanceUnknown
	}
	world, ok := object["legacyWorld"].(string)
	if !ok || world != "" && world != "retry" && world != "checked" {
		return maintenanceCheckSchedule{}, errMaintenanceUnknown
	}
	for _, field := range []any{object["securityNextCheckAt"], object["worldNextCheckAt"], service["nextCheckAt"]} {
		at, err := time.Parse(time.RFC3339Nano, maintenanceString(field))
		if err != nil || at.IsZero() || at.After(time.Now().Add(7*time.Hour)) {
			return maintenanceCheckSchedule{}, errMaintenanceUnknown
		}
	}
	if field, exists := service["checkedAt"]; exists {
		at, err := time.Parse(time.RFC3339Nano, maintenanceString(field))
		if err != nil || at.IsZero() || at.After(time.Now().Add(5*time.Minute)) {
			return maintenanceCheckSchedule{}, errMaintenanceUnknown
		}
		if service["state"] == "checked" {
			next, _ := time.Parse(time.RFC3339Nano, maintenanceString(service["nextCheckAt"]))
			if next.After(at.Add(6*time.Hour + 330*time.Second)) {
				return maintenanceCheckSchedule{}, errMaintenanceUnknown
			}
		}
	} else if service["state"] == "checked" {
		return maintenanceCheckSchedule{}, errMaintenanceUnknown
	}
	list, ok := service["pending"].([]any)
	if !ok || len(list) > 4 {
		return maintenanceCheckSchedule{}, errMaintenanceUnknown
	}
	seen := map[string]bool{}
	for _, value := range list {
		name := maintenanceString(value)
		if name != "lxcfs" && name != "clock" && name != "dns" && name != "packages" || seen[name] {
			return maintenanceCheckSchedule{}, errMaintenanceUnknown
		}
		seen[name] = true
	}
	if service["state"] == "checked" && len(list) != 0 {
		return maintenanceCheckSchedule{}, errMaintenanceUnknown
	}
	if value, exists := service["observationHash"]; exists && !maintenanceHash.MatchString(maintenanceString(value)) {
		return maintenanceCheckSchedule{}, errMaintenanceUnknown
	}
	if value, exists := service["appliedObservationHash"]; exists && (service["state"] != "checked" || !maintenanceHash.MatchString(maintenanceString(value))) {
		return maintenanceCheckSchedule{}, errMaintenanceUnknown
	}
	if service["state"] == "checked" {
		if !maintenanceHash.MatchString(maintenanceString(service["observationHash"])) {
			return maintenanceCheckSchedule{}, errMaintenanceUnknown
		}
	}
	if value, exists := service["reason"]; exists {
		reasons := map[string]bool{"HOST_SERVICE_SECURITY_CHECK_PENDING": true, "HOST_SERVICE_SECURITY_CHECK_INTERRUPTED": true, "HOST_SERVICE_SECURITY_CHECK_FAILED": true, "HOST_SERVICE_SECURITY_REPEAT_BLOCKED": true, "HOST_SERVICE_SECURITY_WAITING_AUTHORITY": true, "HOST_SERVICE_SECURITY_HOST_BUSY": true, "HOST_SERVICE_SECURITY_APPLY_INTERRUPTED": true, "HOST_SERVICE_SECURITY_RETRY": true, "HOST_SERVICE_SECURITY_ACTIVATION_UNCONFIRMED": true, errMaintenanceUnknown.Error(): true, errMaintenanceConflict.Error(): true, errMaintenancePending.Error(): true, errMaintenanceLegacyTerminal.Error(): true}
		if !reasons[maintenanceString(value)] {
			return maintenanceCheckSchedule{}, errMaintenanceUnknown
		}
	}
	attempts, ok := maintenanceInteger(object["serviceAttempts"])
	if !ok || attempts < 0 || attempts > 2 {
		return maintenanceCheckSchedule{}, errMaintenanceUnknown
	}
	var schedule maintenanceCheckSchedule
	if json.Unmarshal(data, &schedule) != nil {
		return maintenanceCheckSchedule{}, errMaintenanceUnknown
	}
	return schedule, nil
}

// Internal dependencies make the real cycle testable without Linux/root or
// substituting a fake maintenance authority in the production path.
type serviceSecurityActions struct {
	now          func() time.Time
	save         func(maintenanceCheckSchedule) error
	observe      func(context.Context) ([]string, string, error)
	apply        func(context.Context, *CompatPermit, []string) error
	complete     func(context.Context, *agentServiceIntent, string) error
	authorize    func(context.Context, *CompatPermit) error
	validPermit  func(*CompatPermit) bool
	coordination func(context.Context) error
	identity     string
}

func serviceStatusWithOriginalIntent(status ServiceSecurityStatus, intent *agentServiceIntent, supported bool) ServiceSecurityStatus {
	status.OriginalObservationHash = ""
	if supported && status.State != "checked" && validateServiceIntent(intent) == nil {
		status.OriginalObservationHash = intent.ObservationHash
	}
	return status
}

func serviceSecurityFailureReason(err error) string {
	for _, known := range []error{errMaintenanceUnknown, errMaintenanceConflict, errMaintenancePending, errMaintenanceLegacyTerminal} {
		if errors.Is(err, known) {
			return known.Error()
		}
	}
	return "HOST_SERVICE_SECURITY_RETRY"
}

func advanceServiceSecurityWith(ctx context.Context, schedule *maintenanceCheckSchedule, guests []Guest, permit *CompatPermit, compatibility string, actions serviceSecurityActions) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	previous := schedule.ServiceSecurity
	canApply := compatibility == "verified" && servicePermitMatchesObservation(permit, previous.ObservationHash) && serviceMaintenanceAuthorized(previous.Pending, guests, permit, actions.validPermit(permit)) && previous.State == "activation-required" && schedule.ServiceAttempts < 2
	if !maintenanceCheckDue(previous.NextCheckAt, actions.now()) && !canApply && schedule.ServiceIntent == nil {
		return nil
	}
	offset := maintenanceCheckOffset(actions.identity, "services")
	check := &schedule.ServiceSecurity
	check.AppliedObservationHash = ""
	check.State, check.Reason = "unknown", "HOST_SERVICE_SECURITY_CHECK_INTERRUPTED"
	check.NextCheckAt = actions.now().Add(5*time.Minute + offset).UTC().Format(time.RFC3339Nano)
	if err := actions.save(*schedule); err != nil {
		return err
	}
	current, cancel := context.WithTimeout(ctx, 60*time.Second)
	pending, hash, err := actions.observe(current)
	cancel()
	check.CheckedAt = actions.now().UTC().Format(time.RFC3339Nano)
	if err != nil {
		check.State, check.Reason = "unknown", "HOST_SERVICE_SECURITY_CHECK_FAILED"
		return actions.save(*schedule)
	}
	check.Pending, check.ObservationHash = pending, hash
	if previous.ObservationHash != hash && schedule.ServiceIntent == nil {
		schedule.ServiceAttempts = 0
	}
	if len(pending) == 0 {
		check.State, check.Reason = "checked", ""
		if schedule.ServiceIntent != nil {
			if compatibility != "verified" || actions.complete == nil {
				check.State, check.Reason = "unknown", "HOST_SERVICE_SECURITY_ACTIVATION_UNCONFIRMED"
				return actions.save(*schedule)
			}
			if err := actions.complete(ctx, schedule.ServiceIntent, hash); err != nil {
				check.State, check.Reason = "unknown", serviceSecurityFailureReason(err)
				return actions.save(*schedule)
			}
			check.AppliedObservationHash = schedule.ServiceIntent.ObservationHash
			schedule.ServiceIntent = nil
		} else if previous.State == "checked" && previous.ObservationHash == hash {
			check.AppliedObservationHash = previous.AppliedObservationHash
		}
		check.NextCheckAt = actions.now().Add(6*time.Hour + offset).UTC().Format(time.RFC3339Nano)
		schedule.ServiceAttempts = 0
		return actions.save(*schedule)
	}
	if actions.coordination != nil {
		if err := actions.coordination(ctx); err != nil {
			check.State, check.Reason = "waiting", serviceSecurityFailureReason(err)
			if errors.Is(err, errMaintenanceUnknown) || errors.Is(err, errMaintenanceConflict) {
				check.State = "unknown"
			}
			return actions.save(*schedule)
		}
	}
	if schedule.ServiceIntent != nil {
		// An interrupted writer may only be completed by a current readback.
		// A new observation/permit never restarts an unknown original write.
		check.State, check.Reason = "unknown", "HOST_SERVICE_SECURITY_ACTIVATION_UNCONFIRMED"
		return actions.save(*schedule)
	}
	if schedule.ServiceAttempts >= 2 {
		check.State, check.Reason = "retry", "HOST_SERVICE_SECURITY_REPEAT_BLOCKED"
		check.NextCheckAt = actions.now().Add(30*time.Minute + offset).UTC().Format(time.RFC3339Nano)
		return actions.save(*schedule)
	}
	check.State, check.Reason = "activation-required", "HOST_SERVICE_SECURITY_WAITING_AUTHORITY"
	check.NextCheckAt = actions.now().Add(15*time.Minute + offset).UTC().Format(time.RFC3339Nano)
	if compatibility != "verified" || !servicePermitMatchesObservation(permit, hash) || !serviceMaintenanceAuthorized(pending, guests, permit, actions.validPermit(permit)) {
		return actions.save(*schedule)
	}
	// Only a concrete, current change reaches the original full inventory,
	// all-project operations and signed permit checks. Never fence a timer.
	if err := actions.authorize(ctx, permit); err != nil {
		check.State, check.Reason = "waiting", "HOST_SERVICE_SECURITY_HOST_BUSY"
		return actions.save(*schedule)
	}
	authorizedObservation := permit.ObservationHash
	schedule.ServiceIntent = &agentServiceIntent{RequestID: permit.RequestID, HostIdentity: permit.HostIdentity, ObservationHash: authorizedObservation}
	if err := validateServiceIntent(schedule.ServiceIntent); err != nil {
		return err
	}
	schedule.ServiceAttempts++
	check.State, check.Reason = "unknown", "HOST_SERVICE_SECURITY_APPLY_INTERRUPTED"
	check.NextCheckAt = actions.now().Add(time.Duration(schedule.ServiceAttempts)*10*time.Minute + offset).UTC().Format(time.RFC3339Nano)
	if err := actions.save(*schedule); err != nil {
		return err
	}
	if err := actions.apply(ctx, permit, pending); err != nil {
		check.State, check.Reason = "retry", serviceSecurityFailureReason(err)
		if errors.Is(err, errMaintenancePending) || errors.Is(err, errMaintenanceLegacyTerminal) || errors.Is(err, errMaintenanceUnknown) || errors.Is(err, errMaintenanceConflict) {
			// A root transaction winning the race is not a failed service install.
			// Defer without consuming the bounded same-content apply attempts.
			schedule.ServiceAttempts--
			check.State = "waiting"
			if errors.Is(err, errMaintenanceUnknown) || errors.Is(err, errMaintenanceConflict) {
				check.State = "unknown"
			}
		}
		if errors.Is(err, errServiceMaintenanceNotStarted) {
			if !errors.Is(err, errMaintenancePending) && !errors.Is(err, errMaintenanceLegacyTerminal) && !errors.Is(err, errMaintenanceUnknown) && !errors.Is(err, errMaintenanceConflict) {
				schedule.ServiceAttempts--
			}
			schedule.ServiceIntent = nil
		}
		return actions.save(*schedule)
	}
	verify, done := context.WithTimeout(ctx, 60*time.Second)
	pending, hash, err = actions.observe(verify)
	done()
	check.CheckedAt = actions.now().UTC().Format(time.RFC3339Nano)
	if err == nil {
		err = ctx.Err()
	}
	if err != nil {
		check.State, check.Reason = "unknown", "HOST_SERVICE_SECURITY_CHECK_FAILED"
	} else {
		check.Pending, check.ObservationHash = pending, hash
		if len(pending) != 0 {
			check.State, check.Reason = "retry", "HOST_SERVICE_SECURITY_ACTIVATION_UNCONFIRMED"
		} else {
			if actions.complete == nil {
				check.State, check.Reason = "unknown", "HOST_SERVICE_SECURITY_ACTIVATION_UNCONFIRMED"
				return actions.save(*schedule)
			}
			if err := actions.complete(ctx, schedule.ServiceIntent, hash); err != nil {
				check.State, check.Reason = "unknown", serviceSecurityFailureReason(err)
				return actions.save(*schedule)
			}
			check.State, check.Reason, schedule.ServiceAttempts = "checked", "", 0
			// Completion is associated with the ORIGINAL authorized observation,
			// not the new hash after pending changed from nonempty to empty.
			check.AppliedObservationHash = authorizedObservation
			schedule.ServiceIntent = nil
			check.NextCheckAt = actions.now().Add(6*time.Hour + offset).UTC().Format(time.RFC3339Nano)
		}
	}
	return actions.save(*schedule)
}
