package upgrade

import "strings"

// Verified means only that the fixed installed helper matches its independent
// publisher registration. It is NOT a running/healthy service claim. Each Apply
// still requires a new nonce/process-bound ready handshake before replacement.
type SupervisorCapability struct {
	Protocol string `json:"protocol"`
	Verified bool   `json:"verified"`
	SHA256   string `json:"sha256"`
}

func (runner *Runner) SupervisorCapability() SupervisorCapability {
	// All-zero is the explicit unavailable sentinel, never a verified identity.
	capability := SupervisorCapability{Protocol: SupervisorProtocol, SHA256: strings.Repeat("0", 64)}
	id, err := runner.trustedSupervisor()
	if err == nil {
		capability.Verified, capability.SHA256 = true, id.SHA256
	}
	return capability
}

func InstalledSupervisorCapability() SupervisorCapability { return (&Runner{}).SupervisorCapability() }
