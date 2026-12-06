package upgrade

import (
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"runtime"
	"strings"
)

const (
	SupervisorProtocol         = "payincus/agent-upgrade-supervisor/v1"
	SupervisorBinaryPath       = "/usr/local/libexec/incudal-agent-upgrade-supervisor"
	SupervisorRegistrationPath = "/etc/incudal-agent/upgrade-supervisor.json"
	SupervisorStateDirectory   = "/var/lib/incudal-agent/upgrade"
	SupervisorServiceName      = "incudal-agent-upgrade-supervisor"
	AgentBinaryPath            = "/usr/local/bin/incudal-agent"
	AgentConfigPath            = "/etc/incudal-agent/config.yaml"
)

// The installer verifies this same purpose-separated signature before publishing
// the fixed helper. A candidate agent signature cannot authorize a supervisor.
type SupervisorRegistration struct {
	Protocol     string `json:"protocol"`
	Version      string `json:"version"`
	Architecture string `json:"architecture"`
	SHA256       string `json:"sha256"`
	Signature    string `json:"signature"`
}

func (runner *Runner) publisherKey() ed25519.PublicKey {
	if len(runner.TrustedPublicKey) != 0 {
		return runner.TrustedPublicKey
	}
	key, _ := base64.StdEncoding.DecodeString(publisherPublicKey)
	return key
}

func (runner *Runner) trustedSupervisor() (fileIdentity, error) {
	var registered SupervisorRegistration
	if err := readJSON(runner.supervisorRegistrationPath(), &registered); err != nil {
		return fileIdentity{}, errors.New("trusted upgrade supervisor registration unavailable")
	}
	if registered.Protocol != SupervisorProtocol || registered.Architecture != runtime.GOARCH {
		return fileIdentity{}, errors.New("upgrade supervisor protocol/architecture mismatch")
	}
	if _, valid := parseReleaseVersion(registered.Version); !valid {
		return fileIdentity{}, errors.New("upgrade supervisor version invalid")
	}
	id, err := snapshot(runner.supervisorPath(), defaultMaxDownloadBytes)
	if err != nil {
		return fileIdentity{}, err
	}
	if err := requireExecutable(id); err != nil {
		return fileIdentity{}, err
	}
	signature, err := base64.StdEncoding.Strict().DecodeString(registered.Signature)
	key := runner.publisherKey()
	message := []byte(SupervisorProtocol + "\n" + strings.TrimPrefix(registered.Version, "v") + "\nlinux-" + registered.Architecture + "\n" + id.SHA256)
	if err != nil || len(key) != ed25519.PublicKeySize || id.SHA256 != registered.SHA256 || !ed25519.Verify(key, message, signature) {
		return fileIdentity{}, errors.New("upgrade supervisor publisher signature invalid")
	}
	return id, nil
}

func (runner *Runner) supervisorPath() string {
	if runner.SupervisorPath != "" {
		return runner.SupervisorPath
	}
	return SupervisorBinaryPath
}
func (runner *Runner) supervisorRegistrationPath() string {
	if runner.SupervisorRegistrationPath != "" {
		return runner.SupervisorRegistrationPath
	}
	return SupervisorRegistrationPath
}
func (runner *Runner) stateDir() string {
	if runner.StateDir != "" {
		return runner.StateDir
	}
	return SupervisorStateDirectory
}
func (runner *Runner) configPath() string {
	if runner.ConfigPath != "" {
		return runner.ConfigPath
	}
	return AgentConfigPath
}
