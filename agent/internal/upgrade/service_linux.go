//go:build linux

package upgrade

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
)

type installedServiceManager struct{}

func systemdInstalled() bool {
	info, err := os.Stat("/run/systemd/system")
	return err == nil && info.IsDir()
}

func trustedSystemTool(name string) (string, error) {
	for _, dir := range []string{"/usr/bin", "/usr/sbin", "/bin", "/sbin"} {
		path, err := filepath.EvalSymlinks(filepath.Join(dir, name))
		if err != nil {
			continue
		}
		id, err := snapshot(path, 64*1024*1024)
		if err != nil {
			continue
		}
		if err := requireExecutable(id); err == nil {
			return path, nil
		}
	}
	return "", errors.New("trusted service-manager tool unavailable")
}

// The fixed managers are trusted OS programs, not downloaded scripts. Bound
// stdout as well as time; their diagnostic output is never persisted verbatim.
func managerCommand(ctx context.Context, name string, args ...string) (string, error) {
	path, err := trustedSystemTool(name)
	if err != nil {
		return "", err
	}
	budget, cancel := context.WithTimeout(ctx, serviceManagerTimeout)
	defer cancel()
	command := exec.CommandContext(budget, path, args...)
	var output cappedManagerOutput
	command.Stdout, command.Stderr = &output, &output
	err = command.Run()
	if budget.Err() != nil {
		return "", budget.Err()
	}
	return output.String(), err
}

type cappedManagerOutput struct{ bytes.Buffer }

func (out *cappedManagerOutput) Write(body []byte) (int, error) {
	n := len(body)
	if left := 8192 - out.Len(); left > 0 {
		if left < len(body) {
			body = body[:left]
		}
		_, _ = out.Buffer.Write(body)
	}
	return n, nil
}

func (installedServiceManager) Restart(ctx context.Context) error {
	if systemdInstalled() {
		_, err := managerCommand(ctx, "systemctl", "--no-block", "restart", defaultServiceName)
		return err
	}
	_, err := managerCommand(ctx, "rc-service", defaultServiceName, "restart")
	return err
}
func (installedServiceManager) Stop(ctx context.Context) error {
	if systemdInstalled() {
		_, err := managerCommand(ctx, "systemctl", "stop", defaultServiceName)
		return err
	}
	_, err := managerCommand(ctx, "rc-service", defaultServiceName, "stop")
	return err
}
func (installedServiceManager) StartSupervisor(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if systemdInstalled() {
		_, err := managerCommand(ctx, "systemctl", "--no-block", "start", SupervisorServiceName)
		return err
	}
	// OpenRC's supervise-daemon owns only the original agent. A new session
	// executing the already pinned fixed helper survives that agent's restart.
	// No shell, sleep command, candidate binary or context-bound child is used.
	setsid, err := trustedSystemTool("setsid")
	if err != nil {
		return err
	}
	command := exec.Command(setsid, SupervisorBinaryPath, "--run")
	if err := command.Start(); err != nil {
		return err
	}
	go func() { _ = command.Wait() }()
	return nil
}

func (installedServiceManager) Observe(ctx context.Context, binaryPath string) (ProcessIdentity, error) {
	if systemdInstalled() {
		output, err := managerCommand(ctx, "systemctl", "show", defaultServiceName, "--property=MainPID,ActiveState,SubState")
		if err != nil {
			return ProcessIdentity{}, err
		}
		properties := map[string]string{}
		for _, line := range strings.Split(output, "\n") {
			key, value, ok := strings.Cut(line, "=")
			if ok {
				if _, duplicate := properties[key]; duplicate {
					return ProcessIdentity{}, errors.New("ambiguous manager evidence")
				}
				properties[key] = value
			}
		}
		pid, err := strconv.Atoi(properties["MainPID"])
		if err != nil || properties["ActiveState"] != "active" || properties["SubState"] != "running" {
			return ProcessIdentity{}, errors.New("agent service is not running")
		}
		return processIdentity(pid, binaryPath)
	}
	if _, err := managerCommand(ctx, "rc-service", defaultServiceName, "status"); err != nil {
		return ProcessIdentity{}, err
	}
	pidFile, err := openRegularNoFollow("/run/incudal-agent.pid")
	if err != nil {
		return ProcessIdentity{}, err
	}
	defer pidFile.Close()
	info, err := pidFile.Stat()
	if err != nil {
		return ProcessIdentity{}, err
	}
	if _, err := checkedFileIdentity(pidFile, info); err != nil {
		return ProcessIdentity{}, err
	}
	body, err := readBoundedUpgradePayload(pidFile, 64, "service PID")
	if err != nil {
		return ProcessIdentity{}, err
	}
	pid, err := strconv.Atoi(strings.TrimSpace(string(body)))
	if err != nil || pid <= 1 {
		return ProcessIdentity{}, errors.New("invalid OpenRC service PID")
	}
	if agent, err := processIdentity(pid, binaryPath); err == nil {
		return agent, nil
	}
	// Existing installer pidfiles belong to supervise-daemon. Only its actual
	// direct child with the installed agent inode can satisfy health evidence.
	supervisor, err := trustedSystemTool("supervise-daemon")
	if err != nil {
		return ProcessIdentity{}, err
	}
	live, err := os.Stat(fmt.Sprintf("/proc/%d/exe", pid))
	if err != nil {
		return ProcessIdentity{}, err
	}
	trusted, err := os.Stat(supervisor)
	if err != nil || !os.SameFile(live, trusted) {
		return ProcessIdentity{}, errors.New("OpenRC PID is not the trusted supervisor")
	}
	children, err := os.ReadFile(fmt.Sprintf("/proc/%d/task/%d/children", pid, pid))
	if err != nil || len(children) > 256 {
		return ProcessIdentity{}, errors.New("invalid OpenRC child evidence")
	}
	var found ProcessIdentity
	for _, child := range strings.Fields(string(children)) {
		candidate, err := strconv.Atoi(child)
		if err != nil {
			return ProcessIdentity{}, err
		}
		if identity, err := processIdentity(candidate, binaryPath); err == nil {
			if found.PID != 0 {
				return ProcessIdentity{}, errors.New("more than one agent process")
			}
			found = identity
		}
	}
	if found.PID == 0 {
		return ProcessIdentity{}, errors.New("OpenRC agent child is not running")
	}
	return found, nil
}
