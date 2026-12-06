package upgrade

import (
	"errors"
	"path/filepath"
	"strconv"
	"strings"
)

const supervisorInstallLockMarker = "incudal-agent-supervisor-install-flock-v1\n"

var ErrSupervisorInstallInProgress = errors.New("trusted supervisor installation already in progress")

func (runner *Runner) supervisorInstallLockPath() string {
	return filepath.Join(runner.stateDir(), "supervisor-install.lock")
}

func validSupervisorInstallLockMetadata(body []byte) bool {
	text := string(body)
	if !strings.HasPrefix(text, supervisorInstallLockMarker) {
		return false
	}
	owner := strings.TrimPrefix(text, supervisorInstallLockMarker)
	if !strings.HasPrefix(owner, "creator_pid=") || !strings.HasSuffix(owner, "\n") {
		return false
	}
	pid := strings.TrimSuffix(strings.TrimPrefix(owner, "creator_pid="), "\n")
	value, err := strconv.ParseUint(pid, 10, 32)
	return err == nil && value > 0 && strconv.FormatUint(value, 10) == pid
}
