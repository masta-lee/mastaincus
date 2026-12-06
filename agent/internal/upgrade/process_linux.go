//go:build linux

package upgrade

import (
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
)

// No signal, pidfile kill or process-name lookup is used. A PID must be the
// service manager's MainPID and its live kernel executable the installed inode.
func processIdentity(pid int, binaryPath string) (ProcessIdentity, error) {
	if pid <= 1 {
		return ProcessIdentity{}, errors.New("service has no running agent")
	}
	stat, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
	if err != nil {
		return ProcessIdentity{}, err
	}
	end := strings.LastIndexByte(string(stat), ')')
	if end < 0 {
		return ProcessIdentity{}, errors.New("invalid process identity")
	}
	fields := strings.Fields(string(stat)[end+1:])
	if len(fields) < 20 || fields[0] == "Z" || fields[0] == "X" {
		return ProcessIdentity{}, errors.New("agent process exited")
	}
	if _, err := strconv.ParseUint(fields[19], 10, 64); err != nil {
		return ProcessIdentity{}, err
	}
	boot, err := os.ReadFile("/proc/sys/kernel/random/boot_id")
	if err != nil {
		return ProcessIdentity{}, err
	}
	exe := fmt.Sprintf("/proc/%d/exe", pid)
	file, err := os.Open(exe) // Only this kernel-owned executable link is allowed.
	if err != nil {
		return ProcessIdentity{}, err
	}
	defer file.Close()
	live, err := file.Stat()
	if err != nil {
		return ProcessIdentity{}, err
	}
	installed, err := os.Stat(binaryPath)
	if err != nil || !os.SameFile(live, installed) {
		return ProcessIdentity{}, errors.New("service is not running the installed binary inode")
	}
	id, err := snapshotOpen(file, defaultMaxDownloadBytes)
	if err != nil {
		return ProcessIdentity{}, err
	}
	return ProcessIdentity{PID: pid, StartID: strings.TrimSpace(string(boot)) + ":" + fields[19], SHA256: id.SHA256}, nil
}
