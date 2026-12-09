//go:build linux

package panel

import (
	"crypto/rand"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"syscall"
)

var heartbeatDiagnosticsMu sync.Mutex

const heartbeatDiagnosticsLogLimit = 10 * 1024 * 1024

func heartbeatDiagnosticsDirectory(directory string) error {
	if os.Geteuid() != 0 || !filepath.IsAbs(directory) || filepath.Clean(directory) != directory {
		return ErrHeartbeatDiagnostics
	}
	if err := os.Mkdir(directory, 0700); err != nil && !os.IsExist(err) {
		return ErrHeartbeatDiagnostics
	}
	for current := directory; ; current = filepath.Dir(current) {
		info, err := os.Lstat(current)
		if err != nil || !info.IsDir() || info.Sys().(*syscall.Stat_t).Uid != 0 || info.Mode()&0022 != 0 {
			return ErrHeartbeatDiagnostics
		}
		if current == "/" {
			return nil
		}
	}
}

func heartbeatDiagnosticsFile(path string) error {
	info, err := os.Lstat(path)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil || !info.Mode().IsRegular() || info.Sys().(*syscall.Stat_t).Uid != 0 || info.Sys().(*syscall.Stat_t).Nlink != 1 || info.Mode().Perm() != 0600 {
		return ErrHeartbeatDiagnostics
	}
	return nil
}

func SaveHeartbeatDiagnostics(value *HeartbeatDiagnosticsSnapshot) error {
	return saveHeartbeatDiagnosticsAt(filepath.Dir(heartbeatDiagnosticsPath), value)
}

func saveHeartbeatDiagnosticsAt(directory string, value *HeartbeatDiagnosticsSnapshot) error {
	heartbeatDiagnosticsMu.Lock()
	defer heartbeatDiagnosticsMu.Unlock()
	data, err := json.Marshal(value)
	if err != nil {
		return ErrHeartbeatDiagnostics
	}
	if _, err := parseHeartbeatDiagnosticsSnapshot(data); err != nil {
		return err
	}
	if err := heartbeatDiagnosticsDirectory(directory); err != nil {
		return err
	}
	path := filepath.Join(directory, filepath.Base(heartbeatDiagnosticsPath))
	if err := heartbeatDiagnosticsFile(path); err != nil {
		return err
	}
	var nonce [16]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return ErrHeartbeatDiagnostics
	}
	file, err := os.OpenFile(filepath.Join(directory, fmt.Sprintf(".heartbeat-diagnostics-%x", nonce)), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return ErrHeartbeatDiagnostics
	}
	defer os.Remove(file.Name())
	_, err = file.Write(data)
	if err == nil {
		err = file.Sync()
	}
	if closeErr := file.Close(); err == nil {
		err = closeErr
	}
	if err == nil {
		err = os.Rename(file.Name(), path)
	}
	if err != nil {
		return ErrHeartbeatDiagnostics
	}
	log := filepath.Join(directory, "heartbeat-diagnostics.log")
	for _, suffix := range []string{"", ".1", ".2"} {
		if err := heartbeatDiagnosticsFile(log + suffix); err != nil {
			return err
		}
	}
	if info, err := os.Lstat(log); err == nil && info.Size()+int64(len(data)+1) > heartbeatDiagnosticsLogLimit {
		if _, err := os.Lstat(log + ".1"); err == nil {
			if os.Rename(log+".1", log+".2") != nil {
				return ErrHeartbeatDiagnostics
			}
		}
		if os.Rename(log, log+".1") != nil {
			return ErrHeartbeatDiagnostics
		}
	} else if err != nil && !os.IsNotExist(err) {
		return ErrHeartbeatDiagnostics
	}
	fd, err := syscall.Open(log, syscall.O_WRONLY|syscall.O_CREAT|syscall.O_APPEND|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0600)
	if err != nil {
		return ErrHeartbeatDiagnostics
	}
	event := os.NewFile(uintptr(fd), "heartbeat-diagnostics-log")
	_, err = event.Write(append(data, '\n'))
	if err == nil {
		err = event.Sync()
	}
	event.Close()
	parent, openErr := syscall.Open(directory, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW, 0)
	if openErr != nil {
		return ErrHeartbeatDiagnostics
	}
	syncErr := syscall.Fsync(parent)
	syscall.Close(parent)
	if err != nil || syncErr != nil {
		return ErrHeartbeatDiagnostics
	}
	return nil
}
