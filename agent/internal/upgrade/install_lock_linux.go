//go:build linux

package upgrade

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"syscall"
)

// Independent helper-only installation never acquires the agent upgrade lock.
// Prepare already holds that primary lock, then takes this secondary lock until
// its active journal and independent ready handoff are published. The installer
// takes the same secondary lock before modifying helper/registration/unit files.
func acquireSupervisorInstallLock(path string) (func(), error) {
	if err := safeParents(path); err != nil {
		return nil, err
	}
	if _, err := os.Lstat(path); errors.Is(err, os.ErrNotExist) {
		file, err := os.CreateTemp(filepath.Dir(path), ".supervisor-install-lock-*")
		if err != nil {
			return nil, err
		}
		defer os.Remove(file.Name())
		if _, err := fmt.Fprintf(file, "%screator_pid=%d\n", supervisorInstallLockMarker, os.Getpid()); err != nil {
			file.Close()
			return nil, err
		}
		if err := file.Sync(); err != nil {
			file.Close()
			return nil, err
		}
		if err := file.Close(); err != nil {
			return nil, err
		}
		if err := os.Link(file.Name(), path); err != nil && !errors.Is(err, os.ErrExist) {
			return nil, err
		}
		if err := os.Remove(file.Name()); err != nil {
			return nil, err
		}
		if err := syncDirectory(filepath.Dir(path)); err != nil {
			return nil, err
		}
	} else if err != nil {
		return nil, err
	}
	fd, err := syscall.Open(path, syscall.O_RDWR|syscall.O_CLOEXEC|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	file := os.NewFile(uintptr(fd), path)
	accepted := false
	defer func() {
		if !accepted {
			file.Close()
		}
	}()
	info, err := file.Stat()
	if err != nil {
		return nil, err
	}
	id, err := checkedFileIdentity(file, info)
	if err != nil || id.Mode != 0600 {
		return nil, errors.New("supervisor install lock owner/link/permission is invalid")
	}
	if err := syscall.Flock(fd, syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		if errors.Is(err, syscall.EWOULDBLOCK) || errors.Is(err, syscall.EAGAIN) {
			return nil, ErrSupervisorInstallInProgress
		}
		return nil, err
	}
	named, err := os.Lstat(path)
	if err != nil || !os.SameFile(info, named) || !named.Mode().IsRegular() {
		return nil, errors.New("supervisor install lock inode changed")
	}
	body, err := readBoundedUpgradePayload(file, 4096, "supervisor install lock")
	if err != nil {
		return nil, err
	}
	if !validSupervisorInstallLockMetadata(body) {
		return nil, errors.New("supervisor install lock metadata is invalid; refusing empty or legacy migration")
	}
	accepted = true
	var once sync.Once
	return func() { once.Do(func() { _ = syscall.Flock(fd, syscall.LOCK_UN); _ = file.Close() }) }, nil
}
