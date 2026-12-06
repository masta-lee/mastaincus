//go:build !linux

package upgrade

import (
	"errors"
	"fmt"
	"os"
	"sync"
)

// Local tests use conservative exclusive-file ownership. They do not claim
// native Linux flock/inode persistence or read an existing file as a free lock.
func acquireSupervisorInstallLock(path string) (func(), error) {
	if err := safeParents(path); err != nil {
		return nil, err
	}
	file, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		if errors.Is(err, os.ErrExist) {
			return nil, ErrSupervisorInstallInProgress
		}
		return nil, err
	}
	_, writeErr := fmt.Fprintf(file, "%screator_pid=%d\n", supervisorInstallLockMarker, os.Getpid())
	closeErr := file.Close()
	if writeErr != nil || closeErr != nil {
		_ = os.Remove(path)
		if writeErr != nil {
			return nil, writeErr
		}
		return nil, closeErr
	}
	var once sync.Once
	return func() { once.Do(func() { _ = os.Remove(path) }) }, nil
}
