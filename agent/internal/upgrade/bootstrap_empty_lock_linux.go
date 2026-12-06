//go:build linux

package upgrade

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"sync"
	"syscall"
)

func acquireBootstrapEmptyLock(ctx context.Context, runner *Runner, proof *BootstrapEmptyLockProof, currentVersion string) (func(), error) {
	if os.Geteuid() != 0 {
		return nil, errors.New("empty upgrade lock migration requires the authenticated root bootstrap")
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if err := safeParents(runner.lockPath()); err != nil {
		return nil, err
	}
	// Never create, unlink, truncate or replace the observed historical inode.
	fd, err := syscall.Open(runner.lockPath(), syscall.O_RDWR|syscall.O_CLOEXEC|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	file := os.NewFile(uintptr(fd), runner.lockPath())
	accepted := false
	defer func() {
		if !accepted {
			_ = file.Close()
		}
	}()
	checkInode := func() error {
		var opened, named syscall.Stat_t
		if err := syscall.Fstat(fd, &opened); err != nil {
			return err
		}
		if err := syscall.Lstat(runner.lockPath(), &named); err != nil {
			return err
		}
		if proof == nil || opened.Mode&syscall.S_IFMT != syscall.S_IFREG || opened.Uid != 0 || opened.Nlink != 1 || opened.Mode&07000 != 0 ||
			opened.Mode&0777 != proof.Mode || proof.Mode&0600 != 0600 || proof.Mode&0022 != 0 || opened.Gid != proof.GID ||
			uint64(opened.Dev) != proof.Device || opened.Ino != proof.Inode || opened.Dev != named.Dev || opened.Ino != named.Ino || named.Mode&syscall.S_IFMT != syscall.S_IFREG {
			return errors.New("empty-lock bootstrap inode/root ownership/link/permission proof mismatch")
		}
		return nil
	}
	if err := checkInode(); err != nil {
		return nil, err
	}
	if err := syscall.Flock(fd, syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		if errors.Is(err, syscall.EWOULDBLOCK) || errors.Is(err, syscall.EAGAIN) {
			return nil, ErrUpgradeInProgress
		}
		return nil, err
	}
	if err := runner.verifyEmptyLockBootstrapContext(ctx, proof, currentVersion); err != nil {
		return nil, err
	}
	if err := checkInode(); err != nil {
		return nil, err
	}
	body, err := readBoundedUpgradePayload(file, 4096, "lock metadata")
	if err != nil {
		return nil, err
	}
	if len(body) == 0 {
		// The exact still-running publisher-verified v17 worker uses flock. With
		// this FD locked it cannot own or acquire the historical empty inode.
		// A different O_EXCL program cannot pass the binary/signature/PID proof.
		if _, err := os.Lstat(runner.activePath()); err == nil {
			return nil, ErrUpgradeInProgress
		} else if !errors.Is(err, os.ErrNotExist) {
			return nil, err
		}
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		current, err := runner.manager().Observe(ctx, runner.binaryPath())
		if err != nil || current != proof.CurrentProcess {
			return nil, errors.New("empty-lock bootstrap original process changed before marker publication")
		}
		marker := []byte(fmt.Sprintf("%screator_pid=%d\nbootstrap_empty_from=1.0.17\n", upgradeLockMarker, os.Getpid()))
		if n, err := file.WriteAt(marker, 0); err != nil {
			return nil, err
		} else if n != len(marker) {
			return nil, io.ErrShortWrite
		}
		if err := file.Sync(); err != nil {
			return nil, err
		}
	} else if !strings.HasPrefix(string(body), upgradeLockMarker) {
		return nil, errors.New("empty-lock bootstrap refuses nonempty legacy metadata")
	}
	if err := checkInode(); err != nil {
		return nil, err
	}
	// Keep the same kernel FD lock across the normal signed Apply preparation
	// and helper ready handoff. There is no unlock/reacquire migration window.
	accepted = true
	var once sync.Once
	return func() { once.Do(func() { _ = syscall.Flock(fd, syscall.LOCK_UN); _ = file.Close() }) }, nil
}
