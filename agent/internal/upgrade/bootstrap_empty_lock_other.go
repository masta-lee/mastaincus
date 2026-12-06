//go:build !linux

package upgrade

import (
	"context"
	"errors"
)

func acquireBootstrapEmptyLock(context.Context, *Runner, *BootstrapEmptyLockProof, string) (func(), error) {
	return nil, errors.New("trusted historical empty-lock migration requires Linux kernel FD proof")
}
