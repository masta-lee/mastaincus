//go:build !linux

package upgrade

import (
	"context"
	"errors"
)

type installedServiceManager struct{}

func (installedServiceManager) Observe(context.Context, string) (ProcessIdentity, error) {
	return ProcessIdentity{}, errors.New("native upgrade supervision requires Linux")
}
func (installedServiceManager) Restart(context.Context) error {
	return errors.New("native upgrade supervision requires Linux")
}
func (installedServiceManager) Stop(context.Context) error {
	return errors.New("native upgrade supervision requires Linux")
}
func (installedServiceManager) StartSupervisor(context.Context) error {
	return errors.New("native upgrade supervision requires Linux")
}
