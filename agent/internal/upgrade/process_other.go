//go:build !linux

package upgrade

import "errors"

func processIdentity(_ int, _ string) (ProcessIdentity, error) {
	return ProcessIdentity{}, errors.New("native agent process evidence is supported only on Linux")
}
