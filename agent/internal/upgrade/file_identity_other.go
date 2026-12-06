//go:build !linux && !windows

package upgrade

import "os"

func localFileIdentity(_ *os.File) (fileIdentity, error) { return fileIdentity{}, nil }
