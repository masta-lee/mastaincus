//go:build !linux && !windows

package upgrade

import (
	"errors"
	"os"
)

func openRegularNoFollow(path string) (*os.File, error) {
	before, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !before.Mode().IsRegular() {
		return nil, errors.New("upgrade path must be a regular non-link file")
	}
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	after, err := file.Stat()
	if err != nil || !os.SameFile(before, after) {
		file.Close()
		return nil, errors.New("upgrade path changed during open")
	}
	return file, nil
}

func localFileIdentity(_ *os.File) (fileIdentity, error) { return fileIdentity{}, nil }
