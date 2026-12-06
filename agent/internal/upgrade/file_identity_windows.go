//go:build windows

package upgrade

import (
	"errors"
	"os"
	"syscall"
)

// Windows tests can verify actual hard-link and file identity without claiming
// Linux UID/GID/mode or running Windows services as production substitutes.
func localFileIdentity(file *os.File) (fileIdentity, error) {
	var info syscall.ByHandleFileInformation
	if err := syscall.GetFileInformationByHandle(syscall.Handle(file.Fd()), &info); err != nil {
		return fileIdentity{}, err
	}
	if info.NumberOfLinks != 1 {
		return fileIdentity{}, errors.New("upgrade file must be singly linked")
	}
	return fileIdentity{Device: uint64(info.VolumeSerialNumber), Inode: uint64(info.FileIndexHigh)<<32 | uint64(info.FileIndexLow)}, nil
}
