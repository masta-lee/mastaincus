//go:build windows

package upgrade

import (
	"errors"
	"os"
	"syscall"
)

// Keep read handles compatible with atomic publication, as on Linux. Opening
// the reparse point itself prevents a path swap from following a link target.
func openRegularNoFollow(path string) (*os.File, error) {
	name, err := syscall.UTF16PtrFromString(path)
	if err != nil {
		return nil, err
	}
	handle, err := syscall.CreateFile(name, syscall.GENERIC_READ,
		syscall.FILE_SHARE_READ|syscall.FILE_SHARE_WRITE|syscall.FILE_SHARE_DELETE,
		nil, syscall.OPEN_EXISTING,
		syscall.FILE_ATTRIBUTE_NORMAL|syscall.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		return nil, &os.PathError{Op: "open", Path: path, Err: err}
	}
	file := os.NewFile(uintptr(handle), path)
	if file == nil {
		_ = syscall.CloseHandle(handle)
		return nil, errors.New("upgrade file handle is invalid")
	}
	kind, err := syscall.GetFileType(handle)
	if err != nil {
		_ = file.Close()
		return nil, err
	}
	var info syscall.ByHandleFileInformation
	if err := syscall.GetFileInformationByHandle(handle, &info); err != nil {
		_ = file.Close()
		return nil, err
	}
	if kind != syscall.FILE_TYPE_DISK || info.FileAttributes&(syscall.FILE_ATTRIBUTE_DIRECTORY|syscall.FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
		_ = file.Close()
		return nil, errors.New("upgrade path must be a regular non-link file")
	}
	return file, nil
}

// Windows tests can verify actual hard-link and file identity without claiming
// Linux UID/GID/mode or running Windows services as production substitutes.
func localFileIdentity(file *os.File) (fileIdentity, error) {
	var info syscall.ByHandleFileInformation
	if err := syscall.GetFileInformationByHandle(syscall.Handle(file.Fd()), &info); err != nil {
		return fileIdentity{}, err
	}
	if info.FileAttributes&(syscall.FILE_ATTRIBUTE_DIRECTORY|syscall.FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
		return fileIdentity{}, errors.New("upgrade path must be a regular non-link file")
	}
	if info.NumberOfLinks != 1 {
		if info.NumberOfLinks == 0 {
			return fileIdentity{}, errUnlinkedUpgradeFile
		}
		return fileIdentity{}, errors.New("upgrade file must be singly linked")
	}
	return fileIdentity{Device: uint64(info.VolumeSerialNumber), Inode: uint64(info.FileIndexHigh)<<32 | uint64(info.FileIndexLow)}, nil
}
