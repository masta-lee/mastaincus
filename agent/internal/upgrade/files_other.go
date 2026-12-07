//go:build !linux

package upgrade

import (
	"errors"
	"os"
)

// Release services only run on Linux. Local Windows tests still enforce regular
// paths/inode identity, but cannot claim POSIX ownership or mode acceptance.
func checkedFileIdentity(file *os.File, info os.FileInfo) (fileIdentity, error) {
	if !info.Mode().IsRegular() {
		return fileIdentity{}, errors.New("upgrade file is not regular")
	}
	id, err := localFileIdentity(file)
	if err != nil {
		return fileIdentity{}, err
	}
	id.Mode = uint32(info.Mode().Perm())
	return id, nil
}
func checkDirectoryOwner(_ os.FileInfo) error        { return nil }
func checkPrivateMode(_ os.FileInfo) error           { return nil }
func requireExecutable(_ fileIdentity) error         { return nil }
func preserveOwner(_ *os.File, _ fileIdentity) error { return nil }
func syncDirectory(_ string) error                   { return nil }
