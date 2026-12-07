//go:build linux

package upgrade

import (
	"errors"
	"os"
	"syscall"
)

func openRegularNoFollow(path string) (*os.File, error) {
	fd, err := syscall.Open(path, syscall.O_RDONLY|syscall.O_CLOEXEC|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	file := os.NewFile(uintptr(fd), path)
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() {
		file.Close()
		return nil, errors.New("upgrade path must be a regular non-link file")
	}
	return file, nil
}

func checkedFileIdentity(_ *os.File, info os.FileInfo) (fileIdentity, error) {
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || !info.Mode().IsRegular() || stat.Uid != uint32(os.Geteuid()) || stat.Mode&0022 != 0 || stat.Mode&07000 != 0 {
		return fileIdentity{}, errors.New("upgrade file must be singly linked, owned by the updater and not writable by group/others")
	}
	if stat.Nlink != 1 {
		if stat.Nlink == 0 {
			return fileIdentity{}, errUnlinkedUpgradeFile
		}
		return fileIdentity{}, errors.New("upgrade file must be singly linked, owned by the updater and not writable by group/others")
	}
	return fileIdentity{Mode: uint32(info.Mode().Perm()), UID: stat.Uid, GID: stat.Gid, Device: uint64(stat.Dev), Inode: stat.Ino}, nil
}

func checkDirectoryOwner(info os.FileInfo) error {
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || stat.Uid != 0 && stat.Uid != uint32(os.Geteuid()) || stat.Mode&0022 != 0 && info.Mode()&os.ModeSticky == 0 {
		return errors.New("upgrade directory ownership/permissions are unsafe")
	}
	return nil
}

func checkPrivateMode(info os.FileInfo) error {
	if info.Mode().Perm()&0077 != 0 {
		return errors.New("upgrade state/config must be private to its owner")
	}
	return nil
}

func requireExecutable(id fileIdentity) error {
	if id.Mode&0111 == 0 {
		return errors.New("upgrade binary is not executable")
	}
	return nil
}
func preserveOwner(file *os.File, original fileIdentity) error {
	return file.Chown(int(original.UID), int(original.GID))
}
func syncDirectory(path string) error {
	file, err := os.Open(path)
	if err != nil {
		return err
	}
	defer file.Close()
	return file.Sync()
}
