//go:build windows

package upgrade

import (
	"errors"
	"os"
	"path/filepath"
)

func renameStateFile(source, target string) error {
	if filepath.Dir(source) != filepath.Dir(target) {
		return errors.New("upgrade state publication must stay in its original directory")
	}
	// Root.Rename uses native POSIX replacement semantics on Windows. Unlike
	// MoveFileEx, it can retire an existing target whose readers share DELETE.
	// The anchored directory also keeps this publication inside the state root.
	root, err := os.OpenRoot(filepath.Dir(target))
	if err != nil {
		return err
	}
	defer root.Close()
	return root.Rename(filepath.Base(source), filepath.Base(target))
}
