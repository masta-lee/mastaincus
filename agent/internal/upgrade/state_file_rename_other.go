//go:build !windows

package upgrade

import "os"

// Preserve the original rename operation on Linux and other platforms.
func renameStateFile(source, target string) error { return os.Rename(source, target) }
