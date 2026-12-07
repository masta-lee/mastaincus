package upgrade

import (
	stdbytes "bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
)

const maxStateBytes = 16 * 1024

// A retired FD is never accepted as a singly linked upgrade input. Only state
// reads may reopen it after proving that its name now refers to another inode.
var errUnlinkedUpgradeFile = errors.New("upgrade file must be singly linked, owned by the updater and not writable by group/others")
var errReplacedStateFile = errors.New("upgrade state inode was replaced while being read")

// Inode identity prevents an accepted path from being exchanged between prepare,
// restart, receipt validation and rollback. Content AND original permissions are
// retained; a rollback never reconstructs a binary from an update response.
type fileIdentity struct {
	SHA256 string `json:"sha256"`
	Size   int64  `json:"size"`
	Mode   uint32 `json:"mode"`
	UID    uint32 `json:"uid"`
	GID    uint32 `json:"gid"`
	Device uint64 `json:"device"`
	Inode  uint64 `json:"inode"`
}

func safeParents(path string) error {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return errors.New("upgrade path must be absolute and clean")
	}
	for dir := filepath.Dir(path); ; dir = filepath.Dir(dir) {
		info, err := os.Lstat(dir)
		if err != nil {
			return err
		}
		if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
			return errors.New("upgrade parent is not a real directory")
		}
		if err := checkDirectoryOwner(info); err != nil {
			return err
		}
		if parent := filepath.Dir(dir); parent == dir {
			break
		}
	}
	return nil
}

func snapshot(path string, limit int64) (fileIdentity, error) {
	if err := safeParents(path); err != nil {
		return fileIdentity{}, err
	}
	file, err := openRegularNoFollow(path)
	if err != nil {
		return fileIdentity{}, err
	}
	defer file.Close()
	return snapshotOpen(file, limit)
}

func snapshotOpen(file *os.File, limit int64) (fileIdentity, error) {
	info, err := file.Stat()
	if err != nil {
		return fileIdentity{}, err
	}
	id, err := checkedFileIdentity(file, info)
	if err != nil {
		return fileIdentity{}, err
	}
	if info.Size() <= 0 || info.Size() > limit {
		return fileIdentity{}, errors.New("upgrade file size is invalid")
	}
	hash := sha256.New()
	n, err := io.Copy(hash, io.LimitReader(file, limit+1))
	if err != nil {
		return fileIdentity{}, err
	}
	if n != info.Size() || n > limit {
		return fileIdentity{}, errors.New("upgrade file changed while being read")
	}
	id.SHA256 = hex.EncodeToString(hash.Sum(nil))
	id.Size = n
	return id, nil
}

func matchesFile(path string, expected fileIdentity, limit int64) error {
	actual, err := snapshot(path, limit)
	if err != nil {
		return err
	}
	if actual != expected {
		return errors.New("upgrade file identity/content/permissions changed")
	}
	return nil
}

func sameBinary(a, b fileIdentity) bool {
	return a.SHA256 == b.SHA256 && a.Size == b.Size && a.Mode == b.Mode && a.UID == b.UID && a.GID == b.GID
}

func writeExecutable(path string, bytes []byte, original fileIdentity) (fileIdentity, error) {
	if err := safeParents(path); err != nil {
		return fileIdentity{}, err
	}
	file, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return fileIdentity{}, err
	}
	ok := false
	defer func() {
		file.Close()
		if !ok {
			_ = os.Remove(path)
		}
	}()
	if _, err := file.Write(bytes); err != nil {
		return fileIdentity{}, err
	}
	if err := preserveOwner(file, original); err != nil {
		return fileIdentity{}, err
	}
	if err := file.Chmod(os.FileMode(original.Mode)); err != nil {
		return fileIdentity{}, err
	}
	if err := file.Sync(); err != nil {
		return fileIdentity{}, err
	}
	if err := file.Close(); err != nil {
		return fileIdentity{}, err
	}
	id, err := snapshot(path, defaultMaxDownloadBytes)
	if err != nil {
		return fileIdentity{}, err
	}
	ok = true
	return id, syncDirectory(filepath.Dir(path))
}

func copyOriginal(source, target string, original fileIdentity) (fileIdentity, error) {
	file, err := openRegularNoFollow(source)
	if err != nil {
		return fileIdentity{}, err
	}
	defer file.Close()
	bytes, err := readBoundedUpgradePayload(file, defaultMaxDownloadBytes, "original binary")
	if err != nil {
		return fileIdentity{}, err
	}
	if sha256HexBytes(bytes) != original.SHA256 {
		return fileIdentity{}, errors.New("original agent changed during backup")
	}
	if err := matchesFile(source, original, defaultMaxDownloadBytes); err != nil {
		return fileIdentity{}, err
	}
	return writeExecutable(target, bytes, original)
}

func readJSON(path string, output any) error {
	return readJSONWithOpener(path, output, openRegularNoFollow)
}

func readJSONWithOpener(path string, output any, open func(string) (*os.File, error)) error {
	// An atomic journal publication can retire the inode between open and fstat.
	// Close before reopening, with no sleep or extension of the caller's budget.
	for attempt := 0; attempt < 3; attempt++ {
		err := readJSONOnce(path, output, open)
		if !errors.Is(err, errReplacedStateFile) {
			return err
		}
	}
	return errReplacedStateFile
}

func checkedStateFileIdentity(path string, file *os.File, info os.FileInfo) (fileIdentity, error) {
	id, err := checkedFileIdentity(file, info)
	if err == nil {
		return id, checkPrivateMode(info)
	}
	if !errors.Is(err, errUnlinkedUpgradeFile) {
		return fileIdentity{}, err
	}
	if err := checkPrivateMode(info); err != nil {
		return fileIdentity{}, err
	}
	named, statErr := os.Lstat(path)
	if statErr != nil {
		return fileIdentity{}, statErr
	}
	if !named.Mode().IsRegular() || os.SameFile(info, named) {
		return fileIdentity{}, err
	}
	return fileIdentity{}, errReplacedStateFile
}

func readJSONOnce(path string, output any, open func(string) (*os.File, error)) error {
	if err := safeParents(path); err != nil {
		return err
	}
	file, err := open(path)
	if err != nil {
		return err
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return err
	}
	before, err := checkedStateFileIdentity(path, file, info)
	if err != nil {
		return err
	}
	if info.Size() <= 0 || info.Size() > maxStateBytes {
		return errors.New("upgrade state file size is invalid")
	}
	bytes, err := readBoundedUpgradePayload(file, maxStateBytes, "state")
	if err != nil {
		return err
	}
	finalInfo, err := file.Stat()
	if err != nil {
		return err
	}
	after, err := checkedStateFileIdentity(path, file, finalInfo)
	if err != nil {
		return err
	}
	if before != after || info.Size() != finalInfo.Size() || int64(len(bytes)) != info.Size() || !info.ModTime().Equal(finalInfo.ModTime()) {
		return errors.New("upgrade state changed while being read")
	}
	decoder := json.NewDecoder(stdbytes.NewReader(bytes))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(output); err != nil {
		return errors.New("upgrade state is invalid")
	}
	var extra any
	if err := decoder.Decode(&extra); err != io.EOF {
		return errors.New("upgrade state has trailing data")
	}
	return nil
}

func writeJSON(path string, value any) error {
	if err := safeParents(path); err != nil {
		return err
	}
	if _, err := os.Lstat(path); err == nil {
		var previous json.RawMessage
		if err := readJSON(path, &previous); err != nil {
			return err
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	bytes, err := json.Marshal(value)
	if err != nil {
		return err
	}
	if len(bytes) > maxStateBytes {
		return errors.New("upgrade state exceeds its limit")
	}
	file, err := os.CreateTemp(filepath.Dir(path), ".upgrade-state-*")
	if err != nil {
		return err
	}
	defer os.Remove(file.Name())
	if _, err := file.Write(bytes); err != nil {
		file.Close()
		return err
	}
	if err := file.Sync(); err != nil {
		file.Close()
		return err
	}
	if err := file.Close(); err != nil {
		return err
	}
	if err := renameStateFile(file.Name(), path); err != nil {
		return err
	}
	return syncDirectory(filepath.Dir(path))
}

func removeExact(path string, expected fileIdentity) error {
	if err := matchesFile(path, expected, defaultMaxDownloadBytes); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	return os.Remove(path)
}

func ensureStateDirectory(path string) error {
	if err := safeParents(path); err != nil {
		return err
	}
	if err := os.Mkdir(path, 0700); err != nil && !errors.Is(err, os.ErrExist) {
		return err
	}
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return errors.New("upgrade state directory is unsafe")
	}
	if err := checkDirectoryOwner(info); err != nil {
		return err
	}
	if err := checkPrivateMode(info); err != nil {
		return fmt.Errorf("upgrade state directory: %w", err)
	}
	return nil
}
