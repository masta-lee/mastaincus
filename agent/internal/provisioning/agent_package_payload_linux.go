//go:build linux

package provisioning

import (
	"archive/tar"
	"bufio"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"syscall"
)

type agentPackageFile struct {
	Kind         byte
	Mode         int64
	Size         int64
	Hash, Target string
}

// apk cache download deliberately skips installed_size=0 packages. Acquire
// only the two reviewed Python metapackages as additional signed evidence;
// their dependency solver and the complete offline install plan stay unchanged.
func fetchAgentMetadataPackageProofs(ctx context.Context, base []string, cache string, before, expected map[string]string) error {
	metas, requested := []string{}, []string{}
	for _, name := range []string{"pyc", "python3-pyc"} {
		if before[name] == expected[name] || !reviewedSecurityPythonTarget(expected[name]) {
			continue
		}
		metas = append(metas, name)
		requested = append(requested, name+"="+expected[name])
	}
	if len(metas) == 0 {
		return nil
	}
	directory, err := os.MkdirTemp("/var/lib/incudal-agent", ".metadata-packages-*")
	if err != nil {
		return err
	}
	defer os.RemoveAll(directory)
	args := append(append([]string(nil), base...), "fetch", "--recursive", "--output", directory)
	if _, err := runSecurityPackageCommand(ctx, "original-metadata-fetch", append(args, requested...)...); err != nil {
		return err
	}
	for _, name := range metas {
		if err := retainAgentMetadataPackageProof(ctx, directory, cache, name, expected[name]); err != nil {
			return err
		}
	}
	protected, err := openMaintenanceDirectory(cache, false, true)
	if err != nil {
		return err
	}
	defer protected.Close()
	return protected.Sync()
}

func retainAgentMetadataPackageProof(ctx context.Context, directory, cache, name, version string) error {
	if name != "pyc" && name != "python3-pyc" || !reviewedSecurityPythonTarget(version) ||
		filepath.Dir(directory) != "/var/lib/incudal-agent" || filepath.Dir(cache) != "/var/lib/incudal-agent" || !regexpMaintenanceCache.MatchString(filepath.Base(cache)) {
		return errMaintenanceUnknown
	}
	leaf := name + "-" + version + ".apk"
	sourceDirectory, err := openMaintenanceDirectory(directory, false, true)
	if err != nil {
		return err
	}
	defer sourceDirectory.Close()
	fd, err := syscall.Openat(int(sourceDirectory.Fd()), leaf, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	if err != nil {
		return err
	}
	file := os.NewFile(uintptr(fd), "signed-metadata-package")
	defer file.Close()
	before, err := file.Stat()
	if err != nil {
		return err
	}
	stat, ok := before.Sys().(*syscall.Stat_t)
	if !ok || !before.Mode().IsRegular() || before.Mode()&0022 != 0 || stat.Uid != 0 || stat.Gid != 0 || stat.Nlink != 1 || before.Size() <= 0 || before.Size() > 1024*1024 {
		return errMaintenanceUnknown
	}
	if _, err := runWithFiles(ctx, "apk", []*os.File{file}, "verify", "/proc/self/fd/3"); err != nil {
		return err
	}
	if _, err := file.Seek(0, io.SeekStart); err != nil {
		return err
	}
	manifest, err := agentPackageManifest(ctx, file, name, version, map[string]string{"amd64": "x86_64", "arm64": "aarch64"}[runtime.GOARCH])
	if err != nil || len(manifest) != 0 {
		return errMaintenanceUnknown
	}
	if _, err := file.Seek(0, io.SeekStart); err != nil {
		return err
	}
	targetDirectory, err := openMaintenanceDirectory(cache, false, true)
	if err != nil {
		return err
	}
	defer targetDirectory.Close()
	targetFD, err := syscall.Openat(int(targetDirectory.Fd()), leaf, syscall.O_WRONLY|syscall.O_CREAT|syscall.O_EXCL|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0600)
	if err != nil {
		return err
	}
	target := os.NewFile(uintptr(targetFD), "original-metadata-package-evidence")
	defer target.Close()
	n, err := copyCompatBytes(ctx, target, file, before.Size())
	after, statErr := file.Stat()
	if err != nil || statErr != nil || n != before.Size() || !os.SameFile(before, after) || before.Size() != after.Size() || before.ModTime() != after.ModTime() || stat.Ctim != after.Sys().(*syscall.Stat_t).Ctim {
		return errMaintenanceConflict
	}
	return target.Sync()
}

func agentPackagePath(name string) (string, error) {
	name = strings.TrimSuffix(strings.TrimPrefix(name, "./"), "/")
	if name == "" || len(name) > 4096 || strings.ContainsAny(name, "\x00\r\n\\") || filepath.IsAbs(name) || filepath.Clean(name) != name || name == "." || strings.HasPrefix(name, "../") {
		return "", errMaintenanceUnknown
	}
	path := "/" + name
	for _, prefix := range []string{"/boot", "/lib/modules", "/etc/incudal-", "/var/lib/incudal-", "/root", "/proc", "/sys", "/dev"} {
		if path == prefix || strings.HasPrefix(path, prefix+"/") || strings.HasSuffix(prefix, "-") && strings.HasPrefix(path, prefix) {
			return "", errMaintenanceConflict
		}
	}
	return path, nil
}

// Read signed APK v2 members without extraction. Unknown formats, unbounded
// manifests, path escapes and metadata ambiguity are explicit failures.
func agentPackageManifest(ctx context.Context, source io.Reader, name, version, architecture string) (map[string]agentPackageFile, error) {
	reader := bufio.NewReader(io.LimitReader(source, 64*1024*1024+1))
	result, seen := map[string]agentPackageFile{}, map[string]bool{}
	metadata, signed, members, entries := "", false, 0, 0
	var total int64
	for {
		if _, err := reader.Peek(1); err == io.EOF {
			break
		} else if err != nil {
			return nil, err
		}
		members++
		if members > 4 || ctx.Err() != nil {
			return nil, errMaintenanceUnknown
		}
		compressed, err := gzip.NewReader(reader)
		if err != nil {
			return nil, errMaintenanceUnknown
		}
		compressed.Multistream(false)
		limited := &io.LimitedReader{R: compressed, N: 256*1024*1024 + 1 - total}
		archive := tar.NewReader(limited)
		for {
			header, err := archive.Next()
			if err == io.EOF {
				break
			}
			entries++
			if err != nil || entries > 20000 || header.Size < 0 || header.Size > 64*1024*1024 || ctx.Err() != nil {
				compressed.Close()
				return nil, errMaintenanceUnknown
			}
			entry := strings.TrimSuffix(strings.TrimPrefix(header.Name, "./"), "/")
			if seen[entry] {
				compressed.Close()
				return nil, errMaintenanceUnknown
			}
			seen[entry] = true
			regular := header.Typeflag == tar.TypeReg || header.Typeflag == tar.TypeRegA
			if strings.HasPrefix(entry, ".SIGN.") {
				if signed || !regular || header.Size > 16384 {
					compressed.Close()
					return nil, errMaintenanceUnknown
				}
				signed = true
				continue
			}
			if entry == ".PKGINFO" {
				if metadata != "" || !regular || header.Size > 65536 {
					compressed.Close()
					return nil, errMaintenanceUnknown
				}
				data, err := io.ReadAll(archive)
				if err != nil {
					compressed.Close()
					return nil, err
				}
				metadata = string(data)
				continue
			}
			if strings.HasPrefix(entry, ".") {
				if !strings.Contains(" .pre-install .post-install .pre-upgrade .post-upgrade .trigger ", " "+entry+" ") || !regular || header.Size > 65536 {
					compressed.Close()
					return nil, errMaintenanceUnknown
				}
				continue
			}
			path, err := agentPackagePath(entry)
			if err != nil || header.Uid != 0 || header.Gid != 0 || header.Mode < 0 || header.Mode > 07777 || header.Typeflag != tar.TypeSymlink && header.Mode&0022 != 0 {
				compressed.Close()
				return nil, errMaintenanceUnknown
			}
			proof := agentPackageFile{Kind: header.Typeflag, Mode: header.Mode, Size: header.Size}
			switch header.Typeflag {
			case tar.TypeReg, tar.TypeRegA:
				hash := sha256.New()
				n, err := copyCompatBytes(ctx, hash, archive, header.Size)
				if err != nil || n != header.Size {
					compressed.Close()
					return nil, errMaintenanceUnknown
				}
				proof.Hash = hex.EncodeToString(hash.Sum(nil))
			case tar.TypeDir:
				if header.Size != 0 {
					compressed.Close()
					return nil, errMaintenanceUnknown
				}
			case tar.TypeSymlink:
				if header.Size != 0 || header.Linkname == "" || len(header.Linkname) > 4096 || strings.ContainsAny(header.Linkname, "\x00\r\n\\") {
					compressed.Close()
					return nil, errMaintenanceUnknown
				}
				proof.Target = header.Linkname
			case tar.TypeLink:
				proof.Target, err = agentPackagePath(header.Linkname)
				if err != nil || header.Size != 0 {
					compressed.Close()
					return nil, errMaintenanceUnknown
				}
			default:
				compressed.Close()
				return nil, errMaintenanceUnknown
			}
			result[path] = proof
		}
		_, err = io.Copy(io.Discard, limited)
		total += 256*1024*1024 + 1 - total - limited.N
		closeErr := compressed.Close()
		if err != nil || closeErr != nil || limited.N <= 0 || total > 256*1024*1024 {
			return nil, errMaintenanceUnknown
		}
	}
	fields := map[string]string{}
	for _, line := range strings.Split(metadata, "\n") {
		key, value, ok := strings.Cut(line, " = ")
		if !ok || key != "pkgname" && key != "pkgver" && key != "arch" {
			continue
		}
		if fields[key] != "" {
			return nil, errMaintenanceUnknown
		}
		fields[key] = value
	}
	// The reviewed Python bytecode metapackage carries only dependency metadata.
	// Its native signature and complete package-group plan are still verified.
	emptyMeta := (name == "python3-pyc" || name == "pyc") && reviewedSecurityPythonTarget(version)
	if !signed || len(result) == 0 && !emptyMeta || fields["pkgname"] != name || fields["pkgver"] != version || fields["arch"] != architecture && fields["arch"] != "noarch" {
		return nil, errMaintenanceUnknown
	}
	return result, nil
}

func verifyAgentPackageManifest(ctx context.Context, manifest map[string]agentPackageFile) error {
	for path, expected := range manifest {
		parent, err := openMaintenanceDirectory(filepath.Dir(path), false, false)
		if err != nil {
			return err
		}
		parent.Close()
		info, err := os.Lstat(path)
		if err != nil {
			return errMaintenanceUnknown
		}
		actual, ok := info.Sys().(*syscall.Stat_t)
		if !ok || actual.Uid != 0 || actual.Gid != 0 || int64(actual.Mode&07777) != expected.Mode {
			return errMaintenanceConflict
		}
		switch expected.Kind {
		case tar.TypeDir:
			if !info.IsDir() {
				return errMaintenanceConflict
			}
		case tar.TypeSymlink:
			link, err := os.Readlink(path)
			if err != nil || info.Mode()&os.ModeSymlink == 0 || actual.Nlink != 1 || link != expected.Target {
				return errMaintenanceConflict
			}
		case tar.TypeLink:
			target, err := os.Lstat(expected.Target)
			if err != nil || !info.Mode().IsRegular() || !target.Mode().IsRegular() || !os.SameFile(info, target) {
				return errMaintenanceConflict
			}
		default:
			fd, err := syscall.Open(path, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
			if err != nil {
				return errMaintenanceUnknown
			}
			file := os.NewFile(uintptr(fd), "signed-package-current-file")
			before, err := file.Stat()
			if err != nil || !before.Mode().IsRegular() || !os.SameFile(info, before) || before.Size() != expected.Size {
				file.Close()
				return errMaintenanceConflict
			}
			hash := sha256.New()
			n, err := copyCompatBytes(ctx, hash, file, expected.Size)
			after, statErr := file.Stat()
			file.Close()
			if err != nil || statErr != nil || n != expected.Size || before.ModTime() != after.ModTime() || before.Sys().(*syscall.Stat_t).Ctim != after.Sys().(*syscall.Stat_t).Ctim || hex.EncodeToString(hash.Sum(nil)) != expected.Hash {
				return errMaintenanceConflict
			}
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
	}
	return nil
}

func verifyAgentPackagePayloads(ctx context.Context, plan agentPackagePlan) error {
	cache := filepath.Join("/var/lib/incudal-agent", plan.CacheID)
	for name, version := range plan.Expected {
		if plan.Before[name] == version {
			continue
		}
		leaf, err := agentPackageCacheArchive(plan.CacheFiles, name, version)
		if err != nil {
			return err
		}
		path := filepath.Join(cache, leaf)
		if _, err := runSecurityPackageCommand(ctx, "original-payload-native-signature", "--no-network", "verify", path); err != nil {
			return err
		}
		fd, err := syscall.Open(path, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
		if err != nil {
			return errMaintenanceUnknown
		}
		file := os.NewFile(uintptr(fd), "original-signed-package")
		manifest, err := agentPackageManifest(ctx, file, name, version, map[string]string{"amd64": "x86_64", "arm64": "aarch64"}[runtime.GOARCH])
		file.Close()
		if err != nil {
			return err
		}
		if err := verifyAgentPackageManifest(ctx, manifest); err != nil {
			return fmt.Errorf("HOST_MAINTENANCE_PACKAGE_PAYLOAD_UNCONFIRMED")
		}
	}
	files, err := securityRuntimeCacheSnapshot(ctx, cache)
	if err != nil || !reflect.DeepEqual(files, plan.CacheFiles) {
		return errMaintenanceConflict
	}
	return nil
}
