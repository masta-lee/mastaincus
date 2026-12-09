//go:build linux

package provisioning

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

// Format fixtures exercise the actual bounded parser. Native APK cryptographic
// verification and installed-file readback remain mandatory caller checks.
func agentPackageFormatFixture(t *testing.T, name, version, architecture string, signed, payload bool) []byte {
	t.Helper()
	var body bytes.Buffer
	member := func(path, content string) {
		compressed := gzip.NewWriter(&body)
		archive := tar.NewWriter(compressed)
		if path != "" {
			if err := archive.WriteHeader(&tar.Header{Name: path, Typeflag: tar.TypeReg, Mode: 0644, Size: int64(len(content))}); err != nil {
				t.Fatal(err)
			}
			if _, err := archive.Write([]byte(content)); err != nil {
				t.Fatal(err)
			}
		}
		if err := archive.Close(); err != nil {
			t.Fatal(err)
		}
		if err := compressed.Close(); err != nil {
			t.Fatal(err)
		}
	}
	if signed {
		member(".SIGN.RSA.fixture", "format fixture, not a native signature")
	}
	member(".PKGINFO", fmt.Sprintf("pkgname = %s\npkgver = %s\narch = %s\n", name, version, architecture))
	if payload {
		member("usr/lib/test-payload", "fixture")
	} else {
		member("", "")
	}
	return body.Bytes()
}

func TestAgentPackageManifestOnlyReviewedPythonMetaCanHaveNoDataFiles(t *testing.T) {
	for _, architecture := range []string{"x86_64", "aarch64"} {
		for _, version := range []string{"3.14.10-r2", "3.14.11-r0"} {
			for _, name := range []string{"python3-pyc", "pyc"} {
				data := agentPackageFormatFixture(t, name, version, "noarch", true, false)
				if files, err := agentPackageManifest(context.Background(), bytes.NewReader(data), name, version, architecture); err != nil || len(files) != 0 {
					t.Fatal("reviewed metadata-only package rejected", err)
				}
			}
		}
		for _, test := range []struct {
			name, version, embeddedName, embeddedArchitecture string
			signed                                            bool
		}{{"python3-pyc", "3.14.12-r0", "python3-pyc", "noarch", true},
			{"python3", "3.14.11-r0", "python3", "noarch", true},
			{"unknown", "3.14.11-r0", "unknown", "noarch", true},
			{"python3-pyc", "3.14.11-r0", "python3-pyc", "noarch", false},
			{"python3-pyc", "3.14.11-r0", "different", "noarch", true},
			{"python3-pyc", "3.14.11-r0", "python3-pyc", "unknown", true}} {
			data := agentPackageFormatFixture(t, test.embeddedName, test.version, test.embeddedArchitecture, test.signed, false)
			if _, err := agentPackageManifest(context.Background(), bytes.NewReader(data), test.name, test.version, architecture); err == nil {
				t.Fatal("empty unreviewed package or wrong identity accepted")
			}
		}
		data := agentPackageFormatFixture(t, "ordinary", "1.0-r0", architecture, true, true)
		if files, err := agentPackageManifest(context.Background(), bytes.NewReader(data), "ordinary", "1.0-r0", architecture); err != nil || len(files) != 1 {
			t.Fatal("ordinary bounded payload rejected", err)
		}
	}
}

func TestAgentMetadataProofRejectsUnreviewedIdentityOrStorageBeforeRead(t *testing.T) {
	for _, item := range []struct{ name, version, directory, cache string }{
		{"python3", "3.14.11-r0", "/var/lib/incudal-agent/.metadata-1", "/var/lib/incudal-agent/.security-packages-1"},
		{"pyc", "3.14.12-r0", "/var/lib/incudal-agent/.metadata-1", "/var/lib/incudal-agent/.security-packages-1"},
		{"python3-pyc", "3.14.11-r0", "/tmp/.metadata-1", "/var/lib/incudal-agent/.security-packages-1"},
		{"pyc", "3.14.11-r0", "/var/lib/incudal-agent/.metadata-1", "/tmp/.security-packages-1"},
		{"pyc", "3.14.11-r0", "/var/lib/incudal-agent/.metadata-1", "/var/lib/incudal-agent/.unrelated-1"},
	} {
		if err := retainAgentMetadataPackageProof(context.Background(), item.directory, item.cache, item.name, item.version); err != errMaintenanceUnknown {
			t.Fatal("unreviewed metadata evidence identity or storage was not rejected before filesystem access", err)
		}
	}
}

func TestNativeMetadataPackageProofCannotAcceptForgedSignature(t *testing.T) {
	if os.Getenv("INCUDAL_SECURITY_OLD_PYTHON_TEST") != "disposable" || os.Geteuid() != 0 {
		t.Skip("original disposable Alpine root with real APK signature verification only")
	}
	directory, err := os.MkdirTemp("/var/lib/incudal-agent", ".metadata-proof-*")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(directory) })
	cache, err := os.MkdirTemp("/var/lib/incudal-agent", ".security-packages-*")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(cache) })
	data := agentPackageFormatFixture(t, "pyc", "3.14.11-r0", "noarch", true, false)
	if err := os.WriteFile(filepath.Join(directory, "pyc-3.14.11-r0.apk"), data, 0600); err != nil {
		t.Fatal(err)
	}
	if err := retainAgentMetadataPackageProof(context.Background(), directory, cache, "pyc", "3.14.11-r0"); err == nil {
		t.Fatal("format-valid metadata package with a forged signature was retained")
	}
	files, err := os.ReadDir(cache)
	if err != nil || len(files) != 0 {
		t.Fatal("rejected native signature created original-plan evidence", err)
	}
}
