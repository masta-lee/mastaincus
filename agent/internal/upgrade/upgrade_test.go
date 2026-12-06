package upgrade

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"incudal-agent/internal/panel"
)

func TestApplyUpgradeRejectsBadSHA(t *testing.T) {
	dir := t.TempDir()
	binaryPath := filepath.Join(dir, "incudal-agent")
	if err := os.WriteFile(binaryPath, []byte("old-binary"), 0755); err != nil {
		t.Fatal(err)
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("payload")) }))
	defer server.Close()
	runner := Runner{BinaryPath: binaryPath, LockPath: filepath.Join(dir, "upgrade.lock"), AllowedBaseURL: server.URL, HTTPClient: server.Client()}
	err := runner.Apply(context.Background(), panel.UpgradeInstruction{Available: true, Version: "v2.0.0", URL: server.URL + "/agent", SHA256: strings.Repeat("0", 64)}, "v1.0.0")
	if err == nil || !strings.Contains(err.Error(), "sha256 mismatch") {
		t.Fatalf("SHA guard was not reached: %v", err)
	}
	body, _ := os.ReadFile(binaryPath)
	if string(body) != "old-binary" {
		t.Fatal("SHA rejection modified original")
	}
}

// Regression for the previous explicit 'do not rollback when self-restart is
// interrupted' test. Restart acceptance is no longer upgrade authority at all;
// without an independently pinned live supervisor no binary can be replaced.
func TestApplyUpgradeMissingSupervisorNeverUsesSelfRestartFallback(t *testing.T) {
	dir := t.TempDir()
	binaryPath := filepath.Join(dir, "incudal-agent")
	if err := os.WriteFile(binaryPath, []byte("old-binary"), 0755); err != nil {
		t.Fatal(err)
	}
	nextBinary := []byte("signed-new-binary")
	packageBytes := gzipBytes(t, nextBinary)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write(packageBytes) }))
	defer server.Close()
	public, private, _ := ed25519.GenerateKey(rand.Reader)
	restarted := false
	runner := Runner{BinaryPath: binaryPath, LockPath: filepath.Join(dir, "upgrade.lock"), AllowedBaseURL: server.URL, HTTPClient: server.Client(), TrustedPublicKey: public,
		SupervisorRegistrationPath: filepath.Join(dir, "missing-helper.json"), Restart: func(context.Context, string) error { restarted = true; return nil }}
	instruction := panel.UpgradeInstruction{Available: true, Version: "v2.0.0", URL: server.URL + "/agent.gz", SHA256: sha256Hex(packageBytes), Gzip: true, Architecture: runtime.GOARCH}
	instruction.Signature = base64.StdEncoding.EncodeToString(ed25519.Sign(private, []byte("payincus/agent-package/v1\n2.0.0\nlinux-"+runtime.GOARCH+"\n"+sha256HexBytes(nextBinary))))
	if err := runner.Apply(context.Background(), instruction, "v1.0.0"); err == nil || !strings.Contains(err.Error(), "supervisor") {
		t.Fatalf("missing trusted supervisor accepted: %v", err)
	}
	body, _ := os.ReadFile(binaryPath)
	if string(body) != "old-binary" || restarted {
		t.Fatal("unprotected self-restart fallback remained reachable")
	}
}

func TestApplyUpgradeRejectsDifferentOrigin(t *testing.T) {
	runner := Runner{AllowedBaseURL: "https://panel.example"}
	err := runner.Apply(context.Background(), panel.UpgradeInstruction{Available: true, Version: "v2.0.0", URL: "https://evil.example/agent.gz", SHA256: strings.Repeat("0", 64)}, "v1.0.0")
	if err == nil || !strings.Contains(err.Error(), "outside panel origin") {
		t.Fatalf("origin guard was not reached: %v", err)
	}
}

func gzipBytes(t *testing.T, payload []byte) []byte {
	t.Helper()
	var buffer bytes.Buffer
	writer := gzip.NewWriter(&buffer)
	if _, err := writer.Write(payload); err != nil {
		t.Fatal(err)
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	return buffer.Bytes()
}

func sha256Hex(payload []byte) string {
	sum := sha256.Sum256(payload)
	return hex.EncodeToString(sum[:])
}
