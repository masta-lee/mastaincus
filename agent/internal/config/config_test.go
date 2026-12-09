package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestLoadClampsHeartbeatInterval(t *testing.T) {
	tests := []struct {
		name     string
		value    string
		expected int
	}{
		{name: "too low", value: "1", expected: MinHeartbeatIntervalSeconds},
		{name: "too high", value: "7200", expected: MaxHeartbeatIntervalSeconds},
		{name: "valid", value: "60", expected: 60},
		{name: "invalid", value: "invalid", expected: DefaultHeartbeatIntervalSeconds},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			configPath := writeTestConfig(t, tt.value)
			cfg, err := Load(configPath)
			if err != nil {
				t.Fatalf("load config: %v", err)
			}
			if cfg.HeartbeatIntervalSeconds != tt.expected {
				t.Fatalf("heartbeat seconds mismatch: got=%d want=%d", cfg.HeartbeatIntervalSeconds, tt.expected)
			}
			if cfg.HeartbeatInterval != time.Duration(tt.expected)*time.Second {
				t.Fatalf("heartbeat interval mismatch: got=%s want=%s", cfg.HeartbeatInterval, time.Duration(tt.expected)*time.Second)
			}
		})
	}
}

func writeTestConfig(t *testing.T, heartbeatInterval string) string {
	t.Helper()

	path := filepath.Join(t.TempDir(), "config.yaml")
	content := "panel_url: \"https://panel.example\"\n" +
		"agent_id: \"agt_test\"\n" +
		"agent_secret: \"ias_test\"\n" +
		"heartbeat_interval_seconds: " + heartbeatInterval + "\n"
	if err := os.WriteFile(path, []byte(content), 0600); err != nil {
		t.Fatalf("write config: %v", err)
	}
	return path
}

func clearTestConfigEnv(t *testing.T) {
	t.Helper()
	for _, name := range []string{
		"INCUDAL_PANEL_URL", "INCUDAL_AGENT_ID", "INCUDAL_AGENT_SECRET",
		"INCUDAL_HEARTBEAT_INTERVAL_SECONDS", "INCUDAL_REQUEST_TIMEOUT_SECONDS",
		"INCUDAL_HEARTBEAT_FALLBACK_URL", "INCUDAL_HEARTBEAT_FALLBACK_CERTIFICATE_SHA256",
	} {
		t.Setenv(name, "")
	}
}

func TestLoadHeartbeatFallbackDefaultsAndFixedTrustKeys(t *testing.T) {
	clearTestConfigEnv(t)
	path := writeTestConfig(t, "60")
	cfg, err := Load(path)
	if err != nil || cfg.HeartbeatFallbackURL != "" || cfg.HeartbeatFallbackCertificateSHA256 != "" || cfg.RequestTimeout != 10*time.Second {
		t.Fatal("missing fallback configuration changed the original defaults", err)
	}
	content, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	// Unrecognized proxy keys cannot opt a host into a backup path.
	content = append(content, []byte("proxy_url: https://untrusted.invalid\nheartbeat_url: https://untrusted.invalid\n")...)
	if err := os.WriteFile(path, content, 0600); err != nil {
		t.Fatal(err)
	}
	cfg, err = Load(path)
	if err != nil || cfg.HeartbeatFallbackURL != "" {
		t.Fatal("unrecognized proxy configuration was accepted", err)
	}
	pin := strings.Repeat("ab", 32)
	content = append(content, []byte("heartbeat_fallback_url: https://127.0.0.1:8443/\nheartbeat_fallback_certificate_sha256: "+pin+"\n")...)
	if err := os.WriteFile(path, content, 0600); err != nil {
		t.Fatal(err)
	}
	cfg, err = Load(path)
	if err != nil || cfg.HeartbeatFallbackURL != "https://127.0.0.1:8443/" || cfg.HeartbeatFallbackCertificateSHA256 != pin {
		t.Fatal("fixed fallback configuration keys were not loaded", err)
	}
	t.Setenv("INCUDAL_HEARTBEAT_FALLBACK_URL", "https://[::1]:9443")
	t.Setenv("INCUDAL_HEARTBEAT_FALLBACK_CERTIFICATE_SHA256", strings.Repeat("CD", 32))
	cfg, err = Load(path)
	if err != nil || cfg.HeartbeatFallbackURL != "https://[::1]:9443" || cfg.HeartbeatFallbackCertificateSHA256 != strings.Repeat("cd", 32) {
		t.Fatal("fixed trusted environment overlay was not applied", err)
	}
}

func TestHeartbeatFallbackTrustPairValidation(t *testing.T) {
	pin := strings.Repeat("ab", 32)
	for _, tc := range []struct {
		name, endpoint, pin string
		valid               bool
	}{
		{"disabled", "", "", true},
		{"HTTPS origin", "https://fallback.example", pin, true},
		{"origin slash", "https://127.0.0.1:8443/", pin, true},
		{"IPv6 origin", "https://[::1]:443", pin, true},
		{"uppercase pin", "https://fallback.example", strings.ToUpper(pin), true},
		{"missing URL", "", pin, false},
		{"missing pin", "https://fallback.example", "", false},
		{"HTTP rejected", "http://127.0.0.1:8443", pin, false},
		{"userinfo rejected", "https://fixture-user:fixture-password@fallback.example", pin, false},
		{"query rejected", "https://fallback.example?token=fixture-token", pin, false},
		{"empty query rejected", "https://fallback.example?", pin, false},
		{"fragment rejected", "https://fallback.example#fixture-fragment", pin, false},
		{"empty fragment rejected", "https://fallback.example#", pin, false},
		{"non-origin path rejected", "https://fallback.example/api/agent/heartbeat", pin, false},
		{"encoded path rejected", "https://fallback.example/%2F", pin, false},
		{"opaque URL rejected", "https:fallback.example", pin, false},
		{"empty host rejected", "https:///", pin, false},
		{"bad URL rejected", "https://bad host.example", pin, false},
		{"zero port rejected", "https://fallback.example:0", pin, false},
		{"large port rejected", "https://fallback.example:65536", pin, false},
		{"empty port rejected", "https://fallback.example:", pin, false},
		{"non-numeric port rejected", "https://fallback.example:wrong", pin, false},
		{"leading space rejected", " https://fallback.example", pin, false},
		{"trailing space rejected", "https://fallback.example ", pin, false},
		{"short pin rejected", "https://fallback.example", pin[:63], false},
		{"long pin rejected", "https://fallback.example", pin + "a", false},
		{"non-hex pin rejected", "https://fallback.example", strings.Repeat("g", 64), false},
		{"pin whitespace rejected", "https://fallback.example", pin + " ", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := Config{
				PanelURL: "https://panel.example", AgentID: "fixture-agent", AgentSecret: "fixture-secret",
				HeartbeatInterval: time.Minute, RequestTimeout: 10 * time.Second,
				HeartbeatFallbackURL: tc.endpoint, HeartbeatFallbackCertificateSHA256: tc.pin,
			}
			err := cfg.Validate()
			if (err == nil) != tc.valid {
				t.Fatal("fallback validation contract changed", err)
			}
			if err != nil {
				for _, marker := range []string{"fixture-user", "fixture-password", "fixture-token", "fixture-fragment", "fixture-secret", tc.endpoint, tc.pin} {
					if marker != "" && strings.Contains(err.Error(), marker) {
						t.Fatal("configuration error exposed a supplied trust value")
					}
				}
			}
		})
	}
}

func TestLoadHeartbeatFallbackRejectsIncompleteTrustAndSanitizesErrors(t *testing.T) {
	clearTestConfigEnv(t)
	path := writeTestConfig(t, "60")
	t.Setenv("INCUDAL_HEARTBEAT_FALLBACK_URL", "https://fallback.example")
	if _, err := Load(path); err == nil {
		t.Fatal("URL without certificate pin accepted")
	}
	t.Setenv("INCUDAL_HEARTBEAT_FALLBACK_CERTIFICATE_SHA256", strings.Repeat("ab", 32))
	t.Setenv("INCUDAL_HEARTBEAT_FALLBACK_URL", "https://fixture-user:fixture-password@fallback.example?token=fixture-token")
	if _, err := Load(path); err == nil || strings.Contains(err.Error(), "fixture-") {
		t.Fatal("invalid fallback accepted or secret included in its error")
	}
	t.Setenv("INCUDAL_PANEL_URL", "https://fixture-user:fixture-password@bad host.example?token=fixture-token")
	if _, err := Load(path); err == nil || strings.Contains(err.Error(), "fixture-") {
		t.Fatal("invalid primary URL accepted or secret included in its error")
	}
}
