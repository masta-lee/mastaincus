package config

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net"
	"strings"
	"testing"
	"time"
)

func preparedFallbackFixture(t *testing.T) (PreparedHeartbeatFallback, HeartbeatFallbackBinding) {
	t.Helper()
	now := time.Now()
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour), IPAddresses: []net.IP{net.ParseIP("10.253.24.1")}, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}, &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour)}, pub, key)
	if err != nil {
		t.Fatal(err)
	}
	hash := sha256.Sum256(der)
	node := "11111111-1111-4111-8111-111111111111"
	gateway := base64.StdEncoding.EncodeToString(pub)
	value := PreparedHeartbeatFallback{Version: 1, AgentID: "fixture-agent", NodeID: node, PlatformID: "22222222-2222-4222-8222-222222222222", GatewayPublicKey: gateway, URL: "https://10.253.24.1:9444", Certificate: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})), CertificateSHA256: hex.EncodeToString(hash[:]), IssuedAt: now.UnixMilli(), ExpiresAt: now.Add(time.Hour).UnixMilli()}
	return value, HeartbeatFallbackBinding{NodeID: node, GatewayPublicKey: gateway, AllowedIP: "10.253.24.1/32"}
}

func TestPreparedHeartbeatFallbackBindsExistingNodeGatewayCertificateAndBudget(t *testing.T) {
	value, binding := preparedFallbackFixture(t)
	if err := ValidatePreparedHeartbeatFallback(&value, binding, value.AgentID, time.Now()); err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string]func(*PreparedHeartbeatFallback){"old version": func(v *PreparedHeartbeatFallback) { v.Version = 2 }, "other agent": func(v *PreparedHeartbeatFallback) { v.AgentID = "foreign" }, "other node": func(v *PreparedHeartbeatFallback) { v.NodeID = v.PlatformID }, "gateway changed": func(v *PreparedHeartbeatFallback) {
		v.GatewayPublicKey = base64.StdEncoding.EncodeToString(make([]byte, 32))
	}, "pin changed": func(v *PreparedHeartbeatFallback) { v.CertificateSHA256 = strings.Repeat("0", 64) }, "HTTP": func(v *PreparedHeartbeatFallback) { v.URL = "http://10.253.24.1:9444" }, "other address": func(v *PreparedHeartbeatFallback) { v.URL = "https://10.253.24.2:9444" }, "public": func(v *PreparedHeartbeatFallback) { v.URL = "https://198.51.100.1:9444" }, "other port": func(v *PreparedHeartbeatFallback) { v.URL = "https://10.253.24.1:3001" }, "route proxy": func(v *PreparedHeartbeatFallback) { v.URL += "/api/agent/report" }, "credentials": func(v *PreparedHeartbeatFallback) { v.URL = "https://private-sentinel@10.253.24.1:9444" }, "expired": func(v *PreparedHeartbeatFallback) { v.ExpiresAt = time.Now().Add(-time.Second).UnixMilli() }, "extended lifetime": func(v *PreparedHeartbeatFallback) { v.ExpiresAt = v.IssuedAt + int64(25*time.Hour/time.Millisecond) }, "future issue": func(v *PreparedHeartbeatFallback) { v.IssuedAt = time.Now().Add(time.Hour).UnixMilli() }, "extra certificate": func(v *PreparedHeartbeatFallback) { v.Certificate += v.Certificate }} {
		t.Run(name, func(t *testing.T) {
			copy := value
			change(&copy)
			if ValidatePreparedHeartbeatFallback(&copy, binding, value.AgentID, time.Now()) == nil {
				t.Fatal("untrusted standby accepted")
			}
		})
	}
	changed := binding
	changed.AllowedIP = "10.253.24.2/32"
	if ValidatePreparedHeartbeatFallback(&value, changed, value.AgentID, time.Now()) == nil {
		t.Fatal("old management address reused")
	}
}

func TestPreparedHeartbeatFallbackStrictJSONAndNormalTLSValidation(t *testing.T) {
	value, binding := preparedFallbackFixture(t)
	data, _ := json.Marshal(value)
	parsed, err := ParsePreparedHeartbeatFallback(data)
	if err != nil || ValidatePreparedHeartbeatFallback(parsed, binding, value.AgentID, time.Now()) != nil {
		t.Fatal(err)
	}
	for _, raw := range []string{strings.Replace(string(data), `"version":1`, `"version":true`, 1), strings.Replace(string(data), `"version":1`, `"version":1,"version":1`, 1), strings.TrimSuffix(string(data), "}") + `,"extra":"private-sentinel"}`, string(data) + "{}"} {
		if _, err := ParsePreparedHeartbeatFallback([]byte(raw)); err == nil {
			t.Fatal("unknown or duplicate trust fields accepted")
		}
	}
	if _, err := HeartbeatFallbackCertificate(value.Certificate, value.CertificateSHA256, "10.253.24.2", time.Now()); err == nil {
		t.Fatal("SAN mismatch accepted")
	}
	if _, err := HeartbeatFallbackCertificate(value.Certificate, value.CertificateSHA256, "10.253.24.1", time.Now().Add(2*time.Hour)); err == nil {
		t.Fatal("expired TLS identity accepted")
	}
}
