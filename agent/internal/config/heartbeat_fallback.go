package config

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"net"
	"net/url"
	"regexp"
	"time"

	"incudal-agent/internal/controllerconfig"
)

const HeartbeatFallbackState = "/var/lib/incudal-agent/heartbeat-fallback-v1.json"

type PreparedHeartbeatFallback struct {
	Version           int    `json:"version"`
	AgentID           string `json:"agentId"`
	NodeID            string `json:"nodeId"`
	PlatformID        string `json:"platformId"`
	GatewayPublicKey  string `json:"gatewayPublicKey"`
	URL               string `json:"url"`
	Certificate       string `json:"certificate"`
	CertificateSHA256 string `json:"certificateSha256"`
	IssuedAt          int64  `json:"issuedAt"`
	ExpiresAt         int64  `json:"expiresAt"`
}
type HeartbeatFallbackBinding struct{ NodeID, GatewayPublicKey, AllowedIP string }

var heartbeatFallbackUUID = regexp.MustCompile(`^[a-f0-9]{8}-(?:[a-f0-9]{4}-){3}[a-f0-9]{12}$`)
var ErrHeartbeatFallbackTrust = errors.New("HEARTBEAT_FALLBACK_TRUST_UNCONFIRMED")

func ParsePreparedHeartbeatFallback(data []byte) (*PreparedHeartbeatFallback, error) {
	if controllerconfig.ValidateProtocolJSON(data, 16384) != nil {
		return nil, ErrHeartbeatFallbackTrust
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	var result PreparedHeartbeatFallback
	if decoder.Decode(&result) != nil {
		return nil, ErrHeartbeatFallbackTrust
	}
	if _, err := decoder.Token(); err != io.EOF {
		return nil, ErrHeartbeatFallbackTrust
	}
	return &result, nil
}

func HeartbeatFallbackCertificate(certificate, fingerprint, hostname string, now time.Time) (*x509.Certificate, error) {
	block, rest := pem.Decode([]byte(certificate))
	if block == nil || block.Type != "CERTIFICATE" || len(bytes.TrimSpace(rest)) != 0 || len(certificate) > 8192 {
		return nil, ErrHeartbeatFallbackTrust
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil || cert.VerifyHostname(hostname) != nil || now.Before(cert.NotBefore) || !now.Before(cert.NotAfter) {
		return nil, ErrHeartbeatFallbackTrust
	}
	digest := sha256.Sum256(cert.Raw)
	if hex.EncodeToString(digest[:]) != fingerprint {
		return nil, ErrHeartbeatFallbackTrust
	}
	return cert, nil
}

func ValidatePreparedHeartbeatFallback(value *PreparedHeartbeatFallback, binding HeartbeatFallbackBinding, agentID string, now time.Time) error {
	if value == nil || value.Version != 1 || value.AgentID != agentID || agentID == "" || !heartbeatFallbackUUID.MatchString(value.NodeID) ||
		value.NodeID != binding.NodeID || !heartbeatFallbackUUID.MatchString(value.PlatformID) || value.GatewayPublicKey != binding.GatewayPublicKey ||
		value.IssuedAt <= 0 || value.IssuedAt > now.UnixMilli()+5000 || value.ExpiresAt <= now.UnixMilli() || value.ExpiresAt-value.IssuedAt > int64(24*time.Hour/time.Millisecond) {
		return ErrHeartbeatFallbackTrust
	}
	key, err := base64.StdEncoding.Strict().DecodeString(value.GatewayPublicKey)
	if err != nil || len(key) != 32 || bytes.Equal(key, make([]byte, 32)) || base64.StdEncoding.EncodeToString(key) != value.GatewayPublicKey {
		return ErrHeartbeatFallbackTrust
	}
	u, err := url.Parse(value.URL)
	if err != nil || u.Scheme != "https" || u.User != nil || u.Port() != "9444" || u.Path != "" || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || u.RawPath != "" || u.Opaque != "" {
		return ErrHeartbeatFallbackTrust
	}
	ip := net.ParseIP(u.Hostname())
	if ip == nil || ip.To4() == nil || !ip.IsPrivate() || binding.AllowedIP != ip.String()+"/32" || value.URL != "https://"+ip.String()+":9444" {
		return ErrHeartbeatFallbackTrust
	}
	_, err = HeartbeatFallbackCertificate(value.Certificate, value.CertificateSHA256, u.Hostname(), now)
	return err
}

func ReadHeartbeatFallbackBinding() (HeartbeatFallbackBinding, error) {
	node, err := controllerconfig.ReadProtectedChannelFile("/etc/incudal-onboarding-id", 128)
	if err != nil {
		return HeartbeatFallbackBinding{}, ErrHeartbeatFallbackTrust
	}
	data, err := controllerconfig.ReadProtectedChannelFile("/etc/incudal-gateway-dns.json", 16384)
	if err != nil || controllerconfig.ValidateProtocolJSON(data, 16384) != nil {
		return HeartbeatFallbackBinding{}, ErrHeartbeatFallbackTrust
	}
	var enrollment struct {
		SchemaVersion int    `json:"schemaVersion"`
		NodeID        string `json:"nodeId"`
		PeerPublicKey string `json:"peerPublicKey"`
		AllowedIP     string `json:"allowedIp"`
	}
	if json.Unmarshal(data, &enrollment) != nil || enrollment.SchemaVersion != 1 || !heartbeatFallbackUUID.MatchString(enrollment.NodeID) || enrollment.NodeID != string(bytes.TrimSpace(node)) {
		return HeartbeatFallbackBinding{}, ErrHeartbeatFallbackTrust
	}
	return HeartbeatFallbackBinding{NodeID: enrollment.NodeID, GatewayPublicKey: enrollment.PeerPublicKey, AllowedIP: enrollment.AllowedIP}, nil
}

func LoadPreparedHeartbeatFallback(cfg Config) (Config, error) {
	data, err := controllerconfig.ReadProtectedChannelFile(HeartbeatFallbackState, 16384)
	if err != nil {
		return cfg, ErrHeartbeatFallbackTrust
	}
	value, err := ParsePreparedHeartbeatFallback(data)
	if err != nil {
		return cfg, err
	}
	binding, err := ReadHeartbeatFallbackBinding()
	if err != nil || ValidatePreparedHeartbeatFallback(value, binding, cfg.AgentID, time.Now()) != nil {
		return cfg, ErrHeartbeatFallbackTrust
	}
	cfg.HeartbeatFallbackURL, cfg.HeartbeatFallbackCertificateSHA256, cfg.HeartbeatFallbackCertificatePEM = value.URL, value.CertificateSHA256, value.Certificate
	cfg.PreparedHeartbeatFallback = value
	return cfg, nil
}
