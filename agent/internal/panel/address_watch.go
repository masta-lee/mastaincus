package panel

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"incudal-agent/internal/protocol"
)

const publicAddressesPath = "/api/agent/public-addresses"

var watchNodePattern = regexp.MustCompile(`^[a-f0-9]{8}-(?:[a-f0-9]{4}-){3}[a-f0-9]{12}$`)
var watchVnicPattern = regexp.MustCompile(`^ocid1\.vnic\.oc1\.[a-z0-9-]*\.[a-z0-9]{16,}$`)

type addressVnic struct {
	VnicID    string   `json:"vnicId"`
	MAC       string   `json:"mac"`
	PrivateIP string   `json:"privateIp"`
	IPv6      []string `json:"ipv6"`
}
type addressObservation struct {
	Version         int           `json:"version"`
	NodeID          string        `json:"nodeId"`
	ReportedAt      string        `json:"reportedAt"`
	IPv4ProbeFailed bool          `json:"ipv4ProbeFailed"`
	Vnics           []addressVnic `json:"vnics"`
}

// The observer has its own short budget and never delays ordinary heartbeats.
// IPv4 and IPv6 use the existing endpoint and original HMAC identity. It does
// not install routes, change interfaces, or access cloud-account credentials.
func (client *Client) WatchPublicAddresses(ctx context.Context) {
	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()
	for {
		cycle, cancel := context.WithTimeout(ctx, 10*time.Second)
		nodeID, err := readWatchNodeID("/etc/incudal-onboarding-id")
		if err == nil {
			vnics, _ := readAddressMetadata(cycle)
			client.probePublicAddresses(cycle, addressObservation{Version: 1, NodeID: nodeID, ReportedAt: time.Now().UTC().Format(time.RFC3339Nano), Vnics: vnics})
		}
		cancel()
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

func readWatchNodeID(path string) (string, error) {
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0022 != 0 || info.Size() > 64 {
		return "", errors.New("host identity unavailable")
	}
	file, err := os.Open(path)
	if err != nil {
		return "", errors.New("host identity unavailable")
	}
	defer file.Close()
	current, err := file.Stat()
	if err != nil || !os.SameFile(info, current) {
		return "", errors.New("host identity changed")
	}
	raw, err := io.ReadAll(io.LimitReader(file, 65))
	value := strings.TrimSpace(string(raw))
	if err != nil || len(raw) > 64 || !watchNodePattern.MatchString(value) {
		return "", errors.New("host identity unavailable")
	}
	return value, nil
}

func parseAddressMetadata(raw []byte, physical map[string]bool) ([]addressVnic, error) {
	var records []struct {
		VnicID    string          `json:"vnicId"`
		MAC       string          `json:"macAddr"`
		PrivateIP string          `json:"privateIp"`
		IPv6      json.RawMessage `json:"ipv6Addresses"`
	}
	if len(raw) > 262144 || json.Unmarshal(raw, &records) != nil || len(records) == 0 || len(records) > 256 {
		return nil, errors.New("metadata unavailable")
	}
	result := []addressVnic{}
	seen := map[string]bool{}
	count := 0
	for _, record := range records {
		mac := strings.ToLower(record.MAC)
		if !physical[mac] {
			continue
		}
		address := net.ParseIP(record.PrivateIP)
		if !watchVnicPattern.MatchString(record.VnicID) || address == nil || address.To4() == nil || seen[record.VnicID] || len(record.IPv6) == 0 {
			return nil, errors.New("metadata incomplete")
		}
		var ipv6 []string
		if json.Unmarshal(record.IPv6, &ipv6) != nil || ipv6 == nil || len(ipv6) > 256 {
			return nil, errors.New("metadata incomplete")
		}
		unique := map[string]bool{}
		for i, value := range ipv6 {
			parsed := net.ParseIP(value)
			if parsed == nil {
				address, prefix, err := net.ParseCIDR(value)
				if err != nil {
					return nil, errors.New("metadata incomplete")
				}
				ones, bits := prefix.Mask.Size()
				if ones != 128 || bits != 128 {
					return nil, errors.New("metadata incomplete")
				}
				parsed = address
			}
			if parsed == nil || parsed.To4() != nil || unique[parsed.String()] {
				return nil, errors.New("metadata incomplete")
			}
			ipv6[i] = parsed.String()
			unique[ipv6[i]] = true
		}
		count += len(ipv6)
		if count > 256 || len(result) >= 8 {
			return nil, errors.New("metadata incomplete")
		}
		seen[record.VnicID] = true
		result = append(result, addressVnic{VnicID: record.VnicID, MAC: mac, PrivateIP: address.String(), IPv6: ipv6})
	}
	if len(result) == 0 {
		return nil, errors.New("physical metadata unavailable")
	}
	return result, nil
}

func readAddressMetadata(ctx context.Context) ([]addressVnic, error) {
	interfaces, err := net.Interfaces()
	if err != nil {
		return nil, errors.New("physical metadata unavailable")
	}
	physical := map[string]bool{}
	for _, iface := range interfaces {
		if len(iface.HardwareAddr) == 6 {
			if _, err := os.Stat(filepath.Join("/sys/class/net", iface.Name, "device")); err == nil {
				physical[strings.ToLower(iface.HardwareAddr.String())] = true
			}
		}
	}
	budget, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	standard, ok := http.DefaultTransport.(*http.Transport)
	if !ok {
		return nil, errors.New("metadata transport unavailable")
	}
	transport := standard.Clone()
	transport.Proxy = nil
	transport.DisableKeepAlives = true
	defer transport.CloseIdleConnections()
	caller := &http.Client{Transport: transport, Timeout: 3 * time.Second, CheckRedirect: func(_ *http.Request, _ []*http.Request) error { return http.ErrUseLastResponse }}
	request, err := http.NewRequestWithContext(budget, http.MethodGet, "http://169.254.169.254/opc/v2/vnics/", nil)
	if err != nil {
		return nil, errors.New("metadata unavailable")
	}
	request.Header.Set("Authorization", "Bearer Oracle")
	response, err := caller.Do(request)
	if err != nil {
		return nil, errors.New("metadata unavailable")
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return nil, errors.New("metadata unavailable")
	}
	raw, err := io.ReadAll(io.LimitReader(response.Body, 262145))
	if err != nil {
		return nil, errors.New("metadata unavailable")
	}
	return parseAddressMetadata(raw, physical)
}

func (client *Client) addressHTTPClient(family string) (*http.Client, error) {
	original := client.httpClient.Transport
	if original == nil {
		original = http.DefaultTransport
	}
	standard, ok := original.(*http.Transport)
	if !ok {
		return nil, errors.New("address transport unavailable")
	}
	transport := standard.Clone()
	transport.Proxy = nil
	transport.DisableKeepAlives = true
	transport.DialContext = func(ctx context.Context, _ string, address string) (net.Conn, error) {
		return (&net.Dialer{Timeout: 3 * time.Second}).DialContext(ctx, family, address)
	}
	transport.TLSHandshakeTimeout = 3 * time.Second
	return &http.Client{Timeout: 3 * time.Second, Transport: transport, CheckRedirect: func(_ *http.Request, _ []*http.Request) error { return http.ErrUseLastResponse }}, nil
}

func (client *Client) probePublicAddresses(ctx context.Context, observation addressObservation) {
	// Only a transport failure permits the IPv6 attempt. A valid HTTP rejection,
	// rate limit or identity failure does not become a family/route workaround.
	_, networkFailure := client.postPublicAddresses(ctx, "tcp4", observation)
	if networkFailure && ctx.Err() == nil {
		observation.IPv4ProbeFailed = true
		client.postPublicAddresses(ctx, "tcp6", observation)
	}
}
func addressNetworkFailure(err error) bool {
	if err == nil || errors.Is(err, context.Canceled) {
		return false
	}
	var certificate *tls.CertificateVerificationError
	var unknown x509.UnknownAuthorityError
	var hostname x509.HostnameError
	var invalid x509.CertificateInvalidError
	if errors.As(err, &certificate) || errors.As(err, &unknown) || errors.As(err, &hostname) || errors.As(err, &invalid) {
		return false
	}
	var network net.Error
	return errors.As(err, &network) || errors.Is(err, context.DeadlineExceeded)
}
func (client *Client) postPublicAddresses(ctx context.Context, family string, observation addressObservation) (bool, bool) {
	caller, err := client.addressHTTPClient(family)
	if err != nil {
		return false, false
	}
	defer caller.CloseIdleConnections()
	budget, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	body, err := json.Marshal(map[string]any{"publicAddressObservation": observation})
	if err != nil || len(body) > 16384 {
		return false, false
	}
	nonce, err := protocol.NewNonce()
	if err != nil {
		return false, false
	}
	timestamp := protocol.NewTimestamp()
	hash := protocol.BodySHA256(body)
	request, err := http.NewRequestWithContext(budget, http.MethodPost, client.panelURL+publicAddressesPath, bytes.NewReader(body))
	if err != nil {
		return false, false
	}
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("x-incudal-agent-id", client.agentID)
	request.Header.Set("x-incudal-timestamp", timestamp)
	request.Header.Set("x-incudal-nonce", nonce)
	request.Header.Set("x-incudal-body-sha256", hash)
	request.Header.Set("x-incudal-signature", protocol.Signature(client.agentSecret, protocol.SigningPayload(http.MethodPost, publicAddressesPath, timestamp, nonce, hash)))
	response, err := caller.Do(request)
	if err != nil {
		return false, addressNetworkFailure(err)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return false, false
	}
	raw, err := io.ReadAll(io.LimitReader(response.Body, 4097))
	if err != nil || len(raw) > 4096 {
		return false, false
	}
	mac := hmac.New(sha256.New, []byte(client.agentSecret))
	mac.Write([]byte("payincus/agent-response/v1\n" + nonce + "\n"))
	mac.Write(raw)
	decoded, err := hex.DecodeString(response.Header.Get("x-incudal-response-signature"))
	if err != nil || !hmac.Equal(decoded, mac.Sum(nil)) {
		return false, false
	}
	var result struct {
		OK bool `json:"ok"`
	}
	return json.Unmarshal(raw, &result) == nil && result.OK, false
}
