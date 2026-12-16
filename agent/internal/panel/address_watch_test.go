package panel

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"incudal-agent/internal/config"
	"incudal-agent/internal/protocol"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

const watchFixtureNode = "89052848-78fd-4e58-be9d-39d96aa072b8"
const watchFixtureVnic = "ocid1.vnic.oc1..aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"

func TestAddressMetadataAbsenceAndIdentity(t *testing.T) {
	physical := map[string]bool{"02:00:00:00:00:01": true}
	for _, addresses := range []string{`[]`, `["2603:c024:c004:dd00::1","fd42::1"]`, `["2603:c024:c004:dd00::1/128","fd42::1/128"]`} {
		raw := `[{"vnicId":"` + watchFixtureVnic + `","macAddr":"02:00:00:00:00:01","privateIp":"10.0.0.74","ipv6Addresses":` + addresses + `}]`
		result, err := parseAddressMetadata([]byte(raw), physical)
		if err != nil || len(result) != 1 || result[0].IPv6 == nil {
			t.Fatal("complete metadata distinguishes known empty IPv6 from failure")
		}
	}
	for _, raw := range []string{`[]`, `{}`,
		`[{"vnicId":"` + watchFixtureVnic + `","macAddr":"02:00:00:00:00:01","privateIp":"10.0.0.74","ipv6Addresses":null}]`,
		`[{"vnicId":"` + watchFixtureVnic + `","macAddr":"02:00:00:00:00:01","privateIp":"10.0.0.74","ipv6Addresses":["2603::1/64"]}]`,
		`[{"vnicId":"` + watchFixtureVnic + `","macAddr":"02:00:00:00:00:01","privateIp":"10.0.0.74","ipv6Addresses":["2603::1","2603::1/128"]}]`, `[{"vnicId":"` + watchFixtureVnic + `","macAddr":"02:00:00:00:00:01","privateIp":"10.0.0.74"}]`,
		`[{"vnicId":"` + watchFixtureVnic + `","macAddr":"02:00:00:00:00:02","privateIp":"10.0.0.74","ipv6Addresses":[]}]`,
		`[{"vnicId":"` + watchFixtureVnic + `","macAddr":"02:00:00:00:00:01","privateIp":"10.0.0.74","ipv6Addresses":["invalid"]}]`,
		`[{"vnicId":"` + watchFixtureVnic + `","macAddr":"02:00:00:00:00:01","privateIp":"10.0.0.74","ipv6Addresses":["2603::1","2603::1"]}]`, strings.Repeat("x", 262145)} {
		if _, err := parseAddressMetadata([]byte(raw), physical); err == nil {
			t.Fatal("partial, duplicate or unrelated metadata must stay unknown")
		}
	}
}
func watchSignedHandler(t *testing.T, secret string, respond func(http.ResponseWriter, *http.Request, []byte)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		hash := protocol.BodySHA256(body)
		signed := protocol.Signature(secret, protocol.SigningPayload(http.MethodPost, r.URL.Path, r.Header.Get("x-incudal-timestamp"), r.Header.Get("x-incudal-nonce"), hash))
		if r.Method != http.MethodPost || r.Header.Get("x-incudal-body-sha256") != hash || r.Header.Get("x-incudal-signature") != signed {
			t.Error("exact body and path HMAC required")
		}
		respond(w, r, body)
	}
}
func watchReply(w http.ResponseWriter, r *http.Request, secret string) {
	body := []byte(`{"ok":true}`)
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte("payincus/agent-response/v1\n" + r.Header.Get("x-incudal-nonce") + "\n"))
	mac.Write(body)
	w.Header().Set("x-incudal-response-signature", hex.EncodeToString(mac.Sum(nil)))
	w.Write(body)
}
func TestAddressWatchActualIPv4AndTls(t *testing.T) {
	secret := "local-watch-fixture"
	calls := 0
	server := httptest.NewTLSServer(watchSignedHandler(t, secret, func(w http.ResponseWriter, r *http.Request, body []byte) {
		calls++
		if r.URL.Path != publicAddressesPath {
			t.Error("observer path changed")
		}
		var parsed struct {
			Observation addressObservation `json:"publicAddressObservation"`
		}
		json.Unmarshal(body, &parsed)
		ip, _, _ := net.SplitHostPort(r.RemoteAddr)
		if net.ParseIP(ip).To4() == nil || parsed.Observation.IPv4ProbeFailed {
			t.Error("IPv4 must come from the real connection")
		}
		watchReply(w, r, secret)
	}))
	defer server.Close()
	client := New(config.Config{PanelURL: server.URL, AgentID: "agt_local_fixture_012345678901234", AgentSecret: secret, RequestTimeout: time.Second})
	client.httpClient = server.Client()
	observed, failed := client.postPublicAddresses(context.Background(), "tcp4", addressObservation{Version: 1, NodeID: watchFixtureNode, ReportedAt: time.Now().UTC().Format(time.RFC3339Nano)})
	if !observed || failed || calls != 1 {
		t.Fatal("trusted IPv4 observation failed")
	}
	untrusted := New(config.Config{PanelURL: server.URL, AgentID: client.agentID, AgentSecret: secret, RequestTimeout: time.Second})
	observed, failed = untrusted.postPublicAddresses(context.Background(), "tcp4", addressObservation{})
	if observed || failed {
		t.Fatal("TLS identity failure cannot allow a family retry")
	}
}
func TestAddressWatchRejectionsDoNotRetry(t *testing.T) {
	for _, status := range []int{301, 401, 429, 503, 200} {
		t.Run(http.StatusText(status), func(t *testing.T) {
			calls := 0
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls++
				w.Header().Set("Location", "http://127.0.0.1:1/other")
				w.WriteHeader(status)
				w.Write([]byte(`{"ok":true}`))
			}))
			defer server.Close()
			client := New(config.Config{PanelURL: server.URL, AgentID: "agt_local_fixture_012345678901234", AgentSecret: "local-only", RequestTimeout: time.Second})
			client.probePublicAddresses(context.Background(), addressObservation{Version: 1, NodeID: watchFixtureNode, ReportedAt: time.Now().UTC().Format(time.RFC3339Nano)})
			if calls != 1 {
				t.Fatal("HTTP rejection or unsigned 200 cannot cause another family request")
			}
		})
	}
}
func TestAddressWatchIPv6FallbackPreservesHeartbeat(t *testing.T) {
	listener, err := net.Listen("tcp6", "[::1]:0")
	if err != nil {
		t.Skip("no IPv6 loopback")
	}
	secret := "local-family-fixture"
	watched, heartbeats := 0, 0
	server := &http.Server{Handler: watchSignedHandler(t, secret, func(w http.ResponseWriter, r *http.Request, body []byte) {
		if r.URL.Path == publicAddressesPath {
			var parsed struct {
				Observation addressObservation `json:"publicAddressObservation"`
			}
			json.Unmarshal(body, &parsed)
			if !parsed.Observation.IPv4ProbeFailed {
				t.Error("IPv4 failure remains unconfirmed")
			}
			watched++
		} else if r.URL.Path == heartbeatPath {
			heartbeats++
		} else {
			t.Error("unexpected path")
		}
		watchReply(w, r, secret)
	})}
	go server.Serve(listener)
	defer server.Close()
	client := New(config.Config{PanelURL: "http://" + listener.Addr().String(), AgentID: "agt_local_fixture_012345678901234", AgentSecret: secret, RequestTimeout: time.Second})
	client.probePublicAddresses(context.Background(), addressObservation{Version: 1, NodeID: watchFixtureNode, ReportedAt: time.Now().UTC().Format(time.RFC3339Nano)})
	result, err := client.Heartbeat(context.Background(), map[string]any{"version": "fixture"})
	if err != nil || !result.Authenticated || watched != 1 || heartbeats != 1 {
		t.Fatal("observer must not affect ordinary heartbeat authority or transport")
	}
}
