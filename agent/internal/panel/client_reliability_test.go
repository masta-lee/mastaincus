package panel

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httptrace"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"incudal-agent/internal/config"
	"incudal-agent/internal/protocol"
)

const heartbeatTestCredential = "isolated-heartbeat-loopback-credential"

// All certificates are ephemeral and all sockets are loopback. No system CA,
// DNS, proxy, routing, enrollment or production configuration is changed.
type heartbeatTLSFixture struct {
	server     *httptest.Server
	roots      *x509.CertPool
	clientCert tls.Certificate
	pin        string
}

func newHeartbeatTLSFixture(t *testing.T, handler http.Handler) *heartbeatTLSFixture {
	t.Helper()
	return newHeartbeatTLSFixtureWithDelay(t, handler, 0)
}

func newHeartbeatTLSFixtureWithDelay(t *testing.T, handler http.Handler, handshakeDelay time.Duration) *heartbeatTLSFixture {
	t.Helper()
	now := time.Now()
	caPublic, caPrivate, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	caTemplate := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "loopback heartbeat test CA"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour), IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTemplate, caTemplate, caPublic, caPrivate)
	if err != nil {
		t.Fatal(err)
	}
	ca, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}
	issue := func(serial int64, usage x509.ExtKeyUsage) tls.Certificate {
		public, private, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		template := &x509.Certificate{
			SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: "loopback heartbeat fixture"},
			NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
			KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{usage},
		}
		if usage == x509.ExtKeyUsageServerAuth {
			template.DNSNames = []string{"localhost"}
			template.IPAddresses = []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("::1")}
		}
		der, err := x509.CreateCertificate(rand.Reader, template, ca, public, caPrivate)
		if err != nil {
			t.Fatal(err)
		}
		leaf, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatal(err)
		}
		return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: private, Leaf: leaf}
	}
	serverCert, clientCert := issue(2, x509.ExtKeyUsageServerAuth), issue(3, x509.ExtKeyUsageClientAuth)
	roots := x509.NewCertPool()
	roots.AddCert(ca)
	server := httptest.NewUnstartedServer(handler)
	server.Config.ErrorLog = log.New(io.Discard, "", 0)
	server.TLS = &tls.Config{
		Certificates: []tls.Certificate{serverCert}, ClientAuth: tls.RequireAndVerifyClientCert,
		ClientCAs: roots, MinVersion: tls.VersionTLS12,
	}
	if handshakeDelay > 0 {
		server.TLS.GetConfigForClient = func(*tls.ClientHelloInfo) (*tls.Config, error) {
			time.Sleep(handshakeDelay)
			return nil, nil
		}
	}
	server.StartTLS()
	t.Cleanup(server.Close)
	sum := sha256.Sum256(serverCert.Certificate[0])
	return &heartbeatTLSFixture{server: server, roots: roots, clientCert: clientCert, pin: hex.EncodeToString(sum[:])}
}

func newHeartbeatTestClient(primary string, fallback *heartbeatTLSFixture) *Client {
	cfg := config.Config{PanelURL: primary, AgentID: "loopback-agent", AgentSecret: heartbeatTestCredential, RequestTimeout: 2 * time.Second}
	if fallback != nil {
		cfg.HeartbeatFallbackURL = fallback.server.URL
		cfg.HeartbeatFallbackCertificateSHA256 = fallback.pin
	}
	client := New(cfg)
	if fallback != nil && client.fallbackHTTPClient != nil {
		trustHeartbeatFallback(client, fallback)
	}
	return client
}

func trustHeartbeatPrimary(client *Client, fixture *heartbeatTLSFixture) *http.Transport {
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.Proxy = nil
	transport.TLSClientConfig = &tls.Config{
		RootCAs: fixture.roots, Certificates: []tls.Certificate{fixture.clientCert}, MinVersion: tls.VersionTLS12,
	}
	client.httpClient.Transport = transport
	return transport
}

func trustHeartbeatFallback(client *Client, fixture *heartbeatTLSFixture) *http.Transport {
	transport := client.fallbackHTTPClient.Transport.(*http.Transport)
	transport.Proxy = nil
	transport.TLSClientConfig.RootCAs = fixture.roots
	transport.TLSClientConfig.Certificates = []tls.Certificate{fixture.clientCert}
	return transport
}

func dialHeartbeatLoopback(address string) func(context.Context, string, string) (net.Conn, error) {
	return func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "tcp", address)
	}
}

type heartbeatWireObserver struct {
	mu     sync.Mutex
	nonces []string
	hashes []string
	times  []time.Time
}

func (observer *heartbeatWireObserver) accept(t *testing.T, r *http.Request) {
	t.Helper()
	body, err := io.ReadAll(r.Body)
	if err != nil {
		t.Error("unable to read loopback request")
		return
	}
	nonce, hash := r.Header.Get("x-incudal-nonce"), protocol.BodySHA256(body)
	expected := protocol.Signature(heartbeatTestCredential, protocol.SigningPayload(http.MethodPost, heartbeatPath, r.Header.Get("x-incudal-timestamp"), nonce, hash))
	if r.Method != http.MethodPost || r.URL.Path != heartbeatPath || r.URL.RawQuery != "" ||
		r.Header.Get("x-incudal-agent-id") != "loopback-agent" || nonce == "" ||
		r.Header.Get("x-incudal-body-sha256") != hash || r.Header.Get("x-incudal-signature") != expected {
		t.Error("canonical signed heartbeat contract changed")
	}
	observer.mu.Lock()
	defer observer.mu.Unlock()
	for _, previous := range observer.nonces {
		if nonce == previous {
			t.Error("nonce reused across attempts or channels")
		}
	}
	observer.nonces = append(observer.nonces, nonce)
	observer.hashes = append(observer.hashes, hash)
	observer.times = append(observer.times, time.Now())
}

func (observer *heartbeatWireObserver) count() int {
	observer.mu.Lock()
	defer observer.mu.Unlock()
	return len(observer.nonces)
}

func writeHeartbeatOK(w http.ResponseWriter, r *http.Request) {
	const body = `{"ok":true,"poolHostBbr":true}`
	signTestResponse(w, r, heartbeatTestCredential, body)
	_, _ = io.WriteString(w, body)
}

func assertHeartbeatSafeDiagnostics(t *testing.T, result HeartbeatResult, err error, markers ...string) {
	t.Helper()
	encoded, marshalErr := json.Marshal(result)
	if marshalErr != nil {
		t.Fatal(marshalErr)
	}
	diagnosticJSON, marshalErr := json.Marshal(result.Diagnostics)
	if marshalErr != nil {
		t.Fatal(marshalErr)
	}
	text := string(encoded) + string(diagnosticJSON) + fmt.Sprintf("%v %+v %#v", result, result, result)
	if err != nil {
		text += fmt.Sprintf("%v %+v %#v", err, err, err)
	}
	markers = append(markers, heartbeatTestCredential, "x-incudal-nonce", "x-incudal-signature", "x-incudal-agent-id", `"Body"`, `"body"`, `"url"`, `"signature"`, `"nonce"`)
	for _, marker := range markers {
		if marker != "" && strings.Contains(text, marker) {
			t.Fatal("structured heartbeat diagnostics exposed non-allowlisted data")
		}
	}
	if result.Diagnostics.StartedAt.Location() != time.UTC || result.Diagnostics.Attempts != len(result.Diagnostics.AttemptDetails) || result.Diagnostics.Attempts > heartbeatMaxAttempts {
		t.Fatal("invalid diagnostic timestamp or attempt count")
	}
	for i, attempt := range result.Diagnostics.AttemptDetails {
		if attempt.Attempt != i+1 || attempt.StartedAt.Location() != time.UTC || attempt.Timings.TotalMs < 0 ||
			attempt.Timings.DNSMs < 0 || attempt.Timings.TCPMs < 0 || attempt.Timings.TLSMs < 0 ||
			attempt.Timings.FirstByteMs < 0 || attempt.Timings.ReadMs < 0 {
			t.Fatal("invalid attempt trace")
		}
	}
}

func TestHeartbeatDiagnosticsPrimaryMTLSAndInternalBody(t *testing.T) {
	var primaryCalls, fallbackCalls atomic.Int32
	fallback := newHeartbeatTLSFixture(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fallbackCalls.Add(1)
		writeHeartbeatOK(w, r)
	}))
	observer := &heartbeatWireObserver{}
	const body = `{"ok":true,"poolHostBbr":true,"responseMarker":"private-body-fixture","upgrade":{"available":false,"url":"https://fixture.invalid/?token=private-url-fixture","signature":"private-signature-fixture"}}`
	primary := newHeartbeatTLSFixture(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		primaryCalls.Add(1)
		observer.accept(t, r)
		if r.TLS == nil || len(r.TLS.VerifiedChains) == 0 {
			t.Error("loopback fixture did not enforce mutual TLS")
		}
		signTestResponse(w, r, heartbeatTestCredential, body)
		_, _ = io.WriteString(w, body)
	}))
	client := newHeartbeatTestClient(primary.server.URL, fallback)
	if client.httpClient.Transport != nil || http.DefaultTransport == client.fallbackHTTPClient.Transport ||
		client.fallbackHTTPClient.Transport.(*http.Transport).TLSClientConfig.InsecureSkipVerify ||
		client.fallbackHTTPClient.Transport.(*http.Transport).TLSClientConfig.VerifyConnection == nil {
		t.Fatal("fallback changed the primary/default transport or disabled normal TLS")
	}
	trustHeartbeatPrimary(client, primary)
	result, err := client.Heartbeat(context.Background(), map[string]any{"proxy_url": "https://untrusted.invalid", "heartbeatFallbackURL": "https://untrusted.invalid"})
	if err != nil || !result.OK || !result.Authenticated || result.StatusCode != 200 || result.PoolHostBBR == nil || result.Upgrade == nil ||
		result.Diagnostics.Attempts != 1 || result.Diagnostics.Channel != HeartbeatChannelPrimary || result.Diagnostics.FailureStage != "" ||
		primaryCalls.Load() != 1 || fallbackCalls.Load() != 0 {
		t.Fatal("normal authenticated primary heartbeat changed", err)
	}
	var parsed map[string]any
	if json.Unmarshal([]byte(result.Body), &parsed) != nil || parsed["ok"] != true || parsed["latencyMs"] == nil || parsed["responseMarker"] != "private-body-fixture" {
		t.Fatal("internal Body/latency parsing compatibility changed")
	}
	observer.mu.Lock()
	nonce := observer.nonces[0]
	observer.mu.Unlock()
	assertHeartbeatSafeDiagnostics(t, result, err, primary.server.URL, fallback.server.URL, "private-body-fixture", "private-url-fixture", "private-signature-fixture", nonce)
}

func TestHeartbeatFallbackOnlyAfterTrafficFailure(t *testing.T) {
	for _, scenario := range []string{"reset", "refused", "502", "503", "504", "408", "temporary DNS", "unreachable"} {
		t.Run(scenario, func(t *testing.T) {
			observer := &heartbeatWireObserver{}
			var fallbackCalls atomic.Int32
			fallback := newHeartbeatTLSFixture(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				fallbackCalls.Add(1)
				observer.accept(t, r)
				writeHeartbeatOK(w, r)
			}))
			primary := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				observer.accept(t, r)
				if scenario == "reset" {
					conn, _, err := w.(http.Hijacker).Hijack()
					if err == nil {
						_ = conn.Close()
					}
					return
				}
				statuses := map[string]int{"502": 502, "503": 503, "504": 504, "408": 408}
				w.WriteHeader(statuses[scenario])
			}))
			t.Cleanup(primary.Close)
			client := newHeartbeatTestClient(primary.URL, fallback)
			if scenario == "refused" {
				primary.Close()
			} else if scenario == "temporary DNS" || scenario == "unreachable" {
				transport := http.DefaultTransport.(*http.Transport).Clone()
				transport.Proxy = nil
				transport.DialContext = func(ctx context.Context, _, _ string) (net.Conn, error) {
					if scenario == "temporary DNS" {
						failure := &net.DNSError{Err: "private-dns-fixture", IsTemporary: true}
						trace := httptrace.ContextClientTrace(ctx)
						trace.DNSStart(httptrace.DNSStartInfo{Host: "private-dns-fixture"})
						trace.DNSDone(httptrace.DNSDoneInfo{Err: failure})
						return nil, failure
					}
					return nil, &net.OpError{Op: "dial", Net: "tcp", Err: syscall.ENETUNREACH}
				}
				client.httpClient.Transport = transport
			}
			result, err := client.Heartbeat(context.Background(), map[string]any{"observed": "same signed bytes"})
			if err != nil || !result.Authenticated || fallbackCalls.Load() != 1 || result.Diagnostics.Attempts != 2 ||
				result.Diagnostics.Channel != HeartbeatChannelFallback || result.Diagnostics.AttemptDetails[0].Channel != HeartbeatChannelPrimary {
				t.Fatal("trusted fallback failed to recover traffic failure", err)
			}
			observer.mu.Lock()
			for _, hash := range observer.hashes {
				if hash != observer.hashes[0] {
					t.Error("retry changed canonical report bytes")
				}
			}
			observer.mu.Unlock()
			assertHeartbeatSafeDiagnostics(t, result, err, primary.URL, fallback.server.URL, "private-dns-fixture")
		})
	}
}

func TestHeartbeatAuthenticationFailuresNeverChangeChannel(t *testing.T) {
	for _, scenario := range []string{"untrusted TLS", "wrong TLS name", "401", "403", "missing MAC", "wrong MAC", "tampered MAC", "redirect", "400", "500"} {
		t.Run(scenario, func(t *testing.T) {
			var primaryCalls, fallbackCalls atomic.Int32
			fallback := newHeartbeatTLSFixture(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				fallbackCalls.Add(1)
				writeHeartbeatOK(w, r)
			}))
			primary := newHeartbeatTLSFixture(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				primaryCalls.Add(1)
				const body = `{"ok":true,"poolHostBbr":true,"upgrade":{"available":true}}`
				switch scenario {
				case "401":
					w.WriteHeader(401)
				case "403":
					w.WriteHeader(403)
				case "400":
					w.WriteHeader(400)
				case "500":
					w.WriteHeader(500)
				case "redirect":
					w.Header().Set("Location", fallback.server.URL+heartbeatPath)
					w.WriteHeader(307)
				case "missing MAC":
					_, _ = io.WriteString(w, body)
				case "wrong MAC":
					w.Header().Set("x-incudal-response-signature", strings.Repeat("00", 32))
					_, _ = io.WriteString(w, body)
				case "tampered MAC":
					signTestResponse(w, r, heartbeatTestCredential, body)
					_, _ = io.WriteString(w, body+" ")
				default:
					t.Error("TLS identity failure reached the application")
				}
			}))
			client := newHeartbeatTestClient(primary.server.URL, fallback)
			if scenario != "untrusted TLS" {
				transport := trustHeartbeatPrimary(client, primary)
				if scenario == "wrong TLS name" {
					client.panelURL = "https://wrong-identity.invalid"
					transport.DialContext = dialHeartbeatLoopback(primary.server.Listener.Addr().String())
				}
			}
			result, err := client.Heartbeat(context.Background(), map[string]any{})
			badMAC := strings.Contains(scenario, "MAC")
			if (err == nil) != badMAC || result.Authenticated || result.Upgrade != nil || result.PoolHostBBR != nil ||
				result.Diagnostics.Attempts != 1 || result.Diagnostics.Channel != HeartbeatChannelPrimary || fallbackCalls.Load() != 0 || primaryCalls.Load() > 1 {
				t.Fatal("authentication/rejection retried, changed route or gained authority", err)
			}
			if badMAC && result.Diagnostics.FailureStage != HeartbeatStageResponseMAC {
				t.Fatal("legacy nil-error MAC failure was not diagnosed")
			}
			if strings.Contains(scenario, "TLS") && (result.Diagnostics.FailureStage != HeartbeatStageTLS || result.Diagnostics.FailureCode != HeartbeatCodeTLSVerification) {
				t.Fatal("TLS identity failure was not diagnosed")
			}
			assertHeartbeatSafeDiagnostics(t, result, err, primary.server.URL, fallback.server.URL, "wrong-identity.invalid")
		})
	}
}

func TestHeartbeatFallbackCertificatePinAddsToNormalTLSVerification(t *testing.T) {
	for _, scenario := range []string{"wrong pin", "untrusted chain", "wrong name"} {
		t.Run(scenario, func(t *testing.T) {
			var primaryCalls, fallbackCalls atomic.Int32
			fallback := newHeartbeatTLSFixture(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				fallbackCalls.Add(1)
				writeHeartbeatOK(w, r)
			}))
			primary := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				primaryCalls.Add(1)
				w.WriteHeader(503)
			}))
			t.Cleanup(primary.Close)
			cfg := config.Config{PanelURL: primary.URL, AgentID: "loopback-agent", AgentSecret: heartbeatTestCredential, RequestTimeout: time.Second,
				HeartbeatFallbackURL: fallback.server.URL, HeartbeatFallbackCertificateSHA256: fallback.pin}
			if scenario == "wrong pin" {
				cfg.HeartbeatFallbackCertificateSHA256 = strings.Repeat("00", 32)
			} else if scenario == "wrong name" {
				cfg.HeartbeatFallbackURL = "https://wrong-identity.invalid"
			}
			client := New(cfg)
			if scenario != "untrusted chain" {
				transport := trustHeartbeatFallback(client, fallback)
				if scenario == "wrong name" {
					transport.DialContext = dialHeartbeatLoopback(fallback.server.Listener.Addr().String())
				}
			}
			result, err := client.Heartbeat(context.Background(), map[string]any{})
			if err == nil || result.Authenticated || result.Diagnostics.Attempts != 2 || result.Diagnostics.Channel != HeartbeatChannelFallback ||
				result.Diagnostics.FailureStage != HeartbeatStageTLS || primaryCalls.Load() != 1 || fallbackCalls.Load() != 0 {
				t.Fatal("fallback bypassed certificate identity or retried after failure", err)
			}
			if scenario == "wrong pin" && result.Diagnostics.FailureCode != HeartbeatCodeCertificatePin ||
				scenario != "wrong pin" && result.Diagnostics.FailureCode != HeartbeatCodeTLSVerification {
				t.Fatal("certificate failure classification changed")
			}
			assertHeartbeatSafeDiagnostics(t, result, err, primary.URL, fallback.server.URL, cfg.HeartbeatFallbackCertificateSHA256, "wrong-identity.invalid")
		})
	}
}

func TestHeartbeat429OutsideBudgetReturnsSchedulingInformation(t *testing.T) {
	for _, value := range []string{"60", time.Now().Add(time.Minute).UTC().Format(http.TimeFormat), "99999999999999999999999999999999"} {
		t.Run(value[:2], func(t *testing.T) {
			var primaryCalls, fallbackCalls atomic.Int32
			fallback := newHeartbeatTLSFixture(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				fallbackCalls.Add(1)
				writeHeartbeatOK(w, r)
			}))
			primary := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				primaryCalls.Add(1)
				w.Header().Set("Retry-After", value)
				w.WriteHeader(429)
				w.(http.Flusher).Flush()
				// A slow/secret error body must not postpone a long 429 stop.
				select {
				case <-r.Context().Done():
				case <-time.After(2 * time.Second):
				}
			}))
			t.Cleanup(primary.Close)
			client := newHeartbeatTestClient(primary.URL, fallback)
			started := time.Now()
			result, err := client.Heartbeat(context.Background(), map[string]any{})
			if err == nil || result.StatusCode != 429 || result.Diagnostics.FailureCode != HeartbeatCodeRateLimited ||
				result.Diagnostics.Attempts != 1 || primaryCalls.Load() != 1 || fallbackCalls.Load() != 0 || time.Since(started) > time.Second ||
				result.RetryAfter < 30*time.Second || !result.RetryAt.After(started.Add(30*time.Second)) || result.RetryAt.Location() != time.UTC ||
				result.Diagnostics.RetryAt != result.RetryAt || result.Diagnostics.RetryAfterMs != result.RetryAfter.Milliseconds() || result.Body != "" {
				t.Fatal("429 exceeded budget, lost retry information or bypassed rate limit", err)
			}
			assertHeartbeatSafeDiagnostics(t, result, err, primary.URL, fallback.server.URL)
		})
	}
}

func TestHeartbeat429WithinBudgetNeverSwitchesRoute(t *testing.T) {
	for _, retryAfter := range []string{"1", "invalid", "-1"} {
		t.Run(retryAfter, func(t *testing.T) {
			var primaryCalls, fallbackCalls atomic.Int32
			observer := &heartbeatWireObserver{}
			fallback := newHeartbeatTLSFixture(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				fallbackCalls.Add(1)
				writeHeartbeatOK(w, r)
			}))
			primary := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				observer.accept(t, r)
				if primaryCalls.Add(1) == 1 {
					w.Header().Set("Retry-After", retryAfter)
					w.WriteHeader(429)
					return
				}
				writeHeartbeatOK(w, r)
			}))
			t.Cleanup(primary.Close)
			result, err := newHeartbeatTestClient(primary.URL, fallback).Heartbeat(context.Background(), map[string]any{})
			if err != nil || !result.Authenticated || primaryCalls.Load() != 2 || fallbackCalls.Load() != 0 ||
				result.Diagnostics.Attempts != 2 || result.Diagnostics.Channel != HeartbeatChannelPrimary || !result.RetryAt.IsZero() || result.RetryAfter != 0 {
				t.Fatal("429 retry bypassed same-route policy or retained stale rate limit", err)
			}
			observer.mu.Lock()
			if observer.times[1].Sub(observer.times[0]) < time.Second {
				t.Error("429 retry sent before legal wait/backoff")
			}
			observer.mu.Unlock()
			assertHeartbeatSafeDiagnostics(t, result, err, primary.URL, fallback.server.URL)
		})
	}
}

func TestHeartbeatSharedThreeAttemptBudget(t *testing.T) {
	var primaryCalls, fallbackCalls atomic.Int32
	observer := &heartbeatWireObserver{}
	fallback := newHeartbeatTLSFixture(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fallbackCalls.Add(1)
		observer.accept(t, r)
		w.WriteHeader(503)
	}))
	primary := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		primaryCalls.Add(1)
		observer.accept(t, r)
		w.WriteHeader(502)
	}))
	defer primary.Close()
	started := time.Now()
	result, err := newHeartbeatTestClient(primary.URL, fallback).Heartbeat(context.Background(), map[string]any{"version": "loopback"})
	if err == nil || result.Diagnostics.Attempts != 3 || primaryCalls.Load() != 1 || fallbackCalls.Load() != 2 ||
		observer.count() != 3 || time.Since(started) > 5*time.Second || result.Diagnostics.AttemptDetails[2].Channel != HeartbeatChannelFallback ||
		heartbeatMaxAttempts != 3 || heartbeatAttemptTimeout != 5*time.Second || heartbeatTotalTimeout != 20*time.Second {
		t.Fatal("primary/fallback did not share the original bounded retry policy", err)
	}
	assertHeartbeatSafeDiagnostics(t, result, err, primary.URL, fallback.server.URL)
}

func TestHeartbeatCancellationAndSharedDeadline(t *testing.T) {
	for _, scenario := range []string{"pre-canceled", "cancel after response", "deadline before headers", "deadline on fallback", "deadline waiting 429"} {
		t.Run(scenario, func(t *testing.T) {
			var primaryCalls, fallbackCalls atomic.Int32
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			fallback := newHeartbeatTLSFixture(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				fallbackCalls.Add(1)
				select {
				case <-r.Context().Done():
				case <-time.After(2 * time.Second):
				}
			}))
			primary := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				primaryCalls.Add(1)
				switch scenario {
				case "cancel after response":
					w.WriteHeader(502)
					cancel()
				case "deadline on fallback":
					w.WriteHeader(502)
				case "deadline waiting 429":
					w.Header().Set("Retry-After", "1")
					w.WriteHeader(429)
				default:
					select {
					case <-r.Context().Done():
					case <-time.After(2 * time.Second):
					}
				}
			}))
			t.Cleanup(primary.Close)
			expectedAttempts := 1
			if scenario == "pre-canceled" {
				cancel()
				expectedAttempts = 0
			} else if scenario != "cancel after response" {
				timeout := 150 * time.Millisecond
				if scenario == "deadline on fallback" {
					timeout = 1250 * time.Millisecond
					expectedAttempts = 2
				}
				var stop context.CancelFunc
				ctx, stop = context.WithTimeout(ctx, timeout)
				defer stop()
			}
			started := time.Now()
			result, err := newHeartbeatTestClient(primary.URL, fallback).Heartbeat(ctx, map[string]any{})
			if err == nil || result.Diagnostics.Attempts != expectedAttempts || primaryCalls.Load() > 1 || time.Since(started) > 1700*time.Millisecond ||
				scenario != "deadline on fallback" && fallbackCalls.Load() != 0 || scenario == "deadline on fallback" && fallbackCalls.Load() != 1 {
				t.Fatal("cancellation/deadline caused extra sends or fresh fallback budget", err)
			}
			if strings.Contains(scenario, "canceled") || scenario == "cancel after response" {
				if !errors.Is(err, context.Canceled) || result.Diagnostics.FailureStage != HeartbeatStageCanceled {
					t.Fatal("cancellation classification lost")
				}
			} else if scenario == "deadline waiting 429" {
				// Legal wait cannot fit the caller's shorter total budget: stop now,
				// preserving the rate limit instead of waiting for a deadline.
				if result.Diagnostics.FailureCode != HeartbeatCodeRateLimited || result.RetryAt.IsZero() {
					t.Fatal("short-budget 429 lost scheduling information")
				}
			} else if !errors.Is(err, context.DeadlineExceeded) || result.Diagnostics.FailureStage != HeartbeatStageBudget {
				t.Fatal("shared deadline classification lost")
			}
			assertHeartbeatSafeDiagnostics(t, result, err, primary.URL, fallback.server.URL)
		})
	}
}

func TestHeartbeatReadFailureAndTimeoutCanRecoverOnTrustedFallback(t *testing.T) {
	for _, scenario := range []string{"truncated", "read timeout"} {
		t.Run(scenario, func(t *testing.T) {
			var fallbackCalls atomic.Int32
			fallback := newHeartbeatTLSFixture(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				fallbackCalls.Add(1)
				writeHeartbeatOK(w, r)
			}))
			primary := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Length", "100")
				_, _ = io.WriteString(w, `{"ok":`)
				w.(http.Flusher).Flush()
				if scenario == "read timeout" {
					select {
					case <-r.Context().Done():
					case <-time.After(time.Second):
					}
				}
			}))
			t.Cleanup(primary.Close)
			client := newHeartbeatTestClient(primary.URL, fallback)
			if scenario == "read timeout" {
				client.httpClient.Timeout = 80 * time.Millisecond
			}
			result, err := client.Heartbeat(context.Background(), map[string]any{})
			if err != nil || !result.Authenticated || result.Diagnostics.Attempts != 2 || fallbackCalls.Load() != 1 ||
				result.Diagnostics.AttemptDetails[0].FailureStage != HeartbeatStageRead || result.Diagnostics.AttemptDetails[0].StatusCode != 200 {
				t.Fatal("read traffic failure was not separately diagnosed/recovered", err)
			}
			if scenario == "read timeout" && result.Diagnostics.AttemptDetails[0].Timings.ReadMs < 50 {
				t.Fatal("read timeout duration missing")
			}
			assertHeartbeatSafeDiagnostics(t, result, err, primary.URL, fallback.server.URL)
		})
	}
}

func TestHeartbeatFreshNoncesRejectCrossChannelRepeatedResponse(t *testing.T) {
	observer := &heartbeatWireObserver{}
	var fallbackCalls atomic.Int32
	var savedSignature atomic.Value
	const body = `{"ok":true,"poolHostBbr":true,"upgrade":{"available":true}}`
	fallback := newHeartbeatTLSFixture(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		observer.accept(t, r)
		if fallbackCalls.Add(1) == 1 {
			signTestResponse(w, r, heartbeatTestCredential, body)
			savedSignature.Store(w.Header().Get("x-incudal-response-signature"))
		} else {
			w.Header().Set("x-incudal-response-signature", savedSignature.Load().(string))
		}
		_, _ = io.WriteString(w, body)
	}))
	primary := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		observer.accept(t, r)
		w.WriteHeader(503)
	}))
	defer primary.Close()
	client := newHeartbeatTestClient(primary.URL, fallback)
	payload := map[string]any{"observed": "same report"}
	first, err := client.Heartbeat(context.Background(), payload)
	if err != nil || !first.Authenticated || first.Upgrade == nil {
		t.Fatal("first nonce-bound fallback response failed", err)
	}
	second, err := client.Heartbeat(context.Background(), payload)
	if err != nil || second.Authenticated || second.Upgrade != nil || second.PoolHostBBR != nil ||
		second.Diagnostics.Attempts != 2 || second.Diagnostics.FailureStage != HeartbeatStageResponseMAC || observer.count() != 4 {
		t.Fatal("repeated response acquired authority or triggered another path", err)
	}
	assertHeartbeatSafeDiagnostics(t, second, err, primary.URL, fallback.server.URL, savedSignature.Load().(string))
}

func TestHeartbeatInvalidFallbackFailsClosedWithoutChangingConstructor(t *testing.T) {
	var calls atomic.Int32
	primary := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { calls.Add(1); writeHeartbeatOK(w, r) }))
	defer primary.Close()
	for _, tc := range []struct{ endpoint, pin string }{
		{primary.URL, strings.Repeat("ab", 32)},
		{"https://127.0.0.1", ""},
		{"", strings.Repeat("ab", 32)},
		{"https://fixture-user:fixture-password@127.0.0.1?token=private-url-fixture", strings.Repeat("ab", 32)},
		{"https://127.0.0.1/alternate", strings.Repeat("ab", 32)},
		{"https://127.0.0.1", strings.Repeat("g", 64)},
	} {
		client := New(config.Config{PanelURL: primary.URL, AgentID: "loopback-agent", AgentSecret: heartbeatTestCredential,
			HeartbeatFallbackURL: tc.endpoint, HeartbeatFallbackCertificateSHA256: tc.pin})
		result, err := client.Heartbeat(context.Background(), map[string]any{})
		if err == nil || result.Diagnostics.Attempts != 0 || result.Diagnostics.FailureStage != HeartbeatStageConfiguration || calls.Load() != 0 {
			t.Fatal("invalid fallback trust silently ignored or contacted an endpoint", err)
		}
		assertHeartbeatSafeDiagnostics(t, result, err, tc.endpoint, tc.pin, "fixture-user", "fixture-password", "private-url-fixture")
	}
}

func TestHeartbeatDiagnosticsDoNotSerializeRawTransportErrors(t *testing.T) {
	primary := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { t.Error("simulated transport error reached application") }))
	defer primary.Close()
	client := newHeartbeatTestClient(primary.URL, nil)
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.Proxy = nil
	failure := errors.New("private-error-fixture " + heartbeatTestCredential + " private-nonce-fixture private-signature-fixture")
	transport.DialContext = func(context.Context, string, string) (net.Conn, error) { return nil, failure }
	client.httpClient.Transport = transport
	result, err := client.Heartbeat(context.Background(), map[string]any{})
	if err == nil || !errors.Is(err, failure) || result.Diagnostics.Attempts != 1 || result.Diagnostics.FailureStage != HeartbeatStageTCP {
		t.Fatal("safe error did not preserve original classification")
	}
	assertHeartbeatSafeDiagnostics(t, result, err, primary.URL, "private-error-fixture", "private-nonce-fixture", "private-signature-fixture")
}

func TestHeartbeatTraceMeasuresDNSConnectTLSFirstByteReadAndReuse(t *testing.T) {
	primary := newHeartbeatTLSFixtureWithDelay(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		const body = `{"ok":true,"poolHostBbr":true}`
		time.Sleep(25 * time.Millisecond)
		signTestResponse(w, r, heartbeatTestCredential, body)
		_, _ = io.WriteString(w, body[:5])
		w.(http.Flusher).Flush()
		time.Sleep(30 * time.Millisecond)
		_, _ = io.WriteString(w, body[5:])
	}), 20*time.Millisecond)
	client := newHeartbeatTestClient(primary.server.URL, nil)
	transport := trustHeartbeatPrimary(client, primary)
	transport.DialContext = func(ctx context.Context, _, _ string) (net.Conn, error) {
		trace := httptrace.ContextClientTrace(ctx)
		trace.DNSStart(httptrace.DNSStartInfo{Host: "private-dns-fixture"})
		time.Sleep(10 * time.Millisecond)
		trace.DNSDone(httptrace.DNSDoneInfo{Addrs: []net.IPAddr{{IP: net.ParseIP("127.0.0.1")}}})
		trace.ConnectStart("tcp", "private-connect-fixture")
		time.Sleep(10 * time.Millisecond)
		conn, err := (&net.Dialer{}).DialContext(ctx, "tcp", primary.server.Listener.Addr().String())
		trace.ConnectDone("tcp", "private-connect-fixture", err)
		return conn, err
	}
	first, err := client.Heartbeat(context.Background(), map[string]any{})
	if err != nil || !first.Authenticated {
		t.Fatal("traced loopback heartbeat failed", err)
	}
	timings := first.Diagnostics.AttemptDetails[0].Timings
	if timings.DNSMs < 8 || timings.TCPMs < 8 || timings.TLSMs < 15 || timings.FirstByteMs < 20 || timings.ReadMs < 25 || timings.TotalMs < 80 {
		t.Fatal("trace omitted a network phase", timings)
	}
	second, err := client.Heartbeat(context.Background(), map[string]any{})
	if err != nil || !second.Authenticated || !second.Diagnostics.AttemptDetails[0].ConnectionReused ||
		second.Diagnostics.AttemptDetails[0].Timings.DNSMs != 0 || second.Diagnostics.AttemptDetails[0].Timings.TCPMs != 0 || second.Diagnostics.AttemptDetails[0].Timings.TLSMs != 0 {
		t.Fatal("connection reuse was not retained/distinguished", err)
	}
	assertHeartbeatSafeDiagnostics(t, first, nil, primary.server.URL, "private-dns-fixture", "private-connect-fixture")
	assertHeartbeatSafeDiagnostics(t, second, err, primary.server.URL)
}

func TestHeartbeatAttemptStillCapsLargeConfiguredTimeoutAtFiveSeconds(t *testing.T) {
	var calls atomic.Int32
	primary := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		select {
		case <-r.Context().Done():
		case <-time.After(6 * time.Second):
		}
	}))
	defer primary.Close()
	client := newHeartbeatTestClient(primary.URL, nil)
	client.httpClient.Timeout = time.Minute
	ctx, cancel := context.WithTimeout(context.Background(), 5300*time.Millisecond)
	defer cancel()
	started := time.Now()
	result, err := client.Heartbeat(ctx, map[string]any{})
	if !errors.Is(err, context.DeadlineExceeded) || calls.Load() != 1 || result.Diagnostics.Attempts != 1 ||
		result.Diagnostics.AttemptDetails[0].FailureCode != HeartbeatCodeTimeout || result.Diagnostics.AttemptDetails[0].Timings.TotalMs < 4800 ||
		result.Diagnostics.AttemptDetails[0].Timings.TotalMs > 5200 || time.Since(started) > 5700*time.Millisecond {
		t.Fatal("configured timeout expanded the original five-second attempt budget", err)
	}
	assertHeartbeatSafeDiagnostics(t, result, err, primary.URL)
}

func TestHeartbeatSignedNullOrInvalidResponseDoesNotPanicOrAcquireAuthority(t *testing.T) {
	for _, body := range []string{"null", "[]", "not-json"} {
		primary := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			signTestResponse(w, r, heartbeatTestCredential, body)
			_, _ = io.WriteString(w, body)
		}))
		result, err := newHeartbeatTestClient(primary.URL, nil).Heartbeat(context.Background(), map[string]any{})
		primary.Close()
		if err != nil || result.Authenticated || result.Diagnostics.FailureStage != HeartbeatStageResponseDecode || result.Diagnostics.Attempts != 1 {
			t.Fatal("invalid signed response acquired authority or changed compatibility", err)
		}
		assertHeartbeatSafeDiagnostics(t, result, err, primary.URL)
	}
}

func TestHeartbeat429WithoutRetryAfterRemainsFiniteOnOriginalRoute(t *testing.T) {
	var primaryCalls, fallbackCalls atomic.Int32
	fallback := newHeartbeatTLSFixture(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fallbackCalls.Add(1)
		writeHeartbeatOK(w, r)
	}))
	primary := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		primaryCalls.Add(1)
		w.WriteHeader(429)
	}))
	defer primary.Close()
	started := time.Now()
	result, err := newHeartbeatTestClient(primary.URL, fallback).Heartbeat(context.Background(), map[string]any{})
	if err == nil || primaryCalls.Load() != 3 || fallbackCalls.Load() != 0 || result.Diagnostics.Attempts != 3 ||
		result.Diagnostics.Channel != HeartbeatChannelPrimary || result.Diagnostics.FailureCode != HeartbeatCodeRateLimited ||
		!result.RetryAt.IsZero() || time.Since(started) > 5*time.Second {
		t.Fatal("429 without a valid header escaped finite same-route retries", err)
	}
	assertHeartbeatSafeDiagnostics(t, result, err, primary.URL, fallback.server.URL)
}

func TestHeartbeatPermanentDNSAndOversizedBodyNeverUseFallback(t *testing.T) {
	for _, scenario := range []string{"permanent DNS", "oversized body", "mutual TLS rejection"} {
		t.Run(scenario, func(t *testing.T) {
			var fallbackCalls atomic.Int32
			fallback := newHeartbeatTLSFixture(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				fallbackCalls.Add(1)
				writeHeartbeatOK(w, r)
			}))
			primary := newHeartbeatTLSFixture(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if scenario != "oversized body" {
					t.Error("permanent network/identity rejection reached application")
					return
				}
				_, _ = w.Write(make([]byte, 1024*1024+1))
			}))
			client := newHeartbeatTestClient(primary.server.URL, fallback)
			transport := trustHeartbeatPrimary(client, primary)
			if scenario == "permanent DNS" {
				transport.DialContext = func(ctx context.Context, _, _ string) (net.Conn, error) {
					failure := &net.DNSError{Err: "private-permanent-dns-fixture", IsNotFound: true}
					trace := httptrace.ContextClientTrace(ctx)
					trace.DNSStart(httptrace.DNSStartInfo{Host: "private-permanent-dns-fixture"})
					trace.DNSDone(httptrace.DNSDoneInfo{Err: failure})
					return nil, failure
				}
			} else if scenario == "mutual TLS rejection" {
				transport.TLSClientConfig.Certificates = nil
			}
			result, err := client.Heartbeat(context.Background(), map[string]any{})
			if err == nil || result.Authenticated || result.Diagnostics.Attempts != 1 || fallbackCalls.Load() != 0 {
				t.Fatal("permanent failure bypassed the original route", err)
			}
			if scenario == "permanent DNS" && result.Diagnostics.FailureStage != HeartbeatStageDNS ||
				scenario == "oversized body" && result.Diagnostics.FailureCode != HeartbeatCodeResponseTooLarge ||
				scenario == "mutual TLS rejection" && result.Diagnostics.FailureStage != HeartbeatStageTLS {
				t.Fatal("permanent failure diagnostic stage/code changed")
			}
			assertHeartbeatSafeDiagnostics(t, result, err, primary.server.URL, fallback.server.URL, "private-permanent-dns-fixture")
		})
	}
}

func TestHeartbeatTraceLateWriteCallbackDoesNotReopenReadPhase(t *testing.T) {
	trace := newHeartbeatTrace()
	callbacks := trace.clientTrace()
	callbacks.GotFirstResponseByte()
	trace.startRead()
	callbacks.WroteRequest(httptrace.WroteRequestInfo{})
	trace.finishRead()
	timings, stage, _, _ := trace.snapshot()
	if stage != HeartbeatStageRead || timings.FirstByteMs < 0 || trace.firstByte.active != 0 || trace.reading.active != 0 {
		t.Fatal("out-of-order trace callback reopened a completed phase")
	}
}

func TestHeartbeatWinsockTrafficAllowlistDoesNotBypassIdentity(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("Winsock error classification is a Windows-native check")
	}
	for _, tc := range []struct {
		code    syscall.Errno
		traffic bool
	}{
		{10051, true}, {10052, true}, {10053, true}, {10054, true}, {10060, true}, {10061, true}, {10065, true},
		{10013, false}, {10022, false}, {10014, false},
	} {
		err := &net.OpError{Op: "dial", Net: "tcp", Err: tc.code}
		result := HeartbeatResult{Diagnostics: HeartbeatDiagnostics{FailureStage: HeartbeatStageTCP, FailureCode: HeartbeatCodeTransport}}
		if transientHeartbeatFailure(result, err) != tc.traffic || fallbackHeartbeatFailure(result, err) != tc.traffic {
			t.Fatal("Windows socket traffic allowlist changed", uint64(tc.code))
		}
		for _, rejected := range []HeartbeatResult{
			{Diagnostics: HeartbeatDiagnostics{FailureStage: HeartbeatStageTLS, FailureCode: HeartbeatCodeTLSVerification}},
			{Diagnostics: HeartbeatDiagnostics{FailureStage: HeartbeatStageTLS, FailureCode: HeartbeatCodeCertificatePin}},
			{Diagnostics: HeartbeatDiagnostics{FailureStage: HeartbeatStageAuthentication, FailureCode: HeartbeatCodeAuthentication}},
			{Diagnostics: HeartbeatDiagnostics{FailureStage: HeartbeatStageResponseMAC, FailureCode: HeartbeatCodeResponseMAC}},
		} {
			if transientHeartbeatFailure(rejected, err) || fallbackHeartbeatFailure(rejected, err) {
				t.Fatal("socket error bypassed an authentication failure")
			}
		}
	}
}
