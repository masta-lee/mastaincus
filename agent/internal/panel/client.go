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
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/url"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"incudal-agent/internal/abuse"
	"incudal-agent/internal/config"
	"incudal-agent/internal/ingress"
	"incudal-agent/internal/protocol"
	"incudal-agent/internal/provisioning"
)

const (
	heartbeatPath           = "/api/agent/heartbeat"
	heartbeatMaxAttempts    = 3
	heartbeatAttemptTimeout = 5 * time.Second
	heartbeatTotalTimeout   = 20 * time.Second
)

type HeartbeatChannel string

const (
	HeartbeatChannelPrimary  HeartbeatChannel = "primary"
	HeartbeatChannelFallback HeartbeatChannel = "fallback"
)

type HeartbeatFailureStage string

const (
	HeartbeatStageConfiguration  HeartbeatFailureStage = "configuration"
	HeartbeatStageRequest        HeartbeatFailureStage = "request"
	HeartbeatStageDNS            HeartbeatFailureStage = "dns"
	HeartbeatStageTCP            HeartbeatFailureStage = "tcp"
	HeartbeatStageTLS            HeartbeatFailureStage = "tls"
	HeartbeatStageWrite          HeartbeatFailureStage = "write"
	HeartbeatStageFirstByte      HeartbeatFailureStage = "first_byte"
	HeartbeatStageRead           HeartbeatFailureStage = "read"
	HeartbeatStageHTTP           HeartbeatFailureStage = "http_status"
	HeartbeatStageAuthentication HeartbeatFailureStage = "authentication"
	HeartbeatStageResponseMAC    HeartbeatFailureStage = "response_mac"
	HeartbeatStageResponseDecode HeartbeatFailureStage = "response_decode"
	HeartbeatStageCanceled       HeartbeatFailureStage = "canceled"
	HeartbeatStageBudget         HeartbeatFailureStage = "budget"
)

type HeartbeatFailureCode string

const (
	HeartbeatCodeInvalidFallback  HeartbeatFailureCode = "invalid_fallback"
	HeartbeatCodeInvalidRequest   HeartbeatFailureCode = "invalid_request"
	HeartbeatCodeEncodeRequest    HeartbeatFailureCode = "encode_request"
	HeartbeatCodeNonceGeneration  HeartbeatFailureCode = "nonce_generation"
	HeartbeatCodeDNS              HeartbeatFailureCode = "dns_failed"
	HeartbeatCodeTransport        HeartbeatFailureCode = "transport_failed"
	HeartbeatCodeTimeout          HeartbeatFailureCode = "timeout"
	HeartbeatCodeTLSVerification  HeartbeatFailureCode = "tls_verification_failed"
	HeartbeatCodeCertificatePin   HeartbeatFailureCode = "certificate_pin_mismatch"
	HeartbeatCodeTLSHandshake     HeartbeatFailureCode = "tls_handshake_failed"
	HeartbeatCodeRead             HeartbeatFailureCode = "read_failed"
	HeartbeatCodeResponseTooLarge HeartbeatFailureCode = "response_too_large"
	HeartbeatCodeHTTP             HeartbeatFailureCode = "http_status"
	HeartbeatCodeAuthentication   HeartbeatFailureCode = "authentication_rejected"
	HeartbeatCodeRateLimited      HeartbeatFailureCode = "rate_limited"
	HeartbeatCodeResponseMAC      HeartbeatFailureCode = "response_mac_invalid"
	HeartbeatCodeResponseDecode   HeartbeatFailureCode = "response_invalid"
	HeartbeatCodeCanceled         HeartbeatFailureCode = "canceled"
	HeartbeatCodeBudget           HeartbeatFailureCode = "budget_exhausted"
)

// Diagnostics are an allowlist: no endpoint, headers, nonce, signature, body or
// arbitrary error text. Times are UTC; durations include unfinished phases.
type HeartbeatTimings struct {
	DNSMs       int64 `json:"dnsMs"`
	TCPMs       int64 `json:"tcpMs"`
	TLSMs       int64 `json:"tlsMs"`
	FirstByteMs int64 `json:"firstByteMs"`
	ReadMs      int64 `json:"readMs"`
	TotalMs     int64 `json:"totalMs"`
}

type HeartbeatAttemptDiagnostics struct {
	RequestID        string                `json:"requestId,omitempty"`
	Attempt          int                   `json:"attempt"`
	Channel          HeartbeatChannel      `json:"channel"`
	StartedAt        time.Time             `json:"startedAt"`
	StatusCode       int                   `json:"statusCode"`
	FailureStage     HeartbeatFailureStage `json:"failureStage,omitempty"`
	FailureCode      HeartbeatFailureCode  `json:"failureCode,omitempty"`
	ConnectionReused bool                  `json:"connectionReused"`
	Timings          HeartbeatTimings      `json:"timings"`
}

type HeartbeatDiagnostics struct {
	StartedAt      time.Time                     `json:"startedAt"`
	Attempts       int                           `json:"attempts"`
	Channel        HeartbeatChannel              `json:"channel"`
	FailureStage   HeartbeatFailureStage         `json:"failureStage,omitempty"`
	FailureCode    HeartbeatFailureCode          `json:"failureCode,omitempty"`
	TotalMs        int64                         `json:"totalMs"`
	RetryAfterMs   int64                         `json:"retryAfterMs,omitempty"`
	RetryAt        time.Time                     `json:"retryAt,omitzero"`
	AttemptDetails []HeartbeatAttemptDiagnostics `json:"attemptDetails"`
}

type Client struct {
	fallbackMu         sync.RWMutex
	panelURL           string
	agentID            string
	agentSecret        string
	httpClient         *http.Client
	fallbackURL        string
	fallbackHTTPClient *http.Client
	fallbackConfigErr  error
	fallbackBinding    func() (config.HeartbeatFallbackBinding, error)
	preparedFallback   *config.PreparedHeartbeatFallback
}

type HeartbeatResult struct {
	MaintenanceCoordination *struct {
		Version                    int `json:"version"`
		IncusCompatBaselineVersion int `json:"incusCompatBaselineVersion"`
	} `json:"-"`
	ServerDiagnostics *HeartbeatServerDiagnostics       `json:"-"`
	AbusePolicy       *abuse.Instruction                `json:"-"`
	PortProtocol      *ingress.Instruction              `json:"-"`
	StatusCode        int                               `json:"statusCode"`
	Body              string                            `json:"-"` // Internal parsing/upgrade compatibility only, never diagnostics.
	OK                bool                              `json:"ok"`
	Authenticated     bool                              `json:"authenticated"` // Valid nonce-bound response MAC, not merely HTTP 2xx.
	Upgrade           *UpgradeInstruction               `json:"-"`
	LatencyMs         int64                             `json:"latencyMs"`
	PoolHostBBR       *bool                             `json:"-"`
	ResourceGuests    []provisioning.Guest              `json:"-"`
	IncusCompat       *provisioning.CompatPermit        `json:"-"`
	LegacyWorld       *provisioning.LegacyWorldPermit   `json:"-"`
	HeartbeatFallback *config.PreparedHeartbeatFallback `json:"-"`
	Diagnostics       HeartbeatDiagnostics              `json:"diagnostics"`
	RetryAfter        time.Duration                     `json:"-"` // Valid 429 Retry-After only; no extension of this round's budget.
	RetryAt           time.Time                         `json:"-"` // Earliest next send, for the caller's bounded scheduler.
}

// Protect common structured/printf logging without removing the old internal
// Body and instruction fields used by existing consumers.
func (result HeartbeatResult) String() string {
	encoded, _ := json.Marshal(result)
	return string(encoded)
}

func (result HeartbeatResult) GoString() string { return result.String() }

type UpgradeInstruction struct {
	Signature    string `json:"signature"`
	Architecture string `json:"architecture"`
	Available    bool   `json:"available"`
	Version      string `json:"version"`
	URL          string `json:"url"`
	SHA256       string `json:"sha256"`
	Gzip         bool   `json:"gzip"`
	Size         int64  `json:"size"`
}

type heartbeatResponse struct {
	MaintenanceCoordination *struct {
		Version                    int `json:"version"`
		IncusCompatBaselineVersion int `json:"incusCompatBaselineVersion"`
	} `json:"maintenanceCoordination"`
	ServerDiagnostics *HeartbeatServerDiagnostics     `json:"heartbeatServerDiagnostics"`
	HeartbeatFallback json.RawMessage                 `json:"heartbeatFallback"`
	AbusePolicy       *abuse.Instruction              `json:"abusePolicy"`
	PortProtocol      *ingress.Instruction            `json:"portProtocol"`
	Upgrade           *UpgradeInstruction             `json:"upgrade"`
	PoolHostBBR       *bool                           `json:"poolHostBbr"`
	ResourceGuests    []provisioning.Guest            `json:"resourceGuests"`
	IncusCompat       *provisioning.CompatPermit      `json:"incusCompat"`
	LegacyWorld       *provisioning.LegacyWorldPermit `json:"legacyWorld"`
}

var errHeartbeatCertificatePin = errors.New("heartbeat fallback certificate mismatch")

// Error strings are fixed codes, not url.Error/response text. Unwrap preserves
// cancellation and network error classification for existing callers.
type heartbeatError struct {
	stage  HeartbeatFailureStage
	code   HeartbeatFailureCode
	status int
	cause  error
}

func (err *heartbeatError) Error() string {
	return fmt.Sprintf("heartbeat failed: stage=%s code=%s status=%d", err.stage, err.code, err.status)
}

func (err *heartbeatError) GoString() string { return err.Error() }
func (err *heartbeatError) Unwrap() error    { return err.cause }

func heartbeatFailure(result *HeartbeatResult, stage HeartbeatFailureStage, code HeartbeatFailureCode, cause error) (HeartbeatResult, error) {
	result.Diagnostics.FailureStage, result.Diagnostics.FailureCode = stage, code
	return *result, &heartbeatError{stage: stage, code: code, status: result.StatusCode, cause: cause}
}

func New(cfg config.Config) *Client {
	client := &Client{
		preparedFallback: cfg.PreparedHeartbeatFallback,
		fallbackBinding:  config.ReadHeartbeatFallbackBinding,
		panelURL:         strings.TrimRight(cfg.PanelURL, "/"),
		agentID:          cfg.AgentID,
		agentSecret:      cfg.AgentSecret,
		httpClient: &http.Client{
			Timeout:       cfg.RequestTimeout,
			CheckRedirect: func(_ *http.Request, _ []*http.Request) error { return http.ErrUseLastResponse },
		},
	}
	if err := cfg.ValidateHeartbeatFallback(); err != nil {
		client.fallbackConfigErr = err
		return client
	}
	if cfg.HeartbeatFallbackURL == "" {
		return client
	}

	// Clone the existing bounded dual-stack transport. Leave system DNS/routes,
	// its dialer, proxy behavior and the primary endpoint's transport unchanged.
	transport, ok := http.DefaultTransport.(*http.Transport)
	if !ok {
		client.fallbackConfigErr = errors.New("heartbeat fallback requires the standard HTTP transport")
		return client
	}
	transport = transport.Clone()
	transport.Proxy = nil
	if transport.TLSClientConfig == nil {
		transport.TLSClientConfig = &tls.Config{}
	} else {
		transport.TLSClientConfig = transport.TLSClientConfig.Clone()
	}
	endpoint, _ := url.Parse(cfg.HeartbeatFallbackURL) // Validated above; never selected by a request.
	if cfg.HeartbeatFallbackCertificatePEM != "" {
		roots, err := x509.SystemCertPool()
		if err != nil {
			roots = x509.NewCertPool()
		}
		if !roots.AppendCertsFromPEM([]byte(cfg.HeartbeatFallbackCertificatePEM)) {
			client.fallbackConfigErr = config.ErrHeartbeatFallbackTrust
			return client
		}
		transport.TLSClientConfig.RootCAs = roots
	}
	transport.TLSClientConfig.MinVersion = tls.VersionTLS12
	pin, _ := hex.DecodeString(cfg.HeartbeatFallbackCertificateSHA256)
	transport.TLSClientConfig.ServerName = endpoint.Hostname()
	transport.TLSClientConfig.InsecureSkipVerify = false
	previousVerification := transport.TLSClientConfig.VerifyConnection
	transport.TLSClientConfig.VerifyConnection = func(state tls.ConnectionState) error {
		if previousVerification != nil {
			if err := previousVerification(state); err != nil {
				return err
			}
		}
		// Normal certificate chain + ServerName verification runs first, including
		// resumed sessions. A pin adds a restriction; it is not a replacement CA.
		if len(state.VerifiedChains) == 0 || len(state.PeerCertificates) == 0 {
			return errHeartbeatCertificatePin
		}
		fingerprint := sha256.Sum256(state.PeerCertificates[0].Raw)
		if !hmac.Equal(pin, fingerprint[:]) {
			return errHeartbeatCertificatePin
		}
		return nil
	}
	client.fallbackURL = strings.TrimRight(cfg.HeartbeatFallbackURL, "/")
	client.fallbackHTTPClient = &http.Client{
		Timeout:       cfg.RequestTimeout,
		Transport:     transport,
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error { return http.ErrUseLastResponse },
	}
	return client
}

// The caller receives material only after the nonce-bound response MAC passed.
// It must also match the existing protected local gateway/node binding.
func (client *Client) AdoptHeartbeatFallback(result HeartbeatResult) error {
	value := result.HeartbeatFallback
	if !result.Authenticated || !result.OK || value == nil || client.fallbackBinding == nil {
		return config.ErrHeartbeatFallbackTrust
	}
	binding, err := client.fallbackBinding()
	if err != nil || config.ValidatePreparedHeartbeatFallback(value, binding, client.agentID, time.Now()) != nil {
		return config.ErrHeartbeatFallbackTrust
	}
	next := New(config.Config{PanelURL: client.panelURL, AgentID: client.agentID, AgentSecret: client.agentSecret, RequestTimeout: client.httpClient.Timeout,
		HeartbeatFallbackURL: value.URL, HeartbeatFallbackCertificateSHA256: value.CertificateSHA256, HeartbeatFallbackCertificatePEM: value.Certificate})
	if next.fallbackConfigErr != nil {
		return config.ErrHeartbeatFallbackTrust
	}
	client.fallbackMu.Lock()
	defer client.fallbackMu.Unlock()
	if transport, ok := client.fallbackHTTPClientTransport(); ok {
		transport.CloseIdleConnections()
	}
	client.fallbackURL, client.fallbackHTTPClient, client.fallbackConfigErr = next.fallbackURL, next.fallbackHTTPClient, nil
	client.preparedFallback = value
	return nil
}

func (client *Client) fallbackHTTPClientTransport() (*http.Transport, bool) {
	if client.fallbackHTTPClient == nil {
		return nil, false
	}
	transport, ok := client.fallbackHTTPClient.Transport.(*http.Transport)
	return transport, ok
}

func (client *Client) Heartbeat(ctx context.Context, payload map[string]any) (result HeartbeatResult, err error) {
	client.fallbackMu.RLock()
	defer client.fallbackMu.RUnlock()
	startedAt := time.Now()
	budget, cancel := context.WithTimeout(ctx, heartbeatTotalTimeout)
	defer cancel()
	channel := HeartbeatChannelPrimary
	details := make([]HeartbeatAttemptDiagnostics, 0, heartbeatMaxAttempts)
	defer func() {
		result.Diagnostics.StartedAt = startedAt.UTC()
		result.Diagnostics.Attempts = len(details)
		result.Diagnostics.Channel = HeartbeatChannelPrimary
		if len(details) != 0 {
			result.Diagnostics.Channel = details[len(details)-1].Channel
		}
		result.Diagnostics.TotalMs = time.Since(startedAt).Milliseconds()
		result.Diagnostics.AttemptDetails = details
		result.Diagnostics.RetryAfterMs = result.RetryAfter.Milliseconds()
		result.Diagnostics.RetryAt = result.RetryAt
	}()
	if client.fallbackConfigErr != nil {
		return heartbeatFailure(&result, HeartbeatStageConfiguration, HeartbeatCodeInvalidFallback, client.fallbackConfigErr)
	}
	fallbackAllowed := true
	if client.preparedFallback != nil {
		binding, err := client.fallbackBinding()
		fallbackAllowed = err == nil && config.ValidatePreparedHeartbeatFallback(client.preparedFallback, binding, client.agentID, time.Now()) == nil
	}
	for attempt := 1; attempt <= heartbeatMaxAttempts; attempt++ {
		if budget.Err() != nil {
			return heartbeatContextFailure(&result, budget.Err())
		}
		requestCtx, stop := context.WithTimeout(budget, heartbeatAttemptTimeout)
		result, err = client.heartbeatOnChannel(requestCtx, payload, channel)
		stop()
		detail := result.Diagnostics.AttemptDetails[0]
		detail.Attempt = attempt
		details = append(details, detail)
		// Preserve the historical nil-error/unauthenticated 2xx contract. Such a
		// response is diagnostic failure, not authority and never a route retry.
		if err == nil {
			return result, nil
		}
		if budget.Err() != nil {
			return heartbeatContextFailure(&result, budget.Err())
		}
		if !transientHeartbeatFailure(result, err) || attempt == heartbeatMaxAttempts {
			return result, err
		}

		wait := time.Duration(attempt) * time.Second
		if result.StatusCode == http.StatusTooManyRequests && !result.RetryAt.IsZero() {
			delay := time.Until(result.RetryAt)
			deadline, _ := budget.Deadline()
			if delay >= time.Until(deadline) {
				// Do not sleep past this round or send on the other channel to
				// evade a valid rate limit. Preserve RetryAt for scheduling.
				return result, err
			}
			if delay > wait {
				wait = delay
			}
		}
		nextChannel := channel
		if channel == HeartbeatChannelPrimary && fallbackAllowed && client.fallbackHTTPClient != nil && fallbackHeartbeatFailure(result, err) {
			nextChannel = HeartbeatChannelFallback
		}
		client.httpClient.CloseIdleConnections()
		if client.fallbackHTTPClient != nil {
			client.fallbackHTTPClient.CloseIdleConnections()
		}
		timer := time.NewTimer(wait)
		select {
		case <-budget.Done():
			timer.Stop()
			return heartbeatContextFailure(&result, budget.Err())
		case <-timer.C:
			channel = nextChannel
		}
	}
	return result, err
}

func heartbeatContextFailure(result *HeartbeatResult, err error) (HeartbeatResult, error) {
	if errors.Is(err, context.Canceled) {
		return heartbeatFailure(result, HeartbeatStageCanceled, HeartbeatCodeCanceled, err)
	}
	return heartbeatFailure(result, HeartbeatStageBudget, HeartbeatCodeBudget, err)
}

func transientHeartbeatFailure(result HeartbeatResult, err error) bool {
	if err == nil {
		return false
	}
	switch result.Diagnostics.FailureCode {
	case HeartbeatCodeInvalidFallback, HeartbeatCodeInvalidRequest, HeartbeatCodeEncodeRequest, HeartbeatCodeNonceGeneration,
		HeartbeatCodeTLSVerification, HeartbeatCodeCertificatePin, HeartbeatCodeTLSHandshake,
		HeartbeatCodeResponseTooLarge, HeartbeatCodeAuthentication, HeartbeatCodeResponseMAC, HeartbeatCodeResponseDecode,
		HeartbeatCodeCanceled, HeartbeatCodeBudget:
		return false
	}
	if result.Diagnostics.FailureStage == HeartbeatStageHTTP || result.StatusCode != 0 && result.Diagnostics.FailureStage == "" {
		return result.StatusCode == 408 || result.StatusCode == 429 || result.StatusCode == 502 || result.StatusCode == 503 || result.StatusCode == 504
	}
	var dns *net.DNSError
	if errors.As(err, &dns) {
		return dns.IsTemporary || dns.IsTimeout
	}
	if runtime.GOOS == "windows" {
		// Windows socket errors are Winsock numbers, not Go's emulated Unix
		// ECONN* constants. Keep this allowlist numeric and traffic-only so it
		// cannot turn a URL/certificate/authentication error into a retry.
		var socket syscall.Errno
		if errors.As(err, &socket) {
			switch socket {
			case 10051, 10052, 10053, 10054, 10060, 10061, 10065: // net unreachable/reset, aborted/reset, timeout/refused, host unreachable
				return true
			}
		}
	}
	var network net.Error
	return errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, syscall.ECONNRESET) ||
		errors.Is(err, syscall.ECONNREFUSED) || errors.Is(err, syscall.EPIPE) || errors.Is(err, syscall.ENETUNREACH) ||
		errors.Is(err, syscall.EHOSTUNREACH) || errors.Is(err, context.DeadlineExceeded) || errors.As(err, &network) && network.Timeout()
}

func fallbackHeartbeatFailure(result HeartbeatResult, err error) bool {
	// TLS/identity/MAC failures are never bypassed via a second path. A TLS
	// transport timeout may retain the old same-endpoint retry, not change route.
	return result.StatusCode != http.StatusTooManyRequests && result.Diagnostics.FailureStage != HeartbeatStageTLS &&
		transientHeartbeatFailure(result, err)
}

// Keep the existing internal helper's signature for package consumers/tests.
func (client *Client) heartbeatOnce(ctx context.Context, payload map[string]any) (HeartbeatResult, error) {
	return client.heartbeatOnChannel(ctx, payload, HeartbeatChannelPrimary)
}

func (client *Client) heartbeatOnChannel(ctx context.Context, payload map[string]any, channel HeartbeatChannel) (result HeartbeatResult, err error) {
	trace := newHeartbeatTrace()
	requestID := ""
	result.Diagnostics.Channel = channel
	defer func() {
		timings, _, reused, _ := trace.snapshot()
		result.Diagnostics.Attempts = 1
		result.Diagnostics.TotalMs = timings.TotalMs
		result.Diagnostics.AttemptDetails = []HeartbeatAttemptDiagnostics{{
			RequestID: requestID,
			Attempt:   1, Channel: channel, StartedAt: trace.startedAt.UTC(), StatusCode: result.StatusCode,
			FailureStage: result.Diagnostics.FailureStage, FailureCode: result.Diagnostics.FailureCode,
			ConnectionReused: reused, Timings: timings,
		}}
	}()
	body, err := protocol.CanonicalJSON(payload)
	if err != nil {
		return heartbeatFailure(&result, HeartbeatStageRequest, HeartbeatCodeEncodeRequest, err)
	}
	timestamp := protocol.NewTimestamp()
	nonce, err := protocol.NewNonce()
	if err != nil {
		return heartbeatFailure(&result, HeartbeatStageRequest, HeartbeatCodeNonceGeneration, err)
	}
	correlation := sha256.Sum256([]byte(nonce))
	requestID = hex.EncodeToString(correlation[:])[:16]
	bodyHash := protocol.BodySHA256(body)
	signingPayload := protocol.SigningPayload(http.MethodPost, heartbeatPath, timestamp, nonce, bodyHash)
	signature := protocol.Signature(client.agentSecret, signingPayload)
	endpoint, httpClient := client.panelURL, client.httpClient
	if channel == HeartbeatChannelFallback {
		endpoint, httpClient = client.fallbackURL, client.fallbackHTTPClient
	}
	requestCtx := httptrace.WithClientTrace(ctx, trace.clientTrace())
	request, err := http.NewRequestWithContext(requestCtx, http.MethodPost, endpoint+heartbeatPath, bytes.NewReader(body))
	if err != nil {
		return heartbeatFailure(&result, HeartbeatStageRequest, HeartbeatCodeInvalidRequest, err)
	}
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("x-incudal-agent-id", client.agentID)
	request.Header.Set("x-incudal-timestamp", timestamp)
	request.Header.Set("x-incudal-nonce", nonce)
	request.Header.Set("x-incudal-body-sha256", bodyHash)
	request.Header.Set("x-incudal-signature", signature)

	startedAt := time.Now()
	response, err := httpClient.Do(request)
	if err != nil {
		stage, code := heartbeatTransportFailure(err, trace)
		return heartbeatFailure(&result, stage, code, err)
	}
	defer response.Body.Close()
	result.StatusCode = response.StatusCode
	result.OK = response.StatusCode >= 200 && response.StatusCode < 300
	if !result.OK {
		// Error bodies carry no authority, and must not delay honoring 429.
		result.LatencyMs = time.Since(startedAt).Milliseconds()
		stage, code := HeartbeatStageHTTP, HeartbeatCodeHTTP
		if response.StatusCode == http.StatusUnauthorized || response.StatusCode == http.StatusForbidden {
			stage, code = HeartbeatStageAuthentication, HeartbeatCodeAuthentication
		} else if response.StatusCode == http.StatusTooManyRequests {
			code = HeartbeatCodeRateLimited
			result.RetryAfter, result.RetryAt, _ = parseHeartbeatRetryAfter(response.Header.Get("Retry-After"), time.Now())
		}
		return heartbeatFailure(&result, stage, code, nil)
	}

	trace.startRead()
	responseBody, err := io.ReadAll(io.LimitReader(response.Body, 1024*1024+1))
	trace.finishRead()
	result.LatencyMs = time.Since(startedAt).Milliseconds()
	if len(responseBody) > 1024*1024 {
		return heartbeatFailure(&result, HeartbeatStageRead, HeartbeatCodeResponseTooLarge, nil)
	}
	if err != nil {
		stage, code := heartbeatTransportFailure(err, trace)
		return heartbeatFailure(&result, stage, code, err)
	}
	result.Body = string(responseBody)

	// Update authority is bound to this new nonce and complete response bytes on
	// either channel. An unsigned legacy 2xx still has nil error, no instructions.
	mac := hmac.New(sha256.New, []byte(client.agentSecret))
	mac.Write([]byte("payincus/agent-response/v1\n" + nonce + "\n"))
	mac.Write(responseBody)
	decoded, decodeErr := hex.DecodeString(response.Header.Get("x-incudal-response-signature"))
	var parsedResponse heartbeatResponse
	var parsed map[string]any
	parseErr := json.Unmarshal(responseBody, &parsedResponse)
	objectErr := json.Unmarshal(responseBody, &parsed)
	if decodeErr != nil || !hmac.Equal(decoded, mac.Sum(nil)) {
		result.Diagnostics.FailureStage, result.Diagnostics.FailureCode = HeartbeatStageResponseMAC, HeartbeatCodeResponseMAC
	} else if parseErr != nil || objectErr != nil || parsed == nil {
		result.Diagnostics.FailureStage, result.Diagnostics.FailureCode = HeartbeatStageResponseDecode, HeartbeatCodeResponseDecode
	} else {
		result.Authenticated = true
		result.Upgrade = parsedResponse.Upgrade
		result.PortProtocol = parsedResponse.PortProtocol
		result.AbusePolicy = parsedResponse.AbusePolicy
		result.PoolHostBBR = parsedResponse.PoolHostBBR
		result.ResourceGuests = parsedResponse.ResourceGuests
		result.IncusCompat = parsedResponse.IncusCompat
		result.LegacyWorld = parsedResponse.LegacyWorld
		result.MaintenanceCoordination = parsedResponse.MaintenanceCoordination
		if parsedResponse.ServerDiagnostics != nil && parsedResponse.ServerDiagnostics.RequestID == requestID && validHeartbeatServerDiagnostics(parsedResponse.ServerDiagnostics) {
			result.ServerDiagnostics = parsedResponse.ServerDiagnostics
		}
		if len(parsedResponse.HeartbeatFallback) != 0 && string(parsedResponse.HeartbeatFallback) != "null" {
			value, err := config.ParsePreparedHeartbeatFallback(parsedResponse.HeartbeatFallback)
			if err != nil {
				return heartbeatFailure(&result, HeartbeatStageResponseDecode, HeartbeatCodeResponseDecode, err)
			}
			result.HeartbeatFallback = value
		}
	}
	if objectErr == nil && parsed != nil {
		parsed["latencyMs"] = result.LatencyMs
		if compact, err := json.Marshal(parsed); err == nil {
			result.Body = string(compact)
		}
	}
	return result, nil
}

func heartbeatTransportFailure(err error, trace *heartbeatTrace) (HeartbeatFailureStage, HeartbeatFailureCode) {
	_, stage, _, tlsFailed := trace.snapshot()
	if errors.Is(err, context.Canceled) {
		return HeartbeatStageCanceled, HeartbeatCodeCanceled
	}
	if errors.Is(err, errHeartbeatCertificatePin) {
		return HeartbeatStageTLS, HeartbeatCodeCertificatePin
	}
	var verification *tls.CertificateVerificationError
	var unknownAuthority x509.UnknownAuthorityError
	var hostname x509.HostnameError
	var invalidCertificate x509.CertificateInvalidError
	if errors.As(err, &verification) || errors.As(err, &unknownAuthority) || errors.As(err, &hostname) || errors.As(err, &invalidCertificate) {
		return HeartbeatStageTLS, HeartbeatCodeTLSVerification
	}
	var record tls.RecordHeaderError
	var alert tls.AlertError
	var remote *net.OpError
	if errors.As(err, &record) || errors.As(err, &alert) || errors.As(err, &remote) && remote.Op == "remote error" {
		return HeartbeatStageTLS, HeartbeatCodeTLSHandshake
	}
	var dns *net.DNSError
	if errors.As(err, &dns) {
		if dns.IsTimeout {
			return HeartbeatStageDNS, HeartbeatCodeTimeout
		}
		return HeartbeatStageDNS, HeartbeatCodeDNS
	}
	var network net.Error
	if errors.Is(err, context.DeadlineExceeded) || errors.As(err, &network) && network.Timeout() {
		return stage, HeartbeatCodeTimeout
	}
	if tlsFailed || stage == HeartbeatStageTLS {
		// Resets/EOF remain traffic failures for the original same-route retry.
		if errors.Is(err, io.EOF) || errors.Is(err, syscall.ECONNRESET) {
			return HeartbeatStageTLS, HeartbeatCodeTransport
		}
		return HeartbeatStageTLS, HeartbeatCodeTLSHandshake
	}
	if stage == HeartbeatStageRead {
		return stage, HeartbeatCodeRead
	}
	return stage, HeartbeatCodeTransport
}

func parseHeartbeatRetryAfter(value string, now time.Time) (time.Duration, time.Time, bool) {
	value = strings.TrimSpace(value)
	if value == "" {
		return 0, time.Time{}, false
	}
	digits := true
	for _, ch := range value {
		if ch < '0' || ch > '9' {
			digits = false
			break
		}
	}
	if digits {
		seconds, err := strconv.ParseUint(value, 10, 64)
		const maxDuration = time.Duration(1<<63 - 1)
		delay := maxDuration
		if err == nil && seconds <= uint64(maxDuration/time.Second) {
			delay = time.Duration(seconds) * time.Second
		}
		return delay, now.Add(delay).UTC(), true
	}
	at, err := http.ParseTime(value)
	if err != nil {
		return 0, time.Time{}, false
	}
	delay := at.Sub(now)
	if delay < 0 {
		delay = 0
	}
	return delay, at.UTC(), true
}

// A phase is the wall-clock envelope of parallel DNS/connect callbacks, not a
// sum that would double-count Happy Eyeballs. No address is retained or logged.
type heartbeatPhase struct {
	start, end time.Time
	active     int
}

func (phase *heartbeatPhase) begin(now time.Time) {
	if phase.start.IsZero() {
		phase.start = now
	}
	phase.active++
}

func (phase *heartbeatPhase) finish(now time.Time) {
	phase.end = now
	if phase.active > 0 {
		phase.active--
	}
}

func (phase heartbeatPhase) milliseconds(now time.Time) int64 {
	if phase.start.IsZero() {
		return 0
	}
	end := phase.end
	if end.IsZero() || phase.active > 0 {
		end = now
	}
	if end.Before(phase.start) {
		return 0
	}
	return end.Sub(phase.start).Milliseconds()
}

type heartbeatTrace struct {
	mu                                sync.Mutex
	startedAt                         time.Time
	dns, tcp, tls, firstByte, reading heartbeatPhase
	stage                             HeartbeatFailureStage
	reused, tlsFailed                 bool
}

func newHeartbeatTrace() *heartbeatTrace {
	return &heartbeatTrace{startedAt: time.Now(), stage: HeartbeatStageTCP}
}

func (trace *heartbeatTrace) clientTrace() *httptrace.ClientTrace {
	return &httptrace.ClientTrace{
		DNSStart: func(httptrace.DNSStartInfo) {
			trace.mu.Lock()
			defer trace.mu.Unlock()
			trace.dns.begin(time.Now())
			trace.stage = HeartbeatStageDNS
		},
		DNSDone: func(httptrace.DNSDoneInfo) {
			trace.mu.Lock()
			defer trace.mu.Unlock()
			trace.dns.finish(time.Now())
		},
		ConnectStart: func(_, _ string) {
			trace.mu.Lock()
			defer trace.mu.Unlock()
			trace.tcp.begin(time.Now())
			trace.stage = HeartbeatStageTCP
		},
		ConnectDone: func(_, _ string, _ error) {
			trace.mu.Lock()
			defer trace.mu.Unlock()
			trace.tcp.finish(time.Now())
		},
		TLSHandshakeStart: func() {
			trace.mu.Lock()
			defer trace.mu.Unlock()
			trace.tls.begin(time.Now())
			trace.stage = HeartbeatStageTLS
		},
		TLSHandshakeDone: func(_ tls.ConnectionState, err error) {
			trace.mu.Lock()
			defer trace.mu.Unlock()
			trace.tls.finish(time.Now())
			trace.tlsFailed = err != nil
		},
		GotConn: func(info httptrace.GotConnInfo) {
			trace.mu.Lock()
			defer trace.mu.Unlock()
			trace.reused = info.Reused
			trace.stage = HeartbeatStageWrite
		},
		WroteRequest: func(info httptrace.WroteRequestInfo) {
			trace.mu.Lock()
			defer trace.mu.Unlock()
			if info.Err == nil {
				// A very fast server may win the write/read goroutine race and
				// report its first byte before WroteRequest. Do not reopen the
				// completed phase or overwrite an already active body read.
				if trace.firstByte.end.IsZero() {
					trace.firstByte.begin(time.Now())
				} else if trace.firstByte.start.IsZero() {
					trace.firstByte.start = trace.firstByte.end
				}
				if trace.reading.start.IsZero() {
					trace.stage = HeartbeatStageFirstByte
				}
			}
		},
		GotFirstResponseByte: func() {
			trace.mu.Lock()
			defer trace.mu.Unlock()
			trace.firstByte.finish(time.Now())
		},
	}
}

func (trace *heartbeatTrace) startRead() {
	trace.mu.Lock()
	defer trace.mu.Unlock()
	trace.reading.begin(time.Now())
	trace.stage = HeartbeatStageRead
}

func (trace *heartbeatTrace) finishRead() {
	trace.mu.Lock()
	defer trace.mu.Unlock()
	trace.reading.finish(time.Now())
}

func (trace *heartbeatTrace) snapshot() (HeartbeatTimings, HeartbeatFailureStage, bool, bool) {
	trace.mu.Lock()
	defer trace.mu.Unlock()
	now := time.Now()
	return HeartbeatTimings{
		DNSMs: trace.dns.milliseconds(now), TCPMs: trace.tcp.milliseconds(now), TLSMs: trace.tls.milliseconds(now),
		FirstByteMs: trace.firstByte.milliseconds(now), ReadMs: trace.reading.milliseconds(now), TotalMs: now.Sub(trace.startedAt).Milliseconds(),
	}, trace.stage, trace.reused, trace.tlsFailed
}
