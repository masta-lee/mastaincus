package panel

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"regexp"
	"time"

	"incudal-agent/internal/controllerconfig"
)

const heartbeatDiagnosticsPath = "/var/lib/incudal-agent/heartbeat-diagnostics-v1.json"

var ErrHeartbeatDiagnostics = errors.New("HEARTBEAT_DIAGNOSTICS_UNAVAILABLE")

type HeartbeatDiagnosticsSnapshot struct {
	LastServer          *HeartbeatServerDiagnostics `json:"lastServer,omitempty"`
	Version             int                         `json:"version"`
	Last                HeartbeatDiagnostics        `json:"last"`
	LastFailure         *HeartbeatDiagnostics       `json:"lastFailure,omitempty"`
	LastSuccessAt       time.Time                   `json:"lastSuccessAt,omitzero"`
	ConsecutiveFailures int                         `json:"consecutiveFailures"`
}

type HeartbeatServerDiagnostics struct {
	Version   int              `json:"version"`
	RequestID string           `json:"requestId"`
	Timings   map[string]int64 `json:"timings"`
}

var heartbeatRequestID = regexp.MustCompile(`^[a-f0-9]{16}$`)

func validHeartbeatServerDiagnostics(value *HeartbeatServerDiagnostics) bool {
	if value == nil || value.Version != 1 || !heartbeatRequestID.MatchString(value.RequestID) || len(value.Timings) > 8 {
		return false
	}
	phases := map[string]bool{"signature": true, "nonce": true, "protocolReport": true, "instanceReport": true, "heartbeatCommit": true, "optionalInstructions": true, "response": true, "total": true}
	for name, ms := range value.Timings {
		if !phases[name] || ms < 0 || ms > 86_400_000 {
			return false
		}
	}
	return true
}

func validHeartbeatDiagnostics(value HeartbeatDiagnostics) bool {
	stages := map[HeartbeatFailureStage]bool{"": true, HeartbeatStageConfiguration: true, HeartbeatStageRequest: true, HeartbeatStageDNS: true, HeartbeatStageTCP: true, HeartbeatStageTLS: true, HeartbeatStageWrite: true, HeartbeatStageFirstByte: true, HeartbeatStageRead: true, HeartbeatStageHTTP: true, HeartbeatStageAuthentication: true, HeartbeatStageResponseMAC: true, HeartbeatStageResponseDecode: true, HeartbeatStageCanceled: true, HeartbeatStageBudget: true}
	codes := map[HeartbeatFailureCode]bool{"": true, HeartbeatCodeInvalidFallback: true, HeartbeatCodeInvalidRequest: true, HeartbeatCodeEncodeRequest: true, HeartbeatCodeNonceGeneration: true, HeartbeatCodeDNS: true, HeartbeatCodeTransport: true, HeartbeatCodeTimeout: true, HeartbeatCodeTLSVerification: true, HeartbeatCodeCertificatePin: true, HeartbeatCodeTLSHandshake: true, HeartbeatCodeRead: true, HeartbeatCodeResponseTooLarge: true, HeartbeatCodeHTTP: true, HeartbeatCodeAuthentication: true, HeartbeatCodeRateLimited: true, HeartbeatCodeResponseMAC: true, HeartbeatCodeResponseDecode: true, HeartbeatCodeCanceled: true, HeartbeatCodeBudget: true}
	channel := func(v HeartbeatChannel) bool { return v == HeartbeatChannelPrimary || v == HeartbeatChannelFallback }
	duration := func(v int64) bool { return v >= 0 && v <= int64(24*time.Hour/time.Millisecond) }
	if value.StartedAt.IsZero() || value.StartedAt.After(time.Now().Add(5*time.Minute)) || !channel(value.Channel) || !stages[value.FailureStage] || !codes[value.FailureCode] ||
		value.Attempts != len(value.AttemptDetails) || value.Attempts < 0 || value.Attempts > heartbeatMaxAttempts || !duration(value.TotalMs) || !duration(value.RetryAfterMs) {
		return false
	}
	for index, attempt := range value.AttemptDetails {
		if attempt.RequestID != "" && !heartbeatRequestID.MatchString(attempt.RequestID) {
			return false
		}
		if attempt.Attempt != index+1 || !channel(attempt.Channel) || attempt.StartedAt.IsZero() || attempt.StartedAt.Before(value.StartedAt) ||
			!stages[attempt.FailureStage] || !codes[attempt.FailureCode] || attempt.StatusCode < 0 || attempt.StatusCode > 599 {
			return false
		}
		for _, ms := range []int64{attempt.Timings.DNSMs, attempt.Timings.TCPMs, attempt.Timings.TLSMs, attempt.Timings.FirstByteMs, attempt.Timings.ReadMs, attempt.Timings.TotalMs} {
			if !duration(ms) {
				return false
			}
		}
	}
	return true
}

func parseHeartbeatDiagnosticsSnapshot(data []byte) (*HeartbeatDiagnosticsSnapshot, error) {
	if controllerconfig.ValidateProtocolJSON(data, 16384) != nil {
		return nil, ErrHeartbeatDiagnostics
	}
	var value HeartbeatDiagnosticsSnapshot
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&value) != nil {
		return nil, ErrHeartbeatDiagnostics
	}
	if _, err := decoder.Token(); err != io.EOF || value.Version != 1 || !validHeartbeatDiagnostics(value.Last) || value.ConsecutiveFailures < 0 || value.ConsecutiveFailures > 1_000_000 ||
		value.LastFailure != nil && !validHeartbeatDiagnostics(*value.LastFailure) || value.LastServer != nil && !validHeartbeatServerDiagnostics(value.LastServer) {
		return nil, ErrHeartbeatDiagnostics
	}
	return &value, nil
}

func LoadHeartbeatDiagnostics() (*HeartbeatDiagnosticsSnapshot, error) {
	data, err := controllerconfig.ReadProtectedChannelFile(heartbeatDiagnosticsPath, 16384)
	if err != nil {
		return nil, ErrHeartbeatDiagnostics
	}
	return parseHeartbeatDiagnosticsSnapshot(data)
}

func AdvanceHeartbeatDiagnostics(previous *HeartbeatDiagnosticsSnapshot, result HeartbeatResult) (*HeartbeatDiagnosticsSnapshot, error) {
	if !validHeartbeatDiagnostics(result.Diagnostics) {
		return previous, ErrHeartbeatDiagnostics
	}
	value := HeartbeatDiagnosticsSnapshot{Version: 1, Last: result.Diagnostics, LastServer: result.ServerDiagnostics}
	if previous != nil {
		value.LastFailure, value.LastSuccessAt, value.ConsecutiveFailures = previous.LastFailure, previous.LastSuccessAt, previous.ConsecutiveFailures
	}
	if result.Authenticated && result.OK {
		value.LastSuccessAt, value.ConsecutiveFailures = result.Diagnostics.StartedAt, 0
	} else {
		if value.Last.FailureCode == "" {
			value.Last.FailureStage, value.Last.FailureCode = HeartbeatStageResponseDecode, HeartbeatCodeResponseDecode
		}
		failure := value.Last
		value.LastFailure = &failure
		if value.ConsecutiveFailures < 1_000_000 {
			value.ConsecutiveFailures++
		}
	}
	return &value, nil
}
