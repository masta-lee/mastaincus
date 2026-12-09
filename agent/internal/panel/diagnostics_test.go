package panel

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func diagnosticsFixture() HeartbeatResult {
	now := time.Now().UTC()
	return HeartbeatResult{StatusCode: 503, Diagnostics: HeartbeatDiagnostics{StartedAt: now, Attempts: 1, Channel: HeartbeatChannelPrimary, FailureStage: HeartbeatStageFirstByte, FailureCode: HeartbeatCodeTimeout, TotalMs: 5000,
		AttemptDetails: []HeartbeatAttemptDiagnostics{{Attempt: 1, Channel: HeartbeatChannelPrimary, StartedAt: now, RequestID: "0123456789abcdef", FailureStage: HeartbeatStageFirstByte, FailureCode: HeartbeatCodeTimeout, Timings: HeartbeatTimings{FirstByteMs: 5000, TotalMs: 5000}}}}}
}

func TestHeartbeatDiagnosticsPersistFailureAcrossRecoveryAndStrictReload(t *testing.T) {
	failed := diagnosticsFixture()
	failed.Body = "private-sentinel"
	state, err := AdvanceHeartbeatDiagnostics(nil, failed)
	if err != nil || state.ConsecutiveFailures != 1 || state.LastFailure == nil {
		t.Fatal(err)
	}
	success := diagnosticsFixture()
	success.Authenticated, success.OK = true, true
	success.Diagnostics.FailureCode, success.Diagnostics.FailureStage = "", ""
	success.Diagnostics.AttemptDetails[0].FailureCode, success.Diagnostics.AttemptDetails[0].FailureStage = "", ""
	state, err = AdvanceHeartbeatDiagnostics(state, success)
	if err != nil || state.ConsecutiveFailures != 0 || state.LastFailure.FailureCode != HeartbeatCodeTimeout || state.LastSuccessAt.IsZero() {
		t.Fatal("recovery erased historical failure", err)
	}
	data, _ := json.Marshal(state)
	if strings.Contains(string(data), "private-sentinel") {
		t.Fatal("raw body entered checkpoint")
	}
	if _, err := parseHeartbeatDiagnosticsSnapshot(data); err != nil {
		t.Fatal(err)
	}
	for _, raw := range []string{strings.Replace(string(data), `"version":1`, `"version":1,"version":1`, 1), strings.TrimSuffix(string(data), "}") + `,"secret":"private-sentinel"}`, strings.Replace(string(data), "timeout", "private-sentinel", 1), strings.Replace(string(data), `"attempts":1`, `"attempts":9`, 1)} {
		if _, err := parseHeartbeatDiagnosticsSnapshot([]byte(raw)); err == nil {
			t.Fatal("unbounded/untrusted diagnostics accepted")
		}
	}
}

func TestHeartbeatDiagnosticsOnlyAcceptFixedServerPhasesAndSafeCorrelation(t *testing.T) {
	valid := &HeartbeatServerDiagnostics{Version: 1, RequestID: "0123456789abcdef", Timings: map[string]int64{"signature": 1, "nonce": 2, "heartbeatCommit": 10, "total": 20}}
	if !validHeartbeatServerDiagnostics(valid) {
		t.Fatal("valid phases rejected")
	}
	for _, invalid := range []*HeartbeatServerDiagnostics{{Version: 2, RequestID: valid.RequestID, Timings: valid.Timings}, {Version: 1, RequestID: "private-sentinel", Timings: valid.Timings}, {Version: 1, RequestID: valid.RequestID, Timings: map[string]int64{"secret": 1}}, {Version: 1, RequestID: valid.RequestID, Timings: map[string]int64{"nonce": -1}}} {
		if validHeartbeatServerDiagnostics(invalid) {
			t.Fatal("unknown server diagnostic accepted")
		}
	}
}
