//go:build !linux

package panel

func SaveHeartbeatDiagnostics(*HeartbeatDiagnosticsSnapshot) error { return ErrHeartbeatDiagnostics }
