//go:build !linux

package config

func SavePreparedHeartbeatFallback(*PreparedHeartbeatFallback, string) error {
	return ErrHeartbeatFallbackTrust
}
