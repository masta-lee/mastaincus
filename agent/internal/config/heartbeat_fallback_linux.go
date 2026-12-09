//go:build linux

package config

import (
	"crypto/rand"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"syscall"
	"time"
)

func SavePreparedHeartbeatFallback(value *PreparedHeartbeatFallback, agentID string) error {
	binding, err := ReadHeartbeatFallbackBinding()
	if err != nil || ValidatePreparedHeartbeatFallback(value, binding, agentID, time.Now()) != nil || os.Geteuid() != 0 {
		return ErrHeartbeatFallbackTrust
	}
	path := filepath.Dir(HeartbeatFallbackState)
	if err := os.Mkdir(path, 0700); err != nil && !os.IsExist(err) {
		return ErrHeartbeatFallbackTrust
	}
	for current := path; ; current = filepath.Dir(current) {
		info, err := os.Lstat(current)
		if err != nil || !info.IsDir() || info.Sys().(*syscall.Stat_t).Uid != 0 || info.Mode()&0022 != 0 {
			return ErrHeartbeatFallbackTrust
		}
		if current == "/" {
			break
		}
	}
	if info, err := os.Lstat(HeartbeatFallbackState); err == nil {
		if !info.Mode().IsRegular() || info.Sys().(*syscall.Stat_t).Uid != 0 || info.Sys().(*syscall.Stat_t).Nlink != 1 || info.Mode().Perm() != 0600 {
			return ErrHeartbeatFallbackTrust
		}
	} else if !os.IsNotExist(err) {
		return ErrHeartbeatFallbackTrust
	}
	data, err := json.Marshal(value)
	if err != nil || len(data) > 16384 {
		return ErrHeartbeatFallbackTrust
	}
	var nonce [16]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return ErrHeartbeatFallbackTrust
	}
	file, err := os.OpenFile(filepath.Join(path, fmt.Sprintf(".heartbeat-fallback-%x", nonce)), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return ErrHeartbeatFallbackTrust
	}
	defer os.Remove(file.Name())
	_, err = file.Write(data)
	if err == nil {
		err = file.Sync()
	}
	if closeErr := file.Close(); err == nil {
		err = closeErr
	}
	if err == nil {
		err = os.Rename(file.Name(), HeartbeatFallbackState)
	}
	if err == nil {
		fd, openErr := syscall.Open(path, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW, 0)
		if openErr != nil {
			return ErrHeartbeatFallbackTrust
		}
		err = syscall.Fsync(fd)
		syscall.Close(fd)
	}
	if err != nil {
		return ErrHeartbeatFallbackTrust
	}
	return nil
}
