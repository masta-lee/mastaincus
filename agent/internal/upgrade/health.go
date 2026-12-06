package upgrade

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"time"

	"incudal-agent/internal/config"
	"incudal-agent/internal/panel"
)

type healthReceipt struct {
	Protocol   string          `json:"protocol"`
	ID         string          `json:"id"`
	Challenge  string          `json:"challenge"`
	AgentID    string          `json:"agentId"`
	Version    string          `json:"version"`
	Process    ProcessIdentity `json:"process"`
	ReceivedAt int64           `json:"receivedAt"`
	MAC        string          `json:"mac"`
}

func healthMAC(receipt healthReceipt, secret string) string {
	receipt.MAC = ""
	bytes, _ := json.Marshal(receipt)
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte("payincus/agent-upgrade-health/v1\n"))
	mac.Write(bytes)
	return hex.EncodeToString(mac.Sum(nil))
}

// RecordHealthy is only called after the normal long-running agent has finished
// startup and a fresh nonce-bound authenticated heartbeat response was accepted.
// One-shot/restore/helper modes never emit this receipt. Nothing contains the
// HMAC secret or changes enrollment/configuration/Ed25519 identity.
func (runner *Runner) RecordHealthy(cfg config.Config, version string, result panel.HeartbeatResult) error {
	if !result.OK || !result.Authenticated || result.StatusCode < 200 || result.StatusCode >= 300 {
		return nil
	}
	var accepted struct {
		OK bool `json:"ok"`
	}
	if json.Unmarshal([]byte(result.Body), &accepted) != nil || !accepted.OK {
		return nil
	}
	var tx upgradeTransaction
	if err := readJSON(runner.activePath(), &tx); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	if err := runner.validateTransaction(&tx); err != nil {
		return err
	}
	if tx.Phase != "checking" {
		return nil
	}
	if strings.TrimPrefix(version, "v") != strings.TrimPrefix(tx.Instruction.Version, "v") {
		return nil
	}
	if err := matchesFile(tx.ConfigPath, tx.Config, maxStateBytes); err != nil {
		return err
	}
	process, err := runner.identifyProcess(os.Getpid(), runner.binaryPath())
	if err != nil || process.SHA256 != tx.Candidate.SHA256 {
		return errors.New("candidate health process identity mismatch")
	}
	receipt := healthReceipt{Protocol: "payincus/agent-upgrade-health/v1", ID: tx.ID, Challenge: tx.Challenge, AgentID: cfg.AgentID,
		Version: strings.TrimPrefix(version, "v"), Process: process, ReceivedAt: time.Now().UnixMilli()}
	if receipt.ReceivedAt < tx.StartedAt || receipt.ReceivedAt > tx.Deadline {
		return errors.New("candidate health transaction expired")
	}
	receipt.MAC = healthMAC(receipt, cfg.AgentSecret)
	return writeJSON(runner.healthPath(), &receipt)
}

func (runner *Runner) validHealth(tx *upgradeTransaction, process ProcessIdentity) error {
	if err := matchesFile(tx.ConfigPath, tx.Config, maxStateBytes); err != nil {
		return err
	}
	cfg, err := config.Load(tx.ConfigPath)
	if err != nil {
		return err
	}
	var receipt healthReceipt
	if err := readJSON(runner.healthPath(), &receipt); err != nil {
		return err
	}
	now := time.Now().UnixMilli()
	if receipt.Protocol != "payincus/agent-upgrade-health/v1" || receipt.ID != tx.ID || receipt.Challenge != tx.Challenge || receipt.AgentID != cfg.AgentID ||
		receipt.Version != strings.TrimPrefix(tx.Instruction.Version, "v") || receipt.Process != process || receipt.ReceivedAt < tx.StartedAt ||
		receipt.ReceivedAt > tx.Deadline || receipt.ReceivedAt > now || now-receipt.ReceivedAt > (90*time.Second).Milliseconds() {
		return errors.New("candidate health is stale or belongs to another transaction/process/identity")
	}
	actual, err := hex.DecodeString(receipt.MAC)
	expected, _ := hex.DecodeString(healthMAC(receipt, cfg.AgentSecret))
	if err != nil || !hmac.Equal(actual, expected) {
		return errors.New("candidate health authentication invalid")
	}
	return nil
}
