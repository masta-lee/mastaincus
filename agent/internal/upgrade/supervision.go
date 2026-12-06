package upgrade

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"incudal-agent/internal/config"
	"incudal-agent/internal/panel"
)

var ErrUpgradeRejected = errors.New("this agent candidate already failed supervised activation")

const supervisorTotalDeadline = 4 * time.Minute

type supervisionTiming struct {
	Ready, Health, Rollback, Stable, Poll time.Duration
}

func (runner *Runner) timings() supervisionTiming {
	if runner.timing != nil {
		return *runner.timing
	}
	return supervisionTiming{Ready: 10 * time.Second, Health: 2 * time.Minute, Rollback: time.Minute, Stable: 10 * time.Second, Poll: time.Second}
}

type upgradeTransaction struct {
	Protocol            string                   `json:"protocol"`
	ID                  string                   `json:"id"`
	Challenge           string                   `json:"challenge"`
	Instruction         panel.UpgradeInstruction `json:"instruction"`
	CurrentVersion      string                   `json:"currentVersion"`
	BinaryPath          string                   `json:"binaryPath"`
	ConfigPath          string                   `json:"configPath"`
	CandidatePath       string                   `json:"candidatePath"`
	OriginalPath        string                   `json:"originalPath"`
	Previous            fileIdentity             `json:"previous"`
	Candidate           fileIdentity             `json:"candidate"`
	Original            fileIdentity             `json:"original"`
	Config              fileIdentity             `json:"config"`
	Helper              fileIdentity             `json:"helper"`
	HelperProcess       ProcessIdentity          `json:"helperProcess"`
	Phase               string                   `json:"phase"`
	StartedAt           int64                    `json:"startedAt"`
	Deadline            int64                    `json:"deadline"`
	CandidateRestarts   int                      `json:"candidateRestarts"`
	RollbackRestarts    int                      `json:"rollbackRestarts"`
	Failure             string                   `json:"failure,omitempty"`
	Evidence            *ProcessIdentity         `json:"evidence,omitempty"`
	AuthenticatedHealth bool                     `json:"authenticatedHealth"`
}

type rejectedCandidate struct {
	Version        string `json:"version"`
	SHA256         string `json:"sha256"`
	PreviousSHA256 string `json:"previousSha256"`
}

type rejectedCandidates struct {
	Protocol string              `json:"protocol"`
	Entries  []rejectedCandidate `json:"entries"`
}

func (runner *Runner) activePath() string   { return filepath.Join(runner.stateDir(), "active.json") }
func (runner *Runner) healthPath() string   { return filepath.Join(runner.stateDir(), "health.json") }
func (runner *Runner) resultPath() string   { return filepath.Join(runner.stateDir(), "result.json") }
func (runner *Runner) rejectedPath() string { return filepath.Join(runner.stateDir(), "failed.json") }
func stagePath(binaryPath, id, suffix string) string {
	return filepath.Join(filepath.Dir(binaryPath), ".incudal-agent-upgrade-"+id+suffix)
}

func validToken(value string, length int) bool {
	bytes, err := hex.DecodeString(value)
	return err == nil && len(bytes) == length && value == strings.ToLower(value)
}

func (runner *Runner) validateTransaction(tx *upgradeTransaction) error {
	if tx.Protocol != SupervisorProtocol || !tx.Instruction.Available || !validToken(tx.ID, 16) || !validToken(tx.Challenge, 32) || tx.BinaryPath != runner.binaryPath() || tx.ConfigPath != runner.configPath() ||
		!validToken(tx.Previous.SHA256, 32) || !validToken(tx.Candidate.SHA256, 32) || !validToken(tx.Helper.SHA256, 32) || !validToken(tx.Config.SHA256, 32) ||
		tx.Candidate.Mode != tx.Previous.Mode || tx.Candidate.UID != tx.Previous.UID || tx.Candidate.GID != tx.Previous.GID ||
		tx.CandidatePath != stagePath(tx.BinaryPath, tx.ID, ".new") || tx.OriginalPath != stagePath(tx.BinaryPath, tx.ID, ".old") || !sameBinary(tx.Original, tx.Previous) ||
		tx.CandidateRestarts < 0 || tx.CandidateRestarts > 2 || tx.RollbackRestarts < 0 || tx.RollbackRestarts > 2 ||
		tx.StartedAt <= 0 || tx.Deadline <= tx.StartedAt || tx.Deadline-tx.StartedAt > supervisorTotalDeadline.Milliseconds() || tx.StartedAt > time.Now().Add(5*time.Second).UnixMilli() {
		return errors.New("upgrade transaction identity is invalid")
	}
	if _, ok := parseReleaseVersion(tx.Instruction.Version); !ok || !ShouldUpgrade(tx.CurrentVersion, tx.Instruction.Version) {
		return errors.New("upgrade transaction version is invalid")
	}
	return runner.validateUpgradeURL(tx.Instruction.URL)
}

func (runner *Runner) rejected(tx *upgradeTransaction, add bool) error {
	var failures rejectedCandidates
	readErr := readJSON(runner.rejectedPath(), &failures)
	if readErr != nil && !errors.Is(readErr, os.ErrNotExist) {
		return readErr
	}
	if readErr == nil && failures.Protocol != SupervisorProtocol || len(failures.Entries) > 16 {
		return errors.New("upgrade rejection history is invalid")
	}
	entry := rejectedCandidate{Version: strings.TrimPrefix(tx.Instruction.Version, "v"), SHA256: tx.Candidate.SHA256, PreviousSHA256: tx.Previous.SHA256}
	retained := make([]rejectedCandidate, 0, len(failures.Entries)+1)
	for _, existing := range failures.Entries {
		_, validVersion := parseReleaseVersion(existing.Version)
		if !validVersion || !validToken(existing.SHA256, 32) || !validToken(existing.PreviousSHA256, 32) {
			return errors.New("upgrade rejection history is invalid")
		}
		if existing == entry {
			if add {
				return nil
			}
			return ErrUpgradeRejected
		}
		// Only a proven different running original can retire its old rejection
		// scope. Multiple failed candidates on the same original remain blocked.
		if existing.PreviousSHA256 == tx.Previous.SHA256 {
			retained = append(retained, existing)
		}
	}
	if len(retained) >= 16 {
		return errors.New("upgrade rejection history full; manual intervention required")
	}
	if add {
		return writeJSON(runner.rejectedPath(), rejectedCandidates{Protocol: SupervisorProtocol, Entries: append(retained, entry)})
	}
	return nil
}

func (runner *Runner) prepareSupervised(ctx context.Context, binary []byte, instruction panel.UpgradeInstruction, currentVersion string) error {
	if runner.ServiceName != "" && runner.ServiceName != defaultServiceName {
		return errors.New("only the fixed agent service may be upgraded")
	}
	if runner.backupPath() == runner.binaryPath() || runner.backupPath() == runner.configPath() || runner.backupPath() == runner.supervisorPath() {
		return errors.New("unsafe agent backup destination")
	}
	if err := safeParents(runner.backupPath()); err != nil {
		return err
	}
	if _, err := os.Lstat(runner.backupPath()); err == nil {
		if _, err := snapshot(runner.backupPath(), defaultMaxDownloadBytes); err != nil {
			return err
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err := ensureStateDirectory(runner.stateDir()); err != nil {
		return fmt.Errorf("supervisor state directory unavailable: %w", err)
	}
	// Lock order is agent-upgrade -> supervisor-install. Helper-only installers
	// take only this secondary lock; Probe never takes it. Hold through active
	// publication AND actual ready so helper files cannot change in that window.
	unlockInstall, err := acquireSupervisorInstallLock(runner.supervisorInstallLockPath())
	if err != nil {
		return err
	}
	defer unlockInstall()
	helper, err := runner.trustedSupervisor()
	if err != nil {
		return err
	}
	var active upgradeTransaction
	if err := readJSON(runner.activePath(), &active); err == nil {
		return ErrUpgradeInProgress
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	previous, err := snapshot(runner.binaryPath(), defaultMaxDownloadBytes)
	if err != nil {
		return err
	}
	if err := requireExecutable(previous); err != nil {
		return err
	}
	if runner.ExpectedCurrentSHA256 != "" && runner.ExpectedCurrentSHA256 != previous.SHA256 {
		return errors.New("expected original agent fingerprint changed")
	}
	process, err := runner.manager().Observe(ctx, runner.binaryPath())
	if err != nil || process.PID <= 1 || process.StartID == "" || process.SHA256 != previous.SHA256 {
		return errors.New("original agent is not actually running the expected binary")
	}
	configID, err := snapshot(runner.configPath(), maxStateBytes)
	if err != nil {
		return err
	}
	configInfo, err := os.Lstat(runner.configPath())
	if err != nil {
		return err
	}
	if err := checkPrivateMode(configInfo); err != nil {
		return err
	}
	cfg, err := config.Load(runner.configPath())
	if err != nil || cfg.PanelURL != strings.TrimRight(runner.AllowedBaseURL, "/") {
		return errors.New("upgrade config/origin mismatch")
	}
	id, err := randomToken(16)
	if err != nil {
		return err
	}
	challenge, err := randomToken(32)
	if err != nil {
		return err
	}
	tx := upgradeTransaction{Protocol: SupervisorProtocol, ID: id, Challenge: challenge, Instruction: instruction, CurrentVersion: currentVersion,
		BinaryPath: runner.binaryPath(), ConfigPath: runner.configPath(), CandidatePath: stagePath(runner.binaryPath(), id, ".new"), OriginalPath: stagePath(runner.binaryPath(), id, ".old"),
		Previous: previous, Config: configID, Helper: helper, Phase: "prepared"}
	// Check rejected bytes before creating executable files or accepting a new
	// supervisor. URL/cache/signature spellings cannot reset a failed candidate.
	tx.Candidate = fileIdentity{SHA256: sha256HexBytes(binary)}
	if err := runner.rejected(&tx, false); err != nil {
		return err
	}
	original, err := copyOriginal(tx.BinaryPath, tx.OriginalPath, previous)
	if err != nil {
		return err
	}
	tx.Original = original
	candidate, err := writeExecutable(tx.CandidatePath, binary, previous)
	if err != nil {
		_ = removeExact(tx.OriginalPath, original)
		return err
	}
	tx.Candidate = candidate
	published := false
	defer func() {
		if !published {
			_ = removeExact(tx.CandidatePath, candidate)
			_ = removeExact(tx.OriginalPath, original)
		}
	}()
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := matchesFile(tx.BinaryPath, previous, defaultMaxDownloadBytes); err != nil {
		return err
	}
	if err := matchesFile(tx.ConfigPath, configID, maxStateBytes); err != nil {
		return err
	}
	if err := matchesFile(runner.supervisorPath(), helper, defaultMaxDownloadBytes); err != nil {
		return err
	}
	tx.StartedAt = time.Now().UnixMilli()
	tx.Deadline = tx.StartedAt + supervisorTotalDeadline.Milliseconds()
	if err := writeJSON(runner.activePath(), &tx); err != nil {
		return err
	}
	published = true // From now on only the independently running helper owns it.
	if err := runner.manager().StartSupervisor(ctx); err != nil {
		return errors.New("supervisor launch not acknowledged; original retained and transaction preserved")
	}
	readyCtx, cancel := context.WithTimeout(ctx, runner.timings().Ready)
	defer cancel()
	for {
		var ready upgradeTransaction
		if err := readJSON(runner.activePath(), &ready); err != nil {
			return err
		}
		if err := runner.validateTransaction(&ready); err != nil {
			return err
		}
		if ready.ID != tx.ID || ready.Challenge != tx.Challenge || ready.Helper != helper || ready.Previous != previous || ready.Config != configID || ready.Candidate != candidate {
			return errors.New("supervisor ready identity changed")
		}
		if ready.Phase == "ready" {
			live, err := runner.identifyProcess(ready.HelperProcess.PID, runner.supervisorPath())
			if err == nil && live == ready.HelperProcess && live.SHA256 == helper.SHA256 {
				return nil
			}
			return errors.New("supervisor ready lacks live trusted helper evidence")
		}
		if ready.Phase != "prepared" {
			return errors.New("supervisor rejected preparation")
		}
		if err := waitPoll(readyCtx, runner.timings().Poll); err != nil {
			return errors.New("supervisor ready deadline exceeded; original retained and transaction preserved")
		}
	}
}

func waitPoll(ctx context.Context, interval time.Duration) error {
	timer := time.NewTimer(interval)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

func (runner *Runner) savePhase(tx *upgradeTransaction, phase string) error {
	tx.Phase = phase
	return writeJSON(runner.activePath(), tx)
}

// RunSupervisor is invoked only by the fixed separately installed helper. It
// re-verifies its own registration and the signed candidate, then takes over the
// stable kernel lock before any binary or service change. Apply never restarts
// itself. A stopped old agent therefore cannot cancel this transaction.
func (runner *Runner) RunSupervisor(ctx context.Context) error {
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
	helper, err := runner.trustedSupervisor()
	if err != nil || helper != tx.Helper {
		return errors.New("supervisor installed identity changed")
	}
	self, err := runner.identifyProcess(os.Getpid(), runner.supervisorPath())
	if err != nil || self.SHA256 != helper.SHA256 {
		return errors.New("supervision was not executed by the trusted fixed helper")
	}
	budget, cancel := context.WithDeadline(ctx, time.UnixMilli(tx.Deadline))
	defer cancel()
	expiredPreparation := tx.Phase == "prepared" && time.Since(time.UnixMilli(tx.StartedAt)) > runner.timings().Ready
	if tx.Phase == "prepared" && !expiredPreparation {
		tx.HelperProcess = self
		if err := runner.savePhase(&tx, "ready"); err != nil {
			return err
		}
	}
	// Recovery of an expired, never-applied preparation still needs the exact
	// stable lock. It only deletes its own verified stages; it cannot restart.
	lockParent := budget
	if expiredPreparation || budget.Err() != nil {
		lockParent = context.Background()
	}
	lockCtx, stopLock := context.WithTimeout(lockParent, runner.timings().Ready)
	defer stopLock()
	var unlock func()
	for {
		unlock, err = acquireLock(runner.lockPath())
		if err == nil {
			break
		}
		if !errors.Is(err, ErrUpgradeInProgress) {
			return err
		}
		if err := waitPoll(lockCtx, runner.timings().Poll); err != nil {
			return errors.New("supervisor lock handoff expired")
		}
	}
	defer unlock()
	// No re-application on crash/resume. Intermediate phases only reconcile
	// the exact recorded prior binary, with durable bounded restart counters.
	var current upgradeTransaction
	if err := readJSON(runner.activePath(), &current); err != nil {
		return err
	}
	if !sameTransaction(current, tx) {
		return errors.New("supervisor transaction changed during handoff")
	}
	if err := runner.validateTransaction(&current); err != nil {
		return err
	}
	tx = current
	if err := matchesFile(tx.ConfigPath, tx.Config, maxStateBytes); err != nil {
		return err
	}
	if expiredPreparation {
		return runner.abortPreparation(&tx, "preparation_expired")
	}
	if tx.Phase != "ready" {
		if tx.Phase == "applying" || tx.Phase == "checking" || tx.Phase == "rolling_back" {
			installed, err := snapshot(tx.BinaryPath, defaultMaxDownloadBytes)
			if err != nil {
				return err
			}
			if installed == tx.Previous {
				return runner.abortPreparation(&tx, "interrupted_before_replace")
			}
			return runner.restoreOriginal(&tx, "interrupted_supervision")
		}
		return errors.New("upgrade transaction is terminal or not resumable")
	}
	if err := budget.Err(); err != nil {
		return runner.abortPreparation(&tx, "supervisor_deadline")
	}
	if err := matchesFile(tx.BinaryPath, tx.Previous, defaultMaxDownloadBytes); err != nil {
		return err
	}
	if err := matchesFile(tx.OriginalPath, tx.Original, defaultMaxDownloadBytes); err != nil {
		return err
	}
	if err := matchesFile(tx.CandidatePath, tx.Candidate, defaultMaxDownloadBytes); err != nil {
		return err
	}
	file, err := openRegularNoFollow(tx.CandidatePath)
	if err != nil {
		return err
	}
	binary, readErr := readBoundedUpgradePayload(file, defaultMaxDownloadBytes, "candidate")
	_ = file.Close()
	if readErr != nil {
		return readErr
	}
	if err := matchesFile(tx.CandidatePath, tx.Candidate, defaultMaxDownloadBytes); err != nil {
		return err
	}
	if err := runner.verifyPackageSignature(binary, tx.Instruction); err != nil {
		return err
	}
	if err := runner.rejected(&tx, false); err != nil {
		return err
	}
	if err := runner.savePhase(&tx, "applying"); err != nil {
		return err
	}
	if err := os.Rename(tx.CandidatePath, tx.BinaryPath); err != nil {
		return runner.abortPreparation(&tx, "binary_replace_failed")
	}
	if err := syncDirectory(filepath.Dir(tx.BinaryPath)); err != nil {
		return runner.restoreOriginal(&tx, "binary_sync_failed")
	}
	if err := runner.savePhase(&tx, "checking"); err != nil {
		return runner.restoreOriginal(&tx, "journal_write_failed")
	}
	for tx.CandidateRestarts < 2 {
		tx.CandidateRestarts++
		if err := runner.savePhase(&tx, "checking"); err != nil {
			return runner.restoreOriginal(&tx, "journal_write_failed")
		}
		if err := runner.manager().Restart(budget); err != nil {
			if tx.CandidateRestarts < 2 && budget.Err() == nil {
				continue
			}
			return runner.restoreOriginal(&tx, "candidate_restart_failed")
		}
		break
	}
	healthCtx, stopHealth := context.WithTimeout(budget, runner.timings().Health)
	defer stopHealth()
	process, err := runner.waitForEvidence(healthCtx, &tx, tx.Candidate, true)
	if err != nil {
		return runner.restoreOriginal(&tx, "candidate_health_failed")
	}
	if err := matchesFile(tx.ConfigPath, tx.Config, maxStateBytes); err != nil {
		return runner.restoreOriginal(&tx, "config_identity_changed")
	}
	if err := matchesFile(tx.BinaryPath, tx.Candidate, defaultMaxDownloadBytes); err != nil {
		return runner.restoreOriginal(&tx, "candidate_identity_changed")
	}
	if err := matchesFile(tx.OriginalPath, tx.Original, defaultMaxDownloadBytes); err != nil {
		return err
	}
	tx.Evidence, tx.AuthenticatedHealth = &process, true
	if err := runner.savePhase(&tx, "succeeded"); err != nil {
		return err
	}
	// The preserved prior binary is published as .bak only AFTER actual healthy
	// candidate evidence, never on restart acceptance or before activation.
	if _, err := os.Lstat(runner.backupPath()); err == nil {
		if _, err := snapshot(runner.backupPath(), defaultMaxDownloadBytes); err != nil {
			return err
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if runner.backupPath() == tx.BinaryPath || runner.backupPath() == tx.ConfigPath {
		return errors.New("unsafe agent backup path")
	}
	if err := safeParents(runner.backupPath()); err != nil {
		return err
	}
	if err := os.Rename(tx.OriginalPath, runner.backupPath()); err != nil {
		return err
	}
	if err := syncDirectory(filepath.Dir(runner.backupPath())); err != nil {
		return err
	}
	return runner.finish(&tx)
}

// JSON serialization compares Evidence by value too, never ignoring a changed
// journal field merely because it has a separately allocated pointer.
func sameTransaction(current, expected upgradeTransaction) bool {
	a, errA := json.Marshal(current)
	b, errB := json.Marshal(expected)
	return errA == nil && errB == nil && bytes.Equal(a, b)
}

func (runner *Runner) waitForEvidence(ctx context.Context, tx *upgradeTransaction, expected fileIdentity, requireHealth bool) (ProcessIdentity, error) {
	var stable ProcessIdentity
	var since time.Time
	for {
		if err := ctx.Err(); err != nil {
			return ProcessIdentity{}, err
		}
		process, err := runner.manager().Observe(ctx, tx.BinaryPath)
		valid := err == nil && process.PID > 1 && process.StartID != "" && process.SHA256 == expected.SHA256
		if valid && requireHealth {
			valid = runner.validHealth(tx, process) == nil
		}
		if valid {
			if process != stable {
				stable, since = process, time.Now()
			}
			if time.Since(since) >= runner.timings().Stable {
				// Fresh second observation after the stability window. A receipt
				// from an already exited process is not activation evidence.
				confirmed, err := runner.manager().Observe(ctx, tx.BinaryPath)
				if err == nil && confirmed == stable && (!requireHealth || runner.validHealth(tx, confirmed) == nil) {
					return confirmed, nil
				}
			}
		} else {
			stable, since = ProcessIdentity{}, time.Time{}
		}
		if err := waitPoll(ctx, runner.timings().Poll); err != nil {
			return ProcessIdentity{}, err
		}
	}
}

func (runner *Runner) abortPreparation(tx *upgradeTransaction, reason string) error {
	if err := matchesFile(tx.BinaryPath, tx.Previous, defaultMaxDownloadBytes); err != nil {
		return err
	}
	tx.Failure = reason
	if err := runner.rejected(tx, true); err != nil {
		return err
	}
	if err := runner.savePhase(tx, "aborted"); err != nil {
		return err
	}
	if err := removeExact(tx.CandidatePath, tx.Candidate); err != nil {
		return err
	}
	if err := removeExact(tx.OriginalPath, tx.Original); err != nil {
		return err
	}
	if err := runner.finish(tx); err != nil {
		return err
	}
	return fmt.Errorf("supervised agent upgrade aborted: %s", reason)
}

func (runner *Runner) restoreOriginal(tx *upgradeTransaction, reason string) error {
	// Separate bounded recovery budget survives candidate/parent cancellation.
	// A retained terminal rollback failure is NOT automatically executed again.
	ctx, cancel := context.WithTimeout(context.Background(), runner.timings().Rollback)
	defer cancel()
	tx.Failure, tx.AuthenticatedHealth = reason, false
	if err := runner.rejected(tx, true); err != nil {
		return err
	}
	installed, err := snapshot(tx.BinaryPath, defaultMaxDownloadBytes)
	if err != nil {
		return err
	}
	alreadyRestored := installed == tx.Original
	if !alreadyRestored {
		if installed != tx.Candidate && installed != tx.Previous {
			return errors.New("rollback refused: installed binary identity changed")
		}
		if err := matchesFile(tx.OriginalPath, tx.Original, defaultMaxDownloadBytes); err != nil {
			return err
		}
		if err := runner.savePhase(tx, "rolling_back"); err != nil {
			return err
		}
		if err := runner.manager().Stop(ctx); err != nil {
			_ = runner.savePhase(tx, "rollback_failed")
			return errors.New("rollback agent stop failed; exact original preserved")
		}
		if err := os.Rename(tx.OriginalPath, tx.BinaryPath); err != nil {
			_ = runner.savePhase(tx, "rollback_failed")
			return errors.New("atomic original restoration failed; exact original preserved")
		}
		if err := syncDirectory(filepath.Dir(tx.BinaryPath)); err != nil {
			return err
		}
	}
	if err := matchesFile(tx.BinaryPath, tx.Original, defaultMaxDownloadBytes); err != nil {
		return err
	}
	if err := runner.savePhase(tx, "rolling_back"); err != nil {
		return err
	}
	for tx.RollbackRestarts < 2 {
		tx.RollbackRestarts++
		if err := runner.savePhase(tx, "rolling_back"); err != nil {
			return err
		}
		if err := runner.manager().Restart(ctx); err == nil {
			break
		}
	}
	process, err := runner.waitForEvidence(ctx, tx, tx.Original, false)
	if err != nil {
		_ = runner.savePhase(tx, "rollback_failed")
		return errors.New("original binary restored but original agent running evidence missing")
	}
	tx.Evidence = &process
	if err := runner.savePhase(tx, "restored-running"); err != nil {
		return err
	}
	if err := removeExact(tx.CandidatePath, tx.Candidate); err != nil {
		return err
	}
	if err := runner.finish(tx); err != nil {
		return err
	}
	// Older installed agents do not emit the new health receipt. This reports
	// restored-running, NOT verified authenticated-heartbeat health.
	return fmt.Errorf("agent candidate failed (%s); exact original restored-running", reason)
}

func (runner *Runner) finish(tx *upgradeTransaction) error {
	if err := writeJSON(runner.resultPath(), tx); err != nil {
		return err
	}
	// Only this transaction's private health may be removed. No directory tree
	// removal, config rewrite, identity rotation or customer process action.
	var receipt healthReceipt
	if err := readJSON(runner.healthPath(), &receipt); err == nil {
		if receipt.ID != tx.ID {
			return errors.New("health receipt identity changed during cleanup")
		}
		if err := os.Remove(runner.healthPath()); err != nil {
			return err
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	var active upgradeTransaction
	if err := readJSON(runner.activePath(), &active); err != nil {
		return err
	}
	if active.ID != tx.ID || active.Phase != tx.Phase {
		return errors.New("upgrade journal changed during cleanup")
	}
	if err := os.Remove(runner.activePath()); err != nil {
		return err
	}
	return syncDirectory(runner.stateDir())
}
