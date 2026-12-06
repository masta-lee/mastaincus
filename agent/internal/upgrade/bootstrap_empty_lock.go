package upgrade

import (
	"context"
	"errors"
	"os"
	"runtime"
	"strings"

	"incudal-agent/internal/panel"
)

func (runner *Runner) verifyEmptyLockBootstrapContext(ctx context.Context, proof *BootstrapEmptyLockProof, currentVersion string) error {
	if proof == nil || proof.Protocol != emptyLockBootstrapProtocol || proof.Inode == 0 || proof.Mode&^uint32(0777) != 0 || proof.Mode&0600 != 0600 || proof.Mode&0022 != 0 ||
		strings.TrimPrefix(currentVersion, "v") != "1.0.17" || !validToken(runner.ExpectedCurrentSHA256, 32) ||
		proof.CurrentProcess.PID <= 1 || proof.CurrentProcess.StartID == "" || proof.CurrentProcess.SHA256 != runner.ExpectedCurrentSHA256 {
		return errors.New("empty upgrade lock bootstrap proof is invalid")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	// A private request file alone does not authenticate arbitrary code as a
	// flock-aware legacy agent or grant an arbitrary executable supervision.
	if _, err := runner.ProbeSupervisor(); err != nil {
		return err
	}
	if _, err := os.Lstat(runner.activePath()); err == nil {
		return ErrUpgradeInProgress
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	before, err := snapshot(runner.binaryPath(), defaultMaxDownloadBytes)
	if err != nil {
		return err
	}
	if before.SHA256 != runner.ExpectedCurrentSHA256 {
		return errors.New("empty-lock bootstrap original fingerprint changed")
	}
	if err := requireExecutable(before); err != nil {
		return err
	}
	process, err := runner.manager().Observe(ctx, runner.binaryPath())
	if err != nil || process != proof.CurrentProcess {
		return errors.New("empty-lock bootstrap original service PID/start/executable identity changed")
	}
	file, err := openRegularNoFollow(runner.binaryPath())
	if err != nil {
		return err
	}
	body, readErr := readBoundedUpgradePayload(file, defaultMaxDownloadBytes, "bootstrap original")
	_ = file.Close()
	if readErr != nil {
		return readErr
	}
	if err := runner.verifyPackageSignature(body, panel.UpgradeInstruction{Version: currentVersion, Architecture: runtime.GOARCH, Signature: proof.CurrentSignature}); err != nil {
		return err
	}
	if err := matchesFile(runner.binaryPath(), before, defaultMaxDownloadBytes); err != nil {
		return err
	}
	confirmed, err := runner.manager().Observe(ctx, runner.binaryPath())
	if err != nil || confirmed != process {
		return errors.New("empty-lock bootstrap original service changed during proof validation")
	}
	return ctx.Err()
}
