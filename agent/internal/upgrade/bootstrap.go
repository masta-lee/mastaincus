package upgrade

import (
	"context"
	"errors"
	"os"

	"incudal-agent/internal/panel"
)

// The controller supplies this private local file ONLY over its authenticated
// enrolled management/SSH installation path. The old agent's unprotected Apply
// must be withheld while bootstrapping. The signed helper independently binds
// the still-running exact original, panel origin, candidate signature and arch.
type BootstrapRequest struct {
	CurrentVersion        string                   `json:"currentVersion"`
	ExpectedCurrentSHA256 string                   `json:"expectedCurrentSha256"`
	Instruction           panel.UpgradeInstruction `json:"instruction"`
	EmptyLockProof        *BootstrapEmptyLockProof `json:"emptyLockProof,omitempty"`
}

const emptyLockBootstrapProtocol = "payincus/agent-empty-upgrade-lock/v1"

// Optional, explicit proof from the authenticated root management bootstrap.
// Only a publisher-verified v1.0.17 (whose original worker participates in flock)
// may migrate a previously released empty inode. It is never an ordinary Apply
// fallback or permission to claim an unknown legacy O_EXCL holder.
type BootstrapEmptyLockProof struct {
	Protocol         string          `json:"protocol"`
	Device           uint64          `json:"device"`
	Inode            uint64          `json:"inode"`
	Mode             uint32          `json:"mode"`
	GID              uint32          `json:"gid"`
	CurrentProcess   ProcessIdentity `json:"currentProcess"`
	CurrentSignature string          `json:"currentSignature"`
}

func (runner *Runner) PrepareFile(ctx context.Context, path string) error {
	var request BootstrapRequest
	if err := readJSON(path, &request); err != nil {
		return err
	}
	if !validToken(request.ExpectedCurrentSHA256, 32) || request.CurrentVersion == "" || !request.Instruction.Available {
		return errors.New("bootstrap expected original/instruction missing")
	}
	copy := *runner
	copy.ExpectedCurrentSHA256 = request.ExpectedCurrentSHA256
	copy.bootstrapEmptyLockProof = request.EmptyLockProof
	return copy.Apply(ctx, request.Instruction, request.CurrentVersion)
}

func (runner *Runner) ProbeSupervisor() (SupervisorRegistration, error) {
	id, err := runner.trustedSupervisor()
	if err != nil {
		return SupervisorRegistration{}, err
	}
	self, err := runner.identifyProcess(os.Getpid(), runner.supervisorPath())
	if err != nil || self.SHA256 != id.SHA256 {
		return SupervisorRegistration{}, errors.New("probe is not executing the fixed trusted helper")
	}
	var registration SupervisorRegistration
	if err := readJSON(runner.supervisorRegistrationPath(), &registration); err != nil {
		return SupervisorRegistration{}, err
	}
	return registration, nil
}
