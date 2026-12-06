package upgrade

import "context"

type ProcessIdentity struct {
	PID     int    `json:"pid"`
	StartID string `json:"startId"`
	SHA256  string `json:"sha256"`
}

// Production implementations address only the fixed agent service. Observe
// must bind the manager's live PID to the actual installed executable inode.
// Tests substitute a controller of children they themselves started; they do
// not invoke native service managers or signal arbitrary machine processes.
type ServiceManager interface {
	Observe(context.Context, string) (ProcessIdentity, error)
	Restart(context.Context) error
	Stop(context.Context) error
	StartSupervisor(context.Context) error
}

func (runner *Runner) manager() ServiceManager {
	if runner.Manager != nil {
		return runner.Manager
	}
	return installedServiceManager{}
}

func (runner *Runner) identifyProcess(pid int, path string) (ProcessIdentity, error) {
	if runner.processEvidence != nil {
		return runner.processEvidence(pid, path)
	}
	return processIdentity(pid, path)
}
