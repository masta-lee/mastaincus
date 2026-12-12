package upgrade

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"incudal-agent/internal/config"
	"incudal-agent/internal/panel"
)

// Actual child processes exercise service acceptance, death, health, rollback
// and the helper's independent lifetime safely on Windows too. The service/PID
// adapter binds only children started by this test. Native Linux executable
// inode/systemd/OpenRC acceptance is deliberately NOT inferred from this adapter.
type processFixtureConfig struct {
	Binary, Config, State, Lock, Registration, Helper, PanelURL, PanelCA string
	ManagerURL, ManagerToken, Scenario, OldHash, PublicKey, RequestFile  string
}

type ownedFixtureProcess struct {
	command   *exec.Cmd
	done      chan error
	identity  ProcessIdentity
	readyPath string
}

func (child *ownedFixtureProcess) alive() bool {
	select {
	case <-child.done:
		return false
	default:
		return true
	}
}
func (child *ownedFixtureProcess) stop() {
	if child == nil || !child.alive() {
		return
	}
	_ = child.command.Process.Kill() // ONLY the process created by this fixture.
	select {
	case <-child.done:
	case <-time.After(3 * time.Second):
	}
}

func spawnFixture(t *testing.T, path, role, stateDir string) *ownedFixtureProcess {
	t.Helper()
	startID, err := randomToken(16)
	if err != nil {
		t.Fatal(err)
	}
	ready := filepath.Join(stateDir, "child-"+startID+".json")
	command := exec.Command(os.Args[0], "-test.run=^TestSupervisedProcessFixture$")
	command.Env = append(os.Environ(), "O10_FIXTURE_CONFIG="+path, "O10_FIXTURE_ROLE="+role, "O10_FIXTURE_START="+startID, "O10_FIXTURE_READY="+ready)
	if err := command.Start(); err != nil {
		t.Fatal(err)
	}
	child := &ownedFixtureProcess{command: command, done: make(chan error, 1), identity: ProcessIdentity{PID: command.Process.Pid, StartID: startID}, readyPath: ready}
	go func() { child.done <- command.Wait(); close(child.done) }()
	return child
}

type fixtureController struct {
	mu              sync.Mutex
	t               *testing.T
	file            string
	cfg             processFixtureConfig
	agent, helper   *ownedFixtureProcess
	agents          []*ownedFixtureProcess
	restarts, stops int
	oldPID          int
}

func (control *fixtureController) observe() (ProcessIdentity, error) {
	if control.agent == nil || !control.agent.alive() {
		return ProcessIdentity{}, errors.New("controlled child is not running")
	}
	var identity ProcessIdentity
	if err := readJSON(control.agent.readyPath, &identity); err != nil {
		return ProcessIdentity{}, err
	}
	if identity.PID != control.agent.identity.PID || identity.StartID != control.agent.identity.StartID {
		return ProcessIdentity{}, errors.New("unowned child identity")
	}
	return identity, nil
}

func (control *fixtureController) startAgent() {
	control.agent = spawnFixture(control.t, control.file, "agent", control.cfg.State)
	control.agents = append(control.agents, control.agent)
}

func (control *fixtureController) serve(w http.ResponseWriter, request *http.Request) {
	control.mu.Lock()
	defer control.mu.Unlock()
	if request.Header.Get("X-O10-Fixture") != control.cfg.ManagerToken {
		w.WriteHeader(403)
		return
	}
	var err error
	switch request.URL.Path {
	case "/observe":
		identity, observeErr := control.observe()
		if observeErr != nil {
			w.WriteHeader(503)
			return
		}
		_ = json.NewEncoder(w).Encode(identity)
		return
	case "/restart":
		control.restarts++
		current, readErr := os.ReadFile(control.cfg.Binary)
		if readErr != nil {
			err = readErr
			break
		}
		candidate := sha256HexBytes(current) != control.cfg.OldHash
		if candidate && control.cfg.Scenario == "restart-before-error" {
			err = errors.New("manager rejected before stop")
			break
		}
		control.agent.stop()
		if !candidate && control.cfg.Scenario == "rollback-start-error" {
			err = errors.New("old service start rejected")
			break
		}
		control.startAgent()
		if candidate && control.cfg.Scenario == "restart-after-error" {
			err = errors.New("manager disconnected after restart")
		}
	case "/stop":
		control.stops++
		if control.cfg.Scenario == "rollback-stop-error" {
			err = errors.New("agent stop rejected")
			break
		}
		control.agent.stop()
	case "/supervisor":
		if control.cfg.Scenario == "launch-error" {
			err = errors.New("helper service unavailable")
			break
		}
		if control.helper != nil && control.helper.alive() {
			err = errors.New("another owned helper is live")
			break
		}
		control.helper = spawnFixture(control.t, control.file, "helper", control.cfg.State)
	default:
		err = errors.New("unknown fixture action")
	}
	if err != nil {
		w.WriteHeader(503)
		return
	}
	w.WriteHeader(200)
}

type fixtureServiceManager struct{ config processFixtureConfig }

func (manager fixtureServiceManager) request(ctx context.Context, action string, result any) error {
	request, err := http.NewRequestWithContext(ctx, "POST", manager.config.ManagerURL+"/"+action, nil)
	if err != nil {
		return err
	}
	request.Header.Set("X-O10-Fixture", manager.config.ManagerToken)
	client := &http.Client{Timeout: 3 * time.Second}
	response, err := client.Do(request)
	if err != nil {
		return err
	}
	defer response.Body.Close()
	if response.StatusCode != 200 {
		return errors.New("controlled service action failed")
	}
	if result != nil {
		return json.NewDecoder(response.Body).Decode(result)
	}
	return nil
}
func (manager fixtureServiceManager) Observe(ctx context.Context, _ string) (ProcessIdentity, error) {
	var identity ProcessIdentity
	err := manager.request(ctx, "observe", &identity)
	return identity, err
}
func (manager fixtureServiceManager) Restart(ctx context.Context) error {
	return manager.request(ctx, "restart", nil)
}
func (manager fixtureServiceManager) Stop(ctx context.Context) error {
	return manager.request(ctx, "stop", nil)
}
func (manager fixtureServiceManager) StartSupervisor(ctx context.Context) error {
	return manager.request(ctx, "supervisor", nil)
}

func fixtureRunner(cfg processFixtureConfig) *Runner {
	public, _ := base64.StdEncoding.DecodeString(cfg.PublicKey)
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM([]byte(cfg.PanelCA))
	runner := &Runner{BinaryPath: cfg.Binary, BackupPath: cfg.Binary + ".bak", ConfigPath: cfg.Config, StateDir: cfg.State, LockPath: cfg.Lock,
		SupervisorPath: cfg.Helper, SupervisorRegistrationPath: cfg.Registration, AllowedBaseURL: cfg.PanelURL, TrustedPublicKey: public,
		Manager: fixtureServiceManager{cfg}, HTTPClient: &http.Client{Timeout: 3 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool}}},
		timing: &supervisionTiming{Ready: 10 * time.Second, Health: 3 * time.Second, Rollback: 5 * time.Second, Stable: 150 * time.Millisecond, Poll: 15 * time.Millisecond}}
	return runner
}

func TestSupervisedProcessFixture(t *testing.T) {
	path := os.Getenv("O10_FIXTURE_CONFIG")
	if path == "" {
		return
	}
	var cfg processFixtureConfig
	if err := readJSON(path, &cfg); err != nil {
		os.Exit(91)
	}
	runner := fixtureRunner(cfg)
	start := os.Getenv("O10_FIXTURE_START")
	role := os.Getenv("O10_FIXTURE_ROLE")
	if role == "helper" {
		helper, err := snapshot(cfg.Helper, defaultMaxDownloadBytes)
		if err != nil {
			os.Exit(92)
		}
		runner.processEvidence = func(pid int, path string) (ProcessIdentity, error) {
			if pid != os.Getpid() || path != cfg.Helper {
				return ProcessIdentity{}, errors.New("wrong helper")
			}
			return ProcessIdentity{PID: pid, StartID: start, SHA256: helper.SHA256}, nil
		}
		if err := runner.RunSupervisor(context.Background()); err != nil {
			_ = writeJSON(os.Getenv("O10_FIXTURE_READY")+".error.json", map[string]string{"error": err.Error()})
			os.Exit(3)
		}
		os.Exit(0)
	}
	if role == "prepare" {
		runner.processEvidence = func(pid int, path string) (ProcessIdentity, error) {
			var tx upgradeTransaction
			if err := readJSON(runner.activePath(), &tx); err != nil || pid != tx.HelperProcess.PID || path != cfg.Helper {
				return ProcessIdentity{}, errors.New("wrong ready")
			}
			// The controller is the only helper launcher in this isolated process
			// fixture; independent helper lifetime is also checked by its parent.
			return tx.HelperProcess, nil
		}
		if err := runner.PrepareFile(context.Background(), cfg.RequestFile); err != nil {
			os.Exit(4)
		}
		os.Exit(0)
	}
	if role == "protected" {
		identity := ProcessIdentity{PID: os.Getpid(), StartID: start, SHA256: "protected-fixture-process"}
		if err := writeJSON(os.Getenv("O10_FIXTURE_READY"), identity); err != nil {
			os.Exit(98)
		}
		<-time.After(30 * time.Second)
		os.Exit(0)
	}
	body, err := os.ReadFile(cfg.Binary)
	if err != nil {
		os.Exit(93)
	}
	identity := ProcessIdentity{PID: os.Getpid(), StartID: start, SHA256: sha256HexBytes(body)}
	candidate := identity.SHA256 != cfg.OldHash
	if candidate && cfg.Scenario == "exit-before-start" {
		os.Exit(17)
	}
	if err := writeJSON(os.Getenv("O10_FIXTURE_READY"), &identity); err != nil {
		os.Exit(94)
	}
	if candidate && cfg.Scenario != "hang-before-health" && cfg.Scenario != "rollback-start-error" && cfg.Scenario != "rollback-stop-error" {
		var tx upgradeTransaction
		if err := readJSON(runner.activePath(), &tx); err != nil {
			os.Exit(95)
		}
		loaded, err := config.Load(cfg.Config)
		if err != nil {
			os.Exit(96)
		}
		runner.processEvidence = func(pid int, _ string) (ProcessIdentity, error) {
			if pid != os.Getpid() {
				return ProcessIdentity{}, errors.New("not this child")
			}
			return identity, nil
		}
		result := panel.HeartbeatResult{OK: true, Authenticated: cfg.Scenario != "unauthenticated-heartbeat", StatusCode: 200, Body: `{"ok":true}`}
		if err := runner.RecordHealthy(loaded, tx.Instruction.Version, result); err != nil {
			os.Exit(97)
		}
		if cfg.Scenario == "exit-after-health" {
			time.Sleep(40 * time.Millisecond)
			os.Exit(18)
		}
	}
	// A bounded fixture lifetime ensures even a failed parent cannot leave an
	// immortal test child. Normal cleanup only stops its own recorded command.
	<-time.After(30 * time.Second)
	os.Exit(0)
}

type supervisedFixture struct {
	runner              *Runner
	instruction         panel.UpgradeInstruction
	controller          *fixtureController
	cfg                 processFixtureConfig
	private             ed25519.PrivateKey
	original, candidate []byte
	configBefore        []byte
	originalMode        os.FileMode
}

func newSupervisedFixture(t *testing.T, scenario string) *supervisedFixture {
	t.Helper()
	dir := t.TempDir()
	state := filepath.Join(dir, "state")
	if err := os.Mkdir(state, 0700); err != nil {
		t.Fatal(err)
	}
	original, candidate := []byte("old-published-agent-v1.0.17"), []byte("signed-candidate-agent-v1.0.18")
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write(candidate) }))
	t.Cleanup(server.Close)
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	token, _ := randomToken(16)
	cfg := processFixtureConfig{Binary: filepath.Join(dir, "installed-agent"), Config: filepath.Join(dir, "config.yaml"), State: state, Lock: filepath.Join(dir, "upgrade.lock"),
		Registration: filepath.Join(dir, "supervisor.json"), Helper: os.Args[0], PanelURL: server.URL, ManagerToken: token, Scenario: scenario,
		OldHash: sha256HexBytes(original), PublicKey: base64.StdEncoding.EncodeToString(public), PanelCA: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}))}
	if err := os.WriteFile(cfg.Binary, original, 0750); err != nil {
		t.Fatal(err)
	}
	info, _ := os.Stat(cfg.Binary)
	configBefore := []byte(fmt.Sprintf("panel_url: %s\nagent_id: o10-fixture-only\nagent_secret: o10-fixture-only-secret\nheartbeat_interval_seconds: 60\nrequest_timeout_seconds: 10\n", server.URL))
	if err := os.WriteFile(cfg.Config, configBefore, 0600); err != nil {
		t.Fatal(err)
	}
	// Customer/registered-management files are outside the upgrade scope.
	for _, name := range []string{"registered-management", "customer-disk", "ed25519-identity"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(name+"-unchanged"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	control := &fixtureController{t: t, cfg: cfg, file: filepath.Join(dir, "process-fixture.json")}
	manager := httptest.NewServer(http.HandlerFunc(control.serve))
	cfg.ManagerURL = manager.URL
	control.cfg = cfg
	if err := writeJSON(control.file, cfg); err != nil {
		t.Fatal(err)
	}
	helper, err := snapshot(cfg.Helper, defaultMaxDownloadBytes)
	if err != nil {
		t.Fatal(err)
	}
	registration := SupervisorRegistration{Protocol: SupervisorProtocol, Version: "v1.0.0", Architecture: runtime.GOARCH, SHA256: helper.SHA256}
	registration.Signature = base64.StdEncoding.EncodeToString(ed25519.Sign(private, []byte(SupervisorProtocol+"\n1.0.0\nlinux-"+runtime.GOARCH+"\n"+helper.SHA256)))
	if err := writeJSON(cfg.Registration, registration); err != nil {
		t.Fatal(err)
	}
	runner := fixtureRunner(cfg)
	runner.processEvidence = func(pid int, path string) (ProcessIdentity, error) {
		control.mu.Lock()
		defer control.mu.Unlock()
		if path != cfg.Helper || control.helper == nil || !control.helper.alive() || control.helper.identity.PID != pid {
			return ProcessIdentity{}, errors.New("ready PID is not the independently launched helper")
		}
		return ProcessIdentity{PID: pid, StartID: control.helper.identity.StartID, SHA256: helper.SHA256}, nil
	}
	control.mu.Lock()
	control.startAgent()
	control.oldPID = control.agent.identity.PID
	control.mu.Unlock()
	t.Cleanup(func() {
		control.mu.Lock()
		control.agent.stop()
		control.helper.stop()
		control.mu.Unlock()
		manager.Close()
	})
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	for {
		if _, err := runner.manager().Observe(ctx, cfg.Binary); err == nil {
			break
		}
		if err := waitPoll(ctx, 15*time.Millisecond); err != nil {
			t.Fatal("initial controlled old agent did not start")
		}
	}
	instruction := panel.UpgradeInstruction{Available: true, Version: "v1.0.18", Architecture: runtime.GOARCH, URL: server.URL + "/candidate", SHA256: sha256HexBytes(candidate)}
	instruction.Signature = base64.StdEncoding.EncodeToString(ed25519.Sign(private, []byte("payincus/agent-package/v1\n1.0.18\nlinux-"+runtime.GOARCH+"\n"+sha256HexBytes(candidate))))
	return &supervisedFixture{runner: runner, instruction: instruction, controller: control, cfg: cfg, private: private, original: original, candidate: candidate, configBefore: configBefore, originalMode: info.Mode().Perm()}
}

func (fixture *supervisedFixture) helperDiagnostic() string {
	fixture.controller.mu.Lock()
	child := fixture.controller.helper
	fixture.controller.mu.Unlock()
	if child == nil {
		return "not launched"
	}
	var detail map[string]string
	if err := readJSON(child.readyPath+".error.json", &detail); err == nil {
		return detail["error"]
	}
	return "no diagnostic; helper launch/liveness pending"
}

func (fixture *supervisedFixture) awaitResult(t *testing.T) upgradeTransaction {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	for {
		var tx upgradeTransaction
		if err := readJSON(fixture.runner.resultPath(), &tx); err == nil {
			fixture.controller.mu.Lock()
			child := fixture.controller.helper
			fixture.controller.mu.Unlock()
			if child == nil {
				t.Fatal("no independent helper was launched")
			}
			select {
			case <-child.done:
			case <-ctx.Done():
				t.Fatal("helper did not exit after its result")
			}
			expectedExit := 3 // The fixture reports a failed/aborted activation.
			if tx.Phase == "succeeded" {
				expectedExit = 0
			}
			if child.command.ProcessState == nil || child.command.ProcessState.ExitCode() != expectedExit {
				t.Fatalf("helper exit does not match terminal phase %s: %v", tx.Phase, child.command.ProcessState)
			}
			t.Logf("helper exit=%d phase=%s candidate restarts=%d rollback restarts=%d", expectedExit, tx.Phase, tx.CandidateRestarts, tx.RollbackRestarts)
			return tx
		}
		if err := waitPoll(ctx, 15*time.Millisecond); err != nil {
			var active upgradeTransaction
			_ = readJSON(fixture.runner.activePath(), &active)
			t.Fatalf("supervisor did not reach a terminal result: phase=%s reason=%s", active.Phase, active.Failure)
		}
	}
}

func (fixture *supervisedFixture) assertAgentProcesses(t *testing.T, tx upgradeTransaction) {
	t.Helper()
	fixture.controller.mu.Lock()
	current := fixture.controller.agent
	children := append([]*ownedFixtureProcess(nil), fixture.controller.agents...)
	fixture.controller.mu.Unlock()
	if current == nil || !current.alive() || tx.Evidence == nil || tx.Evidence.PID != current.identity.PID || tx.Evidence.StartID != current.identity.StartID {
		t.Fatal("terminal running evidence is not the current owned live agent")
	}
	for index, child := range children {
		if child == current {
			continue
		}
		select {
		case <-child.done:
		default:
			t.Fatal("superseded original/candidate child is still running")
		}
		if child.command.ProcessState == nil {
			t.Fatal("superseded child has no actual wait/exit evidence")
		}
		t.Logf("superseded agent child %d exit=%d", index, child.command.ProcessState.ExitCode())
	}
}

func (fixture *supervisedFixture) assertPreserved(t *testing.T) {
	t.Helper()
	configAfter, err := os.ReadFile(fixture.cfg.Config)
	if err != nil || !bytes.Equal(configAfter, fixture.configBefore) {
		t.Fatal("config/HMAC identity was modified")
	}
	for _, name := range []string{"registered-management", "customer-disk", "ed25519-identity"} {
		body, err := os.ReadFile(filepath.Join(filepath.Dir(fixture.cfg.Binary), name))
		if err != nil || string(body) != name+"-unchanged" {
			t.Fatalf("unrelated scope %s modified", name)
		}
	}
	info, err := os.Stat(fixture.cfg.Binary)
	if err != nil || info.Mode().Perm() != fixture.originalMode {
		t.Fatal("original binary permissions were not preserved")
	}
}

func startProtectedFixtureChildren(t *testing.T, fixture *supervisedFixture) func() {
	t.Helper()
	var children []*ownedFixtureProcess
	for i := 0; i < 2; i++ {
		child := spawnFixture(t, fixture.controller.file, "protected", fixture.cfg.State)
		t.Cleanup(child.stop)
		children = append(children, child)
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		for {
			var identity ProcessIdentity
			if err := readJSON(child.readyPath, &identity); err == nil && identity.PID == child.identity.PID && identity.StartID == child.identity.StartID {
				break
			}
			if err := waitPoll(ctx, 15*time.Millisecond); err != nil {
				cancel()
				t.Fatal("protected customer/management fixture process did not start")
			}
		}
		cancel()
	}
	return func() {
		t.Helper()
		for _, child := range children {
			if !child.alive() {
				t.Fatal("upgrade/rollback signaled a protected customer/management process")
			}
		}
	}
}

func TestSupervisedUpgradeActualChildrenSuccess(t *testing.T) {
	fixture := newSupervisedFixture(t, "success")
	assertProtected := startProtectedFixtureChildren(t, fixture)
	defer assertProtected()
	ctx, cancel := context.WithCancel(context.Background())
	if err := fixture.runner.Apply(ctx, fixture.instruction, "v1.0.17"); err != nil {
		cancel()
		t.Fatalf("%v; helper: %s", err, fixture.helperDiagnostic())
	}
	cancel() // Cannot cancel the separately running helper's restart/health.
	tx := fixture.awaitResult(t)
	if tx.Phase != "succeeded" || !tx.AuthenticatedHealth || tx.Evidence == nil || tx.Evidence.PID == fixture.controller.oldPID {
		t.Fatalf("restart acceptance was confused with healthy activation: %s", tx.Phase)
	}
	body, _ := os.ReadFile(fixture.cfg.Binary)
	backup, _ := os.ReadFile(fixture.runner.backupPath())
	if !bytes.Equal(body, fixture.candidate) || !bytes.Equal(backup, fixture.original) {
		t.Fatal("candidate/precise prior backup mismatch")
	}
	if _, err := os.Stat(fixture.runner.activePath()); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("successful transaction was not cleaned up")
	}
	fixture.assertAgentProcesses(t, tx)
	fixture.assertPreserved(t)
}

func TestSupervisedUpgradeActualChildrenFailuresRestoreOriginal(t *testing.T) {
	for _, scenario := range []string{"exit-before-start", "hang-before-health", "exit-after-health", "unauthenticated-heartbeat", "restart-before-error", "restart-after-error"} {
		t.Run(scenario, func(t *testing.T) {
			fixture := newSupervisedFixture(t, scenario)
			assertProtected := startProtectedFixtureChildren(t, fixture)
			defer assertProtected()
			if err := fixture.runner.Apply(context.Background(), fixture.instruction, "v1.0.17"); err != nil {
				t.Fatalf("%v; unlinked file=%t; replaced state=%t; helper: %s", err, errors.Is(err, errUnlinkedUpgradeFile), errors.Is(err, errReplacedStateFile), fixture.helperDiagnostic())
			}
			tx := fixture.awaitResult(t)
			if tx.Phase != "restored-running" || tx.AuthenticatedHealth || tx.Evidence == nil || tx.Evidence.SHA256 != sha256HexBytes(fixture.original) {
				t.Fatalf("failed candidate not restored-running: %s", tx.Phase)
			}
			body, _ := os.ReadFile(fixture.cfg.Binary)
			if !bytes.Equal(body, fixture.original) {
				t.Fatal("precise original binary was not atomically restored")
			}
			fixture.assertAgentProcesses(t, tx)
			fixture.assertPreserved(t)
			fixture.controller.mu.Lock()
			before := fixture.controller.restarts
			fixture.controller.mu.Unlock()
			if err := fixture.runner.Apply(context.Background(), fixture.instruction, "v1.0.17"); !errors.Is(err, ErrUpgradeRejected) {
				t.Fatalf("failed instruction replay accepted: %v", err)
			}
			fixture.controller.mu.Lock()
			after := fixture.controller.restarts
			fixture.controller.mu.Unlock()
			if after != before || tx.CandidateRestarts > 2 || tx.RollbackRestarts > 2 {
				t.Fatal("restart/rollback loop exceeded its bound")
			}
		})
	}
}

func TestSupervisedUpgradeLegacyBootstrapActualPrepareChild(t *testing.T) {
	fixture := newSupervisedFixture(t, "success")
	request := filepath.Join(filepath.Dir(fixture.cfg.Binary), "bootstrap-request.json")
	if err := writeJSON(request, BootstrapRequest{CurrentVersion: "v1.0.17", ExpectedCurrentSHA256: sha256HexBytes(fixture.original), Instruction: fixture.instruction}); err != nil {
		t.Fatal(err)
	}
	fixture.cfg.RequestFile = request
	fixture.controller.mu.Lock()
	fixture.controller.cfg.RequestFile = request
	if err := writeJSON(fixture.controller.file, fixture.controller.cfg); err != nil {
		t.Fatal(err)
	}
	fixture.controller.mu.Unlock()
	preparer := spawnFixture(t, fixture.controller.file, "prepare", fixture.cfg.State)
	t.Cleanup(preparer.stop)
	select {
	case err := <-preparer.done:
		if err != nil {
			t.Fatal("authenticated legacy prepare child failed")
		}
	case <-time.After(13 * time.Second):
		t.Fatalf("legacy prepare was not bounded; helper: %s", fixture.helperDiagnostic())
	}
	// The prepare process is gone and the old child is stopped. Only the
	// independently installed helper can now reach healthy candidate evidence.
	tx := fixture.awaitResult(t)
	if tx.Phase != "succeeded" || !tx.AuthenticatedHealth {
		t.Fatal("first legacy bootstrap did not activate through the independent helper")
	}
	fixture.assertPreserved(t)
}

func TestSupervisorFailuresBeforeHandoffDoNotMutate(t *testing.T) {
	for _, scenario := range []string{"missing-helper", "candidate-as-helper", "helper-architecture", "bootstrap-old-changed", "launch-error"} {
		t.Run(scenario, func(t *testing.T) {
			fixture := newSupervisedFixture(t, scenario)
			switch scenario {
			case "missing-helper":
				fixture.runner.SupervisorRegistrationPath = filepath.Join(fixture.cfg.State, "missing.json")
			case "candidate-as-helper":
				var registered SupervisorRegistration
				_ = readJSON(fixture.cfg.Registration, &registered)
				registered.Signature = fixture.instruction.Signature
				if err := writeJSON(fixture.cfg.Registration, registered); err != nil {
					t.Fatal(err)
				}
			case "helper-architecture":
				var registered SupervisorRegistration
				_ = readJSON(fixture.cfg.Registration, &registered)
				registered.Architecture = "unknown"
				if err := writeJSON(fixture.cfg.Registration, registered); err != nil {
					t.Fatal(err)
				}
			case "bootstrap-old-changed":
				fixture.runner.ExpectedCurrentSHA256 = strings.Repeat("0", 64)
			}
			if err := fixture.runner.Apply(context.Background(), fixture.instruction, "v1.0.17"); err == nil {
				t.Fatal("unprotected/mismatched preparation accepted")
			}
			body, _ := os.ReadFile(fixture.cfg.Binary)
			if !bytes.Equal(body, fixture.original) {
				t.Fatal("handoff failure modified original")
			}
			fixture.controller.mu.Lock()
			restarts := fixture.controller.restarts
			fixture.controller.mu.Unlock()
			if restarts != 0 {
				t.Fatal("handoff failure restarted the old agent")
			}
			fixture.assertPreserved(t)
			if scenario == "launch-error" {
				if err := fixture.runner.Apply(context.Background(), fixture.instruction, "v1.0.17"); !errors.Is(err, ErrUpgradeInProgress) {
					t.Fatal("uncertain handoff was allowed to overwrite its original backup")
				}
			}
		})
	}
}

func TestCandidateHealthRejectsForgedStaleAndUnrelatedReceipts(t *testing.T) {
	fixture := newSupervisedFixture(t, "hang-before-health")
	// Build a non-executing private transaction for focused receipt checks.
	previous, _ := snapshot(fixture.cfg.Binary, defaultMaxDownloadBytes)
	cfgID, _ := snapshot(fixture.cfg.Config, maxStateBytes)
	id, _ := randomToken(16)
	challenge, _ := randomToken(32)
	tx := upgradeTransaction{Protocol: SupervisorProtocol, ID: id, Challenge: challenge, Instruction: fixture.instruction, CurrentVersion: "v1.0.17", ConfigPath: fixture.cfg.Config,
		Config: cfgID, Previous: previous, StartedAt: time.Now().Add(-time.Second).UnixMilli(), Deadline: time.Now().Add(time.Minute).UnixMilli()}
	process := ProcessIdentity{PID: 12345, StartID: "isolated-focused-receipt", SHA256: sha256HexBytes(fixture.candidate)}
	valid := healthReceipt{Protocol: "payincus/agent-upgrade-health/v1", ID: id, Challenge: challenge, AgentID: "o10-fixture-only", Version: "1.0.18", Process: process, ReceivedAt: time.Now().UnixMilli()}
	for _, scenario := range []string{"valid", "stale", "future", "challenge", "transaction", "pid", "start-id", "binary", "version", "agent", "mac"} {
		receipt := valid
		switch scenario {
		case "stale":
			receipt.ReceivedAt = tx.StartedAt - 1
		case "future":
			receipt.ReceivedAt = time.Now().Add(time.Minute).UnixMilli()
		case "challenge":
			receipt.Challenge = strings.Repeat("0", 64)
		case "transaction":
			receipt.ID = strings.Repeat("0", 32)
		case "pid":
			receipt.Process.PID++
		case "start-id":
			receipt.Process.StartID += "-reused"
		case "binary":
			receipt.Process.SHA256 = strings.Repeat("0", 64)
		case "version":
			receipt.Version = "1.0.19"
		case "agent":
			receipt.AgentID = "other-registration"
		}
		receipt.MAC = healthMAC(receipt, "o10-fixture-only-secret")
		if scenario == "mac" {
			receipt.MAC = strings.Repeat("0", 64)
		}
		if err := writeJSON(fixture.runner.healthPath(), receipt); err != nil {
			t.Fatal(err)
		}
		if err := fixture.runner.validHealth(&tx, process); (err == nil) != (scenario == "valid") {
			t.Fatalf("receipt %s: %v", scenario, err)
		}
	}
}

func TestUpgradeInvalidSignatureArchitectureOriginAndVersionNeverLaunch(t *testing.T) {
	for _, scenario := range []string{"signature", "architecture", "origin", "version", "sha", "redirect"} {
		t.Run(scenario, func(t *testing.T) {
			fixture := newSupervisedFixture(t, scenario)
			instruction := fixture.instruction
			switch scenario {
			case "signature":
				instruction.Signature = base64.StdEncoding.EncodeToString(make([]byte, ed25519.SignatureSize))
			case "architecture":
				instruction.Architecture = "unknown"
			case "origin":
				instruction.URL = "https://untrusted.invalid/candidate"
			case "version":
				instruction.Version = "v2"
			case "sha":
				instruction.SHA256 = strings.Repeat("0", 64)
			case "redirect":
				redirect := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.Header().Set("Location", "/other"); w.WriteHeader(302) }))
				defer redirect.Close()
				fixture.runner.HTTPClient = redirect.Client()
				fixture.runner.AllowedBaseURL = redirect.URL
				instruction.URL = redirect.URL + "/candidate"
			}
			if err := fixture.runner.Apply(context.Background(), instruction, "v1.0.17"); err == nil {
				t.Fatal("untrusted candidate accepted")
			}
			fixture.controller.mu.Lock()
			started := fixture.controller.helper != nil || fixture.controller.restarts != 0
			fixture.controller.mu.Unlock()
			if started {
				t.Fatal("untrusted candidate launched any supervisor/service action")
			}
			body, _ := os.ReadFile(fixture.cfg.Binary)
			if !bytes.Equal(body, fixture.original) {
				t.Fatal("untrusted candidate modified original")
			}
		})
	}
}

// Keep imports exercised in a deliberately bounded malformed-state fixture.
func TestSupervisorDuplicateApplyWhileCandidateIsUnhealthyKeepsOriginal(t *testing.T) {
	fixture := newSupervisedFixture(t, "hang-before-health")
	if err := fixture.runner.Apply(context.Background(), fixture.instruction, "v1.0.17"); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	var tx upgradeTransaction
	for {
		if err := readJSON(fixture.runner.activePath(), &tx); err == nil && tx.Phase == "checking" {
			break
		}
		if err := waitPoll(ctx, 15*time.Millisecond); err != nil {
			t.Fatal("candidate checking phase was not exercised")
		}
	}
	if err := fixture.runner.Apply(context.Background(), fixture.instruction, "v1.0.17"); !errors.Is(err, ErrUpgradeInProgress) {
		t.Fatalf("concurrent Apply accepted: %v", err)
	}
	if err := matchesFile(tx.OriginalPath, tx.Original, defaultMaxDownloadBytes); err != nil {
		t.Fatal("concurrent Apply replaced the exact prior binary")
	}
	result := fixture.awaitResult(t)
	if result.Phase != "restored-running" {
		t.Fatal("unhealthy concurrent candidate was not recovered")
	}
}

func TestSupervisorRollbackFailuresAreTerminalAndCannotReplay(t *testing.T) {
	for _, scenario := range []string{"rollback-start-error", "rollback-stop-error"} {
		t.Run(scenario, func(t *testing.T) {
			fixture := newSupervisedFixture(t, scenario)
			if err := fixture.runner.Apply(context.Background(), fixture.instruction, "v1.0.17"); err != nil {
				t.Fatalf("%v; helper: %s", err, fixture.helperDiagnostic())
			}
			fixture.controller.mu.Lock()
			child := fixture.controller.helper
			fixture.controller.mu.Unlock()
			select {
			case <-child.done:
			case <-time.After(12 * time.Second):
				t.Fatal("failed rollback did not reach its bounded terminal state")
			}
			var tx upgradeTransaction
			if err := readJSON(fixture.runner.activePath(), &tx); err != nil || tx.Phase != "rollback_failed" {
				t.Fatalf("rollback failure lost its durable journal: %s %v", tx.Phase, err)
			}
			if scenario == "rollback-start-error" {
				body, _ := os.ReadFile(fixture.cfg.Binary)
				if !bytes.Equal(body, fixture.original) || tx.RollbackRestarts != 2 {
					t.Fatal("old binary/restart bound not preserved")
				}
			} else if err := matchesFile(tx.OriginalPath, tx.Original, defaultMaxDownloadBytes); err != nil {
				t.Fatal("failed stop destroyed the exact original backup")
			}
			fixture.assertPreserved(t)
			fixture.controller.mu.Lock()
			beforeRestarts, beforeStops := fixture.controller.restarts, fixture.controller.stops
			fixture.controller.mu.Unlock()
			if err := fixture.runner.manager().StartSupervisor(context.Background()); err != nil {
				t.Fatal(err)
			}
			fixture.controller.mu.Lock()
			replay := fixture.controller.helper
			fixture.controller.mu.Unlock()
			select {
			case <-replay.done:
			case <-time.After(4 * time.Second):
				t.Fatal("terminal rollback journal replay did not exit")
			}
			fixture.controller.mu.Lock()
			afterRestarts, afterStops := fixture.controller.restarts, fixture.controller.stops
			fixture.controller.mu.Unlock()
			if beforeRestarts != afterRestarts || beforeStops != afterStops {
				t.Fatal("terminal rollback replay repeated service actions")
			}
			if err := fixture.runner.Apply(context.Background(), fixture.instruction, "v1.0.17"); !errors.Is(err, ErrUpgradeInProgress) {
				t.Fatal("unresolved rollback was overwritten by repeated Apply")
			}
		})
	}
}

func TestSupervisorInterruptedPreparationAndReplacementRecovery(t *testing.T) {
	for _, phase := range []string{"expired-preparation", "applying", "checking"} {
		t.Run(phase, func(t *testing.T) {
			fixture := newSupervisedFixture(t, "launch-error")
			if err := fixture.runner.Apply(context.Background(), fixture.instruction, "v1.0.17"); err == nil {
				t.Fatal("fixture failed to stop before handoff")
			}
			var tx upgradeTransaction
			if err := readJSON(fixture.runner.activePath(), &tx); err != nil {
				t.Fatal(err)
			}
			if phase == "expired-preparation" {
				tx.StartedAt = time.Now().Add(-11 * time.Second).UnixMilli()
				tx.Deadline = tx.StartedAt + supervisorTotalDeadline.Milliseconds()
			} else {
				tx.Phase = phase
			}
			if phase == "checking" {
				if err := os.Rename(tx.CandidatePath, tx.BinaryPath); err != nil {
					t.Fatal(err)
				}
			}
			if err := writeJSON(fixture.runner.activePath(), tx); err != nil {
				t.Fatal(err)
			}
			fixture.controller.mu.Lock()
			fixture.controller.helper = spawnFixture(t, fixture.controller.file, "helper", fixture.cfg.State)
			fixture.controller.mu.Unlock()
			result := fixture.awaitResult(t)
			expected := "aborted"
			if phase == "checking" {
				expected = "restored-running"
			}
			if result.Phase != expected {
				t.Fatalf("interruption %s: %s", phase, result.Phase)
			}
			body, _ := os.ReadFile(fixture.cfg.Binary)
			if !bytes.Equal(body, fixture.original) {
				t.Fatal("interrupted supervision did not preserve the precise original")
			}
			fixture.controller.mu.Lock()
			restarts := fixture.controller.restarts
			fixture.controller.mu.Unlock()
			if phase != "checking" && restarts != 0 {
				t.Fatal("failure before replacement unnecessarily restarted the original")
			}
			fixture.assertPreserved(t)
		})
	}
}

func TestUpgradePathsRejectSymbolicAndHardLinksBeforeMutation(t *testing.T) {
	for _, kind := range []string{"binary-hard-link", "helper-registration-hard-link", "backup-hard-link", "binary-symlink", "state-symlink"} {
		t.Run(kind, func(t *testing.T) {
			fixture := newSupervisedFixture(t, kind)
			alias := filepath.Join(filepath.Dir(fixture.cfg.Binary), "untrusted-link")
			switch kind {
			case "binary-hard-link":
				if err := os.Link(fixture.cfg.Binary, alias); err != nil {
					t.Skip("hard links unavailable")
				}
			case "helper-registration-hard-link":
				if err := os.Link(fixture.cfg.Registration, alias); err != nil {
					t.Skip("hard links unavailable")
				}
			case "backup-hard-link":
				if err := os.Link(fixture.cfg.Binary, fixture.runner.backupPath()); err != nil {
					t.Skip("hard links unavailable")
				}
			case "binary-symlink":
				if err := os.Symlink(fixture.cfg.Binary, alias); err != nil {
					t.Skip("symbolic links unavailable")
				}
				fixture.runner.BinaryPath = alias
			case "state-symlink":
				if err := os.Symlink(fixture.cfg.State, alias); err != nil {
					t.Skip("symbolic links unavailable")
				}
				fixture.runner.StateDir = alias
			}
			if err := fixture.runner.Apply(context.Background(), fixture.instruction, "v1.0.17"); err == nil {
				t.Fatal("linked update path accepted")
			}
			fixture.controller.mu.Lock()
			actions := fixture.controller.helper != nil || fixture.controller.restarts != 0
			fixture.controller.mu.Unlock()
			if actions {
				t.Fatal("unsafe linked path caused a service action")
			}
			body, _ := os.ReadFile(fixture.cfg.Binary)
			if !bytes.Equal(body, fixture.original) {
				t.Fatal("linked path check modified original")
			}
		})
	}
}

func TestSupervisorCapabilityIsInstalledIdentityNotServiceHealth(t *testing.T) {
	fixture := newSupervisedFixture(t, "success")
	capability := fixture.runner.SupervisorCapability()
	if capability.Protocol != SupervisorProtocol || !capability.Verified || !validToken(capability.SHA256, 32) {
		t.Fatal("installed supervisor capability not independently verified")
	}
	fixture.controller.mu.Lock()
	launched := fixture.controller.helper != nil
	fixture.controller.mu.Unlock()
	if launched {
		t.Fatal("capability query started a helper/service")
	}
	fixture.runner.SupervisorRegistrationPath = filepath.Join(fixture.cfg.State, "missing.json")
	missing := fixture.runner.SupervisorCapability()
	if missing.Verified || missing.Protocol != SupervisorProtocol || missing.SHA256 != strings.Repeat("0", 64) {
		t.Fatal("missing helper claimed an installed/running identity")
	}
}

func TestSupervisorStateReadGenericErrorsNeverRetry(t *testing.T) {
	path := filepath.Join(t.TempDir(), "active.json")
	if err := writeJSON(path, map[string]string{"phase": "prepared"}); err != nil {
		t.Fatal(err)
	}
	for _, kind := range []string{"permission", "generic-link-error", "closed-fd"} {
		t.Run(kind, func(t *testing.T) {
			calls := 0
			var state map[string]string
			err := readJSONWithOpener(path, &state, func(name string) (*os.File, error) {
				calls++
				switch kind {
				case "permission":
					return nil, os.ErrPermission
				case "generic-link-error":
					// Identical text is not the narrow internal retired-FD type.
					return nil, errors.New(errUnlinkedUpgradeFile.Error())
				default:
					file, err := openRegularNoFollow(name)
					if err != nil {
						return nil, err
					}
					if err := file.Close(); err != nil {
						t.Fatal(err)
					}
					return file, nil
				}
			})
			if err == nil || calls != 1 || state != nil {
				t.Fatalf("generic state error was retried/decoded: kind=%s calls=%d err=%v", kind, calls, err)
			}
		})
	}
}

func TestUpgradeStateSizeAndTrailingData(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	for _, body := range [][]byte{bytes.Repeat([]byte("x"), maxStateBytes+1), []byte(`{} {}`)} {
		if err := os.WriteFile(path, body, 0600); err != nil {
			t.Fatal(err)
		}
		var result map[string]any
		if err := readJSON(path, &result); err == nil {
			t.Fatal("malformed/unbounded state accepted")
		}
	}
	if _, err := readBoundedUpgradePayload(io.LimitReader(strings.NewReader("abc"), 3), 2, "fixture"); err == nil {
		t.Fatal("state bound failed")
	}
}
