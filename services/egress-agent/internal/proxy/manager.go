// Package proxy implements the egress-proxy runtime: child-process
// supervision (Hysteria 2, GOST), TLS reload handling over control.sock and
// process status reporting.
package proxy

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/ownmesh/ownmesh/services/egress-agent/internal/logx"
	"github.com/ownmesh/ownmesh/services/egress-agent/internal/proxycfg"
	"github.com/ownmesh/ownmesh/services/egress-agent/internal/proxyctl"
)

// Manager supervises upstream child processes (one per ChildSpec).
type Manager struct {
	specs       []proxycfg.ChildSpec
	logger      *logx.Logger
	restartMin  time.Duration
	restartMax  time.Duration
	stopGrace   time.Duration
	Stdout      io.Writer
	Stderr      io.Writer

	mu       sync.Mutex
	children map[string]*child
	stopping bool
	wg       sync.WaitGroup
}

type child struct {
	spec     proxycfg.ChildSpec
	mu       sync.Mutex
	cmd      *exec.Cmd
	running  bool
	pid      int
	restarts uint64
	lastExit string
	stop     bool
}

// NewManager creates a Manager for specs.
func NewManager(specs []proxycfg.ChildSpec, logger *logx.Logger) *Manager {
	if logger == nil {
		logger = logx.New(nil, "egress-proxy", logx.LevelInfo)
	}
	m := &Manager{
		specs:      append([]proxycfg.ChildSpec(nil), specs...),
		logger:     logger,
		restartMin: 500 * time.Millisecond,
		restartMax: 15 * time.Second,
		stopGrace:  5 * time.Second,
		Stdout:     os.Stdout,
		Stderr:     os.Stderr,
		children:   map[string]*child{},
	}
	for _, s := range m.specs {
		if _, dup := m.children[s.Name]; dup {
			continue
		}
		m.children[s.Name] = &child{spec: s}
	}
	return m
}

// CheckBinaries verifies all configured binaries exist and are executable
// before anything is started, returning clear per-binary errors.
func CheckBinaries(specs []proxycfg.ChildSpec) error {
	var errs []error
	for _, s := range specs {
		if s.Path == "" {
			errs = append(errs, fmt.Errorf("%s: empty binary path", s.Name))
			continue
		}
		info, err := os.Stat(s.Path)
		if err != nil {
			errs = append(errs, fmt.Errorf("%s binary %q not available: %v", s.Name, s.Path, err))
			continue
		}
		if info.IsDir() {
			errs = append(errs, fmt.Errorf("%s binary %q is a directory", s.Name, s.Path))
			continue
		}
		if runtime.GOOS == "windows" {
			// Windows has no POSIX execute bits; require an executable extension.
			switch strings.ToLower(filepath.Ext(s.Path)) {
			case ".exe", ".com", ".bat", ".cmd":
			default:
				errs = append(errs, fmt.Errorf("%s binary %q is not executable (expected .exe)", s.Name, s.Path))
			}
		} else if info.Mode().Perm()&0o111 == 0 {
			errs = append(errs, fmt.Errorf("%s binary %q is not executable", s.Name, s.Path))
		}
	}
	if len(errs) > 0 {
		return fmt.Errorf("upstream binaries unavailable: %w", errors.Join(errs...))
	}
	return nil
}

// Start launches every child. If any child fails to start, already started
// children are stopped and the error is returned (fail closed).
func (m *Manager) Start() error {
	m.mu.Lock()
	m.stopping = false
	m.mu.Unlock()
	if err := CheckBinaries(m.specs); err != nil {
		return err
	}
	for _, spec := range m.specs {
		ch := m.children[spec.Name]
		if err := m.startChild(ch); err != nil {
			_ = m.Stop(context.Background())
			return fmt.Errorf("start %s: %w", spec.Name, err)
		}
	}
	return nil
}

func (m *Manager) startChild(ch *child) error {
	ch.mu.Lock()
	if ch.running {
		ch.mu.Unlock()
		return nil
	}
	cmd := exec.Command(ch.spec.Path, ch.spec.Args...)
	if ch.spec.Dir != "" {
		cmd.Dir = ch.spec.Dir
	}
	// Pinned binaries and helpers use absolute paths. Pass only the approved
	// settings, never ambient credentials, proxies, or upstream debug flags.
	cmd.Env = append([]string{}, ch.spec.Env...)
	cmd.Stdout = m.Stdout
	cmd.Stderr = m.Stderr
	ch.stop = false
	if err := cmd.Start(); err != nil {
		ch.mu.Unlock()
		return err
	}
	ch.cmd = cmd
	ch.running = true
	ch.pid = cmd.Process.Pid
	ch.mu.Unlock()
	m.logger.Info("upstream child started", "child", ch.spec.Name, "pid", cmd.Process.Pid)

	m.wg.Add(1)
	go m.supervise(ch, cmd)
	return nil
}

func (m *Manager) supervise(ch *child, cmd *exec.Cmd) {
	defer m.wg.Done()
	err := cmd.Wait()
	exitDesc := "exit 0"
	if err != nil {
		exitDesc = err.Error()
	}
	m.mu.Lock()
	stopping := m.stopping
	m.mu.Unlock()
	ch.mu.Lock()
	intentional := ch.stop || stopping
	ch.running = false
	ch.pid = 0
	ch.lastExit = exitDesc
	ch.mu.Unlock()
	if intentional {
		m.logger.Info("upstream child stopped", "child", ch.spec.Name, "result", exitDesc)
		return
	}
	m.logger.Error("upstream child exited unexpectedly; restarting", "child", ch.spec.Name, "result", exitDesc)

	backoff := m.restartMin
	for {
		t := time.NewTimer(backoff)
		select {
		case <-t.C:
		}
		m.mu.Lock()
		if m.stopping {
			m.mu.Unlock()
			return
		}
		m.mu.Unlock()
		ch.mu.Lock()
		if ch.stop {
			ch.mu.Unlock()
			return
		}
		ch.restarts++
		ch.mu.Unlock()
		if serr := m.startChild(ch); serr == nil {
			return
		} else {
			m.logger.Error("upstream child restart failed", "child", ch.spec.Name, "error", serr.Error())
		}
		if backoff < m.restartMax {
			backoff *= 2
			if backoff > m.restartMax {
				backoff = m.restartMax
			}
		}
	}
}

// Stop terminates all children gracefully and waits for supervision to end.
func (m *Manager) Stop(ctx context.Context) error {
	m.mu.Lock()
	m.stopping = true
	m.mu.Unlock()
	for _, ch := range m.children {
		ch.mu.Lock()
		ch.stop = true
		cmd := ch.cmd
		running := ch.running
		ch.mu.Unlock()
		if running && cmd != nil && cmd.Process != nil {
			_ = cmd.Process.Signal(os.Interrupt)
		}
	}
	done := make(chan struct{})
	go func() {
		m.wg.Wait()
		close(done)
	}()
	grace := m.stopGrace
	if deadline, ok := ctx.Deadline(); ok {
		if d := time.Until(deadline); d < grace {
			grace = d
		}
	}
	if grace < 100*time.Millisecond {
		grace = 100 * time.Millisecond
	}
	select {
	case <-done:
		return nil
	case <-time.After(grace):
	}
	// Force kill survivors.
	for _, ch := range m.children {
		ch.mu.Lock()
		cmd := ch.cmd
		ch.mu.Unlock()
		if cmd != nil && cmd.Process != nil {
			_ = cmd.Process.Kill()
		}
	}
	select {
	case <-done:
	case <-time.After(2 * time.Second):
	}
	return nil
}

// RestartAll stops and restarts every child (reload mode "restart").
func (m *Manager) RestartAll(ctx context.Context) error {
	// Preserve intentional restart semantics: mark stopping, then clear it.
	if err := m.Stop(ctx); err != nil {
		return err
	}
	return m.Start()
}

// SignalAll sends sig to every running child.
func (m *Manager) SignalAll(sig os.Signal) error {
	var errs []error
	for _, ch := range m.children {
		ch.mu.Lock()
		cmd := ch.cmd
		running := ch.running
		name := ch.spec.Name
		ch.mu.Unlock()
		if !running || cmd == nil || cmd.Process == nil {
			errs = append(errs, fmt.Errorf("%s: not running", name))
			continue
		}
		if err := signalProcess(cmd, sig); err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", name, err))
		}
	}
	if len(errs) > 0 {
		return errors.Join(errs...)
	}
	return nil
}

// Status returns the current child status list in spec order.
func (m *Manager) Status() []proxyctl.ChildStatus {
	out := make([]proxyctl.ChildStatus, 0, len(m.specs))
	for _, spec := range m.specs {
		ch, ok := m.children[spec.Name]
		if !ok {
			continue
		}
		ch.mu.Lock()
		out = append(out, proxyctl.ChildStatus{
			Name: spec.Name, Running: ch.running, PID: ch.pid, Restarts: ch.restarts, LastExit: ch.lastExit,
		})
		ch.mu.Unlock()
	}
	return out
}

// Healthy reports whether every configured child is currently running.
func (m *Manager) Healthy() bool {
	for _, st := range m.Status() {
		if !st.Running {
			return false
		}
	}
	return len(m.Status()) > 0
}
