package proxy

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/ownmesh/ownmesh/services/egress-agent/internal/logx"
	"github.com/ownmesh/ownmesh/services/egress-agent/internal/proxycfg"
)

func fakeChildSpec(t *testing.T, role, marker string, extraEnv ...string) proxycfg.ChildSpec {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	env := []string{"EGRESS_FAKE_CHILD=1", "EGRESS_FAKE_ROLE=" + role, "EGRESS_FAKE_MARKER=" + marker}
	env = append(env, extraEnv...)
	return proxycfg.ChildSpec{
		Name: role, Path: exe,
		Args: []string{"-test.run=^TestEgressProxyFakeChild$"},
		Env:  env, Dir: t.TempDir(),
	}
}

func newTestManager(t *testing.T, specs []proxycfg.ChildSpec) *Manager {
	t.Helper()
	m := NewManager(specs, logx.New(os.Stderr, "test", logx.LevelError))
	m.restartMin = 30 * time.Millisecond
	m.restartMax = 80 * time.Millisecond
	m.stopGrace = 400 * time.Millisecond
	t.Cleanup(func() { _ = m.Stop(context.Background()) })
	return m
}

func waitStatus(t *testing.T, m *Manager, timeout time.Duration, cond func([]string, map[string]int, map[string]uint64) bool) []string {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for {
		sts := m.Status()
		running := map[string]int{}
		restarts := map[string]uint64{}
		var names []string
		for _, s := range sts {
			names = append(names, s.Name)
			if s.Running {
				running[s.Name] = s.PID
			}
			restarts[s.Name] = s.Restarts
		}
		if cond(names, running, restarts) {
			return names
		}
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for manager status condition: %+v", sts)
		}
		time.Sleep(15 * time.Millisecond)
	}
}

func TestManagerStartStatusStop(t *testing.T) {
	marker := filepath.Join(t.TempDir(), "marker.log")
	m := newTestManager(t, []proxycfg.ChildSpec{fakeChildSpec(t, "hy2", marker), fakeChildSpec(t, "gost", marker)})
	if err := m.Start(); err != nil {
		t.Fatalf("Start: %v", err)
	}
	waitForFileContains(t, marker, "start hy2", 5*time.Second)
	waitForFileContains(t, marker, "start gost", 5*time.Second)
	waitStatus(t, m, 5*time.Second, func(_ []string, running map[string]int, _ map[string]uint64) bool {
		return running["hy2"] > 0 && running["gost"] > 0
	})
	if !m.Healthy() {
		t.Fatal("manager should be healthy with both children running")
	}
	sts := m.Status()
	if len(sts) != 2 || sts[0].Name != "hy2" || sts[1].Name != "gost" || !sts[0].Running || !sts[1].Running || sts[0].PID == 0 {
		t.Fatalf("unexpected status: %+v", sts)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := m.Stop(ctx); err != nil {
		t.Fatalf("Stop: %v", err)
	}
	for _, s := range m.Status() {
		if s.Running {
			t.Fatalf("child %s still running after Stop", s.Name)
		}
	}
	if m.Healthy() {
		t.Fatal("manager must not be healthy after Stop")
	}
	if runtime.GOOS != "windows" {
		waitForFileContains(t, marker, "term hy2", 2*time.Second)
	}
	// Start again after Stop.
	marker2 := filepath.Join(t.TempDir(), "marker2.log")
	m2 := newTestManager(t, []proxycfg.ChildSpec{fakeChildSpec(t, "hy2", marker2)})
	if err := m2.Start(); err != nil {
		t.Fatalf("second manager Start: %v", err)
	}
	waitForFileContains(t, marker2, "start hy2", 5*time.Second)
	_ = m2.Stop(context.Background())
}

func TestManagerDoesNotInheritEnvironment(t *testing.T) {
	t.Setenv("OWNMESH_TEST_PARENT", "present")
	marker := filepath.Join(t.TempDir(), "marker.log")
	m := newTestManager(t, []proxycfg.ChildSpec{fakeChildSpec(t, "gost", marker)})
	if err := m.Start(); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(waitForFileContains(t, marker, "start gost", 5*time.Second), "inherited") {
		t.Fatal("child inherited ambient environment")
	}
}

func TestManagerRestartsUnexpectedExit(t *testing.T) {
	marker := filepath.Join(t.TempDir(), "marker.log")
	spec := fakeChildSpec(t, "hy2", marker, "EGRESS_FAKE_EXIT_NOW=1")
	m := newTestManager(t, []proxycfg.ChildSpec{spec})
	if err := m.Start(); err != nil {
		t.Fatalf("Start: %v", err)
	}
	waitStatus(t, m, 5*time.Second, func(_ []string, _ map[string]int, restarts map[string]uint64) bool {
		return restarts["hy2"] >= 2
	})
	sts := m.Status()
	if sts[0].Restarts < 2 || sts[0].LastExit == "" {
		t.Fatalf("expected restart counter and last exit: %+v", sts[0])
	}
	_ = m.Stop(context.Background())
}

func TestManagerSignalAllAndRestartAll(t *testing.T) {
	marker := filepath.Join(t.TempDir(), "marker.log")
	m := newTestManager(t, []proxycfg.ChildSpec{fakeChildSpec(t, "hy2", marker), fakeChildSpec(t, "gost", marker)})
	if err := m.Start(); err != nil {
		t.Fatal(err)
	}
	waitForFileContains(t, marker, "start hy2", 5*time.Second)
	waitForFileContains(t, marker, "start gost", 5*time.Second)
	waitStatus(t, m, 5*time.Second, func(_ []string, running map[string]int, _ map[string]uint64) bool {
		return running["hy2"] > 0 && running["gost"] > 0
	})
	oldPIDs := map[string]int{}
	for _, s := range m.Status() {
		oldPIDs[s.Name] = s.PID
	}
	if runtime.GOOS != "windows" {
		if err := m.SignalAll(sigHUP); err != nil {
			t.Fatalf("SignalAll: %v", err)
		}
		waitForFileContains(t, marker, "hup hy2", 3*time.Second)
		waitForFileContains(t, marker, "hup gost", 3*time.Second)
	} else {
		if err := m.SignalAll(sigHUP); err == nil {
			t.Fatal("SignalAll should report POSIX signal unsupported on Windows")
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := m.RestartAll(ctx); err != nil {
		t.Fatalf("RestartAll: %v", err)
	}
	waitStatus(t, m, 5*time.Second, func(_ []string, running map[string]int, _ map[string]uint64) bool {
		return running["hy2"] > 0 && running["hy2"] != oldPIDs["hy2"] && running["gost"] > 0 && running["gost"] != oldPIDs["gost"]
	})
}

func TestCheckBinariesErrorsAreClear(t *testing.T) {
	dir := t.TempDir()
	missing := filepath.Join(dir, "no-such-binary")
	err := CheckBinaries([]proxycfg.ChildSpec{{Name: "hy2", Path: missing}})
	if err == nil || !strings.Contains(err.Error(), "hy2") || !strings.Contains(err.Error(), missing) {
		t.Fatalf("missing binary error not clear: %v", err)
	}
	if err := CheckBinaries([]proxycfg.ChildSpec{{Name: "gost", Path: dir}}); err == nil || !strings.Contains(err.Error(), "directory") {
		t.Fatalf("directory binary error not clear: %v", err)
	}
	if runtime.GOOS != "windows" {
		nonExec := filepath.Join(dir, "not-exec")
		if werr := os.WriteFile(nonExec, []byte("#!/bin/sh\n"), 0o600); werr != nil {
			t.Fatal(werr)
		}
		if err := CheckBinaries([]proxycfg.ChildSpec{{Name: "gost", Path: nonExec}}); err == nil || !strings.Contains(err.Error(), "not executable") {
			t.Fatalf("non-executable binary error not clear: %v", err)
		}
	}
	m := newTestManager(t, []proxycfg.ChildSpec{{Name: "hy2", Path: missing}})
	if err := m.Start(); err == nil {
		t.Fatal("Start with missing binary must fail")
	}
	for _, s := range m.Status() {
		if s.Running {
			t.Fatal("no child should be running after failed Start")
		}
	}
}
