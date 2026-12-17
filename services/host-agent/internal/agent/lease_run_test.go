// SPDX-License-Identifier: GPL-3.0-or-later

package agent_test

import (
	"context"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/pkg/sftp"
	"golang.org/x/crypto/ssh"
)

func waitUntil(t *testing.T, timeout time.Duration, what string, condition func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if condition() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", what)
}

func runManagerLifecycle(t *testing.T, h *harness) {
	t.Helper()
	before := h.fetches.Load()
	ctx, cancel := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		h.manager.Run(ctx)
	}()
	t.Cleanup(func() {
		cancel()
		done := make(chan struct{})
		go func() {
			wg.Wait()
			close(done)
		}()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
		}
	})
	// Confirm the manager's own initial fetch/poll path is running before a
	// test opens channels or advances the fake clock.
	waitUntil(t, 3*time.Second, "Manager.Run initial policy fetch", func() bool {
		return h.fetches.Load() > before
	})
}

func waitAuditCount(t *testing.T, h *harness, count int, match func(event, code, detail, reason string) bool) {
	t.Helper()
	waitUntil(t, 4*time.Second, "audit event", func() bool {
		n := 0
		for _, ev := range h.audit.Events() {
			if match(ev.Event, ev.Code, ev.Detail, ev.Reason) {
				n++
			}
		}
		return n >= count
	})
}

func openLiveSFTP(t *testing.T, h *harness, dev device) (*ssh.Client, *sftp.Client) {
	t.Helper()
	client, err := h.dialDev(dev)
	if err != nil {
		t.Fatalf("dial for sftp: %v", err)
	}
	t.Cleanup(func() { _ = client.Close() })
	sc, err := sftp.NewClient(client)
	if err != nil {
		t.Fatalf("sftp client: %v", err)
	}
	t.Cleanup(func() { _ = sc.Close() })
	entries, err := sc.ReadDir("Documents")
	if err != nil {
		t.Fatalf("initial sftp read: %v", err)
	}
	found := false
	for _, entry := range entries {
		if entry.Name() == "hello.txt" {
			found = true
			break
		}
	}
	if !found {
		t.Fatal("initial sftp read did not return the fixture file")
	}
	return client, sc
}

func assertChannelAndAuthDenied(t *testing.T, h *harness, existing *ssh.Client, sc *sftp.Client) {
	t.Helper()
	if h.manager.Current() != nil {
		t.Fatal("policy lease unexpectedly present while refresh is blocked")
	}
	if c, err := h.dialDev(h.devA); err == nil {
		_ = c.Close()
		t.Fatal("new SSH authentication accepted without a verified fresh lease")
	}
	if ch, _, err := existing.OpenChannel("session", nil); err == nil {
		_ = ch.Close()
		t.Fatal("new SSH channel accepted without a verified fresh lease")
	}
	waitUntil(t, 2*time.Second, "closed sftp I/O", func() bool {
		_, err := sc.ReadDir("Documents")
		return err != nil
	})
}

func TestManagerRunDeadlineClosesOpenSSHChannel(t *testing.T) {
	for _, tc := range []struct {
		name         string
		ttl          time.Duration
		pollInterval time.Duration
		watchdog     time.Duration
		advance      time.Duration
	}{
		{name: "default_120s", ttl: 120 * time.Second, pollInterval: 150 * time.Millisecond, watchdog: 120 * time.Millisecond, advance: 121 * time.Second},
		{name: "max_300s_partition", ttl: 300 * time.Second, pollInterval: 100 * time.Millisecond, watchdog: 100 * time.Millisecond, advance: 301 * time.Second},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newHarnessWithOptions(t, nil, "", harnessOptions{
				policyTTL: tc.ttl, pollInterval: tc.pollInterval, watchdog: tc.watchdog, suspendInclusive: true,
			})
			h.fetch()
			if lease := h.manager.Current(); lease == nil || lease.SignedDuration != tc.ttl {
				t.Fatalf("initial lease mismatch: %+v", lease)
			}
			// Partition: every refresh fails while the Run watchdog/poll loop is
			// active. No test code calls CheckDeadline.
			h.setFail(http.StatusServiceUnavailable)
			runManagerLifecycle(t, h)
			attemptsBefore := h.fetches.Load()
			client, sc := openLiveSFTP(t, h, h.devA)
			if _, err := sc.Stat("Documents/hello.txt"); err != nil {
				t.Fatalf("pre-expiry sftp stat: %v", err)
			}
			// Simulate the monotonic deadline passing. The manager's own Run
			// loop must detect it and close the real subsystem channel.
			h.advanceWall(tc.advance)
			h.clock.Add(tc.advance)
			waitAuditCount(t, h, 1, func(event, code, _, _ string) bool {
				return event == "lease_expired" && code == "lease_expired"
			})
			waitUntil(t, 4*time.Second, "real SFTP channel close audit", func() bool {
				for _, ev := range h.audit.Events() {
					if ev.Event == "channel_close" && ev.Detail == "sftp" && ev.Reason == "lease_expired" {
						return true
					}
				}
				return false
			})
			if h.manager.Current() != nil {
				t.Fatal("lease still current after automatic deadline enforcement")
			}
			assertChannelAndAuthDenied(t, h, client, sc)
			waitUntil(t, 2*time.Second, "Manager.Run partition refresh attempts", func() bool {
				return h.fetches.Load() > attemptsBefore
			})

			// A fresh verified fetch restores authorization; no stale lease is reused.
			h.setFail(0)
			waitUntil(t, 4*time.Second, "fresh lease after partition", func() bool {
				return h.manager.Current() != nil
			})
			_, recoveredSc := openLiveSFTP(t, h, h.devA)
			if _, err := recoveredSc.Stat("Documents/hello.txt"); err != nil {
				t.Fatalf("sftp after fresh lease: %v", err)
			}
		})
	}
}

func TestManagerRunClosesIdleChannelDuringBlockedRefresh(t *testing.T) {
	for _, tc := range []struct {
		name      string
		inclusive bool
		elapsed   time.Duration
		reason    string
	}{
		{"deadline", true, 121 * time.Second, "lease_expired"},
		{"fallback_resume", false, time.Second, "resume_requires_refresh"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newHarnessWithOptions(t, nil, "", harnessOptions{
				pollInterval: 30 * time.Second, watchdog: 50 * time.Millisecond, suspendInclusive: tc.inclusive,
			})
			h.fetch()
			client, sc := openLiveSFTP(t, h, h.devA)
			release := make(chan struct{})
			h.grantsMu.Lock()
			h.hold = release
			h.grantsMu.Unlock()
			runManagerLifecycle(t, h)
			// Advance wall time within verification skew, with the fetch still
			// outstanding. No Current(), new I/O or test-driven deadline checks.
			h.advanceWall(121 * time.Second)
			h.clock.Add(tc.elapsed)
			waitUntil(t, 2*time.Second, "idle SFTP close before the 5s HTTP timeout", func() bool {
				for _, ev := range h.audit.Events() {
					if ev.Event == "channel_close" && ev.Detail == "sftp" && ev.Reason == tc.reason {
						return true
					}
				}
				return false
			})
			close(release)
			waitUntil(t, 2*time.Second, "pre-expiry request rejected", func() bool {
				if tc.inclusive {
					return h.audit.HasMatch("lease_expired", "lease_already_expired")
				}
				return h.audit.HasMatch("policy_fetch_failed", "resume_requires_refresh")
			})
			assertChannelAndAuthDenied(t, h, client, sc)
			h.fetch()
			openLiveSFTP(t, h, h.devA)
		})
	}
}

func TestManagerRunFallbackResumeClosesOpenSSHChannelUntilRefresh(t *testing.T) {
	h := newHarnessWithOptions(t, nil, "", harnessOptions{
		policyTTL: 120 * time.Second, pollInterval: 150 * time.Millisecond, watchdog: 100 * time.Millisecond,
		suspendInclusive: false,
	})
	h.fetch()
	h.setFail(http.StatusServiceUnavailable)
	runManagerLifecycle(t, h)
	client, sc := openLiveSFTP(t, h, h.devA)

	// Simulate suspend/resume on a platform whose monotonic clock excludes
	// suspend time: wall jumps an hour while monotonic advances 1s, still far
	// short of the 120s lease deadline.
	h.advanceWall(time.Hour)
	h.clock.Add(time.Second)
	waitAuditCount(t, h, 1, func(event, code, _, reason string) bool {
		return event == "lease_expired" && code == "resume_detected" && strings.Contains(reason, "resume_requires_refresh")
	})
	waitAuditCount(t, h, 1, func(event, _, detail, reason string) bool {
		return event == "channel_close" && detail == "sftp" && strings.Contains(reason, "resume_requires_refresh")
	})
	if h.manager.Current() != nil {
		t.Fatal("fallback resume left a stale lease active")
	}

	// Refresh is blocked, so I/O must stay closed until a fresh verified fetch.
	assertChannelAndAuthDenied(t, h, client, sc)
	time.Sleep(350 * time.Millisecond)
	assertChannelAndAuthDenied(t, h, client, sc)

	h.setFail(0)
	waitUntil(t, 4*time.Second, "fresh lease after fallback resume", func() bool {
		return h.manager.Current() != nil
	})
	_, fresh := openLiveSFTP(t, h, h.devA)
	if _, err := fresh.Stat("Documents/hello.txt"); err != nil {
		t.Fatalf("sftp after fresh lease: %v", err)
	}
}
