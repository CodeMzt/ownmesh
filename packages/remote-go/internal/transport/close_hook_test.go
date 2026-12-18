// SPDX-License-Identifier: GPL-3.0-or-later

package transport

import (
	"context"
	"sync"
	"testing"
	"time"
)

func TestCloseCallsHookOnceAndDestroyCallsAllHooks(t *testing.T) {
	e := NewEngine()
	h1 := mustOpen(t, e, "")
	h2 := mustOpen(t, e, "")
	s1, _ := e.lookup(h1)
	s2, _ := e.lookup(h2)
	var mu sync.Mutex
	calls := map[uint64]int{}
	s1.SetOnClose(func() {
		mu.Lock()
		calls[h1]++
		mu.Unlock()
	})
	s2.SetOnClose(func() {
		mu.Lock()
		calls[h2]++
		mu.Unlock()
	})
	if !envOK(t, e.Close(h1)) {
		t.Fatal("close h1 failed")
	}
	if envOK(t, e.Close(h1)) {
		t.Fatal("second close should not succeed")
	}
	e.Destroy()
	e.Destroy()
	mu.Lock()
	defer mu.Unlock()
	if calls[h1] != 1 {
		t.Fatalf("h1 hook calls = %d, want 1", calls[h1])
	}
	if calls[h2] != 1 {
		t.Fatalf("h2 hook calls = %d, want 1", calls[h2])
	}
}

func TestCloseCancelSignalAndNoDeadlockWithBlockedReader(t *testing.T) {
	e := NewEngine()
	h := mustOpen(t, e, "")
	s, _ := e.lookup(h)
	// Register a handler that holds callMu until released.
	entered := make(chan struct{})
	release := make(chan struct{})
	if err := e.RegisterOp("w2.block", func(ctx context.Context, call *CallContext) (map[string]any, error) {
		close(entered)
		<-release
		return map[string]any{"done": true}, nil
	}); err != nil {
		t.Fatal(err)
	}
	callDone := make(chan struct{})
	go func() {
		e.Call(h, callReq("w2.block", ""), nil)
		close(callDone)
	}()
	<-entered

	// PublishFrame blocks waiting for callMu (simulating a reader).
	pubDone := make(chan error, 1)
	go func() {
		_, err := e.PublishFrame(h, 1, 1, []byte{1, 2, 3, 255}, nil)
		pubDone <- err
	}()
	time.Sleep(10 * time.Millisecond)

	hookCalls := 0
	var hookMu sync.Mutex
	s.SetOnClose(func() {
		hookMu.Lock()
		hookCalls++
		hookMu.Unlock()
	})
	closeDone := make(chan struct{})
	go func() {
		e.Close(h)
		close(closeDone)
	}()
	// The cancel signal must be observable before callMu is available.
	select {
	case <-s.Done():
	case <-time.After(2 * time.Second):
		t.Fatal("close did not trigger cancellation before callMu")
	}
	select {
	case <-closeDone:
		t.Fatal("close returned while callMu was still held")
	default:
	}
	close(release)
	select {
	case <-callDone:
	case <-time.After(2 * time.Second):
		t.Fatal("blocked call did not finish")
	}
	select {
	case <-closeDone:
	case <-time.After(2 * time.Second):
		t.Fatal("close deadlocked with blocked publish")
	}
	select {
	case err := <-pubDone:
		if err != nil && CodeOf(err) != CodeHandleStale {
			t.Fatalf("blocked publish err = %v, want nil or handle_stale", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("publish did not return")
	}
	hookMu.Lock()
	got := hookCalls
	hookMu.Unlock()
	if got != 1 {
		t.Fatalf("hook calls = %d, want 1", got)
	}
}

func TestCloseWhileCallbackBlocksDoesNotDeadlock(t *testing.T) {
	e := NewEngine()
	h := mustOpen(t, e, "")
	s, _ := e.lookup(h)
	block := make(chan struct{})
	entered := make(chan struct{})
	if !envOK(t, e.SetCallback(h, func(CallbackEvent) {
		close(entered)
		<-block
	})) {
		t.Fatal("set callback failed")
	}
	pubDone := make(chan struct{})
	go func() {
		_, _ = e.PublishFrame(h, 1, 1, []byte{1, 2, 3, 255}, nil)
		close(pubDone)
	}()
	select {
	case <-entered:
	case <-time.After(2 * time.Second):
		t.Fatal("callback was not invoked")
	}
	hookCalls := 0
	var mu sync.Mutex
	s.SetOnClose(func() {
		mu.Lock()
		hookCalls++
		mu.Unlock()
	})
	closed := make(chan struct{})
	go func() {
		e.Close(h)
		close(closed)
	}()
	select {
	case <-closed:
	case <-time.After(2 * time.Second):
		t.Fatal("close deadlocked with blocked callback")
	}
	close(block)
	select {
	case <-pubDone:
	case <-time.After(2 * time.Second):
		t.Fatal("publish did not return")
	}
	mu.Lock()
	defer mu.Unlock()
	if hookCalls != 1 {
		t.Fatalf("hook calls = %d, want 1", hookCalls)
	}
}

func TestClaimOpenOnce(t *testing.T) {
	e := NewEngine()
	h := mustOpen(t, e, "")
	s, _ := e.lookup(h)
	if !s.ClaimOpen() {
		t.Fatal("first ClaimOpen failed")
	}
	if s.ClaimOpen() {
		t.Fatal("second ClaimOpen succeeded")
	}
}
