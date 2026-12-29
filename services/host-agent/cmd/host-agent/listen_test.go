package main

import (
	"context"
	"errors"
	"net"
	"os"
	"syscall"
	"testing"
	"time"
)

func TestListenOnMeshWaitsForConfiguredIP(t *testing.T) {
	for _, address := range []string{"100.64.0.8:22380", "[fd7a:115c:a1e0::8]:22380"} {
		t.Run(address, func(t *testing.T) {
			t.Parallel()
			attempts := 0
			expected := &struct{ net.Listener }{}
			bind := func(network, addr string) (net.Listener, error) {
				attempts++
				if network != "tcp" || addr != address {
					t.Fatalf("changed listener to %s %s", network, addr)
				}
				if attempts == 1 {
					return nil, &net.OpError{Op: "listen", Err: os.NewSyscallError("bind", addressUnavailable)}
				}
				return expected, nil
			}
			ln, err := listenOnMesh(t.Context(), address, bind, 5*time.Second)
			if err != nil || ln != expected || attempts != 2 {
				t.Fatalf("listener=%v attempts=%d err=%v", ln, attempts, err)
			}
		})
	}
}

func TestListenOnMeshFailsFast(t *testing.T) {
	for _, tc := range []struct {
		address string
		err     error
	}{
		{"100.64.0.8:22380", syscall.EADDRINUSE},
		{"100.64.0.8:22380", syscall.EACCES},
		{"not-an-ip:22380", addressUnavailable},
		{"0.0.0.0:22380", addressUnavailable},
	} {
		_, err := listenOnMesh(t.Context(), tc.address, func(_, _ string) (net.Listener, error) {
			return nil, tc.err
		}, 0)
		if err != tc.err {
			t.Fatalf("unexpected wait for %s (%v): %v", tc.address, tc.err, err)
		}
	}
}

func TestListenOnMeshWaitStops(t *testing.T) {
	for _, budget := range []time.Duration{time.Millisecond, time.Minute} {
		ctx, cancel := context.WithCancel(t.Context())
		attempts := 0
		_, err := listenOnMesh(ctx, "100.64.0.8:22380", func(_, _ string) (net.Listener, error) {
			attempts++
			if budget == time.Minute {
				cancel()
			}
			return nil, addressUnavailable
		}, budget)
		cancel()
		if !errors.Is(err, addressUnavailable) || attempts != 1 {
			t.Fatalf("attempts=%d err=%v", attempts, err)
		}
	}
}
