// SPDX-License-Identifier: GPL-3.0-or-later

package ctlapp

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"strings"
	"syscall"
	"testing"
	"time"
)

func addrNotAvailableError() error {
	return fmt.Errorf(
		"metrics: listen 100.64.0.2:9100: %w",
		&net.OpError{
			Op:   "listen",
			Net:  "tcp",
			Addr: &net.TCPAddr{IP: net.ParseIP("100.64.0.2"), Port: 9100},
			Err:  &os.SyscallError{Syscall: "bind", Err: syscall.EADDRNOTAVAIL},
		},
	)
}

func TestMetricsBindRetriesAddrNotAvailableThenSucceeds(t *testing.T) {
	now := time.Unix(100, 0)
	var sleeps []time.Duration
	attempts := 0
	err := listenMetricsWithRetry(
		context.Background(),
		func() error {
			attempts++
			if attempts < 4 {
				return addrNotAvailableError()
			}
			return nil
		},
		nil,
		120*time.Second,
		500*time.Millisecond,
		5*time.Second,
		func() time.Time { return now },
		func(_ context.Context, d time.Duration) bool {
			sleeps = append(sleeps, d)
			now = now.Add(d)
			return true
		},
	)
	if err != nil {
		t.Fatalf("listenMetricsWithRetry() error = %v", err)
	}
	if attempts != 4 {
		t.Fatalf("attempts = %d, want 4", attempts)
	}
	want := []time.Duration{500 * time.Millisecond, time.Second, 2 * time.Second}
	if len(sleeps) != len(want) {
		t.Fatalf("sleeps = %v, want %v", sleeps, want)
	}
	for i := range want {
		if sleeps[i] != want[i] {
			t.Fatalf("sleeps = %v, want %v", sleeps, want)
		}
	}
}

func TestMetricsBindRetryBudgetIs120Seconds(t *testing.T) {
	now := time.Unix(200, 0)
	var elapsed time.Duration
	attempts := 0
	err := listenMetricsWithRetry(
		context.Background(),
		func() error {
			attempts++
			return addrNotAvailableError()
		},
		nil,
		metricsBindRetryBudget,
		metricsBindRetryInitial,
		metricsBindRetryMax,
		func() time.Time { return now },
		func(_ context.Context, d time.Duration) bool {
			elapsed += d
			now = now.Add(d)
			return true
		},
	)
	if err == nil || !strings.Contains(err.Error(), "timed out") {
		t.Fatalf("error = %v, want timeout", err)
	}
	if !errors.Is(err, syscall.EADDRNOTAVAIL) {
		t.Fatalf("error %v does not wrap EADDRNOTAVAIL", err)
	}
	if elapsed != 120*time.Second {
		t.Fatalf("retry elapsed = %s, want 120s", elapsed)
	}
	if attempts < 2 {
		t.Fatalf("attempts = %d, want retries", attempts)
	}
	if metricsBindRetryBudget > 120*time.Second {
		t.Fatalf("metrics retry budget %s exceeds 120s", metricsBindRetryBudget)
	}
}

func TestMetricsBindOtherErrorsFailImmediately(t *testing.T) {
	want := errors.New("metrics: listen: tls material invalid")
	attempts := 0
	sleeps := 0
	err := listenMetricsWithRetry(
		context.Background(),
		func() error {
			attempts++
			return want
		},
		nil,
		120*time.Second,
		500*time.Millisecond,
		5*time.Second,
		func() time.Time { return time.Unix(300, 0) },
		func(context.Context, time.Duration) bool {
			sleeps++
			return true
		},
	)
	if !errors.Is(err, want) {
		t.Fatalf("error = %v, want %v", err, want)
	}
	if attempts != 1 || sleeps != 0 {
		t.Fatalf("attempts=%d sleeps=%d, want immediate failure", attempts, sleeps)
	}
}

func TestMetricsBindRetryStopsWhenContextCancelled(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	attempts := 0
	err := listenMetricsWithRetry(
		ctx,
		func() error {
			attempts++
			return addrNotAvailableError()
		},
		nil,
		120*time.Second,
		500*time.Millisecond,
		5*time.Second,
		func() time.Time { return time.Unix(400, 0) },
		func(ctx context.Context, _ time.Duration) bool {
			return ctx.Err() == nil
		},
	)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("error = %v, want context.Canceled", err)
	}
	if attempts != 1 {
		t.Fatalf("attempts = %d, want 1", attempts)
	}
}

func TestMetricsListenCancellationIsNormalStop(t *testing.T) {
	cancelled := fmt.Errorf("metrics: listener bind retry cancelled: %w", context.Canceled)
	if err := metricsListenError(cancelled); err != nil {
		t.Fatalf("metricsListenError(cancelled) = %v, want nil", err)
	}
	fatal := errors.New("metrics: listen: tls material invalid")
	if err := metricsListenError(fatal); !errors.Is(err, fatal) {
		t.Fatalf("metricsListenError(fatal) = %v, want original error", err)
	}
}

func TestIsAddrNotAvailableRecognizesWrapperAndWindowsWSAErrno(t *testing.T) {
	if !isAddrNotAvailable(addrNotAvailableError()) {
		t.Fatal("wrapped EADDRNOTAVAIL not recognized")
	}
	if !isAddrNotAvailable(&os.SyscallError{Syscall: "bind", Err: syscall.Errno(10049)}) {
		t.Fatal("Windows WSAEADDRNOTAVAIL (10049) not recognized")
	}
	if isAddrNotAvailable(errors.New("bind: address already in use")) {
		t.Fatal("unrelated error misclassified as EADDRNOTAVAIL")
	}
}
