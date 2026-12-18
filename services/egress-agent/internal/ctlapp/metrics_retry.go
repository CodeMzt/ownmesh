// SPDX-License-Identifier: GPL-3.0-or-later

package ctlapp

import (
	"context"
	"errors"
	"fmt"
	"syscall"
	"time"

	"github.com/ownmesh/ownmesh/services/egress-agent/internal/logx"
)

const (
	metricsBindRetryBudget  = 120 * time.Second
	metricsBindRetryInitial = 500 * time.Millisecond
	metricsBindRetryMax     = 5 * time.Second
)

func isAddrNotAvailable(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, syscall.EADDRNOTAVAIL) {
		return true
	}
	var errno syscall.Errno
	if errors.As(err, &errno) && uint64(errno) == 10049 {
		// Windows WSAEADDRNOTAVAIL from a bind before the overlay address exists.
		return true
	}
	return false
}

// metricsListenError treats context cancellation during bind retry as a normal
// shutdown instead of a fatal startup error.
func metricsListenError(err error) error {
	if errors.Is(err, context.Canceled) {
		return nil
	}
	return err
}

// listenMetricsWithRetry retries only bind errors caused by an overlay address
// not yet being assigned (EADDRNOTAVAIL). Other startup errors keep their
// immediate-failure behavior. Total retry time is bounded by budget.
func listenMetricsWithRetry(
	ctx context.Context,
	listen func() error,
	logger *logx.Logger,
	budget time.Duration,
	initial time.Duration,
	maximum time.Duration,
	now func() time.Time,
	sleep func(context.Context, time.Duration) bool,
) error {
	if now == nil {
		now = time.Now
	}
	if sleep == nil {
		sleep = sleepCtx
	}
	if budget < 0 {
		budget = 0
	}
	if initial <= 0 {
		initial = metricsBindRetryInitial
	}
	if maximum < initial {
		maximum = initial
	}
	start := now()
	delay := initial
	for {
		err := listen()
		if err == nil {
			return nil
		}
		if !isAddrNotAvailable(err) {
			return err
		}
		remaining := budget - now().Sub(start)
		if remaining <= 0 {
			return fmt.Errorf("metrics: listener bind retry timed out after %s: %w", budget, err)
		}
		if logger != nil {
			logger.Warn(
				"metrics listener address not ready; retrying",
				"error", err.Error(),
				"retry_in", delay.String(),
			)
		}
		wait := delay
		if wait > remaining {
			wait = remaining
		}
		if !sleep(ctx, wait) {
			if ctx.Err() != nil {
				return fmt.Errorf("metrics: listener bind retry cancelled: %w", ctx.Err())
			}
			return fmt.Errorf("metrics: listener bind retry interrupted: %w", err)
		}
		if now().Sub(start) >= budget {
			return fmt.Errorf("metrics: listener bind retry timed out after %s: %w", budget, err)
		}
		delay *= 2
		if delay > maximum {
			delay = maximum
		}
	}
}
