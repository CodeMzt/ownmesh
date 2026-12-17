package tlsmgr

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/ownmesh/ownmesh/services/egress-agent/internal/logx"
)

// ControlTLSAPI is the control-plane pin staging/retirement surface.
type ControlTLSAPI interface {
	TLSStage(ctx context.Context, pin string) (pinSet []string, subscriptionRev int64, err error)
	TLSRetire(ctx context.Context, pin string) (pinSet []string, subscriptionRev int64, err error)
}

// ProxyReloader signals egress-proxy to reload its TLS material over
// /run/ownmesh/egress/proxy/control.sock.
type ProxyReloader interface {
	Reload(ctx context.Context) error
}

// DrainConfig controls the wait between pin staging and listener switch.
type DrainConfig struct {
	// Mode is "wait" (sleep Seconds) or "operator-confirm" (wait until the
	// confirmation file contains the staged pin).
	Mode        string
	Seconds     int
	ConfirmFile string
	// PollInterval is the confirmation file poll interval (default 1s).
	PollInterval time.Duration
}

// DrainWaiter waits for pin/subscription propagation.
type DrainWaiter interface {
	Wait(ctx context.Context, cfg DrainConfig, stagedPin string) error
}

// RealDrain is the production DrainWaiter.
type RealDrain struct {
	Sleep func(ctx context.Context, d time.Duration) error
}

// Wait implements DrainWaiter.
func (d RealDrain) Wait(ctx context.Context, cfg DrainConfig, stagedPin string) error {
	sleep := d.Sleep
	if sleep == nil {
		sleep = sleepCtx
	}
	if cfg.Mode == "operator-confirm" {
		if cfg.ConfirmFile == "" {
			return errors.New("tls drain: operator-confirm mode requires a confirmation file")
		}
		interval := cfg.PollInterval
		if interval <= 0 {
			interval = time.Second
		}
		for {
			if data, err := os.ReadFile(cfg.ConfirmFile); err == nil {
				conf := strings.TrimSpace(string(data))
				if conf == stagedPin || conf == "confirm:"+stagedPin || conf == "confirm" {
					return nil
				}
			}
			if err := sleep(ctx, interval); err != nil {
				return fmt.Errorf("tls drain: waiting for operator confirmation: %w", err)
			}
		}
	}
	if cfg.Seconds <= 0 {
		return nil
	}
	if err := sleep(ctx, time.Duration(cfg.Seconds)*time.Second); err != nil {
		return fmt.Errorf("tls drain: %w", err)
	}
	return nil
}

func sleepCtx(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		return nil
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

// Hooks let the caller persist state transitions. All hooks are optional.
type Hooks struct {
	OnStaged           func(pin string) error
	OnSubscriptionRev  func(rev int64) error
	OnInstalled        func(pin string, notAfter time.Time) error
	OnRetirePending    func(oldPin string)
	OnRetired          func(oldPin string)
	OnFailed           func(stage string, err error)
	OnMetricsInstalled func(pin string, notAfter time.Time) error
}

func (m *RenewalManager) recordSubscriptionRev(rev int64) error {
	if rev <= 0 || m.Hooks.OnSubscriptionRev == nil {
		return nil
	}
	return m.Hooks.OnSubscriptionRev(rev)
}

// RenewalResult describes the outcome of a HY2 pair rotation.
type RenewalResult struct {
	Rotated       bool
	OldPin        string
	NewPin        string
	Retired       bool
	PendingRetire string
}

// RenewalManager implements the staged pin rotation workflow.
type RenewalManager struct {
	HY2Paths     Paths
	MetricsPaths Paths
	CommonName   string
	DNSNames     []string
	ValidDays    int
	RenewBefore  time.Duration
	Drain        DrainConfig
	API          ControlTLSAPI
	Reloader     ProxyReloader
	Drainer      DrainWaiter
	Logger       *logx.Logger
	Now          func() time.Time
	Hooks        Hooks

	// FailHook is called whenever a hook reports an error (best effort).
	onHookError func(hook string, err error)
}

func (m *RenewalManager) log() *logx.Logger {
	if m.Logger != nil {
		return m.Logger
	}
	return logx.New(nil, "tlsmgr", logx.LevelInfo)
}

func (m *RenewalManager) now() time.Time {
	if m.Now != nil {
		return m.Now()
	}
	return time.Now()
}

func (m *RenewalManager) hookError(hook string, err error) {
	if m.onHookError != nil {
		m.onHookError(hook, err)
	} else {
		m.log().Warn("tls hook failed", "hook", hook, "error", err.Error())
	}
}

func (m *RenewalManager) failed(stage string, err error) {
	if m.Hooks.OnFailed != nil {
		m.Hooks.OnFailed(stage, err)
	}
}

func (m *RenewalManager) drainer() DrainWaiter {
	if m.Drainer != nil {
		return m.Drainer
	}
	return RealDrain{}
}

// Due reports whether the HY2 and/or metrics certificate are inside the
// renewal window.
func (m *RenewalManager) Due() (hy2Due, metricsDue bool, err error) {
	now := m.now()
	hy2, err := LoadPair(m.HY2Paths.Cert, m.HY2Paths.Key)
	if err != nil {
		return false, false, err
	}
	metrics, err := LoadPair(m.MetricsPaths.Cert, m.MetricsPaths.Key)
	if err != nil {
		return false, false, err
	}
	return hy2.NotAfter.Sub(now) <= m.RenewBefore, metrics.NotAfter.Sub(now) <= m.RenewBefore, nil
}

// RenewHY2 performs the full pin-staged rotation of the HY2 pair. On any
// failure before the listener switch the old pair stays installed and active.
func (m *RenewalManager) RenewHY2(ctx context.Context) (*RenewalResult, error) {
	log := m.log()
	oldPair, err := LoadPair(m.HY2Paths.Cert, m.HY2Paths.Key)
	if err != nil {
		m.failed("load_old", err)
		return nil, fmt.Errorf("renew hy2: load current pair: %w", err)
	}
	if m.API == nil {
		err := errors.New("renew hy2: control TLS API not configured")
		m.failed("precondition", err)
		return nil, err
	}
	if m.Reloader == nil {
		err := errors.New("renew hy2: proxy reloader not configured")
		m.failed("precondition", err)
		return nil, err
	}
	opts := DefaultOptions(m.CommonName, m.DNSNames, m.ValidDays, m.now())
	opts.IPAddresses = nil
	newPair, err := GeneratePair(opts)
	if err != nil {
		m.failed("generate", err)
		return nil, fmt.Errorf("renew hy2: generate pair: %w", err)
	}
	if newPair.Pin == oldPair.Pin {
		err := errors.New("renew hy2: generated pin equals old pin")
		m.failed("generate", err)
		return nil, err
	}

	// Best-effort compensation: retire a newly staged pin when we abort before
	// the listener switch so that unused pins do not linger in subscriptions.
	retireNewBestEffort := func() {
		rctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		if _, retireRev, rerr := m.API.TLSRetire(rctx, newPair.Pin); rerr != nil {
			log.Warn("compensating pin retire failed", "pin", newPair.Pin, "error", rerr.Error())
		} else if herr := m.recordSubscriptionRev(retireRev); herr != nil {
			log.Warn("persist subscription revision after compensating retire failed", "error", herr.Error())
		}
	}

	pinSet, rev, err := m.API.TLSStage(ctx, newPair.Pin)
	if err != nil {
		m.failed("stage", err)
		return nil, fmt.Errorf("renew hy2: stage new pin: %w", err)
	}
	if !containsPin(pinSet, newPair.Pin) {
		err := fmt.Errorf("renew hy2: control pin_set %v does not contain staged pin", pinSet)
		retireNewBestEffort()
		m.failed("stage_verify", err)
		return nil, err
	}
	log.Info("hy2 pin staged", "pin", newPair.Pin, "subscription_rev", rev)
	if err := m.recordSubscriptionRev(rev); err != nil {
		retireNewBestEffort()
		m.failed("persist_stage_rev", err)
		return nil, fmt.Errorf("renew hy2: persist subscription revision: %w", err)
	}
	if m.Hooks.OnStaged != nil {
		if err := m.Hooks.OnStaged(newPair.Pin); err != nil {
			retireNewBestEffort()
			m.failed("persist_staged", err)
			return nil, fmt.Errorf("renew hy2: persist staged pin: %w", err)
		}
	}

	drainCfg := m.Drain
	if err := m.drainer().Wait(ctx, drainCfg, newPair.Pin); err != nil {
		retireNewBestEffort()
		m.failed("drain", err)
		return nil, fmt.Errorf("renew hy2: %w", err)
	}

	snap, err := InstallPair(m.HY2Paths, newPair)
	if err != nil {
		retireNewBestEffort()
		m.failed("install", err)
		return nil, fmt.Errorf("renew hy2: install new pair: %w", err)
	}
	log.Info("hy2 pair installed", "old_pin", oldPair.Pin, "new_pin", newPair.Pin)

	if err := m.Reloader.Reload(ctx); err != nil {
		// Roll back to the old pair and ask the proxy to reload it; the old
		// pin was never retired and remains active in control.
		restoreErr := RestorePair(m.HY2Paths, snap)
		rctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		reloadOldErr := m.Reloader.Reload(rctx)
		cancel()
		retireNewBestEffort()
		m.failed("reload", err)
		if restoreErr != nil {
			log.Error("rollback of hy2 pair failed", "error", restoreErr.Error())
			return nil, fmt.Errorf("renew hy2: proxy reload failed (%v) and rollback failed: %w", err, restoreErr)
		}
		if reloadOldErr != nil {
			log.Warn("reload of restored old pair failed", "error", reloadOldErr.Error())
		}
		return nil, fmt.Errorf("renew hy2: proxy reload failed, old pair restored: %w", err)
	}

	res := &RenewalResult{Rotated: true, OldPin: oldPair.Pin, NewPin: newPair.Pin, Retired: true}
	if _, retireRev, rerr := m.API.TLSRetire(ctx, oldPair.Pin); rerr != nil {
		res.Retired = false
		res.PendingRetire = oldPair.Pin
		log.Warn("old hy2 pin retire failed; will retry", "pin", oldPair.Pin, "error", rerr.Error())
		if m.Hooks.OnRetirePending != nil {
			m.Hooks.OnRetirePending(oldPair.Pin)
		}
	} else {
		if herr := m.recordSubscriptionRev(retireRev); herr != nil {
			m.hookError("OnSubscriptionRev", herr)
		}
		if m.Hooks.OnRetired != nil {
			m.Hooks.OnRetired(oldPair.Pin)
		}
	}
	if m.Hooks.OnInstalled != nil {
		if err := m.Hooks.OnInstalled(newPair.Pin, newPair.NotAfter); err != nil {
			m.hookError("OnInstalled", err)
		}
	}
	return res, nil
}

// RenewMetricsSameKey renews the metrics certificate with the same key so the
// SPKI pin recorded at registration stays valid. The key is only re-generated
// when it is missing or corrupt, which changes the pin and therefore requires
// a new authenticated registration.
func (m *RenewalManager) RenewMetricsSameKey(ctx context.Context) (pin string, notAfter time.Time, err error) {
	oldPair, err := LoadPair(m.MetricsPaths.Cert, m.MetricsPaths.Key)
	if err != nil {
		m.failed("metrics_load_old", err)
		return "", time.Time{}, fmt.Errorf("renew metrics: load current pair: %w", err)
	}
	opts := DefaultOptions("ownmesh-egress-metrics", []string{"localhost"}, m.ValidDays, m.now())
	newPair, err := RenewCertSameKey(oldPair, opts)
	if err != nil {
		m.failed("metrics_generate", err)
		return "", time.Time{}, fmt.Errorf("renew metrics: %w", err)
	}
	if newPair.Pin != oldPair.Pin {
		err := errors.New("renew metrics: same-key renewal changed SPKI pin")
		m.failed("metrics_generate", err)
		return "", time.Time{}, err
	}
	snap, err := InstallPair(m.MetricsPaths, newPair)
	if err != nil {
		m.failed("metrics_install", err)
		return "", time.Time{}, fmt.Errorf("renew metrics: install: %w", err)
	}
	if m.Hooks.OnMetricsInstalled != nil {
		if err := m.Hooks.OnMetricsInstalled(newPair.Pin, newPair.NotAfter); err != nil {
			// Roll back the file change if the listener cannot use it.
			_ = RestorePair(m.MetricsPaths, snap)
			m.failed("metrics_reload", err)
			return "", time.Time{}, fmt.Errorf("renew metrics: apply on listener: %w", err)
		}
	}
	m.log().Info("metrics certificate renewed with same key", "pin", newPair.Pin, "not_after", newPair.NotAfter.UTC().Format(time.RFC3339))
	return newPair.Pin, newPair.NotAfter, nil
}

// RetirePending tries to retire leftover pins (best effort) and returns the
// pins that still need retirement.
func (m *RenewalManager) RetirePending(ctx context.Context, pins []string) []string {
	if m.API == nil {
		return append([]string(nil), pins...)
	}
	var remaining []string
	for _, pin := range pins {
		_, rev, err := m.API.TLSRetire(ctx, pin)
		if err != nil {
			m.log().Warn("retiring pending pin failed", "pin", pin, "error", err.Error())
			remaining = append(remaining, pin)
			continue
		}
		if herr := m.recordSubscriptionRev(rev); herr != nil {
			m.hookError("OnSubscriptionRev", herr)
		}
		if m.Hooks.OnRetired != nil {
			m.Hooks.OnRetired(pin)
		}
	}
	return remaining
}

func containsPin(pins []string, pin string) bool {
	for _, p := range pins {
		if p == pin {
			return true
		}
	}
	return false
}
