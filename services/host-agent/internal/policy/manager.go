package policy

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"

	"ownmesh/services/host-agent/internal/audit"
)

// Revoker is implemented by the SSH server/session registry. CloseAll closes
// every active OwnMesh channel/relay; Recheck re-evaluates every active
// channel against the current verified lease and closes those whose grant
// disappeared or was downgraded.
type Revoker interface {
	CloseAll(reason string)
	Recheck()
}

// ManagerConfig configures the policy manager.
type ManagerConfig struct {
	Origin       string
	TargetID     string
	TargetName   string
	MaxTTL       time.Duration
	Skew         time.Duration
	PollInterval time.Duration
	HTTPTimeout  time.Duration
	MaxBodyBytes int64
	Watchdog     time.Duration
	Client       *http.Client
	Clock        Clock
	Now          func() time.Time
	NonceFn      func() (string, error)
	Audit        *audit.Logger
	Revoker      Revoker
}

// Lease is one verified, memory-only authorization lease.
type Lease struct {
	Policy             *HostPolicy
	FetchStart         time.Duration
	Deadline           time.Duration
	FetchCompleted     time.Duration
	SignedDuration     time.Duration
	AuthenticatedKids  []string
	IgnoredWitnessKids []string
	PolicyRevision     int64
	FetchedAtWall      time.Time
}

// Manager fetches, verifies, persists pins for, and enforces host-policy
// leases on a suspend-inclusive monotonic clock.
type Manager struct {
	cfg   ManagerConfig
	store *StateStore
	audit *audit.Logger

	mu               sync.Mutex
	lease            *Lease
	lastWall         time.Time
	lastMono         time.Duration
	haveObservation  bool
	revoker          Revoker
	nonceFn          func() (string, error)
	nowFn            func() time.Time
	clock            Clock
	client           *http.Client
	watchdogInterval time.Duration
}

var ErrLeaseExpired = errors.New("policy: lease expired")

// NewManager creates a policy manager bound to a persisted pin state store.
func NewManager(cfg ManagerConfig, store *StateStore) (*Manager, error) {
	if store == nil {
		return nil, errors.New("policy: nil state store")
	}
	if cfg.Origin == "" || cfg.TargetID == "" || cfg.TargetName == "" {
		return nil, errors.New("policy: origin, target_id and target_name are required")
	}
	if cfg.MaxTTL <= 0 || cfg.MaxTTL > HardMaxTTLSeconds*time.Second {
		return nil, errors.New("policy: max ttl must be in (0, 300s]")
	}
	if cfg.PollInterval <= 0 {
		cfg.PollInterval = 15 * time.Second
	}
	if cfg.PollInterval > 30*time.Second {
		return nil, errors.New("policy: poll interval must be <= 30s")
	}
	if cfg.HTTPTimeout <= 0 {
		cfg.HTTPTimeout = 15 * time.Second
	}
	if cfg.MaxBodyBytes <= 0 {
		cfg.MaxBodyBytes = MaxPolicyBodyDefault
	}
	if cfg.Clock == nil {
		cfg.Clock = SystemClock()
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.NonceFn == nil {
		cfg.NonceFn = randomNonce
	}
	if cfg.Audit == nil {
		cfg.Audit = audit.New(nil, cfg.TargetID)
	}
	m := &Manager{
		cfg:              cfg,
		store:            store,
		audit:            cfg.Audit,
		revoker:          cfg.Revoker,
		nonceFn:          cfg.NonceFn,
		nowFn:            cfg.Now,
		clock:            cfg.Clock,
		client:           cfg.Client,
		watchdogInterval: cfg.Watchdog,
	}
	if m.client == nil {
		m.client = &http.Client{}
	}
	if m.watchdogInterval <= 0 {
		m.watchdogInterval = 250 * time.Millisecond
	}
	return m, nil
}

func randomNonce() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(b[:]), nil
}

// SetRevoker wires in the session registry after construction.
func (m *Manager) SetRevoker(r Revoker) {
	m.mu.Lock()
	m.revoker = r
	m.mu.Unlock()
}

func (m *Manager) revokerRef() Revoker {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.revoker
}

// ClockName exposes the active monotonic clock for diagnostics.
func (m *Manager) ClockName() string { return m.clock.Name() }

// SuspendInclusive reports whether the active clock includes suspend time.
func (m *Manager) SuspendInclusive() bool { return m.clock.SuspendInclusive() }

// Current returns the active verified lease, or nil when there is no lease or
// its monotonic deadline has passed. Expiry clears the lease and closes all
// channels/relays before returning.
func (m *Manager) Current() *Lease {
	m.mu.Lock()
	if m.lease == nil {
		m.mu.Unlock()
		return nil
	}
	elapsed, err := m.clock.Elapsed()
	if err != nil {
		m.lease = nil
		m.mu.Unlock()
		m.audit.Log(audit.Event{Event: "lease_expired", Code: "clock_error", Reason: err.Error()})
		if r := m.revokerRef(); r != nil {
			r.CloseAll("clock_error")
		}
		return nil
	}
	if elapsed < m.lease.FetchStart {
		m.lease = nil
		m.mu.Unlock()
		m.audit.Log(audit.Event{Event: "lease_expired", Code: "clock_anomaly", Reason: "monotonic clock moved backwards"})
		if r := m.revokerRef(); r != nil {
			r.CloseAll("clock_anomaly")
		}
		return nil
	}
	if elapsed >= m.lease.Deadline {
		rev := m.lease.PolicyRevision
		m.lease = nil
		m.mu.Unlock()
		m.audit.Log(audit.Event{Event: "lease_expired", Code: "lease_expired", Reason: "monotonic deadline reached", Revision: rev})
		if r := m.revokerRef(); r != nil {
			r.CloseAll("lease_expired")
		}
		return nil
	}
	l := m.lease
	m.mu.Unlock()
	return l
}

// CheckDeadline evaluates the monotonic deadline and wall/monotonic step
// detection. It closes all channels if the lease is no longer valid.
func (m *Manager) CheckDeadline() {
	now := m.nowFn()
	elapsed, cerr := m.clock.Elapsed()

	m.mu.Lock()
	stepDetected := false
	if cerr == nil {
		if m.haveObservation {
			wallDelta := now.Sub(m.lastWall)
			monoDelta := elapsed - m.lastMono
			diff := wallDelta - monoDelta
			if diff < 0 {
				diff = -diff
			}
			if diff > 5*time.Second || monoDelta < 0 {
				stepDetected = true
				m.audit.Log(audit.Event{
					Event:  "clock_step_detected",
					Code:   "wall_clock_step",
					Reason: fmt.Sprintf("wall delta %s vs monotonic delta %s", wallDelta, monoDelta),
				})
				// Re-baseline so the step is reported once; the lease deadline
				// remains authoritative on the monotonic clock.
			}
		}
		m.lastWall = now
		m.lastMono = elapsed
		m.haveObservation = true
	}
	reason, code := "", ""
	if m.lease != nil {
		switch {
		case cerr != nil:
			reason, code = "clock_error", "clock_error"
		case elapsed < m.lease.FetchStart:
			reason, code = "clock_anomaly", "clock_anomaly"
		case elapsed >= m.lease.Deadline:
			reason, code = "lease_expired", "lease_expired"
		case !m.clock.SuspendInclusive() && stepDetected:
			// Platforms without a suspend-inclusive clock apply the
			// resume-close / refresh-before-I/O fallback: close everything and
			// require a successful fresh fetch before accepting I/O.
			reason, code = "resume_requires_refresh", "resume_detected"
		}
		if reason != "" {
			rev := m.lease.PolicyRevision
			m.lease = nil
			deadlineReason := reason
			deadlineCode := code
			m.mu.Unlock()
			m.audit.Log(audit.Event{Event: "lease_expired", Code: deadlineCode, Reason: "deadline evaluation: " + deadlineReason, Revision: rev})
			if r := m.revokerRef(); r != nil {
				r.CloseAll(deadlineReason)
			}
			return
		}
	}
	m.mu.Unlock()
}

func (m *Manager) failFetch(code string, err error) {
	m.audit.Log(audit.Event{Event: "policy_fetch_failed", Code: code, Reason: err.Error()})
	m.CheckDeadline()
}

// FetchOnce performs one nonce-bearing fetch, verifies it, persists updated
// pins atomically (when changed), and installs a fresh monotonic lease.
// On any failure the previous lease remains authoritative only until its
// monotonic deadline, which is evaluated immediately.
func (m *Manager) FetchOnce(ctx context.Context) error {
	nonce, err := m.nonceFn()
	if err != nil {
		m.failFetch("nonce_error", err)
		return fmt.Errorf("policy: nonce: %w", err)
	}
	if !nonceRe.MatchString(nonce) {
		err := fmt.Errorf("nonce generator returned invalid nonce")
		m.failFetch("nonce_error", err)
		return err
	}
	// fetch_start is recorded BEFORE sending the request on a
	// suspend-inclusive monotonic clock.
	fetchStart, err := m.clock.Elapsed()
	if err != nil {
		m.failFetch("clock_error", err)
		return fmt.Errorf("policy: monotonic clock: %w", err)
	}
	origin := strings.TrimRight(m.cfg.Origin, "/")
	url := origin + "/internal/v1/host-policy?nonce=" + nonce
	reqCtx, cancel := context.WithTimeout(ctx, m.cfg.HTTPTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, url, nil)
	if err != nil {
		m.failFetch("request_error", err)
		return fmt.Errorf("policy: build request: %w", err)
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Cache-Control", "no-store")
	req.Header.Set("User-Agent", "ownmesh-host-agent/1")
	resp, err := m.client.Do(req)
	if err != nil {
		m.failFetch("fetch_error", err)
		return fmt.Errorf("policy: fetch: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		err := fmt.Errorf("unexpected HTTP status %d", resp.StatusCode)
		m.failFetch("http_status", err)
		return fmt.Errorf("policy: %w", err)
	}
	if ct := resp.Header.Get("Content-Type"); ct != "" && !strings.HasPrefix(strings.ToLower(strings.TrimSpace(ct)), "application/json") {
		err := fmt.Errorf("unexpected content type %q", ct)
		m.failFetch("content_type", err)
		return fmt.Errorf("policy: %w", err)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, m.cfg.MaxBodyBytes+1))
	if err != nil {
		m.failFetch("body_read_error", err)
		return fmt.Errorf("policy: read body: %w", err)
	}
	if int64(len(body)) > m.cfg.MaxBodyBytes {
		err := fmt.Errorf("policy response exceeds %d bytes", m.cfg.MaxBodyBytes)
		m.failFetch("body_too_large", err)
		return fmt.Errorf("policy: %w", err)
	}
	// Verify against the PRE-EXISTING persisted pins.
	pre := m.store.State()
	res, verr := VerifyHostPolicy(body, pre, VerifyOptions{
		TargetID:   m.cfg.TargetID,
		TargetName: m.cfg.TargetName,
		Nonce:      nonce,
		Now:        m.nowFn(),
		MaxTTL:     m.cfg.MaxTTL,
		Skew:       m.cfg.Skew,
	})
	if verr != nil {
		code := "verification_failed"
		if pe, ok := verr.(*Error); ok {
			code = pe.Code
		}
		m.audit.Log(audit.Event{Event: "policy_verification_failed", Code: code, Reason: verr.Error()})
		m.CheckDeadline()
		return verr
	}
	// Persist updated pins atomically BEFORE applying new authorization.
	if res.Changed {
		if _, err := m.store.Commit(res.NewState); err != nil {
			m.failFetch("persist_failed", err)
			return fmt.Errorf("policy: persist pins: %w", err)
		}
	}
	fetchDone, err := m.clock.Elapsed()
	if err != nil {
		m.failFetch("clock_error", err)
		return fmt.Errorf("policy: monotonic clock: %w", err)
	}
	deadline := fetchStart + res.SignedDuration
	if fetchDone < fetchStart {
		m.failFetch("clock_anomaly", fmt.Errorf("monotonic clock moved backwards"))
		return fmt.Errorf("policy: monotonic clock anomaly")
	}
	// A delayed response cannot extend the lease past fetch_start + duration.
	if fetchDone >= deadline {
		m.mu.Lock()
		had := m.lease != nil
		m.lease = nil
		m.mu.Unlock()
		if had {
			if r := m.revokerRef(); r != nil {
				r.CloseAll("lease_expired")
			}
		}
		m.audit.Log(audit.Event{Event: "lease_expired", Code: "lease_already_expired", Reason: "response arrived after fetch_start + signed duration", Revision: res.Payload.PolicyRevision})
		m.CheckDeadline()
		return ErrLeaseExpired
	}
	lease := &Lease{
		Policy:             res.Payload,
		FetchStart:         fetchStart,
		Deadline:           deadline,
		FetchCompleted:     fetchDone,
		SignedDuration:     res.SignedDuration,
		AuthenticatedKids:  res.AuthenticatedKids,
		IgnoredWitnessKids: res.IgnoredWitnessKids,
		PolicyRevision:     res.Payload.PolicyRevision,
		FetchedAtWall:      m.nowFn(),
	}
	m.mu.Lock()
	old := m.lease
	m.lease = lease
	// Re-baseline wall/monotonic observation at each completed fetch so step
	// detection compares against the freshest paired observation.
	m.lastWall = lease.FetchedAtWall
	m.lastMono = fetchDone
	m.haveObservation = true
	m.mu.Unlock()

	ev := audit.Event{
		Event:    "policy_applied",
		Code:     "ok",
		Revision: lease.PolicyRevision,
		Detail:   fmt.Sprintf("kids=%s duration=%s deadline_remaining=%s pins_changed=%t", strings.Join(lease.AuthenticatedKids, ","), lease.SignedDuration, deadline-fetchDone, res.Changed),
	}
	m.audit.Log(ev)
	if old != nil && old.PolicyRevision != lease.PolicyRevision {
		m.audit.Log(audit.Event{Event: "policy_revision_changed", Revision: lease.PolicyRevision, Detail: fmt.Sprintf("from=%d", old.PolicyRevision)})
	}
	// Device/key withdrawal or a drain can remove grants at the same
	// revision. Idle channels must be closed on those renewals too.
	if r := m.revokerRef(); r != nil {
		r.Recheck()
	}
	return nil
}

// Run fetches immediately, then polls every PollInterval and watches the
// monotonic deadline continuously. It returns when ctx is cancelled.
func (m *Manager) Run(ctx context.Context) {
	_ = m.FetchOnce(ctx)
	poll := time.NewTicker(m.cfg.PollInterval)
	defer poll.Stop()
	watch := time.NewTicker(m.watchdogInterval)
	defer watch.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-poll.C:
			_ = m.FetchOnce(ctx)
		case <-watch.C:
			m.CheckDeadline()
		}
	}
}

// Audit returns the manager's audit logger.
func (m *Manager) Audit() *audit.Logger { return m.audit }

// Store returns the backing state store.
func (m *Manager) Store() *StateStore { return m.store }
