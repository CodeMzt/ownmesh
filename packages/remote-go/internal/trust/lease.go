// SPDX-License-Identifier: GPL-3.0-or-later

package trust

import "time"

// HostPolicyTTLDefault / HostPolicyTTLMax mirror contracts/protocol/limits.json.
const (
	HostPolicyTTLDefault = 120 * time.Second
	HostPolicyTTLMax     = 300 * time.Second
	HostPolicyTTLMin     = 60 * time.Second
)

// MonotonicClock is a suspend-inclusive monotonic elapsed-time source
// (Linux CLOCK_BOOTTIME; Windows GetTickCount64). Wall-clock steps must never
// influence the returned value. Implementations are injected so tests and
// platforms without a suspend-inclusive clock can simulate suspension.
type MonotonicClock interface {
	Now() time.Duration
}

// ComputeLeaseDeadline returns fetchStart + signedDuration. It never uses wall
// clock, receipt time, or wall-clock expires_at.
func ComputeLeaseDeadline(fetchStart, signedDuration time.Duration) time.Duration {
	return fetchStart + signedDuration
}

// ValidateLeaseDuration enforces 0 < duration <= 300 s.
func ValidateLeaseDuration(d time.Duration) error {
	if d <= 0 {
		return newError(CodePolicyTTLInvalid, "signed duration must be positive")
	}
	if d > HostPolicyTTLMax {
		return newError(CodePolicyTTLInvalid, "signed duration exceeds %s", HostPolicyTTLMax)
	}
	return nil
}

// Lease is a verified host-policy authorization lease bound to a monotonic
// deadline. It is held in memory only and is never persisted.
type Lease struct {
	FetchStart     time.Duration
	SignedDuration time.Duration
	Deadline       time.Duration
}

// NewLease builds a lease from a pre-fetch monotonic timestamp and the signed
// duration from a verified policy response.
func NewLease(fetchStart, signedDuration time.Duration) (Lease, error) {
	if err := ValidateLeaseDuration(signedDuration); err != nil {
		return Lease{}, err
	}
	return Lease{
		FetchStart:     fetchStart,
		SignedDuration: signedDuration,
		Deadline:       ComputeLeaseDeadline(fetchStart, signedDuration),
	}, nil
}

// ValidAt reports whether the lease is still valid at the given monotonic
// reading. The deadline itself is expired (fail closed).
func (l Lease) ValidAt(now time.Duration) bool {
	return now < l.Deadline
}

// Expired reports whether the lease has expired at clock.Now().
func (l Lease) Expired(clock MonotonicClock) bool {
	return !l.ValidAt(clock.Now())
}

// Remaining returns the time left before the deadline (0 when expired).
func (l Lease) Remaining(now time.Duration) time.Duration {
	if now >= l.Deadline {
		return 0
	}
	return l.Deadline - now
}

// LeaseTracker owns the single current lease. Only ApplyVerified on a freshly
// fetched, nonce-bearing, verified response replaces the deadline; failed
// refreshes leave the previous lease (and its deadline) untouched, so they can
// never extend authorization.
type LeaseTracker struct {
	clock MonotonicClock
	lease Lease
	valid bool
}

// NewLeaseTracker creates an empty tracker; until a fresh lease is verified
// everything is denied.
func NewLeaseTracker(clock MonotonicClock) *LeaseTracker {
	return &LeaseTracker{clock: clock}
}

// StartFetch records fetch_start on the monotonic clock before sending the
// host-policy request.
func (t *LeaseTracker) StartFetch() time.Duration {
	return t.clock.Now()
}

// ApplyVerified installs a new lease for a verified response. Callers must
// call it only after full signature/payload validation.
func (t *LeaseTracker) ApplyVerified(fetchStart, signedDuration time.Duration) error {
	lease, err := NewLease(fetchStart, signedDuration)
	if err != nil {
		return err
	}
	t.lease = lease
	t.valid = true
	return nil
}

// RefreshFailed is a no-op: failed refresh never extends or clears the
// deadline early. The caller still evaluates Valid() before any I/O.
func (t *LeaseTracker) RefreshFailed() {}

// Valid reports whether authorization is currently valid.
func (t *LeaseTracker) Valid() bool {
	if !t.valid {
		return false
	}
	return t.lease.ValidAt(t.clock.Now())
}

// Lease returns the current lease and whether one has been installed.
func (t *LeaseTracker) Lease() (Lease, bool) {
	return t.lease, t.valid
}
