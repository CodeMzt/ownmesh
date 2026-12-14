//go:build !linux && !windows

package policy

import "time"

type platformClock struct{ start time.Time }

var fallbackStart = time.Now()

// Elapsed uses Go's monotonic clock, which on these platforms is not
// guaranteed to include suspend time; SuspendInclusive reports false so the
// agent applies the resume-close / refresh-before-I/O fallback.
func (platformClock) Elapsed() (time.Duration, error) {
	return time.Since(fallbackStart), nil
}

func (platformClock) SuspendInclusive() bool { return false }
func (platformClock) Name() string           { return "go-monotonic-fallback" }
