package policy

import "time"

// Clock is a suspend-inclusive monotonic elapsed-time source. Elapsed values
// are only comparable within one boot/process lineage; only differences are
// meaningful.
type Clock interface {
	Elapsed() (time.Duration, error)
	SuspendInclusive() bool
	Name() string
}

// SystemClock returns the platform suspend-inclusive clock (CLOCK_BOOTTIME on
// Linux, GetTickCount64 on Windows, documented fallback elsewhere).
func SystemClock() Clock { return platformClock{} }
