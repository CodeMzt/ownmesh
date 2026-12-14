//go:build linux

package policy

import (
	"time"

	"golang.org/x/sys/unix"
)

type platformClock struct{}

// Elapsed reads CLOCK_BOOTTIME, which includes time spent suspended.
func (platformClock) Elapsed() (time.Duration, error) {
	var ts unix.Timespec
	if err := unix.ClockGettime(unix.CLOCK_BOOTTIME, &ts); err != nil {
		return 0, err
	}
	return time.Duration(ts.Sec)*time.Second + time.Duration(ts.Nsec), nil
}

func (platformClock) SuspendInclusive() bool { return true }
func (platformClock) Name() string           { return "CLOCK_BOOTTIME" }
