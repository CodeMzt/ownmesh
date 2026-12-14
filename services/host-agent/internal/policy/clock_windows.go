//go:build windows

package policy

import (
	"time"

	"golang.org/x/sys/windows"
)

var (
	kernel32       = windows.NewLazySystemDLL("kernel32.dll")
	procGetTickCnt = kernel32.NewProc("GetTickCount64")
)

type platformClock struct{}

// Elapsed reads GetTickCount64 (milliseconds since system start, including
// sleep/hibernation). QueryUnbiasedInterruptTime is intentionally NOT used
// because it excludes suspend time.
func (platformClock) Elapsed() (time.Duration, error) {
	r1, _, _ := procGetTickCnt.Call()
	return time.Duration(r1) * time.Millisecond, nil
}

func (platformClock) SuspendInclusive() bool { return true }
func (platformClock) Name() string           { return "GetTickCount64" }
