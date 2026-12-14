//go:build !linux

package uds

import "testing"

// checkOwnPeer has no SO_PEERCRED equivalent on this platform; the synthetic
// provider tests cover the Checker logic and Linux CI runs the real check.
func checkOwnPeer(*testing.T, string) error { return nil }
