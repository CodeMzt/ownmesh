//go:build !windows

package fsutil

// prepareReplace is a no-op on POSIX systems where rename replaces read-only
// files atomically.
func prepareReplace(string) error { return nil }
