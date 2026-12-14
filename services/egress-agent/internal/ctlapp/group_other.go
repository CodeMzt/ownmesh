//go:build !linux

package ctlapp

// chgrpIfNeeded is a no-op on platforms without POSIX group ownership.
func chgrpIfNeeded(string, int) error { return nil }
