//go:build !linux

package config

// chownGroup is a no-op on platforms without POSIX group ownership. Group
// access control of runtime files is only enforced on Linux.
func chownGroup(string, int) error { return nil }
