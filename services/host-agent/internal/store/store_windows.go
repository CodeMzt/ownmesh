//go:build windows

package store

func isWindows() bool { return true }

// SyncDir is a no-op on Windows: directory handles cannot be flushed with
// FlushFileBuffers; the rename itself is the atomic commit point.
func SyncDir(dir string) error { return nil }
