// Package testutil holds helpers shared by egress-agent unit tests. It is
// imported only from _test.go files.
package testutil

import (
	"net"
	"os"
	"testing"
)

// ShortDir creates a short temporary directory suitable for Unix sockets on
// platforms with sun_path length limits (t.TempDir() paths are too long on
// Windows). It is removed when the test finishes.
func ShortDir(t testing.TB, prefix string) string {
	t.Helper()
	if prefix == "" {
		prefix = "om-"
	}
	dir, err := os.MkdirTemp("", prefix)
	if err != nil {
		t.Fatalf("testutil: mkdir temp: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	return dir
}

// FreeLocalPort returns a currently free TCP port on 127.0.0.1.
func FreeLocalPort(t testing.TB) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("testutil: free port: %v", err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	return port
}
