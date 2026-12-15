package proxy

import (
	"fmt"
	"os"
	"os/signal"
	"sync"
	"syscall"
	"testing"
	"time"
)

// TestEgressProxyFakeChild is not a real test: when the test binary is
// re-executed with EGRESS_FAKE_CHILD=1 it acts as a fake upstream process
// (Hysteria/GOST stand-in) for supervisor and reload tests on every platform.
func TestEgressProxyFakeChild(t *testing.T) {
	if os.Getenv("EGRESS_FAKE_CHILD") != "1" {
		t.Skip("helper process mode only")
	}
	role := os.Getenv("EGRESS_FAKE_ROLE")
	marker := os.Getenv("EGRESS_FAKE_MARKER")
	if os.Getenv("OWNMESH_TEST_PARENT") != "" {
		appendMarker(marker, "inherited", role)
	}
	appendMarker(marker, "start", role)
	if os.Getenv("EGRESS_FAKE_EXIT_NOW") == "1" {
		os.Exit(1)
	}
	ch := make(chan os.Signal, 8)
	signal.Notify(ch, os.Interrupt, syscall.SIGTERM, syscall.SIGHUP)
	for sig := range ch {
		if sig == syscall.SIGHUP {
			appendMarker(marker, "hup", role)
			continue
		}
		appendMarker(marker, "term", role)
		os.Exit(0)
	}
	os.Exit(0)
}

var markerMu sync.Mutex

func appendMarker(path, event, role string) {
	if path == "" {
		return
	}
	markerMu.Lock()
	defer markerMu.Unlock()
	f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return
	}
	_, _ = fmt.Fprintf(f, "%s %s %d\n", event, role, os.Getpid())
	_ = f.Close()
}

func waitForFileContains(t *testing.T, path, needle string, timeout time.Duration) string {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for {
		data, _ := os.ReadFile(path)
		if needle == "" || (len(data) > 0 && containsString(string(data), needle)) {
			return string(data)
		}
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %q in %s (content: %q)", needle, path, string(data))
		}
		time.Sleep(15 * time.Millisecond)
	}
}

func containsString(haystack, needle string) bool {
	return len(needle) == 0 || (len(haystack) >= len(needle) && indexOf(haystack, needle) >= 0)
}

func indexOf(h, n string) int {
	for i := 0; i+len(n) <= len(h); i++ {
		if h[i:i+len(n)] == n {
			return i
		}
	}
	return -1
}
