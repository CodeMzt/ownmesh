package execops

import (
	"bytes"
	"context"
	"io"
	"os"
	"testing"
	"time"
)

const sample = "test\n剪贴板\n"

// Re-exec only this test binary. No system clipboard or display is accessed.
func TestMain(m *testing.M) {
	if len(os.Args) != 3 || os.Args[1] != "--clipboard-stdio" {
		os.Exit(m.Run())
	}
	switch os.Getenv("OWNMESH_TEST_CLIP") {
	case "get":
		if os.Args[2] == "get" {
			_, _ = io.WriteString(os.Stdout, sample)
			os.Exit(0)
		}
	case "set":
		in, err := io.ReadAll(os.Stdin)
		if os.Args[2] == "set" && err == nil && string(in) == sample {
			os.Exit(0)
		}
	case "excess":
		_, _ = os.Stdout.Write(bytes.Repeat([]byte{'a'}, 1025))
		time.Sleep(10 * time.Second)
	case "hang":
		time.Sleep(10 * time.Second)
	}
	_, _ = io.WriteString(os.Stderr, "private diagnostic")
	os.Exit(1)
}

func TestCommandClipboard(t *testing.T) {
	bin, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	c := &CommandClipboard{Path: bin, MaxBytes: len(sample), Timeout: 5 * time.Second}
	t.Setenv("OWNMESH_TEST_CLIP", "get")
	if out, err := c.Get(t.Context()); err != nil || string(out) != sample {
		t.Fatal("get changed the UTF-8 text or its trailing newline", err)
	}
	t.Setenv("OWNMESH_TEST_CLIP", "set")
	if err := c.Set(t.Context(), []byte(sample)); err != nil {
		t.Fatal(err)
	}
	t.Setenv("OWNMESH_TEST_CLIP", "error")
	if out, err := c.Get(t.Context()); out != nil || err == nil || err.Error() != "clipboard helper get failed" {
		t.Fatal("helper diagnostics must not propagate")
	}
	t.Setenv("OWNMESH_TEST_CLIP", "excess")
	c.MaxBytes = 1024
	op := ClipboardOp{Helper: c, MaxBytes: c.MaxBytes}
	start := time.Now()
	if out, pe := op.Handle([]byte("{\"op\":\"get\"}")); out != nil || pe == nil || pe.Code != "clipboard_too_large" {
		t.Fatalf("expected clipboard_too_large, got %v", pe)
	}
	if time.Since(start) >= 4*time.Second {
		t.Fatal("oversized output was allowed to run until the deadline")
	}
	t.Setenv("OWNMESH_TEST_CLIP", "hang")
	ctx, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
	defer cancel()
	start = time.Now()
	if err := c.Set(ctx, []byte(sample)); err == nil || time.Since(start) >= 4*time.Second {
		t.Fatal("set did not stop on parent cancellation")
	}
}

type waitingClipboard struct {
	UnavailableClipboard
	started chan struct{}
}

func (c waitingClipboard) Get(ctx context.Context) ([]byte, error) {
	close(c.started)
	<-ctx.Done()
	return nil, ctx.Err()
}

func TestClipboardRevocation(t *testing.T) {
	revoked := make(chan struct{})
	helper := waitingClipboard{started: make(chan struct{})}
	op := ClipboardOp{Helper: helper, Revoked: revoked}
	go func() {
		<-helper.started
		close(revoked)
	}()
	start := time.Now()
	if out, pe := op.Handle([]byte("{\"op\":\"get\"}")); out != nil || pe == nil || time.Since(start) >= time.Second {
		t.Fatal("revocation did not cancel the pending get")
	}
}
