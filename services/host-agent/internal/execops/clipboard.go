package execops

import (
	"bytes"
	"context"
	"errors"
	"os/exec"
	"time"
	"unicode/utf8"

	"ownmesh/services/host-agent/internal/audit"
)

// ClipboardHelper abstracts the OS clipboard in the managed desktop session.
type ClipboardHelper interface {
	Get(ctx context.Context) ([]byte, error)
	Set(ctx context.Context, text []byte) error
}

// UnavailableClipboard is the default helper when no fixed clipboard helper
// is configured.
type UnavailableClipboard struct{}

func (UnavailableClipboard) Get(context.Context) ([]byte, error) {
	return nil, errors.New("clipboard helper is not configured")
}
func (UnavailableClipboard) Set(context.Context, []byte) error {
	return errors.New("clipboard helper is not configured")
}

// CommandClipboard invokes a fixed configured helper path with fixed
// arguments ("--clipboard-stdio get" or "--clipboard-stdio set"); the helper
// runs in the managed graphical user session. No caller-supplied command or
// argument ever reaches the helper.
type CommandClipboard struct {
	Path     string
	Timeout  time.Duration
	MaxBytes int
}

var errClipboardTooLarge = errors.New("clipboard helper output too large")

// Stop the producer on the first excess byte, even if it never closes stdout.
type clipboardOutput struct {
	data   []byte
	limit  int
	excess bool
	cancel context.CancelFunc
}

func (out *clipboardOutput) Write(p []byte) (int, error) {
	if len(p) > out.limit-len(out.data) {
		out.excess = true
		out.cancel()
		return 0, errClipboardTooLarge
	}
	out.data = append(out.data, p...)
	return len(p), nil
}

func (c *CommandClipboard) run(ctx context.Context, op string, text []byte) ([]byte, error) {
	if c.Path == "" {
		return nil, errors.New("clipboard helper path is empty")
	}
	t := c.Timeout
	if t <= 0 {
		t = 10 * time.Second
	}
	rctx, cancel := context.WithTimeout(ctx, t)
	defer cancel()
	cmd := exec.CommandContext(rctx, c.Path, "--clipboard-stdio", op)
	// A background selection owner can inherit pipes. Leave stderr and set's
	// stdout on os.DevNull, and bound the wait for any inherited data pipes.
	cmd.WaitDelay = 250 * time.Millisecond
	out := clipboardOutput{limit: c.MaxBytes, cancel: cancel}
	if op == "get" {
		if out.limit <= 0 || out.limit > 1<<20 {
			out.limit = 1 << 20
		}
		cmd.Stdout = &out
	} else {
		cmd.Stdin = bytes.NewReader(text)
	}
	err := cmd.Run()
	if out.excess {
		return nil, errClipboardTooLarge
	}
	if err != nil {
		return nil, errors.New("clipboard helper " + op + " failed")
	}
	return out.data, nil
}

func (c *CommandClipboard) Get(ctx context.Context) ([]byte, error) {
	return c.run(ctx, "get", nil)
}

func (c *CommandClipboard) Set(ctx context.Context, text []byte) error {
	_, err := c.run(ctx, "set", text)
	return err
}

// ClipboardOp implements ownmesh-clipboard-v1. It requires the caller to hold
// remote=control && clipboard=true (enforced by Authorize and by the agent
// before accepting the exec request).
type ClipboardOp struct {
	Helper    ClipboardHelper
	Authorize Authorize
	Revoked   <-chan struct{}
	MaxBytes  int
	Timeout   time.Duration
	Audit     *audit.Logger
	Principal string
}

type clipboardRequest struct {
	Op   string  `json:"op"`
	Text *string `json:"text"`
}

func (c *ClipboardOp) auditEvent(event, code, detail string) {
	if c.Audit != nil {
		c.Audit.Log(audit.Event{Event: event, Code: code, Principal: c.Principal, Detail: detail})
	}
}

func validateClipboard(text []byte, max int) *ErrObj {
	if len(text) == 0 {
		return errObj("invalid_clipboard", "clipboard text must be non-empty")
	}
	if len(text) > max {
		return errObj("clipboard_too_large", "clipboard text is %d bytes (max %d)", len(text), max)
	}
	if !utf8.Valid(text) {
		return errObj("invalid_clipboard", "clipboard text is not valid UTF-8")
	}
	for _, b := range text {
		if b == 0 {
			return errObj("invalid_clipboard", "clipboard text contains NUL")
		}
	}
	return nil
}

// Handle executes one clipboard get/set request.
func (c *ClipboardOp) Handle(data []byte) (map[string]any, *ErrObj) {
	if c.Authorize != nil {
		if pe := c.Authorize(); pe != nil {
			c.auditEvent("clipboard_denied", pe.Code, pe.Message)
			return nil, pe
		}
	}
	req := clipboardRequest{}
	if pe := DecodeRequest(data, &req); pe != nil {
		return nil, pe
	}
	max := c.MaxBytes
	if max <= 0 {
		max = 65536
	}
	timeout := c.Timeout
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	helper := c.Helper
	if helper == nil {
		helper = UnavailableClipboard{}
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	if c.Revoked != nil {
		go func() {
			select {
			case <-c.Revoked:
				cancel()
			case <-ctx.Done():
			}
		}()
	}
	switch req.Op {
	case "get":
		if req.Text != nil {
			return nil, errObj("invalid_params", "clipboard get takes no text")
		}
		text, err := helper.Get(ctx)
		if errors.Is(err, errClipboardTooLarge) {
			pe := errObj("clipboard_too_large", "clipboard text exceeds %d bytes", max)
			c.auditEvent("clipboard_denied", pe.Code, pe.Message)
			return nil, pe
		}
		if err != nil {
			c.auditEvent("clipboard_get_failed", "clipboard_unavailable", err.Error())
			return nil, errObj("clipboard_unavailable", "clipboard get failed: %v", err)
		}
		if pe := validateClipboard(text, max); pe != nil {
			c.auditEvent("clipboard_denied", pe.Code, pe.Message)
			return nil, pe
		}
		c.auditEvent("clipboard_get", "ok", "")
		return map[string]any{"text": string(text)}, nil
	case "set":
		if req.Text == nil {
			return nil, errObj("invalid_params", "clipboard set requires text")
		}
		text := []byte(*req.Text)
		if pe := validateClipboard(text, max); pe != nil {
			c.auditEvent("clipboard_denied", pe.Code, pe.Message)
			return nil, pe
		}
		if err := helper.Set(ctx, text); err != nil {
			c.auditEvent("clipboard_set_failed", "clipboard_unavailable", err.Error())
			return nil, errObj("clipboard_unavailable", "clipboard set failed: %v", err)
		}
		c.auditEvent("clipboard_set", "ok", "")
		return map[string]any{"bytes": len(text)}, nil
	default:
		return nil, errObj("invalid_params", "unknown clipboard op %q", req.Op)
	}
}
