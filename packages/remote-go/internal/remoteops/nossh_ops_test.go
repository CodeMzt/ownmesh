//go:build ownmesh_no_ssh

// SPDX-License-Identifier: GPL-3.0-or-later

package remoteops

import (
	"testing"

	"ownmesh/remote-go/internal/rfb"
	"ownmesh/remote-go/internal/transport"
)

func TestNoSSHOpsReturnNotConfigured(t *testing.T) {
	e := transport.NewEngine()
	defer e.Destroy()
	if err := Register(e, Deps{}); err != nil {
		t.Fatalf("Register: %v", err)
	}
	h, raw := e.Open([]byte(`{"v":1,"op":"open","params":{}}`), nil)
	if h == 0 {
		t.Fatalf("Open failed: %s", string(raw))
	}
	defer e.Close(h)
	ops := []string{
		"files.list",
		"transfer.upload.begin",
		"transfer.upload.resume",
		"transfer.upload.write",
		"transfer.upload.commit",
		"transfer.upload.abort",
		"transfer.upload.status",
		"transfer.download.begin",
		"transfer.download.read",
		"transfer.download.close",
	}
	for _, op := range ops {
		env := callOp(t, e, h, op, map[string]any{}, nil)
		if env["ok"] != false || env["code"] != rfb.ErrNotConfigured {
			t.Fatalf("%s = %+v, want code=%s", op, env, rfb.ErrNotConfigured)
		}
	}
}
