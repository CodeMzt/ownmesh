// SPDX-License-Identifier: GPL-3.0-or-later

package remote

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"ownmesh/remote-go/internal/vectors"
)

func TestPublicAPISmoke(t *testing.T) {
	e := NewEngine()
	defer e.Destroy()
	if e.Version() != Version() || !strings.HasPrefix(Version(), "ownmesh-remote-go/") {
		t.Fatalf("version = %s", e.Version())
	}
	handle, res := e.Open([]byte(`{"v":1,"op":"open","params":{}}`), nil)
	if handle == 0 || !strings.Contains(string(res), `"ok":true`) {
		t.Fatalf("open: %s", res)
	}
	call := e.Call(handle, []byte(`{"v":1,"op":"ping"}`), nil)
	var env map[string]any
	if err := json.Unmarshal(call, &env); err != nil || env["ok"] != true {
		t.Fatalf("ping: %s", call)
	}
	// Trust API smoke: verify a bootstrap vector and bind its locator.
	var f struct {
		Vectors []struct {
			Bundle  json.RawMessage `json:"bundle"`
			Locator string          `json:"locator"`
		} `json:"vectors"`
	}
	raw := vectors.Read("bootstrap.json")
	if err := json.Unmarshal(raw, &f); err != nil {
		t.Fatal(err)
	}
	var issued struct {
		IssuedAt string `json:"issued_at"`
	}
	_ = json.Unmarshal(f.Vectors[0].Bundle, &issued)
	now, _ := time.Parse("2006-01-02T15:04:05Z", issued.IssuedAt)
	b, err := VerifyBundle(f.Vectors[0].Bundle, now.Add(time.Second))
	if err != nil {
		t.Fatalf("VerifyBundle: %v", err)
	}
	loc, err := ParseLocator(f.Vectors[0].Locator)
	if err != nil {
		t.Fatalf("ParseLocator: %v", err)
	}
	if err := VerifyLocatorBundle(loc, b); err != nil {
		t.Fatalf("VerifyLocatorBundle: %v", err)
	}
	if st := TrustStateFromBundle(b); len(st.Keys) == 0 {
		t.Fatal("no authority keys seeded from bundle")
	}
	cred, err := DeriveDesktopCredential("pass1234", "dev_work_pc")
	if err != nil || string(cred[:]) != "pass1234" {
		t.Fatalf("DeriveDesktopCredential: %q %v", cred, err)
	}
	resp, err := VncAuthResponse(cred[:], make([]byte, 16))
	if err != nil {
		t.Fatalf("VncAuthResponse: %v", err)
	}
	if len(resp) != 16 {
		t.Fatal("bad response length")
	}
	if c := CodeOf(&EngineError{Code: "invalid_handle"}); c != "invalid_handle" {
		t.Fatalf("CodeOf engine error = %s", c)
	}
}
