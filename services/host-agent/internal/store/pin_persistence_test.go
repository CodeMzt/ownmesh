// SPDX-License-Identifier: GPL-3.0-or-later

package store_test

import (
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"ownmesh/services/host-agent/internal/config"
	"ownmesh/services/host-agent/internal/policy"
)

func TestDefaultPolicyKeysPath(t *testing.T) {
	want := "/var/lib/ownmesh/host-agent/policy-keys.json"
	if runtime.GOOS == "windows" {
		base := t.TempDir()
		t.Setenv("ProgramData", base)
		want = filepath.Join(base, "OwnMesh", "host-agent", "policy-keys.json")
	}
	if got := config.DefaultPolicyKeysPath("unrelated-state-dir"); got != want {
		t.Fatalf("default pin path = %q, want %q", got, want)
	}
}

func TestPinCommitReplacesFileAndCleansFailedRename(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "policy-keys.json")
	pub, _, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	st, err := policy.OpenStateStore(path, []policy.KeyBinding{{
		Kid: "hp_test", PublicKey: base64.RawURLEncoding.EncodeToString(pub),
		NotBefore: "2025-01-01T00:00:00Z", NotAfter: "2030-01-01T00:00:00Z",
	}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	// An alias of the original file would also change on an in-place write.
	old := filepath.Join(dir, "old.json")
	if err := os.Link(path, old); err != nil {
		t.Fatal(err)
	}
	next := st.State()
	next.LastPolicyRevision = 1
	if wrote, err := st.Commit(next); err != nil || !wrote {
		t.Fatalf("pin replacement: wrote=%v err=%v", wrote, err)
	}
	checkRevision := func(file string, want int64) {
		t.Helper()
		reopened, err := policy.OpenStateStore(file, nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		if got := reopened.State().LastPolicyRevision; got != want {
			t.Fatalf("revision of %s = %d, want %d", filepath.Base(file), got, want)
		}
	}
	checkRevision(old, 0)
	checkRevision(path, 1)

	// Force the same-directory temporary file's final rename to fail.
	saved := filepath.Join(dir, "saved.json")
	if err := os.Rename(path, saved); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(path, 0o700); err != nil {
		t.Fatal(err)
	}
	next.LastPolicyRevision = 2
	wrote, err := st.Commit(next)
	var rename *os.LinkError
	if !errors.As(err, &rename) || rename.Op != "rename" || rename.New != path || filepath.Dir(rename.Old) != dir {
		t.Fatalf("expected same-directory rename failure, got %v", err)
	}
	if wrote || st.State().LastPolicyRevision != 1 {
		t.Fatal("failed rename advanced pin state")
	}
	checkRevision(saved, 1)
	if _, err := os.Lstat(rename.Old); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected removal of failed temporary file, got %v", err)
	}
}
