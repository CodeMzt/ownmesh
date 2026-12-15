package identity

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestLoadOrCreateHostKey(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "keys", "host_key")
	key, err := LoadOrCreate(path)
	if err != nil {
		t.Fatalf("LoadOrCreate: %v", err)
	}
	if !key.Generated {
		t.Fatalf("new key not marked generated")
	}
	if len(key.FingerprintHex()) != 64 || strings.Trim(key.FingerprintHex(), "0123456789abcdef") != "" {
		t.Fatalf("bad SHA-256 hex fingerprint %q", key.FingerprintHex())
	}
	if !strings.HasPrefix(key.FingerprintOpenSSH(), "SHA256:") {
		t.Fatalf("bad OpenSSH fingerprint %q", key.FingerprintOpenSSH())
	}
	if key.FingerprintPolicy() != key.FingerprintOpenSSH()+"=" {
		t.Fatal("target certificate fingerprint must use padded base64")
	}
	if !strings.Contains(key.AuthorizedKey(), "ssh-ed25519 ") {
		t.Fatalf("authorized key line = %q", key.AuthorizedKey())
	}
	if runtime.GOOS != "windows" {
		fi, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if fi.Mode().Perm() != 0o600 {
			t.Fatalf("host key mode = %o, want 0600", fi.Mode().Perm())
		}
		di, _ := os.Stat(filepath.Dir(path))
		if di.Mode().Perm() != 0o700 {
			t.Fatalf("host key dir mode = %o, want 0700", di.Mode().Perm())
		}
	}
	signer, err := key.Signer()
	if err != nil || signer.PublicKey().Type() != "ssh-ed25519" {
		t.Fatalf("signer: %v", err)
	}
	// Reload returns the identical key and fingerprint.
	key2, err := LoadOrCreate(path)
	if err != nil {
		t.Fatalf("reload: %v", err)
	}
	if key2.Generated {
		t.Fatalf("reloaded key marked generated")
	}
	if key2.FingerprintHex() != key.FingerprintHex() || !key2.Public.Equal(key.Public) {
		t.Fatalf("fingerprint changed after reload")
	}
	// Corrupt key file fails closed instead of regenerating.
	bad := filepath.Join(dir, "badkey")
	if err := os.WriteFile(bad, []byte("not a key"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadOrCreate(bad); err == nil {
		t.Fatalf("corrupt host key accepted")
	}
}
