// SPDX-License-Identifier: GPL-3.0-or-later

package vnc

import (
	"bytes"
	"encoding/hex"
	"strings"
	"testing"
)

func TestVncAuthKnownVectors(t *testing.T) {
	// Independent VncAuth test vectors from John the Ripper's vnc_fmt_plug.c as
	// transcribed in nmap nselib/vnc.lua unit tests (pass, challenge, response).
	vectors := []struct {
		pass      string
		challenge string
		response  string
	}{
		{"1234567890", "2f7532b3efd17eea5dd3a0949ffdf1d8", "0eb42d4d9ac1ef1b6ef6647b9594a621"},
		{"123", "7963f9bb7ba6a42a085763808156f570", "475b10d05648e4110d77f03916106f98"},
		{"Password", "0805b790b58e967f2a350a0c99de3881", "aecb26faeaaa62d79636a5934bac1078"},
		{"pass\xc2\xa3", "84076f040550eea9341967633b5f3855", "807575689582379f7d807f736de9e434"},
	}
	for _, v := range vectors {
		cred := []byte(v.pass)
		if len(cred) > 8 {
			cred = cred[:8] // legacy VNC truncation, applied explicitly by callers/tests
		}
		ch, _ := hex.DecodeString(v.challenge)
		want, _ := hex.DecodeString(v.response)
		got, err := Response(cred, ch)
		if err != nil {
			t.Fatalf("Response(%q): %v", v.pass, err)
		}
		if !bytes.Equal(got[:], want) {
			t.Errorf("password %q response = %x, want %x", v.pass, got, want)
		}
	}
}

func TestVncAuthZeroChallenge(t *testing.T) {
	// os-autoinst 27-consoles-vnc.t: password "supersecret" (first 8 bytes used),
	// all-zero challenge -> 80d03992 b0db4495 80d03992 b0db4495.
	got, err := Response([]byte("supersec"), make([]byte, 16))
	if err != nil {
		t.Fatal(err)
	}
	want, _ := hex.DecodeString("80d03992b0db449580d03992b0db4495")
	if !bytes.Equal(got[:], want) {
		t.Fatalf("response = %x, want %x", got, want)
	}
}

func TestVncAuthRejections(t *testing.T) {
	if _, err := Response(nil, make([]byte, 16)); CodeOf(err) != "invalid_credential" {
		t.Fatalf("empty credential: %v", err)
	}
	if _, err := Response(make([]byte, 9), make([]byte, 16)); CodeOf(err) != "invalid_credential" {
		t.Fatalf("9-byte credential: %v", err)
	}
	if _, err := Response([]byte("12345678"), make([]byte, 15)); CodeOf(err) != "invalid_challenge" {
		t.Fatalf("short challenge: %v", err)
	}
	// Challenge/credential inputs are not mutated.
	cred := []byte("password")
	ch := bytes.Repeat([]byte{0x5a}, 16)
	chCopy := append([]byte(nil), ch...)
	credCopy := append([]byte(nil), cred...)
	if _, err := Response(cred, ch); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(cred, credCopy) || !bytes.Equal(ch, chCopy) {
		t.Fatal("inputs mutated")
	}
}

func TestDeriveCredentialVectors(t *testing.T) {
	// 8 printable ASCII bytes pass through unchanged.
	for _, s := range []string{"pass1234", "ab cd ef", "ABCDEFGH", "~!@#$%^&"} {
		got, err := DeriveCredential(s, "dev_work_pc")
		if err != nil {
			t.Fatalf("passthrough %q: %v", s, err)
		}
		if string(got[:]) != s {
			t.Fatalf("passthrough %q = %q", s, got)
		}
	}
	// Derivation vectors cross-checked with Python hashlib.pbkdf2_hmac.
	cases := []struct {
		pass   string
		peer   string
		expect string
	}{
		{"correct horse battery staple", "dev_work_pc", "kJSq2u96"},
		{"pässwörd", "dev_work_pc", "r3XgAooS"},
		{"secret", "dev_work_pc", "F6UOqklu"},
		{"1234567", "dev_work_pc", "wkA-hoDg"},
		{"密码密码密码", "dev_phone_a", "3e2trpBs"},
		// Exactly 8 bytes but with non-ASCII/space outside printable ASCII -> derived.
		{"pass\u00e9", "dev_work_pc", ""},
		{"12345678", "dev_work_pc", "12345678"},
	}
	for _, c := range cases {
		got, err := DeriveCredential(c.pass, c.peer)
		if err != nil {
			t.Fatalf("DeriveCredential(%q): %v", c.pass, err)
		}
		if c.expect != "" && string(got[:]) != c.expect {
			t.Errorf("DeriveCredential(%q, %q) = %q, want %q", c.pass, c.peer, got, c.expect)
		}
		// Derived credentials are always 8 printable ASCII bytes usable by VncAuth.
		if !validPrintableASCII(got[:]) {
			t.Errorf("credential for %q is not printable ASCII: %q", c.pass, got)
		}
		if c.expect == "" {
			// derived (not passthrough): must differ from the 8-byte input
			if string(got[:]) == c.pass {
				t.Errorf("non-printable-ASCII 8-byte input was not derived")
			}
			if strings.ContainsAny(string(got[:]), "=+/") {
				t.Errorf("derived credential not unpadded base64url: %q", got)
			}
		}
		// Determinism.
		again, err := DeriveCredential(c.pass, c.peer)
		if err != nil || again != got {
			t.Fatalf("derivation not deterministic")
		}
		// Peer id is part of the salt: a different peer yields a different credential
		// (unless the 8-byte passthrough rule applies).
		if len([]byte(c.pass)) != 8 || !validPrintableASCII([]byte(c.pass)) {
			other, err := DeriveCredential(c.pass, "dev_other_pc")
			if err != nil {
				t.Fatal(err)
			}
			if other == got {
				t.Errorf("peer id not bound into derivation")
			}
		}
	}
}

func TestDeriveCredentialRejections(t *testing.T) {
	bad := []struct {
		name   string
		pass   []byte
		peer   string
		expect string
	}{
		{"invalid utf8", []byte{0xff, 0xfe}, "dev_work_pc", "passphrase_invalid_utf8"},
		{"nul", []byte("abc\x00def"), "dev_work_pc", "passphrase_contains_nul"},
		{"blank spaces", []byte("   \t "), "dev_work_pc", "passphrase_blank"},
		{"empty", []byte{}, "dev_work_pc", "passphrase_blank"},
		{"too long", bytes.Repeat([]byte("a"), 1025), "dev_work_pc", "passphrase_too_long"},
		{"empty peer", []byte("secret"), "", "peer_id_invalid"},
		{"peer with slash", []byte("secret"), "dev/work", "peer_id_invalid"},
		{"peer with newline", []byte("secret"), "dev\nwork", "peer_id_invalid"},
	}
	for _, c := range bad {
		_, err := DeriveCredentialBytes(c.pass, c.peer)
		if err == nil {
			t.Errorf("%s: expected error", c.name)
			continue
		}
		if CodeOf(err) != c.expect {
			t.Errorf("%s: code = %s, want %s", c.name, CodeOf(err), c.expect)
		}
	}
	// Exactly 1024 bytes is allowed.
	if _, err := DeriveCredentialBytes(bytes.Repeat([]byte("a"), 1024), "dev_work_pc"); err != nil {
		t.Errorf("1024-byte passphrase rejected: %v", err)
	}
}

func TestBitReverse(t *testing.T) {
	if ReverseBits(0x01) != 0x80 || ReverseBits(0x80) != 0x01 || ReverseBits(0xf0) != 0x0f || ReverseBits(0x00) != 0x00 {
		t.Fatal("bit reverse table wrong")
	}
	for i := 0; i < 256; i++ {
		if ReverseBits(ReverseBits(byte(i))) != byte(i) {
			t.Fatalf("not an involution at %d", i)
		}
	}
}
