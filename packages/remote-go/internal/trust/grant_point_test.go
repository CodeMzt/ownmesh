// SPDX-License-Identifier: GPL-3.0-or-later

package trust

import (
	"crypto/ecdh"
	"encoding/base64"
	"testing"
)

func TestSSHGrantPointAndDenials(t *testing.T) {
	scalar := make([]byte, 32)
	scalar[31] = 7
	key, err := ecdh.P256().NewPrivateKey(scalar)
	if err != nil {
		t.Fatal("cannot construct test point")
	}
	encode := base64.RawURLEncoding.EncodeToString
	point := key.PublicKey().Bytes()
	grant := map[string]any{
		"source_id": "dev_phone_a", "name": "phone-a", "public_key": encode(point),
		"remote": "deny", "files": "read", "clipboard": false,
	}
	check := func(ok bool) {
		t.Helper()
		_, err := parsePolicyGrants([]any{grant})
		if (err == nil) != ok {
			t.Fatalf("expected acceptance=%t", ok)
		}
	}
	check(true)
	grant["files"] = "deny"
	check(false)
	grant["remote"] = "view"
	check(true)
	grant["clipboard"] = true
	check(false)
	grant["clipboard"] = false
	for _, invalid := range []string{
		encode(append([]byte{4}, make([]byte, 64)...)), encode(point) + "=",
		encode(append([]byte{2}, point[1:33]...)), encode(point[1:]),
	} {
		grant["public_key"] = invalid
		check(false)
	}
}
