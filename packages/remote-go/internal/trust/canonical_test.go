// SPDX-License-Identifier: GPL-3.0-or-later

package trust

import (
	"bytes"
	"strings"
	"testing"
)

func TestCanonicalJSONPrimitives(t *testing.T) {
	cases := []struct {
		in   string
		want string
	}{
		{`{ "b" : [ true, null, -0 ], "a": 1 }`, `{"a":1,"b":[true,null,0]}`},
		{`{"z":"\/","a":"\u0041\n\t\b\f\r\"\\","m":"\u00e9\ud83d\ude00"}`, "{\"a\":\"A\\n\\t\\b\\f\\r\\\"\\\\\",\"m\":\"é😀\",\"z\":\"/\"}"},
		{`{"k":"<>&\u0001\u001f"}`, `{"k":"<>&\u0001\u001f"}`},
		{`[]`, `[]`},
		{`{}`, `{}`},
		{`9007199254740991`, `9007199254740991`},
		{`-9007199254740991`, `-9007199254740991`},
		{`{"b":2,"a":1,"ä":3}`, `{"a":1,"b":2,"ä":3}`}, // code point order
	}
	for _, c := range cases {
		got, err := Canonicalize([]byte(c.in))
		if err != nil {
			t.Errorf("Canonicalize(%s): %v", c.in, err)
			continue
		}
		if string(got) != c.want {
			t.Errorf("Canonicalize(%s) = %s, want %s", c.in, got, c.want)
		}
	}
}

func TestCanonicalJSONRejections(t *testing.T) {
	cases := []struct {
		name string
		in   string
		code string
	}{
		{"float", `{"a":1.5}`, CodeFloatNotAllowed},
		{"exponent", `{"a":1e3}`, CodeFloatNotAllowed},
		{"negative exponent", `{"a":-2E-1}`, CodeFloatNotAllowed},
		{"out of range high", `9007199254740992`, CodeIntegerOutOfRange},
		{"out of range low", `-9007199254740992`, CodeIntegerOutOfRange},
		{"huge", `99999999999999999999999999999`, CodeIntegerOutOfRange},
		{"duplicate key", `{"a":1,"a":2}`, CodeDuplicateKey},
		{"nested duplicate", `{"x":{"a":1,"a":2}}`, CodeDuplicateKey},
		{"invalid utf8", "{\"a\":\"\xff\"}", CodeInvalidUTF8},
		{"lone high surrogate", `"\ud800"`, CodeInvalidStringEscape},
		{"lone low surrogate", `"\udc00"`, CodeInvalidStringEscape},
		{"bad pair", `"\ud800\u0041"`, CodeInvalidStringEscape},
		{"leading zero", `01`, CodeInvalidJSON},
		{"trailing data", `{} {}`, CodeInvalidJSON},
		{"unquoted key", `{a:1}`, CodeInvalidJSON},
		{"single quote", `{'a':1}`, CodeInvalidJSON},
		{"unescaped control", "\"a\nb\"", CodeInvalidJSON},
		{"empty", ``, CodeInvalidJSON},
		{"bad escape", `"\x"`, CodeInvalidStringEscape},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			_, err := Canonicalize([]byte(c.in))
			mustCode(t, err, c.code)
		})
	}
}

func TestCanonicalJSONDepthLimit(t *testing.T) {
	deep := strings.Repeat("[", 100) + strings.Repeat("]", 100)
	_, err := Canonicalize([]byte(deep))
	mustCode(t, err, CodeInvalidJSON)
}

func TestBase64URLStrict(t *testing.T) {
	raw := bytes.Repeat([]byte{0xfb, 0xff}, 16) // 32 bytes, non-zero trailing bits edge
	enc := EncodeBase64URL(raw)
	if strings.ContainsAny(enc, "=+") {
		t.Fatalf("not unpadded url encoding: %s", enc)
	}
	dec, err := DecodeBase64URL(enc, 32)
	if err != nil || !bytes.Equal(dec, raw) {
		t.Fatalf("roundtrip failed: %v", err)
	}
	if _, err := DecodeBase64URL(enc+"=", -1); err == nil {
		t.Fatalf("padding accepted")
	}
	if _, err := DecodeBase64URL("AA==", -1); err == nil {
		t.Fatalf("std base64 padding accepted")
	}
	if _, err := DecodeBase64URL("AB", -1); err == nil {
		t.Fatalf("non-zero trailing bits accepted")
	}
	if _, err := DecodeBase64URL("A+/A", -1); err == nil {
		t.Fatalf("std alphabet accepted")
	}
	if _, err := DecodeBase64URL(" AAAA", -1); err == nil {
		t.Fatalf("whitespace accepted")
	}
}

func TestTimestampStrict(t *testing.T) {
	if _, err := ParseTimestamp("2026-01-01T00:00:00Z"); err != nil {
		t.Fatalf("valid timestamp rejected: %v", err)
	}
	for _, s := range []string{"2026-01-01T00:00:00+00:00", "2026-01-01T00:00:00.5Z", "2026-01-01 00:00:00Z", "2026-13-01T00:00:00Z", "not-a-time"} {
		if _, err := ParseTimestamp(s); err == nil {
			t.Errorf("invalid timestamp accepted: %q", s)
		}
	}
}
