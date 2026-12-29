// SPDX-License-Identifier: GPL-3.0-or-later
//go:build windows

package main

import (
	"bytes"
	"strings"
	"testing"
)

// Pure encoding tests; nothing here touches the system clipboard.

func TestRoundTrip(t *testing.T) {
	for _, s := range []string{"a", "héllo\r\n世界", "😀x", "\uFFFD", strings.Repeat("a", maxTextBytes),
		strings.Repeat("😀", maxTextBytes/4)} {
		u, err := encodeUTF16([]byte(s))
		if err != nil || u[len(u)-1] != 0 {
			t.Fatalf("encode %q: %v", s[:min(len(s), 8)], err)
		}
		got, err := decodeUTF16(u[:len(u)-1])
		if err != nil || !bytes.Equal(got, []byte(s)) {
			t.Fatalf("roundtrip %q: %v", s[:min(len(s), 8)], err)
		}
	}
}

func TestEncodeRejects(t *testing.T) {
	for name, b := range map[string][]byte{
		"empty":     {},
		"nul":       []byte("a\x00b"),
		"badutf8":   {0xff},
		"surrogate": {0xed, 0xa0, 0x80},
		"toolarge":  bytes.Repeat([]byte("a"), maxTextBytes+1),
	} {
		if _, err := encodeUTF16(b); err == nil {
			t.Errorf("%s: expected rejection", name)
		}
	}
}

func TestDecodeRejects(t *testing.T) {
	big := make([]uint16, maxTextBytes+1)
	for i := range big {
		big[i] = 'a'
	}
	wide := make([]uint16, maxTextBytes/3+1) // 3 UTF-8 bytes each
	for i := range wide {
		wide[i] = 0x4e16
	}
	for name, u := range map[string][]uint16{
		"empty":    {},
		"nul":      {'a', 0, 'b'},
		"lonehigh": {0xd83d},
		"lonelow":  {0xde00, 'a'},
		"reversed": {0xde00, 0xd83d},
		"highhigh": {0xd83d, 0xd83d},
		"toolong":  big,
		"toowide":  wide,
	} {
		if _, err := decodeUTF16(u); err == nil {
			t.Errorf("%s: expected rejection", name)
		}
	}
}

func TestTrimAtNUL(t *testing.T) {
	if u, ok := trimAtNUL([]uint16{'a', 'b', 0, 'c'}); !ok || len(u) != 2 {
		t.Fatalf("got %v %v", u, ok)
	}
	if u, ok := trimAtNUL([]uint16{'a'}); ok || len(u) != 1 {
		t.Fatalf("got %v %v", u, ok)
	}
}

func TestUsageRejected(t *testing.T) {
	for _, a := range [][]string{nil, {"--clipboard-stdio"}, {"--clipboard-stdio", "watch"},
		{"get"}, {"--clipboard-stdio", "get", "x"}, {"--clipboard-stdio=get", "get"}} {
		var out bytes.Buffer
		if c := run(a, strings.NewReader(""), &out); c != exitUsage || out.Len() != 0 {
			t.Errorf("%v: code %d out %d", a, c, out.Len())
		}
	}
}
