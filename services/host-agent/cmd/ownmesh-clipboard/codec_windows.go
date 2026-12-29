// SPDX-License-Identifier: GPL-3.0-or-later
//go:build windows

package main

import (
	"errors"
	"unicode/utf16"
	"unicode/utf8"
)

// maxTextBytes matches the host-agent ownmesh-clipboard-v1 default limit.
const maxTextBytes = 65536

var errInvalidText = errors.New("invalid clipboard text")

// validateText mirrors execops.validateClipboard: non-empty, bounded,
// valid UTF-8 and free of NUL bytes.
func validateText(b []byte) error {
	if len(b) == 0 || len(b) > maxTextBytes || !utf8.Valid(b) {
		return errInvalidText
	}
	for _, c := range b {
		if c == 0 {
			return errInvalidText
		}
	}
	return nil
}

// encodeUTF16 converts validated UTF-8 into NUL-terminated UTF-16 suitable
// for CF_UNICODETEXT.
func encodeUTF16(b []byte) ([]uint16, error) {
	if err := validateText(b); err != nil {
		return nil, err
	}
	out := make([]uint16, 0, len(b)+1)
	for _, r := range string(b) {
		out = utf16.AppendRune(out, r)
	}
	return append(out, 0), nil
}

// decodeUTF16 strictly converts UTF-16 (without terminator) to UTF-8.
// Unpaired surrogates, NUL and oversize results are rejected.
func decodeUTF16(u []uint16) ([]byte, error) {
	out := make([]byte, 0, len(u))
	for i := 0; i < len(u); i++ {
		r := rune(u[i])
		if r == 0 {
			return nil, errInvalidText
		}
		if utf16.IsSurrogate(r) {
			if i+1 >= len(u) {
				return nil, errInvalidText
			}
			r = utf16.DecodeRune(r, rune(u[i+1]))
			if r == utf8.RuneError {
				return nil, errInvalidText
			}
			i++
		}
		if len(out)+utf8.RuneLen(r) > maxTextBytes {
			return nil, errInvalidText
		}
		out = utf8.AppendRune(out, r)
	}
	if err := validateText(out); err != nil {
		return nil, err
	}
	return out, nil
}

// trimAtNUL returns the units before the first NUL terminator. ok is false
// when no terminator is present within buf.
func trimAtNUL(buf []uint16) (units []uint16, ok bool) {
	for i, v := range buf {
		if v == 0 {
			return buf[:i], true
		}
	}
	return buf, false
}
