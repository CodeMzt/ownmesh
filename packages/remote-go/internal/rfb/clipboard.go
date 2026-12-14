// SPDX-License-Identifier: GPL-3.0-or-later

package rfb

import (
	"bytes"
	"compress/zlib"
	"encoding/binary"
	"io"
	"strings"
	"unicode/utf8"
)

// ValidateClipboardText enforces 03 §6.3: valid UTF-8, non-empty, no NUL, and
// at most 65,536 bytes. Text is rejected with a stable error, never truncated.
func ValidateClipboardText(text string) error {
	if !utf8.ValidString(text) {
		return fail(ErrClipboardInvalid, "clipboard text must be valid UTF-8")
	}
	if len(text) == 0 {
		return fail(ErrClipboardInvalid, "clipboard text must not be empty")
	}
	if len(text) > ClipboardMaxBytes {
		return fail(ErrClipboardTooLarge, "clipboard text exceeds 64 KiB")
	}
	if strings.IndexByte(text, 0) >= 0 {
		return fail(ErrClipboardInvalid, "clipboard text must not contain NUL")
	}
	return nil
}

// Latin1ToUTF8 converts RFB standard cut text (ISO 8859-1) to a UTF-8 string.
func Latin1ToUTF8(b []byte) string {
	var sb strings.Builder
	sb.Grow(len(b))
	for _, c := range b {
		sb.WriteRune(rune(c))
	}
	return sb.String()
}

// InflateBounded inflates a zlib stream, failing with clipboard_too_large when
// output exceeds max. Input size is checked by the caller against
// ClipboardCompressedMax.
func InflateBounded(data []byte, max int) ([]byte, error) {
	zr, err := zlib.NewReader(bytes.NewReader(data))
	if err != nil {
		return nil, fail(ErrClipboardInvalid, "invalid zlib clipboard stream")
	}
	defer zr.Close()
	var out bytes.Buffer
	n, err := io.Copy(&out, io.LimitReader(zr, int64(max)+1))
	if err != nil {
		return nil, fail(ErrClipboardInvalid, "zlib clipboard stream corrupt")
	}
	if n > int64(max) {
		return nil, fail(ErrClipboardTooLarge, "inflated clipboard data exceeds bound")
	}
	return out.Bytes(), nil
}

// Deflate compresses bytes with zlib for the extended clipboard.
func Deflate(data []byte) ([]byte, error) {
	var buf bytes.Buffer
	zw := zlib.NewWriter(&buf)
	if _, err := zw.Write(data); err != nil {
		return nil, err
	}
	if err := zw.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// DecodeExtendedClipboard parses the flags + payload of an extended clipboard
// ServerCutText message. Only the UTF-8 text format is accepted; unsupported
// formats fail closed with unsupported_clipboard_format. It returns the
// surfaced text only for Provide actions (hasText=true).
func DecodeExtendedClipboard(flags uint32, data []byte) (text string, hasText bool, err error) {
	actions := flags & ClipboardActions
	formats := flags & ClipboardFormats
	// Exactly one action bit must be set.
	if actions == 0 || actions&(actions-1) != 0 {
		return "", false, fail(ErrClipboardInvalid, "extended clipboard requires exactly one action")
	}
	if formats == 0 {
		return "", false, fail(ErrClipboardInvalid, "extended clipboard requires a format flag")
	}
	if formats&^ClipboardUTF8 != 0 {
		return "", false, fail(ErrUnsupportedClipFormat, "only UTF-8 text clipboard format is supported")
	}
	switch actions {
	case ClipboardProvide:
		if len(data) > ClipboardCompressedMax {
			return "", false, fail(ErrClipboardTooLarge, "compressed clipboard input exceeds 2x64KiB+64")
		}
		raw, ierr := InflateBounded(data, 4+ClipboardMaxBytes)
		if ierr != nil {
			return "", false, ierr
		}
		if len(raw) < 4 {
			return "", false, fail(ErrClipboardInvalid, "truncated clipboard provide payload")
		}
		l := binary.BigEndian.Uint32(raw[0:4])
		if l == 0 || l > ClipboardMaxBytes {
			return "", false, fail(ErrClipboardTooLarge, "clipboard provide length out of range")
		}
		if int(l) != len(raw)-4 {
			return "", false, fail(ErrClipboardInvalid, "clipboard provide length mismatch")
		}
		text := string(raw[4:])
		if verr := ValidateClipboardText(text); verr != nil {
			return "", false, verr
		}
		return text, true, nil
	case ClipboardCaps:
		if len(data)%4 != 0 {
			return "", false, fail(ErrClipboardInvalid, "clipboard caps payload length invalid")
		}
		// Only UTF8 is accepted, so exactly one length word is expected.
		if len(data) != 4 {
			return "", false, fail(ErrClipboardInvalid, "clipboard caps count mismatch")
		}
		if l := binary.BigEndian.Uint32(data); l == 0 || l > ClipboardMaxBytes {
			return "", false, fail(ErrClipboardInvalid, "clipboard caps length out of range")
		}
		return "", false, nil
	case ClipboardNotify, ClipboardRequest, ClipboardPeek:
		if len(data) != 0 {
			return "", false, fail(ErrClipboardInvalid, "clipboard control action must not carry data")
		}
		return "", false, nil
	default:
		return "", false, fail(ErrClipboardInvalid, "unknown clipboard action")
	}
}

// EncodeServerCutText builds a standard ServerCutText message (server side
// helper used by tests; the client consumes it).
func EncodeServerCutText(text string) []byte {
	b := make([]byte, 8+len(text))
	b[0] = ServerMsgServerCutText
	binary.BigEndian.PutUint32(b[4:8], uint32(len(text)))
	copy(b[8:], text)
	return b
}

// EncodeServerExtendedClipboard builds an extended clipboard ServerCutText
// message (for tests): type 3, padding, negative length = -(4+len(body)),
// flags u32, body.
func EncodeServerExtendedClipboard(flags uint32, body []byte) []byte {
	b := make([]byte, 8+4+len(body))
	b[0] = ServerMsgServerCutText
	binary.BigEndian.PutUint32(b[4:8], uint32(int32(-(4 + len(body)))))
	binary.BigEndian.PutUint32(b[8:12], flags)
	copy(b[12:], body)
	return b
}

// EncodeExtendedClipboardProvide returns flags and compressed body for a text
// provide message.
func EncodeExtendedClipboardProvide(text string) (uint32, []byte, error) {
	if err := ValidateClipboardText(text); err != nil {
		return 0, nil, err
	}
	raw := make([]byte, 4+len(text))
	binary.BigEndian.PutUint32(raw[0:4], uint32(len(text)))
	copy(raw[4:], text)
	body, err := Deflate(raw)
	if err != nil {
		return 0, nil, fail(ErrClipboardInvalid, "compression failed")
	}
	return ClipboardUTF8 | ClipboardProvide, body, nil
}

// EncodeClientCutText builds the standard ClientCutText message for text.
func EncodeClientCutText(text string) ([]byte, error) {
	if err := ValidateClipboardText(text); err != nil {
		return nil, err
	}
	b := make([]byte, 8+len(text))
	b[0] = ClientMsgClientCutText
	binary.BigEndian.PutUint32(b[4:8], uint32(len(text)))
	copy(b[8:], text)
	return b, nil
}

// EncodeClientExtendedClipboardProvide builds an extended clipboard
// ClientCutText provide message (negative length, UTF8|Provide, zlib body).
func EncodeClientExtendedClipboardProvide(text string) ([]byte, error) {
	if err := ValidateClipboardText(text); err != nil {
		return nil, err
	}
	raw := make([]byte, 4+len(text))
	binary.BigEndian.PutUint32(raw[0:4], uint32(len(text)))
	copy(raw[4:], text)
	body, err := Deflate(raw)
	if err != nil {
		return nil, fail(ErrClipboardInvalid, "compression failed")
	}
	flags := ClipboardUTF8 | ClipboardProvide
	b := make([]byte, 8+4+len(body))
	b[0] = ClientMsgClientCutText
	binary.BigEndian.PutUint32(b[4:8], uint32(int32(-(4 + len(body)))))
	binary.BigEndian.PutUint32(b[8:12], flags)
	copy(b[12:], body)
	return b, nil
}

// EncodeClientExtendedClipboardCaps builds a caps advertisement: negative
// length -8, flags UTF8|Caps, u32 max text length.
func EncodeClientExtendedClipboardCaps() []byte {
	b := make([]byte, 8+8)
	b[0] = ClientMsgClientCutText
	neg := int32(-8)
	binary.BigEndian.PutUint32(b[4:8], uint32(neg))
	binary.BigEndian.PutUint32(b[8:12], ClipboardUTF8|ClipboardCaps)
	binary.BigEndian.PutUint32(b[12:16], ClipboardMaxBytes)
	return b
}
