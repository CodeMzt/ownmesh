// SPDX-License-Identifier: GPL-3.0-or-later

package trust

import (
	"bytes"
	"encoding/base64"
	"math"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf16"
	"unicode/utf8"
)

// MaxSafeInteger is 2^53-1, the largest integer permitted in canonical JSON.
const MaxSafeInteger int64 = 9007199254740991

const canonicalMaxDepth = 64

// Canonical value model:
//
//	null   -> nil
//	boolean-> bool
//	string -> string
//	integer-> int64 (always within [-(2^53-1), 2^53-1])
//	array  -> []any
//	object -> map[string]any (string keys only)
//
// Floating-point numbers, duplicate keys, lone surrogates, invalid UTF-8 and
// out-of-range integers are rejected.

type jsonParser struct {
	data   []byte
	pos    int
	depth  int
	maxInt uint64
}

// ParseJSON parses strict canonical-profile JSON into the canonical value
// model. Insignificant whitespace is accepted; duplicate object keys, floats,
// lone surrogates and out-of-range integers are rejected.
func ParseJSON(data []byte) (any, error) {
	return parseJSONWithLimit(data, uint64(MaxSafeInteger))
}

// ParseJSONInt64 parses strict JSON using the same canonical-profile grammar
// (no floats, no duplicate keys, strict strings) but permits the full signed
// 64-bit integer range. It is reserved for non-signed protocol frames such as
// ownmesh-transfer control JSON (source_mtime_ns) and journals; signed
// documents MUST use ParseJSON / Canonicalize.
func ParseJSONInt64(data []byte) (any, error) {
	return parseJSONWithLimit(data, uint64(math.MaxInt64))
}

func parseJSONWithLimit(data []byte, maxInt uint64) (any, error) {
	if !utf8.Valid(data) {
		return nil, newError(CodeInvalidUTF8, "input is not valid UTF-8")
	}
	p := &jsonParser{data: data, maxInt: maxInt}
	p.skipWS()
	if p.pos >= len(p.data) {
		return nil, newError(CodeInvalidJSON, "empty input")
	}
	v, err := p.parseValue()
	if err != nil {
		return nil, err
	}
	p.skipWS()
	if p.pos != len(p.data) {
		return nil, newError(CodeInvalidJSON, "trailing data at byte %d", p.pos)
	}
	return v, nil
}

func (p *jsonParser) skipWS() {
	for p.pos < len(p.data) {
		switch p.data[p.pos] {
		case ' ', '\t', '\n', '\r':
			p.pos++
		default:
			return
		}
	}
}

func (p *jsonParser) parseValue() (any, error) {
	if p.pos >= len(p.data) {
		return nil, newError(CodeInvalidJSON, "unexpected end of input")
	}
	switch c := p.data[p.pos]; {
	case c == '{':
		return p.parseObject()
	case c == '[':
		return p.parseArray()
	case c == '"':
		return p.parseString()
	case c == 't':
		return p.parseLiteral("true", true)
	case c == 'f':
		return p.parseLiteral("false", false)
	case c == 'n':
		return p.parseLiteral("null", nil)
	case c == '-' || (c >= '0' && c <= '9'):
		return p.parseNumber()
	default:
		return nil, newError(CodeInvalidJSON, "unexpected character %q at byte %d", c, p.pos)
	}
}

func (p *jsonParser) parseLiteral(lit string, val any) (any, error) {
	if p.pos+len(lit) > len(p.data) || string(p.data[p.pos:p.pos+len(lit)]) != lit {
		return nil, newError(CodeInvalidJSON, "invalid literal at byte %d", p.pos)
	}
	p.pos += len(lit)
	return val, nil
}

func (p *jsonParser) enter() error {
	p.depth++
	if p.depth > canonicalMaxDepth {
		return newError(CodeInvalidJSON, "nesting depth exceeds %d", canonicalMaxDepth)
	}
	return nil
}

func (p *jsonParser) parseObject() (any, error) {
	if err := p.enter(); err != nil {
		return nil, err
	}
	defer func() { p.depth-- }()
	p.pos++ // '{'
	obj := make(map[string]any)
	p.skipWS()
	if p.pos < len(p.data) && p.data[p.pos] == '}' {
		p.pos++
		return obj, nil
	}
	for {
		p.skipWS()
		if p.pos >= len(p.data) || p.data[p.pos] != '"' {
			return nil, newError(CodeInvalidJSON, "object key must be a string at byte %d", p.pos)
		}
		key, err := p.parseString()
		if err != nil {
			return nil, err
		}
		if _, dup := obj[key]; dup {
			return nil, newError(CodeDuplicateKey, "duplicate object key %q", key)
		}
		p.skipWS()
		if p.pos >= len(p.data) || p.data[p.pos] != ':' {
			return nil, newError(CodeInvalidJSON, "expected ':' at byte %d", p.pos)
		}
		p.pos++
		p.skipWS()
		val, err := p.parseValue()
		if err != nil {
			return nil, err
		}
		obj[key] = val
		p.skipWS()
		if p.pos >= len(p.data) {
			return nil, newError(CodeInvalidJSON, "unterminated object")
		}
		switch p.data[p.pos] {
		case ',':
			p.pos++
			continue
		case '}':
			p.pos++
			return obj, nil
		default:
			return nil, newError(CodeInvalidJSON, "expected ',' or '}' at byte %d", p.pos)
		}
	}
}

func (p *jsonParser) parseArray() (any, error) {
	if err := p.enter(); err != nil {
		return nil, err
	}
	defer func() { p.depth-- }()
	p.pos++ // '['
	arr := make([]any, 0)
	p.skipWS()
	if p.pos < len(p.data) && p.data[p.pos] == ']' {
		p.pos++
		return arr, nil
	}
	for {
		p.skipWS()
		val, err := p.parseValue()
		if err != nil {
			return nil, err
		}
		arr = append(arr, val)
		p.skipWS()
		if p.pos >= len(p.data) {
			return nil, newError(CodeInvalidJSON, "unterminated array")
		}
		switch p.data[p.pos] {
		case ',':
			p.pos++
			continue
		case ']':
			p.pos++
			return arr, nil
		default:
			return nil, newError(CodeInvalidJSON, "expected ',' or ']' at byte %d", p.pos)
		}
	}
}

func hexVal(c byte) (rune, bool) {
	switch {
	case c >= '0' && c <= '9':
		return rune(c - '0'), true
	case c >= 'a' && c <= 'f':
		return rune(c-'a') + 10, true
	case c >= 'A' && c <= 'F':
		return rune(c-'A') + 10, true
	default:
		return 0, false
	}
}

func (p *jsonParser) parseHex4() (rune, error) {
	if p.pos+4 > len(p.data) {
		return 0, newError(CodeInvalidStringEscape, "truncated \\u escape")
	}
	var r rune
	for i := 0; i < 4; i++ {
		h, ok := hexVal(p.data[p.pos+i])
		if !ok {
			return 0, newError(CodeInvalidStringEscape, "invalid \\u escape at byte %d", p.pos)
		}
		r = r<<4 | h
	}
	p.pos += 4
	return r, nil
}

func (p *jsonParser) parseString() (string, error) {
	p.pos++ // opening quote
	var b strings.Builder
	for {
		if p.pos >= len(p.data) {
			return "", newError(CodeInvalidJSON, "unterminated string")
		}
		c := p.data[p.pos]
		switch {
		case c == '"':
			p.pos++
			return b.String(), nil
		case c == '\\':
			p.pos++
			if p.pos >= len(p.data) {
				return "", newError(CodeInvalidStringEscape, "truncated escape")
			}
			esc := p.data[p.pos]
			p.pos++
			switch esc {
			case '"', '\\', '/':
				b.WriteByte(esc)
			case 'b':
				b.WriteByte('\b')
			case 'f':
				b.WriteByte('\f')
			case 'n':
				b.WriteByte('\n')
			case 'r':
				b.WriteByte('\r')
			case 't':
				b.WriteByte('\t')
			case 'u':
				r, err := p.parseHex4()
				if err != nil {
					return "", err
				}
				if utf16.IsSurrogate(r) {
					if r >= 0xDC00 {
						return "", newError(CodeInvalidStringEscape, "lone low surrogate")
					}
					if p.pos+2 > len(p.data) || p.data[p.pos] != '\\' || p.data[p.pos+1] != 'u' {
						return "", newError(CodeInvalidStringEscape, "lone high surrogate")
					}
					p.pos += 2
					r2, err := p.parseHex4()
					if err != nil {
						return "", err
					}
					if r2 < 0xDC00 || r2 > 0xDFFF {
						return "", newError(CodeInvalidStringEscape, "invalid surrogate pair")
					}
					r = utf16.DecodeRune(r, r2)
				}
				b.WriteRune(r)
			default:
				return "", newError(CodeInvalidStringEscape, "invalid escape \\%c", esc)
			}
		case c < 0x20:
			return "", newError(CodeInvalidJSON, "unescaped control character in string")
		default:
			// Copy a run of plain bytes; utf8.Valid was checked up front.
			start := p.pos
			for p.pos < len(p.data) {
				ch := p.data[p.pos]
				if ch == '"' || ch == '\\' || ch < 0x20 {
					break
				}
				p.pos++
			}
			b.Write(p.data[start:p.pos])
		}
	}
}

func (p *jsonParser) parseNumber() (any, error) {
	start := p.pos
	neg := false
	if p.data[p.pos] == '-' {
		neg = true
		p.pos++
	}
	if p.pos >= len(p.data) || p.data[p.pos] < '0' || p.data[p.pos] > '9' {
		return nil, newError(CodeInvalidJSON, "invalid number at byte %d", start)
	}
	if p.data[p.pos] == '0' {
		p.pos++
		if p.pos < len(p.data) && p.data[p.pos] >= '0' && p.data[p.pos] <= '9' {
			return nil, newError(CodeInvalidJSON, "leading zero in number at byte %d", start)
		}
	} else {
		for p.pos < len(p.data) && p.data[p.pos] >= '0' && p.data[p.pos] <= '9' {
			p.pos++
		}
	}
	if p.pos < len(p.data) {
		switch p.data[p.pos] {
		case '.', 'e', 'E':
			return nil, newError(CodeFloatNotAllowed, "floating-point numbers are not allowed (byte %d)", start)
		}
	}
	digits := string(p.data[start:p.pos])
	if neg {
		digits = digits[1:]
	}
	u, err := strconv.ParseUint(digits, 10, 64)
	if err != nil || u > p.maxInt {
		return nil, newError(CodeIntegerOutOfRange, "integer out of canonical range at byte %d", start)
	}
	if neg {
		return -int64(u), nil
	}
	return int64(u), nil
}

// Canonicalize parses strict JSON and re-encodes it as canonical JSON
// (rfc8785-style-v1). It is the single canonicalization entry point used for
// signing, digests and transfer control frames.
func Canonicalize(data []byte) ([]byte, error) {
	v, err := ParseJSON(data)
	if err != nil {
		return nil, err
	}
	return EncodeCanonical(v)
}

// EncodeCanonical serializes a canonical value model into canonical JSON.
func EncodeCanonical(v any) ([]byte, error) {
	return encodeCanonicalLimit(v, uint64(MaxSafeInteger))
}

// EncodeCanonicalInt64 serializes values with sorted keys and canonical string
// escaping while allowing full signed 64-bit integers (non-signed protocol
// frames only). Floating-point values remain rejected.
func EncodeCanonicalInt64(v any) ([]byte, error) {
	return encodeCanonicalLimit(v, uint64(math.MaxInt64))
}

func encodeCanonicalLimit(v any, maxInt uint64) ([]byte, error) {
	var buf bytes.Buffer
	if err := encodeValue(&buf, v, maxInt); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func encodeValue(buf *bytes.Buffer, v any, maxInt uint64) error {
	switch x := v.(type) {
	case nil:
		buf.WriteString("null")
	case bool:
		if x {
			buf.WriteString("true")
		} else {
			buf.WriteString("false")
		}
	case string:
		encodeString(buf, x)
	case int:
		return encodeValue(buf, int64(x), maxInt)
	case int32:
		return encodeValue(buf, int64(x), maxInt)
	case int64:
		if x < -int64(maxInt) || x > int64(maxInt) {
			return newError(CodeIntegerOutOfRange, "integer out of canonical range")
		}
		buf.WriteString(strconv.FormatInt(x, 10))
	case uint:
		return encodeValue(buf, uint64(x), maxInt)
	case uint32:
		return encodeValue(buf, uint64(x), maxInt)
	case uint64:
		if x > maxInt {
			return newError(CodeIntegerOutOfRange, "integer out of canonical range")
		}
		buf.WriteString(strconv.FormatUint(x, 10))
	case float64, float32:
		return newError(CodeFloatNotAllowed, "floating-point numbers are not allowed")
	case []any:
		buf.WriteByte('[')
		for i, e := range x {
			if i > 0 {
				buf.WriteByte(',')
			}
			if err := encodeValue(buf, e, maxInt); err != nil {
				return err
			}
		}
		buf.WriteByte(']')
	case map[string]any:
		keys := make([]string, 0, len(x))
		for k := range x {
			keys = append(keys, k)
		}
		// UTF-8 byte order equals Unicode code point order for valid strings.
		sort.Strings(keys)
		buf.WriteByte('{')
		for i, k := range keys {
			if i > 0 {
				buf.WriteByte(',')
			}
			encodeString(buf, k)
			buf.WriteByte(':')
			if err := encodeValue(buf, x[k], maxInt); err != nil {
				return err
			}
		}
		buf.WriteByte('}')
	default:
		return newError(CodeInvalidJSON, "unsupported canonical value type %T", v)
	}
	return nil
}

func encodeString(buf *bytes.Buffer, s string) {
	const hexDigits = "0123456789abcdef"
	buf.WriteByte('"')
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch c {
		case '"':
			buf.WriteString(`\"`)
		case '\\':
			buf.WriteString(`\\`)
		case '\b':
			buf.WriteString(`\b`)
		case '\f':
			buf.WriteString(`\f`)
		case '\n':
			buf.WriteString(`\n`)
		case '\r':
			buf.WriteString(`\r`)
		case '\t':
			buf.WriteString(`\t`)
		default:
			if c < 0x20 {
				buf.WriteString(`\u00`)
				buf.WriteByte(hexDigits[c>>4])
				buf.WriteByte(hexDigits[c&0x0f])
			} else {
				buf.WriteByte(c)
			}
		}
	}
	buf.WriteByte('"')
}

// DecodeBase64URL decodes canonical unpadded base64url (no '=', no padding,
// no non-zero trailing bits) and, when wantLen >= 0, requires an exact length.
func DecodeBase64URL(s string, wantLen int) ([]byte, error) {
	if strings.ContainsAny(s, "=+/ \t\r\n") {
		return nil, newError(CodeInvalidBase64URL, "non-canonical base64url")
	}
	b, err := base64.RawURLEncoding.Strict().DecodeString(s)
	if err != nil {
		return nil, newError(CodeInvalidBase64URL, "invalid base64url")
	}
	if wantLen >= 0 && len(b) != wantLen {
		return nil, newError(CodeInvalidBase64URL, "unexpected decoded length %d (want %d)", len(b), wantLen)
	}
	return b, nil
}

// EncodeBase64URL encodes bytes as canonical unpadded base64url.
func EncodeBase64URL(b []byte) string {
	return base64.RawURLEncoding.EncodeToString(b)
}

// ParseTimestamp parses the strict UTC timestamp form YYYY-MM-DDTHH:MM:SSZ.
func ParseTimestamp(s string) (time.Time, error) {
	if len(s) != 20 || s[19] != 'Z' {
		return time.Time{}, newError(CodeInvalidField, "timestamp must be RFC3339 UTC seconds with Z")
	}
	t, err := time.Parse("2006-01-02T15:04:05Z", s)
	if err != nil || t.Format("2006-01-02T15:04:05Z") != s {
		return time.Time{}, newError(CodeInvalidField, "invalid timestamp")
	}
	return t.UTC(), nil
}

// FormatTimestamp renders t in the strict signed-document form.
func FormatTimestamp(t time.Time) string {
	return t.UTC().Format("2006-01-02T15:04:05Z")
}

// CanonicalClone returns a deep copy of a canonical value (maps/slices).
func CanonicalClone(v any) any {
	switch x := v.(type) {
	case map[string]any:
		out := make(map[string]any, len(x))
		for k, e := range x {
			out[k] = CanonicalClone(e)
		}
		return out
	case []any:
		out := make([]any, len(x))
		for i, e := range x {
			out[i] = CanonicalClone(e)
		}
		return out
	default:
		return v
	}
}
