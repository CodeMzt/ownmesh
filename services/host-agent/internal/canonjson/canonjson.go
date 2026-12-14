// Package canonjson implements the strict, RFC 8785-style canonical JSON
// profile used by OwnMesh signed documents and host-agent control frames.
//
// Rules (contracts/protocol/README.md):
//   - UTF-8, no BOM, no insignificant whitespace
//   - object keys sorted by Unicode code point (UTF-8 byte order == code point order)
//   - minimal string escaping; non-ASCII emitted as raw UTF-8
//   - integers only (int64 range; nanosecond timestamps such as
//     source_mtime_ns legitimately exceed 2^53, so the implementation accepts
//     int64 even though the signed-document profile keeps values within
//     [-(2^53-1), 2^53-1]); floating point numbers are rejected
//   - duplicate object keys and unknown fields rejected when decoding
package canonjson

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strconv"
	"unicode/utf8"
)

const (
	MaxSafeInteger = int64(9007199254740991)
	MinSafeInteger = int64(-9007199254740991)
	maxDepth       = 64
)

var (
	ErrDuplicateKey = errors.New("canonjson: duplicate object key")
	ErrFloat        = errors.New("canonjson: floating point numbers are rejected")
	ErrIntegerRange = errors.New("canonjson: integer outside safe range")
	ErrInvalidUTF8  = errors.New("canonjson: invalid utf-8")
	ErrTrailing     = errors.New("canonjson: trailing data")
	ErrDepth        = errors.New("canonjson: nesting too deep")
	ErrSyntax       = errors.New("canonjson: invalid json")
)

// Validate checks data for strict JSON compliance: valid UTF-8, no duplicate
// object keys, integer-only numbers within the safe range, bounded nesting,
// and no trailing data.
func Validate(data []byte) error {
	if !utf8.Valid(data) {
		return ErrInvalidUTF8
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	if err := scanValue(dec, 0); err != nil {
		return err
	}
	if _, err := dec.Token(); err != io.EOF {
		if err == nil {
			return ErrTrailing
		}
		return ErrTrailing
	}
	return nil
}

func scanValue(dec *json.Decoder, depth int) error {
	if depth > maxDepth {
		return ErrDepth
	}
	tok, err := dec.Token()
	if err != nil {
		if err == io.EOF {
			return fmt.Errorf("%w: unexpected end", ErrSyntax)
		}
		return fmt.Errorf("%w: %v", ErrSyntax, err)
	}
	switch t := tok.(type) {
	case json.Delim:
		switch t {
		case '{':
			seen := make(map[string]struct{})
			for dec.More() {
				kt, err := dec.Token()
				if err != nil {
					return fmt.Errorf("%w: %v", ErrSyntax, err)
				}
				key, ok := kt.(string)
				if !ok {
					return fmt.Errorf("%w: non-string object key", ErrSyntax)
				}
				if _, dup := seen[key]; dup {
					return fmt.Errorf("%w: %q", ErrDuplicateKey, key)
				}
				seen[key] = struct{}{}
				if err := scanValue(dec, depth+1); err != nil {
					return err
				}
			}
			end, err := dec.Token()
			if err != nil || end != json.Delim('}') {
				return fmt.Errorf("%w: unterminated object", ErrSyntax)
			}
		case '[':
			for dec.More() {
				if err := scanValue(dec, depth+1); err != nil {
					return err
				}
			}
			end, err := dec.Token()
			if err != nil || end != json.Delim(']') {
				return fmt.Errorf("%w: unterminated array", ErrSyntax)
			}
		default:
			return fmt.Errorf("%w: unexpected delimiter %q", ErrSyntax, t)
		}
	case json.Number:
		if _, err := parseStrictInt(string(t)); err != nil {
			return err
		}
	case string, bool, nil:
		// valid scalar tokens
	default:
		return fmt.Errorf("%w: unsupported token", ErrSyntax)
	}
	return nil
}

var integerPattern = func(s string) bool {
	if s == "" {
		return false
	}
	i := 0
	if s[0] == '-' {
		if len(s) == 1 {
			return false
		}
		i = 1
	}
	if s[i] == '0' {
		return len(s) == i+1
	}
	for ; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

func parseStrictInt(s string) (int64, error) {
	if !integerPattern(s) {
		return 0, fmt.Errorf("%w: %q", ErrFloat, s)
	}
	v, err := strconv.ParseInt(s, 10, 64)
	if err != nil {
		// Integers are accepted across the full int64 range because protocol
		// fields such as source_mtime_ns (nanoseconds since the Unix epoch)
		// legitimately exceed 2^53; floats are still rejected.
		return 0, fmt.Errorf("%w: %q", ErrIntegerRange, s)
	}
	return v, nil
}

// DecodeStrict decodes data into dst, rejecting unknown fields, duplicate
// keys, floating point numbers, and trailing data.
func DecodeStrict(data []byte, dst any) error {
	if err := Validate(data); err != nil {
		return err
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return fmt.Errorf("%w: %v", ErrSyntax, err)
	}
	if err := dec.Decode(new(any)); err != io.EOF {
		return ErrTrailing
	}
	return nil
}

// Canonical returns the canonical JSON encoding of an arbitrary JSON document.
// It validates the document first, so duplicate keys and floats are rejected.
func Canonical(data []byte) ([]byte, error) {
	if err := Validate(data); err != nil {
		return nil, err
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrSyntax, err)
	}
	var buf bytes.Buffer
	if err := encodeValue(&buf, v); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// MarshalCanonical marshals a Go value via encoding/json and re-encodes it in
// canonical form.
func MarshalCanonical(v any) ([]byte, error) {
	raw, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	return Canonical(raw)
}

// MustCanonical is intended for package-level constants and tests.
func MustCanonical(data []byte) []byte {
	out, err := Canonical(data)
	if err != nil {
		panic(err)
	}
	return out
}

func encodeValue(buf *bytes.Buffer, v any) error {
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
		return encodeString(buf, x)
	case json.Number:
		n, err := parseStrictInt(string(x))
		if err != nil {
			return err
		}
		buf.WriteString(strconv.FormatInt(n, 10))
	case int:
		return encodeInt(buf, int64(x))
	case int8:
		return encodeInt(buf, int64(x))
	case int16:
		return encodeInt(buf, int64(x))
	case int32:
		return encodeInt(buf, int64(x))
	case int64:
		return encodeInt(buf, x)
	case uint:
		if uint64(x) > uint64(MaxSafeInteger) {
			return ErrIntegerRange
		}
		buf.WriteString(strconv.FormatUint(uint64(x), 10))
	case uint8:
		return encodeInt(buf, int64(x))
	case uint16:
		return encodeInt(buf, int64(x))
	case uint32:
		return encodeInt(buf, int64(x))
	case uint64:
		if x > uint64(MaxSafeInteger) {
			return ErrIntegerRange
		}
		buf.WriteString(strconv.FormatUint(x, 10))
	case float32, float64:
		return ErrFloat
	case []any:
		buf.WriteByte('[')
		for i, item := range x {
			if i > 0 {
				buf.WriteByte(',')
			}
			if err := encodeValue(buf, item); err != nil {
				return err
			}
		}
		buf.WriteByte(']')
	case map[string]any:
		keys := make([]string, 0, len(x))
		for k := range x {
			if !utf8.ValidString(k) {
				return ErrInvalidUTF8
			}
			keys = append(keys, k)
		}
		sortStrings(keys)
		buf.WriteByte('{')
		for i, k := range keys {
			if i > 0 {
				buf.WriteByte(',')
			}
			if err := encodeString(buf, k); err != nil {
				return err
			}
			buf.WriteByte(':')
			if err := encodeValue(buf, x[k]); err != nil {
				return err
			}
		}
		buf.WriteByte('}')
	case []string:
		buf.WriteByte('[')
		for i, s := range x {
			if i > 0 {
				buf.WriteByte(',')
			}
			if err := encodeString(buf, s); err != nil {
				return err
			}
		}
		buf.WriteByte(']')
	default:
		return fmt.Errorf("canonjson: unsupported value type %T", v)
	}
	return nil
}

func encodeInt(buf *bytes.Buffer, n int64) error {
	buf.WriteString(strconv.FormatInt(n, 10))
	return nil
}

func sortStrings(s []string) {
	// insertion sort avoids extra imports; key sets are small
	for i := 1; i < len(s); i++ {
		for j := i; j > 0 && s[j] < s[j-1]; j-- {
			s[j], s[j-1] = s[j-1], s[j]
		}
	}
}

func encodeString(buf *bytes.Buffer, s string) error {
	if !utf8.ValidString(s) {
		return ErrInvalidUTF8
	}
	buf.WriteByte('"')
	for _, r := range s {
		switch r {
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
			if r < 0x20 {
				fmt.Fprintf(buf, `\u%04x`, r)
			} else {
				buf.WriteRune(r)
			}
		}
	}
	buf.WriteByte('"')
	return nil
}

// EqualCanonical reports whether data is already byte-identical to its
// canonical form.
func EqualCanonical(data []byte) bool {
	c, err := Canonical(data)
	return err == nil && bytes.Equal(c, data)
}

// SortKeys is a helper used by tests and callers that need code-point order.
func SortKeys(keys []string) {
	sortStrings(keys)
}
