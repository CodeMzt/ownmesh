// SPDX-License-Identifier: GPL-3.0-or-later

package trust

import (
	"net"
	"sort"
	"time"
)

func validIP(s string) bool {
	return net.ParseIP(s) != nil
}

func asObject(v any, code string) (map[string]any, *Error) {
	m, ok := v.(map[string]any)
	if !ok {
		return nil, newError(code, "expected JSON object")
	}
	return m, nil
}

func asArray(v any, code string) ([]any, *Error) {
	a, ok := v.([]any)
	if !ok {
		return nil, newError(code, "expected JSON array")
	}
	return a, nil
}

func asString(v any, code string) (string, *Error) {
	s, ok := v.(string)
	if !ok {
		return "", newError(code, "expected JSON string")
	}
	return s, nil
}

func asInt(v any, code string) (int64, *Error) {
	n, ok := v.(int64)
	if !ok {
		return 0, newError(code, "expected JSON integer")
	}
	return n, nil
}

func asBool(v any, code string) (bool, *Error) {
	b, ok := v.(bool)
	if !ok {
		return false, newError(code, "expected JSON boolean")
	}
	return b, nil
}

// requireFields verifies every required field is present.
func requireFields(obj map[string]any, required []string, code string) *Error {
	for _, f := range required {
		if _, ok := obj[f]; !ok {
			return newError(code, "missing required field %q", f).withField(f)
		}
	}
	return nil
}

// rejectUnknownFields fails closed on any key outside allowed. Keys are
// checked in sorted order for deterministic errors.
func rejectUnknownFields(obj map[string]any, allowed ...string) *Error {
	set := make(map[string]struct{}, len(allowed))
	for _, a := range allowed {
		set[a] = struct{}{}
	}
	var unknown []string
	for k := range obj {
		if _, ok := set[k]; !ok {
			unknown = append(unknown, k)
		}
	}
	if len(unknown) == 0 {
		return nil
	}
	sort.Strings(unknown)
	return newError(CodeUnknownField, "unknown field %q", unknown[0]).withField(unknown[0])
}

func parseTimestampField(s string, code string, field string) (time.Time, *Error) {
	t, err := ParseTimestamp(s)
	if err != nil {
		e := newError(code, "field %q: %s", field, err.Error()).withField(field)
		return time.Time{}, e
	}
	return t, nil
}
