// SPDX-License-Identifier: GPL-3.0-or-later

package transport

import (
	"reflect"
	"strings"
	"testing"
)

func TestSessionDoesNotRetainOpenParams(t *testing.T) {
	const secret = "desktop-password-sentinel-9f3b"
	e := NewEngine()
	h, raw := e.Open([]byte(`{"v":1,"op":"open","params":{"kind":"rfb","desktop_password":"`+secret+`","target_id":"fixture-target-01"}}`), nil)
	if h == 0 || !envOK(t, raw) {
		t.Fatalf("open failed: %s", raw)
	}
	defer e.Destroy()
	s, lerr := e.lookup(h)
	if lerr != nil {
		t.Fatal(lerr)
	}
	if _, ok := reflect.TypeOf(s).Elem().FieldByName("opened"); ok {
		t.Fatal("Session still has an opened params field")
	}
	if valueContainsString(reflect.ValueOf(s).Elem(), secret, 0, map[uintptr]bool{}) {
		t.Fatal("Session retained open params (including desktop_password)")
	}
}

func valueContainsString(v reflect.Value, needle string, depth int, seen map[uintptr]bool) bool {
	if depth > 4 || !v.IsValid() {
		return false
	}
	switch v.Kind() {
	case reflect.String:
		return strings.Contains(v.String(), needle)
	case reflect.Struct:
		for i := 0; i < v.NumField(); i++ {
			if valueContainsString(v.Field(i), needle, depth+1, seen) {
				return true
			}
		}
	case reflect.Map:
		if v.IsNil() {
			return false
		}
		ptr := v.Pointer()
		if ptr != 0 {
			if seen[ptr] {
				return false
			}
			seen[ptr] = true
		}
		iter := v.MapRange()
		for iter.Next() {
			if valueContainsString(iter.Key(), needle, depth+1, seen) ||
				valueContainsString(iter.Value(), needle, depth+1, seen) {
				return true
			}
		}
	case reflect.Slice, reflect.Array:
		if v.Kind() == reflect.Slice && v.IsNil() {
			return false
		}
		for i := 0; i < v.Len(); i++ {
			if valueContainsString(v.Index(i), needle, depth+1, seen) {
				return true
			}
		}
	case reflect.Interface:
		if !v.IsNil() {
			return valueContainsString(v.Elem(), needle, depth+1, seen)
		}
	}
	return false
}
