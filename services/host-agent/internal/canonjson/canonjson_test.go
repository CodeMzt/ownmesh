package canonjson

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func TestCanonicalMatchesHostPolicyVectors(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("..", "..", "..", "..", "contracts", "protocol", "vectors", "host-policy.json"))
	if err != nil {
		t.Fatalf("read vectors: %v", err)
	}
	var file struct {
		Vectors []struct {
			ID               string `json:"id"`
			CanonicalPayload string `json:"canonical_payload"`
			Envelope         struct {
				Payload json.RawMessage `json:"payload"`
			} `json:"envelope"`
		} `json:"vectors"`
	}
	if err := json.Unmarshal(data, &file); err != nil {
		t.Fatal(err)
	}
	if len(file.Vectors) == 0 {
		t.Fatal("no vectors")
	}
	for _, v := range file.Vectors {
		got, err := Canonical(v.Envelope.Payload)
		if err != nil {
			t.Fatalf("%s: Canonical: %v", v.ID, err)
		}
		if string(got) != v.CanonicalPayload {
			t.Fatalf("%s: canonical mismatch\n got %s\nwant %s", v.ID, got, v.CanonicalPayload)
		}
	}
}

func TestCanonicalSortingAndEscaping(t *testing.T) {
	in := []byte(`{ "z": 1, "a": [true, null, -12], "s": "line\n\t\"q\"\\ \u0001 é", "m": {"b":2,"a":1} }`)
	got, err := Canonical(in)
	if err != nil {
		t.Fatal(err)
	}
	want := `{"a":[true,null,-12],"m":{"a":1,"b":2},"s":"line\n\t\"q\"\\ \u0001 é","z":1}`
	if string(got) != want {
		t.Fatalf("got  %s\nwant %s", got, want)
	}
	if bytes.Contains(got, []byte(`\u003c`)) {
		t.Fatalf("unexpected html escaping")
	}
	// No HTML escaping of < > & and no unnecessary unicode escapes.
	got2, err := Canonical([]byte(`{"html":"<a>&b</a>","uni":"日本"}`))
	if err != nil {
		t.Fatal(err)
	}
	if string(got2) != `{"html":"<a>&b</a>","uni":"日本"}` {
		t.Fatalf("got %s", got2)
	}
}

func TestRejections(t *testing.T) {
	bad := map[string][]byte{
		"duplicate_key":    []byte(`{"a":1,"a":2}`),
		"nested_duplicate": []byte(`{"x":{"a":1,"a":2}}`),
		"float":            []byte(`{"a":1.5}`),
		"exponent":         []byte(`{"a":1e3}`),
		"overflow":         []byte(`{"a":99999999999999999999999999}`),
		"invalid_utf8":     []byte("{\"a\":\"\xff\"}"),
		"trailing":         []byte(`{"a":1} {"b":2}`),
		"truncated":        []byte(`{"a":1`),
		"non_string_key":   []byte(`{1:2}`),
		"leading_zero":     []byte(`{"a":01}`),
	}
	for name, in := range bad {
		if _, err := Canonical(in); err == nil {
			t.Fatalf("%s: expected rejection", name)
		}
	}
	// Large int64 values (e.g. nanosecond timestamps) are accepted.
	got, err := Canonical([]byte(`{"source_mtime_ns":1767225600000000000,"neg":-9223372036854775808}`))
	if err != nil {
		t.Fatalf("large int: %v", err)
	}
	if string(got) != `{"neg":-9223372036854775808,"source_mtime_ns":1767225600000000000}` {
		t.Fatalf("large int canonical = %s", got)
	}
}

func TestDecodeStrict(t *testing.T) {
	type inner struct {
		X int `json:"x"`
	}
	type outer struct {
		A inner `json:"a"`
	}
	var o outer
	if err := DecodeStrict([]byte(`{"a":{"x":1}}`), &o); err != nil || o.A.X != 1 {
		t.Fatalf("valid decode: %v %+v", err, o)
	}
	if err := DecodeStrict([]byte(`{"a":{"x":1,"y":2}}`), &o); err == nil {
		t.Fatalf("unknown nested field accepted")
	}
	if err := DecodeStrict([]byte(`{"a":{"x":1},"b":2}`), &o); err == nil {
		t.Fatalf("unknown top-level field accepted")
	}
	if err := DecodeStrict([]byte(`{"a":{"x":1,"x":2}}`), &o); err == nil {
		t.Fatalf("duplicate key accepted")
	}
	if err := DecodeStrict([]byte(`{"a":{"x":1}} trailing`), &o); err == nil {
		t.Fatalf("trailing data accepted")
	}
}

func TestMarshalCanonical(t *testing.T) {
	v := map[string]any{"b": 2, "a": json.RawMessage(`{"z":1,"y":[3,2,1]}`)}
	out, err := MarshalCanonical(v)
	if err != nil {
		t.Fatal(err)
	}
	if string(out) != `{"a":{"y":[3,2,1],"z":1},"b":2}` {
		t.Fatalf("MarshalCanonical = %s", out)
	}
}
