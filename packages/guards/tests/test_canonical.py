from __future__ import annotations

import hashlib
import json

import pytest

from ownmesh_guards.canonical import (
    CanonicalJsonError,
    DuplicateKeyError,
    canonical_bytes,
    canonical_json,
    fingerprint,
    key_id,
    loads_strict,
)


def test_canonical_json_sorts_keys_and_removes_whitespace() -> None:
    value = {"b": 1, "a": [True, None, "x"], "nested": {"z": "last", "a": -2}}
    assert canonical_json(value) == '{"a":[true,null,"x"],"b":1,"nested":{"a":-2,"z":"last"}}'


def test_canonical_json_string_escaping_and_utf8() -> None:
    value = {"s": 'quote" backslash\\ newline\n tab\t ctrl\x01 café 中'}
    out = canonical_json(value)
    assert out == '{"s":"quote\\" backslash\\\\ newline\\n tab\\t ctrl\\u0001 café 中"}'
    assert canonical_bytes(value) == out.encode("utf-8")


def test_canonical_json_key_order_is_utf16_code_units() -> None:
    # U+1F600 encodes as surrogate pair D83D DE00, which sorts BEFORE U+FF61 in UTF-16.
    value = {"\uff61": 1, "\U0001f600": 2}
    assert canonical_json(value) == '{"\U0001f600":2,"\uff61":1}'


def test_canonical_json_rejects_floats_large_ints_surrogates_and_non_str_keys() -> None:
    with pytest.raises(CanonicalJsonError):
        canonical_json({"x": 1.5})
    with pytest.raises(CanonicalJsonError):
        canonical_json({"x": 2**53})
    with pytest.raises(CanonicalJsonError):
        canonical_json({"x": "\ud800"})
    with pytest.raises(CanonicalJsonError):
        canonical_json({1: "a"})


def test_loads_strict_rejects_duplicate_keys() -> None:
    with pytest.raises(DuplicateKeyError) as exc:
        loads_strict('{"a":1,"a":2}')
    assert exc.value.key == "a"


def test_loads_strict_rejects_float_and_nonfinite() -> None:
    for text in ('{"a":1.5}', '{"a":1e3}', '{"a":NaN}', '{"a":Infinity}'):
        with pytest.raises(CanonicalJsonError):
            loads_strict(text)


def test_loads_strict_accepts_integers_and_nested_objects() -> None:
    obj = loads_strict('{"b":[1,2],"a":{"c":true}}')
    assert obj == {"b": [1, 2], "a": {"c": True}}
    assert canonical_json(obj) == '{"a":{"c":true},"b":[1,2]}'


def test_fingerprint_is_sha256_of_canonical_utf8() -> None:
    value = {"b": "é", "a": [1, 2]}
    expected = hashlib.sha256(canonical_bytes(value)).hexdigest()
    assert fingerprint(value) == expected
    # Formatting and key order of the source JSON must not change the fingerprint.
    assert fingerprint(json.loads('{ "a" : [1, 2], "b" : "é" }')) == expected


def test_key_id_derivation_and_validation() -> None:
    pub = bytes(range(32))
    assert key_id(pub) == hashlib.sha256(pub).hexdigest()[:16]
    with pytest.raises(CanonicalJsonError):
        key_id(b"short")
