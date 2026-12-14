//! Strict RFC 8785-style canonical JSON (`rfc8785-style-v1`, contracts/protocol/README.md).
//!
//! Supported subset: null, booleans, integers in `[-(2^53-1), 2^53-1]`, UTF-8 strings,
//! arrays, and objects with string keys. Floats, exponents, duplicate keys, unknown
//! escapes, lone surrogates, and trailing data are rejected. Serialization sorts object
//! keys by Unicode code point (Rust `String` ordering, identical to Python `str` ordering
//! used by the reference generator; ASCII keys match RFC 8785 UTF-16 ordering), emits no
//! whitespace and uses minimal escaping.

use std::collections::BTreeMap;

use crate::error::TrustError;

pub const MAX_SAFE_INTEGER: i64 = 9_007_199_254_740_991;
const MAX_DEPTH: usize = 64;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Value {
    Null,
    Bool(bool),
    Int(i64),
    Str(String),
    Array(Vec<Value>),
    Object(BTreeMap<String, Value>),
}

impl Value {
    pub fn object(entries: impl IntoIterator<Item = (&'static str, Value)>) -> Value {
        let mut map = BTreeMap::new();
        for (k, v) in entries {
            map.insert(k.to_string(), v);
        }
        Value::Object(map)
    }

    pub fn str(s: impl Into<String>) -> Value {
        Value::Str(s.into())
    }

    pub fn as_object(&self) -> Option<&BTreeMap<String, Value>> {
        match self {
            Value::Object(m) => Some(m),
            _ => None,
        }
    }

    pub fn get(&self, key: &str) -> Option<&Value> {
        self.as_object().and_then(|m| m.get(key))
    }

    pub fn as_str(&self) -> Option<&str> {
        match self {
            Value::Str(s) => Some(s.as_str()),
            _ => None,
        }
    }

    pub fn is_null(&self) -> bool {
        matches!(self, Value::Null)
    }
}

impl From<bool> for Value {
    fn from(v: bool) -> Self {
        Value::Bool(v)
    }
}
impl From<i64> for Value {
    fn from(v: i64) -> Self {
        Value::Int(v)
    }
}
impl From<u32> for Value {
    fn from(v: u32) -> Self {
        Value::Int(v as i64)
    }
}
impl From<&str> for Value {
    fn from(v: &str) -> Self {
        Value::Str(v.to_string())
    }
}
impl From<String> for Value {
    fn from(v: String) -> Self {
        Value::Str(v)
    }
}
impl From<Vec<Value>> for Value {
    fn from(v: Vec<Value>) -> Self {
        Value::Array(v)
    }
}

/// Parse a complete JSON document (whitespace allowed between tokens).
/// Integers are restricted to the canonical safe range `[-(2^53-1), 2^53-1]`.
pub fn parse_json(input: &str) -> Result<Value, TrustError> {
    parse_json_inner(input, false)
}

/// Parse JSON with full signed 64-bit integer support. Only for non-signed local records
/// (for example the transfer journal's `source_mtime_ns`); never use for signed trust
/// documents, which must stay within the canonical safe integer range.
pub fn parse_json_int64(input: &str) -> Result<Value, TrustError> {
    parse_json_inner(input, true)
}

fn parse_json_inner(input: &str, allow_int64: bool) -> Result<Value, TrustError> {
    let bytes = input.as_bytes();
    if bytes.starts_with(&[0xEF, 0xBB, 0xBF]) {
        return Err(TrustError::InvalidJson("UTF-8 BOM is not allowed".into()));
    }
    let mut p = Parser {
        bytes,
        pos: 0,
        allow_int64,
    };
    p.skip_ws();
    let v = p.parse_value(0)?;
    p.skip_ws();
    if p.pos != bytes.len() {
        return Err(TrustError::InvalidJson(format!(
            "trailing data at byte {}",
            p.pos
        )));
    }
    Ok(v)
}

/// Serialize a value into canonical JSON.
pub fn to_canonical_string(v: &Value) -> String {
    let mut out = String::new();
    write_value(v, &mut out);
    out
}

/// Canonical JSON bytes (UTF-8).
pub fn to_canonical_bytes(v: &Value) -> Vec<u8> {
    to_canonical_string(v).into_bytes()
}

fn write_value(v: &Value, out: &mut String) {
    match v {
        Value::Null => out.push_str("null"),
        Value::Bool(true) => out.push_str("true"),
        Value::Bool(false) => out.push_str("false"),
        Value::Int(i) => out.push_str(&i.to_string()),
        Value::Str(s) => write_string(s, out),
        Value::Array(items) => {
            out.push('[');
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_value(item, out);
            }
            out.push(']');
        }
        Value::Object(map) => {
            out.push('{');
            for (i, (k, val)) in map.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_string(k, out);
                out.push(':');
                write_value(val, out);
            }
            out.push('}');
        }
    }
}

fn write_string(s: &str, out: &mut String) {
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{08}' => out.push_str("\\b"),
            '\t' => out.push_str("\\t"),
            '\n' => out.push_str("\\n"),
            '\u{0C}' => out.push_str("\\f"),
            '\r' => out.push_str("\\r"),
            c if (c as u32) < 0x20 => {
                out.push_str(&format!("\\u{:04x}", c as u32));
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

struct Parser<'a> {
    bytes: &'a [u8],
    pos: usize,
    allow_int64: bool,
}

impl<'a> Parser<'a> {
    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn skip_ws(&mut self) {
        while let Some(b) = self.peek() {
            if matches!(b, b' ' | b'\t' | b'\n' | b'\r') {
                self.pos += 1;
            } else {
                break;
            }
        }
    }

    fn err(&self, msg: &str) -> TrustError {
        TrustError::InvalidJson(format!("{} at byte {}", msg, self.pos))
    }

    fn parse_value(&mut self, depth: usize) -> Result<Value, TrustError> {
        if depth > MAX_DEPTH {
            return Err(self.err("nesting too deep"));
        }
        let b = self.peek().ok_or_else(|| self.err("unexpected end of input"))?;
        match b {
            b'{' => self.parse_object(depth),
            b'[' => self.parse_array(depth),
            b'"' => self.parse_string().map(Value::Str),
            b't' => {
                self.expect_literal(b"true")?;
                Ok(Value::Bool(true))
            }
            b'f' => {
                self.expect_literal(b"false")?;
                Ok(Value::Bool(false))
            }
            b'n' => {
                self.expect_literal(b"null")?;
                Ok(Value::Null)
            }
            b'-' | b'0'..=b'9' => self.parse_number(),
            _ => Err(self.err("unexpected character")),
        }
    }

    fn expect_literal(&mut self, lit: &[u8]) -> Result<(), TrustError> {
        if self.bytes[self.pos..].starts_with(lit) {
            self.pos += lit.len();
            Ok(())
        } else {
            Err(self.err("invalid literal"))
        }
    }

    fn parse_object(&mut self, depth: usize) -> Result<Value, TrustError> {
        self.pos += 1; // {
        let mut map = BTreeMap::new();
        self.skip_ws();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            return Ok(Value::Object(map));
        }
        loop {
            self.skip_ws();
            if self.peek() != Some(b'"') {
                return Err(self.err("expected object key"));
            }
            let key = self.parse_string()?;
            self.skip_ws();
            if self.peek() != Some(b':') {
                return Err(self.err("expected ':'"));
            }
            self.pos += 1;
            self.skip_ws();
            let value = self.parse_value(depth + 1)?;
            if map.insert(key.clone(), value).is_some() {
                return Err(TrustError::DuplicateKey(key));
            }
            self.skip_ws();
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                }
                Some(b'}') => {
                    self.pos += 1;
                    break;
                }
                _ => return Err(self.err("expected ',' or '}'")),
            }
        }
        Ok(Value::Object(map))
    }

    fn parse_array(&mut self, depth: usize) -> Result<Value, TrustError> {
        self.pos += 1; // [
        let mut items = Vec::new();
        self.skip_ws();
        if self.peek() == Some(b']') {
            self.pos += 1;
            return Ok(Value::Array(items));
        }
        loop {
            self.skip_ws();
            items.push(self.parse_value(depth + 1)?);
            self.skip_ws();
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                }
                Some(b']') => {
                    self.pos += 1;
                    break;
                }
                _ => return Err(self.err("expected ',' or ']'")),
            }
        }
        Ok(Value::Array(items))
    }

    fn parse_hex4(&mut self) -> Result<u32, TrustError> {
        if self.pos + 4 > self.bytes.len() {
            return Err(self.err("truncated \\u escape"));
        }
        let mut v: u32 = 0;
        for _ in 0..4 {
            let b = self.bytes[self.pos];
            let d = match b {
                b'0'..=b'9' => (b - b'0') as u32,
                b'a'..=b'f' => (b - b'a' + 10) as u32,
                b'A'..=b'F' => (b - b'A' + 10) as u32,
                _ => return Err(self.err("invalid hex digit in \\u escape")),
            };
            v = (v << 4) | d;
            self.pos += 1;
        }
        Ok(v)
    }

    fn parse_string(&mut self) -> Result<String, TrustError> {
        debug_assert_eq!(self.peek(), Some(b'"'));
        self.pos += 1;
        let mut out = String::new();
        loop {
            let b = self.peek().ok_or_else(|| self.err("unterminated string"))?;
            match b {
                b'"' => {
                    self.pos += 1;
                    return Ok(out);
                }
                b'\\' => {
                    self.pos += 1;
                    let esc = self.peek().ok_or_else(|| self.err("unterminated escape"))?;
                    self.pos += 1;
                    match esc {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'b' => out.push('\u{08}'),
                        b'f' => out.push('\u{0C}'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            let hi = self.parse_hex4()?;
                            let code = if (0xD800..=0xDBFF).contains(&hi) {
                                // Must be followed by \uXXXX low surrogate.
                                if self.bytes.get(self.pos) != Some(&b'\\')
                                    || self.bytes.get(self.pos + 1) != Some(&b'u')
                                {
                                    return Err(self.err("lone high surrogate"));
                                }
                                self.pos += 2;
                                let lo = self.parse_hex4()?;
                                if !(0xDC00..=0xDFFF).contains(&lo) {
                                    return Err(self.err("invalid low surrogate"));
                                }
                                0x10000 + ((hi - 0xD800) << 10) + (lo - 0xDC00)
                            } else if (0xDC00..=0xDFFF).contains(&hi) {
                                return Err(self.err("lone low surrogate"));
                            } else {
                                hi
                            };
                            let ch = char::from_u32(code)
                                .ok_or_else(|| self.err("invalid unicode scalar"))?;
                            out.push(ch);
                        }
                        _ => return Err(self.err("invalid escape")),
                    }
                }
                0x00..=0x1F => return Err(self.err("unescaped control character in string")),
                _ => {
                    // Copy one UTF-8 scalar from the input.
                    let rest = std::str::from_utf8(&self.bytes[self.pos..])
                        .map_err(|_| self.err("invalid UTF-8"))?;
                    let ch = rest.chars().next().ok_or_else(|| self.err("invalid UTF-8"))?;
                    out.push(ch);
                    self.pos += ch.len_utf8();
                }
            }
        }
    }

    fn parse_number(&mut self) -> Result<Value, TrustError> {
        let start = self.pos;
        if self.peek() == Some(b'-') {
            self.pos += 1;
        }
        match self.peek() {
            Some(b'0') => {
                self.pos += 1;
                if matches!(self.peek(), Some(b'0'..=b'9')) {
                    return Err(self.err("leading zeros are not allowed"));
                }
            }
            Some(b'1'..=b'9') => {
                while matches!(self.peek(), Some(b'0'..=b'9')) {
                    self.pos += 1;
                }
            }
            _ => return Err(self.err("invalid number")),
        }
        if matches!(self.peek(), Some(b'.' | b'e' | b'E')) {
            return Err(TrustError::FloatNotAllowed);
        }
        let text = std::str::from_utf8(&self.bytes[start..self.pos])
            .map_err(|_| self.err("invalid number"))?;
        let n: i64 = text
            .parse()
            .map_err(|_| TrustError::IntegerOutOfRange(text.to_string()))?;
        if !self.allow_int64 && !(-MAX_SAFE_INTEGER..=MAX_SAFE_INTEGER).contains(&n) {
            return Err(TrustError::IntegerOutOfRange(text.to_string()));
        }
        Ok(Value::Int(n))
    }
}

/// Strict object helpers shared by all trust-document parsers.
pub mod schema {
    use super::Value;
    use crate::error::TrustError;

    pub fn object<'a>(
        v: &'a Value,
        what: &str,
    ) -> Result<&'a std::collections::BTreeMap<String, Value>, TrustError> {
        v.as_object().ok_or_else(|| TrustError::InvalidField {
            field: what.to_string(),
            detail: "expected JSON object".into(),
        })
    }

    /// Reject any field not in `allowed`. Returns `UnknownField { field }` for the first
    /// (lexicographically smallest) unexpected key.
    pub fn only_fields(
        obj: &std::collections::BTreeMap<String, Value>,
        allowed: &[&str],
    ) -> Result<(), TrustError> {
        for key in obj.keys() {
            if !allowed.contains(&key.as_str()) {
                return Err(TrustError::UnknownField {
                    field: key.clone(),
                });
            }
        }
        Ok(())
    }

    pub fn need<'a>(
        obj: &'a std::collections::BTreeMap<String, Value>,
        field: &str,
    ) -> Result<&'a Value, TrustError> {
        obj.get(field).ok_or_else(|| TrustError::MissingField {
            field: field.to_string(),
        })
    }

    pub fn str<'a>(
        obj: &'a std::collections::BTreeMap<String, Value>,
        field: &str,
    ) -> Result<&'a str, TrustError> {
        match need(obj, field)? {
            Value::Str(s) => Ok(s.as_str()),
            _ => Err(TrustError::InvalidField {
                field: field.to_string(),
                detail: "expected string".into(),
            }),
        }
    }

    pub fn bool(
        obj: &std::collections::BTreeMap<String, Value>,
        field: &str,
    ) -> Result<bool, TrustError> {
        match need(obj, field)? {
            Value::Bool(b) => Ok(*b),
            _ => Err(TrustError::InvalidField {
                field: field.to_string(),
                detail: "expected boolean".into(),
            }),
        }
    }

    pub fn int(
        obj: &std::collections::BTreeMap<String, Value>,
        field: &str,
    ) -> Result<i64, TrustError> {
        match need(obj, field)? {
            Value::Int(i) => Ok(*i),
            _ => Err(TrustError::InvalidField {
                field: field.to_string(),
                detail: "expected integer".into(),
            }),
        }
    }

    pub fn array<'a>(
        obj: &'a std::collections::BTreeMap<String, Value>,
        field: &str,
    ) -> Result<&'a Vec<Value>, TrustError> {
        match need(obj, field)? {
            Value::Array(a) => Ok(a),
            _ => Err(TrustError::InvalidField {
                field: field.to_string(),
                detail: "expected array".into(),
            }),
        }
    }

    pub fn string_array<'a>(
        obj: &'a std::collections::BTreeMap<String, Value>,
        field: &str,
    ) -> Result<Vec<&'a str>, TrustError> {
        let arr = array(obj, field)?;
        let mut out = Vec::with_capacity(arr.len());
        for item in arr {
            match item {
                Value::Str(s) => out.push(s.as_str()),
                _ => {
                    return Err(TrustError::InvalidField {
                        field: field.to_string(),
                        detail: "expected array of strings".into(),
                    })
                }
            }
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonical_basics() {
        let v = parse_json(r#" { "b": [true, null, -3], "a": "x\n\u0001/é" } "#).unwrap();
        assert_eq!(
            to_canonical_string(&v),
            "{\"a\":\"x\\n\\u0001/é\",\"b\":[true,null,-3]}"
        );
    }

    #[test]
    fn rejects_floats_and_non_canonical_numbers() {
        assert!(matches!(parse_json("1.5"), Err(TrustError::FloatNotAllowed)));
        assert!(matches!(parse_json("1e3"), Err(TrustError::FloatNotAllowed)));
        assert!(matches!(parse_json("01"), Err(TrustError::InvalidJson(_))));
        assert!(matches!(parse_json("+1"), Err(TrustError::InvalidJson(_))));
        assert!(matches!(
            parse_json("9007199254740992"),
            Err(TrustError::IntegerOutOfRange(_))
        ));
        assert!(matches!(
            parse_json("-9007199254740992"),
            Err(TrustError::IntegerOutOfRange(_))
        ));
        assert!(parse_json("-9007199254740991").is_ok());
    }

    #[test]
    fn rejects_duplicate_keys_and_unknown_escapes() {
        assert_eq!(
            parse_json(r#"{"a":1,"a":2}"#),
            Err(TrustError::DuplicateKey("a".into()))
        );
        assert!(parse_json(r#""\x""#).is_err());
        assert!(parse_json("\"\u{01}\"").is_err());
        assert!(parse_json(r#""\ud800""#).is_err());
        assert!(parse_json(r#""\ud83d\ude00""#).is_ok());
        assert_eq!(parse_json(r#""\ud83d\ude00""#).unwrap(), Value::str("😀"));
        assert!(parse_json("{} trailing").is_err());
        assert!(parse_json("NaN").is_err());
        assert!(parse_json("Infinity").is_err());
    }

    #[test]
    fn sorts_unicode_code_points() {
        let v = parse_json(r#"{"é":1,"z":2,"a":3,"Z":4}"#).unwrap();
        assert_eq!(
            to_canonical_string(&v),
            "{\"Z\":4,\"a\":3,\"z\":2,\"é\":1}"
        );
    }
}
