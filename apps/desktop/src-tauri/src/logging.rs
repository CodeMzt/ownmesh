//! Logging configuration with a secret-redaction layer (04 §6.3, 08 §9.4).
//!
//! No command logs arguments or results: bridge URLs (which carry single-use tokens),
//! cookies, CSRF tokens, passwords/TOTP codes, clipboard text and file paths are never
//! emitted by application code. As defence in depth every formatted log line passes
//! through [`redact_text`] before it reaches stderr or the size-rotated app-data log file:
//! * `token=...` query values and bridge tokens are replaced with `[REDACTED]`;
//! * `Cookie:`, `Set-Cookie:`, `Authorization:`, `X-CSRF-Token:` and
//!   `X-OwnMesh-Bootstrap:` header values are stripped to end of line;
//! * sensitive JSON string fields (`password`, `passphrase`, `code`, `csrf`, `*token*`,
//!   `*secret*`, `membership_key`, `cookie`, ...) are masked;
//! * `/sub/<token>`, `/usage/<token>`, `/api/v1/bootstrap/<id>` path capabilities and
//!   `ownmesh://join/v1?...` locator queries are masked.

use std::fs::{File, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use tracing_subscriber::fmt::MakeWriter;
use tracing_subscriber::EnvFilter;

const MAX_ROTATED_LOG_BYTES: u64 = 2 * 1024 * 1024;
const MAX_ROTATED_FILES: u32 = 3;
const MAX_PENDING_LINE_BYTES: usize = 64 * 1024;

/// Remove credentials, capability tokens and sensitive header/JSON values from one log line.
pub fn redact_text(input: &str) -> String {
    let step1 = ownmesh_rfb::redact_bridge_tokens(input, None);
    let step2 = redact_headers(&step1);
    let step3 = redact_json_fields(&step2);
    redact_capability_paths(&step3)
}

fn redact_headers(text: &str) -> String {
    const HEADERS: [&str; 6] = [
        "cookie:",
        "set-cookie:",
        "authorization:",
        "x-csrf-token:",
        "x-ownmesh-bootstrap:",
        "proxy-authorization:",
    ];
    let mut out = String::with_capacity(text.len());
    for line in text.split_inclusive('\n') {
        let lower = line.to_ascii_lowercase();
        let hit = HEADERS
            .iter()
            .filter_map(|h| lower.find(h).map(|pos| (pos, *h)))
            .min_by_key(|(pos, _)| *pos);
        if let Some((pos, header)) = hit {
            out.push_str(&line[..pos + header.len()]);
            out.push_str("[REDACTED]");
            if line.ends_with('\n') {
                out.push('\n');
            }
        } else {
            out.push_str(line);
        }
    }
    out
}

fn is_sensitive_key(key: &str) -> bool {
    let k = key.to_ascii_lowercase();
    matches!(
        k.as_str(),
        "password" | "passphrase" | "code" | "totp" | "cookie" | "set-cookie" | "csrf"
            | "csrftoken" | "membership_key" | "authorization" | "secret"
    ) || k.contains("token")
        || k.contains("secret")
        || k.contains("password")
        || k.contains("passphrase")
        || k.contains("csrf")
        || k.contains("cookie")
}

fn redact_json_fields(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = String::with_capacity(text.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'"' {
            // Try to read a JSON-like string key.
            if let Some((key, key_end)) = read_json_string(text, i) {
                // Look ahead for `:` (allowing whitespace).
                let mut j = key_end;
                while j < bytes.len() && (bytes[j] == b' ' || bytes[j] == b'\t') {
                    j += 1;
                }
                if j < bytes.len() && bytes[j] == b':' {
                    j += 1;
                    while j < bytes.len() && (bytes[j] == b' ' || bytes[j] == b'\t') {
                        j += 1;
                    }
                    if bytes.get(j) == Some(&b'"') {
                        if let Some((_value, value_end)) = read_json_string(text, j) {
                            if is_sensitive_key(&key) {
                                out.push_str(&text[i..j]);
                                out.push_str("\"[REDACTED]\"");
                                i = value_end;
                                continue;
                            }
                            out.push_str(&text[i..value_end]);
                            i = value_end;
                            continue;
                        }
                    }
                }
            }
        }
        let ch = text[i..].chars().next().unwrap_or('?');
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

/// Parse a JSON-style double-quoted string starting at `start` (which must be `"`).
/// Returns `(unescaped, end_index_exclusive)`.
fn read_json_string(text: &str, start: usize) -> Option<(String, usize)> {
    let bytes = text.as_bytes();
    if bytes.get(start) != Some(&b'"') {
        return None;
    }
    let mut out = String::new();
    let mut i = start + 1;
    while i < bytes.len() {
        match bytes[i] {
            b'"' => return Some((out, i + 1)),
            b'\\' => {
                if i + 1 >= bytes.len() {
                    return None;
                }
                out.push('\\');
                out.push(bytes[i + 1] as char);
                i += 2;
            }
            b'\n' => return None,
            b => {
                out.push(b as char);
                i += 1;
            }
        }
    }
    None
}

fn redact_capability_paths(text: &str) -> String {
    let mut out = text.to_string();
    for prefix in ["/sub/", "/usage/"] {
        out = redact_path_prefix(&out, prefix, |b| {
            b.is_ascii_alphanumeric() || b == b'_' || b == b'-'
        });
    }
    out = redact_path_prefix(&out, "/api/v1/bootstrap/", |b| b.is_ascii_hexdigit());
    // Locator query strings: `ownmesh://join/v1?...` up to whitespace/quote.
    if let Some(mut idx) = out.find("ownmesh://join/v1?") {
        while let Some(pos) = out[idx..].find("ownmesh://join/v1?") {
            let start = idx + pos;
            let after = start + "ownmesh://join/v1?".len();
            let end = out[after..]
                .find(|c: char| c.is_whitespace() || matches!(c, '"' | '\'' | ')' | ']'))
                .map(|n| after + n)
                .unwrap_or(out.len());
            out.replace_range(after..end, "[REDACTED]");
            idx = after;
            if idx >= out.len() {
                break;
            }
        }
    }
    out
}

fn redact_path_prefix(text: &str, prefix: &str, is_value_byte: impl Fn(u8) -> bool) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(pos) = rest.find(prefix) {
        out.push_str(&rest[..pos + prefix.len()]);
        let after = &rest[pos + prefix.len()..];
        let end = after
            .bytes()
            .position(|b| !is_value_byte(b))
            .unwrap_or(after.len());
        if end > 0 {
            out.push_str("[REDACTED]");
        }
        rest = &after[end..];
    }
    out.push_str(rest);
    out
}

/// Writer adapter that redacts complete lines before forwarding them.
pub struct RedactingWriter<W: Write> {
    inner: W,
    pending: Vec<u8>,
}

impl<W: Write> RedactingWriter<W> {
    pub fn new(inner: W) -> Self {
        RedactingWriter { inner, pending: Vec::new() }
    }

    fn emit_lines(&mut self) -> io::Result<()> {
        while let Some(pos) = self.pending.iter().position(|&b| b == b'\n') {
            let line: Vec<u8> = self.pending.drain(..=pos).collect();
            let text = String::from_utf8_lossy(&line);
            let redacted = redact_text(&text);
            self.inner.write_all(redacted.as_bytes())?;
        }
        if self.pending.len() > MAX_PENDING_LINE_BYTES {
            let text = String::from_utf8_lossy(&self.pending).into_owned();
            self.pending.clear();
            self.inner.write_all(redact_text(&text).as_bytes())?;
        }
        Ok(())
    }
}

impl<W: Write> Write for RedactingWriter<W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.pending.extend_from_slice(buf);
        self.emit_lines()?;
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        self.emit_lines()?;
        if !self.pending.is_empty() {
            let text = String::from_utf8_lossy(&self.pending).into_owned();
            self.pending.clear();
            self.inner.write_all(redact_text(&text).as_bytes())?;
        }
        self.inner.flush()
    }
}

/// `MakeWriter` adapter wrapping another `MakeWriter`.
pub struct RedactingMakeWriter<M> {
    inner: M,
}

impl<M> RedactingMakeWriter<M> {
    pub fn new(inner: M) -> Self {
        RedactingMakeWriter { inner }
    }
}

impl<'a, M> MakeWriter<'a> for RedactingMakeWriter<M>
where
    M: MakeWriter<'a>,
{
    type Writer = RedactingWriter<M::Writer>;

    fn make_writer(&'a self) -> Self::Writer {
        RedactingWriter::new(self.inner.make_writer())
    }
}

struct RotatingState {
    path: PathBuf,
    file: File,
    size: u64,
    max_bytes: u64,
    max_files: u32,
}

#[derive(Clone)]
struct SharedRotatingFile {
    state: Arc<Mutex<RotatingState>>,
}

impl SharedRotatingFile {
    fn open(path: &Path) -> io::Result<Self> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let file = OpenOptions::new().create(true).append(true).open(path)?;
        let size = file.metadata().map(|m| m.len()).unwrap_or(0);
        Ok(SharedRotatingFile {
            state: Arc::new(Mutex::new(RotatingState {
                path: path.to_path_buf(),
                file,
                size,
                max_bytes: MAX_ROTATED_LOG_BYTES,
                max_files: MAX_ROTATED_FILES,
            })),
        })
    }
}

impl Write for SharedRotatingFile {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let mut state = match self.state.lock() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        };
        if state.size + buf.len() as u64 > state.max_bytes {
            let _ = state.file.flush();
            // Rotate: .log.(n-1) -> .log.n, .log -> .log.1
            for i in (1..state.max_files).rev() {
                let from = state.path.with_extension(format!("log.{i}"));
                let to = state.path.with_extension(format!("log.{}", i + 1));
                if from.exists() {
                    let _ = std::fs::remove_file(&to);
                    let _ = std::fs::rename(&from, &to);
                }
            }
            let first = state.path.with_extension("log.1");
            if state.path.exists() {
                let _ = std::fs::remove_file(&first);
                let _ = std::fs::rename(&state.path, &first);
            }
            if let Ok(f) = OpenOptions::new().create(true).append(true).open(&state.path) {
                state.file = f;
            }
            state.size = 0;
        }
        let n = state.file.write(buf)?;
        state.size += n as u64;
        Ok(n)
    }

    fn flush(&mut self) -> io::Result<()> {
        let mut state = match self.state.lock() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        };
        state.file.flush()
    }
}

/// Initialise the global tracing subscriber.
///
/// When `log_dir` is writable, logs go to `<log_dir>/ownmesh-desktop.log` with size-based
/// rotation (`ownmesh-desktop.log.1`, `.2`); otherwise logs go to stderr. Every line passes
/// through [`redact_text`]. Calling this more than once is a no-op.
pub fn init_logging(log_dir: Option<&Path>) {
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));
    let builder = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_ansi(false)
        .with_target(true);

    let result = if let Some(path) = log_dir.map(|d| d.join("ownmesh-desktop.log")) {
        match SharedRotatingFile::open(&path) {
            Ok(file) => builder
                .with_writer(RedactingMakeWriter::new(move || file.clone()))
                .try_init(),
            Err(_) => builder
                .with_writer(RedactingMakeWriter::new(io::stderr))
                .try_init(),
        }
    } else {
        builder
            .with_writer(RedactingMakeWriter::new(io::stderr))
            .try_init()
    };
    // A second initialisation (tests, embedded use) is ignored.
    let _ = result;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redacts_bridge_tokens_headers_cookies_and_json_fields() {
        let line = "GET ws://127.0.0.1:51234/rfb?token=SECRETTOKEN123 HTTP/1.1";
        let red = redact_text(line);
        assert!(!red.contains("SECRETTOKEN123"));
        assert!(red.contains("token=[REDACTED]"));

        let line = "Cookie: mesh_admin_session=abcdef; X-CSRF-Token: csrfvalue\nAuthorization: Bearer xyz\n";
        let red = redact_text(line);
        assert!(!red.contains("abcdef"));
        assert!(!red.contains("csrfvalue"));
        assert!(!red.contains("xyz"));
        // Two header lines are redacted (each to end of line).
        assert_eq!(red.matches("[REDACTED]").count(), 2);

        let line = r#"{"password":"p@ss","code":"123456","csrf":"zzz","nested":{"session_token":"tok"},"ok":"visible"}"#;
        let red = redact_text(line);
        assert!(!red.contains("p@ss"));
        assert!(!red.contains("123456"));
        assert!(!red.contains("zzz"));
        assert!(!red.contains("tok\""));
        assert!(red.contains("visible"));

        let line = "fetch https://mesh.example.test/sub/ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-abc and /api/v1/bootstrap/0123456789abcdef0123456789abcdef now";
        let red = redact_text(line);
        assert!(!red.contains("ABCDEFGHIJKLMNOPQRSTUVWXYZ"));
        assert!(!red.contains("0123456789abcdef0123456789abcdef"));
        assert!(red.contains("/sub/[REDACTED]"));
        assert!(red.contains("/api/v1/bootstrap/[REDACTED]"));

        let line = "locator ownmesh://join/v1?s=https%3A%2F%2Fmesh.example.test&b=0123&f=abcd end";
        let red = redact_text(line);
        assert!(!red.contains("mesh.example.test"));
        assert!(red.contains("ownmesh://join/v1?[REDACTED]"));
    }

    #[test]
    fn writer_redacts_across_split_writes() {
        let mut sink = Vec::new();
        {
            let mut w = RedactingWriter::new(&mut sink);
            w.write_all(b"connecting token=abc").unwrap();
            w.write_all(b"def123 done\npassword=plain should stay non-json\n").unwrap();
            w.flush().unwrap();
        }
        let text = String::from_utf8(sink).unwrap();
        assert!(!text.contains("abcdef123"));
        assert!(text.contains("token=[REDACTED] done"));
        assert!(text.contains("plain should stay non-json"), "non-JSON free text is not mangled");
    }
}
