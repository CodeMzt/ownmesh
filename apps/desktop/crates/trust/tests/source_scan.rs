use std::fs;
use std::path::{Path, PathBuf};

const FORBIDDEN: &str = "QueryUnbiasedInterruptTime";

/// Strip // and /* */ comments while preserving string contents. This models
/// "actual source usage" without flagging explanatory comments or docs.
fn without_comments(src: &str) -> String {
    let bytes = src.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
            i += 2;
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if bytes[i] == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'*' {
            i += 2;
            let mut depth = 1usize;
            while i < bytes.len() && depth > 0 {
                if i + 1 < bytes.len() && bytes[i] == b'/' && bytes[i + 1] == b'*' {
                    depth += 1;
                    i += 2;
                } else if i + 1 < bytes.len() && bytes[i] == b'*' && bytes[i + 1] == b'/' {
                    depth -= 1;
                    i += 2;
                } else {
                    i += 1;
                }
            }
            continue;
        }
        if bytes[i] == b'"' {
            out.push(bytes[i]);
            i += 1;
            while i < bytes.len() {
                out.push(bytes[i]);
                if bytes[i] == b'\\' && i + 1 < bytes.len() {
                    i += 1;
                    out.push(bytes[i]);
                } else if bytes[i] == b'"' {
                    i += 1;
                    break;
                }
                i += 1;
            }
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8(out).expect("source is UTF-8")
}

fn rust_files(dir: &Path, out: &mut Vec<PathBuf>) {
    for entry in fs::read_dir(dir).expect("read trust src dir") {
        let entry = entry.expect("read trust src entry");
        let path = entry.path();
        if path.is_dir() {
            rust_files(&path, out);
        } else if path.extension().and_then(|v| v.to_str()) == Some("rs") {
            out.push(path);
        }
    }
}

#[test]
fn production_rust_sources_do_not_call_query_unbiased_interrupt_time() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut files = Vec::new();
    rust_files(&root, &mut files);
    assert!(!files.is_empty(), "no trust production Rust sources found");
    let mut hits = Vec::new();
    for path in files {
        let raw = fs::read_to_string(&path).expect("read production Rust source");
        let code = without_comments(&raw);
        if code.contains(FORBIDDEN) {
            hits.push(path.display().to_string());
        }
    }
    assert!(
        hits.is_empty(),
        "production Rust source uses {FORBIDDEN}: {hits:?}"
    );
}

#[test]
fn comment_stripper_ignores_comments_but_keeps_code_tokens() {
    let source = "// QueryUnbiasedInterruptTime in a comment\n/* block QueryUnbiasedInterruptTime */\nlet _ = \"QueryUnbiasedInterruptTime\";\n";
    let code = without_comments(source);
    assert!(code.contains(FORBIDDEN));
    assert!(!code.contains("in a comment"));
    assert!(!code.contains("block"));
}
