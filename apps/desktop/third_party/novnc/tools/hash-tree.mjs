// Deterministic tree hashing for pinned source verification and reproducible builds.
// Text files are hashed with CRLF normalized to LF (so the hash is independent of git
// autocrlf checkout settings); files containing NUL bytes in the first 8 KiB are treated
// as binary and hashed verbatim.
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";

/** Normalize CRLF to LF in a Buffer (only for text files). */
export function normalizeTextBuffer(buf) {
    const out = Buffer.from(buf);
    let w = 0;
    for (let r = 0; r < out.length; r++) {
        if (out[r] === 0x0d && r + 1 < out.length && out[r + 1] === 0x0a) {
            continue;
        }
        out[w++] = out[r];
    }
    return out.subarray(0, w);
}

export function isProbablyBinary(buf) {
    const n = Math.min(buf.length, 8192);
    for (let i = 0; i < n; i++) {
        if (buf[i] === 0) {
            return true;
        }
    }
    return false;
}

/** Normalize a file buffer for hashing: LF for text, raw for binary. */
export function normalizedBytes(buf) {
    return isProbablyBinary(buf) ? buf : normalizeTextBuffer(buf);
}

export function sha256Hex(data) {
    return crypto.createHash("sha256").update(data).digest("hex");
}

export function listFilesRecursive(dir, base = dir, out = []) {
    const entries = fs.readdirSync(dir, { withFileTypes: true })
        .sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0));
    for (const entry of entries) {
        if (entry.name === ".git" || entry.name === "node_modules") {
            continue;
        }
        const full = path.join(dir, entry.name);
        if (entry.isDirectory()) {
            listFilesRecursive(full, base, out);
        } else if (entry.isFile()) {
            out.push({ full, rel: path.relative(base, full).split(path.sep).join("/") });
        }
    }
    return out;
}

/**
 * Hash a directory tree. Returns { hash, files: [{path, sha256, size}] } where files are
 * sorted by POSIX relative path and `hash = SHA-256(SHA256SUMS text)`.
 */
export function hashTree(dir, { exclude = [] } = {}) {
    const skip = new Set(exclude);
    const entries = listFilesRecursive(dir).filter((e) => !skip.has(e.rel));
    const files = [];
    for (const { full, rel } of entries) {
        const raw = fs.readFileSync(full);
        const norm = normalizedBytes(raw);
        files.push({ path: rel, sha256: sha256Hex(norm), size: norm.length });
    }
    files.sort((a, b) => (a.path < b.path ? -1 : a.path > b.path ? 1 : 0));
    const sums = files.map((f) => `${f.sha256}  ${f.path}\n`).join("");
    return { hash: sha256Hex(Buffer.from(sums, "utf8")), files, sums };
}

export function writeSumsFile(dir, destFileName = "SHA256SUMS") {
    const { files, sums } = hashTree(dir);
    fs.writeFileSync(path.join(dir, destFileName), sums);
    return files;
}
