// Authoring helper: regenerate patches/0001-ownmesh-strict-rfb.patch by diffing the pinned
// upstream tree against patched/noVNC-1.7.0 in a throwaway git repository with autocrlf
// disabled (the committed patch is LF-only and applied with `git apply`).
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

const here = path.dirname(fileURLToPath(import.meta.url));
const root = path.resolve(here, "..");
const upstream = path.join(root, "upstream", "noVNC-1.7.0");
const patched = path.join(root, "patched", "noVNC-1.7.0");
const outFile = path.join(root, "patches", "0001-ownmesh-strict-rfb.patch");

const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "ownmesh-novnc-patch-"));
const work = path.join(tmp, "work");
try {
    fs.cpSync(upstream, work, { recursive: true });
    const git = (args, opts = {}) => execFileSync("git", ["-C", work, ...args], {
        stdio: ["ignore", "pipe", "pipe"],
        ...opts,
    });
    git(["init", "-q"]);
    git(["config", "core.autocrlf", "false"]);
    git(["config", "core.safecrlf", "false"]);
    // The developer machine's global git config may set core.ignorestat=true, which would
    // hide modified tracked files from `git add -A`; force full hashing for this temp repo.
    git(["config", "core.ignorestat", "false"]);
    git(["config", "core.fsmonitor", "false"]);
    git(["config", "user.email", "patch@ownmesh.invalid"]);
    git(["config", "user.name", "OwnMesh"]);
    git(["add", "-A"]);
    git(["commit", "-q", "-m", "upstream v1.7.0"]);
    // Overlay the patched tree (excluding the throwaway .git directory).
    for (const entry of fs.readdirSync(patched)) {
        fs.cpSync(path.join(patched, entry), path.join(work, entry), { recursive: true, force: true });
    }
    git(["add", "-A"]);
    const diff = git(["diff", "--cached", "--no-color", "--no-ext-diff", "--binary"]);
    fs.mkdirSync(path.dirname(outFile), { recursive: true });
    fs.writeFileSync(outFile, diff);
    console.log(`wrote ${outFile} (${diff.length} bytes)`);
} finally {
    fs.rmSync(tmp, { recursive: true, force: true });
}
