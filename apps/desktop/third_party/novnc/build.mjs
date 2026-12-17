#!/usr/bin/env node
// Deterministic verification + build for the OwnMesh pinned-patched noVNC package.
//
//   node build.mjs            verify pinned upstream archive/patch and (re)build dist/novnc
//   node build.mjs --check    verify everything and compare against committed patched/ and
//                             dist/ without writing (CI gate; fails on any drift)
//   node build.mjs --update-pin  (authoring only) recompute hash fields in UPSTREAM_VERSION.json
//
// Frozen inputs:
//   upstream/novnc-1.7.0-github.tar.gz  (GitHub tarball, v1.7.0, SHA-256 in UPSTREAM_VERSION)
//   patches/0001-ownmesh-strict-rfb.patch (unified diff, applied with git apply -p1)
// Outputs:
//   patched/noVNC-1.7.0  (committed patched source tree; must equal freshly patched tree)
//   dist/novnc           (committed patched bundle consumed by the desktop remote feature)
import { spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { hashTree, normalizedBytes, sha256Hex } from "./tools/hash-tree.mjs";

const ROOT = path.dirname(fileURLToPath(import.meta.url));
const PIN_PATH = path.join(ROOT, "UPSTREAM_VERSION.json");
const args = new Set(process.argv.slice(2));
const MODE_CHECK = args.has("--check");
const MODE_UPDATE = args.has("--update-pin");

function fail(msg) {
    console.error("novnc build FAILED: " + msg);
    process.exit(1);
}

function readPin() {
    return JSON.parse(fs.readFileSync(PIN_PATH, "utf8"));
}

function normalizedFileSha256(file) {
    return sha256Hex(normalizedBytes(fs.readFileSync(file)));
}

function run(cmd, argv, cwd) {
    const res = spawnSync(cmd, argv, { cwd, encoding: "utf8" });
    if (res.error) {
        fail(`cannot run ${cmd}: ${res.error.message}`);
    }
    if (res.status !== 0) {
        fail(`${cmd} ${argv.join(" ")} exited ${res.status}\n${res.stdout || ""}\n${res.stderr || ""}`);
    }
    return res.stdout || "";
}

/**
 * Verify the pinned upstream archive, apply the patch to a fresh extraction, and verify
 * that the result matches both the pin and the committed patched tree.
 */
export function verifyAndApply(pin = readPin()) {
    const archive = path.join(ROOT, pin.source_archive);
    if (!fs.existsSync(archive)) {
        fail(`missing pinned archive ${pin.source_archive}`);
    }
    const archiveSha = sha256Hex(fs.readFileSync(archive));
    if (archiveSha !== pin.source_archive_sha256) {
        fail(`archive SHA-256 mismatch: got ${archiveSha}, pin ${pin.source_archive_sha256}`);
    }
    const patchPath = path.join(ROOT, pin.patch_files[0]);
    const patchSha = normalizedFileSha256(patchPath);
    if (pin.patch_sha256 !== "PENDING" && patchSha !== pin.patch_sha256) {
        fail(`patch SHA-256 mismatch: got ${patchSha}, pin ${pin.patch_sha256}`);
    }
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "ownmesh-novnc-build-"));
    try {
        run("tar", ["-xzf", archive, "-C", tmp]);
        const work = path.join(tmp, pin.source_archive_root);
        if (!fs.existsSync(work)) {
            fail(`archive did not contain ${pin.source_archive_root}`);
        }
        const upstreamHash = hashTree(work).hash;
        if (pin.upstream_tree_sha256 !== "PENDING" && upstreamHash !== pin.upstream_tree_sha256) {
            fail(`fresh upstream extraction hash ${upstreamHash} != pin ${pin.upstream_tree_sha256}`);
        }
        const committedUpstream = path.join(ROOT, "upstream", "noVNC-1.7.0");
        const committedUpstreamHash = hashTree(committedUpstream).hash;
        if (committedUpstreamHash !== upstreamHash) {
            fail(
                `committed upstream/noVNC-1.7.0 hash ${committedUpstreamHash} differs from archive extraction ${upstreamHash}`,
            );
        }
        // Apply the patch deterministically (no autocrlf conversion, no stat-cache shortcuts).
        const gitCommon = ["-c", "core.autocrlf=false", "-c", "core.safecrlf=false", "-c", "core.ignorestat=false", "apply", "--whitespace=nowarn"];
        run("git", [...gitCommon, "--check", patchPath], work);
        run("git", [...gitCommon, patchPath], work);
        const patchedHash = hashTree(work).hash;
        if (pin.patched_tree_sha256 !== "PENDING" && patchedHash !== pin.patched_tree_sha256) {
            fail(`freshly patched tree hash ${patchedHash} != pin ${pin.patched_tree_sha256}`);
        }
        const committedPatched = path.join(ROOT, pin.patched_source_dir);
        const committedPatchedHash = hashTree(committedPatched).hash;
        if (committedPatchedHash !== patchedHash) {
            fail(
                `committed patched tree hash ${committedPatchedHash} differs from fresh patched tree ${patchedHash}`,
            );
        }
        return { tmp, work, upstreamHash, patchedHash, patchSha, cleanup: () => fs.rmSync(tmp, { recursive: true, force: true }) };
    } catch (e) {
        fs.rmSync(tmp, { recursive: true, force: true });
        throw e;
    }
}

const DIST_VERSION_JSON = (pin) => JSON.stringify({
    name: pin.name,
    version: pin.version,
    tag: pin.tag,
    commit: pin.commit,
    license: pin.license,
    upstream_url: pin.upstream_url,
    source_archive_sha256: pin.source_archive_sha256,
    patch: pin.patch_files[0],
    patch_sha256: pin.patch_sha256 === "PENDING" ? null : pin.patch_sha256,
    patched_source: "apps/desktop/third_party/novnc/patched/noVNC-1.7.0",
    notice: "Modified by OwnMesh under MPL-2.0. Patched noVNC only; unmodified upstream is never shipped.",
}, null, 2) + "\n";

const DIST_NOTICE = `OwnMesh patched noVNC 1.7.0

This directory is the patched noVNC bundle consumed by the OwnMesh desktop application.
It is built deterministically by apps/desktop/third_party/novnc/build.mjs from the pinned
upstream noVNC v1.7.0 archive plus patches/0001-ownmesh-strict-rfb.patch. The complete
patched source tree is committed in apps/desktop/third_party/novnc/patched/noVNC-1.7.0.

License: MPL-2.0 (see LICENSE.txt and AUTHORS from upstream; vendor/pako retains its own
license in vendor/pako/LICENSE). Modifications by OwnMesh, Dec 2026:
  * core/ownmesh.js (new first-party helper module)
  * core/rfb.js (canonical SetPixelFormat, allowlisted SetEncodings, Continuous Updates
    suppression, request pacing timer coalescing/preset re-anchor, shared=0 default,
    clipboard gating, token redaction)
  * core/display.js (canonical wire pixel decoding: red/blue swap for shifts 16/8/0)
  * core/decoders/tight.js (normalize Tight RGB TPIXEL colors to canonical BGRX wire
    order before the Display choke points; fill/copy/gradient/palette incl. mono)

Source for these modifications: apps/desktop/third_party/novnc/patched/noVNC-1.7.0 and
patches/0001-ownmesh-strict-rfb.patch in the OwnMesh repository / release source bundle.
No unmodified upstream noVNC is packaged by OwnMesh.
`;

/** Build the patched bundle deterministically into `destDir` from a freshly patched tree. */
export function buildDist(work, destDir, pin = readPin()) {
    fs.rmSync(destDir, { recursive: true, force: true });
    fs.mkdirSync(destDir, { recursive: true });
    fs.cpSync(path.join(work, "core"), path.join(destDir, "core"), { recursive: true });
    fs.cpSync(path.join(work, "vendor"), path.join(destDir, "vendor"), { recursive: true });
    fs.copyFileSync(path.join(work, "LICENSE.txt"), path.join(destDir, "LICENSE.txt"));
    fs.copyFileSync(path.join(work, "AUTHORS"), path.join(destDir, "AUTHORS"));
    const patchPath = path.join(ROOT, pin.patch_files[0]);
    fs.writeFileSync(path.join(destDir, "OWNMESH_PATCH.patch"), normalizedBytes(fs.readFileSync(patchPath)));
    fs.writeFileSync(path.join(destDir, "OWNMESH_NOTICE.txt"), DIST_NOTICE);
    const distVersion = JSON.parse(DIST_VERSION_JSON({ ...pin, patch_sha256: normalizedFileSha256(patchPath) }));
    fs.writeFileSync(path.join(destDir, "UPSTREAM_VERSION.json"), JSON.stringify(distVersion, null, 2) + "\n");
    // SHA256SUMS lists every file except itself; the tree hash is computed over that same set.
    const pre = hashTree(destDir);
    fs.writeFileSync(path.join(destDir, "SHA256SUMS"), pre.sums);
    return pre.hash;
}

function verifyCommittedDist(pin, freshDistHash) {
    const committedDist = path.join(ROOT, pin.dist_dir);
    if (!fs.existsSync(committedDist)) {
        fail(`${pin.dist_dir} is missing (run node build.mjs)`);
    }
    const h = hashTree(committedDist, { exclude: ["SHA256SUMS"] });
    if (h.hash !== freshDistHash) {
        fail(`committed dist tree hash ${h.hash} differs from fresh build ${freshDistHash}`);
    }
    if (pin.dist_tree_sha256 !== "PENDING" && h.hash !== pin.dist_tree_sha256) {
        fail(`dist tree hash ${h.hash} != pin ${pin.dist_tree_sha256}`);
    }
    // Verify committed SHA256SUMS covers exactly the bundled files.
    const sumsPath = path.join(committedDist, "SHA256SUMS");
    if (!fs.existsSync(sumsPath)) {
        fail("dist SHA256SUMS missing");
    }
    const expectedSums = h.files.map((f) => `${f.sha256}  ${f.path}\n`).join("");
    if (fs.readFileSync(sumsPath, "utf8") !== expectedSums) {
        fail("dist SHA256SUMS does not match bundled files");
    }
}

function main() {
    const pin = readPin();
    const t0 = Date.now();
    const fresh = verifyAndApply(pin);
    try {
        const tmpDistParent = fs.mkdtempSync(path.join(os.tmpdir(), "ownmesh-novnc-dist-"));
        try {
            const freshDistDir = path.join(tmpDistParent, "novnc");
            const freshPin = MODE_UPDATE
                ? {
                    ...pin,
                    upstream_tree_sha256: fresh.upstreamHash,
                    patched_tree_sha256: fresh.patchedHash,
                    patch_sha256: fresh.patchSha,
                }
                : pin;
            const freshDistHash = buildDist(fresh.work, freshDistDir, freshPin);
            if (MODE_CHECK) {
                verifyCommittedDist(pin, freshDistHash);
                if (pin.dist_tree_sha256 === "PENDING" || freshDistHash !== pin.dist_tree_sha256) {
                    fail(`dist tree hash ${freshDistHash} != pin ${pin.dist_tree_sha256}`);
                }
                console.log("novnc build --check OK");
                console.log(`  upstream archive sha256 : ${pin.source_archive_sha256}`);
                console.log(`  upstream tree sha256    : ${fresh.upstreamHash}`);
                console.log(`  patch sha256            : ${fresh.patchSha}`);
                console.log(`  patched tree sha256     : ${fresh.patchedHash}`);
                console.log(`  dist tree sha256        : ${freshDistHash}`);
                return;
            }
            if (MODE_UPDATE) {
                const updated = {
                    ...freshPin,
                    dist_tree_sha256: freshDistHash,
                };
                fs.writeFileSync(PIN_PATH, JSON.stringify(updated, null, 2) + "\n");
                const committedDist = path.join(ROOT, pin.dist_dir);
                buildDist(fresh.work, committedDist, updated);
                const committedHash = hashTree(committedDist, { exclude: ["SHA256SUMS"] }).hash;
                if (committedHash !== freshDistHash) {
                    fail("dist rebuild is not deterministic");
                }
                console.log("novnc --update-pin wrote UPSTREAM_VERSION.json and rebuilt dist/novnc");
                console.log(`  upstream tree : ${fresh.upstreamHash}`);
                console.log(`  patch         : ${fresh.patchSha}`);
                console.log(`  patched tree  : ${fresh.patchedHash}`);
                console.log(`  dist tree     : ${freshDistHash}`);
                return;
            }
            // Default build: verify against pin and (re)write dist/novnc.
            if (pin.patched_tree_sha256 === "PENDING" || fresh.patchedHash !== pin.patched_tree_sha256) {
                fail(`fresh patched tree ${fresh.patchedHash} != pin ${pin.patched_tree_sha256}; run --update-pin`);
            }
            if (pin.dist_tree_sha256 === "PENDING" || freshDistHash !== pin.dist_tree_sha256) {
                fail(`fresh dist tree ${freshDistHash} != pin ${pin.dist_tree_sha256}; run --update-pin`);
            }
            const committedDist = path.join(ROOT, pin.dist_dir);
            fs.rmSync(committedDist, { recursive: true, force: true });
            fs.cpSync(freshDistDir, committedDist, { recursive: true });
            verifyCommittedDist(pin, freshDistHash);
            console.log("novnc build OK -> " + pin.dist_dir);
            console.log(`  patched tree sha256 : ${fresh.patchedHash}`);
            console.log(`  dist tree sha256    : ${freshDistHash}`);
        } finally {
            fs.rmSync(tmpDistParent, { recursive: true, force: true });
        }
    } finally {
        fresh.cleanup();
        const secs = ((Date.now() - t0) / 1000).toFixed(2);
        console.error(`novnc build finished in ${secs}s`);
    }
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
    main();
}
