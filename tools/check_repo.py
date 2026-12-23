#!/usr/bin/env python3
"""Repository hygiene checks for the OwnMesh tree.

What is scanned
---------------
The file set is the git candidate set (``git ls-files --cached --others
--exclude-standard``): tracked files plus untracked files that are not ignored
by any ``.gitignore`` (root or nested). Local environments, build caches, and
generated outputs (``.venv``, ``node_modules``, ``.cache``, ``target``,
``build``, ``dist``, ``.gradle``, ``.hvigor``, ``oh_modules``, ``__pycache__``,
``.pytest_cache``, ``*.egg-info``, ``*.db``, logs, ...) are therefore never
scanned, and the check fails if such a path ever shows up in the candidate set.
A fallback walker with the same directory exclusions is used only when git is
unavailable.

Project-owned text
------------------
Source, scripts, docs, and configs are scanned for the legacy brand/repository
names, personal absolute paths, private-key blocks, and secret markers.
No personal-path allowlist exists. The only exemptions are the historical
records under ``docs/reviews/`` (legacy names and historical operator paths) and
ADR-0001's historical context (legacy names only, never secrets or paths).

Pinned noVNC
------------
``apps/desktop/third_party/novnc/`` is a pinned upstream tree (MPL-2.0). Its
``upstream/``, ``patched/``, and ``dist/`` subtrees are third-party sources
verified byte-for-byte by ``node build.mjs --check``; they are exempt from the
text scans but still obey the size limit. First-party wrappers, the patch file,
tests, notices, and the upstream source archive remain in scope. The source
archive is kept so the pinned tree can be reconstructed offline.

Binary and visual assets
------------------------
Visual assets (svg/png/jpg/jpeg/gif/webp/ico/bmp) are allowed as project brand
or evidence assets under the 2 MiB per-file limit (20 MiB under
``design/brand/``). Other binaries/archives are rejected unless they belong to
the pinned noVNC tree (protocol PDFs, source archive) or are the pinned Gradle
wrapper jar.

Other checks
------------
Markdown fence balance for all project Markdown; table consistency and relative
link validation for all non-historical project Markdown; YAML syntax and
workflow policy (least-privilege default permissions, no pull_request_target,
timeouts, full-SHA pinned actions, working directories exist); required files,
LICENSE, REUSE metadata, CODEOWNERS; ``.gitignore`` sentinels via
``git check-ignore``; pinned noVNC version consistency; vector freshness.

Usage: .venv\\Scripts\\python.exe tools\\check_repo.py
"""

from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
import tomllib
from pathlib import Path
from typing import Any, Iterator

ROOT = Path(__file__).resolve().parents[1]
FAILURES: list[str] = []
CHECK_COUNT = 0
FILES_SCANNED = 0

NOVNC_PREFIX = "apps/desktop/third_party/novnc/"
CADDY_BUILD_PREFIX = "deploy/images/caddy/build/"
M05_STATUS_WORDS = {"CLOSED", "PARTIAL", "OPEN", "BLOCKED", "PASS"}
M05_EXIT_KEYS = (
    "1a", "1b", "2", "3a", "3b", "3c", "4", "5", "6", "7",
    "8.1", "8.2", "8.3", "8.4", "8.5a", "8.5b", "8.6", "8.7", "9",
)
M05_EXPECTED_G2 = tuple(f"G2-{n:02d}" for n in range(1, 16))
M05_EXPECTED_G3 = tuple(f"G3-{n:02d}" for n in range(1, 10))
M05_CI_CONCLUSIONS = {"success", "failure", "cancelled", "pending", "in_progress", "not_judged"}
# Third-party subtrees inside the pinned noVNC package: verified via
# `node build.mjs --check` (pin hash check), not via project text scans.
NOVNC_VENDOR_PREFIXES = (NOVNC_PREFIX + "upstream/", NOVNC_PREFIX + "patched/", NOVNC_PREFIX + "dist/")
HISTORICAL_REVIEWS = "docs/reviews/"
LEGACY_NAME_EXEMPT_EXACT = {
    "docs/adr/0001-clean-repository-gpl.md",
    "docs/zh-CN/adr/0001-clean-repository-gpl.md",
}

# Fallback directory exclusions (used only when git is unavailable). `git
# ls-files` already omits everything git-ignored; this list keeps the fallback
# from walking local environments and build outputs.
FALLBACK_EXCLUDED_DIRS = {
    ".git", ".hg", ".svn", "node_modules", ".venv", "venv", ".cache", "target",
    "build", "dist", "out", "coverage", ".gradle", ".kotlin", ".hvigor",
    "oh_modules", "__pycache__", ".pytest_cache", ".mypy_cache", ".ruff_cache",
    ".tox", ".nox", ".vite", ".next", ".idea", ".vscode", ".codegraph",
    ".cxx", ".externalNativeBuild", ".guard-state", "local-state", ".testdata",
    ".env", "secrets", "local", "generated", "operator", "bundles", "backups",
}
CACHE_DIR_NAMES = {
    "node_modules", ".venv", "venv", ".cache", "target", "build", "dist",
    ".gradle", ".kotlin", ".hvigor", "oh_modules", "__pycache__",
    ".pytest_cache", ".mypy_cache", ".ruff_cache", ".tox", ".nox", ".vite",
    ".next", "coverage", ".codegraph", ".idea", ".vscode",
}
GENERATED_FILE_EXTS = {
    ".db", ".sqlite", ".sqlite3", ".log", ".pyc", ".pyo", ".apk", ".aab", ".hap",
    ".so", ".dll", ".dylib", ".exe", ".class", ".o", ".a",
}
SECRET_FILE_EXTS = {".pem", ".key", ".p12", ".pfx", ".jks", ".keystore", ".age", ".ppk"}
SECRET_FILE_NAMES = {"id_rsa", "id_dsa", "id_ecdsa", "id_ed25519"}

IMAGE_EXTS = {".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico", ".bmp"}
VECTOR_EXTS = {".svg"}
OTHER_BINARY_EXTS = {
    ".pdf", ".zip", ".gz", ".tgz", ".bz2", ".xz", ".7z", ".rar", ".wat",
    ".exe", ".dll", ".so", ".dylib", ".a", ".o", ".class", ".jar", ".apk",
    ".aab", ".hap", ".wasm", ".woff", ".woff2", ".ttf", ".otf", ".eot", ".mp4",
    ".mp3", ".wav", ".ogg", ".bin", ".dat", ".db", ".sqlite", ".sqlite3",
    ".pyc", ".pyo",
}
BINARY_EXTS = IMAGE_EXTS | VECTOR_EXTS | OTHER_BINARY_EXTS
GRADLE_WRAPPER_JAR = "apps/android/gradle/wrapper/gradle-wrapper.jar"
LEGACY_BRAND_RE = re.compile(r"Personal[ _-]Mesh")
# Old repository directory name; built from parts so this file does not match itself.
LEGACY_REPO_RE = re.compile(r"\bMesh(?:Tools)\b")
PERSONAL_PATH_RES = [
    re.compile(r"[A-Za-z]:[\\/]Users(?:[\\/]|$)"),
    re.compile(r"[A-Za-z]:[\\/](?:Project|Mesh" r"Tools)\b"),
    re.compile("研" r"Ma"),
    # POSIX home directories with a real-looking user segment. Common synthetic
    # placeholders used in test fixtures (`/home/user/work`) are not personal.
    re.compile(r"/(?:home|Users)/(?!(?:user|test|example|runner)/)[A-Za-z0-9_.-]+/"),
]
# A PEM header alone is used by tests as a sentinel/assertion; require a real
# base64 key body (at least two long base64 lines) before flagging a key block.
PEM_KEY_BLOCK_RE = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[ \t]*\r?\n(?:[A-Za-z0-9+/=]{16,}[ \t]*\r?\n){2,}"
)
SECRET_RES = [
    PEM_KEY_BLOCK_RE,
    re.compile(r"AGE-SECRET-KEY-1[0-9A-Z]{10,}"),
    re.compile(r"gh[pousr]_[A-Za-z0-9]{30,}"),
    re.compile(r"github_pat_[A-Za-z0-9_]{30,}"),
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"xox[abprs]-[A-Za-z0-9-]{10,}"),
]

REQUIRED_CI_JOBS = (
    "contracts",
    "python-control-plane",
    "python-meshctl",
    "python-guards",
    "go-host-agent",
    "go-egress-agent",
    "go-remote-go",
    "web",
    "desktop-rust",
    "harmony-static",
)

REQUIRED_FILES = (
    # Governance
    "LICENSE",
    "VERSION",
    "REUSE.toml",
    "THIRD_PARTY_NOTICES.md",
    "CHANGELOG.md",
    "README.md",
    "README.zh-CN.md",
    "CONTRIBUTING.md",
    "GOVERNANCE.md",
    "MAINTAINERS.md",
    "SECURITY.md",
    "SUPPORT.md",
    "TRADEMARK.md",
    "CODE_OF_CONDUCT.md",
    "docs/README.md",
    # Contracts / security / M0 tooling
    "contracts/version.json",
    "contracts/README.md",
    "contracts/bootstrap/bootstrap-bundle.schema.json",
    "contracts/bootstrap/bootstrap-locator.schema.json",
    "contracts/bootstrap/README.md",
    "contracts/bootstrap/locator.md",
    "contracts/bootstrap/examples/enroll-workstation.json",
    "contracts/bootstrap/examples/reauth-proxy-only.json",
    "contracts/protocol/README.md",
    "contracts/protocol/limits.json",
    "contracts/protocol/errors.json",
    "contracts/protocol/actions.json",
    "contracts/protocol/state-machines.md",
    "contracts/protocol/transfer-framing.md",
    "contracts/protocol/transfer-journal.schema.json",
    "contracts/protocol/vectors/test-keys.json",
    "contracts/protocol/vectors/target-certificate.json",
    "contracts/protocol/vectors/inventory.json",
    "contracts/protocol/vectors/host-policy.json",
    "contracts/protocol/vectors/desktop-password.json",
    "contracts/protocol/vectors/bootstrap.json",
    "contracts/config/deployment.schema.json",
    "contracts/config/control.schema.json",
    "contracts/config/guard-policy.schema.json",
    "contracts/config/examples/guard-policy.linux.example.json",
    "contracts/config/examples/guard-policy.windows.example.json",
    "contracts/config/README.md",
    "contracts/design/tokens.json",
    "contracts/design/README.md",
    "contracts/i18n/glossary.json",
    "contracts/i18n/en.json",
    "contracts/i18n/zh-CN.json",
    "contracts/i18n/README.md",
    "contracts/api/README.md",
    "deploy/deployment.example.toml",
    "deploy/control.example.toml",
    "deploy/README.md",
    "security/release-keys.json",
    "security/release-keys.schema.json",
    "security/README.md",
    "security/disclosure.md",
    "tools/requirements.txt",
    "tools/README.md",
    "tools/vectors/build_vectors.py",
    "tools/check_contracts.py",
    "tools/check_repo.py",
    "tools/release/rebuild-compare.py",
    "tools/release/r9-compare.py",
    "tools/release/release_manifest.py",
    "tools/release/release_utils.py",
    "tools/meshctl/README.md",
    # Component READMEs (source of truth for implemented status)
    "apps/android/README.md",
    "apps/desktop/README.md",
    "apps/harmony/README.md",
    "apps/web/README.md",
    "packages/guards/README.md",
    "packages/remote-go/README.md",
    "services/control-plane/README.md",
    "services/host-agent/README.md",
    "services/egress-agent/README.md",
    # Pinned noVNC package
    "apps/desktop/third_party/novnc/README.md",
    "apps/desktop/third_party/novnc/UPSTREAM_VERSION.json",
    "apps/desktop/third_party/novnc/build.mjs",
    "apps/desktop/third_party/novnc/LICENSE.txt",
    "apps/desktop/third_party/novnc/patches/0001-ownmesh-strict-rfb.patch",
    "apps/desktop/third_party/novnc/upstream/novnc-1.7.0-github.tar.gz",
    "apps/desktop/third_party/novnc/upstream/noVNC-1.7.0/core/rfb.js",
    "apps/desktop/third_party/novnc/patched/noVNC-1.7.0/core/rfb.js",
    "apps/desktop/third_party/novnc/dist/novnc/core/rfb.js",
    "apps/desktop/third_party/novnc/dist/novnc/OWNMESH_NOTICE.txt",
    # Chinese mirrors of user-facing docs
    "docs/zh-CN/user-guide/README.md",
    "docs/zh-CN/self-hosting/README.md",
    "docs/zh-CN/development/README.md",
    "docs/zh-CN/troubleshooting/README.md",
    # GitHub metadata and workflows
    ".github/CODEOWNERS",
    ".github/PULL_REQUEST_TEMPLATE.md",
    ".github/workflows/ci.yml",
    ".github/workflows/harmony-hap.yml",
    ".github/workflows/release-images.yml",
    ".github/dependabot.yml",
)

# Paths that must be ignored by .gitignore, and paths that must stay candidates.
IGNORED_SENTINELS = (
    ".venv/x",
    "services/control-plane/.venv/x",
    "tools/meshctl/.venv/x",
    "packages/guards/.venv/x",
    "apps/web/node_modules/x",
    "apps/web/dist/x",
    "apps/desktop/target/x",
    "services/host-agent/.cache/x",
    "services/control-plane/.pytest_cache/x",
    "packages/guards/.pytest_cache/x",
    "tools/meshctl/.pytest_cache/x",
    "services/control-plane/__pycache__/x.pyc",
    "services/example.egg-info/PKG-INFO",
    "services/example.db",
    "services/example.sqlite3",
    "services/example.log",
    "certs/example.pem",
    "certs/example.key",
    "apps/harmony/.hvigor/x",
    "apps/harmony/entry/build/x",
    "apps/harmony/oh_modules/x",
    "apps/android/app/build/x",
    "apps/android/.gradle/x",
)
TRACKED_SENTINELS = (
    "apps/desktop/third_party/novnc/upstream/novnc-1.7.0-github.tar.gz",
    "apps/desktop/third_party/novnc/upstream/noVNC-1.7.0/core/rfb.js",
    "apps/desktop/third_party/novnc/patched/noVNC-1.7.0/core/ownmesh.js",
    "apps/desktop/third_party/novnc/patched/noVNC-1.7.0/snap/local/svc_wrapper.sh",
    "apps/desktop/third_party/novnc/dist/novnc/core/rfb.js",
    "apps/web/screenshots/desktop-light-overview.png",
    "apps/android/gradle/wrapper/gradle-wrapper.jar",
    "contracts/version.json",
)
GITIGNORE_REQUIRED_PATTERNS = (
    ".venv/", "node_modules/", "__pycache__/", "build/", "dist/", "target/",
    ".cache/", ".pytest_cache/", "*.egg-info/", "*.db", "*.pem", "*.key",
)


class Reporter:
    def check(self, condition: bool, message: str) -> None:
        global CHECK_COUNT
        CHECK_COUNT += 1
        if not condition:
            FAILURES.append(message)


R = Reporter()


# --------------------------------------------------------------------------- file enumeration


def run_git(args: list[str], timeout: int = 90) -> subprocess.CompletedProcess[bytes] | None:
    try:
        return subprocess.run(
            ["git", *args], cwd=str(ROOT), capture_output=True, timeout=timeout, check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return None


def git_candidate_files() -> list[str] | None:
    proc = run_git(["ls-files", "--cached", "--others", "--exclude-standard", "-z"])
    if proc is None or proc.returncode != 0:
        return None
    out: set[str] = set()
    for raw in proc.stdout.split(b"\0"):
        if not raw:
            continue
        rel = raw.decode("utf-8", errors="strict")
        if (ROOT / rel).is_file():
            out.add(rel)
    return sorted(out)


def fallback_walk() -> list[str]:
    out: list[str] = []
    for dirpath, dirnames, filenames in os.walk(ROOT):
        rel_dir = Path(dirpath).relative_to(ROOT).as_posix()
        keep: list[str] = []
        for name in sorted(dirnames):
            rel = name if rel_dir == "." else f"{rel_dir}/{name}"
            if (
                rel == NOVNC_PREFIX.rstrip("/")
                or rel.startswith(NOVNC_PREFIX)
                or rel.startswith(CADDY_BUILD_PREFIX)
            ):
                keep.append(name)
                continue
            if name in FALLBACK_EXCLUDED_DIRS or name.endswith(".egg-info"):
                continue
            keep.append(name)
        dirnames[:] = keep
        for filename in sorted(filenames):
            rel = filename if rel_dir == "." else f"{rel_dir}/{filename}"
            out.append(rel)
    return sorted(out)


def cache_violation(rel: str) -> str | None:
    parts = rel.split("/")
    for index, part in enumerate(parts[:-1]):
        if part.endswith(".egg-info") or part in CACHE_DIR_NAMES:
            if part == "dist" and rel.startswith(NOVNC_PREFIX + "dist/"):
                continue
            if part == "build" and rel.startswith(CADDY_BUILD_PREFIX):
                continue
            return "/".join(parts[: index + 1])
    name = parts[-1]
    if name.endswith(".egg-info"):
        return name
    if name in {".DS_Store", "Thumbs.db"}:
        return name
    if Path(name).suffix.lower() in GENERATED_FILE_EXTS:
        return name
    return None


def check_candidate_hygiene(files: list[str]) -> None:
    for rel in files:
        violation = cache_violation(rel)
        if violation:
            R.check(False, f"{rel}: local cache/build/generated artifact is a git candidate ({violation}); fix .gitignore or remove it")
        suffix = Path(rel).suffix.lower()
        name = Path(rel).name
        if suffix in SECRET_FILE_EXTS or name in SECRET_FILE_NAMES:
            R.check(False, f"{rel}: secret/private-key file must never be a git candidate")
        if name.startswith(".env") and name != ".env.example":
            R.check(False, f"{rel}: environment file must never be a git candidate")


# --------------------------------------------------------------------------- text and asset rules


def is_novnc_vendor(rel: str) -> bool:
    return rel.startswith(NOVNC_VENDOR_PREFIXES)


def is_project_markdown(rel: str) -> bool:
    return rel.endswith(".md") and not rel.startswith(HISTORICAL_REVIEWS) and not is_novnc_vendor(rel)


M0_FILE_PREFIXES = ("contracts/", "security/", "tools/", ".github/", "deploy/")
M0_FILE_EXACT = {"docs/README.md", ".gitignore"}


def is_m0_file(rel: str) -> bool:
    return rel in M0_FILE_EXACT or rel.startswith(M0_FILE_PREFIXES)


def check_binary_and_size(rel: str, path: Path) -> None:
    size = path.stat().st_size
    in_brand = rel.startswith("design/brand/")
    limit = 20 * 1024 * 1024 if in_brand else 2 * 1024 * 1024
    R.check(size <= limit, f"{rel}: file is {size} bytes, over the {'20 MiB' if in_brand else '2 MiB'} limit")
    suffix = path.suffix.lower()
    if suffix in IMAGE_EXTS:
        return
    if suffix in OTHER_BINARY_EXTS:
        allowed = rel.startswith(NOVNC_PREFIX) or rel == GRADLE_WRAPPER_JAR
        R.check(
            allowed,
            f"{rel}: binary/archive artifact outside the pinned noVNC tree and Gradle wrapper is not allowed",
        )


def is_flag_exempt_from_legacy_names(rel: str) -> bool:
    return rel.startswith(HISTORICAL_REVIEWS) or rel in LEGACY_NAME_EXEMPT_EXACT


def fence_balance(text: str) -> tuple[bool, str]:
    open_char: str | None = None
    open_len = 0
    open_line = 0
    for number, line in enumerate(text.splitlines(), start=1):
        stripped = line.lstrip()
        match = re.match(r"^(`{3,}|~{3,})(.*)$", stripped)
        if not match:
            continue
        marker = match.group(1)
        rest = match.group(2).strip()
        if open_char is None:
            open_char, open_len, open_line = marker[0], len(marker), number
        elif marker[0] == open_char and len(marker) >= open_len and rest == "":
            open_char = None
    if open_char is not None:
        return False, f"unclosed code fence opened at line {open_line}"
    return True, ""


def strip_inline_code(line: str) -> str:
    return re.sub(r"`[^`]*`", "", line)


def pipe_count(line: str) -> int:
    cleaned = strip_inline_code(line).replace("\\|", "")
    return cleaned.count("|")


def check_markdown_tables(rel: str, text: str) -> None:
    lines = text.splitlines()
    in_fence = False
    fence_char = ""
    fence_len = 0
    block: list[tuple[int, str]] = []

    def flush() -> None:
        if not block:
            return
        if len(block) >= 2:
            header_line = block[0][1]
            sep_line = block[1][1]
            header_pipes = pipe_count(header_line)
            cells = [cell.strip() for cell in strip_inline_code(sep_line).strip().strip("|").split("|")]
            R.check(
                all(re.fullmatch(r":?-{1,}:?", cell) for cell in cells) and len(cells) >= 2,
                f"{rel}:{block[1][0]}: table separator row is malformed",
            )
            R.check(header_pipes >= 3, f"{rel}:{block[0][0]}: table header needs at least two columns")
            for number, row in block[2:]:
                R.check(pipe_count(row) == header_pipes, f"{rel}:{number}: table row has inconsistent column count")
        block.clear()

    for number, line in enumerate(lines, start=1):
        stripped = line.lstrip()
        fence = re.match(r"^(`{3,}|~{3,})", stripped)
        if fence:
            marker = fence.group(1)
            if not in_fence:
                in_fence, fence_char, fence_len = True, marker[0], len(marker)
            elif marker[0] == fence_char and len(marker) >= fence_len and stripped[len(marker):].strip() == "":
                in_fence = False
            flush()
            continue
        if in_fence:
            continue
        if re.match(r"^\s*\|.*\|\s*$", line):
            block.append((number, line))
        else:
            flush()
    flush()


LINK_RE = re.compile(r"(?<!!)\[([^\]]+)\]\(([^)\s]+)(?:\s+\"[^\"]*\")?\)")


def check_markdown_links(rel: str, text: str) -> None:
    in_fence = False
    fence_char = ""
    fence_len = 0
    base = (ROOT / rel).parent
    for number, line in enumerate(text.splitlines(), start=1):
        stripped = line.lstrip()
        fence = re.match(r"^(`{3,}|~{3,})", stripped)
        if fence:
            marker = fence.group(1)
            if not in_fence:
                in_fence, fence_char, fence_len = True, marker[0], len(marker)
            elif marker[0] == fence_char and len(marker) >= fence_len and stripped[len(marker):].strip() == "":
                in_fence = False
            continue
        if in_fence:
            continue
        cleaned = strip_inline_code(line)
        for _, target in LINK_RE.findall(cleaned):
            if target.startswith(("http://", "https://", "mailto:", "#")):
                continue
            target_path = target.split("#", 1)[0].split("?", 1)[0]
            if not target_path:
                continue
            if target_path.startswith("<") and target_path.endswith(">"):
                target_path = target_path[1:-1]
            resolved = (base / target_path).resolve()
            try:
                resolved.relative_to(ROOT.resolve())
            except ValueError:
                R.check(False, f"{rel}:{number}: link escapes repository: {target}")
                continue
            R.check(resolved.exists(), f"{rel}:{number}: broken relative link: {target}")


def scan_text(rel: str, text: str) -> None:
    global FILES_SCANNED
    FILES_SCANNED += 1
    # LF is enforced for the M0-authored contracts/tooling files; other text is
    # normalized to LF in the index by .gitattributes (text=auto eol=lf).
    if is_m0_file(rel) and rel.endswith((".json", ".md", ".py", ".yml", ".yaml", ".toml")):
        R.check("\r\n" not in text, f"{rel}: CRLF line endings found (use LF)")
    if not is_flag_exempt_from_legacy_names(rel):
        brand = LEGACY_BRAND_RE.search(text)
        R.check(brand is None, f"{rel}: legacy brand name found ({brand.group(0) if brand else ''})")
        old_repo = LEGACY_REPO_RE.search(text)
        R.check(old_repo is None, f"{rel}: legacy repository name found ({old_repo.group(0) if old_repo else ''})")
    if not rel.startswith(HISTORICAL_REVIEWS):
        for pattern in PERSONAL_PATH_RES:
            match = pattern.search(text)
            R.check(
                match is None,
                f"{rel}: personal/local absolute path found ({match.group(0) if match else ''})",
            )
    for pattern in SECRET_RES:
        match = pattern.search(text)
        R.check(match is None, f"{rel}: possible secret/private key found ({match.group(0)[:32] if match else ''})")
    if rel.endswith(".md"):
        balanced, detail = fence_balance(text)
        R.check(balanced, f"{rel}: Markdown code fences unbalanced: {detail}")
        if is_project_markdown(rel):
            check_markdown_tables(rel, text)
            check_markdown_links(rel, text)


def scan_files(files: list[str]) -> None:
    for rel in files:
        path = ROOT / rel
        try:
            data = path.read_bytes()
        except OSError as exc:
            R.check(False, f"{rel}: cannot read file: {exc}")
            continue
        suffix = path.suffix.lower()
        if suffix in IMAGE_EXTS:
            continue
        if suffix in OTHER_BINARY_EXTS:
            continue
        if suffix in VECTOR_EXTS:
            try:
                text = data.decode("utf-8")
            except UnicodeDecodeError:
                R.check(
                    rel.startswith(("design/brand/", NOVNC_PREFIX)),
                    f"{rel}: non-UTF-8 SVG outside design/brand or the pinned noVNC tree",
                )
                continue
            if not is_novnc_vendor(rel):
                scan_text(rel, text)
            continue
        if b"\x00" in data[:4096]:
            if not rel.startswith(("design/brand/", NOVNC_PREFIX)):
                R.check(False, f"{rel}: binary content outside design/brand and the pinned noVNC tree is not allowed")
            continue
        try:
            text = data.decode("utf-8")
        except UnicodeDecodeError:
            R.check(rel.startswith(NOVNC_PREFIX), f"{rel}: non-UTF-8 content outside the pinned noVNC tree")
            continue
        if is_novnc_vendor(rel):
            continue
        scan_text(rel, text)


# --------------------------------------------------------------------------- YAML / workflows


def release_workflow_errors(release_text: str) -> list[str]:
    errors: list[str] = []
    if "persist-credentials: false" not in release_text:
        errors.append("checkout must not persist credentials")
    if not (
        "GITHUB_TOKEN" in release_text
        and re.search(r"secrets\.(?!GITHUB_TOKEN\b)", release_text) is None
    ):
        errors.append("only GITHUB_TOKEN may be used as a secret")
    if re.search(r"\blatest\b", release_text) is not None:
        errors.append('must not publish "latest" tags')
    if "tools/check_contracts.py" not in release_text:
        errors.append("must verify contracts consistency")
    buildkit_refs = re.findall(r"moby/buildkit:[^\s'\"]*", release_text)
    if not buildkit_refs:
        errors.append("missing digest-pinned moby/buildkit image reference")
    for ref in buildkit_refs:
        if not re.fullmatch(r"moby/buildkit:[^\s'\"]+@sha256:[0-9a-f]{64}", ref):
            errors.append(f"moby/buildkit image must be pinned by sha256 digest: {ref}")
    for needle in (
        "provenance=false",
        "sbom=false",
        "rewrite-timestamp=true",
        "oci-mediatypes=true",
        "SOURCE_DATE_EPOCH",
        "--no-cache",
        "push-by-digest=true",
        "--prefer-index=false",
        "org.opencontainers.image.revision",
        "org.opencontainers.image.source",
        "docker buildx imagetools inspect",
        "release-manifest.json",
        "images.lock.toml",
        "ghcr.io/codemzt/ownmesh-control-plane",
        "ghcr.io/codemzt/ownmesh-caddy",
        "ghcr.io/codemzt/ownmesh-egress",
        "ghcr.io/codemzt/ownmesh-overlay",
    ):
        if needle not in release_text:
            errors.append(f"missing required release setting {needle}")
    return errors


def walk_uses(value: Any) -> Iterator[str]:
    if isinstance(value, dict):
        for key, item in value.items():
            if key == "uses" and isinstance(item, str):
                yield item
            else:
                yield from walk_uses(item)
    elif isinstance(value, list):
        for item in value:
            yield from walk_uses(item)


def check_yaml() -> None:
    try:
        import yaml  # type: ignore
    except ImportError:
        yaml = None  # type: ignore[assignment]
    github = ROOT / ".github"
    yml_files = sorted(github.rglob("*.yml")) + sorted(github.rglob("*.yaml"))
    R.check(len(yml_files) >= 6, f".github: expected YAML templates/workflows, found {len(yml_files)}")
    parsed_files: dict[str, Any] = {}
    for path in yml_files:
        rel = path.relative_to(ROOT).as_posix()
        text = path.read_text(encoding="utf-8")
        R.check("\t" not in text, f"{rel}: tabs are not allowed in YAML")
        if yaml is not None:
            try:
                parsed = yaml.safe_load(text)
                R.check(isinstance(parsed, dict), f"{rel}: YAML root must be a mapping")
                parsed_files[rel] = parsed
            except Exception as exc:  # noqa: BLE001
                R.check(False, f"{rel}: YAML parse error: {exc}")

    workflow_files = sorted((github / "workflows").glob("*.yml")) + sorted((github / "workflows").glob("*.yaml"))
    R.check(len(workflow_files) >= 2, "expected ci.yml and the manual harmony HAP workflow under .github/workflows/")
    for path in workflow_files:
        rel = path.relative_to(ROOT).as_posix()
        text = path.read_text(encoding="utf-8")
        R.check(re.search(r"^\s*pull_request_target\s*:", text, flags=re.MULTILINE) is None, f"{rel} must not use pull_request_target")
        data = parsed_files.get(rel)
        if not isinstance(data, dict):
            continue
        perms = data.get("permissions")
        R.check(
            isinstance(perms, dict) and perms.get("contents") == "read" and all(v == "read" for v in perms.values()),
            f"{rel}: top-level permissions must be read-only with contents: read",
        )
        for uses in walk_uses(data):
            R.check(
                uses.startswith("./") or bool(re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_./-]+@[0-9a-f]{40}", uses)),
                f"{rel}: action must be pinned to a full 40-char commit SHA: {uses}",
            )
        jobs = data.get("jobs")
        R.check(isinstance(jobs, dict) and bool(jobs), f"{rel}: workflow must define jobs")
        if not isinstance(jobs, dict):
            continue
        for job_id, job in jobs.items():
            if not isinstance(job, dict):
                R.check(False, f"{rel}: job {job_id} must be a mapping")
                continue
            R.check("timeout-minutes" in job, f"{rel}: job {job_id} needs timeout-minutes")
            R.check(bool(job.get("runs-on")), f"{rel}: job {job_id} needs runs-on")
            job_perms = job.get("permissions")
            if job_perms is not None:
                if rel == ".github/workflows/release-images.yml" and job_id == "release":
                    R.check(
                        isinstance(job_perms, dict)
                        and job_perms == {"contents": "read", "packages": "write"},
                        f"{rel}: job {job_id} may only elevate packages: write",
                    )
                else:
                    R.check(
                        isinstance(job_perms, dict) and all(v == "read" for v in job_perms.values()),
                        f"{rel}: job {job_id} permissions must stay read-only",
                    )
            defaults = job.get("defaults")
            if isinstance(defaults, dict):
                run_defaults = defaults.get("run")
                if isinstance(run_defaults, dict):
                    wd = run_defaults.get("working-directory")
                    if isinstance(wd, str) and not wd.startswith("${{"):
                        R.check((ROOT / wd).is_dir(), f"{rel}: job {job_id} defaults.run.working-directory does not exist: {wd}")
            steps = job.get("steps")
            R.check(isinstance(steps, list) and bool(steps), f"{rel}: job {job_id} needs steps")
            if isinstance(steps, list):
                for step in steps:
                    if not isinstance(step, dict):
                        continue
                    R.check("run" in step or "uses" in step, f"{rel}: job {job_id} has a step without run/uses")
                    wd = step.get("working-directory")
                    if isinstance(wd, str) and not wd.startswith("${{"):
                        R.check((ROOT / wd).is_dir(), f"{rel}: job {job_id} working-directory does not exist: {wd}")

    ci_path = github / "workflows" / "ci.yml"
    if ci_path.exists():
        ci_text = ci_path.read_text(encoding="utf-8")
        R.check("tools/check_contracts.py" in ci_text, "ci.yml must run tools/check_contracts.py")
        R.check("tools/vector" in ci_text or "build_vectors.py" in ci_text, "ci.yml should verify vector freshness")
        R.check("tools/check_repo.py" in ci_text, "ci.yml must run tools/check_repo.py")
        R.check("tools/check_repo.py --require-rc" in ci_text, "ci.yml must check candidate evidence on release tags")
        R.check("permissions:" in ci_text, "ci.yml must declare permissions")
        R.check("contents: read" in ci_text, "ci.yml must declare least-privilege contents: read")
        jobs = parsed_files.get(".github/workflows/ci.yml", {}).get("jobs", {}) if isinstance(parsed_files.get(".github/workflows/ci.yml"), dict) else {}
        if isinstance(jobs, dict):
            for job_id in REQUIRED_CI_JOBS:
                R.check(job_id in jobs, f"ci.yml must define the {job_id} job")
            for job_id in REQUIRED_CI_JOBS:
                if job_id in jobs and isinstance(jobs[job_id], dict):
                    R.check("timeout-minutes" in jobs[job_id], f"ci.yml {job_id} job needs timeout-minutes")

    hap_rel = ".github/workflows/harmony-hap.yml"
    hap_data = parsed_files.get(hap_rel)
    if isinstance(hap_data, dict):
        triggers = hap_data.get("on", hap_data.get(True))
        R.check(isinstance(triggers, dict), f"{hap_rel}: must define triggers")
        if isinstance(triggers, dict):
            R.check(set(triggers) == {"workflow_dispatch"}, f"{hap_rel}: optional runner must be manual-only")

        jobs = hap_data.get("jobs", {})
        R.check(isinstance(jobs, dict) and "harmony-build" in jobs, f"{hap_rel}: must define the manual harmony-build job")
        job = jobs.get("harmony-build", {}) if isinstance(jobs, dict) else {}
        if isinstance(job, dict):
            runs_on = job.get("runs-on")
            runs_text = runs_on if isinstance(runs_on, str) else " ".join(str(x) for x in (runs_on or []))
            R.check("self-hosted" in runs_text, f"{hap_rel}: harmony-build must run on the self-hosted Windows build machine")
        hap_text = (ROOT / hap_rel).read_text(encoding="utf-8")
        R.check("tools/build-hap.ps1" in hap_text, f"{hap_rel}: must build the unsigned HAP with apps/harmony/tools/build-hap.ps1")
        R.check("upload-artifact" in hap_text, f"{hap_rel}: must upload the unsigned HAP build artifact")

    release_rel = ".github/workflows/release-images.yml"
    release_path = github / "workflows" / "release-images.yml"
    if release_path.exists():
        release_text = release_path.read_text(encoding="utf-8")
        release_data = parsed_files.get(release_rel)
        R.check(isinstance(release_data, dict), f"{release_rel}: release workflow must be valid YAML")
        if isinstance(release_data, dict):
            triggers = release_data.get("on", release_data.get(True))
            R.check(
                isinstance(triggers, dict) and set(triggers) == {"workflow_dispatch"},
                f"{release_rel}: release workflow must be workflow_dispatch-only",
            )
            R.check(
                release_data.get("permissions") == {"contents": "read"},
                f"{release_rel}: top-level permissions must be contents: read only",
            )
            concurrency = release_data.get("concurrency")
            R.check(
                isinstance(concurrency, dict) and concurrency.get("cancel-in-progress") is False,
                f"{release_rel}: concurrency must not cancel an in-progress publication",
            )
            jobs = release_data.get("jobs")
            R.check(isinstance(jobs, dict) and "release" in jobs, f"{release_rel}: must define the release job")
            job = jobs.get("release", {}) if isinstance(jobs, dict) else {}
            if isinstance(job, dict):
                R.check(
                    job.get("permissions") == {"contents": "read", "packages": "write"},
                    f"{release_rel}: release job may only add packages: write",
                )
            for error in release_workflow_errors(release_text):
                R.check(False, f"{release_rel}: {error}")

    bug = github / "ISSUE_TEMPLATE" / "bug_report.yml"
    feature = github / "ISSUE_TEMPLATE" / "feature_request.yml"
    design = github / "ISSUE_TEMPLATE" / "design.yml"
    for path in [bug, feature, design, github / "ISSUE_TEMPLATE" / "config.yml", github / "PULL_REQUEST_TEMPLATE.md", github / "CODEOWNERS", github / "dependabot.yml"]:
        R.check(path.exists(), f"missing .github file: {path.relative_to(ROOT).as_posix()}")
    for path in [bug, feature, design]:
        if path.exists() and yaml is not None:
            try:
                parsed = yaml.safe_load(path.read_text(encoding="utf-8"))
                R.check(isinstance(parsed, dict) and all(k in parsed for k in ("name", "description", "body")), f"{path.name}: issue template needs name/description/body")
            except Exception as exc:  # noqa: BLE001
                R.check(False, f"{path.name}: YAML parse error: {exc}")


# --------------------------------------------------------------------------- required files, licenses, gitignore


def check_required_files() -> None:
    for rel in REQUIRED_FILES:
        R.check((ROOT / rel).is_file(), f"required file missing: {rel}")
    codeowners = ROOT / ".github" / "CODEOWNERS"
    if codeowners.exists():
        text = codeowners.read_text(encoding="utf-8")
        R.check("@CodeMzt" in text, "CODEOWNERS must name @CodeMzt")
        R.check("*" in text, "CODEOWNERS must include a default rule")
    license_path = ROOT / "LICENSE"
    if license_path.exists():
        text = license_path.read_text(encoding="utf-8")
        R.check("GNU GENERAL PUBLIC LICENSE" in text and "Version 3, 29 June 2007" in text, "LICENSE must be the GPL-3.0 text")
    version = (ROOT / "VERSION").read_text(encoding="utf-8").strip() if (ROOT / "VERSION").exists() else ""
    version_json = ROOT / "contracts" / "version.json"
    if version_json.exists():
        import json
        data = json.loads(version_json.read_text(encoding="utf-8"))
        R.check(data.get("version") == version, "contracts/version.json version must mirror VERSION")
        R.check(data.get("product") == "OwnMesh", "contracts/version.json product must be OwnMesh")


def check_reuse() -> None:
    path = ROOT / "REUSE.toml"
    if not path.exists():
        return
    try:
        data = tomllib.loads(path.read_text(encoding="utf-8"))
    except tomllib.TOMLDecodeError as exc:
        R.check(False, f"REUSE.toml parse error: {exc}")
        return
    annotations = data.get("annotations", [])
    R.check(isinstance(annotations, list) and bool(annotations), "REUSE.toml must declare annotations")
    patterns: list[str] = []
    license_expression = ""
    for item in annotations if isinstance(annotations, list) else []:
        if not isinstance(item, dict):
            continue
        R.check(bool(item.get("SPDX-FileCopyrightText")), "REUSE.toml annotation missing SPDX-FileCopyrightText")
        R.check(bool(item.get("SPDX-License-Identifier")), "REUSE.toml annotation missing SPDX-License-Identifier")
        patterns.extend(str(p) for p in item.get("path", []))
        license_expression += " " + str(item.get("SPDX-License-Identifier", ""))
    for required in (
        "docs/**", "design/**", "contracts/**", "deploy/**", ".github/**", "apps/android/**",
        "apps/harmony/**", "apps/web/**", "apps/desktop/crates/**", "apps/desktop/src-tauri/**",
        "packages/**", "services/**", "tools/**", "security/**", NOVNC_PREFIX + "**",
    ):
        R.check(required in patterns, f"REUSE.toml must cover {required}")
    R.check("GPL-3.0-or-later" in license_expression, "REUSE.toml must record GPL-3.0-or-later for project files")
    R.check("MPL-2.0" in license_expression, "REUSE.toml must record MPL-2.0 for the pinned noVNC tree")


def check_gitignore() -> None:
    gitignore = ROOT / ".gitignore"
    if gitignore.exists():
        text = gitignore.read_text(encoding="utf-8")
        for pattern in GITIGNORE_REQUIRED_PATTERNS:
            R.check(pattern in text, f".gitignore must ignore {pattern}")
    probe = run_git(["check-ignore", "-q", "--no-index", "--", ".gitignore"])
    if probe is None or probe.returncode not in (0, 1):
        # git unavailable: fall back to the required-pattern checks above.
        return
    for rel in IGNORED_SENTINELS:
        proc = run_git(["check-ignore", "-q", "--no-index", "--", rel])
        R.check(proc is not None and proc.returncode == 0, f".gitignore must ignore {rel}")
    for rel in TRACKED_SENTINELS:
        proc = run_git(["check-ignore", "-q", "--no-index", "--", rel])
        R.check(proc is not None and proc.returncode == 1, f".gitignore must NOT ignore {rel}")


def check_novnc_pin() -> None:
    import json
    version_path = ROOT / "contracts" / "version.json"
    pin_path = ROOT / "apps" / "desktop" / "third_party" / "novnc" / "UPSTREAM_VERSION.json"
    if not version_path.exists() or not pin_path.exists():
        return
    contract = json.loads(version_path.read_text(encoding="utf-8")).get("upstream", {}).get("novnc", {})
    pin = json.loads(pin_path.read_text(encoding="utf-8"))
    for key in ("version", "tag", "license"):
        R.check(contract.get(key) == pin.get(key), f"noVNC pin mismatch for {key}: contracts/version.json has {contract.get(key)!r}, UPSTREAM_VERSION.json has {pin.get(key)!r}")
    archive = ROOT / "apps" / "desktop" / "third_party" / "novnc" / pin.get("source_archive", "")
    R.check(archive.is_file(), f"pinned noVNC source archive missing: {pin.get('source_archive')}")


def _table_cells(line: str) -> list[str]:
    return [cell.strip() for cell in line.strip().strip("|").split("|")]


def _markdown_tables(text: str) -> list[tuple[list[str], list[list[str]]]]:
    lines = text.splitlines()
    tables: list[tuple[list[str], list[list[str]]]] = []
    index = 0
    while index < len(lines):
        if (
            lines[index].lstrip().startswith("|")
            and index + 1 < len(lines)
            and re.match(r"^\s*\|[\s:|-]+\|\s*$", lines[index + 1])
        ):
            header = _table_cells(lines[index])
            rows: list[list[str]] = []
            cursor = index + 2
            while cursor < len(lines) and lines[cursor].lstrip().startswith("|"):
                rows.append(_table_cells(lines[cursor]))
                cursor += 1
            tables.append((header, rows))
            index = cursor
        else:
            index += 1
    return tables


def _m05_status_primary(cell: str) -> str:
    value = cell.strip().strip("*")
    value = re.sub(r"\[([^\]]+)\]\([^)]*\)", r"\1", value)
    return re.split(r"[;(]", value, maxsplit=1)[0].strip()


def _m05_status_tokens(cell: str) -> list[str]:
    primary = _m05_status_primary(cell)
    if not primary:
        return []
    return [token.strip() for token in primary.split("/") if token.strip()]


def _m05_exit_statuses(exit_text: str) -> dict[str, str]:
    rows: dict[str, str] = {}
    for header, table_rows in _markdown_tables(exit_text):
        if not header or header[0] != "#" or "Status" not in header:
            continue
        if len(header) < 2 or not header[1].lower().startswith("criterion"):
            continue
        status_index = header.index("Status")
        for row in table_rows:
            if len(row) > status_index and row[0] in M05_EXIT_KEYS:
                rows[row[0]] = row[status_index]
        break
    return rows


def _m05_index_criteria_statuses(index_text: str) -> dict[str, str]:
    rows: dict[str, str] = {}
    for header, table_rows in _markdown_tables(index_text):
        if not header or header[0] != "#" or "Status" not in header:
            continue
        if not any("Authority clause" in cell for cell in header):
            continue
        status_index = header.index("Status")
        for row in table_rows:
            if len(row) > status_index and row[0] in M05_EXIT_KEYS:
                rows[row[0]] = row[status_index]
        break
    return rows


def _m05_index_finding_statuses(index_text: str) -> dict[str, str]:
    rows: dict[str, str] = {}
    for header, table_rows in _markdown_tables(index_text):
        if not header or header[0] != "Finding" or "Status" not in header:
            continue
        status_index = header.index("Status")
        for row in table_rows:
            if not row or len(row) <= status_index:
                continue
            match = re.match(r"^(G[23]-\d+)", row[0])
            if match:
                rows[match.group(1)] = row[status_index]
    return rows


def m05_status_vocabulary_errors(exit_text: str, index_text: str) -> list[str]:
    errors: list[str] = []
    exit_rows = _m05_exit_statuses(exit_text)
    index_rows = _m05_index_criteria_statuses(index_text)
    finding_rows = _m05_index_finding_statuses(index_text)
    for key in M05_EXIT_KEYS:
        if key not in exit_rows:
            errors.append(f"exit checklist missing status row {key}")
        if key not in index_rows:
            errors.append(f"index criteria matrix missing status row {key}")
    for label, rows in (
        ("exit checklist", exit_rows),
        ("index criteria matrix", index_rows),
        ("index G2/G3 matrix", finding_rows),
    ):
        for key, cell in rows.items():
            tokens = _m05_status_tokens(cell)
            if not tokens:
                errors.append(f"{label} row {key} has an empty status")
                continue
            for token in tokens:
                if token not in M05_STATUS_WORDS:
                    errors.append(f"{label} row {key} uses status {token!r} outside the vocabulary")
    for token in sorted(M05_STATUS_WORDS):
        if token not in exit_text or token not in index_text:
            errors.append(f"status vocabulary word {token} is not documented in exit/index")
    return errors


def m05_g2_g3_coverage_errors(index_text: str) -> list[str]:
    rows = _m05_index_finding_statuses(index_text)
    errors: list[str] = []
    for prefix, expected in (("G2", M05_EXPECTED_G2), ("G3", M05_EXPECTED_G3)):
        found = {key for key in rows if key.startswith(prefix + "-")}
        for key in sorted(set(expected) - found):
            errors.append(f"index missing {key}")
        for key in sorted(found - set(expected)):
            errors.append(f"index has unexpected {key}")
    seen: set[str] = set()
    for header, table_rows in _markdown_tables(index_text):
        if not header or header[0] != "Finding" or "Status" not in header:
            continue
        for row in table_rows:
            if not row:
                continue
            match = re.match(r"^(G[23]-\d+)", row[0])
            if not match:
                continue
            key = match.group(1)
            if key in seen:
                errors.append(f"index has duplicate {key}")
            seen.add(key)
    return errors


def m05_exit_index_parity_errors(exit_text: str, index_text: str) -> list[str]:
    exit_rows = _m05_exit_statuses(exit_text)
    index_rows = _m05_index_criteria_statuses(index_text)
    errors: list[str] = []
    for key in M05_EXIT_KEYS:
        if key not in exit_rows or key not in index_rows:
            continue
        exit_primary = _m05_status_primary(exit_rows[key])
        index_primary = _m05_status_primary(index_rows[key])
        if exit_primary != index_primary:
            errors.append(
                f"row {key} status drift: exit={exit_primary!r} index={index_primary!r}"
            )
    return errors


def m05_ci_ledger_errors(reviews_dir: Path, ledger_path: Path) -> list[str]:
    errors: list[str] = []
    if not ledger_path.is_file():
        return [f"missing CI ledger {ledger_path}"]
    try:
        ledger = json.loads(ledger_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        return [f"invalid CI ledger {ledger_path}: {exc}"]
    if not isinstance(ledger, dict) or ledger.get("schema") != 1:
        errors.append("CI ledger must be an object with schema=1")
        return errors
    entries = ledger.get("runs")
    if not isinstance(entries, list) or not entries:
        return ["CI ledger must contain a non-empty runs list"]
    run_to_commit: dict[str, str] = {}
    run_to_conclusion: dict[str, str] = {}
    seen_commits: set[str] = set()
    for entry in entries:
        if not isinstance(entry, dict):
            errors.append("CI ledger entry must be an object")
            continue
        commit = entry.get("commit")
        run_id = entry.get("run_id")
        conclusion = entry.get("conclusion")
        if not isinstance(commit, str) or not re.fullmatch(r"[0-9a-f]{7,40}", commit):
            errors.append(f"CI ledger invalid commit {commit!r}")
            continue
        if not isinstance(run_id, str) or not re.fullmatch(r"\d{11}", run_id):
            errors.append(f"CI ledger invalid run_id {run_id!r}")
            continue
        if conclusion not in M05_CI_CONCLUSIONS:
            errors.append(f"CI ledger invalid conclusion {conclusion!r} for {commit}")
            continue
        if run_id in run_to_commit:
            errors.append(f"CI ledger duplicate run_id {run_id}")
        if commit in seen_commits:
            errors.append(f"CI ledger duplicate commit {commit}")
        seen_commits.add(commit)
        run_to_commit[run_id] = commit
        run_to_conclusion[run_id] = conclusion
    if errors:
        return errors

    pair_patterns = (
        re.compile(r"`([0-9a-f]{7,40})`\s+(?:CI\s+)?run\s+`?(\d{11})`?"),
        re.compile(r"run\s+`?(\d{11})`?\s+(?:on|for)\s+`?([0-9a-f]{7,40})`?"),
    )
    indicators = {
        "success": re.compile(r"13/13|all jobs successful|\bsuccess(?:ful)?\b|\bpass(?:ed|ing)?\b|通过", re.I),
        "failure": re.compile(r"12/13|\bfail(?:ed|ure|s)?\b|失败", re.I),
        "cancelled": re.compile(r"cancel(?:led|ed)?|取消", re.I),
        "pending": re.compile(r"pending|in[_ -]?progress|not judged|未判定|未评估", re.I),
        "in_progress": re.compile(r"pending|in[_ -]?progress|not judged|未判定|未评估", re.I),
        "not_judged": re.compile(r"pending|in[_ -]?progress|not judged|未判定|未评估", re.I),
    }
    for path in sorted(reviews_dir.glob("*.md")):
        text = path.read_text(encoding="utf-8")
        for match in re.finditer(r"(?<![0-9A-Za-z])(\d{11})(?![0-9A-Za-z])", text):
            run_id = match.group(1)
            if run_id not in run_to_commit:
                errors.append(f"{path.name}: CI run {run_id} is not in the ledger")
        for match in re.finditer(r"actions/runs/(\d+)", text):
            run_id = match.group(1)
            if run_id not in run_to_commit:
                errors.append(f"{path.name}: CI run URL {run_id} is not in the ledger")
        for pattern in pair_patterns:
            for match in pattern.finditer(text):
                first, second = match.groups()
                commit, run_id = (first, second) if len(second) == 11 else (second, first)
                expected = run_to_commit.get(run_id)
                if expected is not None and not (
                    commit.startswith(expected) or expected.startswith(commit)
                ):
                    errors.append(
                        f"{path.name}: run {run_id} is paired with {commit} but ledger says {expected}"
                    )
        for paragraph in re.split(r"\n\s*\n", text):
            if not any(indicator.search(paragraph) for indicator in indicators.values()):
                continue
            paragraph_runs = set(re.findall(r"(?<![0-9A-Za-z])(\d{11})(?![0-9A-Za-z])", paragraph))
            paragraph_runs.update(re.findall(r"actions/runs/(\d+)", paragraph))
            for run_id in paragraph_runs:
                conclusion = run_to_conclusion.get(run_id)
                if conclusion is None:
                    continue
                indicator = indicators.get(conclusion)
                if indicator is not None and not indicator.search(paragraph):
                    errors.append(
                        f"{path.name}: run {run_id} ledger conclusion {conclusion} lacks matching evidence wording"
                    )
    return errors


def check_m05_consistency() -> None:
    reviews_dir = ROOT / "docs" / "reviews"
    exit_path = reviews_dir / "m0.5-exit.md"
    index_path = reviews_dir / "m0.5-evidence-index.md"
    ledger_path = reviews_dir / "m0.5-ci-ledger.json"
    if not exit_path.is_file() or not index_path.is_file():
        R.check(False, "docs/reviews must contain m0.5-exit.md and m0.5-evidence-index.md")
        return
    exit_text = exit_path.read_text(encoding="utf-8")
    index_text = index_path.read_text(encoding="utf-8")
    checks = (
        ("M0.5 status vocabulary", m05_status_vocabulary_errors(exit_text, index_text)),
        ("M0.5 G2/G3 numbering completeness", m05_g2_g3_coverage_errors(index_text)),
        ("M0.5 exit/index status parity", m05_exit_index_parity_errors(exit_text, index_text)),
        ("M0.5 CI ledger and commit/run reconciliation", m05_ci_ledger_errors(reviews_dir, ledger_path)),
    )
    for label, errors in checks:
        R.check(not errors, label + (": " + "; ".join(errors[:8]) if errors else ""))


DOCKERFILE_SYNTAX_PIN = (
    "# syntax=docker/dockerfile:1@"
    "sha256:572cebbc2b15e6f84c077742952674889cb63cd5e9b80abdffcbe587b6f19183"
)


def dockerfile_copy_permission_errors(rel: str, text: str) -> list[str]:
    instructions: list[tuple[int, str]] = []
    buffer = ""
    start_line = 0
    for line_no, raw in enumerate(text.splitlines(), 1):
        line = raw.strip()
        if not buffer:
            if not line or line.startswith("#"):
                continue
            start_line = line_no
        if line.endswith("\\"):
            buffer += line[:-1].rstrip() + " "
            continue
        buffer += line
        instructions.append((start_line, buffer.strip()))
        buffer = ""
    if buffer.strip():
        instructions.append((start_line, buffer.strip()))

    stages: list[list[tuple[int, str, str]]] = []
    current: list[tuple[int, str, str]] = []
    for line_no, instruction in instructions:
        op = instruction.split(None, 1)[0].upper()
        if op == "FROM":
            if current:
                stages.append(current)
            current = []
        else:
            current.append((line_no, instruction, op))
    if current:
        stages.append(current)

    errors: list[str] = []
    for stage in stages:
        for index, (line_no, instruction, op) in enumerate(stage):
            if op != "COPY":
                continue
            tokens = instruction.split()
            if any(token.startswith("--chmod=") for token in tokens[1:]):
                continue
            if any(
                later_op == "RUN" and "chmod" in later_instruction.lower()
                for _, later_instruction, later_op in stage[index + 1 :]
            ):
                continue
            errors.append(
                f"{rel}:{line_no}: COPY must set --chmod or have a later RUN chmod in the same stage"
            )
    return errors


def check_dockerfile_syntax_pins() -> None:
    images = ROOT / "deploy" / "images"
    if not images.is_dir():
        return
    dockerfiles = sorted(p for p in images.rglob("Dockerfile*") if p.is_file())
    R.check(bool(dockerfiles), "deploy/images must contain production Dockerfiles")
    for path in dockerfiles:
        rel = path.relative_to(ROOT).as_posix()
        text = path.read_text(encoding="utf-8")
        lines = text.splitlines()
        first = lines[0].strip() if lines else ""
        R.check(
            first == DOCKERFILE_SYNTAX_PIN,
            f"{rel} line 1 must pin the Dockerfile frontend syntax by digest (found {first!r})",
        )
        permission_errors = dockerfile_copy_permission_errors(rel, text)
        R.check(
            not permission_errors,
            "; ".join(permission_errors[:4])
            if permission_errors
            else f"{rel} COPY instructions set deterministic permissions",
        )


def check_vector_freshness() -> None:
    script = ROOT / "tools" / "vectors" / "build_vectors.py"
    if not script.exists():
        return
    try:
        proc = subprocess.run(
            [sys.executable, str(script), "--check"],
            cwd=str(ROOT),
            capture_output=True,
            text=True,
            timeout=120,
        )
    except Exception as exc:  # noqa: BLE001
        R.check(False, f"vector freshness check could not run: {exc}")
        return
    R.check(proc.returncode == 0, f"vector freshness check failed: {(proc.stderr or proc.stdout).strip()[:400]}")


PRODUCT_PATHS = {"ADMIN", "HOST", "DESKTOP", "HARMONY", "ANDROID", "RECOVERY"}


def product_acceptance_errors(reviews: Path, *, require_rc: bool = False) -> list[str]:
    """Check the one human-reviewed table. A build or CI run cannot fill a path."""
    checklist = reviews / "release-readiness-v1.0.md"
    if not checklist.is_file():
        return [f"missing {checklist.name}"]
    text = checklist.read_text(encoding="utf-8")
    status = re.findall(r"^Product status: \*\*(\w+)\*\*$", text, re.M)
    if status not in (["DEVELOPMENT"], ["RC"]):
        return ["expected one product status: DEVELOPMENT or RC"]
    tables = [rows for header, rows in _markdown_tables(text) if header[:3] == ["Path", "State", "Evidence"]]
    if len(tables) != 1:
        return ["expected one product acceptance table"]
    rows = tables[0]
    if (
        any(len(row) != 4 or not row[3] for row in rows)
        or len(rows) != len(PRODUCT_PATHS)
        or {row[0] for row in rows} != PRODUCT_PATHS
    ):
        return ["expected one complete row per path: " + ", ".join(sorted(PRODUCT_PATHS))]
    errors = []
    pending = []
    for key, state, evidence, _ in rows:
        if state in {"OPEN", "BLOCKED"}:
            pending.append(key)
            continue
        match = re.fullmatch(r"\[([a-f0-9]{7,40})\]\(([A-Za-z0-9_-][A-Za-z0-9_.-]*\.md)\)", evidence)
        if state != "PASS" or not match:
            errors.append(f"{key}: expected OPEN, BLOCKED or PASS with [commit](report.md)")
            continue
        commit, name = match.groups()
        report = reviews / name
        if report == checklist or report.is_symlink() or not report.is_file():
            errors.append(f"{key}: missing or invalid evidence report {name}")
            continue
        body = report.read_text(encoding="utf-8")
        if not re.search(rf"\b{key}\b", body) or not re.search(rf"\b{commit}[a-f0-9]*\b", body):
            errors.append(f"{key}: {name} must identify the path and build {commit}")
    if pending and (require_rc or status == ["RC"]):
        errors.append("outstanding product paths: " + ", ".join(pending))
    if require_rc and status != ["RC"]:
        errors.append("product status is DEVELOPMENT")
    return errors


def main() -> int:
    parser = argparse.ArgumentParser(description="Check repository and product evidence consistency")
    parser.add_argument("--require-rc", action="store_true", help="also require reviewed product acceptance")
    args = parser.parse_args()
    files = git_candidate_files()
    source = "git candidates"
    if files is None:
        files = fallback_walk()
        source = "fallback walk (git unavailable)"
    check_candidate_hygiene(files)
    for rel in files:
        check_binary_and_size(rel, ROOT / rel)
    scan_files(files)
    check_yaml()
    check_required_files()
    check_reuse()
    check_gitignore()
    check_novnc_pin()
    check_m05_consistency()
    for error in product_acceptance_errors(ROOT / "docs" / "reviews", require_rc=args.require_rc):
        R.check(False, "product acceptance: " + error)
    check_dockerfile_syntax_pins()
    check_vector_freshness()
    if FAILURES:
        print(f"check_repo: {len(FAILURES)} failure(s) out of {CHECK_COUNT} checks ({FILES_SCANNED} text files scanned, {len(files)} files from {source})", file=sys.stderr)
        for item in FAILURES:
            print(f"FAIL: {item}", file=sys.stderr)
        return 1
    print(f"check_repo: OK ({CHECK_COUNT} checks, {FILES_SCANNED} text files scanned, {len(files)} files from {source})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
