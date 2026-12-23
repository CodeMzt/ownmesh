"""Negative and positive tests for the repository consistency checks."""

from __future__ import annotations

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import check_repo
import check_contracts


def _exit_doc(statuses: dict[str, str] | None = None) -> str:
    statuses = statuses or {}
    lines = [
        "# exit",
        "Status legend: CLOSED PARTIAL OPEN BLOCKED PASS.",
        "",
        "| # | Criterion (design 14 §2 M0.5) | Owner | Status | Detail |",
        "|---|---|---|---|---|",
    ]
    for key in check_repo.M05_EXIT_KEYS:
        lines.append(f"| {key} | criterion | WS | {statuses.get(key, 'PARTIAL')} | [detail](x.md) |")
    return "\n".join(lines) + "\n"


def _index_doc(
    statuses: dict[str, str] | None = None,
    missing_g2: str | None = None,
    missing_g3: str | None = None,
    extra_g2: str | None = None,
    g2_override: dict[str, str] | None = None,
) -> str:
    statuses = statuses or {}
    g2_override = g2_override or {}
    lines = [
        "# index",
        "CLOSED PARTIAL OPEN BLOCKED PASS",
        "",
        "## 3. M0.5 exit criteria 1–9",
        "",
        "| # | Authority clause (design 14 §2 M0.5) | Owner | Status | Reproducible command |",
        "|---|---|---|---|---|",
    ]
    for key in check_repo.M05_EXIT_KEYS:
        lines.append(f"| {key} | clause | WS | {statuses.get(key, 'PARTIAL')} | command |")
    lines += [
        "## 4. G2-01..G2-15 focused evidence matrix",
        "",
        "| Finding | Owner | Status | Reproducible command |",
        "|---|---|---|---|",
    ]
    for key in check_repo.M05_EXPECTED_G2:
        if key == missing_g2:
            continue
        lines.append(f"| {key} test | WS | {g2_override.get(key, 'CLOSED')} | command |")
    if extra_g2:
        lines.append(f"| {extra_g2} extra | WS | CLOSED | command |")
    lines += [
        "## 5. G3-01..G3-09 closure evidence matrix",
        "",
        "| Finding | Owner | Status | Reproducible command |",
        "|---|---|---|---|",
    ]
    for key in check_repo.M05_EXPECTED_G3:
        if key == missing_g3:
            continue
        lines.append(f"| {key} test | WS | CLOSED | command |")
    return "\n".join(lines) + "\n"


def _ci_fixture(tmp_path: Path, runs: list[dict], docs: dict[str, str]):
    reviews = tmp_path / "reviews"
    reviews.mkdir(parents=True)
    ledger = reviews / "m0.5-ci-ledger.json"
    ledger.write_text(json.dumps({"schema": 1, "runs": runs}), encoding="utf-8")
    for name, text in docs.items():
        (reviews / name).write_text(text, encoding="utf-8")
    return reviews, ledger


def test_m05_status_vocabulary_accepts_valid_and_rejects_unknown():
    assert check_repo.m05_status_vocabulary_errors(_exit_doc(), _index_doc()) == []

    exit_errors = check_repo.m05_status_vocabulary_errors(_exit_doc({"1a": "DONE"}), _index_doc())
    assert any("1a" in error and "DONE" in error for error in exit_errors)

    index_errors = check_repo.m05_status_vocabulary_errors(
        _exit_doc(), _index_doc(g2_override={"G2-01": "TODO"})
    )
    assert any("G2-01" in error and "TODO" in error for error in index_errors)

    empty_errors = check_repo.m05_status_vocabulary_errors(
        _exit_doc({"1a": ""}), _index_doc()
    )
    assert any("1a" in error and "empty" in error for error in empty_errors)


def test_m05_g2_g3_coverage_detects_missing_extra_and_duplicate_ids():
    assert check_repo.m05_g2_g3_coverage_errors(_index_doc()) == []
    missing = check_repo.m05_g2_g3_coverage_errors(_index_doc(missing_g2="G2-07"))
    assert "index missing G2-07" in missing
    missing_g3 = check_repo.m05_g2_g3_coverage_errors(_index_doc(missing_g3="G3-09"))
    assert "index missing G3-09" in missing_g3
    extra = check_repo.m05_g2_g3_coverage_errors(_index_doc(extra_g2="G2-16"))
    assert "index has unexpected G2-16" in extra
    duplicated = _index_doc().replace(
        "| G2-02 test |", "| G2-01 duplicate | WS | CLOSED | command |\n| G2-02 test |"
    )
    assert "index has duplicate G2-01" in check_repo.m05_g2_g3_coverage_errors(duplicated)


def test_m05_exit_index_parity_detects_status_drift():
    assert check_repo.m05_exit_index_parity_errors(
        _exit_doc({"1b": "OPEN"}), _index_doc({"1b": "OPEN"})
    ) == []
    drift = check_repo.m05_exit_index_parity_errors(
        _exit_doc({"1b": "OPEN"}), _index_doc({"1b": "CLOSED"})
    )
    assert any("row 1b" in error and "exit='OPEN'" in error and "index='CLOSED'" in error for error in drift)


def test_m05_ci_ledger_valid_unknown_pair_and_conclusion_checks(tmp_path):
    runs = [
        {"commit": "7574d3c", "run_id": "50108850756", "conclusion": "success"},
        {"commit": "84ff5ef", "run_id": "50100614277", "conclusion": "failure"},
        {"commit": "6092a8e", "run_id": "50111738052", "conclusion": "cancelled"},
    ]
    good_doc = (
        "`7574d3c` run `50108850756` completed **13/13 all jobs successful**. "
        "`84ff5ef` run `50100614277` is **12/13** (one failure). "
        "`6092a8e` run `50111738052` was cancelled and is not claimed.\n"
    )
    reviews, ledger = _ci_fixture(tmp_path / "good", runs, {"a.md": good_doc})
    assert check_repo.m05_ci_ledger_errors(reviews, ledger) == []

    unknown_reviews, unknown_ledger = _ci_fixture(
        tmp_path / "unknown", runs, {"a.md": "run `99999999999` passed **13/13**\n"}
    )
    unknown = check_repo.m05_ci_ledger_errors(unknown_reviews, unknown_ledger)
    assert any("99999999999" in error and "not in the ledger" in error for error in unknown)

    pair_reviews, pair_ledger = _ci_fixture(
        tmp_path / "pair",
        runs,
        {"a.md": "`84ff5ef` run `50108850756` completed **13/13**\n"},
    )
    pair = check_repo.m05_ci_ledger_errors(pair_reviews, pair_ledger)
    assert any("run 50108850756" in error and "ledger says 7574d3c" in error for error in pair)

    conclusion_reviews, conclusion_ledger = _ci_fixture(
        tmp_path / "conclusion",
        runs,
        {"a.md": "`84ff5ef` run `50100614277` completed **13/13 all jobs successful**\n"},
    )
    conclusion = check_repo.m05_ci_ledger_errors(conclusion_reviews, conclusion_ledger)
    assert any("run 50100614277" in error and "conclusion failure" in error for error in conclusion)

    duplicate_reviews, duplicate_ledger = _ci_fixture(
        tmp_path / "duplicate",
        runs + [{"commit": "1111111", "run_id": "50108850756", "conclusion": "success"}],
        {},
    )
    duplicate = check_repo.m05_ci_ledger_errors(duplicate_reviews, duplicate_ledger)
    assert any("duplicate run_id 50108850756" in error for error in duplicate)


def test_repository_m05_consistency_checks_pass():
    reviews = check_repo.ROOT / "docs" / "reviews"
    exit_text = (reviews / "m0.5-exit.md").read_text(encoding="utf-8")
    index_text = (reviews / "m0.5-evidence-index.md").read_text(encoding="utf-8")
    assert check_repo.m05_status_vocabulary_errors(exit_text, index_text) == []
    assert check_repo.m05_g2_g3_coverage_errors(index_text) == []
    assert check_repo.m05_exit_index_parity_errors(exit_text, index_text) == []
    assert check_repo.m05_ci_ledger_errors(reviews, reviews / "m0.5-ci-ledger.json") == []


def test_dockerfile_copy_permissions_require_chmod_or_later_chmod():
    valid = (
        "FROM base\n"
        "COPY --chown=0:0 --chmod=0644 a /a\n"
        "COPY --from=builder --chmod=0755 /bin/a /usr/bin/a\n"
        "COPY --chown=0:0 legacy.txt /legacy.txt\n"
        "RUN chmod 0644 /legacy.txt\n"
    )
    assert check_repo.dockerfile_copy_permission_errors("Dockerfile", valid) == []

    missing = "FROM base\nCOPY app /app\n"
    errors = check_repo.dockerfile_copy_permission_errors("Dockerfile", missing)
    assert any("Dockerfile:2" in error and "COPY must set --chmod" in error for error in errors)

    wrong_stage = (
        "FROM base AS build\n"
        "COPY app /app\n"
        "FROM scratch\n"
        "RUN chmod 0644 /app\n"
    )
    stage_errors = check_repo.dockerfile_copy_permission_errors("Dockerfile", wrong_stage)
    assert any("Dockerfile:2" in error for error in stage_errors)

    for path in sorted((check_repo.ROOT / "deploy" / "images").rglob("Dockerfile*")):
        rel = path.relative_to(check_repo.ROOT).as_posix()
        assert check_repo.dockerfile_copy_permission_errors(rel, path.read_text(encoding="utf-8")) == []


def test_extended_clipboard_encoding_cross_language_check():
    host = "const (\n\tEncExtendedClipboard = -1063131698 // 0xC0A1E5CE\n)\n"
    remote = "const EncodingExtendedClipboard int32 = -1063131698 // 0xC0A1E5CE\n"
    rust = "pub const PSEUDO_ENCODING_EXTENDED_CLIPBOARD: i32 = 0xc0a1e5ce_u32 as i32;\n"
    js = "export const OWNMESH_EXTENDED_CLIPBOARD = 0xc0a1e5ce | 0;\n"
    assert check_contracts.extended_clipboard_encoding_errors(-1063131698, host, remote, rust, js) == []

    bad_host = check_contracts.extended_clipboard_encoding_errors(
        -1063131698, host.replace("-1063131698", "-1062731778"), remote, rust, js
    )
    assert any("host-agent" in error and "-1062731778" in error for error in bad_host)
    bad_rust = check_contracts.extended_clipboard_encoding_errors(
        -1063131698, host, remote, rust.replace("0xc0a1e5ce", "0xc0a7fffe"), js
    )
    assert any("desktop Rust" in error and "-1062731778" in error for error in bad_rust)
    bad_contract = check_contracts.extended_clipboard_encoding_errors(
        -1062731778, host, remote, rust, js
    )
    assert any("contracts/protocol/limits.json" in error for error in bad_contract)
    missing = check_contracts.extended_clipboard_encoding_errors(
        -1063131698, "", remote, rust, js
    )
    assert any("host-agent" in error and "not found" in error for error in missing)


def test_product_acceptance_distinguishes_development_from_rc(tmp_path: Path) -> None:
    path = tmp_path / "release-readiness-v1.0.md"
    header = "Product status: **DEVELOPMENT**\n\n| Path | State | Evidence | Test |\n|---|---|---|---|\n"
    rows = "".join(f"| {key} | OPEN | - | step |\n" for key in sorted(check_repo.PRODUCT_PATHS))
    check = check_repo.product_acceptance_errors
    path.write_text(header + rows, encoding="utf-8")
    assert not check(tmp_path)
    assert check(tmp_path, require_rc=True)
    rc = header.replace("DEVELOPMENT", "RC")
    path.write_text(rc + rows.replace("OPEN", "BLOCKED"), encoding="utf-8")
    assert check(tmp_path)
    path.write_text(header + rows.replace("HOST", "ADMIN"), encoding="utf-8")
    assert check(tmp_path)
    path.write_text(header + rows.replace("OPEN", "PASS"), encoding="utf-8")
    assert check(tmp_path)

    path.write_text(rc + rows.replace("OPEN | -", "PASS | [abcdef1](run.md)"), encoding="utf-8")
    assert check(tmp_path)
    report = tmp_path / "run.md"
    body = "abcdef1 " + " ".join(sorted(check_repo.PRODUCT_PATHS))
    report.write_text(body.replace("ANDROID", "HARMONY"), encoding="utf-8")
    assert check(tmp_path)
    report.write_text(body.replace("abcdef1", "1234567"), encoding="utf-8")
    assert check(tmp_path)
    report.write_text(body, encoding="utf-8")
    assert not check(tmp_path, require_rc=True)
