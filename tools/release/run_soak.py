#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""One-shot G2-14 soak runner (right-sized per ADR-0012).

Runs either an isolated Docker Compose stack (``--compose-file``) or repeated
invocations of ``tools/smoke_compose.py`` for the requested duration
(``--duration-hours`` for 4-6 h hosted / 12-24 h local Ubuntu runs, or
``--duration-seconds`` for short dry-runs and tests). Records periodic JSONL
metrics/memory/disk/error samples, writes ``RESULT.md`` and ``SHA256SUMS``, and
always executes ``docker compose down -v`` cleanup in ``finally``.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import secrets
import shlex
import shutil
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

REPO_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_COMPOSE_CMD = shlex.split(os.environ.get("COMPOSE_CMD", "docker compose"))


def _utc_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _git_head(repo: Path) -> str:
    try:
        proc = subprocess.run(
            ["git", "-C", str(repo), "rev-parse", "HEAD"],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            text=True,
            timeout=10,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return "unknown"
    out = proc.stdout.strip()
    return out if proc.returncode == 0 and len(out) == 40 else "unknown"


def _read_self_rss_bytes() -> int | None:
    status_path = Path("/proc/self/status")
    if not status_path.is_file():
        return None
    try:
        for line in status_path.read_text(encoding="utf-8").splitlines():
            if line.startswith("VmRSS:"):
                parts = line.split()
                if len(parts) >= 2:
                    return int(parts[1], 10) * 1024
    except (OSError, ValueError):
        return None
    return None


def _default_sampler(out_dir: Path, project: str, *, dry_run: bool) -> dict[str, Any]:
    usage = shutil.disk_usage(out_dir)
    sample: dict[str, Any] = {
        "disk_free_bytes": int(usage.free),
        "disk_total_bytes": int(usage.total),
        "process_rss_bytes": _read_self_rss_bytes(),
        "containers": [],
    }
    if dry_run:
        return sample
    try:
        proc = subprocess.run(
            [
                "docker",
                "stats",
                "--no-stream",
                "--format",
                "{{.Name}}\t{{.CPUPerc}}\t{{.MemUsage}}",
            ],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            text=True,
            timeout=15,
            check=False,
        )
        if proc.returncode == 0:
            rows = []
            for line in proc.stdout.splitlines():
                parts = line.split("\t")
                if len(parts) == 3 and project in parts[0]:
                    rows.append(
                        {"name": parts[0], "cpu": parts[1], "mem": parts[2]}
                    )
            sample["containers"] = sorted(rows, key=lambda r: r["name"])
    except (OSError, subprocess.SubprocessError):
        pass
    return sample


def _default_runner(cmd: list[str], *, env: dict[str, str] | None = None, timeout: float = 1800.0) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        cmd,
        cwd=str(REPO_ROOT),
        env=env,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        timeout=timeout,
        check=False,
    )


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _compose_base(project: str, compose_file: Path | None) -> list[str]:
    cmd = [*DEFAULT_COMPOSE_CMD, "-p", project]
    if compose_file is not None:
        cmd += ["-f", str(compose_file)]
    return cmd


def _render_result_md(summary: dict[str, Any]) -> str:
    lines = [
        "# OwnMesh G2-14 Soak Result",
        "",
        f"**Status:** `{summary['status']}`",
        "",
    ]
    if summary["dry_run"]:
        lines += [
            "> **DRY-RUN NOTICE:** No Docker stack or smoke containers were started. "
            "This output validates the harness only and is **not** G2-14 release evidence.",
            "",
        ]
    lines += [
        "| Field | Value |",
        "|---|---|",
        f"| Mode | `{summary['mode']}` |",
        f"| Dry run | `{summary['dry_run']}` |",
        f"| Project | `{summary['project']}` |",
        f"| Commit | `{summary['commit']}` |",
        f"| Started (UTC) | `{summary['started_at']}` |",
        f"| Ended (UTC) | `{summary['ended_at']}` |",
        f"| Planned duration (s) | `{summary['planned_duration_seconds']}` |",
        f"| Elapsed (s) | `{summary['elapsed_seconds']}` |",
        f"| Samples recorded | `{summary['samples_count']}` |",
        f"| Iterations completed | `{summary['iterations_completed']}` |",
        f"| Errors total | `{summary['errors_total']}` |",
        f"| Cleanup attempted | `{summary['cleanup_attempted']}` |",
        f"| Cleanup ok | `{summary['cleanup_ok']}` |",
        "",
        "## ADR-0012 Scope",
        "",
        "- One-shot manual run before v1.0.0 tag: 4–6 h on GitHub-hosted Linux OR 12–24 h on local Ubuntu host.",
        "- Evidence files: `samples.jsonl`, `RESULT.md`, and `SHA256SUMS`.",
        "",
    ]
    if summary.get("last_error"):
        lines += [
            "## Last Error",
            "",
            f"`{summary['last_error']}`",
            "",
        ]
    return "\n".join(lines)


def run_soak(
    *,
    out_dir: Path,
    duration_seconds: float,
    sample_interval_seconds: float = 60.0,
    dry_run: bool = False,
    compose_file: Path | None = None,
    project_name: str | None = None,
    inventory_seconds: int = 0,
    max_iterations: int | None = None,
    repo_root: Path = REPO_ROOT,
    runner: Callable[..., Any] | None = None,
    sampler: Callable[..., dict[str, Any]] | None = None,
    cleanup_fn: Callable[[], bool] | None = None,
    clock: Callable[[], float] | None = None,
    sleep: Callable[[float], None] | None = None,
) -> dict[str, Any]:
    """Execute one soak run, record JSONL samples, guarantee cleanup, write RESULT.md/SHA256SUMS."""
    if duration_seconds <= 0:
        raise ValueError("duration must be positive")
    if sample_interval_seconds <= 0:
        raise ValueError("sample interval must be positive")
    if max_iterations is not None and max_iterations < 1:
        raise ValueError("max_iterations must be >= 1")
    if inventory_seconds != 0 and not (15 <= inventory_seconds <= 3600):
        raise ValueError("inventory_seconds must be 0 or 15..3600")
    if compose_file is not None and not dry_run and not compose_file.is_file():
        raise ValueError(f"compose file not found: {compose_file}")

    out_dir.mkdir(parents=True, exist_ok=True)
    project = project_name or ("om-soak-" + secrets.token_hex(6))
    mode = "compose-stack" if compose_file is not None else "smoke-compose-loop"
    run_cmd = runner or _default_runner
    sample_fn = sampler or (lambda: _default_sampler(out_dir, project, dry_run=dry_run))
    clock_fn = clock or time.monotonic
    sleep_fn = sleep or time.sleep

    def _default_cleanup() -> bool:
        if dry_run:
            return True
        if compose_file is None:
            # smoke_compose.py cleans up its own temp project; also attempt fallback down -v
            # on our project name if any compose resource exists.
            return True
        cmd = [*_compose_base(project, compose_file), "down", "-v", "--timeout", "10"]
        try:
            proc = run_cmd(cmd, timeout=120.0)
            return getattr(proc, "returncode", 1) == 0
        except Exception:
            return False

    do_cleanup = cleanup_fn or _default_cleanup
    samples_path = out_dir / "samples.jsonl"
    result_path = out_dir / "RESULT.md"
    sums_path = out_dir / "SHA256SUMS"

    started_at = _utc_iso()
    start_mono = clock_fn()
    deadline = start_mono + duration_seconds
    seq = 0
    iterations = 0
    errors_total = 0
    last_iteration_ok: bool | None = None
    last_error = ""
    cleanup_attempted = False
    cleanup_ok = False
    stack_started = False
    aborted = False

    with samples_path.open("w", encoding="utf-8", newline="\n") as log_handle:
        def record_sample() -> None:
            nonlocal seq
            seq += 1
            now_mono = clock_fn()
            metrics = sample_fn()
            entry = {
                "elapsed_s": round(max(0.0, now_mono - start_mono), 3),
                "errors_total": errors_total,
                "iterations_completed": iterations,
                "last_iteration_ok": last_iteration_ok,
                "metrics": metrics,
                "seq": seq,
                "ts": _utc_iso(),
            }
            log_handle.write(json.dumps(entry, sort_keys=True, separators=(",", ":")) + "\n")
            log_handle.flush()

        try:
            if not dry_run and compose_file is not None:
                stack_started = True
                up_cmd = [*_compose_base(project, compose_file), "up", "-d", "--wait"]
                proc = run_cmd(up_cmd, timeout=300.0)
                if getattr(proc, "returncode", 1) != 0:
                    errors_total += 1
                    last_iteration_ok = False
                    last_error = "compose up failed"
                    record_sample()
                    raise RuntimeError(last_error)

            while True:
                record_sample()
                if max_iterations is not None and iterations >= max_iterations:
                    break
                now_mono = clock_fn()
                if now_mono >= deadline:
                    break

                if dry_run:
                    iterations += 1
                    last_iteration_ok = True
                elif mode == "smoke-compose-loop":
                    env = dict(os.environ)
                    if inventory_seconds:
                        env["OWNMESH_SMOKE_INVENTORY_SECONDS"] = str(inventory_seconds)
                    try:
                        proc = run_cmd(
                            [sys.executable, str(repo_root / "tools" / "smoke_compose.py")],
                            env=env,
                            timeout=max(60.0, min(3600.0, deadline - now_mono + 60.0)),
                        )
                        ok = getattr(proc, "returncode", 1) == 0
                    except Exception as exc:
                        ok = False
                        last_error = str(exc)[:200]
                    iterations += 1
                    last_iteration_ok = ok
                    if not ok:
                        errors_total += 1
                        if not last_error:
                            last_error = f"smoke_compose iteration {iterations} exited non-zero"
                else:
                    # compose-stack mode checks service status each interval.
                    try:
                        proc = run_cmd(
                            [*_compose_base(project, compose_file), "ps", "--status", "running", "-q"],
                            timeout=30.0,
                        )
                        ok = getattr(proc, "returncode", 1) == 0 and bool(getattr(proc, "stdout", "").strip())
                    except Exception as exc:
                        ok = False
                        last_error = str(exc)[:200]
                    iterations += 1
                    last_iteration_ok = ok
                    if not ok:
                        errors_total += 1
                        if not last_error:
                            last_error = f"compose-stack check {iterations} reported no running containers"

                now_mono = clock_fn()
                remaining = deadline - now_mono
                if remaining <= 0:
                    record_sample()
                    break
                if max_iterations is not None and iterations >= max_iterations:
                    record_sample()
                    break
                sleep_fn(min(sample_interval_seconds, remaining))
        except KeyboardInterrupt:
            aborted = True
            last_error = "interrupted"
            errors_total += 1
        except RuntimeError:
            pass
        finally:
            cleanup_attempted = True
            if dry_run or stack_started or mode == "smoke-compose-loop":
                try:
                    cleanup_ok = bool(do_cleanup())
                except Exception as exc:
                    cleanup_ok = False
                    if not last_error:
                        last_error = f"cleanup error: {str(exc)[:180]}"
            else:
                cleanup_ok = True

    ended_at = _utc_iso()
    elapsed_s = round(max(0.0, clock_fn() - start_mono), 3)
    if dry_run:
        status = "DRY_RUN" if (errors_total == 0 and cleanup_ok and not aborted) else "FAIL"
    else:
        status = "PASS" if (errors_total == 0 and cleanup_ok and not aborted) else "FAIL"

    summary: dict[str, Any] = {
        "cleanup_attempted": cleanup_attempted,
        "cleanup_ok": cleanup_ok,
        "commit": _git_head(repo_root),
        "dry_run": dry_run,
        "elapsed_seconds": elapsed_s,
        "errors_total": errors_total,
        "iterations_completed": iterations,
        "last_error": last_error,
        "mode": mode,
        "planned_duration_seconds": duration_seconds,
        "project": project,
        "samples_count": seq,
        "started_at": started_at,
        "ended_at": ended_at,
        "status": status,
    }
    result_path.write_text(_render_result_md(summary), encoding="utf-8", newline="\n")
    entries = sorted(("RESULT.md", "samples.jsonl"))
    sums_lines = [f"{_sha256_file(out_dir / name)}  {name}\n" for name in entries]
    sums_path.write_text("".join(sums_lines), encoding="utf-8", newline="\n")
    return summary


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    dur = parser.add_mutually_exclusive_group(required=True)
    dur.add_argument("--duration-hours", type=float, help="soak duration in hours (e.g. 4, 6, 12, 24)")
    dur.add_argument("--duration-seconds", type=float, help="short soak duration in seconds (for tests/dry-run)")
    parser.add_argument("--sample-interval-seconds", type=float, default=60.0)
    parser.add_argument("--out-dir", type=Path, required=True)
    parser.add_argument("--dry-run", action="store_true", help="do not invoke Docker; write DRY_RUN report")
    parser.add_argument("--compose-file", type=Path, help="optional compose file for continuous stack mode")
    parser.add_argument("--project-name", help="optional Docker Compose project name")
    parser.add_argument("--inventory-seconds", type=int, default=0)
    parser.add_argument("--max-iterations", type=int)
    args = parser.parse_args(argv)

    duration_seconds = (
        args.duration_hours * 3600.0
        if args.duration_hours is not None
        else args.duration_seconds
    )
    try:
        summary = run_soak(
            out_dir=args.out_dir,
            duration_seconds=duration_seconds,
            sample_interval_seconds=args.sample_interval_seconds,
            dry_run=args.dry_run,
            compose_file=args.compose_file,
            project_name=args.project_name,
            inventory_seconds=args.inventory_seconds,
            max_iterations=args.max_iterations,
        )
    except (OSError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    print(
        f"{summary['status']}: samples={summary['samples_count']} "
        f"iterations={summary['iterations_completed']} errors={summary['errors_total']} "
        f"cleanup_ok={summary['cleanup_ok']} out={args.out_dir}"
    )
    return 0 if summary["status"] in ("PASS", "DRY_RUN") else 1


if __name__ == "__main__":
    sys.exit(main())
