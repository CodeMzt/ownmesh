"""Two-client signed-inventory acceptance orchestrator for the isolated smoke.

The orchestrator starts two long-lived, read-only HTTP actors inside the
existing client network namespaces and exchanges only the fixed JSON-lines
protocol.  It never prints actor output, credentials, addresses, etags, or raw
responses; only bounded numeric counts are summarized on success.
"""

# Ruff broad-catch warnings are intentional: every worker failure is converted
# to a fixed privacy-safe error and cleanup runs in a best-effort finally.
# ruff: noqa: BLE001, S110

from __future__ import annotations

import json
import os
import queue
import re
import secrets
import shutil
import stat
import subprocess
import threading
import time
from pathlib import Path
from typing import Any

POLL_INTERVAL_S = 15.0
REQUEST_TIMEOUT_S = 45.0
CLEANUP_TIMEOUT_S = 10.0
MAX_REQUEST_LINE = 4096
MAX_WORKER_LINE = 4096
MAX_STABLE_POLL_GAP_S = 30.0
INVENTORY_LABEL_KEY = "ownmesh.inventory-run"
SAFE_ERROR_CODES = frozenset(
    {
        "bad_protocol",
        "unsafe_environment",
        "auth_failed",
        "init_failed",
        "http_error",
        "http_redirect",
        "http_4xx",
        "http_5xx",
        "session_changed",
        "step_up_failed",
        "trust_error",
        "etag_mismatch",
        "inventory_mismatch",
        "inventory_expired",
        "setup_failed",
        "grant_failed",
        "revoke_failed",
        "action_failed",
        "internal_error",
    }
)
_PROTOCOL_ERROR = object()
_ROLES = ("a", "b")
_OPS = frozenset({"init", "setup", "poll", "grant", "revoke", "finish"})
_PHASES = frozenset({"stable", "grant", "revoke"})
_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")


class InventorySmokeError(RuntimeError):
    """Fixed, privacy-safe failure for the inventory smoke."""


def parse_inventory_seconds(raw: str | None) -> int:
    """Parse the opt-in duration: unset/0 or an integer in 15..3600."""
    if raw is None:
        return 0
    if not isinstance(raw, str) or not raw or any(ch not in "0123456789" for ch in raw):
        raise ValueError("OWNMESH_SMOKE_INVENTORY_SECONDS must be 0 or 15..3600")
    value = int(raw, 10)
    if value != 0 and not 15 <= value <= 3600:
        raise ValueError("OWNMESH_SMOKE_INVENTORY_SECONDS must be 0 or 15..3600")
    return value


def copy_actor_script(source: Path, work: Path) -> Path:
    """Copy the public actor script into the disposable work tree at 0644."""
    src = Path(source)
    if not src.is_file():
        raise InventorySmokeError("inventory actor unavailable")
    destination = Path(work) / "smoke_inventory_actor.py"
    try:
        if src.resolve() == destination.resolve():
            raise InventorySmokeError("inventory actor location invalid")
        shutil.copyfile(src, destination)
        os.chmod(destination, 0o644)
    except InventorySmokeError:
        raise
    except OSError:
        raise InventorySmokeError("inventory actor copy failed") from None
    if os.name != "nt":
        try:
            mode = stat.S_IMODE(destination.stat().st_mode)
        except OSError:
            raise InventorySmokeError("inventory actor copy failed") from None
        if mode != 0o644:
            raise InventorySmokeError("inventory actor permissions invalid")
    return destination


def new_run_label() -> str:
    """Random non-sensitive value identifying only this run's probe containers."""
    return secrets.token_hex(16)


def build_worker_command(
    *,
    client_name: str,
    control_image: str,
    actor_script: Path,
    admin_hosts: Path,
    ca_cert: Path,
    label_value: str,
    label_key: str = INVENTORY_LABEL_KEY,
) -> list[str]:
    """Build the exact hardened container command for one inventory actor."""
    _require(isinstance(label_key, str) and bool(label_key), "inventory label invalid")
    _require(isinstance(label_value, str) and bool(label_value), "inventory label invalid")
    return [
        "docker",
        "run",
        "--rm",
        "-i",
        "--pull=never",
        "--label",
        f"{label_key}={label_value}",
        f"--network=container:{client_name}",
        "--user=10001:10001",
        "--cap-drop=ALL",
        "--read-only",
        "--security-opt=no-new-privileges",
        "-v",
        f"{actor_script}:/smoke_inventory_actor.py:ro",
        "-v",
        f"{admin_hosts}:/etc/hosts:ro",
        "-v",
        f"{ca_cert}:/ca.crt:ro",
        "--entrypoint",
        "python",
        control_image,
        "-Bu",
        "/smoke_inventory_actor.py",
    ]


class ActorWorker:
    """One JSON-lines subprocess with bounded writes/reads and cleanup."""

    def __init__(
        self,
        *,
        role: str,
        command: list[str],
        popen_factory: Any = None,
        request_timeout: float = REQUEST_TIMEOUT_S,
    ) -> None:
        self.role = role
        self.command = command
        self._popen_factory = popen_factory
        self.request_timeout = request_timeout
        self._proc: Any = None
        self._queue: queue.Queue[Any] = queue.Queue()
        self._reader: threading.Thread | None = None

    def start(self) -> None:
        factory = self._popen_factory or subprocess.Popen
        try:
            self._proc = factory(
                self.command,
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
            )
        except Exception:
            raise InventorySmokeError("inventory worker start failed") from None
        if self._proc is None or self._proc.stdin is None or self._proc.stdout is None:
            self.abort()
            raise InventorySmokeError("inventory worker start failed")
        try:
            self._reader = threading.Thread(
                target=self._read_stdout,
                args=(self._proc.stdout,),
                name=f"inventory-{self.role}",
                daemon=True,
            )
            self._reader.start()
        except Exception:
            self.abort()
            raise InventorySmokeError("inventory worker start failed") from None

    def _read_stdout(self, stream: Any) -> None:
        try:
            while True:
                try:
                    line = stream.readline(MAX_WORKER_LINE + 1)
                except Exception:
                    self._queue.put(_PROTOCOL_ERROR)
                    return
                if not line:
                    self._queue.put(None)
                    return
                if len(line) > MAX_WORKER_LINE or not line.endswith(b"\n"):
                    self._queue.put(_PROTOCOL_ERROR)
                    return
                self._queue.put(line)
        except Exception:
            self._queue.put(None)

    def request(self, message: dict[str, Any], timeout: float | None = None) -> dict[str, Any]:
        if self._proc is None or self._proc.stdin is None:
            raise InventorySmokeError("inventory worker unavailable")
        limit = self.request_timeout if timeout is None else timeout
        try:
            line = json.dumps(message, separators=(",", ":"), ensure_ascii=True).encode("ascii") + b"\n"
        except Exception:
            raise InventorySmokeError("inventory request failed") from None
        if len(line) > MAX_REQUEST_LINE:
            raise InventorySmokeError("inventory request too large")
        try:
            self._proc.stdin.write(line)
            self._proc.stdin.flush()
        except Exception:
            raise InventorySmokeError("inventory worker write failed") from None
        try:
            response = self._queue.get(timeout=limit)
        except queue.Empty:
            raise InventorySmokeError("inventory worker timeout") from None
        if response is None:
            raise InventorySmokeError("inventory worker exited") from None
        if response is _PROTOCOL_ERROR:
            raise InventorySmokeError("inventory worker protocol error") from None
        try:
            value = json.loads(response.decode("utf-8"))
        except Exception:
            raise InventorySmokeError("inventory worker protocol error") from None
        if not isinstance(value, dict):
            raise InventorySmokeError("inventory worker protocol error")
        return value

    def close_after_finish(self, timeout: float | None = None) -> None:
        proc = self._proc
        if proc is None:
            raise InventorySmokeError("inventory worker unavailable")
        limit = self.request_timeout if timeout is None else timeout
        try:
            if proc.stdin is not None:
                proc.stdin.close()
        except Exception:
            pass
        try:
            code = proc.wait(timeout=limit)
        except subprocess.TimeoutExpired:
            self.abort()
            raise InventorySmokeError("inventory worker exit timeout") from None
        except Exception:
            self.abort()
            raise InventorySmokeError("inventory worker exit failed") from None
        if self._reader is not None:
            self._reader.join(timeout=2.0)
        try:
            if proc.stdout is not None:
                proc.stdout.close()
        except Exception:
            pass
        if code != 0:
            raise InventorySmokeError("inventory worker exited with error")

    def abort(self) -> None:
        proc = self._proc
        self._proc = None
        if proc is not None:
            try:
                if proc.stdin is not None:
                    proc.stdin.close()
            except Exception:
                pass
            try:
                if proc.poll() is None:
                    proc.kill()
            except Exception:
                try:
                    proc.kill()
                except Exception:
                    pass
            try:
                proc.wait(timeout=2.0)
            except Exception:
                try:
                    proc.kill()
                    proc.wait(timeout=1.0)
                except Exception:
                    pass
            try:
                if proc.stdout is not None:
                    proc.stdout.close()
            except Exception:
                pass
        reader = self._reader
        if reader is not None and reader is not threading.current_thread():
            reader.join(timeout=1.0)


def _cleanup_query(label_key: str, label_value: str) -> list[str]:
    try:
        result = subprocess.run(
            [
                "docker",
                "ps",
                "-aq",
                "--no-trunc",
                "--filter",
                f"label={label_key}={label_value}",
            ],
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            timeout=CLEANUP_TIMEOUT_S,
            check=False,
        )
    except Exception:
        raise InventorySmokeError("inventory cleanup failed") from None
    if result.returncode != 0 or result.stdout is None:
        raise InventorySmokeError("inventory cleanup failed")
    try:
        text = result.stdout.decode("ascii")
    except (AttributeError, UnicodeError):
        raise InventorySmokeError("inventory cleanup failed") from None
    container_ids: list[str] = []
    for line in text.splitlines():
        if not _HEX64_RE.fullmatch(line):
            raise InventorySmokeError("inventory cleanup failed")
        if line not in container_ids:
            container_ids.append(line)
    return container_ids


def _default_cleanup(label_key: str, label_value: str) -> None:
    """Remove only containers carrying this run's unique label, then verify."""
    _require(isinstance(label_key, str) and bool(label_key), "inventory cleanup failed")
    _require(isinstance(label_value, str) and bool(label_value), "inventory cleanup failed")
    container_ids = _cleanup_query(label_key, label_value)
    for container_id in container_ids:
        try:
            result = subprocess.run(
                ["docker", "rm", "-f", container_id],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=CLEANUP_TIMEOUT_S,
                check=False,
            )
        except Exception:
            raise InventorySmokeError("inventory cleanup failed") from None
        if result.returncode != 0:
            raise InventorySmokeError("inventory cleanup failed")
    if _cleanup_query(label_key, label_value):
        raise InventorySmokeError("inventory cleanup residual")


def _require(condition: bool, code: str) -> None:
    if not condition:
        raise InventorySmokeError(code)


def _expect_ok(worker: ActorWorker, message: dict[str, Any]) -> None:
    response = worker.request(message)
    op = message.get("op") if message.get("op") in _OPS else "unknown"
    role = worker.role if worker.role in _ROLES else "unknown"
    if response.get("ok") is False:
        raise _actor_failure(role, op, None, response)
    _require(response == {"ok": True}, f"inventory worker protocol error: role={role} op={op}")


def _expect_poll(worker: ActorWorker, phase: str) -> tuple[int, int, int]:
    role = worker.role if worker.role in _ROLES else "unknown"
    safe_phase = phase if phase in _PHASES else "unknown"
    response = worker.request({"op": "poll", "phase": phase})
    if response.get("ok") is False:
        raise _actor_failure(role, "poll", safe_phase, response)
    _require(
        set(response) == {"ok", "status", "revision", "sequence"},
        f"inventory worker protocol error: role={role} op=poll phase={safe_phase}",
    )
    _require(
        response.get("ok") is True,
        f"inventory worker protocol error: role={role} op=poll phase={safe_phase}",
    )
    status = response.get("status")
    revision = response.get("revision")
    sequence = response.get("sequence")
    context = f"role={role} op=poll phase={safe_phase}"
    _require(type(status) is int and status in (200, 304), f"inventory worker protocol error: {context}")
    _require(type(revision) is int and revision >= 0, f"inventory worker protocol error: {context}")
    _require(type(sequence) is int and sequence >= 0, f"inventory worker protocol error: {context}")
    return status, revision, sequence


def _actor_failure(role: str, op: str, phase: str | None, response: dict[str, Any]) -> InventorySmokeError:
    safe_role = role if role in _ROLES else "unknown"
    safe_op = op if op in _OPS else "unknown"
    parts = ["inventory actor failed:", f"role={safe_role}", f"op={safe_op}"]
    if phase is not None:
        parts.append(f"phase={phase if phase in _PHASES else 'unknown'}")
    if set(response) != {"ok", "error"} or not isinstance(response.get("error"), str):
        return InventorySmokeError("inventory worker protocol error: " + " ".join(parts[1:]))
    code = response["error"]
    if code not in SAFE_ERROR_CODES:
        code = "internal_error"
    parts.append(f"code={code}")
    return InventorySmokeError(" ".join(parts))


def _validate_clients(clients: Any) -> dict[str, dict[str, str]]:
    _require(isinstance(clients, (list, tuple)) and len(clients) == 2, "inventory clients invalid")
    by_role: dict[str, dict[str, str]] = {}
    for entry in clients:
        _require(
            isinstance(entry, dict) and set(entry) == {"role", "name", "device"},
            "inventory clients invalid",
        )
        role = entry.get("role")
        name = entry.get("name")
        device = entry.get("device")
        _require(role in _ROLES and role not in by_role, "inventory clients invalid")
        _require(isinstance(name, str) and bool(name), "inventory clients invalid")
        _require(isinstance(device, str) and bool(device), "inventory clients invalid")
        by_role[role] = entry
    _require(set(by_role) == set(_ROLES), "inventory clients invalid")
    _require(by_role["a"]["name"] != by_role["b"]["name"], "inventory clients invalid")
    _require(by_role["a"]["device"] != by_role["b"]["device"], "inventory clients invalid")
    return by_role


def run_inventory(
    *,
    project: str,
    work: Path,
    admin_password: str,
    control_image: str,
    clients: list[dict[str, str]],
    target_device: str,
    seconds: int,
    actor_source: Path | None = None,
    popen_factory: Any = None,
    cleanup_containers: Any = None,
    clock: Any = None,
    sleep: Any = None,
    poll_interval: float | None = None,
    request_timeout: float | None = None,
    max_poll_gap: float | None = None,
) -> dict[str, Any]:
    """Run init/setup/stable/grant/revoke/finish against two real TUN clients.

    ``cleanup_containers(label_key, label_value)`` may be injected by
    Docker-free tests; the default removes only IDs carrying the run label,
    then verifies that none remain.
    """
    _require(type(seconds) is int and 15 <= seconds <= 3600, "inventory duration invalid")
    _require(isinstance(project, str) and bool(project), "inventory project invalid")
    _require(isinstance(admin_password, str) and bool(admin_password), "inventory admin invalid")
    _require(isinstance(control_image, str) and bool(control_image), "inventory image invalid")
    _require(isinstance(target_device, str) and bool(target_device), "inventory target invalid")
    by_role = _validate_clients(clients)
    work_path = Path(work)
    interval = POLL_INTERVAL_S if poll_interval is None else float(poll_interval)
    timeout = REQUEST_TIMEOUT_S if request_timeout is None else float(request_timeout)
    gap_limit = MAX_STABLE_POLL_GAP_S if max_poll_gap is None else float(max_poll_gap)
    _require(interval > 0 and timeout > 0 and gap_limit > 0, "inventory timing invalid")
    clock_fn = time.monotonic if clock is None else clock
    sleep_fn = time.sleep if sleep is None else sleep
    cleanup_fn = _default_cleanup if cleanup_containers is None else cleanup_containers
    actor_path = Path(__file__).with_name("smoke_inventory_actor.py") if actor_source is None else Path(actor_source)
    run_label = new_run_label()
    actor_copy: Path | None = None
    workers: dict[str, ActorWorker] = {}
    launch_attempted = False
    stats: dict[str, dict[str, dict[str, int]]] = {
        role: {
            "stable": {"polls": 0, "conditional": 0, "status_304": 0, "issuances": 0},
            "grant": {"polls": 0, "status_200": 0, "status_304": 0},
            "revoke": {"polls": 0, "status_200": 0, "status_304": 0},
        }
        for role in _ROLES
    }
    last_revision: dict[str, int] = {}
    last_sequence: dict[str, int] = {}
    stable_base_revision: dict[str, int] = {}
    stable_last_poll_at: dict[str, float] = {}
    stable_max_gap: dict[str, float] = {role: 0.0 for role in _ROLES}
    stable_start = 0.0
    elapsed = 0.0

    try:
        actor_copy = copy_actor_script(actor_path, work_path)
        admin_hosts = work_path / "admin.hosts"
        ca_cert = work_path / "ca.crt"
        if not admin_hosts.is_file() or not ca_cert.is_file():
            raise InventorySmokeError("inventory TLS fixtures unavailable")

        for role in _ROLES:
            entry = by_role[role]
            command = build_worker_command(
                client_name=entry["name"],
                control_image=control_image,
                actor_script=actor_copy,
                admin_hosts=admin_hosts,
                ca_cert=ca_cert,
                label_value=run_label,
            )
            worker = ActorWorker(
                role=role,
                command=command,
                popen_factory=popen_factory,
                request_timeout=timeout,
            )
            workers[role] = worker
            launch_attempted = True
            worker.start()

        # Initialize both sessions and reauth bundles before setup mutates a device.
        for role in _ROLES:
            entry = by_role[role]
            _expect_ok(
                workers[role],
                {
                    "op": "init",
                    "role": role,
                    "admin": admin_password,
                    "device": entry["device"],
                    "target": target_device,
                },
            )
        _expect_ok(workers["b"], {"op": "setup"})

        progress_next = 60.0

        def stable_totals() -> tuple[int, int, int, float]:
            polls = sum(stats[role]["stable"]["polls"] for role in _ROLES)
            count_304 = sum(stats[role]["stable"]["status_304"] for role in _ROLES)
            issuances = sum(stats[role]["stable"]["issuances"] for role in _ROLES)
            return polls, count_304, issuances, max(stable_max_gap.values())

        def emit_progress(now: float) -> None:
            nonlocal progress_next
            elapsed_now = now - stable_start
            while elapsed_now >= progress_next:
                polls, count_304, issuances, max_gap = stable_totals()
                print(
                    f"Inventory elapsed={int(elapsed_now)} polls={polls} 304={count_304}"
                    f" issuances={issuances} max_gap={max_gap:.1f}",
                    flush=True,
                )
                progress_next += 60.0

        def stable_round() -> None:
            for role in _ROLES:
                poll_started = clock_fn()
                if role in stable_last_poll_at:
                    gap = poll_started - stable_last_poll_at[role]
                    if gap > gap_limit:
                        raise InventorySmokeError("inventory stable poll gap exceeded")
                    stable_max_gap[role] = max(stable_max_gap[role], gap)
                stable_last_poll_at[role] = poll_started
                status, revision, sequence = _expect_poll(workers[role], "stable")
                if clock_fn() - poll_started > gap_limit:
                    raise InventorySmokeError("inventory stable poll late")
                entry = stats[role]["stable"]
                entry["polls"] += 1
                if entry["polls"] == 1:
                    _require(status == 200, "inventory stable baseline invalid")
                    _require(sequence >= 1, "inventory stable baseline invalid")
                    entry["issuances"] += 1
                    stable_base_revision[role] = revision
                    last_revision[role] = revision
                    last_sequence[role] = sequence
                else:
                    entry["conditional"] += 1
                    if status == 304:
                        entry["status_304"] += 1
                        _require(
                            revision == last_revision[role]
                            and sequence == last_sequence[role],
                            "inventory stable 304 changed",
                        )
                    else:
                        entry["issuances"] += 1
                        _require(revision == stable_base_revision[role], "inventory stable revision changed")
                        _require(sequence == last_sequence[role] + 1, "inventory sequence step invalid")
                        last_sequence[role] = sequence
                        last_revision[role] = revision
            if len(stable_base_revision) == 2:
                _require(
                    stable_base_revision["a"] == stable_base_revision["b"],
                    "inventory stable global revision mismatch",
                )

        stable_start = clock_fn()
        stable_round()
        emit_progress(clock_fn())
        next_due = stable_start + interval
        while True:
            now = clock_fn()
            current_elapsed = now - stable_start
            polls_a = stats["a"]["stable"]["polls"]
            polls_b = stats["b"]["stable"]["polls"]
            if current_elapsed >= seconds and polls_a >= 2 and polls_b >= 2:
                break
            if current_elapsed >= seconds:
                # A slow first round still gets one conditional request so short
                # runs always exercise a real 304, while the span stays bounded.
                stable_round()
                emit_progress(clock_fn())
                continue
            wait_until = min(next_due, stable_start + seconds)
            if wait_until > now:
                sleep_fn(wait_until - now)
                after = clock_fn()
                if after <= now:
                    raise InventorySmokeError("inventory poll schedule stalled")
                now = after
            if now >= next_due:
                stable_round()
                emit_progress(clock_fn())
                while next_due <= now:
                    next_due += interval

        elapsed = clock_fn() - stable_start
        _require(elapsed >= seconds, "inventory stable span too short")
        _require(
            stable_base_revision["a"] == stable_base_revision["b"],
            "inventory stable global revision mismatch",
        )
        for role in _ROLES:
            stable = stats[role]["stable"]
            _require(stable["polls"] >= 2, "inventory stable polls missing")
            _require(stable["conditional"] >= 1, "inventory conditional polls missing")
            _require(
                stable["conditional"] >= max(1, int(seconds // POLL_INTERVAL_S)),
                "inventory stable missed polls",
            )
            _require(stable["status_304"] >= 1, "inventory stable 304 missing")
            _require(stable["issuances"] <= 5, "inventory stable issuance bound exceeded")
            _require(
                stable["status_304"] * 100 >= stable["conditional"] * 95,
                "inventory stable 304 ratio invalid",
            )

        stable_revision = stable_base_revision["a"]

        def change_phase(op: str, phase: str, previous_revision: int) -> int:
            _expect_ok(workers["a"], {"op": op})
            first: dict[str, tuple[int, int]] = {}
            for role in _ROLES:
                status, revision, sequence = _expect_poll(workers[role], phase)
                entry = stats[role][phase]
                entry["polls"] += 1
                _require(status == 200, "inventory change reissue missing")
                entry["status_200"] += 1
                _require(revision == previous_revision + 1, "inventory global revision step invalid")
                _require(sequence == last_sequence[role] + 1, "inventory sequence step invalid")
                first[role] = (revision, sequence)
            _require(first["a"][0] == first["b"][0], "inventory change global revision mismatch")
            phase_revision = first["a"][0]
            for role in _ROLES:
                last_revision[role] = phase_revision
                last_sequence[role] = first[role][1]
            for role in _ROLES:
                status, revision, sequence = _expect_poll(workers[role], phase)
                entry = stats[role][phase]
                entry["polls"] += 1
                _require(status == 304, "inventory post-change 304 missing")
                entry["status_304"] += 1
                _require(
                    revision == phase_revision and sequence == last_sequence[role],
                    "inventory post-change 304 changed",
                )
            return phase_revision

        grant_revision = change_phase("grant", "grant", stable_revision)
        revoke_revision = change_phase("revoke", "revoke", grant_revision)
        _require(
            grant_revision == stable_revision + 1
            and revoke_revision == grant_revision + 1
            and len({stable_revision, grant_revision, revoke_revision}) == 3,
            "inventory global revision sequence invalid",
        )

        for role in _ROLES:
            _expect_ok(workers[role], {"op": "finish"})
        for role in _ROLES:
            workers[role].close_after_finish()

        polls_total, count_304, issuances, max_gap = stable_totals()
        summary = {
            "seconds": seconds,
            "elapsed_seconds": int(elapsed),
            "max_gap": max_gap,
            "stable": {role: dict(stats[role]["stable"]) for role in _ROLES},
            "grant": {role: dict(stats[role]["grant"]) for role in _ROLES},
            "revoke": {role: dict(stats[role]["revoke"]) for role in _ROLES},
        }
        print(
            "PASS inventory"
            f" seconds={seconds}"
            f" elapsed={summary['elapsed_seconds']}"
            f" stable_polls={summary['stable']['a']['polls']}/{summary['stable']['b']['polls']}"
            f" conditional={summary['stable']['a']['conditional']}/{summary['stable']['b']['conditional']}"
            f" 304s={summary['stable']['a']['status_304']}/{summary['stable']['b']['status_304']}"
            f" issuances={summary['stable']['a']['issuances']}/{summary['stable']['b']['issuances']}"
            f" grant_polls={summary['grant']['a']['polls']}/{summary['grant']['b']['polls']}"
            f" revoke_polls={summary['revoke']['a']['polls']}/{summary['revoke']['b']['polls']}",
            flush=True,
        )
        print(
            f"Inventory summary elapsed={int(elapsed)} polls={polls_total} 304={count_304}"
            f" issuances={issuances} max_gap={max_gap:.1f}",
            flush=True,
        )
        return summary
    except InventorySmokeError:
        raise
    except Exception:
        raise InventorySmokeError("inventory smoke failed") from None
    finally:
        for worker in workers.values():
            try:
                worker.abort()
            except Exception:
                pass
        cleanup_error: InventorySmokeError | None = None
        if launch_attempted:
            try:
                cleanup_fn(INVENTORY_LABEL_KEY, run_label)
            except InventorySmokeError as exc:
                cleanup_error = exc
            except Exception:
                cleanup_error = InventorySmokeError("inventory cleanup failed")
        if actor_copy is not None:
            try:
                actor_copy.unlink()
            except OSError:
                pass
        if cleanup_error is not None:
            raise cleanup_error from None
