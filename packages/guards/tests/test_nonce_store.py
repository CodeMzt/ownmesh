from __future__ import annotations

import json
import os
import stat
import subprocess
import sys
import time
from datetime import timedelta
from pathlib import Path

import pytest
from conftest import NONCE, NOW

from ownmesh_guards.errors import (
    NONCE_LOCK_TIMEOUT,
    NONCE_REPLAYED,
    NONCE_STORE_CORRUPT,
    RECOVERY_ALREADY_ACTIVE,
    GuardError,
)
from ownmesh_guards.nonce_store import RecoveryStateStore


def _consume(store: RecoveryStateStore, *, nonce: str = NONCE, now=NOW, expires=None, endpoint: str = "100.64.0.10:22"):
    expires = expires or (now + timedelta(minutes=2))
    return store.consume_and_activate(
        nonce=nonce,
        now=now,
        issued_at=now - timedelta(minutes=1),
        expires_at=expires,
        grant_sha256="a" * 64,
        key_id="0123456789abcdef",
        subject=1000,
        endpoint=endpoint,
        policy_sha256="b" * 64,
    )


def test_consume_once_then_replay_rejected(tmp_path: Path) -> None:
    store = RecoveryStateStore(tmp_path / "state" / "recovery-state.json")
    result = _consume(store)
    assert result.replaced_stale_active is None
    assert store.is_consumed(NONCE)
    state = json.loads(store.path.read_text(encoding="utf-8"))
    assert state["version"] == 1
    assert NONCE in state["consumed"]
    assert state["active_recovery"]["nonce"] == NONCE
    with pytest.raises(GuardError) as exc:
        _consume(store)
    assert exc.value.code == NONCE_REPLAYED
    # State is unchanged after a rejected replay.
    assert json.loads(store.path.read_text(encoding="utf-8")) == state


def test_second_active_window_rejected_until_expired(tmp_path: Path) -> None:
    store = RecoveryStateStore(tmp_path / "recovery-state.json")
    _consume(store, nonce="11" * 16, now=NOW, expires=NOW + timedelta(seconds=60))
    with pytest.raises(GuardError) as exc:
        _consume(store, nonce="22" * 16, now=NOW + timedelta(seconds=10), expires=NOW + timedelta(seconds=100))
    assert exc.value.code == RECOVERY_ALREADY_ACTIVE
    assert exc.value.details["active_expires_at"] == "2026-06-01T00:02:00Z"
    # After the previous window expires, a new grant is accepted and the stale marker replaced.
    result = _consume(store, nonce="22" * 16, now=NOW + timedelta(seconds=61), expires=NOW + timedelta(seconds=121))
    assert result.replaced_stale_active is not None
    assert result.replaced_stale_active["nonce"] == "11" * 16
    assert store.snapshot(NOW + timedelta(seconds=62))["active_recovery"]["nonce"] == "22" * 16


def test_clear_active_requires_matching_nonce(tmp_path: Path) -> None:
    store = RecoveryStateStore(tmp_path / "recovery-state.json")
    _consume(store)
    assert store.clear_active(nonce="ff" * 16) is False
    snap = store.snapshot(NOW)
    assert snap["active_recovery"]["nonce"] == NONCE and snap["active_recovery"]["expired"] is False
    assert store.clear_active(nonce=NONCE) is True
    snap2 = store.snapshot(NOW)
    assert snap2["active_recovery"] is None
    assert snap2["consumed_count"] == 1  # consumed nonce retained
    # same nonce can never be reused even after clearing the window
    with pytest.raises(GuardError) as exc:
        _consume(store)
    assert exc.value.code == NONCE_REPLAYED


def test_expired_active_clears_on_snapshot_and_prunes_old_nonces(tmp_path: Path) -> None:
    store = RecoveryStateStore(tmp_path / "recovery-state.json", retention_seconds=60)
    _consume(store, now=NOW, expires=NOW + timedelta(seconds=30))
    snap = store.snapshot(NOW + timedelta(seconds=31))
    assert snap["active_recovery"]["expired"] is True
    assert snap["active_recovery"]["remaining_seconds"] == 0.0
    # consume at a much later time prunes the long-expired nonce record
    _consume(store, nonce="33" * 16, now=NOW + timedelta(hours=3), expires=NOW + timedelta(hours=3, seconds=60))
    state = json.loads(store.path.read_text(encoding="utf-8"))
    assert NONCE not in state["consumed"]
    assert "33" * 16 in state["consumed"]


def test_snapshot_does_not_create_state_when_absent(tmp_path: Path) -> None:
    state_dir = tmp_path / "never-created"
    store = RecoveryStateStore(state_dir / "recovery-state.json")
    snap = store.snapshot(NOW)
    assert snap["consumed_count"] == 0 and snap["active_recovery"] is None
    assert not state_dir.exists()


def test_corrupt_state_fails_closed(tmp_path: Path) -> None:
    store = RecoveryStateStore(tmp_path / "recovery-state.json")
    store.path.parent.mkdir(parents=True, exist_ok=True)
    for content in ("{not json", '{"version":2,"consumed":{},"active_recovery":null}', '{"version":1,"consumed":{},"active_recovery":null,"extra":1}', "[]"):
        store.path.write_text(content, encoding="utf-8")
        with pytest.raises(GuardError) as exc:
            _consume(store)
        assert exc.value.code == NONCE_STORE_CORRUPT
        assert store.path.read_text(encoding="utf-8") == content  # never overwritten/reset
    # active marker referencing an unconsumed nonce is also corrupt
    store.path.write_text(
        json.dumps(
            {
                "version": 1,
                "consumed": {},
                "active_recovery": {
                    "nonce": "ab" * 16,
                    "grant_sha256": "a" * 64,
                    "key_id": "k",
                    "issued_at": "2026-06-01T00:00:00Z",
                    "expires_at": "2026-06-01T00:05:00Z",
                    "subject": 1000,
                    "endpoint": "100.64.0.10:22",
                    "policy_sha256": "b" * 64,
                    "started_at": "2026-06-01T00:00:01Z",
                },
            }
        ),
        encoding="utf-8",
    )
    with pytest.raises(GuardError) as exc2:
        store.snapshot(NOW)
    assert exc2.value.code == NONCE_STORE_CORRUPT


def test_state_file_permissions_and_no_secret_material(tmp_path: Path) -> None:
    store = RecoveryStateStore(tmp_path / "state" / "recovery-state.json")
    _consume(store)
    text = store.path.read_text(encoding="utf-8")
    assert "PRIVATE KEY" not in text and "signature" not in text
    if os.name == "posix":
        assert stat.S_IMODE(store.path.stat().st_mode) == 0o600
        assert stat.S_IMODE(store.path.parent.stat().st_mode) == 0o700
    # no temp files left behind
    assert sorted(p.name for p in store.path.parent.iterdir()) == sorted(["recovery-state.json", "recovery-state.json.lock"])


def test_concurrent_processes_only_one_consumes_same_nonce(tmp_path: Path) -> None:
    state_path = tmp_path / "state" / "recovery-state.json"
    start_at = time.time() + 0.8
    script = f"""
import sys, time
sys.path.insert(0, r"{Path(__file__).resolve().parents[1] / 'src'}")
from datetime import datetime, timedelta, timezone
from ownmesh_guards.errors import GuardError
from ownmesh_guards.nonce_store import RecoveryStateStore
start_at = {start_at!r}
while time.time() < start_at:
    time.sleep(0.005)
now = datetime(2026, 6, 1, 0, 1, 0, tzinfo=timezone.utc)
store = RecoveryStateStore(r"{state_path}", lock_timeout=15.0)
try:
    store.consume_and_activate(nonce="{NONCE}", now=now, issued_at=now - timedelta(seconds=60), expires_at=now + timedelta(seconds=60), grant_sha256="a"*64, key_id="kid", subject=1000, endpoint="100.64.0.10:22", policy_sha256="b"*64)
    print("OK")
except GuardError as exc:
    print("ERR:" + exc.code)
"""
    procs = [subprocess.Popen([sys.executable, "-c", script], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True) for _ in range(8)]
    results = []
    for proc in procs:
        out, err = proc.communicate(timeout=60)
        assert proc.returncode == 0, err
        results.append(out.strip())
    assert results.count("OK") == 1, results
    assert all(r == "OK" or r == "ERR:" + NONCE_REPLAYED or r == "ERR:" + RECOVERY_ALREADY_ACTIVE for r in results), results
    state = json.loads(state_path.read_text(encoding="utf-8"))
    assert list(state["consumed"]) == [NONCE]
    assert state["active_recovery"]["nonce"] == NONCE


def test_concurrent_processes_distinct_nonces_are_all_recorded(tmp_path: Path) -> None:
    state_path = tmp_path / "state" / "recovery-state.json"
    start_at = time.time() + 0.8
    script = f"""
import sys, time
sys.path.insert(0, r"{Path(__file__).resolve().parents[1] / 'src'}")
from datetime import datetime, timedelta, timezone
from ownmesh_guards.errors import GuardError
from ownmesh_guards.nonce_store import RecoveryStateStore
nonce = sys.argv[1]
start_at = {start_at!r}
while time.time() < start_at:
    time.sleep(0.005)
now = datetime(2026, 6, 1, 0, 1, 0, tzinfo=timezone.utc)
store = RecoveryStateStore(r"{state_path}", lock_timeout=15.0)
try:
    store.consume_and_activate(nonce=nonce, now=now, issued_at=now - timedelta(seconds=60), expires_at=now + timedelta(seconds=60), grant_sha256="a"*64, key_id="kid", subject=1000, endpoint="100.64.0.10:22", policy_sha256="b"*64)
    print("OK")
except GuardError as exc:
    print("ERR:" + exc.code)
"""
    # Distinct nonces race against the single-active-window rule; whatever interleaving
    # happens, the state file must stay valid and every successful nonce must be recorded.
    nonces = [f"{i:032x}" for i in range(1, 7)]
    procs = [subprocess.Popen([sys.executable, "-c", script, nonce], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True) for nonce in nonces]
    results = []
    for proc in procs:
        out, err = proc.communicate(timeout=60)
        assert proc.returncode == 0, err
        results.append(out.strip())
    state = json.loads(state_path.read_text(encoding="utf-8"))
    assert len(state["consumed"]) >= 1
    assert results.count("OK") == len(state["consumed"]), (results, state["consumed"])
    assert all(r == "OK" or r.startswith("ERR:") for r in results)


def test_lock_timeout_when_another_process_holds_lock(tmp_path: Path) -> None:
    state_path = tmp_path / "state" / "recovery-state.json"
    ready = tmp_path / "ready"
    script = f"""
import sys, time
sys.path.insert(0, r"{Path(__file__).resolve().parents[1] / 'src'}")
from ownmesh_guards.filelock import exclusive_file_lock
with exclusive_file_lock(r"{state_path}.lock", timeout=5.0):
    open(r"{ready}", "w").write("locked")
    time.sleep(2.0)
"""
    proc = subprocess.Popen([sys.executable, "-c", script], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    try:
        deadline = time.time() + 10
        while not ready.exists() and time.time() < deadline:
            time.sleep(0.02)
        assert ready.exists(), "child did not acquire lock"
        store = RecoveryStateStore(state_path, lock_timeout=0.25)
        with pytest.raises(GuardError) as exc:
            _consume(store)
        assert exc.value.code == NONCE_LOCK_TIMEOUT
    finally:
        proc.communicate(timeout=20)
