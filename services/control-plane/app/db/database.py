"""SQLite operating rules: WAL, synchronous=FULL, single-writer transactions."""

from __future__ import annotations

import logging
import threading
from collections.abc import Callable
from contextlib import contextmanager
from pathlib import Path
from typing import Iterator

from sqlalchemy import create_engine, event, text
from sqlalchemy.engine import Connection, Engine
from sqlalchemy.pool import QueuePool

from app.db import schema


def _apply_pragmas(dbapi_connection, connection_record, *, read_only: bool, busy_timeout_ms: int) -> None:
    # Take explicit transaction control (BEGIN IMMEDIATE / COMMIT) in Python.
    dbapi_connection.isolation_level = None
    cursor = dbapi_connection.cursor()
    try:
        cursor.execute("PRAGMA foreign_keys=ON")
        cursor.execute(f"PRAGMA busy_timeout={int(busy_timeout_ms)}")
        cursor.execute("PRAGMA synchronous=FULL")
        cursor.execute("PRAGMA temp_store=MEMORY")
        cursor.execute("PRAGMA cache_size=-8000")
        if read_only:
            cursor.execute("PRAGMA query_only=ON")
    finally:
        cursor.close()


def _sqlite_url(path: Path) -> str:
    return f"sqlite+pysqlite:///{path.as_posix()}"


class Database:
    """One writer engine (BEGIN IMMEDIATE, serialized) and a pooled read engine."""

    def __init__(
        self,
        path: str | Path,
        *,
        busy_timeout_ms: int = 5000,
        wal_autocheckpoint: int = 1000,
        readers: int = 4,
    ) -> None:
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.busy_timeout_ms = busy_timeout_ms
        self.wal_autocheckpoint = wal_autocheckpoint
        url = _sqlite_url(self.path)
        self._write_engine: Engine = create_engine(
            url,
            future=True,
            poolclass=QueuePool,
            pool_size=1,
            max_overflow=0,
            pool_pre_ping=False,
            connect_args={"check_same_thread": False, "timeout": max(5, busy_timeout_ms / 1000)},
        )
        self._read_engine: Engine = create_engine(
            url,
            future=True,
            poolclass=QueuePool,
            pool_size=max(1, readers),
            max_overflow=2,
            pool_pre_ping=False,
            connect_args={"check_same_thread": False, "timeout": max(5, busy_timeout_ms / 1000)},
        )
        event.listen(
            self._write_engine,
            "connect",
            lambda dbapi_connection, record: _apply_pragmas(
                dbapi_connection, record, read_only=False, busy_timeout_ms=busy_timeout_ms
            ),
        )
        event.listen(
            self._read_engine,
            "connect",
            lambda dbapi_connection, record: _apply_pragmas(
                dbapi_connection, record, read_only=True, busy_timeout_ms=busy_timeout_ms
            ),
        )
        self._write_lock = threading.RLock()
        self.on_revisions: Callable[[dict[str, int]], None] | None = None
        # journal_mode=WAL is persistent; set it once when the database file is opened.
        with self._write_engine.connect() as conn:
            conn.exec_driver_sql("COMMIT") if conn.in_transaction() else None
            mode = conn.exec_driver_sql("PRAGMA journal_mode=WAL").scalar()
            if str(mode).lower() != "wal":
                raise RuntimeError(f"could not enable WAL journal mode (got {mode!r})")
            conn.exec_driver_sql(f"PRAGMA wal_autocheckpoint={int(wal_autocheckpoint)}")
            conn.exec_driver_sql("PRAGMA foreign_keys=ON")

    # -- pragma inspection ---------------------------------------------------
    def pragma(self, name: str, *, read: bool = False):
        engine = self._read_engine if read else self._write_engine
        with engine.connect() as conn:
            return conn.exec_driver_sql(f"PRAGMA {name}").scalar()

    def create_schema(self) -> None:
        """Create tables/triggers/seed rows directly (tests may use Alembic instead)."""

        with self.write() as conn:
            schema.create_schema(conn)

    def drop_schema(self) -> None:
        with self.write() as conn:
            schema.drop_schema(conn)

    # -- transactions ----------------------------------------------------------
    @contextmanager
    def write(self, *, on_commit: Callable[[], None] | None = None) -> Iterator[Connection]:
        """Single-writer transaction: ``BEGIN IMMEDIATE`` under synchronous=FULL.

        Commits before returning; any exception rolls back and re-raises.
        """

        with self._write_lock:
            with self._write_engine.connect() as conn:
                conn.exec_driver_sql("BEGIN IMMEDIATE")
                changes: dict[str, int] = {}
                conn.info["ownmesh_revisions"] = changes
                try:
                    yield conn
                except BaseException:
                    try:
                        conn.exec_driver_sql("ROLLBACK")
                    except Exception:  # pragma: no cover - rollback best effort
                        pass
                    raise
                else:
                    conn.exec_driver_sql("COMMIT")
                finally:
                    # The connection is pooled. A rollback must never leak to another writer.
                    conn.info.pop("ownmesh_revisions", None)
            # Synchronous maintenance state must be visible before the next writer.
            if on_commit is not None:
                on_commit()
            if changes and self.on_revisions:
                try:
                    self.on_revisions(changes)
                except Exception:
                    # A notification failure cannot roll back an already durable mutation.
                    logging.getLogger(__name__).error("Post-commit notification failed")

    @contextmanager
    def read(self) -> Iterator[Connection]:
        """Read-only snapshot connection (``query_only=ON``, pooled)."""

        with self._read_engine.connect() as conn:
            conn.exec_driver_sql("BEGIN")
            try:
                yield conn
            finally:
                try:
                    conn.exec_driver_sql("ROLLBACK")
                except Exception:  # pragma: no cover
                    pass

    def dispose(self) -> None:
        self._write_engine.dispose()
        self._read_engine.dispose()


def quick_check(conn: Connection) -> str:
    value = conn.execute(text("PRAGMA quick_check")).scalar()
    return str(value)
