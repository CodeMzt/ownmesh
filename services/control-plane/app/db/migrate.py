"""Programmatic Alembic runner used by the app, tests, and ``meshctl db upgrade``."""

from __future__ import annotations

from pathlib import Path

from alembic import command
from alembic.config import Config
from alembic.script import ScriptDirectory
from alembic.runtime.migration import MigrationContext
from sqlalchemy import create_engine

MIGRATIONS_DIR = Path(__file__).resolve().parent / "migrations"
INITIAL_REVISION = "0001_initial"


def alembic_config(db_path: str | Path) -> Config:
    path = Path(db_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    cfg = Config()
    cfg.set_main_option("script_location", str(MIGRATIONS_DIR))
    cfg.set_main_option("sqlalchemy.url", f"sqlite+pysqlite:///{path.as_posix()}")
    cfg.set_main_option("prepend_sys_path", ".")
    cfg.set_main_option("path_separator", "os")
    return cfg


def head_revision() -> str:
    cfg = Config()
    cfg.set_main_option("script_location", str(MIGRATIONS_DIR))
    script = ScriptDirectory.from_config(cfg)
    head = script.get_current_head()
    if head is None:  # pragma: no cover - defensive
        raise RuntimeError("no Alembic head revision found")
    return head


def upgrade(db_path: str | Path, revision: str = "head") -> None:
    """Run migrations (``head`` by default) against the SQLite database file."""

    cfg = alembic_config(db_path)
    command.upgrade(cfg, revision)


def downgrade(db_path: str | Path, revision: str = "base") -> None:
    cfg = alembic_config(db_path)
    command.downgrade(cfg, revision)


def current_revision(db_path: str | Path) -> str | None:
    path = Path(db_path)
    if not path.exists():
        return None
    engine = create_engine(f"sqlite+pysqlite:///{path.as_posix()}", future=True)
    try:
        with engine.connect() as conn:
            context = MigrationContext.configure(conn)
            return context.get_current_revision()
    finally:
        engine.dispose()
