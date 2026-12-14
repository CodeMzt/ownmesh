"""Shared pytest fixtures for the OwnMesh control-plane test suite."""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

SERVICE_ROOT = Path(__file__).resolve().parents[1]
REPO_ROOT = SERVICE_ROOT.parents[1]
VECTORS_DIR = REPO_ROOT / "contracts" / "protocol" / "vectors"
CONTRACTS_DIR = REPO_ROOT / "contracts"

if str(SERVICE_ROOT) not in sys.path:
    sys.path.insert(0, str(SERVICE_ROOT))


def load_vector(name: str) -> dict:
    with open(VECTORS_DIR / f"{name}.json", encoding="utf-8") as fh:
        return json.load(fh)


@pytest.fixture(scope="session")
def vectors_dir() -> Path:
    return VECTORS_DIR


@pytest.fixture(scope="session")
def contracts_dir() -> Path:
    return CONTRACTS_DIR


@pytest.fixture(scope="session")
def test_keys() -> dict:
    return load_vector("test-keys")
