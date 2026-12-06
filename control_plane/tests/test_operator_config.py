"""Operator settings validation and the store's schema check (no migrations: another version is refused)."""

from __future__ import annotations

import sqlite3
from pathlib import Path

import pytest
from conftest import MINIMAL_CONFIG

from src.config import ConfigError, parse_config
from src.store import Store, StoreError
from src.store.schema import SCHEMA_VERSION


@pytest.mark.parametrize(
    "operator",
    [
        {"origin": "http://histarium.example.ts.net", "rp_id": "histarium.example.ts.net"},  # http only for localhost
        {"origin": "http://127.0.0.1:8090", "rp_id": "127.0.0.1"},
        {"origin": "https://histarium.example.ts.net", "rp_id": "other.example"},  # rp_id must match the host
        {"origin": "https://histarium.example.ts.net/ui", "rp_id": "histarium.example.ts.net"},
        {"origin": "https://histarium.example.ts.net/", "rp_id": "histarium.example.ts.net"},
        {"origin": "ftp://localhost", "rp_id": "localhost"},
        {"step_up_minutes": 0.0},
        {"session_idle_minutes": 100000.0},
    ],
)
def test_bad_operator_settings_are_refused(operator: dict[str, object]) -> None:
    with pytest.raises(ConfigError):
        parse_config({**MINIMAL_CONFIG, "operator": operator})


def test_tailscale_origin_is_accepted() -> None:
    config = parse_config(
        {**MINIMAL_CONFIG, "operator": {"origin": "https://histarium.tail1234.ts.net", "rp_id": "tail1234.ts.net"}}
    )
    assert config.operator.origin_host == "histarium.tail1234.ts.net"
    assert parse_config(MINIMAL_CONFIG).operator.origin == "http://localhost:8090"


def test_a_fresh_store_has_the_current_schema_and_reopens(tmp_path: Path) -> None:
    path = tmp_path / "state.db"
    Store(path).close()
    store = Store(path)
    try:
        assert store._one("SELECT value FROM meta WHERE key = 'schema_version'")["value"] == str(SCHEMA_VERSION)  # noqa: SLF001
        assert store.revocation_epoch() == 0
    finally:
        store.close()


@pytest.mark.parametrize("version", ["1", "4", "99"])
def test_another_schema_version_is_refused_with_reset_instructions(tmp_path: Path, version: str) -> None:
    path = tmp_path / "state.db"
    Store(path).close()
    with sqlite3.connect(path) as conn:
        conn.execute("UPDATE meta SET value = ? WHERE key = 'schema_version'", (version,))
    with pytest.raises(StoreError, match=rf"schema version {version}.*delete state\.db") as caught:
        Store(path)
    assert "re-enroll" in str(caught.value)


def test_a_database_without_histarium_metadata_is_refused(tmp_path: Path) -> None:
    path = tmp_path / "state.db"
    with sqlite3.connect(path) as conn:
        conn.execute("CREATE TABLE something (x TEXT)")
    with pytest.raises(StoreError, match="schema version none"):
        Store(path)
