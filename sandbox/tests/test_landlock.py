from __future__ import annotations

from unittest.mock import patch

import pytest

from security.landlock import effective_landlock_policy, landlock_policy_env, make_landlock_preexec_for_policy


def test_preexec_fails_closed_when_landlock_is_unavailable(monkeypatch) -> None:
    monkeypatch.delenv("SKIP_LANDLOCK", raising=False)
    with patch("security.landlock.landlock_available", return_value=False):
        with pytest.raises(RuntimeError, match="SKIP_LANDLOCK"):
            make_landlock_preexec_for_policy(("/workspace",))


def test_preexec_allows_explicit_degraded_mode(monkeypatch, caplog) -> None:
    monkeypatch.setenv("SKIP_LANDLOCK", "1")
    with patch("security.landlock.landlock_available", return_value=False):
        preexec = make_landlock_preexec_for_policy(("/workspace",))

    assert preexec is None
    assert "continuing without filesystem sandboxing" in caplog.text


def test_effective_policy_adds_grants_to_base_allowlist() -> None:
    policy = effective_landlock_policy(["/workspace"], ["/attachments"])
    assert policy["read_write_paths"][-1] == "/workspace"
    assert "/workspace" not in policy["read_only_paths"]
    assert policy["read_only_paths"][-1] == "/attachments"
    assert "/usr" in policy["read_only_paths"]


@pytest.mark.parametrize(
    "rw, ro",
    [((), ()), (("workspace",), ()), (("/workspace",), ("relative",))],
)
def test_effective_policy_rejects_empty_or_relative_grants(rw: tuple[str, ...], ro: tuple[str, ...]) -> None:
    with pytest.raises(ValueError):
        effective_landlock_policy(rw, ro)


def test_policy_env_round_trip_requires_absolute_paths() -> None:
    assert landlock_policy_env(["/workspace"], ["/attachments"]) == {
        "LANDLOCK_AGENT_RW_PATHS": "/workspace",
        "LANDLOCK_AGENT_RO_PATHS": "/attachments",
    }
    with pytest.raises(ValueError):
        landlock_policy_env(["workspace"])
