"""The network binding: which sandbox a connection came from (``src/sandbox_facing/binding.py``)."""

from __future__ import annotations

import sys
from typing import Any

import pytest

from src.sandbox_facing import binding as binding_mod
from src.sandbox_facing.binding import NetworkBinding


class _Access:
    def __init__(self, names: list[str]) -> None:
        self.names = names

    async def run(self, fn: Any) -> Any:
        return fn(self)

    def running_sandboxes(self) -> list[str]:
        return list(self.names)


class _Clock:
    def __init__(self) -> None:
        self.now = 0.0

    def __call__(self) -> float:
        return self.now


def _binding(addresses: dict[str, str], clock: _Clock) -> NetworkBinding:
    """*addresses*: sandbox -> its container address; each sandbox network's local address is 10.<n>.0.1."""

    async def resolve(host: str) -> list[str]:
        name = host.removeprefix("histarium-sbx-")
        if name not in addresses:
            raise OSError("not resolvable")
        return [addresses[name]]

    def route(peer: str) -> str:
        return peer.rsplit(".", 2)[0] + ".0.1"

    return NetworkBinding(_Access(sorted(addresses)), enabled=True, host_for=lambda n: f"histarium-sbx-{n}",  # type: ignore[arg-type]
                          resolve=resolve, route=route, problem=lambda _l, _p: None, clock=clock)  # fmt: skip


async def test_a_stale_map_is_refreshed_before_a_token_is_refused() -> None:
    """Review L3: after a restart Docker can give alpha's old address to beta; the old map must not lock beta out."""
    clock = _Clock()
    addresses = {"alpha": "10.1.0.2"}
    binding = _binding(addresses, clock)
    arrival = await binding.arrival(("10.1.0.1", 8080), ("10.1.0.2", 5000))
    assert arrival.sandbox == "alpha"
    # alpha stopped; beta started on a network that got the same addresses
    addresses.clear()
    addresses["beta"] = "10.1.0.2"
    binding._access.names = ["beta"]  # type: ignore[attr-defined]  # noqa: SLF001
    clock.now += 5
    assert await binding.confirm(arrival, "beta") is True
    again = await binding.arrival(("10.1.0.1", 8080), ("10.1.0.2", 5000))  # the next connection
    assert again.sandbox == "beta" and await binding.confirm(again, "alpha") is False


async def test_a_token_from_another_network_stays_refused() -> None:
    clock = _Clock()
    binding = _binding({"alpha": "10.1.0.2", "beta": "10.2.0.2"}, clock)
    arrival = await binding.arrival(("10.1.0.1", 8080), ("10.1.0.2", 5000))
    clock.now += 5
    assert await binding.confirm(arrival, "beta") is False
    unknown = await binding.arrival(("10.9.0.1", 8080), ("10.9.0.2", 5000))
    assert unknown.sandbox is None and await binding.confirm(unknown, "alpha") is False


def test_unreadable_interfaces_fail_closed_on_linux(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(binding_mod, "local_networks", lambda: None)
    monkeypatch.setattr(binding_mod, "egress_address", lambda: None)
    monkeypatch.setattr(sys, "platform", "linux")
    assert binding_mod.sandbox_network_problem("10.1.0.1", "10.1.0.2") == "the interface addresses could not be read"
    monkeypatch.setattr(sys, "platform", "darwin")  # development: not checked
    assert binding_mod.sandbox_network_problem("10.1.0.1", "10.1.0.2") is None
