"""The unit sets RestrictSUIDSGID=yes, so no mode the launcher applies may carry setuid or setgid."""

from __future__ import annotations

import importlib
import pkgutil
import stat

import histarium_launcher


def test_no_mode_constant_sets_suid_or_sgid() -> None:
    checked = 0
    for info in pkgutil.iter_modules(histarium_launcher.__path__):
        if info.name == "__main__":
            continue
        module = importlib.import_module(f"histarium_launcher.{info.name}")
        for name, value in vars(module).items():
            if name.endswith("_MODE") and isinstance(value, int):
                checked += 1
                assert not value & (stat.S_ISUID | stat.S_ISGID), f"{info.name}.{name} = {oct(value)}"
    assert checked >= 5
