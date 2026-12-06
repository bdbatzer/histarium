"""``python -m src.healthcheck operator|proxy|gitlog``: each control-plane container's HEALTHCHECK (exit 0: healthy).

- ``proxy``: the sandbox-facing port answers ``/health`` on loopback (it listens on ``0.0.0.0``).
- ``operator``: the operator port answers ``/health`` on the container's own network address, the only one it
  binds (``operator_app/listener.py``).
- ``gitlog <socket>``: the git worker's socket exists (it has no network at all, and no ``control-plane.toml``:
  the socket path comes from its command line, as the worker's own does).
"""

from __future__ import annotations

import os
import stat
import sys
import urllib.request

from .config import load_config
from .operator_app.listener import ListenerError, resolve_host


def _ok(url: str) -> bool:
    try:
        with urllib.request.urlopen(url, timeout=3) as response:  # noqa: S310 - fixed local URL
            return bool(response.status == 200)
    except OSError:
        return False


def main(argv: list[str]) -> int:
    role = argv[1] if len(argv) > 1 else ""
    if role == "gitlog" and len(argv) == 3:
        try:
            return 0 if stat.S_ISSOCK(os.lstat(argv[2]).st_mode) else 1
        except OSError:
            return 1
    if role not in ("proxy", "operator"):
        print("usage: python -m src.healthcheck operator|proxy|gitlog <socket>", file=sys.stderr)
        return 2
    config = load_config()
    if role == "proxy":
        return 0 if _ok(f"http://127.0.0.1:{config.sandbox_facing.port}/health") else 1
    try:
        host = resolve_host(config.operator.host)
    except ListenerError:
        return 1
    host = f"[{host}]" if ":" in host else host
    return 0 if _ok(f"http://{host}:{config.operator.port}/health") else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv))
