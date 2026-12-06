"""``python -m src.sandbox_facing``: run the sandbox-facing process (model proxy + forward proxy)."""

from __future__ import annotations

import asyncio
import logging
import os

from ..config import load_config
from .server import serve

logger = logging.getLogger(__name__)


def limit_memory(limit_bytes: int) -> bool:
    """Cap this process's address space, so a memory bomb ends this process, not the operator's (H4)."""
    if limit_bytes <= 0:
        return False
    try:
        import resource

        resource.setrlimit(resource.RLIMIT_AS, (limit_bytes, limit_bytes))
    except (ImportError, ValueError, OSError) as exc:  # not enforceable everywhere (macOS)
        logger.warning("cannot limit the sandbox-facing process's memory: %s", exc)
        return False
    return True


def main() -> None:
    os.umask(0o077)
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(name)s %(levelname)s %(message)s")
    config = load_config()
    limit_memory(config.sandbox_facing.memory_limit_bytes)
    asyncio.run(serve(config))


if __name__ == "__main__":
    main()
