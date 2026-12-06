"""``python -m src.operator_app``: the operator container's process (supervisor, operator API, UI, RPC).

It refuses to start (status 2) unless the recorded runs (``runs_dir``) and the git worker's ``.git``
copies (``gitlog_jobs_dir``) are each on a filesystem of their own, apart from the security state
(``state_dir``) and from each other, so recordings or a huge hostile repository filling their disk can never
stop the state store, cutoffs or credentials, nor each other (``deploy up`` checks the same on the host), and
unless its open-file limit (``RLIMIT_NOFILE``) is at least ``REQUIRED_DESCRIPTORS`` (deploy sets 65536): every
watched workspace keeps a bounded number of descriptors (``walk.MAX_OPEN_DIRS`` plus its files, databases and
sockets), and running out would fail every sandbox at once. It
creates the state store (``state.db`` and
``access.db``) and its disk reserve, then serves. The listener is
bound only to the container's own network address and checked before anything is served (``listener.py``);
if the check fails the process logs the reason and exits with status 2 (the container restarts). Run the
container with ``--init`` so zombies (the diff worker) are reaped.
"""

from __future__ import annotations

import logging
import os
import resource
import sys
from pathlib import Path

import uvicorn

from ..config import load_config
from ..store import Store, ensure_reserve
from .app import create_operator_app
from .http import uvicorn_options
from .listener import ListenerError, open_listener

logger = logging.getLogger("src.operator_app")

REQUIRED_DESCRIPTORS = 16384  # about 64 per watched sandbox (walk.MAX_OPEN_DIRS and the rest), with room to spare


def descriptor_limit() -> int:
    return resource.getrlimit(resource.RLIMIT_NOFILE)[0]


def separate_filesystems(a: Path, b: Path) -> bool:
    """Whether two existing directories are on different filesystems (``st_dev``)."""
    return os.stat(a).st_dev != os.stat(b).st_dev


def main() -> int:
    os.umask(0o077)
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(name)s %(levelname)s %(message)s")
    config = load_config()
    if descriptor_limit() < REQUIRED_DESCRIPTORS:
        logger.critical("refusing to start: the open-file limit is %d, at least %d is needed (deploy sets the "
                        "container's nofile ulimit)", descriptor_limit(), REQUIRED_DESCRIPTORS)  # fmt: skip
        return 2
    pairs = ((config.runs_dir, config.state_dir), (config.gitlog_jobs_dir, config.state_dir),
             (config.gitlog_jobs_dir, config.runs_dir))  # fmt: skip
    for own, other in pairs:
        try:
            separate = separate_filesystems(own, other)
        except OSError as exc:
            logger.critical("refusing to start: cannot check %s and %s: %s", own, other, exc)
            return 2
        if not separate:
            logger.critical("refusing to start: %s must be a filesystem of its own, not on %s's (filling it would "
                            "stop the other)", own, other)  # fmt: skip
            return 2
    Store(config.state_db, publish_to=config.access_db).close()  # also publishes the proxy's snapshot
    ensure_reserve(config.state_dir)  # disk headroom for the store (store/store.py)
    try:
        sock = open_listener(config.operator.host, config.operator.port)
    except ListenerError as exc:
        logger.critical("refusing to serve the operator API: %s", exc)
        return 2
    address = str(sock.getsockname()[0])
    logger.info("operator API listening on %s:%s", address, sock.getsockname()[1])
    server = uvicorn.Server(
        uvicorn.Config(
            create_operator_app(config, bound_address=address),
            log_level="info",
            access_log=False,
            proxy_headers=False,
            server_header=False,
            ws="websockets-sansio",
            ws_max_size=256 * 1024,  # terminal frames are at most 64 KiB; anything larger closes with 1009
            ws_ping_interval=20.0,
            **uvicorn_options(),
        )
    )
    server.run(sockets=[sock])
    return 0


if __name__ == "__main__":
    sys.exit(main())
