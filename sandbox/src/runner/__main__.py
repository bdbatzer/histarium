"""Entrypoint: ``python -I -m runner`` (the sandbox image's command, under tini).

The runner holds the runner secret and runs outside the cage, so it must never import code a harness can
write. Started isolated (``-I``), Python puts neither the working directory nor any ``PYTHON*`` variable on
``sys.path``; the image fixes the path with a ``.pth`` file naming its own code directories, and the runner
starts in ``/`` (read-only). A runner started any other way refuses to serve.
"""

from __future__ import annotations

import logging
import os
import sys

from security.process import disable_process_dumping

from .config import SECRET_ENV, SECRET_MIN_LENGTH, RunnerConfig

logger = logging.getLogger("runner")


def started_isolated() -> bool:
    """True when the interpreter runs with ``-I`` (no working directory or PYTHONPATH on ``sys.path``)."""
    return bool(sys.flags.isolated)


def main() -> int:
    # Take the secret out of the environment before anything else can read or inherit it.
    secret = os.environ.pop(SECRET_ENV, None)
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    if not started_isolated():
        logger.error("refusing to start: the runner must run as `python -I -m runner` (isolated import path)")
        return 2
    try:
        # Same-uid harness processes must not read this process's memory or /proc/<pid>/environ.
        disable_process_dumping()
    except (OSError, RuntimeError) as exc:
        logger.error("refusing to start: cannot disable process dumping (%s)", exc)
        return 2
    if not secret or len(secret) < SECRET_MIN_LENGTH:
        logger.error("refusing to start: %s must be set to at least %d characters", SECRET_ENV, SECRET_MIN_LENGTH)
        return 2

    from aiohttp import web

    from security.landlock import landlock_abi_version

    from .cage import REQUIRED_ABI, REQUIRED_KERNEL

    abi = landlock_abi_version()
    if abi < REQUIRED_ABI:
        # The runner still serves (the control plane must be able to see the failure), but
        # every start_session fails closed with launch_failed until the kernel is upgraded.
        logger.error(
            "Landlock ABI %d: harness sessions need ABI %d (%s or newer); every start_session will fail",
            abi,
            REQUIRED_ABI,
            REQUIRED_KERNEL,
        )
    else:
        logger.info("Landlock ABI %d", abi)

    from .server import create_app

    config = RunnerConfig.from_env(os.environ)
    app = create_app(config, secret)
    del secret
    logger.info("session runner listening on %s:%d", config.host, config.port)
    web.run_app(app, host=config.host, port=config.port, access_log=None, print=None)
    return 0


if __name__ == "__main__":
    sys.exit(main())
