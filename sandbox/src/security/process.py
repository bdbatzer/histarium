"""Process hardening and environment scrubbing for model-controlled subprocesses."""

from __future__ import annotations

import ctypes
import os
import sys
from collections.abc import Mapping

ANTHROPIC_CUSTOM_HEADERS_ENV = "ANTHROPIC_CUSTOM_HEADERS"
RUNNER_SECRET_ENV = "HISTARIUM_RUNNER_SECRET"
MODEL_SUBPROCESS_SECRET_ENV_VARS = frozenset(
    {
        ANTHROPIC_CUSTOM_HEADERS_ENV,
        RUNNER_SECRET_ENV,
    }
)

_PR_SET_DUMPABLE = 4


def disable_process_dumping() -> None:
    """Prevent same-uid model subprocesses from inspecting the launcher's memory."""
    if sys.platform != "linux":
        raise RuntimeError("Sandbox process hardening requires Linux")
    libc = ctypes.CDLL(None, use_errno=True)
    result = libc.prctl(_PR_SET_DUMPABLE, 0, 0, 0, 0)
    if result != 0:
        error_number = ctypes.get_errno()
        raise OSError(error_number, os.strerror(error_number))


def scrub_model_subprocess_environment(environment: Mapping[str, str] | None = None) -> dict[str, str]:
    """Return an environment with internal control-plane credentials removed."""
    scrubbed = dict(os.environ if environment is None else environment)
    for env_var in MODEL_SUBPROCESS_SECRET_ENV_VARS:
        scrubbed.pop(env_var, None)
    return scrubbed
