"""Create inert placeholders for missing protected workspace paths.

Run only as a short-lived child process: ``python -I placeholders.py <workspace>``.
The launcher starts it with ``user=``/``group=``/``extra_groups=[]`` set to the
workspace directory's owner, so the child has dropped root permanently (before
exec) and every file it creates belongs to that owner. It imports nothing but
the standard library (``-I`` ignores ``PYTHONPATH``), uses only ``O_NOFOLLOW``
operations relative to directory descriptors, and prints a JSON list of what
it created.

Placeholders: ``.git/`` (only if ``.git`` is missing), empty ``.git/hooks/`` and
``.git/config`` (only if ``.git`` is a directory), an empty ``.envrc`` and empty
``.vscode/``, ``.agents/``, ``.agent/``, ``_agents/`` and ``_agent/`` directories. Existing entries,
including symlinks, are never touched; the launcher refuses symlinks afterwards.
"""

from __future__ import annotations

import json
import os
import stat
import sys

DIR_MODE = 0o755
FILE_MODE = 0o644
EMPTY_DIRS = (".vscode", ".agents", ".agent", "_agents", "_agent")  # mounts.PROTECTED_DIRS (stdlib only here)
_DIR_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC


def _lstat(name: str, dir_fd: int) -> os.stat_result | None:
    try:
        return os.stat(name, dir_fd=dir_fd, follow_symlinks=False)
    except FileNotFoundError:
        return None


def _mkdir_if_missing(name: str, dir_fd: int, created: list[str], label: str) -> None:
    if _lstat(name, dir_fd) is None:
        os.mkdir(name, DIR_MODE, dir_fd=dir_fd)
        created.append(label)


def _touch_if_missing(name: str, dir_fd: int, created: list[str], label: str) -> None:
    if _lstat(name, dir_fd) is None:
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC
        os.close(os.open(name, flags, FILE_MODE, dir_fd=dir_fd))
        created.append(label)


def create(workspace: str) -> list[str]:
    created: list[str] = []
    ws_fd = os.open(workspace, _DIR_FLAGS)
    try:
        _mkdir_if_missing(".git", ws_fd, created, ".git")
        git = _lstat(".git", ws_fd)
        if git is not None and stat.S_ISDIR(git.st_mode):
            git_fd = os.open(".git", _DIR_FLAGS, dir_fd=ws_fd)
            try:
                _mkdir_if_missing("hooks", git_fd, created, ".git/hooks")
                _touch_if_missing("config", git_fd, created, ".git/config")
            finally:
                os.close(git_fd)
        _touch_if_missing(".envrc", ws_fd, created, ".envrc")
        for name in EMPTY_DIRS:
            _mkdir_if_missing(name, ws_fd, created, name)
    finally:
        os.close(ws_fd)
    return created


def main(argv: list[str]) -> int:
    if len(argv) != 2 or not argv[1].startswith("/"):
        print("usage: placeholders.py /absolute/workspace", file=sys.stderr)
        return 2
    try:
        created = create(argv[1])
    except OSError as exc:
        print(f"placeholder creation failed: {exc.strerror}", file=sys.stderr)
        return 1
    print(json.dumps(created))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
