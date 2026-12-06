"""Commit-log worker: ``python -I gitlog_worker.py <repo> <known> <start> <staged> <head|new> <MiB> <cpu s>``.

Runs in its own process, started by the git worker container's service
(``gitlog_service.py``), so that a hostile repository (a decompression bomb,
a pathological pack) can only exhaust this process, which has address-space
and CPU limits and a wall-clock timeout set by the parent. If a limit cannot
be set it reads nothing and fails: it never runs unlimited. It reads only the
confined copy the control plane made (``gitlog.py``): no symlinks, no
alternates, no ``commondir``, a minimal ``config``. It never runs ``git``.

Writes JSON lines (``shared_data/git_worker.py``, ``GitLogLine``): with ``new``, every commit reachable from the
start commits (``HEAD`` when the start file is empty) and from none of the known commits (the ids in the known
file that the copy holds), newest first, as the walk finds it, except the staged ones (walked through, not
sent): a ``commit`` line, then ``parents``, ``author`` and ``message`` lines in bounded pieces, each text whole;
then ``{"type": "done", "head": ...}``, or
``{"type": "error", ...}`` on any failure (the parent also reports a process that dies or runs out of time).
Imports only the standard library and dulwich.
"""

from __future__ import annotations

import json
import sys

TEXT_CHUNK = 64 * 1024  # shared_data.git_worker.GIT_TEXT_CHUNK (this process imports no Histarium code)
PARENTS_CHUNK = 1024  # shared_data.git_worker.GIT_PARENTS_CHUNK


class LimitError(Exception):
    pass


def _limit(memory_mib: int, cpu_seconds: int) -> None:
    """Set the address-space and CPU limits, or raise: a worker without them must not read anything."""
    try:
        import resource

        resource.setrlimit(resource.RLIMIT_AS, (memory_mib * 1024 * 1024, memory_mib * 1024 * 1024))
        resource.setrlimit(resource.RLIMIT_CPU, (cpu_seconds, cpu_seconds))
    except (ImportError, ValueError, OSError) as exc:
        raise LimitError(type(exc).__name__) from None


def _text(raw: bytes, *, newlines: bool) -> str:
    text = raw.decode("utf-8", errors="replace")
    keep = "\t\n" if newlines else "\t"
    return "".join(ch if ch >= " " or ch in keep else "�" for ch in text)


def _emit(line: dict[str, object]) -> None:
    sys.stdout.write(json.dumps(line) + "\n")
    sys.stdout.flush()


def _emit_text(kind: str, text: str) -> None:
    for start in range(0, len(text), TEXT_CHUNK):
        _emit({"type": kind, "text": text[start : start + TEXT_CHUNK]})


def _ids(path: str) -> list[bytes]:
    with open(path, "rb") as handle:
        return [line.strip() for line in handle if line.strip()]


def main(argv: list[str]) -> int:
    path, known_file, start_file, staged_file, mode = argv[1], argv[2], argv[3], argv[4], argv[5]
    try:
        _limit(int(argv[6]), int(argv[7]))
    except LimitError as exc:
        _emit({"type": "error", "error": f"the git worker could not limit its memory and CPU ({exc}); not read"})
        return 0
    try:
        from dulwich.objects import ObjectID
        from dulwich.repo import Repo

        repo = Repo(path)
        try:
            head: bytes | None = repo.head()
        except KeyError:  # an unborn branch: no commit yet
            head = None
        if mode == "new":
            store = repo.object_store
            start = [ObjectID(i) for i in _ids(start_file) if ObjectID(i) in store]
            include = start if _ids(start_file) else ([ObjectID(head)] if head is not None else [])
            exclude = [ObjectID(i) for i in _ids(known_file) if ObjectID(i) in store]
            staged = set(_ids(staged_file))
            for entry in repo.get_walker(include=include, exclude=exclude) if include else ():
                commit = entry.commit
                if commit.id in staged:
                    continue
                _emit({"type": "commit", "id": commit.id.decode("ascii"), "time": int(commit.commit_time),
                       "tz": int(commit.commit_timezone)})  # fmt: skip
                parents = [p.decode("ascii") for p in commit.parents]
                for first in range(0, len(parents), PARENTS_CHUNK):
                    _emit({"type": "parents", "ids": parents[first : first + PARENTS_CHUNK]})
                _emit_text("author", _text(commit.author or b"", newlines=False))
                _emit_text("message", _text(commit.message or b"", newlines=True))
        _emit({"type": "done", "head": head.decode("ascii") if head is not None else None})
    except MemoryError:
        _emit({"type": "error", "error": "reading the repository needed more memory than the git worker allows"})
    except Exception as exc:  # noqa: BLE001 - any failure is reported, never a partial log taken as complete
        _emit({"type": "error", "error": f"the repository could not be read ({type(exc).__name__})"})
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
