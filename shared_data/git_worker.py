"""Operator process -> git worker container: the new commits of one confined ``.git`` copy, as a stream.

The commit log is read with dulwich, a parser of workspace (sandbox-written) data, so it runs in a container of
its own under its own uid (roadmap step 4c): no network, no access to the state directory, the credentials or
any secret, and its scratch copies mounted read-only. The operator makes a confined copy of a workspace's
``.git`` under ``<jobs dir>/<job>/repo.git`` (``control_plane/src/workspace_files/gitlog.py``) and writes three
id lists beside it, one id per line: ``known``, the commits its run already recorded, ``start``, where to walk
from (empty: ``HEAD``), and ``staged``, the commits a walk that stopped part way already sent (walked through
again, not sent again). It connects to the worker's Unix socket (checking the worker's uid) and sends one
``GitLogRequest`` line.

With ``new`` the worker walks from the start commits, newest first, every commit reachable from them and from
none of the known ones (ids the copy does not hold are ignored), however many, as it goes: for each commit one
``GitCommitStart`` line, then its parents (``GitCommitParents``, any number of lines), its author and its message
(``GitCommitText``, any number of lines each), all whole, in pieces of at most ``GIT_TEXT_CHUNK`` characters and
``GIT_PARENTS_CHUNK`` ids, so every line stays under ``GIT_LINE_MAX_BYTES`` and nothing is ever cut. Newest first
means a walk that runs out of time has still sent commits: the operator keeps them and, next time, starts from
their parents it has not seen. The stream ends with one ``GitLogDone`` (naming ``HEAD``'s commit, or None for a
branch with no commit yet) or one ``GitLogFailed``. Without ``new`` it sends only the ``GitLogDone`` (the run's
first observation: what is there at the start is not new). The worker may be compromised by a hostile
repository, so each line is parsed with these strict models and treated as sandbox-written text, and the order
of the lines is checked by the operator.
"""

from __future__ import annotations

from typing import Annotated, Literal

from pydantic import Field, StringConstraints

from .common import ContractModel

GIT_TEXT_CHUNK = 64 * 1024  # characters of an author or a message per line
GIT_PARENTS_CHUNK = 1024  # parent ids per line
GIT_LINE_MAX_BYTES = 1024 * 1024  # one JSON line: a text chunk is at most 12 bytes per character escaped
GIT_ERROR_MAX = 512

JobId = Annotated[str, StringConstraints(pattern=r"^[0-9a-f]{32}$")]
CommitId = Annotated[str, StringConstraints(pattern=r"^[0-9a-f]{40}(?:[0-9a-f]{24})?$")]


class GitLogRequest(ContractModel):
    job: JobId
    new: bool  # the commits reachable from the start ones and from no known one (false: only HEAD's commit)
    timeout_seconds: Annotated[int, Field(ge=1, le=120)]  # CPU and wall-clock limit of the dulwich process


class GitCommitStart(ContractModel):
    type: Literal["commit"]
    id: CommitId
    time: Annotated[int, Field(ge=-(2**40), le=2**40)]
    tz: Annotated[int, Field(ge=-86_400, le=86_400)]


class GitCommitParents(ContractModel):
    type: Literal["parents"]
    ids: Annotated[tuple[CommitId, ...], Field(min_length=1, max_length=GIT_PARENTS_CHUNK)]


class GitCommitText(ContractModel):
    type: Literal["author", "message"]
    text: Annotated[str, StringConstraints(min_length=1, max_length=GIT_TEXT_CHUNK)]


class GitLogDone(ContractModel):
    type: Literal["done"]
    head: CommitId | None  # HEAD's commit; None when its branch has no commit yet


class GitLogFailed(ContractModel):
    type: Literal["error"]
    error: Annotated[str, StringConstraints(min_length=1, max_length=GIT_ERROR_MAX)]  # why it could not be read


GitLogLine = Annotated[
    GitCommitStart | GitCommitParents | GitCommitText | GitLogDone | GitLogFailed, Field(discriminator="type")
]
