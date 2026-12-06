"""Redaction of secrets before anything is written to a log or an event.

A ``Redactor`` replaces, in order: literal secrets (longest first), matches of
secret-rule patterns, each extended over the rest of the run of non-space
characters it ends in (a rule must match a bounded length, so ``ghp_[A-Za-z0-9]{36}``
would otherwise leave the tail of a longer key), the value of ``NAME=value``
assignments for protected environment variables, and anything shaped like a
Histarium session token. The result is safe to log; it is not a guarantee that
no secret survives (an encoded or split secret will).

``Redactor.stream()`` redacts a text given in pieces of any size and gives exactly what ``redact`` gives for the
whole text, holding only a bounded window. Every step is a pattern of bounded reach: literals, token shapes and the
assignment's name and ``=`` are, and secret-rule regexes must be (``shared_data.definitions.regex_reach``, checked
when a definition is loaded). A step decides a position only once it holds every character a match starting there
could examine (``right``), and keeps ``left`` decided characters as context, so no match is split or missed. The
value of a protected ``NAME=value`` and the rest of a rule match's non-space run (of any length) are replaced as one
``[REDACTED]`` and skipped as they stream by, never held (the last ``left`` skipped characters stay as context).
An empty match (refused for rules, ``SecretRule``) is replaced and the next character kept, so a step always moves
on.
"""

from __future__ import annotations

import re
from collections.abc import Callable, Iterable

from shared_data.definitions import regex_reach

from ..tokens import TOKEN_PATTERN

REDACTED = "[REDACTED]"
ASSIGNMENT_SPACE = r"\s{0,16}"  # around ``=`` in ``NAME = value``: bounded, so a stream can decide it
Repl = Callable[[re.Match[str]], str]


def _redacted(_match: re.Match[str]) -> str:
    return REDACTED


class _Step:
    """One substitution over a stream (``_substitute`` over the whole text, in pieces)."""

    def __init__(self, pattern: re.Pattern[str], repl: Repl, *, skip_value: bool = False) -> None:
        reach = regex_reach(pattern.pattern, pattern.flags)
        if reach is None:  # secret-rule regexes are validated bounded when a definition is loaded
            raise ValueError(f"pattern {pattern.pattern!r} has no bounded reach and cannot be redacted in pieces")
        self.pattern, self.repl = pattern, repl
        self.left, self.right = reach
        self.skip_value = skip_value  # after a match, drop the following non-space run (a value, a key's tail)
        self.skipping = False
        self.buf = ""
        self.pos = 0  # everything in buf before this index is decided and was emitted (or skipped)

    def feed(self, text: str, *, final: bool = False) -> str:
        self.buf += text
        out: list[str] = []
        while True:
            if self.skipping:  # inside a value: drop it up to the first whitespace
                while self.pos < len(self.buf) and not self.buf[self.pos].isspace():
                    self.pos += 1
                if self.pos == len(self.buf) and not final:  # it may go on in the next piece
                    break
                self.skipping = False
            limit = len(self.buf) + 1 if final else len(self.buf) - self.right  # positions decidable now
            match = self.pattern.search(self.buf, self.pos)
            if match is None or match.start() >= limit:
                commit = max(self.pos, min(limit, len(self.buf)))
                out.append(self.buf[self.pos : commit])
                self.pos = commit
                break
            out += [self.buf[self.pos : match.start()], self.repl(match)]
            if match.end() > match.start():
                self.pos, self.skipping = match.end(), self.skip_value
            elif match.start() == len(self.buf):  # an empty match at the very end (final)
                self.pos = len(self.buf)
                break
            else:  # an empty match: keep the next character, as _substitute does
                out.append(self.buf[match.start()])
                self.pos = match.start() + 1
        drop = max(0, self.pos - self.left)  # keep the context a later match may look back on
        self.buf, self.pos = self.buf[drop:], self.pos - drop
        return "".join(out)


def _substitute(pattern: re.Pattern[str], repl: Repl, text: str, *, skip_value: bool) -> str:
    """``pattern.sub(repl, text)``, each match extended over the following non-space run if *skip_value*; an empty
    match is replaced and the next character kept. Exactly what a ``_Step`` gives for the text in pieces."""
    out: list[str] = []
    pos = 0
    while (match := pattern.search(text, pos)) is not None:
        out += [text[pos : match.start()], repl(match)]
        if match.end() == match.start():
            if match.start() == len(text):
                pos = len(text)
                break
            out.append(text[match.start()])
            pos = match.start() + 1
            continue
        pos = match.end()
        if skip_value:
            while pos < len(text) and not text[pos].isspace():
                pos += 1
    out.append(text[pos:])
    return "".join(out)


class StreamRedaction:
    """``Redactor.redact`` over a text given in pieces: ``feed`` each piece, then ``finish``."""

    def __init__(self, steps: list[_Step]) -> None:
        self._steps = steps

    def feed(self, text: str) -> str:
        for step in self._steps:
            text = step.feed(text)
        return text

    def finish(self) -> str:
        text = ""
        for step in self._steps:
            text = step.feed(text, final=True)
        return text


class Redactor:
    def __init__(
        self,
        *,
        literals: Iterable[str] = (),
        patterns: Iterable[re.Pattern[str]] = (),
        env_vars: Iterable[str] = (),
    ) -> None:
        self._literals = tuple(sorted({value for value in literals if value}, key=len, reverse=True))
        self._patterns = tuple(patterns)
        self._env_vars = tuple(sorted(set(env_vars)))
        self._assignment = (
            re.compile(r"\b(" + "|".join(re.escape(name) for name in self._env_vars) + r")(" + ASSIGNMENT_SPACE
                       + r"\+?=" + ASSIGNMENT_SPACE + r")(\S+)")
            if self._env_vars
            else None
        )

    def merged(self, other: Redactor) -> Redactor:
        """A redactor that removes everything either of the two would."""
        return Redactor(
            literals=self._literals + other._literals,
            patterns=self._patterns + other._patterns,
            env_vars=self._env_vars + other._env_vars,
        )

    def redact(self, text: str) -> str:
        for literal in self._literals:
            if literal in text:
                text = text.replace(literal, REDACTED)
        for pattern in self._patterns:
            text = _substitute(pattern, _redacted, text, skip_value=True)
        if self._assignment is not None:
            text = self._assignment.sub(lambda m: m.group(1) + m.group(2) + REDACTED, text)
        return TOKEN_PATTERN.sub(REDACTED, text)

    __call__ = redact

    def stream(self) -> StreamRedaction:
        """The same redaction over a text given in pieces, holding a bounded window (module docstring)."""
        steps = [_Step(re.compile(re.escape(literal)), _redacted) for literal in self._literals]
        steps += [_Step(pattern, _redacted, skip_value=True) for pattern in self._patterns]
        if self._assignment is not None:
            name_and_equals = re.compile(self._assignment.pattern.removesuffix(r"(\S+)") + r"(?=\S)")
            steps.append(_Step(name_and_equals, lambda m: m.group(1) + m.group(2) + REDACTED, skip_value=True))
        steps.append(_Step(TOKEN_PATTERN, _redacted))
        return StreamRedaction(steps)


NO_SECRETS = Redactor()
"""Redacts session-token-shaped strings only."""
