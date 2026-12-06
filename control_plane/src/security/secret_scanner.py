"""Secret scanning of model requests: the most severe action wins.

Two sources (``SecretLayer``), all using the matcher shape of ``shared_data.definitions.SecretRule``:

1. ``credential``: a fixed internal tripwire, not a configurable rule. Every
   upstream credential the control plane holds is added automatically as a
   literal ``contains`` rule with action ``stop_sandbox`` (those credentials
   never enter a sandbox, so a match means a breach);
2. ``project``: the sandbox's ``secret_rules`` from its definition snapshot.
   There are no global rules; anything the sandbox's rules do not cover may escape.

Matchers:

- ``contains``: literal substring of the decoded text;
- ``regex``: Python ``re`` search over the decoded text;
- ``shell_sets``: a shell command (from ``command``/``cmd`` fields of the JSON
  body, also inside JSON-encoded tool arguments) that sets or exports the
  named environment variable.

``SecretPolicy.scan`` returns every matching rule; ``most_severe`` picks the
action to apply (``SECRET_RULE_ACTION_SEVERITY``). ``scan_request`` is what
the model proxy uses: it scans the request target, the raw body text, every
string value and key of the parsed JSON body *after* JSON unescaping (so
``\u0041KIA...`` cannot hide ``AKIA...``) and every forwarded header as
``name: value``. What the actions do is the
model proxy's job (``sandbox_facing/model_proxy.py``). The policy also builds
the ``Redactor`` for its literals and patterns so logs and events never carry a
matched secret. Scanning is a tripwire: it cannot stop encoded or transformed
exfiltration of data the sandbox can read.
"""

from __future__ import annotations

import json
import re
import shlex
from collections.abc import Iterable, Iterator, Sequence
from dataclasses import dataclass
from enum import StrEnum
from typing import Any

from shared_data.common import ModelProvider
from shared_data.definitions import SECRET_RULE_ACTION_SEVERITY, SecretRule, SecretRuleAction

from .redaction import Redactor

_COMMAND_FIELD_NAMES = frozenset({"command", "cmd"})
_JSON_STRING_FIELD_NAMES = frozenset({"arguments", "input", "tool_input"})
_SHELL_ASSIGNMENT_RE = re.compile(r"^([A-Za-z_][A-Za-z0-9_]*)(?:\+)?=")
_SHELL_CONTROL_CHARS = frozenset(";&|()")


class SecretLayer(StrEnum):
    CREDENTIAL = "credential"
    PROJECT = "project"


@dataclass(frozen=True)
class SecretMatch:
    rule_name: str
    action: SecretRuleAction
    layer: SecretLayer


@dataclass(frozen=True)
class _CompiledRule:
    rule: SecretRule
    layer: SecretLayer
    pattern: re.Pattern[str] | None

    def matches(self, text: str, commands: tuple[str, ...]) -> bool:
        if self.rule.contains is not None:
            return self.rule.contains in text
        if self.pattern is not None:
            return self.pattern.search(text) is not None
        assert self.rule.shell_sets is not None
        return any(command_sets_env_var(command, self.rule.shell_sets) for command in commands)


def credential_rule_name(provider: ModelProvider) -> str:
    """The name of the credential tripwire's rule for *provider* (what a ``stop_sandbox`` match reports)."""
    return f"cp-credential-{provider.value}"


CREDENTIAL_RULE_NAMES = frozenset(credential_rule_name(provider) for provider in ModelProvider)


def credential_rule(provider: ModelProvider, value: str) -> SecretRule:
    """The automatic literal rule for one upstream credential the control plane holds."""
    return SecretRule(name=credential_rule_name(provider), action=SecretRuleAction.STOP_SANDBOX, contains=value)


class SecretPolicy:
    """An immutable, compiled set of layered rules."""

    def __init__(self, rules: Iterable[tuple[SecretRule, SecretLayer]]) -> None:
        self._rules = tuple(
            _CompiledRule(rule, layer, re.compile(rule.regex) if rule.regex is not None else None)
            for rule, layer in rules
        )
        self.redactor = Redactor(
            literals=[c.rule.contains for c in self._rules if c.rule.contains is not None],
            patterns=[c.pattern for c in self._rules if c.pattern is not None],
            env_vars=[c.rule.shell_sets for c in self._rules if c.rule.shell_sets is not None],
        )

    def __len__(self) -> int:
        return len(self._rules)

    def scan(self, text: str, body: bytes | None = None) -> list[SecretMatch]:
        """Every rule that matches *text*; shell commands are read from the JSON *body* (or *text*)."""
        if not self._rules:
            return []
        commands = extract_payload_commands(body if body is not None else text.encode("utf-8"))
        return self._matches(text, commands)

    def scan_request(
        self, *, target: str, body: bytes, payload: Any, headers: Iterable[tuple[str, str]]
    ) -> list[SecretMatch]:
        """Every rule matching a model request: target, raw body, decoded JSON strings and keys, headers.

        *payload* is the already parsed JSON body (``None`` for an empty body).
        """
        if not self._rules:
            return []
        parts = [target, body.decode("utf-8", errors="replace")]
        if payload is not None:
            parts.extend(json_text_parts(payload))
        parts.extend(f"{name}: {value}" for name, value in headers)
        commands = tuple(iter_payload_commands(payload)) if payload is not None else ()
        return self._matches("\n".join(parts), commands)

    def _matches(self, text: str, commands: tuple[str, ...]) -> list[SecretMatch]:
        return [
            SecretMatch(c.rule.name, c.rule.action, c.layer) for c in self._rules if c.matches(text, commands)
        ]


def build_secret_policy(
    *,
    credentials: Sequence[SecretRule] = (),
    project: Sequence[SecretRule] = (),
) -> SecretPolicy:
    return SecretPolicy(
        [(rule, SecretLayer.CREDENTIAL) for rule in credentials]
        + [(rule, SecretLayer.PROJECT) for rule in project]
    )


def most_severe(matches: Iterable[SecretMatch]) -> SecretRuleAction | None:
    actions = {match.action for match in matches}
    for action in SECRET_RULE_ACTION_SEVERITY:
        if action in actions:
            return action
    return None


# ---------------------------------------------------------------------------
# Payload command extraction
# ---------------------------------------------------------------------------


class DuplicateKeyError(ValueError):
    """A JSON object names one key twice: parsers disagree which value counts, so the body is refused."""


def _no_duplicates(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result = dict(pairs)
    if len(result) != len(pairs):
        seen: set[str] = set()
        key = next(k for k, _v in pairs if k in seen or seen.add(k))  # type: ignore[func-returns-value]
        raise DuplicateKeyError(f"duplicate JSON key {key[:64]!r}")
    return result


def parse_json(body: bytes) -> Any:
    """The parsed JSON body; raises ``ValueError`` if it is not JSON (or nested too deeply to parse), and
    ``DuplicateKeyError`` if any object repeats a key (the scanner and the provider could read different values)."""
    try:
        return json.loads(body, object_pairs_hook=_no_duplicates)
    except RecursionError:
        raise ValueError("JSON nested too deeply") from None
    except (json.JSONDecodeError, UnicodeDecodeError) as exc:
        raise ValueError(str(exc)) from None


def extract_payload_commands(body: bytes) -> tuple[str, ...]:
    try:
        payload = parse_json(body)
    except ValueError:
        return ()
    return tuple(iter_payload_commands(payload))


def json_text_parts(payload: Any) -> Iterator[str]:
    """Every string value and object key in a parsed JSON payload (iterative: no recursion limit)."""
    stack = [payload]
    while stack:
        item = stack.pop()
        if isinstance(item, str):
            yield item
        elif isinstance(item, dict):
            for key, value in item.items():
                yield str(key)
                stack.append(value)
        elif isinstance(item, list):
            stack.extend(item)


def iter_payload_commands(payload: Any) -> Iterator[str]:
    """Yield shell command strings from a JSON payload (iterative, also inside JSON-encoded tool arguments)."""
    stack = [payload]
    embedded = 0
    while stack:
        item = stack.pop()
        if isinstance(item, dict):
            for key, value in item.items():
                if key in _COMMAND_FIELD_NAMES and isinstance(value, str):
                    yield value
                    continue
                if key in _JSON_STRING_FIELD_NAMES and isinstance(value, str) and embedded < _MAX_EMBEDDED:
                    nested = _embedded_payload(value)
                    if nested is not None:
                        embedded += 1
                        stack.append(nested)
                stack.append(value)
        elif isinstance(item, list):
            stack.extend(reversed(item))


_MAX_EMBEDDED = 1000


def _embedded_payload(value: str) -> Any:
    stripped = value.strip()
    if not stripped or stripped[0] not in "{[":
        return None
    try:
        return json.loads(value)
    except (json.JSONDecodeError, RecursionError):
        return None


# ---------------------------------------------------------------------------
# Shell command analysis — generalized to any env var
# ---------------------------------------------------------------------------


def command_sets_env_var(command: str, var_name: str) -> bool:
    """Check whether a shell command sets or exports the named environment variable."""
    try:
        tokens = _shell_tokens(command)
    except ValueError:
        return False

    simple_command: list[str] = []
    for token in [*tokens, ";"]:
        if _is_shell_command_boundary(token):
            if _simple_command_sets_env_var(simple_command, var_name):
                return True
            simple_command = []
            continue
        simple_command.append(token)
    return False


def _shell_tokens(command: str) -> list[str]:
    lexer = shlex.shlex(command, posix=True, punctuation_chars=";&|()")
    lexer.whitespace_split = True
    lexer.commenters = "#"
    return list(lexer)


def _is_shell_command_boundary(token: str) -> bool:
    return bool(token) and all(char in _SHELL_CONTROL_CHARS for char in token)


def _simple_command_sets_env_var(tokens: list[str], var_name: str) -> bool:
    if not tokens:
        return False

    index = 0
    while index < len(tokens):
        assignment_name = _shell_assignment_name(tokens[index])
        if assignment_name is None:
            break
        if assignment_name == var_name:
            return True
        index += 1

    if index >= len(tokens):
        return False

    command_name = tokens[index]
    args = tokens[index + 1 :]
    if command_name == "export":
        return _export_args_reference_var(args, var_name)
    if command_name == "env":
        return _env_args_set_var(args, var_name)
    if command_name in {"declare", "typeset"}:
        return _declare_args_export_var(args, var_name)
    return False


def _shell_assignment_name(token: str) -> str | None:
    match = _SHELL_ASSIGNMENT_RE.match(token)
    if match is None:
        return None
    return match.group(1)


def _export_args_reference_var(args: list[str], var_name: str) -> bool:
    for arg in args:
        if arg == "--" or arg.startswith("-"):
            continue
        assignment_name = _shell_assignment_name(arg)
        if assignment_name == var_name or arg == var_name:
            return True
    return False


def _env_args_set_var(args: list[str], var_name: str) -> bool:
    end_of_options = False
    for arg in args:
        if not end_of_options and arg == "--":
            end_of_options = True
            continue

        assignment_name = _shell_assignment_name(arg)
        if assignment_name is not None:
            if assignment_name == var_name:
                return True
            continue

        if not end_of_options and arg.startswith("-"):
            continue
        break
    return False


def _declare_args_export_var(args: list[str], var_name: str) -> bool:
    exporting = False
    for arg in args:
        if arg == "--":
            continue
        if arg.startswith("-") or arg.startswith("+"):
            if "x" in arg[1:]:
                exporting = not arg.startswith("+")
            continue

        assignment_name = _shell_assignment_name(arg)
        if exporting and (assignment_name == var_name or arg == var_name):
            return True
    return False
