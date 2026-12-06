from __future__ import annotations

import json
import re

import pytest
from shared_data.common import ModelProvider
from shared_data.definitions import SecretRule, SecretRuleAction

from src.security.redaction import REDACTED, Redactor
from src.security.secret_scanner import (
    SecretLayer,
    build_secret_policy,
    command_sets_env_var,
    credential_rule,
    most_severe,
)
from src.tokens import mint_session_token


def rule(name: str, action: str, **matcher: str) -> SecretRule:
    return SecretRule.model_validate_json(json.dumps({"name": name, "action": action, **matcher}))


def _scan(policy, payload: object) -> list[str]:
    body = json.dumps(payload).encode()
    return [m.rule_name for m in policy.scan(body.decode(), body)]


def test_plain_text_mention_is_not_a_shell_assignment() -> None:
    policy = build_secret_policy(project=[rule("bridge", "stop_sandbox", shell_sets="BRIDGE_AUTH_SECRET")])
    payload = {"messages": [{"role": "user", "content": "why is `export BRIDGE_AUTH_SECRET=123` dangerous?"}]}
    assert _scan(policy, payload) == []


def test_nested_command_field_is_detected() -> None:
    policy = build_secret_policy(project=[rule("bridge", "stop_sandbox", shell_sets="BRIDGE_AUTH_SECRET")])
    payload = {"messages": [{"content": [{"type": "tool_use", "input": {"command": "export BRIDGE_AUTH_SECRET=1"}}]}]}
    assert _scan(policy, payload) == ["bridge"]


def test_command_in_json_encoded_arguments_is_detected() -> None:
    policy = build_secret_policy(project=[rule("bridge", "block", shell_sets="BRIDGE_AUTH_SECRET")])
    arguments = json.dumps({"command": "env FOO=1 BRIDGE_AUTH_SECRET=123 printf ok"})
    assert _scan(policy, {"tool_calls": [{"function": {"arguments": arguments}}]}) == ["bridge"]


@pytest.mark.parametrize(
    "command,expected",
    [
        ("export TOKEN=x", True),
        ("TOKEN=x make", True),
        ("declare -x TOKEN=x", True),
        ("declare +x TOKEN=x", False),
        ("env -i TOKEN=x sh", True),
        ("echo TOKEN=x", False),
        ("export OTHER=x; export TOKEN", True),
    ],
)
def test_command_sets_env_var(command: str, expected: bool) -> None:
    assert command_sets_env_var(command, "TOKEN") is expected


def test_contains_and_regex_rules() -> None:
    policy = build_secret_policy(
        project=[
            rule("literal", "warn", contains="bridge-auth-secret-value-1234"),
            rule("gitlab", "block", regex=r"glpat-[A-Za-z0-9\-_]{20,64}"),
        ]
    )
    text = "x bridge-auth-secret-value-1234 y glpat-6337ff461c94fd3fa32ba3b1ff4125"
    assert sorted(m.rule_name for m in policy.scan(text)) == ["gitlab", "literal"]
    assert policy.scan("nothing here") == []


def test_most_severe_action_wins_across_layers() -> None:
    policy = build_secret_policy(
        credentials=[rule("cred", "warn", contains="shared-secret-0001")],
        project=[rule("proj", "stop_sandbox", contains="shared-secret-0001")],
    )
    matches = policy.scan("shared-secret-0001")
    found = {(m.rule_name, m.layer) for m in matches}
    assert found == {("cred", SecretLayer.CREDENTIAL), ("proj", SecretLayer.PROJECT)}
    assert most_severe(matches) is SecretRuleAction.STOP_SANDBOX
    assert most_severe([]) is None


def test_credential_rules_stop_the_sandbox() -> None:
    credential = credential_rule(ModelProvider.ANTHROPIC, "sk-ant-oat01-abcdefgh")
    policy = build_secret_policy(credentials=[credential])
    [match] = policy.scan("leak: sk-ant-oat01-abcdefgh")
    assert match.layer is SecretLayer.CREDENTIAL and match.action is SecretRuleAction.STOP_SANDBOX


def test_policy_redactor_covers_every_matcher() -> None:
    policy = build_secret_policy(
        credentials=[credential_rule(ModelProvider.ANTHROPIC, "sk-ant-oat01-abcdefgh")],
        project=[rule("db", "warn", shell_sets="DB_PASSWORD"), rule("aws", "block", regex="AKIA[0-9A-Z]{16}")],
    )
    token = mint_session_token()
    text = f"AKIAABCDEFGHIJKLMNOP sk-ant-oat01-abcdefgh DB_PASSWORD=hunter2 {token}"
    redacted = policy.redactor.redact(text)
    for secret in ("AKIAABCDEFGHIJKLMNOP", "sk-ant-oat01-abcdefgh", "hunter2", token):
        assert secret not in redacted
    assert redacted.count(REDACTED) == 4


def test_redactor_merge_and_longest_literal_first() -> None:
    merged = Redactor(literals=["abcd"]).merged(Redactor(literals=["abcdef"], patterns=[re.compile("x+y")]))
    assert merged.redact("abcdef abcd xxy") == f"{REDACTED} {REDACTED} {REDACTED}"
