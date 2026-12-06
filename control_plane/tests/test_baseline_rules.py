"""The suggested rules in the admin guide's demo sandbox.yaml catch every Anthropic credential shape.

Regression: OAuth tokens (``sk-ant-oat01-``) were once missed. There are no global rules any more; the
admin guide's demo definition carries the suggestions, so this checks them where they live.
"""

from __future__ import annotations

import json
import re
from pathlib import Path

import yaml
from shared_data.definitions import SecretRule

ADMIN_GUIDE = Path(__file__).resolve().parents[2] / "docs" / "admin-guide.md"


def _demo_rules() -> list[dict]:
    text = ADMIN_GUIDE.read_text()
    block = text.split("sandbox.yaml >/dev/null <<'EOF'\n", 1)[1].split("\nEOF", 1)[0]
    return yaml.safe_load(block)["secret_rules"]


def _anthropic_rule() -> re.Pattern[str]:
    [rule] = [r for r in _demo_rules() if r["name"] == "anthropic-key"]
    return re.compile(rule["regex"])


def test_suggested_rules_are_valid_definitions() -> None:
    rules = [SecretRule.model_validate_json(json.dumps(r)) for r in _demo_rules()]
    assert {r.name for r in rules} == {"anthropic-key", "aws-access-key", "private-key"}
    assert all(r.action.value == "block" for r in rules)


def test_anthropic_rule_matches_every_credential_kind() -> None:
    rule = _anthropic_rule()
    body = "A" * 40
    for kind in ("api03", "admin01", "oat01", "ort01"):
        assert rule.search(f"my key is sk-ant-{kind}-{body} ok"), kind


def test_anthropic_rule_ignores_short_or_unrelated_text() -> None:
    rule = _anthropic_rule()
    assert not rule.search("sk-ant- is the prefix of an Anthropic key")
    assert not rule.search("sk-ant-oat01-short")
