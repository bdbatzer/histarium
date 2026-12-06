"""Redacting a text in pieces gives exactly what redacting it whole gives, whatever the pieces."""

from __future__ import annotations

import json
import random
import re

import pytest

from src.security.redaction import REDACTED, Redactor
from src.tokens import mint_session_token

TOKEN = mint_session_token()
REDACTORS = [
    Redactor(literals=["hunter2-secret", "hunter2"], patterns=[re.compile(r"AKIA[0-9A-Z]{16}")]),
    Redactor(patterns=[re.compile(r"(?<=password: )\w{8}"), re.compile(r"\bkey-[a-f0-9]{6}\b"),
                       re.compile(r"^start"), re.compile(r"end$"), re.compile(r"(?m)^line-\d{1,3}"),
                       re.compile(r"tok(?=EN)")]),  # fmt: skip
    Redactor(env_vars=["DB_PASSWORD", "API_KEY"], literals=["s3cr3t"]),
    # Review N1: lookarounds nested in a lookbehind look right (or left) of where the lookbehind starts.
    Redactor(patterns=[re.compile(r"(?<=(?=KEY[0-9]{4}xyz))KEY[0-9]{4}"), re.compile(r"x(?<=x(?=SECRET))")]),
]
WORDS = ["KEY1234xyz", "KEY1234", "xSECRET", "x", "SECRET", "start ", "hunter2-secret", "hunter2", "AKIA",
         "ABCDEFGHIJKLMNOP", "password: ", "abcdefgh", "key-0a1b2c", "line-42", "\n", " ", "tokEN",
         "DB_PASSWORD=", "API_KEY = ", "x" * 50, "s3cr3t", TOKEN, "end"]


def _pieces(text: str, rng: random.Random) -> list[str]:
    cuts = sorted(rng.sample(range(1, len(text)), min(len(text) - 1, rng.randint(0, 40)))) if len(text) > 1 else []
    return [text[a:b] for a, b in zip([0, *cuts], [*cuts, len(text)], strict=True)]


@pytest.mark.parametrize("seed", range(300))
def test_any_split_gives_the_whole_text_redaction(seed: int) -> None:
    rng = random.Random(seed)
    redactor = REDACTORS[seed % len(REDACTORS)]
    text = "".join(rng.choice(WORDS) for _ in range(rng.randint(1, 80)))
    stream = redactor.stream()
    streamed = "".join(stream.feed(piece) for piece in _pieces(text, rng)) + stream.finish()
    assert streamed == redactor.redact(text)


def test_a_secret_split_over_many_tiny_pieces_and_a_huge_assignment_value() -> None:
    redactor = Redactor(literals=["hunter2-secret"], env_vars=["API_KEY"])
    value = "v" * 3_000_000  # a value far longer than any piece: replaced once, never held
    text = "a " + "x" * 2_000_000 + "hunter2-secret" + " API_KEY=" + value + " tail"
    stream = redactor.stream()
    out = []
    for start in range(0, len(text), 4093):  # pieces that cut the secret and the value anywhere
        out.append(stream.feed(text[start : start + 4093]))
    out.append(stream.finish())
    assert "".join(out) == "a " + "x" * 2_000_000 + REDACTED + " API_KEY=" + REDACTED + " tail"


def test_an_unbounded_pattern_cannot_be_streamed() -> None:
    with pytest.raises(ValueError, match="bounded reach"):
        Redactor(patterns=[re.compile(r"secret-\w+")]).stream()


@pytest.mark.parametrize(
    "pattern,text,expected",
    [
        (r"(?<=(?=KEY[0-9]{4}xyz))KEY[0-9]{4}", "a KEY1234xyz b", "a [REDACTED] b"),
        (r"x(?<=x(?=SECRET))", "axSECRET b", "a[REDACTED] b"),
    ],
)
def test_lookarounds_nested_in_a_lookbehind_are_redacted_at_every_split(pattern: str, text: str,
                                                                         expected: str) -> None:  # fmt: skip
    """Review N1: the reach of such a rule covered the left only, so a split before the lookahead's end leaked."""
    redactor = Redactor(patterns=[re.compile(pattern)])
    assert redactor.redact(text) == expected
    for cut in range(len(text) + 1):
        stream = redactor.stream()
        assert stream.feed(text[:cut]) + stream.feed(text[cut:]) + stream.finish() == expected, cut


@pytest.mark.parametrize("pattern", [r"\b(?=sk)", r"(?<=a)", r"a|"])
def test_an_empty_match_never_hangs_a_stream(pattern: str) -> None:
    """Review N2: rules are refused when they can match empty, and a step still always moves on."""
    redactor = Redactor(patterns=[re.compile(pattern)])
    text = "a sk ask " * 50
    rng = random.Random(7)
    for _ in range(20):
        stream = redactor.stream()
        assert "".join(stream.feed(piece) for piece in _pieces(text, rng)) + stream.finish() == redactor.redact(text)


def test_a_bounded_rule_redacts_the_whole_key_not_only_its_bounded_prefix() -> None:
    """Review N13: ``ghp_[A-Za-z0-9]{36}`` matches the first 36 characters; the tail of a longer key goes too."""
    redactor = Redactor(patterns=[re.compile(r"ghp_[A-Za-z0-9]{36}")])
    key = "ghp_" + "A" * 36 + "tailtailtail" + "x" * 100_000
    text = f"token: {key}\nnext line ghp_{'b' * 36}"
    expected = "token: [REDACTED]\nnext line [REDACTED]"
    assert redactor.redact(text) == expected
    rng = random.Random(3)
    for _ in range(30):
        stream = redactor.stream()
        assert "".join(stream.feed(piece) for piece in _pieces(text, rng)) + stream.finish() == expected


_ALPHABET = "ab1 \n"
_WEIGHTS = [8, 8, 2, 2, 1]  # mostly two letters, so generated rules match often


def _text(rng: random.Random, length: int) -> str:
    return "".join(rng.choices(_ALPHABET, weights=_WEIGHTS, k=length))


def _atom(rng: random.Random, depth: int, fixed: bool) -> str:
    """One random regex piece; *fixed*: of fixed width (inside a lookbehind)."""
    choices = ["lit", "lit", "lit", "class", "any", "esc", "assert", "look"]
    if depth < 2:
        choices += ["group", "lookbehind", "nested", "nested"] + ([] if fixed else ["alt", "repeat"])
    kind = rng.choice(choices)
    if kind == "lit":
        return re.escape(_text(rng, 1))
    if kind == "class":
        return rng.choice(["[ab]", "[^a ]", "[1b]", r"[\s1]"])
    if kind == "any":
        return "."
    if kind == "esc":
        return rng.choice([r"\d", r"\w", r"\s", r"\S", r"\W"])
    if kind == "assert":
        return rng.choice([r"\b", r"\B", "^", "$", r"\A", r"\Z"])
    if kind == "look":
        return "(?" + rng.choice(["=", "!"]) + _seq(rng, depth + 1, fixed=False) + ")"
    if kind == "lookbehind":
        return "(?" + rng.choice(["<=", "<!"]) + _seq(rng, depth + 1, fixed=True) + ")"
    if kind == "nested":  # a lookahead in a lookbehind (it reads right of the match) or the other way round
        if rng.random() < 0.5:
            return "(?<=" + _seq(rng, depth + 1, fixed=True) + "(?=" + _seq(rng, depth + 1, fixed=False) + "))"
        return "(?=" + _seq(rng, depth + 1, fixed=False) + "(?<=" + _seq(rng, depth + 1, fixed=True) + "))"
    if kind == "group":
        return "(" + rng.choice(["", "?:", "?>"]) + _seq(rng, depth + 1, fixed) + ")"
    if kind == "alt":
        return "(?:" + "|".join(_seq(rng, depth + 1, fixed) for _ in range(rng.randint(2, 3))) + ")"
    low = rng.randint(0, 2)
    lazy = rng.choice(["", "?", "+"])
    return "(?:" + _seq(rng, depth + 1, fixed) + "){" + f"{low},{low + rng.randint(0, 3)}" + "}" + lazy


def _seq(rng: random.Random, depth: int, fixed: bool) -> str:
    return "".join(_atom(rng, depth, fixed) for _ in range(rng.randint(1, 4)))


def _valid_rules(rng: random.Random, count: int) -> list[re.Pattern[str]]:
    from pydantic import ValidationError
    from shared_data.definitions import SecretRule

    rules: list[re.Pattern[str]] = []
    while len(rules) < count:
        pattern = rng.choice(["", "", "(?m)", "(?i)", "(?s)"]) + _seq(rng, 0, fixed=False)
        try:
            SecretRule.model_validate_json(json.dumps({"name": "r", "action": "warn", "regex": pattern}))
        except (ValidationError, re.error):
            continue
        rules.append(re.compile(pattern))
    return rules


def test_generated_valid_rules_stream_exactly_as_whole() -> None:
    """Review N1: any rule a definition accepts gives the same redaction in pieces as whole (fuzz)."""
    rng = random.Random(20261204)
    mismatches = []
    for case in range(6000):
        rules = _valid_rules(rng, rng.randint(1, 2))
        redactor = Redactor(patterns=rules)
        text = _text(rng, rng.randint(1, 120))
        expected = redactor.redact(text)
        stream = redactor.stream()
        got = "".join(stream.feed(piece) for piece in _pieces(text, rng)) + stream.finish()
        if got != expected:
            mismatches.append((case, [r.pattern for r in rules], text))
    assert mismatches == []
