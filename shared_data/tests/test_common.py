from __future__ import annotations

from datetime import datetime, timezone

import pytest
from pydantic import TypeAdapter, ValidationError

from shared_data.common import (
    Hostname,
    OpaqueId,
    Slug,
    Timestamp,
    is_slug,
    new_opaque_id,
    normalize_hostname,
)

_HOST = TypeAdapter(Hostname)


@pytest.mark.parametrize(
    "value, expected",
    [
        ("pypi.org", "pypi.org"),
        ("Files.PythonHosted.ORG", "files.pythonhosted.org"),
        ("a-b.example-site.co.uk", "a-b.example-site.co.uk"),
        ("xn--bcher-kva.de", "xn--bcher-kva.de"),
        ("example.xn--p1ai", "example.xn--p1ai"),
        ("1password.com", "1password.com"),
    ],
)
def test_hostname_accepts_and_lowercases(value: str, expected: str) -> None:
    assert normalize_hostname(value) == expected
    assert _HOST.validate_python(value) == expected


@pytest.mark.parametrize(
    "value",
    [
        "",
        "a" * 254,
        # IP literals in several spellings
        "127.0.0.1",
        "10.0.0.1",
        "169.254.169.254",
        "127.1",
        "0x7f.0.0.1",
        "2130706433",
        "::1",
        "[::1]",
        "fe80::1%eth0",
        # wildcards, ports, schemes, paths, userinfo, whitespace
        "*.example.com",
        "example.com:443",
        "https://example.com",
        "example.com/path",
        "user@example.com",
        "exa mple.com",
        " example.com",
        # trailing dot, single label, bad labels, non-ASCII
        "example.com.",
        "intranet",
        "control-plane",
        "-bad.example.com",
        "bad-.example.com",
        "under_score.example.com",
        "a..b.com",
        ("a" * 64) + ".com",
        "bücher.de",
        # local, internal and tailnet names
        "localhost",
        "foo.localhost",
        "printer.local",
        "metadata.google.internal",
        "host.docker.internal",
        "nas.lan",
        "router.home.arpa",
        "1.0.0.127.in-addr.arpa",
        "my-mac.tail1234.ts.net",
        "box.beta.tailscale.net",
        "127.0.0.1.nip.io",
        "10.0.0.1.sslip.io",
        "app.localtest.me",
        "site.test",
        "foo.onion",
    ],
)
def test_hostname_rejections(value: str) -> None:
    with pytest.raises(ValueError):
        normalize_hostname(value)
    with pytest.raises(ValidationError):
        _HOST.validate_python(value)


def test_hostname_error_does_not_echo_input() -> None:
    with pytest.raises(ValidationError) as excinfo:
        _HOST.validate_python("secret-value.internal", strict=True)
    # TypeAdapter on a bare type has no model config; the message itself must not repeat the input.
    assert all("secret-value" not in error["msg"] for error in excinfo.value.errors())


@pytest.mark.parametrize("value", ["a", "fish-finder", "p1", "a" * 32])
def test_slug_accepts(value: str) -> None:
    assert is_slug(value)
    assert TypeAdapter(Slug).validate_python(value) == value


@pytest.mark.parametrize("value", ["", "-a", "a-", "A", "a_b", "a.b", "../x", "a/b", "a" * 33, "é"])
def test_slug_rejects(value: str) -> None:
    assert not is_slug(value)
    with pytest.raises(ValidationError):
        TypeAdapter(Slug).validate_python(value)


def test_new_opaque_id_is_valid_and_unique() -> None:
    ids = {new_opaque_id() for _ in range(100)}
    assert len(ids) == 100
    adapter = TypeAdapter(OpaqueId)
    for value in ids:
        assert adapter.validate_python(value) == value


@pytest.mark.parametrize("value", ["short", "../../etc", "a/b/c/d/e/f", "UPPERCASE-ID-1234", "x" * 65, "-leading-dash"])
def test_opaque_id_rejects(value: str) -> None:
    with pytest.raises(ValidationError):
        TypeAdapter(OpaqueId).validate_python(value)


def test_timestamp_requires_timezone() -> None:
    adapter = TypeAdapter(Timestamp)
    assert adapter.validate_python(datetime(2026, 11, 13, tzinfo=timezone.utc))
    with pytest.raises(ValidationError):
        adapter.validate_python(datetime(2026, 11, 13))
