"""Histarium's cross-component contracts. Copied into both images and used by the host launcher.

Every model is Pydantic v2, strict, closed (``extra="forbid"``), frozen and
size-bounded; see ``common.ContractModel``. Validation lives in the models.

Modules
    ``common``             base model, slugs/ids, ``Harness``, ``ModelProvider``,
                           hostname validation, ``EventSource`` (provenance).
    ``definitions``        ``sandbox.yaml`` schema (``ProjectDefinition``), the
                           pure workspace resolver and ``allowed_providers``.
    ``definition_loader``  safe YAML loading from the definitions root and the
                           shared-workspace check (needs PyYAML; not imported in
                           the sandbox image).
    ``launcher``           control plane -> host launcher Unix-socket protocol.
    ``sessions``           control plane <-> session runner: session commands,
                           terminal-stream framing, hook status events.
    ``operator_api``       control plane <-> browser views: projects, sessions,
                           approvals, security events, stop, attachments, files/diff.
    ``runner_auth``        control plane <-> session runner HMAC challenge-response
                           (nonce, request MAC, runner proof).
    ``runs``               runs and their recorded timelines (operator API views).
    ``control_plane_rpc``  sandbox-facing proxy -> operator process RPC across the
                           control plane's privilege split (roadmap step 4c).
    ``git_worker``         operator process -> git worker container (the commit log
                           of a confined ``.git`` copy).

Session proxy tokens are opaque random strings issued and checked by the
control plane (``control_plane/src/tokens.py``); only their shape is a
contract (``sessions.StartSession.session_token``).

Tests: ``(cd control_plane && uv run python -m pytest ../shared_data/tests)``;
the same suite also runs in the sandbox environment (loader tests skip there).
"""
