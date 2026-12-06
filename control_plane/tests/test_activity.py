from __future__ import annotations

import json

from src.observability.activity import ActivityLogger
from src.observability.proxy_activity import parse_request
from src.security.redaction import Redactor


async def test_tool_result_is_attached_to_its_tool_call(tmp_path) -> None:
    logger = ActivityLogger(tmp_path)
    tool_response = {
        "model": "claude-sonnet-4-6",
        "content": [{"type": "tool_use", "id": "toolu_001", "name": "bash", "input": {"command": "ls"}}],
    }
    await logger.record_proxy_response(
        sandbox="alpha", session_id="session-0001", provider="anthropic",
        content_type="application/json", body=json.dumps(tool_response).encode(),
    )  # fmt: skip
    request = {
        "messages": [
            {"role": "user", "content": [{"type": "tool_result", "tool_use_id": "toolu_001", "content": "ok"}]}
        ]
    }
    await logger.record_proxy_request(
        sandbox="alpha", session_id="session-0001", provider="anthropic", body=json.dumps(request).encode()
    )
    await logger.record_proxy_request(  # re-sent history is not logged twice
        sandbox="alpha", session_id="session-0001", provider="anthropic", body=json.dumps(request).encode()
    )
    await logger.record_proxy_response(
        sandbox="alpha", session_id="session-0001", provider="anthropic", content_type="application/json",
        body=json.dumps({"model": "claude-sonnet-4-6", "content": [{"type": "text", "text": "done"}]}).encode(),
    )  # fmt: skip
    entries = await logger.read_recent()
    tools = [e for e in entries if e["type"] == "tool"]
    messages = [e for e in entries if e["type"] == "message"]
    assert len(tools) == 1
    assert tools[0]["details"] == "bash: ok"
    assert tools[0]["tool_input"] == "$ ls"
    assert tools[0]["session_id"] == "session-0001" and tools[0]["sandbox"] == "alpha"
    assert [m["details"] for m in messages] == ["done"]


async def test_entries_are_redacted_before_writing(tmp_path) -> None:
    logger = ActivityLogger(tmp_path)
    redactor = Redactor(literals=["hunter2-secret"], env_vars=["DB_PASSWORD"])
    body = {
        "model": "m",
        "content": [{"type": "text", "text": "pw hunter2-secret and DB_PASSWORD=abc123 set"}],
    }
    await logger.record_proxy_response(
        sandbox="alpha", session_id="session-0001", provider="anthropic",
        content_type="application/json", body=json.dumps(body).encode(), redact=redactor,
    )  # fmt: skip
    text = logger.log_path.read_text()
    assert "hunter2-secret" not in text and "abc123" not in text
    assert "DB_PASSWORD=[REDACTED]" in text


async def test_security_audit_redacts_metadata(tmp_path) -> None:
    logger = ActivityLogger(tmp_path)
    await logger.record_security_audit(
        event="model proxy", outcome="x", client="10.0.0.2", metadata={"path": "/v1/x?k=s3cr3t-value"},
        redact=Redactor(literals=["s3cr3t-value"]),
    )  # fmt: skip
    assert "s3cr3t-value" not in logger.security_audit_path.read_text()


def test_responses_request_results_are_parsed() -> None:
    body = {"input": [
        {"type": "message", "role": "developer", "content": [{"type": "input_text", "text": "rules"}]},
        {"type": "function_call", "call_id": "call_1", "name": "shell", "arguments": "{\"command\": [\"ls\"]}"},
        {"type": "function_call_output", "call_id": "call_1", "output": "tool ok"},
    ], "prompt_cache_key": "thread-1"}  # fmt: skip
    parsed = parse_request("openai", json.dumps(body).encode())
    assert parsed is not None and parsed.stream_hint == "thread-1"
    assert [(i.kind, i.role, i.tool_use_id) for i in parsed.items] == [
        ("text", "system", ""), ("tool_call", "", "call_1"), ("tool_result", "", "call_1")]  # fmt: skip
    assert parsed.items[0].text == "rules"  # the developer message: the instructions, kept
    assert parsed.items[1].input == {"command": ["ls"]} and parsed.items[2].content == "tool ok"
