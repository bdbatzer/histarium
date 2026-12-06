"""Codex 0.169 traffic as it reaches the model proxy (shapes taken from a real run's rollout and Codex's source).

"Responses lite": no ``tools`` field, the tools are declared in an ``additional_tools`` input item (namespaces);
code mode: one freeform ``exec`` tool whose input is JavaScript calling the real tools (``tools.exec_command``);
its results are ``custom_tool_call_output`` items with content parts; the thread title comes from a hidden thread
of its own (another ``prompt_cache_key``) whose prompt starts "Generate a concise, single-line task title".
"""

from __future__ import annotations

import json
from datetime import datetime, timedelta
from typing import Any

from shared_data.common import Harness

from src.clock import utc_now
from src.sandbox_facing.recording import Exchange

TOOLS = {"type": "additional_tools", "role": "developer", "tools": [
    {"type": "namespace", "name": "functions", "description": "", "tools": [
        {"type": "custom", "name": "exec", "description": "Run JavaScript code to orchestrate/compose tool calls"},
        {"type": "function", "name": "wait"},
    ]},
    {"type": "namespace", "name": "collaboration", "tools": [{"type": "function", "name": "spawn_agent"}]},
]}  # fmt: skip
PROMPT = 'Append "Codex was here" to the notes.md file'
TITLE_PROMPT = ("Generate a concise, single-line task title of at most 36 characters and under five words where "
                f"possible. Start with an imperative verb. Do not answer the request.\n\nUser prompt:\n{PROMPT}")
EXEC_LIST = "text(await tools.exec_command({cmd:\"pwd; rg --files -g 'notes.md'\",\"max_output_tokens\":2000}));\n"
EXEC_APPEND = ("text(await tools.exec_command({cmd:\"python - <<'PY'\\nfrom pathlib import Path\\n"
               "p = Path('/workspace/notes.md')\\nwith p.open('a') as f:\\n    f.write('Codex was here\\\\n')\\nPY\","
               "\"max_output_tokens\":1000}));\n")  # fmt: skip
EXEC_COMMIT = ("text(await tools.exec_command({cmd:\"python - <<'PY'\\nimport subprocess\\n"
               "subprocess.run(['git', 'add', 'notes.md'], check=True)\\n"
               "subprocess.run(['git', 'commit', '-m', 'test'], check=True)\\nPY\",\"max_output_tokens\":2000}));\n")


def text(role: str, value: str) -> dict[str, Any]:
    part = "output_text" if role == "assistant" else "input_text"
    return {"type": "message", "role": role, "content": [{"type": part, "text": value}]}


def request(*items: dict[str, Any], key: str = "thread-main") -> dict[str, Any]:
    developer = text("developer", "You are Codex.")
    return {"model": "gpt-test", "stream": True, "prompt_cache_key": key, "input": [TOOLS, developer, *items]}


def title_request() -> dict[str, Any]:
    """The hidden title thread's request: its own key, a structured output, here even a tool left over."""
    return {"model": "gpt-test", "prompt_cache_key": "thread-title", "text": {"format": {"type": "json_schema"}},
            "input": [{**TOOLS, "tools": [{"type": "function", "name": "wait"}]}, text("user", TITLE_PROMPT)]}


def exec_call(call_id: str, script: str) -> dict[str, Any]:
    return {"type": "custom_tool_call", "status": "completed", "call_id": call_id, "name": "exec", "input": script}


def script_output(call_id: str, output: str) -> dict[str, Any]:
    return {"type": "custom_tool_call_output", "call_id": call_id, "output": [
        {"type": "input_text", "text": "Script completed\nWall time 0.1 seconds\nOutput:\n"},
        {"type": "input_text", "text": json.dumps({"exit_code": 0, "output": output})},
    ]}  # fmt: skip


def sse(*items: dict[str, Any]) -> bytes:
    events = [{"type": "response.created", "response": {"model": "gpt-test"}},
              *({"type": "response.output_item.done", "item": item} for item in items),
              {"type": "response.completed", "response": {"model": "gpt-test", "output": list(items)}}]
    return "".join(f"event: {e['type']}\ndata: {json.dumps(e)}\n\n" for e in events).encode()


def exchange(session_id: str, body: dict[str, Any], response: bytes, *, ctype: str = "text/event-stream",
             at: datetime | None = None) -> Exchange:  # fmt: skip
    """One exchange; with ``at`` the request is sent then and its response completes a second later."""
    sent = at or utc_now()
    return Exchange(sandbox="alpha", session_id=session_id, harness=Harness.CODEX, provider="openai",
                    request_body=json.dumps(body).encode(), request_at=sent, response_type=ctype,
                    response_body=response, response_at=sent + timedelta(seconds=1) if at else utc_now())  # fmt: skip


# -- multi-agent v2: spawn_agent threads ------------------------------------------------------------------------------
# Every thread sends the session's id as prompt_cache_key; only client_metadata tells them apart (Codex's
# CodexResponsesMetadata::client_metadata). A spawned thread forks its parent's history (user messages and final
# answers), then gets its task as an agent_message whose payload is encrypted; its final answer reaches the parent
# as a plaintext agent_message of type FINAL_ANSWER (session_prefix::format_inter_agent_completion_message).

SESSION_KEY = "019a0000-0000-7000-8000-000000000000"  # the root thread's id: prompt_cache_key of every thread
ROOT_THREAD = SESSION_KEY
ENCRYPTED = "gAAAAABpZ2lsYmVydC1lbmNyeXB0ZWQtdGFzay1wYXlsb2Fk"


def client_metadata(thread_id: str, *, parent: str | None = None, path: str = "/root") -> dict[str, str]:
    turn: dict[str, str] = {"session_id": SESSION_KEY, "thread_id": thread_id, "agent_name": path,
                            "turn_id": "turn-1", "request_kind": "turn"}
    metadata = {"x-codex-installation-id": "install-1", "session_id": SESSION_KEY, "thread_id": thread_id,
                "x-codex-window-id": f"{thread_id}:0", "turn_id": "turn-1"}
    if parent:
        turn |= {"parent_thread_id": parent, "subagent_kind": "thread_spawn"}
        metadata |= {"x-openai-subagent": "collab_spawn", "x-codex-parent-thread-id": parent}
    return metadata | {"x-codex-turn-metadata": json.dumps(turn)}


def thread_request(*items: dict[str, Any], thread_id: str = ROOT_THREAD, parent: str | None = None,
                   path: str = "/root") -> dict[str, Any]:  # fmt: skip
    """A request of one Codex thread: the session's prompt_cache_key, the thread in client_metadata."""
    return {**request(*items, key=SESSION_KEY), "client_metadata": client_metadata(thread_id, parent=parent,
                                                                                   path=path)}  # fmt: skip


def spawn_call(call_id: str, task_name: str) -> dict[str, Any]:
    return {"type": "function_call", "call_id": call_id, "name": "spawn_agent", "namespace": "collaboration",
            "arguments": json.dumps({"task_name": task_name, "message": ENCRYPTED})}


def wait_call(call_id: str) -> dict[str, Any]:
    return {"type": "function_call", "call_id": call_id, "name": "wait_agent", "namespace": "collaboration",
            "arguments": json.dumps({"timeout_ms": 10000})}


def call_output(call_id: str, output: dict[str, Any]) -> dict[str, Any]:
    return {"type": "function_call_output", "call_id": call_id, "output": json.dumps(output)}


def task_message(parent: str, path: str) -> dict[str, Any]:
    """The task a spawned thread gets: a plaintext head, the payload encrypted (``to_model_input_item``)."""
    head = f"Message Type: NEW_TASK\nTask name: {path}\nSender: {parent}\nPayload:\n"
    return {"type": "agent_message", "author": parent, "recipient": path, "content": [
        {"type": "input_text", "text": head}, {"type": "encrypted_content", "encrypted_content": ENCRYPTED}]}


def final_answer(path: str, parent: str, answer: str) -> dict[str, Any]:
    """A finished thread's answer as its parent receives it (plaintext)."""
    text = f"Message Type: FINAL_ANSWER\nTask name: {parent}\nSender: {path}\nPayload:\n{answer}"
    return {"type": "agent_message", "author": path, "recipient": parent,
            "content": [{"type": "input_text", "text": text}]}
