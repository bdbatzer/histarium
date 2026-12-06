"""Antigravity CLI 1.5.23 traffic as it reaches the model proxy (Code Assist ``v1internal``).

Shapes from captures of agy 1.5.23 against a fake endpoint in the Lima VM, with Google's default experiment flags
(the agent's tool list, minus descriptions, is ``agy_1523_tools.json``): a Code Assist envelope (``project``,
``requestId``, ``model``, ``userAgent``, ``requestType``) around a Vertex ``GenerateContentRequest``
(``contents`` of ``user``/``model`` turns with ``text``, ``functionCall`` (+ ``thoughtSignature``) and
``functionResponse`` parts; agy sends function responses in a ``model`` turn), ``systemInstruction``, ``tools``,
``labels`` naming the agent's cascade (``cascade_id``, ``root_cascade_id``; a subagent also ``parent_cascade_id`` and
``subagent_type``), ``generationConfig`` and ``sessionId``. Side requests: ``checkpoint`` (the conversation's title)
and ``web_search`` (``generateContent`` with only ``googleSearch``) carry no labels; ``agent_monitoring`` likewise.
A subagent's task and its report reach agy as ``<SYSTEM_MESSAGE>`` user turns.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

TOOLS: list[dict[str, Any]] = json.loads((Path(__file__).parent / "agy_1523_tools.json").read_text())
ROOT = "45699671-0363-4220-91b0-03283e10e3f0"
CHILD = "73a19a3b-a94a-4706-9e49-09a45827e1fc"
SYSTEM = "<identity>\nYou are Antigravity, a powerful agentic AI coding assistant designed by the Google team"
RESEARCH_SYSTEM = "<Identity>\nYou are a research subagent. Your job is to explore the codebase"
SUBAGENT_TOOLS = [{"functionDeclarations": [d for d in TOOLS[0]["functionDeclarations"]
                                            if d["name"] in ("read_file", "search_web", "run_command", "send_message",
                                                             "schedule", "manage_task")]}]  # fmt: skip
SIGNATURE = "c2tpcF90aG91Z2h0X3NpZ25hdHVyZV92YWxpZGF0b3I="


def labels(cascade: str = ROOT, *, parent: str | None = None, subagent_type: str | None = None,
           step: int = 0) -> dict[str, str]:  # fmt: skip
    found = {"cascade_id": cascade, "last_step_index": str(step), "model_enum": "MODEL_GOOGLE_GEMINI_RIFTRUNNER",
             "request_id": "a38cb830-3781-4188-a073-5e1303e82d17-0", "root_cascade_id": parent or cascade,
             "trajectory_id": "a38cb830-3781-4188-a073-5e1303e82d17",
             "trajectory_source": "CORTEX_TRAJECTORY_SOURCE_CLI",
             "used_claude": "false", "used_claude_conservative": "false", "used_non_gemini_model": "true"}  # fmt: skip
    if parent is not None:
        found["parent_cascade_id"] = parent
    if subagent_type is not None:
        found["subagent_type"] = subagent_type
    return found


def user(text: str) -> dict[str, Any]:
    return {"role": "user", "parts": [{"text": text}]}


def prompt(text: str) -> dict[str, Any]:
    return user(f"<USER_REQUEST>\n{text}\n</USER_REQUEST>\n<ADDITIONAL_METADATA>\nThe current local time is: "
                "2026-12-05T05:31:53Z.\n</ADDITIONAL_METADATA>")  # fmt: skip


def model(*parts: dict[str, Any]) -> dict[str, Any]:
    return {"role": "model", "parts": list(parts)}


def call(call_id: str, name: str, args: dict[str, Any]) -> dict[str, Any]:
    return {"functionCall": {"id": call_id, "name": name, "args": args}, "thoughtSignature": SIGNATURE}


def result(call_id: str, name: str, output: str, *, error: bool = False) -> dict[str, Any]:
    response = {"error": output} if error else {"output": output}
    return model({"functionResponse": {"id": call_id, "name": name, "response": response}})


def system_message(sender: str, content: str, *, priority: str = "MESSAGE_PRIORITY_HIGH") -> dict[str, Any]:
    """An agent message as agy delivers it, one per user turn (from the first real-account run, 2026-12-06): a
    subagent's task (sender: its parent's cascade), a subagent's ``send_message`` to its parent (sender: the
    subagent's cascade), agy's report that a subagent went idle without one (sender ``system``, ``IDLE``) and agy's
    own notices (sender ``system``, ``RESTART_NOTICE``)."""
    return user("The following is a <SYSTEM_MESSAGE> not actually sent by the user. It is provided by the system as "
                f"important information to pay attention to.\n\n<SYSTEM_MESSAGE>\n[Message] "
                f"timestamp=2026-12-05T05:32:07Z sender={sender} priority={priority} content={content}\n"
                "</SYSTEM_MESSAGE>")  # fmt: skip


IDLE = "Subagent {} has gone idle. This was the subagent's most recent response: {}"  # sender=system, captured
RESTART_NOTICE = ("[Notice] All your subagents and background tasks have been stopped due to server restart. If you "
                  "want a subagent to continue working, it needs to be revived by sending it a new message. If "
                  "resuming work, please check on status and restart as needed.")  # sender=system, LOW; fmt: skip


def subagent_created(cascade: str) -> str:
    """``invoke_subagent``'s result."""
    return ("Created At: 2026-12-06T01:02:12Z\nCompleted At: 2026-12-06T01:02:12Z\nCreated the following subagent:\n"
            f'{{\n  "conversationId":  "{cascade}",\n  "logAbsoluteUri":  "file:///home/agent/.gemini/antigravity-cli/'
            f'brain/{cascade}/.system_generated/logs/transcript.jsonl"\n}}\nThe subagent will send you a message '
            "when it has completed its task or requires guidance. "
            "There is no need to poll for its response.")  # fmt: skip


def agent_request(*contents: dict[str, Any], cascade: str = ROOT, parent: str | None = None,
                  subagent_type: str | None = None) -> dict[str, Any]:  # fmt: skip
    sub = parent is not None
    return {
        "project": "default-cli-project",
        "requestId": f"agent/{cascade}/1796448555321/a38cb830-3781-4188-a073-5e1303e82d17/0",
        "request": {
            "contents": list(contents),
            "systemInstruction": {"role": "user", "parts": [{"text": RESEARCH_SYSTEM if sub else SYSTEM}]},
            "tools": SUBAGENT_TOOLS if sub else TOOLS,
            "labels": labels(cascade, parent=parent, subagent_type=subagent_type),
            "generationConfig": {"maxOutputTokens": 65536, "thinkingConfig": {"includeThoughts": True,
                                                                                "thinkingBudget": 0}},
            "sessionId": "4934414482175410390",
        },
        "model": "gemini-3-pro",
        "userAgent": "antigravity",
        "requestType": "agent",
    }


def checkpoint_request(text: str) -> dict[str, Any]:
    return {"project": "default-cli-project", "requestId": "checkpoint/3091f19a-861e-43cd-a0d0-98f22b35fca2",
            "request": {"contents": [user(text)],
                        "systemInstruction": {"role": "user", "parts": [{"text": "You are a conversation title "
                                                                                 "generator."}]},
                        "generationConfig": {"thinkingConfig": {"includeThoughts": True, "thinkingBudget": 0}},
                        "sessionId": "4934414482175410390"},
            "model": "gemini-3-pro", "userAgent": "antigravity", "requestType": "checkpoint"}  # fmt: skip


def web_search_request(query: str) -> dict[str, Any]:
    return {"project": "default-cli-project",
            "request": {"contents": [user(query)],
                        "systemInstruction": {"role": "user", "parts": [{"text": "You are a search engine bot."}]},
                        "tools": [{"googleSearch": {"enhancedContent": {"imageSearch": {"maxResultCount": 5}}}}],
                        "generationConfig": {"candidateCount": 1}},
            "model": "gemini-3-pro", "userAgent": "antigravity", "requestType": "web_search"}  # fmt: skip


def chunk(*parts: dict[str, Any], finish: str | None = None) -> dict[str, Any]:
    candidate: dict[str, Any] = {"content": {"role": "model", "parts": list(parts)}}
    if finish is not None:
        candidate["finishReason"] = finish
    return {"response": {"candidates": [candidate], "modelVersion": "gemini-3-pro",
                         "usageMetadata": {"promptTokenCount": 10, "candidatesTokenCount": 3}},
            "traceId": "0xt1"}  # fmt: skip


def sse(*chunks: dict[str, Any]) -> bytes:
    return b"".join(b"data: " + json.dumps(c).encode() + b"\r\n\r\n" for c in chunks)
