# src/observability

The append-only activity log for proxied model traffic plus the pure parsers
that turn provider request/response bodies into activity entries. No policy
authority: the model proxy calls into it, never the other way around.
Security events are not here: the proxy sends them over the RPC and the operator's `src/events.py` writes them
into the store and `/var/lib/histarium/activity/security-events.jsonl`. The activity log is the proxy's own,
in `/var/lib/histarium-proxy/activity/`.

## Files

| File | Role |
|---|---|
| `activity.py` | `ActivityEntry` / `ActivityLogger`: `activity.jsonl` (message and tool previews scoped to sandbox and session) and the credential-free `security-audit.jsonl` (one line per proxy decision). Every string field is passed through the caller's redactor before writing. Parsing and writing run on two worker threads (bounded queues, 5 s budget, `skipped` counts drops); at most 32 entries per request or response. |
| `logfile.py` | `BoundedLog`: every JSONL log here (and the operator audit and security-event logs): rotation, a byte quota per sandbox, no writes below the free-space reserve. |
| `proxy_activity.py` | Pure, full-fidelity parsing of Anthropic Messages, OpenAI Responses and Code Assist (Antigravity CLI's `streamGenerateContent`/`generateContent`) request/response bodies (JSON and SSE) into conversation items (text, tool calls, tool results, Codex `agent_message`s between threads, plaintext only; Gemini `thought` parts kept as opaque items, calls without an id paired with their results by occurrence), the Codex thread a request names (`client_metadata`) and the Antigravity cascade (`request.labels`: `cascade_id`, `parent_cascade_id`, `root_cascade_id`, `subagent_type`) and `requestType`; shared by the activity log (which cuts previews) and the run recorder (the proxy parses and redacts,
`src/sandbox_facing/recording.py`; the operator's `src/runs/traffic.py` files the typed result). |
| `tool_preview.py` | Human-readable tool-call formatting and `truncate_preview` (500 chars). Never touches the filesystem (`Write` shows path and size only; a path named in model traffic is the sandbox's, never opened here); `Edit` inputs are capped before diffing. |

## Tool call correlation

A tool call in a response is kept in memory keyed by `(session_id, tool_use_id)`
until its result shows up in a later request, then one combined `tool` entry
is written. The pending and completed maps are bounded (4096 / 16384 keys) and
lost on restart. Observing a tool result proves the bytes were sent, not that
the action succeeded.

## Tests

`tests/test_activity.py`, redaction checks in `tests/test_model_proxy.py`, and the bounds
(no file access, off-loop parsing, caps, rotation, quotas) in `tests/test_resource_bounds.py`.
