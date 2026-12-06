# src/security

Pure policy helpers used by the sandbox-facing proxy (and, for redaction with a sandbox's own rules, by the
operator). No I/O except what the callers do. The credential tripwire's literals exist only in the proxy, which
reads the sign-in files (written by the operator) and the API keys; everything it sends the operator over the
RPC (event summaries, recorded traffic) is redacted with them first.

| File | Role |
|---|---|
| `secret_scanner.py` | `SecretPolicy`: compiled rules from three layers (`baseline` from the config, `credential` = the control plane's upstream credentials as `stop_sandbox` literals: the API keys, the Claude sign-in and the ChatGPT login's tokens, plus the last 16 replaced values; `sandbox_facing/context.PolicyCache` lets `sandbox_facing/credentials.LiveCredentials` reload changed sign-in files before every scan, so a new sign-in is covered from the first request after it is written, `project` from the definition snapshot), all in the `shared_data.definitions.SecretRule` shape. `scan()` returns every match; `scan_request()` (the model proxy's) scans the target, the raw body, every decoded JSON string and key (so JSON escapes cannot hide a secret) and every forwarded header as `name: value`; command and string extraction is iterative (no recursion limit); `most_severe()` picks the action (`stop_sandbox` > `block` > `warn`). Matchers: `contains`, `regex`, `shell_sets` (shell commands in JSON `command`/`cmd` fields, also inside JSON-encoded tool arguments, that set or export the variable). |
| `redaction.py` | `Redactor`: replaces literals, regex matches (each extended over the rest of its non-space run, so a bounded rule takes a longer key's tail too), `VAR=value` of protected variables and session-token-shaped strings with `[REDACTED]`. Every policy carries one; events, activity and audit logs go through it. `stream()` gives exactly the same result for a text given in pieces of any size, holding a bounded window: every pattern has a bounded reach (secret-rule regexes must match a bounded length and at least one character, `shared_data.definitions.regex_reach`, which counts lookarounds nested in lookarounds on both sides), and an assignment's value is skipped as it streams by. Used for recorded files too large to hold. |
| `addresses.py` | `forbidden_reason()` for forward-proxy destinations (anything not globally routable, CGNAT/tailnet, metadata, embedded IPv4 in IPv6, deprecated site-local `fec0::/10`, the container's own addresses) and `looks_like_ip_literal()`. |
| `tls.py` | `server_name()`: the SNI host name of a tunnel's first TLS record, which must be exactly one complete ClientHello; `HelloRefused` for no SNI, several names, ECH, non-TLS bytes, a malformed or fragmented hello. The forward proxy relays only when it equals the approved host. |
| `rate_limit.py` | `SlidingWindowRateLimiter` (per session; per peer for failed authentication; per operator session for ceremonies; `exceeded()` checks without recording, `allow_sync()` for synchronous callers). |

Action semantics (applied in `sandbox_facing/model_proxy.py`): `warn`
forwards and records; `block` refuses and records, nothing revoked;
`stop_sandbox` refuses, blocks the sandbox in the proxy at once and asks the operator (RPC `cut_off`) to cut
its access off and freeze it.

## Gotchas

- Scanning covers the request target, body (raw and JSON-decoded) and forwarded headers, not responses. Bodies that are not JSON are refused before scanning.
- It is a tripwire: encoded, split or transformed secrets pass.
- Regex rules use Python `re` and can backtrack; only admins write them. They must match a bounded length (no
  `*`, `+`, `{n,}` or backreference; at most 64 Ki characters of reach), so streaming redaction is exact.
- Rule names are shown to the operator; matcher values never are.

Tests: `tests/test_secret_scanner.py`, `tests/test_policy_inputs.py`,
`tests/test_model_proxy.py` (actions end to end).
