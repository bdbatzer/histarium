# src/security

Filesystem sandboxing (Landlock LSM) and process hardening primitives. The
cage launcher (`src/runner/cage.py`) calls `apply_landlock_policy` before
exec'ing a CLI harness, so native file tools and all descendants inherit the
boundary; the runner entrypoint calls `disable_process_dumping`. The cage uses
its own grant set (no shared `/tmp`, no `/app/.venv`), not the base allowlist
below, which is used only by the env/preexec helpers that nothing calls now.

## `landlock.py`

Direct `ctypes` syscalls against the Landlock ABI, no external library.
Syscall numbers are hardcoded (`444`/`445`/`446`, x86_64 and most Linux).

- **Rights escalate by ABI version** (`_get_abi_version`, `_all_rights_for_abi`):
  ABI 1 base set, ABI 2 adds `REFER`, ABI 3 adds `TRUNCATE`.
  `landlock_available()` probes ABI >= 1.
- **Base allowlist**: RW `/tmp`, `/dev/null`; RO `/usr`, `/lib`, `/lib64`,
  `/bin`, `/sbin`, `/app/.venv`, `/etc`, `/proc`, `/dev`. `/workspace` is
  deliberately absent; it must come from the caller's grants.
- `effective_landlock_policy(read_write_paths, read_only_paths)` = base + the
  given grants (absolute paths, at least one). No wire contract carries these
  grants: the session runner derives them itself (workspace, `/attachments`
  read-only, the session's HOME and TMPDIR).
  `apply_landlock_policy` adds a rule per path, sets `PR_SET_NO_NEW_PRIVS`,
  then calls `landlock_restrict_self`. This is a one-way ratchet per thread
  group.
- `LandlockPolicy.no_access_paths` exists in the type but is never populated.
- **Env handoff**: `landlock_policy_env(rw, ro)` serializes grants to
  `LANDLOCK_AGENT_RW_PATHS` / `LANDLOCK_AGENT_RO_PATHS` (colon-joined) and
  `effective_landlock_policy_from_env()` reads it back, for a launcher that
  applies Landlock after exec.
- `skip_landlock_enabled()` reads `SKIP_LANDLOCK` (`1`/`true`/`yes`/`on`), the
  fail-open escape hatch for non-Linux dev hosts.
- `make_landlock_preexec_for_policy(rw, ro)` returns a `preexec_fn`
  for subprocess creation. It raises when Landlock is unavailable and
  `SKIP_LANDLOCK` is off; returns `None` in the explicit degraded case; and in
  the forked child prints to stderr and exits 1 if applying the policy fails.
  The runner does not use it (the cage has no skip switch).
- `_add_path_rule` silently skips paths that do not exist (for example
  `/lib64` on arm64, or a missing `/attachments`).

- **ABI features** (`landlock_abi_version()`, `ABI_NET_TCP = 4`,
  `ABI_SCOPE = 6`): `apply_landlock_policy(..., restrict_tcp_bind=,
  allowed_bind_ports=, scope_signals=, scope_abstract_unix_sockets=)`.
  Requesting a feature the kernel's ABI lacks raises `RuntimeError`; nothing
  is skipped silently. The full ruleset struct is always passed (older kernels
  accept trailing zero fields). `IOCTL_DEV` (ABI 5) is deliberately not
  handled: the harness needs tty ioctls.

## `process.py`

- `disable_process_dumping()`: `PR_SET_DUMPABLE = 0` via `prctl`. Linux only
  (raises `RuntimeError` elsewhere).
- `scrub_model_subprocess_environment()`: drops internal secrets
  (`ANTHROPIC_CUSTOM_HEADERS`, `HISTARIUM_RUNNER_SECRET`) from a subprocess
  environment. The runner does not need it (it builds harness environments
  from scratch); it remains for any future subprocess that inherits one.

## Tests

`tests/test_landlock.py` covers the fail-closed and degraded preexec paths with
mocks, and grant validation in `effective_landlock_policy`/`landlock_policy_env`.
Real Landlock is exercised by `tests/test_cage.py` and
`tests/test_runner_isolation.py` on a Linux kernel with Landlock (skipped
elsewhere) and by `checks/probe-image.sh`.
