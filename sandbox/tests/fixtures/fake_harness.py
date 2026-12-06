"""A stand-in for ``claude``: a line-oriented REPL on the PTY that exercises the runner.

Tests install it as ``<install>/bin/claude`` with a shebang for the test
interpreter. Each command prints one tagged line the tests wait for.
"""

from __future__ import annotations

import errno
import json
import os
import signal
import socket
import subprocess
import sys
import termios
import time
import tty


def say(text: str) -> None:
    sys.stdout.write(text + "\n")
    sys.stdout.flush()


def _on_sigint(_signum: int, _frame: object) -> None:
    say("GOT:SIGINT")


def _on_sigwinch(_signum: int, _frame: object) -> None:
    size = os.get_terminal_size(0)
    say(f"GOT:SIGWINCH {size.columns}x{size.lines}")


def raw_mode() -> None:
    """Like a TUI: raw mode (no ISIG, so Ctrl-C is a byte), report each input byte until ``q``."""
    saved = termios.tcgetattr(0)
    tty.setraw(0)
    say("RAW")
    try:
        while True:
            byte = os.read(0, 1)
            if not byte or byte == b"q":
                return
            say("BYTE:%02x" % byte[0])
    finally:
        termios.tcsetattr(0, termios.TCSANOW, saved)
        say("COOKED")


def run_codex_hook(spec: str) -> None:
    """Like Codex 0.169.0: hooks from $CODEX_HOME/config.toml, Claude-shaped JSON on stdin."""
    import tomllib

    event, _, prompt = spec.partition(":")
    with open(os.path.join(os.environ["CODEX_HOME"], "config.toml"), "rb") as handle:
        config = tomllib.load(handle)
    codes = []
    for group in config.get("hooks", {}).get(event, []):
        for hook in group["hooks"]:
            hook_input = {"session_id": "codex-thread", "hook_event_name": event, "cwd": os.getcwd(),
                          "model": "gpt-6.1-sol", "permission_mode": "default"}  # fmt: skip
            if event == "UserPromptSubmit":
                hook_input["prompt"] = prompt
            result = subprocess.run(
                hook["command"], shell=True, input=json.dumps(hook_input).encode(), capture_output=True,
                timeout=hook.get("timeout", 10),
            )  # fmt: skip
            codes.append(f"{result.returncode}:{len(result.stdout)}")
    say("HOOKED:" + ",".join(codes))


def run_agy_hook(spec: str) -> None:
    """Like Antigravity CLI 1.5.23: ~/.gemini/config/hooks.json (named hook groups), camelCase JSON on stdin through
    a shell. ``spec`` is the event and its fields as JSON: ``PreInvocation {"invocationNum": 0, ...}``."""
    event, _, raw = spec.partition(" ")
    fields = json.loads(raw) if raw else {}
    with open(os.path.join(os.environ["HOME"], ".gemini", "config", "hooks.json"), encoding="utf-8") as handle:
        config = json.load(handle)
    results = []
    for groups in config.values():
        for entry in groups.get(event, []):
            hooks = entry["hooks"] if "hooks" in entry else [entry]
            for hook in hooks:
                hook_input = {"conversationId": "c-root", "rootConversationId": "c-root", "cwd": os.getcwd(),
                              "hookEventName": event, "lastUserInput": "", "modelName": "gemini-3-pro", **fields}
                result = subprocess.run(["/bin/sh", "-c", hook["command"]], input=json.dumps(hook_input).encode(),
                                        capture_output=True, timeout=10)  # fmt: skip
                results.append(f"{result.returncode}:{result.stdout.decode().strip()}")
    say("HOOKED:" + ",".join(results) + "|")


def run_hook(spec: str) -> None:
    if os.environ.get("CLOUD_CODE_URL"):
        return run_agy_hook(spec)
    if os.environ.get("CODEX_HOME"):
        return run_codex_hook(spec)
    event, _, matcher = spec.partition(":")
    settings_path = os.path.join(os.environ["HOME"], ".claude", "settings.json")
    with open(settings_path, encoding="utf-8") as handle:
        settings = json.load(handle)
    codes = []
    for entry in settings["hooks"].get(event, []):
        if matcher and entry.get("matcher") != matcher:
            continue
        for hook in entry["hooks"]:
            hook_input = {"hook_event_name": event, "session_id": "claude-internal", "cwd": os.getcwd()}
            if matcher:
                hook_input["notification_type"] = matcher
                hook_input["message"] = "Claude needs your attention"
            result = subprocess.run(
                hook["command"], shell=True, input=json.dumps(hook_input).encode(), capture_output=True, timeout=10
            )
            codes.append(f"{result.returncode}:{len(result.stdout)}")
    say("HOOKED:" + ",".join(codes))


def main() -> None:
    signal.signal(signal.SIGINT, _on_sigint)
    say("READY pid=%d" % os.getpid())
    while True:
        line = sys.stdin.readline()
        if not line:
            return
        cmd, _, arg = line.strip().partition(" ")
        if cmd == "echo":
            say("ECHO:" + arg)
        elif cmd == "env":
            say("ENV:" + json.dumps(dict(os.environ), sort_keys=True))
        elif cmd == "argv":
            say("ARGV:" + json.dumps(sys.argv[1:]))
        elif cmd == "size":
            size = os.get_terminal_size(0)
            say(f"SIZE:{size.columns}x{size.lines}")
        elif cmd == "winch":  # report each SIGWINCH with the size it finds, as a TUI would redraw
            signal.signal(signal.SIGWINCH, _on_sigwinch)
            say("WINCH-ON")
        elif cmd == "where":
            say(
                "WHERE:"
                + json.dumps({"home": os.environ.get("HOME"), "tmp": os.environ.get("TMPDIR"), "cwd": os.getcwd()})
            )
        elif cmd == "spawn":
            kwargs: dict[str, object] = {}
            if arg == "pgrp":
                kwargs["process_group"] = 0
            elif arg == "setsid":
                kwargs["start_new_session"] = True
            child = subprocess.Popen(["/bin/sleep", "300"], **kwargs)  # type: ignore[call-overload]
            say(f"SPAWNED:{child.pid}")
        elif cmd == "ignore-term":
            signal.signal(signal.SIGTERM, signal.SIG_IGN)
            signal.signal(signal.SIGHUP, signal.SIG_IGN)
            say("IGNORING")
        elif cmd == "hook":
            run_hook(arg)
        elif cmd == "osc":  # Antigravity's OSC 7501 status: "osc state=working" (split: "osc! ..." in two writes)
            sequence = b"\x1b]7501;" + arg.lstrip("!").strip().encode() + b":app=antigravity\x07"
            if arg.startswith("!"):
                os.write(1, b"before " + sequence[:5])
                time.sleep(0.2)
                os.write(1, sequence[5:] + b" after\n")
            else:
                os.write(1, sequence + b"\n")
            say("OSC-SENT")
        elif cmd == "raw":
            raw_mode()
        elif cmd == "read":
            try:
                with open(arg, encoding="utf-8") as handle:
                    say("READ:OK:" + handle.read().strip())
            except OSError as exc:
                say("READ:ERR:" + errno.errorcode.get(exc.errno or 0, "?"))
        elif cmd == "write":
            try:
                with open(arg, "w", encoding="utf-8") as handle:
                    handle.write("written")
                say("WRITE:OK")
            except OSError as exc:
                say("WRITE:ERR:" + errno.errorcode.get(exc.errno or 0, "?"))
        elif cmd == "signal":
            try:
                os.kill(int(arg), 0)
                say("SIGNAL:SENT")
            except OSError as exc:
                say("SIGNAL:ERR:" + errno.errorcode.get(exc.errno or 0, "?"))
        elif cmd == "bind":
            try:
                socket.socket().bind(("127.0.0.1", int(arg)))
                say("BIND:OK")
            except OSError as exc:
                say("BIND:ERR:" + errno.errorcode.get(exc.errno or 0, "?"))
        elif cmd == "spew":
            chunk = "x" * 4096
            while True:
                sys.stdout.write(chunk)
        elif cmd == "exit":
            sys.exit(int(arg or "0"))
        else:
            say("UNKNOWN:" + cmd)


if __name__ == "__main__":
    main()
