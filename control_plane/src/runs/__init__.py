"""Runs and the recorder (replay step 1): an append-only timeline per run, from a sandbox's Start to its Shut down.

| Module | Process | Role |
|---|---|---|
| ``rundb.py`` | both | the run's SQLite file and compressed blob store; sealing; why SQLite per run |
| ``recorder.py`` | both | ``RunRecorder``: the queue thread every write goes through (never blocks a caller) |
| ``traffic.py`` | sandbox-facing | model traffic -> messages, tool calls, results, agents (subagents, dedup) |
| ``sessions.py`` | operator (and the stopper in both) | session opened/closed, hook-reported subagents |
| ``workspace.py`` | operator | file versions (inotify or polling, debounce, attribution) and commits |
| ``inotify.py`` | operator | minimal ctypes inotify binding (trigger only) |
| ``manager.py`` | operator | ``RunManager``: begin, watch, end and seal, delete; the read API |

The contracts are ``shared_data.runs``; the store's ``runs`` table is the index.
"""
