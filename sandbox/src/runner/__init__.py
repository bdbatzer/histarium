"""Session runner: the long-running process in the sandbox that starts caged harnesses in PTYs.

Plumbing inside the untrusted trust domain: it holds no credentials of its own
(only the runner secret that authenticates the control plane to it) and makes
no security decisions. See ``sandbox/AGENTS.md`` and ``src/runner/AGENTS.md``.
"""
