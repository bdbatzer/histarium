# Histarium

Histarium is a security cage for AI coding agents. It runs existing agent harnesses (Claude Code, Codex and
Antigravity CLI) inside locked-down containers on a Linux server, so that an agent that is compromised or
prompt-injected cannot leak your data, use your credentials or damage the host, and it records everything the agent
does so you can replay it afterwards.

The name joins Greek *histōr*, "witness", and Latin *-arium*, "enclosure": containment, observation and history.

## What it does

- **The sandbox.** One container per project, on its own internal Docker network that reaches nothing but the
  control plane's proxy. The harness runs in a terminal under Landlock (kernel filesystem restriction) with a
  read-only root filesystem, seccomp, AppArmor and no capabilities. It holds only an opaque per-session token: no
  provider credential ever enters the sandbox.
- **The control plane.** The trusted side, as three containers with separate uids. The **proxy** checks every model
  request against the sandbox's allowed providers, endpoints and features, scans it with the sandbox's secret rules,
  swaps in the real credential and streams the reply; other outbound traffic goes through its CONNECT proxy, limited
  to the domains the sandbox's definition lists. The **operator** container holds the state and serves the
  operator UI behind passkeys. A **git worker** reads commits, with no network.
- **The operator UI.** Live terminals for each harness session, security events, Emergency freeze and Resume, and
  provider sign-in run by the control plane itself, from a browser or a phone over Tailscale.
- **The recorder and replay.** Every run (Start to Shut down) is recorded: model messages, tool calls and results,
  every version of every changed file, every commit, every security decision, redacted and sealed when the run ends.
  A player replays any run: the agent graph (sessions and their subagents), file changes and commits at any moment.
- **The launcher.** A small root service on the host, the only component with Docker access; it starts, stops,
  freezes and thaws only sandboxes defined on the host, always with the hardened settings.

```
 browser ──Tailscale, passkey──► operator (UI, API, state)        host launcher (systemd, the only Docker user)
                                      │ RPC                                │ starts
                                 proxy (model + forward proxy) ◄── internal network ──► sandbox (harness under Landlock)
                                      │
                                 model providers
```

Status: built and tested in a development VM; not yet deployed on a real server. See [docs/roadmap.md](docs/roadmap.md).

## Documentation

- [docs/admin-guide.md](docs/admin-guide.md): install on a Linux server, Tailscale access, sandbox definitions,
  provider sign-in, day-to-day operation, updates, backups, troubleshooting.
- [docs/developer-guide.md](docs/developer-guide.md): repository layout, environments, building and testing every
  module, contracts, probes, coding rules.
- [docs/dev-vm.md](docs/dev-vm.md): the Lima development VM and the acceptance checks.
- [docs/security-overview.md](docs/security-overview.md): threat model, trust boundaries and every control.
- [docs/harness-notes.md](docs/harness-notes.md): what each pinned harness version sends and does.
- [docs/roadmap.md](docs/roadmap.md): what is built and what comes next.
- [AGENTS.md](AGENTS.md): orientation for coding agents working on this repository.

## Repository map

| Path | What it is |
| --- | --- |
| `control_plane/` | proxy, operator and git worker (one image, three containers) |
| `operator_ui/` | the operator web UI source; its build is committed under `control_plane/src/operator_app/static/` |
| `sandbox/` | the sandbox base image and its session runner, cage and adapters |
| `launcher/` | the host launcher service |
| `deploy/` | builds the images and runs the control plane; seccomp and AppArmor profiles |
| `shared_data/` | the contracts between components |
| `checks/` | image and isolation probes for a real host |
| `docs/` | the guides |

## Requirements

A Linux server with Landlock ABI 6 or later (kernel 6.12+), Docker Engine 28+, cgroup v2, AppArmor and systemd;
Ubuntu LTS with the HWE kernel, or 26.04. On a Mac, develop in the Lima VM ([docs/dev-vm.md](docs/dev-vm.md)).
