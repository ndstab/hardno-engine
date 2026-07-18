# hardno-engine — Local Guardrail Runtime for Coding Agents

**Date:** 2026-07-18 (hackathon-adjusted revision of the approved 2026-07-18 design)
**Status:** Approved design. Target: OpenAI Build Week Hackathon, Developer Tools track, deadline **July 21, 2026, 5:00 PM PT**.
**Name origin:** the HN request — *"a runtime layer for AI agents that enforces execution boundaries: traces, replay, and a hard 'no' when something unsafe is about to run."* The repo name `hardno-engine` doubles as a pun on **Hadron Engine**, Miraidon's signature ability in Pokémon. The CLI binary is `hardno`.

## Problem

Developers run coding agents (Codex, Claude Code, Cursor, Gemini CLI, …) on their own machines with broad shell and file access. Each agent brings its own sandbox, approval prompts, hooks, rules, and logs. Those controls disappear or change semantics when the developer switches agents, and coarse sandboxes cannot express project intent such as "never publish this package" or "never execute content fetched from a new domain." The policy belongs to the agent instead of the developer and project.

hardno is a portable local runtime authority layer: one project policy enforced across agents, with a local receipt tied to every policy decision. It addresses three concrete needs:

1. Block a dangerous action before it runs (the hard "no").
2. Keep a trustworthy local record of every intercepted policy decision.
3. Notice when a sequence of intercepted actions looks like it came from injected content.

Supporting data points (for README/pitch, only with cited sources): 96% of developers don't fully trust AI-generated code yet only 48% always verify it (Sonar State of Code 2026); AI code review is saturated ($1.2B+ raised by CodeRabbit/Greptile/Qodo et al.), while runtime policy remains fragmented across vendor-specific controls.

**Positioning:** hardno is not an OS sandbox and does not claim to observe every process. Its differentiator is a single, agent-agnostic policy and evidence format across supported interception frontends. The shell shim records supported PATH-resolved high-risk actions; hook adapters record the tool calls exposed by their host agent.

## Target user (v1)

A solo developer running CLI coding agents on their own machine (macOS/Linux). Team policy distribution and CI/unattended-agent hardening are explicitly out of scope for v1.

## Architecture

One core (policy engine + trace store) with two enforcement frontends, shipped as a single static **Go** binary. Go is chosen for fast process startup (shims and hooks run on every agent action) and trivial cross-compilation.

```
             +--------------------+
             |   policy engine    |  <- builtin rules + ~/.hardno/policy.yaml + ./.hardno.yaml
             +---------+----------+
                       |
        +--------------+--------------+
        |                             |
 +------+-------+             +-------+--------+
 |  shell shim  |             |  hook adapter  |
 | (PATH wraps  |             | (Claude Code   |
 |  via `wrap`) |             |  PreToolUse)   |
 +------+-------+             +-------+--------+
        |                             |
        +--------------+--------------+
                       |
             +---------+----------+
             |    trace store     |  JSONL per session + SQLite index
             +--------------------+
```

**Hackathon note on ordering:** the shell shim is Frontend A (built first) because it is agent-agnostic and guards **Codex itself** — the demo centerpiece at an OpenAI hackathon. The Claude Code hook adapter is Frontend B (day 3 / stretch) and exists to prove universality.

### 1. Policy engine

- **Rule =** matcher + action.
  - Matchers: command pattern (regex/glob over argv), file path glob, network domain.
  - Actions: `allow` | `deny` | `ask` | `warn`.
- **Layered config, highest precedence first:** project `.hardno.yaml` → user `~/.hardno/policy.yaml` → built-in defaults. First matching rule at the highest layer wins.
- **Built-in default ruleset** (deny or ask):
  - `rm -rf` / recursive deletes outside the project directory; disk-level ops (`mkfs`, `dd` to devices).
  - `git push --force` (and `--force-with-lease`) to `main`/`master`; `git reset --hard` on shared branches.
  - Pipe-to-shell installs (`curl … | sh`, `wget … | bash`).
  - Writes to `.env*`, key/credential files (`*.pem`, `id_rsa*`, cloud credential dirs), and shell rc files.
  - Package publishing (`npm publish`, `twine upload`, `cargo publish`).
  - Network calls to domains not previously seen in this project (warn tier; feeds injection heuristics).
- `hardno allow <rule-id> [--session|--project|--global]` writes a scoped exception to the appropriate config layer.

### 2. Trace store

- Append-only JSONL, one file per agent session, under `~/.hardno/traces/`.
- SQLite index for queries (`hardno log`, heuristics, future replay).
- Event fields: timestamp, session id, source (`shim`|`hook`), agent (if known), action type (exec/file-write/network), full argv or path, decision, matched rule id, working directory.
- The trace format is the substrate for injection heuristics (v1) and replay (v2) — one format feeds everything.

### 3. Frontend A — shell shim (demo centerpiece)

- `hardno wrap -- <agent command>` (e.g. `hardno wrap -- codex`) launches any agent process with a generated shim directory prepended to `PATH`.
- Shims cover high-risk binaries: `rm`, `git`, `curl`, `wget`, `npm`, `npx`, `pip`, `pipx`, `cargo`, `sh`, `bash` (with `-c` payload inspection). Each shim consults the policy engine, logs to the trace, then execs the real binary or refuses with a clear, well-designed message on stderr — **deny messages are the star of the demo; invest in their copy and formatting.**
- Works for agents with no hook system; also acts as a backstop when a hooked agent bypasses its own hooks.
- Compound shell syntax is inspected only when it is visible in a wrapped `sh -c` or `bash -c` payload. The demo therefore uses an explicit `sh -c 'curl … | sh'` command instead of assuming the independent `curl` and `sh` processes can reconstruct their parent pipeline.

### 4. Frontend B — hook adapter (universality proof)

- `hardno hook` speaks the Claude Code hook JSON protocol on stdin/stdout: receives PreToolUse/PostToolUse payloads, returns allow/deny/ask decisions with an explanation string.
- `hardno install claude` / `hardno uninstall claude` wire it into Claude Code settings.
- Adapter interface is internal and narrow so Cursor/Gemini adapters can be added later without touching the core.

### 5. Injection detection (v1: warnings + `ask`, not silent blocks)

Heuristics evaluated over the live session trace:

- Network call to a domain never seen before in this project, occurring shortly after the agent ingested external content (web fetch, file download, reading an untrusted README).
- Base64-decoded or `eval`-style shell payloads.
- Sudden writes to shell rc files or credential paths mid-session.

Surfaced as `ask` on the hook path and prominent logged warnings (plus deny when they intersect a deny rule) on the shim path. Promotion to hard blocks is deferred until false-positive rates are understood.

### 6. Failure behavior

- **Hook path fails closed:** internal error → return `ask` (the human decides).
- **Shim path fails open:** internal error → exec the real binary and log the failure. Rationale: a guardrail that bricks the user's workflow gets uninstalled.

### 7. CLI surface (v1)

- `hardno init` — create user config with defaults.
- `hardno wrap -- <cmd>`.
- `hardno status` — active config layers, installed hooks, session count.
- `hardno log [session]` — human-readable trace view.
- `hardno explain <event-id>` — why an action was blocked/warned, which rule fired.
- `hardno allow <rule-id>` — scoped exceptions.
- `hardno install claude` / `hardno uninstall claude`.

## Milestones (hackathon-ordered — full v1 scope retained, only resequenced)

- **Day 1 — M1 (core + shim):** policy engine with full three-layer config, trace store (JSONL + SQLite), `wrap` shim with the complete high-risk binary set, built-in default ruleset, `init`/`status`/`log`.
- **Day 2 — M2 (intelligence + UX):** all three injection heuristics, `explain`, `allow`, log UX polish, deny-message design.
- **Day 3 — M3 (universality + submission):** Claude Code hook adapter (`hook`, `install`, `uninstall`), README with setup instructions, record demo video per `docs/demo.md`, submit (public repo, <3-min YouTube video, Codex session ID via `/feedback`).
- **Post-hackathon — M4:** replay (`hardno replay <session>`, dry-run first), Cursor/Gemini adapters, Windows, OS-level sandboxing layer.

If time pressure forces cuts on Day 3, cut in this order: `install claude` automation (keep manual hook instructions) → `allow` scoping flags (keep global allow) → never cut the shim, heuristics, or `log`.

## Demo script

See `docs/demo.md`. The demo script is written **before** implementation; build exactly what the video needs first.

## Testing strategy

- Table-driven unit tests for policy matching (matcher semantics, layer precedence, rule ids).
- Shim integration tests: run scripted "agent" shell sessions under `hardno wrap` and assert on decisions and trace contents.
- Golden-file tests for the Claude Code hook JSON protocol (recorded payloads in, expected decisions out).
- Failure-mode tests: corrupt config, unwritable trace dir, missing real binary behind a shim.

## Out of scope (v1)

- Team/org policy distribution and central reporting.
- CI / unattended-agent deployment.
- OS-level sandboxing (seccomp, sandbox-exec) — possible v3 hardening under the same policy engine.
- Replay (post-hackathon M4).
- Windows support (macOS/Linux first).
