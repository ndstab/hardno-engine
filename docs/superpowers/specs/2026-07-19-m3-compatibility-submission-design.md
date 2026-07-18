# M3 Compatibility and Submission Design

**Date:** 2026-07-19
**Status:** Approved direction
**Milestone:** Day 3 / M3

## Goal

Finish the hackathon product with a dependency-free hook compatibility frontend, safe install/uninstall commands, a Codex-first README and demo, and reproducible submission evidence. The project must remain a single static Go binary and must not add an agent SDK, model API, hosted service, Node package, Python package, or runtime LLM call.

## Submission Positioning

Codex and GPT-5.6 remain the center of the product story:

- The primary quickstart and video centerpiece are `hardno wrap -- codex`.
- The close states that hardno was built with Codex + GPT-5.6 during Build Week.
- The hook frontend is presented only as proof that the same local policy core can cross host boundaries.
- The video shows recorded JSON fixtures through `hardno hook`; it does not install, authenticate, launch, or depend on another coding agent.
- The README places compatibility after the Codex quickstart and explains that no competing-agent SDK or runtime is included.

## Chosen Architecture

`hardno hook` is a narrow stdin/stdout adapter around the existing policy engine, heuristic analyzer, and trace store. It implements the current command-hook JSON contract documented by the host, but it imports no host code and makes no network calls.

The adapter accepts one JSON object per invocation. It recognizes `PreToolUse` and `PostToolUse`; all enforcement happens during `PreToolUse` because post-tool hooks run after the side effect. `PostToolUse` is accepted and returns an empty success object without creating a second policy receipt.

Supported `PreToolUse` tools are:

- `Bash`: `tool_input.command` becomes the complete command string used by existing command rules. A command such as `npm publish` therefore matches the package-publish rule, while an explicit `sh -c 'curl ... | sh'` matches the pipe-to-shell rule.
- `Write` and `Edit`: `tool_input.file_path` becomes a file-write policy event, allowing credential and shell-startup rules to match.
- `WebFetch`: `tool_input.url` contributes the network domain and new-domain state.
- Unknown tools: no hardno decision is returned, so the host's normal permission system remains authoritative.

The protocol boundary uses `json.RawMessage` for `tool_input` and small tool-specific structs. This prevents a large host schema from leaking into the core.

## Decision Mapping

The hook frontend never silently weakens native permissions:

| Core result | Hook output |
|---|---|
| `deny` | `permissionDecision: "deny"` with rule, reason, and receipt |
| `ask` | `permissionDecision: "ask"` with rule, reason, and receipt |
| heuristic signal on an otherwise allowed action | `permissionDecision: "ask"` with signal and receipt |
| explicit project/user/session `allow` rule | `permissionDecision: "allow"` with exception provenance |
| implicit allow or unsupported tool | empty `{}`; normal host permissions continue |

The output uses the current non-deprecated shape:

```json
{
  "hookSpecificOutput": {
    "hookEventName": "PreToolUse",
    "permissionDecision": "deny",
    "permissionDecisionReason": "hardno blocked builtin.pipe-to-shell: downloaded content would execute immediately without inspection (receipt 4c9c1643)"
  }
}
```

## Trace Data Flow

For a supported `PreToolUse` call:

1. Parse the common fields: session ID, working directory, event name, tool name, and tool input.
2. Normalize the tool input into `policy.Event` without changing the policy core.
3. Open the canonical trace store under `HARDNO_HOME` or the normal hardno home.
4. Derive new-domain state from prior trace decisions.
5. Load project, user, and built-in policy layers.
6. Evaluate the first matching rule.
7. Apply any session exception using the host session ID.
8. Analyze deterministic heuristic signals and promote a signaled hook action to `ask`.
9. Append exactly one JSONL/SQLite event with `source: "hook"`, policy provenance, signals, and receipt ID.
10. Emit the protocol response on stdout and nothing else on stdout.

Diagnostics go to stderr so JSON stdout remains machine-readable.

## Failure Semantics

The hook path fails closed to human review:

- malformed or oversized input;
- unsupported hook event with an invalid structure;
- missing required fields for a supported tool;
- corrupt policy;
- unavailable or unwritable trace store;
- domain-query or session-exception lookup failure;
- response-encoding failure before output.

These failures return exit code `0` with a valid `permissionDecision: "ask"` response and a concise reason. If the trace store itself is unavailable, the reason explicitly says that no receipt could be recorded. Stderr may contain technical detail, but stdout contains only the valid JSON response. Input is capped at 1 MiB.

`PostToolUse` and unknown, well-formed tools return `{}`. They are not internal failures.

## Safe Settings Ownership

`hardno install claude` edits the user settings file atomically. The default location is `~/.claude/settings.json`; tests use `HARDNO_CLAUDE_SETTINGS` to target a temporary file.

The installer adds two idempotent command-hook registrations:

- `PreToolUse` for `Bash|Write|Edit|WebFetch`;
- `PostToolUse` for the same matcher, so the adapter remains compatible with both documented event shapes even though post events make no decision.

Each handler uses exec form with the absolute hardno binary and an ownership marker in its argument vector:

```json
{
  "type": "command",
  "command": "/absolute/path/to/hardno",
  "args": ["hook", "--protocol", "hardno-claude-v1"],
  "timeout": 10,
  "statusMessage": "hardno is checking project policy"
}
```

`hardno uninstall claude` removes only handlers whose argument vector exactly matches that ownership marker. It preserves unrelated handlers, matcher groups, hook events, and top-level settings. Empty hardno-created groups are removed. Both commands:

- parse existing JSON before mutation;
- refuse malformed JSON without changing it;
- write a mode-`0600` temporary file in the same directory;
- sync, close, and atomically rename it;
- are idempotent;
- never install or execute the host application.

## CLI and Product Copy

New commands:

```text
hardno hook [--protocol hardno-claude-v1]
hardno install claude
hardno uninstall claude
```

`hardno status` reports whether the hardno-owned compatibility hooks are installed, without treating the host application itself as a dependency.

The README order is:

1. one-sentence value proposition;
2. 60-second Codex quickstart;
3. denial and receipt screenshots/output;
4. architecture and threat-model boundaries;
5. policy customization;
6. compatibility fixture demonstration;
7. install/uninstall reference;
8. development and verification commands;
9. hackathon attribution and cited problem evidence.

`docs/demo.md` Scene 4 changes from launching another agent to piping recorded PreToolUse fixtures into `hardno hook`, then showing both frontends in the trace. The spoken line remains: "One policy engine. Any agent. Hooks when the agent offers them, PATH shims when it doesn't."

## Testing

All behavior follows a witnessed red-green cycle.

### Golden protocol tests

Committed fixtures cover:

- Bash pipe-to-shell deny;
- package-publish ask;
- obfuscated Bash heuristic ask;
- shell startup and credential Write/Edit asks;
- explicit project allow;
- implicit allow returning `{}`;
- unsupported tool returning `{}`;
- PostToolUse returning `{}`;
- malformed JSON returning valid fail-closed ask JSON;
- corrupt policy and unwritable trace home returning ask;
- trace receipt round-trip with `source: "hook"`.

Golden output comparison decodes and re-indents JSON so object-key order does not create noise. Dynamic receipt IDs are replaced with a stable placeholder before comparison, while a separate assertion proves the real receipt exists in the trace.

### Installer tests

Table-driven tests cover:

- empty settings creation;
- merging into settings with unrelated keys and hooks;
- repeated install idempotence;
- updating a previous hardno binary path without duplication;
- uninstall preserving unrelated hooks;
- repeated uninstall idempotence;
- malformed settings refusal without mutation;
- mode `0600` and atomic replacement behavior;
- status detection using the ownership marker.

### Regression and acceptance

The existing policy, trace, shim, M1, and M2 suites remain green. Final verification runs:

```text
go test ./... -count=1
go vet ./...
go test -race ./... -count=1
CGO_ENABLED=0 go build -trimpath ./cmd/hardno
```

The M3 acceptance session pipes a committed dangerous fixture into `hardno hook`, validates the deny JSON, resolves its receipt with `hardno explain`, and confirms the trace uses the same rule and schema as the wrapped-shell frontend.

## Scope Boundaries

M3 does not:

- install or download another coding agent;
- authenticate with another model provider;
- call any model or agent API;
- add an agent SDK or package dependency;
- claim that hooks observe content inserted without tool calls;
- use PostToolUse as prevention;
- publish the repository, upload a video, or submit Devpost without explicit user authorization.

## Sources Used for the Compatibility Contract

- [Official hook reference](https://code.claude.com/docs/en/hooks): command-hook stdin/stdout behavior, settings locations, current PreToolUse input, current `hookSpecificOutput.permissionDecision` output, and PostToolUse limitations.

