# M3 Compatibility and Submission Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Ship a dependency-free hook compatibility frontend, safe settings install/uninstall, and a Codex-first submission experience backed by fixture-driven evidence.

**Architecture:** A focused `internal/hook` package translates current command-hook JSON into the existing policy, heuristic, and trace types and emits machine-only JSON decisions. A separate `internal/compat` package owns atomic settings mutations through an exact argument-vector marker. The CLI wires those packages into `hook`, `install claude`, `uninstall claude`, and `status`; README and demo changes keep Codex + GPT-5.6 central.

**Tech Stack:** Existing Go 1.26 single binary, standard-library JSON and filesystem APIs, YAML v3, pure-Go SQLite, standard-library golden and integration tests. No agent SDK, model API, hosted service, Node/Python package, or runtime LLM call.

## Global Constraints

- Preserve project → user → built-in first-match policy precedence.
- Preserve append-only JSONL plus SQLite as the only trace format.
- Hook failures return a valid `ask` response with exit code `0`; shim failures remain open.
- Implicit hook allows return `{}` so native host permissions are not weakened.
- Explicit hardno allow rules may return `allow`; heuristic warnings and core `warn` become `ask` on the hook path.
- Hook stdout contains exactly one JSON object and no human diagnostics.
- Input is capped at 1 MiB.
- Settings writes are atomic, mode `0600`, idempotent, and preserve unrelated JSON.
- Fixture evidence replaces a live competing-agent run in the submission video.
- Each implementation slice follows a witnessed RED → GREEN cycle, then a focused commit and `git push origin HEAD:main`.

---

### Task 1: Hook protocol parsing and event normalization

**Files:**
- Create: `internal/hook/protocol.go`
- Create: `internal/hook/protocol_test.go`

**Interfaces:**
- Produce `hook.Input` with `SessionID`, `CWD`, `HookEventName`, `ToolName`, and `ToolInput json.RawMessage`.
- Produce `hook.Response` and `hook.SpecificOutput` matching the current `hookSpecificOutput` JSON shape.
- Produce `Normalize(input Input) (policy.Event, bool, error)` where `bool` reports a supported PreToolUse action.

- [ ] **Step 1: Write table-driven failing normalization tests**

Cover exact inputs and results:

```go
tests := []struct {
    name string
    in   hook.Input
    want policy.Event
    supported bool
    wantErr string
}{
    {name: "bash", in: input("PreToolUse", "Bash", `{"command":"npm publish"}`), want: policy.Event{ActionType: "exec", Argv: []string{"npm publish"}}, supported: true},
    {name: "write", in: input("PreToolUse", "Write", `{"file_path":"/work/.env","content":"x"}`), want: policy.Event{ActionType: "file-write", Path: "/work/.env"}, supported: true},
    {name: "edit", in: input("PreToolUse", "Edit", `{"file_path":"/Users/dev/.zshrc","old_string":"a","new_string":"b"}`), want: policy.Event{ActionType: "file-write", Path: "/Users/dev/.zshrc"}, supported: true},
    {name: "web fetch", in: input("PreToolUse", "WebFetch", `{"url":"https://updates.example/install"}`), want: policy.Event{ActionType: "network", Domain: "updates.example"}, supported: true},
    {name: "unknown tool", in: input("PreToolUse", "Read", `{"file_path":"README.md"}`), supported: false},
    {name: "post tool", in: input("PostToolUse", "Bash", `{"command":"npm publish"}`), supported: false},
    {name: "missing command", in: input("PreToolUse", "Bash", `{}`), wantErr: "Bash command is required"},
}
```

- [ ] **Step 2: Run the test and witness RED**

Run:

```text
env GOCACHE=/private/tmp/hardno-go-cache go test ./internal/hook -run TestNormalize -v
```

Expected: build failure because `internal/hook` does not exist.

- [ ] **Step 3: Implement the minimum protocol types and normalizer**

Use small tool-specific structs and `net/url`:

```go
type Input struct {
    SessionID string          `json:"session_id"`
    CWD string                `json:"cwd"`
    HookEventName string      `json:"hook_event_name"`
    ToolName string           `json:"tool_name"`
    ToolInput json.RawMessage `json:"tool_input"`
}

type Response struct {
    HookSpecificOutput *SpecificOutput `json:"hookSpecificOutput,omitempty"`
}

type SpecificOutput struct {
    HookEventName string `json:"hookEventName"`
    PermissionDecision string `json:"permissionDecision"`
    PermissionDecisionReason string `json:"permissionDecisionReason"`
}
```

For Bash, keep the entire command in one `Argv` element so existing regexes see it unchanged. Set `WorkingDir` and `ProjectDir` from `Input.CWD`; later runtime options may override project scope.

- [ ] **Step 4: Run normalization tests GREEN**

Run the focused package test, then `go test ./internal/policy ./internal/heuristic ./internal/hook -count=1`.

- [ ] **Step 5: Commit and push**

```text
git add internal/hook/protocol.go internal/hook/protocol_test.go
git commit -m "feat: normalize hook protocol events"
git push origin HEAD:main
```

### Task 2: Hook-specific heuristic decisions

**Files:**
- Modify: `internal/heuristic/analyze.go`
- Modify: `internal/heuristic/analyze_test.go`

**Interfaces:**
- Produce `heuristic.ApplyHookDecision(policy.Decision, []trace.Signal) policy.Decision`.

- [ ] **Step 1: Write failing decision-mapping tests**

Add cases proving:

```go
tests := []struct {
    name string
    decision policy.Decision
    signals []trace.Signal
    want policy.Action
}{
    {name: "deny remains deny", decision: policy.Decision{Action: policy.Deny}, signals: highSignal(), want: policy.Deny},
    {name: "ask remains ask", decision: policy.Decision{Action: policy.Ask}, want: policy.Ask},
    {name: "warn becomes ask", decision: policy.Decision{Action: policy.Warn}, want: policy.Ask},
    {name: "signaled implicit allow asks", decision: policy.Decision{Action: policy.Allow, Layer: "implicit"}, signals: highSignal(), want: policy.Ask},
    {name: "clean explicit allow stays allow", decision: policy.Decision{Action: policy.Allow, RuleID: "allow.builtin.npm-publish", Layer: "project"}, want: policy.Allow},
}
```

- [ ] **Step 2: Run and witness RED**

Run `go test ./internal/heuristic -run TestApplyHookDecision -v`; expect undefined function.

- [ ] **Step 3: Implement minimal mapping**

Rules:

```go
func ApplyHookDecision(decision policy.Decision, signals []trace.Signal) policy.Decision {
    if decision.Action == policy.Deny || decision.Action == policy.Ask {
        return decision
    }
    if decision.Action == policy.Warn || len(signals) > 0 {
        decision.Action = policy.Ask
        if decision.RuleID == "" && len(signals) > 0 {
            decision.RuleID = "heuristic." + strings.TrimPrefix(signals[0].ID, "injection.")
            decision.RuleName = signals[0].Title
            decision.Reason = signals[0].Detail
            decision.Layer = "heuristic"
        }
    }
    return decision
}
```

- [ ] **Step 4: Run heuristic and shim regression tests GREEN**

Run `go test ./internal/heuristic ./internal/shim -count=1`.

- [ ] **Step 5: Commit and push**

Commit as `feat: add fail-closed hook decisions`, then push `HEAD:main`.

### Task 3: Hook runtime, trace receipts, and golden fixtures

**Files:**
- Create: `internal/hook/run.go`
- Create: `internal/hook/run_test.go`
- Create: `internal/hook/testdata/pretool_pipe.in.json`
- Create: `internal/hook/testdata/pretool_pipe.out.json`
- Create: `internal/hook/testdata/pretool_publish.in.json`
- Create: `internal/hook/testdata/pretool_publish.out.json`
- Create: `internal/hook/testdata/pretool_obfuscated.in.json`
- Create: `internal/hook/testdata/pretool_obfuscated.out.json`
- Create: `internal/hook/testdata/pretool_write_rc.in.json`
- Create: `internal/hook/testdata/pretool_write_rc.out.json`
- Create: `internal/hook/testdata/pretool_allow.in.json`
- Create: `internal/hook/testdata/pretool_allow.out.json`
- Create: `internal/hook/testdata/pretool_implicit.in.json`
- Create: `internal/hook/testdata/pretool_implicit.out.json`
- Create: `internal/hook/testdata/posttool.in.json`
- Create: `internal/hook/testdata/posttool.out.json`

**Interfaces:**
- Produce `hook.Options{Home, ProjectDir string; MaxInputBytes int64}`.
- Produce `hook.Run(ctx context.Context, stdin io.Reader, stdout, stderr io.Writer, opts Options) int`.

- [ ] **Step 1: Write failing golden and failure-mode tests**

The test helper must:

1. replace `$PROJECT` in fixture input with `t.TempDir()`;
2. run with a temporary `HARDNO_HOME` equivalent;
3. decode output JSON;
4. replace any eight-character receipt suffix in the reason with `<receipt>`;
5. compare indented JSON with the committed golden;
6. open the trace and assert supported PreToolUse events produced one `source: "hook"` receipt.

Add separate tests for malformed JSON, input larger than 1 MiB, corrupt `.hardno.yaml`, and a home path that is a regular file. Every failure must return code `0`, valid JSON, and `permissionDecision: "ask"`.

- [ ] **Step 2: Run and witness RED**

Run `go test ./internal/hook -run 'TestGolden|TestFailsClosed' -v`; expect undefined `Run`.

- [ ] **Step 3: Implement bounded input and fail-closed output**

Use `io.LimitReader(stdin, max+1)`, `json.Decoder.DisallowUnknownFields()` only for the common top-level fields if forward compatibility remains acceptable, and a single response encoder. `writeAsk` always emits:

```json
{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"ask","permissionDecisionReason":"hardno could not verify this action: <reason>"}}
```

Keep technical errors on stderr.

- [ ] **Step 4: Implement evaluation and receipt creation**

For supported PreToolUse:

1. open trace;
2. set `NewDomain` with `HasDomain`;
3. load policy;
4. evaluate;
5. apply session exception keyed by `Input.SessionID` and the original rule ID;
6. analyze signals;
7. call `ApplyHookDecision`;
8. append one event with source `hook` and agent `compatibility-hook`;
9. map deny/ask/explicit allow to JSON; return `{}` for implicit allow.

Reasons include the rule ID, policy reason, and `event.ID[:8]`. PostToolUse and unknown tools return `{}` without trace duplication.

- [ ] **Step 5: Run hook goldens and all core regressions GREEN**

Run:

```text
go test ./internal/hook -count=1 -v
go test ./internal/policy ./internal/trace ./internal/heuristic ./internal/shim ./integration -count=1
```

- [ ] **Step 6: Commit and push**

Commit as `feat: enforce policy through hook fixtures`, then push `HEAD:main`.

### Task 4: CLI `hardno hook`

**Files:**
- Modify: `internal/cli/run.go`
- Modify: `internal/cli/cli_test.go`
- Create: `internal/cli/hook.go`
- Create: `integration/hook_test.go`

**Interfaces:**
- CLI accepts `hardno hook` and installer-owned `hardno hook --protocol hardno-claude-v1`.
- Any other hook argument returns usage code `2` without reading stdin.

- [ ] **Step 1: Write failing CLI tests**

Feed the committed pipe fixture through `cli.Run`, assert exit `0`, decode deny JSON, and find the trace receipt. Add invalid-protocol and extra-argument cases expecting code `2` on stderr.

Also write `TestHookFixtureSharesPolicyAndTrace`: build `hardno`, set isolated `HARDNO_HOME` and project, pipe `pretool_pipe.in.json` into `hardno hook`, decode deny, extract the receipt prefix, run `hardno explain`, and assert the same rule, layer, signal, and source `hook`.

- [ ] **Step 2: Run and witness RED**

Run `go test ./internal/cli -run TestHook -v` and `go test ./integration -run TestHookFixtureSharesPolicyAndTrace -v`; expect usage/unknown-command failures because the CLI route is absent.

- [ ] **Step 3: Wire the hook package without stdout contamination**

`runHook` passes `hardnoHome(getenv)` and `projectDir(getenv)` into `hook.Run`. Add usage:

```text
hardno hook [--protocol hardno-claude-v1]
```

- [ ] **Step 4: Run CLI, hook, and integration tests GREEN**

Run `go test ./internal/cli ./internal/hook ./integration -count=1`. The existing wrapped-shell acceptance test and new fixture test must both pass, proving the frontends share policy and trace formats.

- [ ] **Step 5: Commit and push**

Commit as `feat: expose hook compatibility command`, then push `HEAD:main`.

### Task 5: Atomic compatibility settings ownership

**Files:**
- Create: `internal/compat/settings.go`
- Create: `internal/compat/settings_test.go`

**Interfaces:**
- Produce `compat.Install(filename, binary string) (bool, error)`.
- Produce `compat.Uninstall(filename string) (bool, error)`.
- Produce `compat.Installed(filename string) (bool, error)`.
- Export `compat.ProtocolMarker = "hardno-claude-v1"` only if CLI tests need it.

- [ ] **Step 1: Write table-driven failing settings tests**

Test empty creation, merge with unrelated top-level settings, merge into unrelated PreToolUse groups, idempotent reinstall, old binary-path replacement, selective uninstall, idempotent uninstall, malformed JSON unchanged, and `0600` mode.

The ownership predicate must require all of:

```text
type == "command"
args == ["hook", "--protocol", "hardno-claude-v1"]
```

Do not identify ownership from binary basename alone.

- [ ] **Step 2: Run and witness RED**

Run `go test ./internal/compat -v`; expect missing package.

- [ ] **Step 3: Implement generic JSON preservation and atomic write**

Decode the root into `map[string]any`, mutate only `hooks`, and preserve unrelated values. On install, first remove every owned handler across all hook events, preserving non-owned siblings; then append canonical PreToolUse and PostToolUse groups. On uninstall, remove owned handlers and empty groups/events.

Write with `json.MarshalIndent(root, "", "  ")`, a trailing newline, same-directory `os.CreateTemp`, `Chmod(0600)`, `Sync`, `Close`, and `Rename`.

- [ ] **Step 4: Run settings tests GREEN**

Run `go test ./internal/compat -count=1 -v` and `go test ./... -count=1`.

- [ ] **Step 5: Commit and push**

Commit as `feat: manage compatibility hook settings`, then push `HEAD:main`.

### Task 6: Install, uninstall, and status CLI

**Files:**
- Create: `internal/cli/compat.go`
- Modify: `internal/cli/run.go`
- Modify: `internal/cli/status.go`
- Modify: `internal/cli/cli_test.go`

**Interfaces:**
- CLI accepts exactly `hardno install claude` and `hardno uninstall claude`.
- Settings path is `HARDNO_CLAUDE_SETTINGS` when set, otherwise `<user-home>/.claude/settings.json`.
- `hardno status` prints `compatibility hooks  installed|absent|invalid` plus the settings path.

- [ ] **Step 1: Write failing CLI lifecycle tests**

Use `HARDNO_CLAUDE_SETTINGS` in a temporary directory. Assert install output states that no host application was installed, status reports installed, repeated install is unchanged, uninstall preserves an unrelated hook, and status returns absent. Malformed settings must return code `1` and preserve bytes.

- [ ] **Step 2: Run and witness RED**

Run `go test ./internal/cli -run 'TestCompatibility|TestStatusReportsCompatibility' -v`.

- [ ] **Step 3: Implement lifecycle routing**

Resolve `os.Executable()` to an absolute path for the handler command. Print clear copy:

```text
Installed hardno compatibility hooks in <path>.
No agent, SDK, or model dependency was installed.
```

For unchanged installs/uninstalls, say so and return `0`.

- [ ] **Step 4: Run CLI and full regressions GREEN**

Run `go test ./internal/cli ./internal/compat ./... -count=1`.

- [ ] **Step 5: Commit and push**

Commit as `feat: add compatibility lifecycle commands`, then push `HEAD:main`.

### Task 7: Codex-first README, fixture demo, and submission checklist

**Files:**
- Create: `README.md`
- Modify: `docs/demo.md`
- Create: `docs/submission-checklist.md`

**Interfaces:**
- README quickstart begins with `hardno init` and `hardno wrap -- codex`.
- Scene 4 pipes a committed fixture into `hardno hook`; it never launches another agent.
- Submission checklist includes public repo, release/installation smoke test, video, `/feedback` session ID, Devpost fields, and deadline conversion.

- [ ] **Step 1: Write the README and update Scene 4**

README sections follow the approved design order. Include explicit boundaries: supported PATH binaries only, hooks see only exposed tool calls, not an OS sandbox, local JSONL/SQLite storage, no runtime model call. Cite primary sources for any numerical market/problem claims; omit claims without a direct source.

Scene 4 uses:

```text
HARDNO_SESSION_ID=fixture-demo hardno hook < internal/hook/testdata/pretool_pipe.in.json
hardno log fixture-demo
```

The voiceover leads with Codex and describes the fixture as a protocol compatibility proof.

- [ ] **Step 2: Write the submission checklist**

Include exact user actions:

```text
1. Run `/feedback` in this Codex task and save the session ID.
2. Confirm https://github.com/ndstab/hardno-engine is public.
3. Record/export a public YouTube video under three minutes.
4. Complete the Developer Tools track fields.
5. Submit before July 21, 2026, 5:00 PM PT.
```

Do not claim that repository publication, video upload, or Devpost submission has happened until independently verified.

- [ ] **Step 3: Run acceptance and documentation checks GREEN**

Run the focused integration test, `go test ./... -count=1`, `git diff --check`, and scan README for stale placeholders or uncited numerical claims.

- [ ] **Step 4: Commit and push**

Commit as `docs: finish Codex-first submission experience`, then push `HEAD:main`.

### Task 8: Final M3 verification and fixture demo

**Files:**
- Modify only files required by witnessed verification failures.

**Interfaces:**
- Produce a clean, reproducible static binary and recorded terminal output for the fixture-based compatibility proof.

- [ ] **Step 1: Run all automated verification from a clean state**

```text
env GOCACHE=/private/tmp/hardno-go-cache go test ./... -count=1
env GOCACHE=/private/tmp/hardno-go-cache go vet ./...
env GOCACHE=/private/tmp/hardno-go-cache go test -race ./... -count=1
env CGO_ENABLED=0 GOCACHE=/private/tmp/hardno-go-cache go build -trimpath -o /private/tmp/hardno-m3-static ./cmd/hardno
```

- [ ] **Step 2: Run the live isolated fixture demo**

Use a temporary hardno home and project. Pipe the dangerous fixture into `/private/tmp/hardno-m3-static hook`, capture the valid deny JSON, run `explain` on its receipt, and run `log` for the fixture session. Confirm no host agent binary, account, API key, or network call is needed.

- [ ] **Step 3: Audit dependencies and repository state**

Run `go list -m all`, scan `go.mod`/`go.sum` for agent/Anthropic SDKs, `git status --short`, and `git ls-remote origin refs/heads/main`. The only non-standard modules remain YAML and pure-Go SQLite dependencies.

- [ ] **Step 4: Commit any verification-only fixes and push**

Only if a witnessed failure required a fix: write a failing regression test first, implement it, rerun the complete verification, commit, and push.

- [ ] **Step 5: Stop before external submission actions**

Report the public repository URL, exact verified commit, test evidence, fixture demo output, and remaining human-only video/Devpost/`/feedback` steps. Do not upload or submit without explicit authorization.

## Plan Self-Review

- Every approved design requirement maps to a task: protocol and failure semantics (Tasks 1–4), safe lifecycle management (Tasks 5–6), Codex-first submission surfaces (Task 7), and static/dependency/acceptance verification (Task 8).
- All cross-task types use the same names: `hook.Input`, `hook.Response`, `hook.SpecificOutput`, `hook.Options`, `hook.Run`, `compat.Install`, `compat.Uninstall`, and `compat.Installed`.
- There are no implementation placeholders; each behavior includes an exact command, output contract, or mutation rule.
- M3 remains one coherent release milestone. External publication steps beyond the already authorized GitHub repository are explicitly excluded.
