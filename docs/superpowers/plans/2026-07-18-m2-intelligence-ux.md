# M2 Intelligence and UX Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Add trace-aware injection signals, explainable receipts, scoped rule exceptions, and polished log/denial output without regressing M1 enforcement.

**Architecture:** A pure deterministic heuristic package annotates policy events with structured signals. The trace schema stores policy layer, original rule, signals, and session exceptions; `explain` reads this canonical record, while `allow` either records a temporary session exception in SQLite or prepends an explicit allow rule to the selected YAML layer.

**Tech Stack:** Existing Go 1.26 CLI, YAML v3, pure-Go SQLite, standard-library tests and subprocess integration tests. No agent SDKs, Anthropic dependencies, hosted services, or LLM runtime calls.

## Global Constraints

- Preserve M1's three-layer precedence, append-only JSONL, SQLite index, supported shim list, and fail-open shim behavior.
- Injection detection on the shim path produces visible `warn` signals unless a deterministic rule already returns `deny` or `ask`.
- Heuristics are deterministic and testable; they never call an LLM or external service.
- The shim can only reason over intercepted commands, their visible payloads, and prior hardno trace events.
- Project exceptions write `.hardno.yaml`; global exceptions write `~/.hardno/policy.yaml`; session exceptions are stored in SQLite and keyed by an explicit or latest session ID.
- YAML mutations are atomic, preserve valid existing ordered rules, and prepend the generated allow rule so first-match semantics are explicit.
- All new behavior follows a witnessed RED→GREEN test cycle.

---

### Task 1: Trace schema v2 and query APIs

**Files:**
- Modify: `internal/trace/event.go`
- Modify: `internal/trace/store.go`
- Modify: `internal/trace/query.go`
- Modify: `internal/trace/store_test.go`

**Interfaces:**
- Add event fields `PolicyLayer`, `OriginalRuleID`, and `Signals []Signal`.
- Add `trace.Signal{ID, Title, Detail, Severity}`.
- Add `(*Store).FindEvent(idPrefix string) (Event, error)` with not-found and ambiguous-prefix errors.
- Add `(*Store).AllowSession(sessionID, ruleID string) error` and `(*Store).SessionAllows(sessionID, ruleID string) (bool, error)`.

- [ ] Write failing migration, round-trip, prefix-query, ambiguity, and session-exception tests.
- [ ] Run `go test ./internal/trace -run 'TestSchemaV2|TestFindEvent|TestSessionAllowance' -v` and confirm expected failures.
- [ ] Add idempotent SQLite column migration, structured signal JSON, prefix lookup, and the `session_allowances` table.
- [ ] Run all trace tests and confirm green, including reopening an M1-format database.

### Task 2: Deterministic heuristic engine

**Files:**
- Create: `internal/heuristic/analyze.go`
- Create: `internal/heuristic/analyze_test.go`

**Interfaces:**
- Produce `heuristic.Analyze(policy.Event) []trace.Signal`.
- Produce `heuristic.ApplyShimDecision(policy.Decision, []trace.Signal) policy.Decision`.

- [ ] Write table-driven failing cases for new-domain pipe-to-shell, Base64 decode-and-execute, `eval`, shell-rc persistence, credential-path writes, benign Base64 display, ordinary redirects, and duplicate-signal suppression.
- [ ] Run the heuristic package tests and confirm compilation fails because the package is absent.
- [ ] Implement the minimum deterministic recognizers and severity mapping.
- [ ] Verify deny/ask decisions are never weakened and implicit allow becomes warn only when a signal exists.
- [ ] Run all heuristic tests green.

### Task 3: Shim signal integration and session exceptions

**Files:**
- Modify: `internal/shim/run.go`
- Modify: `internal/shim/run_test.go`

**Interfaces:**
- Consume `heuristic.Analyze` after policy event construction.
- Check `SessionAllows` only after determining the matched rule ID.
- Preserve the original matched rule in trace data when a session exception converts it to allow.

- [ ] Write failing subprocess tests proving Base64/eval warnings execute, pipe-to-shell denial records a contextual signal, and a session exception changes only the selected session/rule.
- [ ] Run targeted shim tests and confirm the expected failures.
- [ ] Integrate signals, warning rendering, and session exception lookup without changing fail-open behavior.
- [ ] Run shim plus M1 integration tests green.

### Task 4: `hardno explain`

**Files:**
- Create: `internal/cli/explain.go`
- Modify: `internal/cli/run.go`
- Modify: `internal/cli/cli_test.go`

**Interfaces:**
- CLI: `hardno explain <event-id-or-unique-prefix>`.
- Output: event, decision, policy layer, matched/original rule, reason, signals, and session ID.

- [ ] Write failing golden-style output tests for denied, warned, allowed-by-exception, unknown-prefix, and ambiguous-prefix events.
- [ ] Run targeted CLI tests and confirm red.
- [ ] Implement receipt lookup and stable human-readable explanation output.
- [ ] Run CLI tests green.

### Task 5: Project, global, and session `allow`

**Files:**
- Create: `internal/policy/write.go`
- Modify: `internal/policy/load.go`
- Modify: `internal/policy/match.go`
- Modify: `internal/policy/policy_test.go`
- Create: `internal/cli/allow.go`
- Modify: `internal/cli/run.go`
- Modify: `internal/cli/cli_test.go`

**Interfaces:**
- Add `(*Engine).RuleByID(id string) (Rule, bool)`.
- Add `policy.PrependRule(filename string, rule Rule) error` using atomic same-directory replacement and mode `0600`.
- CLI forms:
  - `hardno allow <rule-id> --project`
  - `hardno allow <rule-id> --global`
  - `hardno allow <rule-id> --session [session-id]` where omitted ID selects the latest session.

- [ ] Write failing tests for rule lookup, atomic creation/update, duplicate exception idempotence, malformed YAML refusal, project/global precedence, latest-session selection, and invalid rule/scope diagnostics.
- [ ] Run targeted policy and CLI tests red.
- [ ] Implement generated rule IDs as `allow.<original-rule-id>` with the exact original matcher and prepend semantics.
- [ ] Implement session rows without modifying YAML.
- [ ] Run policy and CLI tests green.

### Task 6: Log/denial polish and M2 acceptance session

**Files:**
- Modify: `internal/cli/log.go`
- Modify: `internal/shim/run.go`
- Modify: `integration/wrap_test.go`

**Acceptance flow:**

```text
wrapped agent attempts a deterministic dangerous action
→ hardno denies and records contextual signals
→ hardno log highlights the receipt
→ hardno explain shows rule, layer, reason, and signals
→ hardno allow creates a project exception
→ a fresh wrapped retry executes a harmless fake real binary
```

- [ ] Write the failing subprocess acceptance test using a fake `npm` executable so no network or publishing occurs.
- [ ] Add stable decision labels, signal counts, suggested `explain` command, and exception-aware copy.
- [ ] Run `go test ./... -count=1`, `go vet ./...`, race tests, and a CGO-disabled build.
- [ ] Run the live M2 demo against an isolated home and project, show its output, and stop before M3.

## Self-review result

- M2 scope covers all three approved heuristic families, `explain`, `allow`, log polish, and denial polish.
- No Claude/Anthropic/other-agent package, service, model, or build dependency is introduced.
- The plan explicitly preserves M1 failure semantics and tests M1 integration after each cross-cutting change.
- The shim's visibility limitation is reflected honestly: no claim is made that it observes arbitrary file reads or every process.
