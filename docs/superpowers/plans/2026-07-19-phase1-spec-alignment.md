# Phase 1 Specification Alignment Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Close the two strict v1 specification gaps, align the README with implemented behavior, and add the owner-approved MIT license.

**Architecture:** Keep the policy engine and event schema unchanged. Add Google Cloud credentials to the built-in path rules. Add one indexed trace query that finds a new-domain `WebFetch` in the same session within five minutes, pass that domain into a context-aware heuristic analyzer, and promote a later hook execution to `ask` through the existing hook decision mapper.

**Tech Stack:** Existing Go 1.26 codebase, standard library, existing YAML/SQLite dependencies, Markdown, MIT license text.

## Global Constraints

- Preserve project → user → built-in first-match policy precedence.
- Preserve JSONL plus SQLite as the only trace format.
- Preserve hook fail-closed and shim fail-open semantics.
- Add no model, agent SDK, network, or runtime dependency.
- Follow witnessed RED → GREEN cycles for behavior changes.

---

### Task 1: Google Cloud credential protection

**Files:**
- Modify: `internal/policy/policy_test.go`
- Modify: `internal/policy/defaults.go`

- [ ] Add a built-in decision case for `/Users/dev/.config/gcloud/application_default_credentials.json` expecting `ask` from a Google Cloud credential rule.
- [ ] Run the focused policy test and witness the implicit-allow failure.
- [ ] Add the narrow `**/.config/gcloud/**` built-in rule.
- [ ] Run the focused policy package tests green.

### Task 2: Same-session external-content correlation

**Files:**
- Modify: `internal/trace/query.go`
- Modify: `internal/trace/store_test.go`
- Modify: `internal/heuristic/analyze.go`
- Modify: `internal/heuristic/analyze_test.go`
- Modify: `internal/hook/run.go`
- Modify: `internal/hook/run_test.go`

- [ ] Add trace-query tests proving a recent same-session `WebFetch` governed by `builtin.new-domain` is found, while another session and an event older than five minutes are ignored.
- [ ] Run the focused trace test and witness the missing-method failure.
- [ ] Implement `RecentExternalDomain(sessionID string, since time.Time) (string, bool, error)` against the existing SQLite index.
- [ ] Add analyzer tests proving a later exec receives `injection.external-content-execution`, while non-exec and empty context events do not.
- [ ] Run the focused heuristic test and witness the missing-context failure.
- [ ] Add `heuristic.Context` and `AnalyzeWithContext`, preserving `Analyze` for existing callers.
- [ ] Add an end-to-end hook test: new-domain `WebFetch`, then benign Bash in the same session, produces `ask` and two canonical receipts; another session remains implicit allow.
- [ ] Run the focused hook test and witness the missing-correlation failure.
- [ ] Query the five-minute context in `hook.Run` and feed it to `AnalyzeWithContext`; trace-query failure remains fail-closed.
- [ ] Run hook, heuristic, trace, shim, and integration tests green.

### Task 3: README and MIT license

**Files:**
- Create: `LICENSE`
- Modify: `README.md`

- [ ] Replace the over-broad heuristic sentence with the four implemented signals: immediate new-domain shell execution, recent same-session external fetch followed by execution, decoded execution, and sensitive persistence.
- [ ] Add standard MIT license text for 2026 ndstab.
- [ ] Add a README license section.
- [ ] Run `git diff --check` and scan for stale heuristic claims.

### Task 4: Final verification and Git checkpoint

- [ ] Run `go test ./... -count=1`.
- [ ] Run `go vet ./...`.
- [ ] Run `go test -race ./... -count=1`.
- [ ] Run `CGO_ENABLED=0 go build -trimpath ./cmd/hardno`.
- [ ] Confirm the worktree contains only intended changes.
- [ ] Commit the plan, code, tests, README, and license with no co-author trailers.
- [ ] Push `main` and confirm `HEAD == origin/main`.
