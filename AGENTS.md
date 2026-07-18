# hardno-engine — Agent Context

You are building **hardno-engine** (CLI binary: `hardno`), a local guardrail runtime for AI coding agents, for the **OpenAI Build Week Hackathon** (Developer Tools track, deadline **July 21, 2026, 5:00 PM PT** — hard deadline, ~3 days).

## Read these first, in order

1. `docs/spec.md` — the full approved design. It is the source of truth. All architecture decisions in it were deliberated and approved by the project owner; do not relitigate them.
2. `docs/demo.md` — the demo script. Build exactly what the video needs first; the demo is the acceptance test.

## Decisions already made (do not reopen)

- **Language:** Go, single static binary. Chosen for fast process startup (shims run on every agent action) and cross-compilation.
- **Architecture:** one core (policy engine + trace store), two frontends: PATH-shim wrapper (`hardno wrap`, built FIRST, demo centerpiece guarding Codex) and Claude Code hook adapter (day 3, proves universality).
- **Failure semantics:** hook path fails **closed** (→ `ask`); shim path fails **open** (exec real binary + log). This asymmetry is intentional — a guardrail that bricks the user's shell gets uninstalled.
- **Config:** layered YAML — project `.hardno.yaml` → user `~/.hardno/policy.yaml` → built-in defaults; first match at the highest layer wins.
- **Trace:** append-only JSONL per session + SQLite index. This one format feeds `log`, injection heuristics, and future replay — do not fork formats.
- **Injection detection ships as warnings/`ask` in v1,** not silent hard blocks (false-positive rates unknown).
- **Scope guard:** full v1 scope is retained, only resequenced for the hackathon (see milestone table in spec). If day-3 time pressure forces cuts, the cut order is specified at the end of the Milestones section of the spec. Never cut the shim, the heuristics, or `log`.

## Why this product (pitch context for README/video)

- Sonar State of Code 2026: 96% of devs don't fully trust AI-generated code; only 48% always verify.
- Prompt injection is the #2 developer pain of 2026 (analysis of ~1000 dev posts) as agents consume external content.
- The AI code *review* market is saturated ($1.2B+ raised: CodeRabbit, Greptile, Qodo), while runtime controls remain fragmented across agent-specific sandboxes, permissions, hooks, and logs. **A developer's policy should belong to the project, not to whichever agent happens to be running.** hardno is the portable local enforcement and evidence layer across those agents.
- The product was requested nearly verbatim on HN's "Ask HN: What developer tool do you wish existed in 2026?": *"a runtime layer for AI agents that enforces execution boundaries: traces, replay, and a hard 'no' when something unsafe is about to run."* That quote names the tool.
- **Name lore (optional repository-only aside):** the repo is `hardno-engine` — a pun on **Hadron Engine**, the signature ability of the Pokémon Miraidon. Keep third-party references out of the submission video and primary Devpost pitch. The CLI binary is just `hardno`.

## Working style

- **Demo-driven:** before implementing a feature, check it against `docs/demo.md`. Scenes 2 and 3 (block + trace) are non-negotiable; Scene 4 (hook adapter) is day 3.
- **Deny messages are product surface, not error output.** Invest in their formatting and copy — they are what the judges see.
- **Testing:** table-driven unit tests for policy matching; scripted-session integration tests for the shim; golden-file tests for the hook JSON protocol; failure-mode tests (corrupt config, unwritable trace dir, missing real binary). Write tests alongside, not after.
- **Judging criteria to optimize:** technological implementation (skillful Codex usage — keep sessions coherent, use `/feedback` for the session ID), design (a complete, coherent product experience — CLI polish counts), potential impact (lean on the pitch context above), quality of idea.

## Submission checklist (day 3)

- [ ] Public repo with README (what it is, why, quickstart: `go install` or release binary, `hardno init`, `hardno wrap -- codex`)
- [ ] Demo video <3 min, public on YouTube, following `docs/demo.md`
- [ ] Codex session ID via `/feedback`
- [ ] Devpost submission form on the Developer Tools track before July 21, 5 PM PT
