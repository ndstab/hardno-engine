# OpenAI Build Week Submission Checklist

Deadline: **July 21, 2026 at 5:00 PM PT** (**July 22 at 5:30 AM IST**). Treat July 20 as the feature-freeze date and leave the final day for release, recording, upload, and form review.

Official references: [Build Week FAQ](https://openai.devpost.com/details/faqs), [official rules](https://openai.devpost.com/rules), and [submission update](https://openai.devpost.com/updates/45282-openai-build-week-submissions-are-open-plugin-launch).

## Repository and judge path

- [x] Public repository exists: <https://github.com/ndstab/hardno-engine>.
- [x] README leads with the Codex quickstart and includes a safe fixture-driven judge path.
- [x] Supported platforms and Go build requirement are explicit.
- [x] MIT license added at the repository root and linked from the README.
- [x] Published `v0.1.0` with checksum-protected macOS/Linux binaries for ARM64 and AMD64.
- [x] Tested the public release from a clean temporary directory using unauthenticated downloads: checksum, init, deny, and trace receipt passed.
- [x] Confirmed `go test ./... -count=1`, `go vet ./...`, `go test -race ./... -count=1`, and the static build pass at the frozen release commit.
- [x] Confirmed the public repository contains no credentials, private paths, temporary artifacts, or unlicensed third-party assets.

## Demo video

- [x] Script is constrained to under three minutes and keeps Codex as the centerpiece.
- [x] Compatibility proof uses committed JSON fixtures, not a live competing agent.
- [ ] Record Scenes 2 and 3 end-to-end: denial, shell recovery, `hardno log`, and `hardno explain` for the same receipt.
- [ ] Record Scene 4 from the committed fixture and show its trace receipt.
- [ ] State specific Codex + GPT-5.6 contributions: design decisions, test-first slices, and failure-mode verification.
- [ ] Add clear voiceover; keep terminal output legible; avoid unexplained jump cuts.
- [ ] Export under three minutes and watch the final file once at normal speed.
- [ ] Upload publicly to YouTube and verify it plays in a signed-out browser.
- [ ] Put the public YouTube URL into the Devpost form.

## Codex evidence and `/feedback`

- [ ] Keep this primary Codex task; it contains the problem validation, design choices, implementation, tests, and Git history cleanup.
- [ ] At submission time, run `/feedback` in Codex from this task.
- [ ] Complete the feedback flow and copy the resulting Codex session ID immediately into a safe submission note.
- [ ] Paste that exact session ID into Devpost and verify there are no missing or transposed characters.
- [ ] Capture a screenshot or text copy of the feedback confirmation as backup.

Running `/feedback` at submission time is acceptable, but do it before the final form review—not after submitting or closing the task.

## Devpost form

- [ ] Select the **Developer Tools** track.
- [ ] Product name: **hardno-engine**; CLI name: **hardno**.
- [ ] Lead with the concrete problem: agents can review and log actions, but developers need a local enforcement point before high-risk side effects happen.
- [ ] Explain the differentiator: deterministic local policy, recoverable denials, and one canonical receipt trail across frontends.
- [ ] Include installation steps, supported platforms, and the safe fixture-driven judge test path.
- [ ] Add the public repository, public YouTube video, and Codex session ID.
- [ ] Credit Codex + GPT-5.6 accurately; do not claim a runtime model dependency—the runtime is intentionally deterministic and local.
- [ ] Proofread every link in a signed-out browser.
- [ ] Save a draft early, then submit before **July 21, 5:00 PM PT / July 22, 5:30 AM IST**.
- [ ] Capture the submission confirmation page and timestamp.

## Final pitch check

- [ ] Technological implementation: show the policy precedence, fail-open/fail-closed boundary, JSONL/SQLite trace, tests, and static Go binary.
- [ ] Design: show a polished denial, agent recovery, receipts, install/status lifecycle, and a runnable judge path.
- [ ] Potential impact: connect the verification gap to a specific local enforcement layer developers can adopt now.
- [ ] Quality of idea: contrast pre-action enforcement with saturated post-hoc review and observability products without making unsupported market claims.
