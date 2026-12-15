# 0006: Phase 9.3 scope — agent-done docs vs owner-needed tasks

- **Status:** Accepted (owner-approved 2026-12-15: "start 9.3 and do whatever you can do and wait for me for what you can do and note it in decision"). Implementation on branch `feat/phase9.3-docs-demo`, stacked on `feat/phase9.2-fuzzing` (`6658826`) because the 9.1+9.2 pull request is not yet merged (verified 2026-12-15: `origin/main` is still `86e13e0`, the banner merge PR #28). Related: PRD §5 Phase 9.3, §1.3 threat boundary, decision `0005` (dashboard/T23 deferred), decision `0002`.

## Context

Phase 9.3 (PRD §5) is: finalize `README.md`, threat model docs, quickstart guide, and terminal demo recording. Phases 9.1 (benchmarks, G2) and 9.2 (fuzzing) are complete, committed, and pushed on `feat/phase9.2-fuzzing`, but not merged — so a fresh 9.3 branch from updated `main` is not yet possible. The owner asked to start 9.3 now, do everything doable without them, and record what needs them here.

Verified starting state (2026-12-15): no `docs/quickstart.md`, no `docs/threat-model.md`, no demo assets existed; `examples/invoice.yaml` (+ `examples/prompts/extract.txt`, `examples/samples/invoice.txt`) is ready. A full quickstart rehearsal against the current binary (clean folder: init → check allow/large/deny → test → serve → approve → log verify) passes — see `docs/quickstart.md` "Rehearsal record".

## Decision

1. **Branch shape:** stay stacked. 9.3 is built on `feat/phase9.3-docs-demo` on top of `feat/phase9.2-fuzzing`, so a single owner-opened PR can carry 9.1+9.2+9.3 in order. When the owner merges 9.1+9.2 (or all three), rebase/retarget accordingly. Nothing is pushed or merged by the agent; no PR is opened by the agent.
2. **Agent-done in 9.3 (no owner needed):** finalize README status/wording (correcting stale "pending review / nothing pushed" lines for 9.1/9.2/9.3), write `docs/threat-model.md`, write `docs/quickstart.md`, write the demo script `examples/demo.sh`, rehearse the quickstart in a clean folder here, run the full gates (`cargo test --all-features`, clippy `-D warnings`, `cargo fmt --check`), and commit on the 9.3 branch for owner review.
3. **Paused for the owner (this record is the note):**
   - **Merge first:** open and merge the 9.1+9.2 PR (then this 9.3 branch, or retarget it). CI green on that PR is still unproven until it exists.
   - **Demo recording approval:** approve running `examples/demo.sh` as the recorded demo, record it (or approve a recording tool install — `asciinema` is not installed; only `script` is present, and installing tools needs owner approval), and approve the final recording before it is published/linked.
   - **Own quickstart walk:** run `docs/quickstart.md` once on the owner's own machine and confirm; the exit gate ("a clean environment completes the quickstart", PRD §5 Phase 9) is not claimed complete until this happens.
   - **Final wording:** approve the README status lines and the threat-model wording once reviewed.
   - **9.4 stays out of 9.3:** release binaries (linux amd64/arm64, macOS) and `deploy/Dockerfile` need separate owner release approval (version/tag decision) and are not started here.
4. **No invention:** threat-model and quickstart content is drawn from `HYDRA_PRD.md` (§1.3, §2, §4.x, §5, §6) and verified local behaviour only. Gaps found during rehearsal are fixed in docs only; any behaviour gap is reported, not invented around.

## Alternatives considered

- Wait for the 9.1+9.2 merge before starting 9.3: rejected by the owner ("start 9.3 ... do whatever you can do"); an idle wait wastes a docs-only phase that does not depend on code changes.
- Fresh 9.3 branch directly from stale `main` (`86e13e0`): rejected — it would miss the 9.1/9.2 README sections and force a messy rebase later; stacking keeps history linear.
- Treat the recording-tool install as routine and install `asciinema` automatically: rejected — new tool installs are a pause point (owner approval), consistent with the 9.1/9.2 tool approvals.

## Consequences and follow-up

- 9.3 deliverables: updated `README.md`, new `docs/threat-model.md`, new `docs/quickstart.md`, new `examples/demo.sh`, this record. No code, dependency, or config changes.
- Phase 9 exit gate remains **open** until: CI green for the merged 9.1–9.3 stack, owner quickstart walk done, demo recording approved, and 9.4 release approved/done. T01–T22 + T24–T27 are proven locally at each phase gate; ex-T23 stays deferred post-v1 (decision `0005`).
- If the owner merges 9.1+9.2 first and wants 9.3 rebased onto fresh `main` before review, that rebase is mechanical (docs-only conflicts at most).
- **Update 2026-12-15:** 9.1+9.2 merged via PR #29 (`6c3aa74`; CI green — fmt/clippy/test + fuzz seed replay). `feat/phase9.3-docs-demo` (`b6c0ce3`) now sits directly on merged `main`, so no rebase/retarget is needed; this branch is opened as its own PR with `main` as base. Remaining owner pause points unchanged: merge this PR, approve/record the demo, own quickstart walk, and separate 9.4 release approval.
