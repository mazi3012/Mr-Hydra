# 0007: Pre-v1.0.0 gap close-out — audit list, fix order, release ownership

- **Status:** Accepted execution (owner 2026-12-15: "can you do this yourself or I need to help you in this?" — agent does everything doable alone; owner keeps tag/publish/merge and two ~5-minute checks). Related: PRD §5 Phase 9.4, decisions `0005` (T23 deferred), `0006` (9.3 pause points).

## Context

Owner asked for a read-only, phase-by-phase audit before release ("do not edit anything, just report"). The audit (2026-12-15, chat + this record) found the engine sound — Phases 1.1–8, 9.1–9.3, latency close-out PR #31 all merged, CI green on `main` (a8cc7ef), T01–T22 + T24–T27 proven, ex-T23 deferred by decision `0005` — with these gaps:

**Must fix before release**
1. Slow runs list: `GET /v1/runs` rescanned all events per run under the store lock — O(runs × events); soak 35,060 events / 17,529 runs ≈ 614M parses, daemon stalled. Telegram `/runs`/`/pending`/`/run` had the same pattern.
2. Release missing: no `deploy/Dockerfile`, no release workflow/binaries/checksums, no tag.
3. Version still `0.1.0` — needs bump + owner tag-name approval.
4. Owner exit checks: quickstart walk on own machine; demo approval/recording (only `examples/demo.sh` exists).

**Small tidy (no engine risk)**
5. README called 9.3 "pending owner review" in four places; PR #31 fixes undescribed; contents list lacked a benchmarks pointer.
6. PRD §4.5 showed the old single `latency_us` response field (signed event field correctly stays `latency_us`).
7. `.gitignore` had no Hydra data entries — no secret tracked today, but one careless commit could leak `.hydra/` tokens/keys/DB.
8. Demo script assumed port 8080 free, fixed `sleep`s, no readiness check.

**Later / not blockers**
9. Old merged branches deletable with owner approval (not done here).
10. `GET /v1/events`, SSE follow, approval paths still scan the full log per request — fine now, watch at scale.

## Decision

1. **Close order:** sync `main` → runs-list fix on its own branch `fix/runs-list-single-pass` → docs/.gitignore/demo tidy on the same branch (commits kept separate) → version bump + container file + release workflow on `feat/phase9.4-release` → full gates → owner review.
2. **Runs-list fix:** `run_facts_all` (single pass, O(events)) shared by `GET /v1/runs` and Telegram projections; per-run scans deleted. No schema/event change. Verified by the extended runs-list test (62 runs) + full gates.
3. **Release (9.4):** workspace version `0.1.0` → `1.0.0` (owner tag suggestion `v1.0.0` — owner confirms before any tag), `deploy/Dockerfile` (multi-stage, non-root, loopback-only daemon, volume for data dir), tag-triggered release workflow building linux/amd64, linux/arm64, macOS arm64 + checksums. Merging 9.4 alone publishes nothing; only an owner-approved `v*` tag (+ publish step) releases.
4. **Ownership:** agent prepares, tests, commits locally; no push/PR/tag/publish/merge without owner say (per AGENTS.md, PRs need explicit approval). Owner-only, remaining: quickstart walk (~5 min), demo record-or-accept choice, tag-name confirmation, PR reviews/merges, final publish.
5. **No installs** during this close-out (asciinema/toolchains pause points from `0006` unchanged); cross targets build on CI runners.

## Consequences and follow-up

- After owner merges and tags, Phase 9 exit gate closes except the two owner checks in item 4 above.
- Full-log-scan paths (item 10) stay a recorded watch item in `docs/troubleshooting.md`.
- Branch cleanup (item 9) awaits owner approval; nothing deleted here.
