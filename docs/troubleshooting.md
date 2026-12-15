# Troubleshooting and Known Issues

Imported from `Kiro-SKILLS` and aligned with `docs/agent-context.md`.

## Before implementing a fix

1. Check the **Known issues** table below for this error pattern.
2. Search LTM history before changing code:
   - Via MCP: `ltm_search` with the error message or keyword, and `ltm_decisions`.
   - Via CLI: `python3 ltm/bin/ltm.py search "<error-message-or-keyword>"`.
3. If a prior attempt or similar issue exists, reference it before proceeding.

## Common patterns to check

| Error type | Search term | Related files |
| --- | --- | --- |
| Build error | `"build"`, `"compile"`, `"go build"`, `"pip"` | `build/`, `dist/`, build manifests |
| Runtime error | `"RuntimeError"`, `"TypeError"`, `"KeyError"`, `"panic"` | `ltm/store/events.jsonl` |
| Git error | `"dubious ownership"`, `"Permission denied"`, `"refusing to merge"` | `.git/config`, `safe.directory` |
| Hook failure | `"hook"`, `"pre-commit"`, `"pre-push"` | `.agents/hooks.json`, `.kiro/hooks/` |
| MCP server error | `"MCP"`, `"connection refused"`, `"uvx"` | `~/.gemini/antigravity/mcp_config.json`, `~/.kiro/settings/mcp.json` |
| Path error | `"No such file"`, `"ENOENT"`, `"path not found"` | Workspace root, relative paths |

## Fix checklist

When implementing a fix, ensure:

1. **Root cause identified** — not just symptoms.
2. **Test or verification step added** — to catch recurrence.
3. **LTM checkpoint updated** — record the fix and rationale via `ltm_checkpoint` (or `ltm.py checkpoint`).
4. **Known issues updated** — if the issue is novel and reusable, add a row below (newest first) following `docs/agent-context.md`.

## Known issues

| Date | Symptom | Root cause | Fix & verification |
| --- | --- | --- | --- |
| 2026-12-15 | Daemon healthy (listening, ~88–95% CPU) but `GET /v1/runs` never answers at scale (soak: 35,060 events / 17,529 runs); health probes time out | `get_runs` (`crates/hydra-server/src/lib.rs`) holds the global store lock for the whole request and calls `run_event_facts` per run, each rescanning **all** stored events — O(runs × events) ≈ 17,529 × 35,058 ≈ 614M event-body parses, stalling every other request | **Fixed 2026-12-15 (branch `fix/runs-list-single-pass`, PR pending owner merge).** `run_facts_all` computes every run's facts in one pass over the events (O(events)); `GET /v1/runs`, Telegram `/runs`, `/pending`, and `/run` all use it (the per-run scans and their local twins are deleted). Verified: `runs_list_admin_only_ordered_redacted_and_validated` extended to 62 runs answers <5 s and correctly; full `hydra-server` suite green. Residual watch: `GET /v1/events`, SSE follow, and approval paths still scan the full log per request — fine now, revisit as logs grow. Found during soak root-cause; unrelated to P3b head checks |
| 2026-12-15 | Ruleset-scaling bench flat (~2 µs at 1, 100, and 1000 rules and was trusted as "evaluation is size-independent") | Bench action JSON omitted the optional `memo` param the generated rules reference; referencing an absent field faults rule #1 (`rule_error` deny) and short-circuits the scan before any later rule runs | Added `"memo": "bench"` to the bench action (and declared `memo` in the bench config) plus an untimed guard asserting `(Allow, "decisive-allow")` for 1/100/1000 before timing. Corrected means: 2.09 / 12.46 / 120.27 µs (~0.12 µs/rule, linear). Lesson: a flat scaling curve usually means the timed path exits early — assert the expected decisive outcome out of band |
| 2026-12-15 | Phase 9.1 benchmark headline (~2.3 µs) looked too good for a parse+evaluate path | `iter_batched_ref` setup runs untimed, so the fresh parse in the setup closure was excluded from `full_check_path` — the bench measured evaluate-only under a combined name | Rewrote `full_check_path` to parse inside the timed `iter` loop (fresh `parse_action_request` each iteration); honest mean ~7.4 µs, still ~670× inside G2. Lesson: any work in a batched setup closure is free — verify the timed region covers everything the bench name claims. |
