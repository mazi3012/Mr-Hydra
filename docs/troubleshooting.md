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
| 2026-12-15 | Phase 9.1 benchmark headline (~2.3 µs) looked too good for a parse+evaluate path | `iter_batched_ref` setup runs untimed, so the fresh parse in the setup closure was excluded from `full_check_path` — the bench measured evaluate-only under a combined name | Rewrote `full_check_path` to parse inside the timed `iter` loop (fresh `parse_action_request` each iteration); honest mean ~7.4 µs, still ~670× inside G2. Lesson: any work in a batched setup closure is free — verify the timed region covers everything the bench name claims. |
