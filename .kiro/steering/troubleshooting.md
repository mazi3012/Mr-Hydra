---
inclusion: auto
name: troubleshooting
description: "Troubleshooting and bug patterns. Activates when the user reports an error, bug, or failure, or when about to implement a fix."
---

## Before implementing a fix

1. Check `docs/troubleshooting.md` for this error pattern.
2. Search `ltm/store/events.jsonl` and `ltm/store/checkpoints.jsonl` via `python3 ltm/bin/ltm.py search "<error-message-or-keyword>"` (or `ltm_search` MCP tool).
3. If a prior attempt or similar issue exists, reference it before proceeding.

## Fix checklist

When implementing a fix, ensure:

1. **Root cause identified** — not just symptoms.
2. **Test or verification step added** — to catch recurrence.
3. **Checkpoint updated** — record the fix and rationale in LTM (`ltm_checkpoint` or `python3 ltm/bin/ltm.py checkpoint --from-json <path>`).
4. **`docs/troubleshooting.md` updated** — if the issue is novel and reusable (following `docs/agent-context.md`).
