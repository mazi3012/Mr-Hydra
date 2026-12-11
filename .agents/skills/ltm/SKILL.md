---
name: ltm
description: >-
  Project-local Long-Term Memory (AWS ltm-power + hydra-ltm MCP) for capturing
  and recalling architectural decisions, open threads, and session checkpoints.
  Use when starting work, resuming previous sessions, saving decisions, or
  checking project memory.
---

# Project Long-Term Memory (LTM)

This repository uses AWS `ltm-power` (`ltm/bin/ltm.py`) wrapped by the `hydra-ltm`
MCP server (`ltm/bin/ltm_mcp.py`) and an automatic `Stop` hook in `.agents/hooks.json`.

## Recall (start of session or when resuming)

Use the cheapest tier first (via `hydra-ltm` MCP tools or CLI fallback):

1. **Tier 1:** Call `ltm_recall` (or run `python3 ltm/bin/ltm.py files --limit 10` and `python3 ltm/bin/ltm.py sessions --limit 5`).
2. **Tier 2:** Call `ltm_decisions` or `ltm_search` for past rationale and decisions.
3. **Tier 3:** Call `ltm_sessions` with `session_id` only when deep session history is needed.
4. Never inject raw `ltm/store/*.jsonl` files directly into context.

## Capturing decisions and checkpoints

Whenever a material product, architecture, tech-stack, or implementation decision
is agreed upon (or after completing a meaningful milestone):

1. Call `ltm_checkpoint` with:
   - `summary`: concise summary of what was decided or completed
   - `changed_files`: relevant modified paths
   - `decisions`: list of `{"decision": "...", "rationale": "..."}`
   - `open_threads`: unresolved follow-ups
   - `next_actions`: concrete next steps
2. CLI fallback if MCP is unavailable:
   write a temporary JSON file and run `python3 ltm/bin/ltm.py checkpoint --from-json <path>` followed by `python3 ltm/bin/ltm.py regenerate`.

## Maintenance

- Health & validation: `ltm_health` or `python3 ltm/bin/ltm.py health && python3 ltm/bin/ltm.py validate`
- Repair: `python3 ltm/bin/ltm.py repair`
