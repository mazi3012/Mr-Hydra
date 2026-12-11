# ltm/ — Local Long-Term Memory

Project-local memory based on AWS `ltm-power` (MIT), wired for Antigravity hooks and stdio MCP.

## Commit policy: repo-portable tooling, local-private memory

**Commit:** `ltm/bin/ltm.py`, `ltm/bin/ltm_mcp.py`, `ltm/config.json`, `ltm/manifest.json`, this README, `.agents/hooks.json`, `.agents/skills/ltm/SKILL.md`.
**Do NOT commit:** `ltm/store/*.jsonl`, `ltm/runtime/*`, `ltm/reports/*`, `ltm/snapshots/*`.

## Commands

- `python3 ltm/bin/ltm.py files --limit 10`
- `python3 ltm/bin/ltm.py sessions --limit 5`
- `python3 ltm/bin/ltm.py decisions --days 30`
- `python3 ltm/bin/ltm.py search "term"`
- `python3 ltm/bin/ltm.py health`
- `python3 ltm/bin/ltm.py checkpoint --from-json <path>`
- `python3 ltm/bin/ltm.py validate`
- `python3 ltm/bin/ltm.py repair`
- `python3 ltm/bin/ltm.py selftest`
