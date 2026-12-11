---
name: troubleshooting
description: >-
  Troubleshooting and bug-pattern workflow imported from Kiro-SKILLS. Activates
  when the user reports an error, bug, or failure, or before implementing a fix.
---

# Troubleshooting Workflow

Follow [docs/troubleshooting.md](../../../docs/troubleshooting.md) and
[docs/agent-context.md](../../../docs/agent-context.md) before modifying code:

1. Check `docs/troubleshooting.md` for known error patterns.
2. Search LTM history (`ltm_search` / `ltm_decisions` MCP tools, or `python3 ltm/bin/ltm.py search "<keyword>"`) so previous fix attempts are not repeated.
3. Identify the root cause before patching symptoms.
4. Add or run a test/verification step to catch recurrence.
5. Record the fix and rationale in an LTM checkpoint (`ltm_checkpoint` or `ltm.py checkpoint`), and update `docs/troubleshooting.md` if the issue is novel.
