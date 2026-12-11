# Agent instructions

These rules apply to every agent working in this repository.

## Source of truth

- Treat the current code, tests, and configuration as evidence of implemented behavior. Treat product requirements as intent, not proof that a feature exists.
- Check the relevant files and current Git status before changing anything. Preserve unrelated work and keep each change focused.
- If sources conflict or a requirement is ambiguous in a way that changes behavior or architecture, stop and ask the user rather than guessing.
- Do not claim something was tested, implemented, or verified unless it was.

## Branching and change hygiene

- Do not work directly on `main`. Use a focused branch for each independent change.
- Start from the updated base branch; use a stacked branch only when the work genuinely depends on an unmerged change.
- Avoid unrelated refactors and generated or temporary repository files. Do not add dead code, unused functions, speculative abstractions, or empty scaffolding.
- Remove only temporary files created for the current task. Do not remove existing files or user changes as cleanup without approval.
- Run the smallest relevant checks and report failures or missing checks accurately.
- For Python changes, use `make check` when the project defines it.

## Decisions and GitHub workflow

- Ask the user before making material product, architecture, or behavior decisions.
- Get explicit user approval before opening any pull request. Preparing a branch or pushing it does not authorize opening a PR.
- Never merge a pull request or branch. Merging is prohibited.
- Do not include unrelated changes in a branch or pull request.

## Durable context and safe records

- Follow `docs/agent-context.md` for recording decisions, troubleshooting, and session handoffs.
- Keep records concise, evidence-based, and useful to future work. Link to code, tests, issues, or PRs where possible.
- Never store secrets, credentials, personal data, or raw conversation dumps in repository records. Redact sensitive values before recording examples.
- Distinguish confirmed facts from hypotheses and unresolved questions.

## Long-Term Memory (LTM)

- This repository includes local LTM (`ltm/bin/ltm.py`, wrapped by the `hydra-ltm` MCP server and `.agents/hooks.json`). Follow `.agents/skills/ltm/SKILL.md`.
- At the start of a session, call `ltm_recall` (or `python3 ltm/bin/ltm.py files --limit 10` and `python3 ltm/bin/ltm.py decisions --limit 10`) before broad exploration.
- Whenever a material decision is made or a milestone completes, save a checkpoint (`ltm_checkpoint` or `ltm.py checkpoint`) capturing the `decisions` array with rationale.

## Troubleshooting

- Before fixing a bug or error, check `docs/troubleshooting.md` and search LTM history (`ltm_search` or `python3 ltm/bin/ltm.py search "<keyword>"`), following `.agents/skills/troubleshooting/SKILL.md`.
- Record verified fixes in an LTM checkpoint and update `docs/troubleshooting.md` when an issue is novel and reusable.
