# Agent context and operational records

This repository is the durable, shared source for project knowledge. Git-tracked documents and history persist across sessions; local session files and conversation context may not. Compact assistant memory can preserve a few durable facts, but it is not a transcript or a substitute for repository records.

## Sources of truth

Use the strongest available evidence for the question at hand:

1. Code, tests, and configuration describe behavior that currently exists.
2. Product requirements documents describe intent, not implementation. If `HYDRA_PRD.md` is present, Part 0 takes precedence where it conflicts with Parts 1 and 2.
3. Accepted decision records explain why a durable choice was made.
4. Issues, pull requests, and commit history provide implementation and review history.

Do not infer that a PRD requirement is implemented. Cite the relevant file, test, or record in explanations when practical. If evidence is missing, say so and verify rather than filling gaps with assumptions.

## What to preserve

Record information when it is likely to change a future implementation or avoid repeating an investigation:

- Decisions that affect architecture, interfaces, policy, or product scope.
- Reproducible troubleshooting findings, including the verified fix and validation.
- Stable conventions, constraints, and verified commands that are not obvious from the code.
- A concise handoff when work remains incomplete or spans sessions.

Do not record every tool call, routine command, transient status, or full conversation. Keep activity history in Git commits and GitHub issues/PRs; use repository records for the durable conclusion and link to that history.

When the user reports that a PR has merged, update the relevant status documentation with verified delivered work and remaining gaps. Link the merged PR and implementation evidence; do not treat a merge as proof that all related product requirements are complete.

## Decision records

For a material decision, create `docs/decisions/NNNN-short-title.md` with:

- **Status** and **date**
- **Context** and evidence
- **Decision**
- **Alternatives considered**
- **Consequences** and follow-up work

Number records sequentially. Do not silently rewrite an accepted decision: supersede it with a new record and link both records. Record a proposal as proposed until the user has decided.

## Troubleshooting records

Add a record only for a non-obvious, reusable issue or a significant incident. Include:

- Symptom and affected environment/version
- Minimal reproduction and relevant evidence
- Confirmed root cause, or clearly labeled hypotheses if unresolved
- Fix or workaround and exact validation performed
- Remaining risk or follow-up, if any

Prefer a focused issue or pull request for substantial work; link it instead of duplicating its full history. Do not log secrets, personal data, or unredacted production payloads.

## Session handoffs and uncertainty

When a task cannot be completed in one session, leave a short handoff with the goal, verified facts and file paths, completed work, exact blocker, and next safe action. Keep it with the relevant issue/PR or task record rather than a growing generic journal.

Never promise that an agent cannot lose context or hallucinate. Reduce those risks by grounding claims in repository evidence, marking uncertainty, asking before consequential choices, and running relevant checks.
