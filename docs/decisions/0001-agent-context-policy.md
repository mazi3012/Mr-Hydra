# 0001: Keep durable agent context in the repository

- **Status:** Accepted
- **Date:** 2026-12-05

## Context

The repository needs useful context to survive across agent sessions, including operating rules, decisions, and reusable troubleshooting findings. Conversation transcripts and local session state are not reliable shared long-term storage and may contain sensitive or irrelevant information.

## Decision

Keep concise, evidence-based agent instructions and durable project context in Git-tracked files. Record material decisions and reusable troubleshooting findings in focused documents and link to implementation history. Do not persist raw conversations, routine activity, secrets, credentials, or personal data.

Repository work must use focused branches, avoid dead or speculative code, obtain explicit user approval before opening a PR, and never merge.

## Alternatives considered

- Keep all context only in agent/session memory: rejected because it is limited and not a complete, shared project record.
- Log every conversation and tool action in the repository: rejected because it creates noise and can persist sensitive data without improving the verified source of truth.

## Consequences

- Future agents must read `AGENTS.md` and `docs/agent-context.md` and use code, tests, and configuration to verify implementation claims.
- Add decision or troubleshooting records only when there is durable information to preserve; do not create empty logs or templates.
- Repository instructions apply to future work, but cannot eliminate context loss or hallucinations. User approval remains necessary for consequential decisions and PR creation.
