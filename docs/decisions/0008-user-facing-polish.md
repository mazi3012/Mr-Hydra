# 0008: User-facing polish — no build labels in help, chat, or errors

- **Status:** Accepted execution (owner 2026-12-15: "polish them for smooth user experience"). Branch `fix/user-facing-polish`, stacked on `feat/phase9.4-release` (not yet merged to `main`). Related: decision `0007`.

## Context

After install, real users saw internal build labels in terminal help (`hydra check --help` showed a spec section ref and wrongly said `--db` was "not yet implemented"; `hydra run --help` said "not yet built"; `hydra telegram --help` said approvals "arrive in Phase 8.2" although they work; `serve`/`approve`/`reject`/`resolve`/`kill` carried section refs; `--chaos` said "Phase 6 tooling"). The same labels appeared in Telegram replies ("Execution committed per §4.9", stale setup test message), the `check --db` unknown-action error, workflow validation errors, runtime detail strings, and store-open errors. Internal comments and project records were not user-visible and stay untouched.

## Decision

1. Rewrite only user-visible strings in plain English, keeping meaning: strip phase numbers, spec section refs, and internal test ids; correct stale claims (`--db` is implemented, `run` works, chat approvals work).
2. Delete the dead `unimplemented()` stub in the CLI (no callers) instead of rewording it.
3. No behaviour change: exit codes, decisions, signed log format, and event payloads unchanged. Workflow `detail` strings are stored only in step output envelopes, never in signed events.
4. Guard: new binary test `help_never_shows_build_labels` fails if any help output contains "Phase ", "§", "PRD", "not yet built", or "not yet implemented".
5. README phase-status block left alone for now (GitHub-facing history, separate decision).

## Consequences and follow-up

- Full gates run before commit: all tests pass, clippy and fmt clean (the one pre-existing `workspace.package.description` manifest warning is unrelated and untouched).
- Owner review/merge still required; nothing pushed, no PR/tag/merge by the agent.
