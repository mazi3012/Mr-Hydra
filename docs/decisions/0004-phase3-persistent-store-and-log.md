# 0004: Phase 3 persistent store, signed audit chain, and `hydra log`

- **Status:** Implemented on `feat/phase3-sqlite-audit-store`; merged via PR #20 (2026-12-12 decision; merge confirmed 2026-12-14)
- **Date:** 2026-12-12
- **Supersedes:** 0003 decision 3 (`log --verify` flag form) and decision 2's `log`/`check --db` stubs. **Related:** PRD §4.7 (caps), §4.8 (store/audit), §4.9 (run states), §4.12 (CLI), §5.3 (Phase 3 scope); 0003; branch `feat/phase3-sqlite-audit-store`.

## Context

Phase 3 (§5.3) requires the durable layer: SQLite WAL store with atomic rolling-cap reservations, replay, Ed25519-signed hash chain, and `hydra log verify`. PRD §4.12 writes `hydra log verify` (a subcommand) while 0003 implemented a `--verify` flag placeholder for the stub surface. Phase 3 also lands stateful `hydra check --db` (live rolling caps), which sits in §4.6 step 5/§4.7 — the transactional reservation verdict. No `tokio` (deferred to the Phase 4 daemon); MSRV 1.81.

## Decision

1. **`hydra log verify` is a subcommand, not a `--verify` flag** (per §4.12). `Command::Log` carries an optional `LogCommand::Verify { db }`; `hydra log [--db <path>] verify [--db <path>]` works, with the subcommand `--db` winning. `hydra log --verify` is rejected by clap (exit 2).
2. **Store = SQLite WAL + `synchronous=FULL`, appends in one `BEGIN IMMEDIATE` transaction.** Event log rows, derived `runs`/`reservations`/`payloads` updates, and the signed head checkpoint commit atomically. Replay on open folds the log from scratch and must be bit-identical to the in-memory state (T06); mismatch fails closed.
3. **Single-writer lock via `fs4`** on `<lock_dir>/.hydra.lock`; contended opens fail closed. fs4 1.1.1 API is `FileExt::try_lock`.
4. **Reservations are event-sourced.** `append_decision` verdicts caps inside the write transaction (sum of `held`/`committed` in the rolling window + new amount vs limit); overflow persists **nothing** (T10). `needs_approval`/`allow` hold; grant keeps held; reject/expiry release via explicit `reservation_released` events in the same transaction as the approval event. The replay fold does **not** implicitly release on `approval_rejected`/`approval_expired` — release state comes only from `reservation_released` events.
5. **Signed head checkpoint.** After each batch, `{seq, hash, signature}` (Ed25519 over the tail hash/seq) is written to `head_path`; verify compares the checkpoint against the tail, so tail/all deletion fails (T08). Missing head file on a non-empty store fails verify.
6. **Stateful `hydra check --db`** is idempotent by `request_id` + `action_hash`: an identical retry replays the recorded decision (same exit code, no new events); a changed payload under the same `request_id` is a 409-class conflict (exit 2). Unregistered/invalid actions are refused (exit 2) and never recorded. `run_id` = `request_id`; `requested_by = "hydra-check"`; `needs_approval` expiry = now + 86400 s; live-cap overflow denies as `cap:<id>` with the rendered rule message. A racy overflow (another writer committed between the pre-check and the append) is recorded once as a `cap:racing` deny.
7. **`hydra log [-f]`** prints redacted events (`#seq hash12 kind run_id` + body JSON). Bodies contain hashes only by construction (§4.8) — raw payload params are never in event bodies, so redaction is structural, not a filter. `-f` polls `read_after` every 250 ms.

## Alternatives considered

- `--verify` flag retained: rejected — §4.12 names a subcommand; 0004 supersedes 0003 decision 3.
- Implicit release in the replay fold: rejected — it hides the release from the audit chain and breaks T06-style identity if a release event is ever omitted; explicit `reservation_released` events keep the fold a pure function of the log.
- `check --db` recording invalid/unregistered actions: rejected — §4.6 steps 1–2 rejects produce no signed decision; recording them would mint `run_id`s for actions the registry never accepted.
- Batching head-checkpoint writes: rejected — the checkpoint is the only tail-deletion evidence; it must be durable with the batch (FULL sync).

## Consequences and follow-up

- Phase 3 gates: `cargo test --all-features` (166 passing, incl. 20 store tests covering T06/T07/T08 + cap atomicity/lock/checkpoint and CLI stateful-check/live-cap/log tests), `cargo clippy --all-targets --all-features -- -D warnings` clean, `cargo fmt --check` clean. No `tokio`; MSRV 1.81.
- `append_approval` (store-level) is implemented so §4.9 shapes live in one place; Phase 4 wires the daemon/HTTP endpoints (`serve`, `approve`, `reject`) to it.
- `hydra-runtime`'s pre-existing unused-dependency warnings (plain clippy) surface only outside `-D warnings`; untouched (out of Phase 3 scope).
- If a future change alters the event schema, the head-checkpoint format, or the `log verify` surface, supersede this record with a new `docs/decisions/NNNN-*.md`.
