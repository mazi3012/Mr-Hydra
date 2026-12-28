# Changelog

All notable changes to Mr Hydra are documented here. This project follows [Semantic Versioning](https://semver.org/spec/v2.0.0.html) for the `hydra` binary and the `/v1` HTTP API.

## [1.0.3] — 2026-12-26

### Changed
- `http_webhook` outcome mapping: `outcome_for_status()` now maps only `400`, `401`, `403`, `404`, and `422` to `Outcome::Failed`; **all other non-2xx** status codes (including `5xx`, `408`, `409`, `3xx`) map to `Outcome::Unknown`, transitioning the run to `needs_reconciliation` for operator resolution. This prevents misclassifying transient/server errors as permanent failures.

### Fixed
- Runs receiving 5xx/408/409 from webhooks no longer incorrectly settle as `Failed`; they now go to `needs_reconciliation` where operators can resolve via `hydra resolve`.
- Banner test false failure: `banner::tests::full_text_assembles_exact_layout` hardcoded `Mr-Hydra 1.0.3` while the workspace version was `1.0.2`. The test now reads the version dynamically via `env!("CARGO_PKG_VERSION")`, matching the production code path and staying in sync with `Cargo.toml` on future version bumps.

### Changed

- **License change to Apache-2.0:** the repository is now licensed under the Apache License, Version 2.0 (`LICENSE`). The Microsoft AGT (`agentmesh`, MIT) attribution and its MIT license text are preserved in `NOTICE`. Apache-2.0 applies from this change onward; earlier releases keep their original terms.

## [1.0.2] — 2026-12-19


### Added

- **Telegram intent summaries (decision 0009, Phase A):** approval cards (alerts, `/pending`, `/run`, short form on `/runs`) now show a human-readable, hash-verified intent line derived from the stored payload — e.g. `payment.create ₹20000.00 to Acme`. The payload bytes are re-hashed (`SHA-256 == action_hash`) before rendering; a mismatch or missing row degrades to an explicit "intent unavailable" (buttons stay; the approval core's hash fence remains authoritative). Post-tap edits preserve the intent line. Owner-chat only; HTTP responses stay redacted apart from the optional `decision_note` below.
- **Telegram Guide button (decision 0009, Phase B):** a third inline button on approval cards is a guided rejection. Tapping `Guide` (`v1|g|<nonce>`, same single-use contract) does not decide the run: the tile edits in place to a waiting state with buttons consumed and intent preserved. The owner's reply to that tile — or typed `/guide <run_id> <note>` — becomes the mandatory note of a normal rejection through the shared approval core (`approval_rejected{approver: telegram:<chat_id>, note}` signed, run `denied`, reservation released, tile edited to the guided-rejection card). No new run state, event kind, or schema bump; Guide never edits params or executes. Guidance state is in-memory and fail-closed (latest-only per run, 10-minute TTL, restart forgets it).
- **Agent-visible decision note (decision 0009, Phase C):** `GET /v1/runs/{run_id}` gains an optional `decision_note` field (the `approval_rejected.note`, sanitized + truncated) so the submitting agent/workflow receives the owner's guidance instead of a bare `denied`. Absent when there is no note; never present for runs that were not rejected with one.
- **Telegram command menu:** the daemon registers a browsable "/" command list (`setMyCommands`) at startup, plus a persistent Status / Pending / Runs reply keyboard attached to `/start`, `/help`, and `/status` replies — commands are discoverable in the client instead of memorized. Keyboard taps route to the same read-only views; mutating actions stay on hash-fenced, nonce-bound inline buttons only.
- **Telegram approval alerts with buttons:** `needs_approval` alerts now carry one-tap Approve/Reject buttons bound to the run's action hash (same single-use nonce contract as `/pending`), and alert text no longer uses raw `<...>` placeholders.

### Fixed

- **Telegram alert cursor could wedge:** a permanently rejected alert (HTTP 4xx, e.g. malformed text) no longer blocks the alert cursor forever. Transient delivery failures (5xx/transport) still retry next tick; permanent rejections are skipped with a loud log so later alerts always flow.

## [1.0.0] — 2026-12-15

First stable release: a single-binary Rust policy firewall and crash-safe execution runtime for AI agent actions.

### Added

- **Decision path:** strict action parser (duplicate-key rejection, integer minor-unit amounts, payload caps), action schema registry, and a deterministic evaluation order — registry check, Microsoft AGT capability gate (`agentmesh =4.0.0`, fail-closed), Hydra allow/deny/require-approval rules, and rolling currency-scoped caps. Every decision is explained (rule id, reason, latency split: `evaluation_latency_us` / `response_latency_us`).
- **CLI:** `hydra init`, `hydra check` (stateless, plus stateful `check --db`), `hydra test` (deterministic policy test files), `hydra serve`, `hydra approve` / `hydra reject`, `hydra resolve`, `hydra run`, `hydra log` / `hydra log verify` / `hydra log -f`, `hydra telegram setup|test|status`, and `hydra kill` (chaos fault injection, gated behind `serve --chaos`).
- **Daemon:** Axum HTTP API under `/v1` with agent/admin bearer-token auth, loopback-only plaintext binds by default, atomic cap reservations, approval expiry, and an SSE/polling event follow.
- **Safe execution:** intent -> execute -> result protocol with attempt fencing and idempotency keys (`mock` ledger and `http_webhook` connectors), startup crash recovery, and `needs_reconciliation` instead of guessing when an outcome is unknown.
- **Supervision:** panic-isolated workers, step deadlines, jittered exponential backoff, windowed restart limit to `dead_letter`.
- **Workflows:** YAML workflow runner with mock and OpenAI-compatible LLM adapters, checkpointed crash replay, and persisted attempt/token limits. Path-confined workflow files.
- **Telegram operator control plane:** outbound-polling setup (`hydra telegram setup`), read-only status/run queries, hash-fenced approve/reject with inline buttons, resolve from chat, and proactive alerts on `needs_approval` / `dead_letter` / `needs_reconciliation`. Owner-chat allowlist; strangers ignored with zero state change.
- **Audit:** SQLite (WAL) event store with RFC 8785 JCS canonicalization, SHA-256 hash chain, Ed25519 signatures, and a signed head checkpoint; truncated/diverged logs fail closed at open. `hydra log verify` re-checks the whole chain.
- **Performance:** policy evaluation benchmarks (Criterion) — combined check path ~7.4 us mean; ruleset scaling linear at ~0.12 us/rule (1/100/1000 rules: 2.09 / 12.46 / 120.27 us).
- **Hardening:** libFuzzer targets for every untrusted parser (`fuzz/`), stable seed replay in CI.
- **Release:** tag-triggered GitHub release workflow (Linux amd64/arm64, macOS arm64 tarballs with SHA-256 checksums) and a multi-stage `deploy/Dockerfile` (non-root user, `/data` volume).
- **Docs:** quickstart, threat model, architecture overview, runnable `examples/demo.sh`.

### Notes

- The embedded web dashboard is deferred post-v1; the operator surface in v1 is the CLI plus Telegram.
- External plugin-head processes are deferred post-v1; v1 connectors run in-process only.
- v1 has exactly two roles (agent, admin): no multi-tenancy, clustering, SSO/RBAC, or billing.
