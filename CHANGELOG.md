# Changelog

All notable changes to Mr Hydra are documented here. This project follows [Semantic Versioning](https://semver.org/spec/v2.0.0.html) for the `hydra` binary and the `/v1` HTTP API.

## [Unreleased]

### Added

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
