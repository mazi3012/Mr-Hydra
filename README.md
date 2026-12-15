# Mr-Hydra

Mr Hydra is a single-binary Rust policy firewall and crash-safe execution runtime for AI agent actions: an agent proposes an action, Hydra validates and evaluates it (Microsoft AGT + Hydra business rules), commits a tamper-evident signed log entry, and only then executes the side effect.

> **Status:** Phase 1.1 (workspace skeleton + CI + LICENSE) merged via PR #11; Phase 1.2 (core domain types + strict JSON/minor-unit parser) merged via PR #12; Phase 1.3 (RFC 8785 JCS + SHA-256 + Ed25519) merged via PR #13; Phase 1.4 (AGT spike: fail-closed adapter over `agentmesh =4.0.0`) merged via PR #14. Phase 2.1 (strict `hydra.yaml` config loader and action schema registry, §4.2) merged via PR #15; Phase 2.2 (`evaluate_agt` gate: registry-first T02 ordering, param-derived context, fail-closed startup load T05) merged via PR #16; Phase 2.3 (Hydra rules/caps engine (§4.4), static §4.6 steps 4–7 evaluation, `rule_set_hash`) merged via PR #17. Phase 2.4 (`hydra init` / `hydra check` / `hydra test`, §4.12) merged via PR #19 — the Phase 2 exit gate (T01–T05 + T24, explained decision in under 30 s) is met. Phase 3 (persistent SQLite WAL store, atomic rolling caps, Ed25519-signed audit chain, `hydra log verify`, stateful `hydra check --db`, §4.7/§4.8/§5.3) merged via PR #20. Phase 4 (daemon, rolling caps, and approvals: Axum HTTP API, server UUIDv7 ids, raw-body 413 handling, SSE follow, loopback guard, `hydra serve`/`approve`/`reject`, T09–T13, §4.1–§4.4/§4.9–§4.12) merged via PR #21. Phase 5 (safe execution: Connector trait, file-ledger `mock` and rustls `http_webhook` connectors, intent→execute→result protocol with attempt fencing, startup crash recovery, `POST /v1/runs/{id}/resolve` + `hydra resolve`, `failpoints` feature with real process-termination tests T14–T17, §4.2/§4.8–§4.12/§5.1–§5.4) merged via PR #22. Phase 6 (supervision: 6.1 `spawn_guard` (T18), 6.2 step deadlines, jittered exponential backoff, windowed restart limit, `dead_letter` (T19–T20), and 6.3 `hydra kill <worker> [--mode panic|crash]` gated behind `serve --chaos`, §4.12) merged via PR #23 — the Phase 6 exit gate (T18–T20 + clippy/fmt) is met. Phase 7 (workflow/LLM runner): implemented on branch `feat/phase7-workflows` (7.1 YAML parser/runner, 7.2 mock+OpenAI-compatible LLM adapters, 7.3 checkpointed crash-replay with persisted attempt/token limits; T21–T22 pass, `examples/invoice.yaml` runs end-to-end) — exit gate met (merged via PR #25). Phase 8 (Telegram operator control plane, §4.14, re-scoped by owner decision `0005` (2026-12-14) — replaces the embedded dashboard in v1; dashboard + former T23 deferred post-v1) merged via PR #26: 8.1 core + setup + read-only commands (`/start` `/help` `/status` `/runs` `/run`, `GET /v1/runs` list seam, `hydra telegram setup|test|status`; T25 proven), 8.2 approvals/resolve + inline buttons (T26/T27 shape), and 8.3 proactive alerts with persisted cursor (T26) — exit gate T25–T27 met. Pre-Phase-9 terminal startup banner (`hydra init`/`serve` only, real terminal only, silent when piped) merged via PR #28. Phase 9.1 (criterion benchmarks proving G2) and 9.2 (fuzzing) merged via PR #29 — see the benchmarks and fuzzing sections below. Phase 9.3 (final README + threat model + quickstart + demo) merged via PR #30 (decision `0006`). The latency close-out — evaluation/response latency split, honest ruleset-scaling benchmark, and fail-closed head check on a truncated/diverged log — merged via PR #31. Phase 9.4 release prep (version bump, `deploy/Dockerfile`, download builds) is in progress on its own branch; the tag and release publish stay with the owner (decision `0007`). See `HYDRA_PRD.md` §5 (Phases 1–9) and §6 (T01–T27).
>
> **Threat boundary (PRD §1.3):** Hydra protects against a mistaken or prompt-injected agent that can only reach its HTTP API with an agent token. It does **not** protect against a process with direct OS read/write access to `data_dir`, signing keys, or connector credentials — run the agent as a separate OS user or container/sandbox.

## Repository contents

- `HYDRA_PRD.md`: Product and engine requirements — canonical v1 build contract (Part 1, §0–§7) plus v1.5–v4 roadmap (Part 2). §2/§4.3 were verified against pinned `agentmesh =4.0.0` source in Phase 1.4.
- [`AGENTS.md`](AGENTS.md): Repository operating rules for agents, including the merged Hydra build rules (PRD §0 + §7, delimited section at the end of the file).
- `.github/copilot-instructions.md`: Copilot-facing pointers to the repository operating rules.
- [`docs/agent-context.md`](docs/agent-context.md): Durable context and decision-record guidelines.
- [`docs/troubleshooting.md`](docs/troubleshooting.md): Troubleshooting checklist and known-issues log (imported from `Kiro-SKILLS`).
- [`docs/decisions/0001-agent-context-policy.md`](docs/decisions/0001-agent-context-policy.md): Accepted policy for keeping durable context in Git.
- [`docs/decisions/0002-hydra-v1-build-contract-stack.md`](docs/decisions/0002-hydra-v1-build-contract-stack.md): v1 stack decisions — pin `agentmesh = "=4.0.0"` (`serde_yaml 0.9` isolated in `hydra-policy`), external heads deferred to v1.5, SQLite (WAL) signed event store.
- [`docs/decisions/0003-phase24-cli-and-tests-schema.md`](docs/decisions/0003-phase24-cli-and-tests-schema.md): Phase 2.4 CLI surface — owner-approved strict `tests.yaml` schema, fail-closed later-phase command stubs, `log --verify` flag form.
- [`docs/decisions/0004-phase3-persistent-store-and-log.md`](docs/decisions/0004-phase3-persistent-store-and-log.md): Phase 3 persistent SQLite store, signed audit chain, and `hydra log`.
- [`docs/decisions/0005-phase8-telegram-control-plane.md`](docs/decisions/0005-phase8-telegram-control-plane.md): Phase 8 re-scoped (owner-approved 2026-12-14) — Telegram operator control plane (§4.14) replaces the embedded dashboard in v1; dashboard + T23 deferred post-v1. Decision record for the re-scope; Phase 8 implementation merged via PR #26.
- [`docs/decisions/0006-phase93-docs-tasks-split.md`](docs/decisions/0006-phase93-docs-tasks-split.md): Phase 9.3 scope split (owner-approved 2026-12-15) — agent-done docs/demo script vs owner-needed pause points (merge, demo approval, own quickstart walk, 9.4 release approval).
- [`docs/decisions/0007-prerelease-gap-closeout.md`](docs/decisions/0007-prerelease-gap-closeout.md): pre-v1.0.0 audit gap list and close order (owner-approved 2026-12-15) — runs-list single-pass fix, docs/.gitignore tidy, 9.4 release prep; tag/publish stay with the owner.
- [`docs/quickstart.md`](docs/quickstart.md): first-run guide — build, init, check allow/large/deny, test, serve + approve, log verify (rehearsed 2026-12-15; owner walk pending).
- [`docs/threat-model.md`](docs/threat-model.md): what Hydra does and does not protect against (PRD §1.3), credential boundaries, deployment guidance.
- [`examples/demo.sh`](examples/demo.sh): runnable terminal demo script (init → checks → test → approve → verify); recording awaits owner approval (decision `0006`).
- Policy evaluation benchmarks (Phase 9.1 — see **Policy evaluation benchmarks** below): criterion benches in `crates/hydra-policy/benches/evaluation.rs` proving G2, incl. the honest ruleset-scaling numbers (2.09 / 12.46 / 120.27 µs for 1/100/1000 rules).
- `ltm/`, `.agents/`, `.kiro/`: Local Long-Term Memory tooling, stdio MCP wrapper (`hydra-ltm`), and Antigravity/Kiro hooks & rules.

## Building

Phase 1.1 initialized the Cargo workspace skeleton and CI. Phase 1.2 implements the core domain types and strict parser in `hydra-core`; Phase 1.3 adds JCS canonicalization, SHA-256, and Ed25519 signing (merged via PR #13); Phase 1.4 adds the AGT spike adapter in `hydra-policy` (merged via PR #14); Phase 2.1 (merged via PR #15) adds the strict `hydra.yaml` config loader and action schema registry; Phase 2.2 (merged via PR #16) adds the `evaluate_agt` gate on the spike adapter; Phase 2.3 (merged via PR #17) adds the Hydra rules/caps engine and `rule_set_hash`; Phase 2.4 (merged via PR #19) adds the working `hydra` binary (`init`/`check`/`test`); Phase 3 (merged via PR #20) adds the persistent store and signed audit log; Phase 4 (merged via PR #21) adds the daemon, live rolling caps, approvals, and SSE event follow; Phase 5 (merged via PR #22) adds safe execution (connectors, intent→execute→result protocol, crash recovery, `hydra resolve`); Phase 6 (merged via PR #23) adds supervision (`spawn_guard`, deadlines/backoff/`dead_letter`, `hydra kill` under `serve --chaos`); Phase 7 (merged via PR #25) adds workflows/LLM adapters with checkpointed replay. Phase 8 (merged via PR #26) adds the Telegram control plane (§4.14, decision `0005`): 8.1 core + setup + read-only commands (`GET /v1/runs`, `hydra telegram setup|test|status`), 8.2 approvals/resolve with inline buttons, and 8.3 proactive alerts — dashboard deferred post-v1. The pre-Phase-9 terminal startup banner (merged via PR #28) adds the MR HYDRA logo and earned status ticks for `hydra init`/`serve` in a real terminal only (see the banner section below). Phase 9.1 (criterion benchmarks proving G2, see below) and Phase 9.2 (fuzzing, see below) merged via PR #29. Phase 9.3 (see below) merged via PR #30; the latency close-out (split latencies, honest scaling benchmark, fail-closed head check) merged via PR #31. 9.4 release prep is in progress on its own branch (decision `0007`). See `HYDRA_PRD.md` §5 for the phased plan and §0/§7 for per-phase gates.

Workspace layout (PRD §3.1): `crates/hydra-core`, `crates/hydra-policy`, `crates/hydra-store`, `crates/hydra-runtime`, `crates/hydra-server`, `crates/hydra-cli` (produces the `hydra` binary). Only `hydra-policy` may depend on `agentmesh`/`serde_yaml` (§3.1 boundary rule); external dependencies are added per phase after API verification (Phase 1.4 adds `agentmesh = "=4.0.0"` to `hydra-policy` only and raises the workspace `rust-version` 1.70 → 1.81, forced by the `ed25519-dalek =2.2.0` pin).

Run the PRD §0/§7 gates locally before committing:

```bash
cargo fmt --check
cargo clippy --all-targets --all-features -- -D warnings
cargo test --all-features
```

CI (`.github/workflows/ci.yml`) runs the same three commands on every push to `main` and every pull request.

## Core types & strict parser (Phase 1.2)

All untrusted action JSON enters through `hydra_core::parse_action_request` (PRD §4.1, §4.6 step 2):

- **64 KiB payload cap** enforced before any parsing (`MAX_PAYLOAD_BYTES`; HTTP layer maps overflow to 413).
- **Duplicate-key rejection**: a std-only streaming scanner (`check_duplicate_keys`) rejects any repeated object key at any nesting depth — including keys that collide only after escape decoding (`"a"` vs `"\u0061"`) — *before* `serde_json` sees the body (serde silently keeps the last duplicate, which could hide a second meaning of `amount_minor`). The scanner never panics on malformed input and caps nesting at 128.
- **Shape**: top level must be an object with exactly `request_id`, `type`, `params`; `params` must be an object; `request_id` is 1–128 ASCII URL-safe characters.
- **Minor units**: every field ending in `_minor` (any depth) must be a non-negative integer `0..=2^53 − 1` (`MinorUnit`); floats like `10000.50`/`5.0`/`1e3`, numeric strings, negatives, and over-max values are parse failures (T03).
- **Schema** (when a registry is supplied): unregistered params, missing `required` params (T01), and declared-type mismatches are rejected. Unregistered action *types* parse shape-only — §4.6 step 1 denies them as `unknown_action` before schema checks.
- Domain types: `ActionRequest`, `RequestId`, `MinorUnit`, `Decision` (`allow`/`deny`/`needs_approval`), `RunState` (§4.9), `ParamKind`/`ParamSpec`/`ActionSchema`/`ActionRegistry` (§4.2 shapes, populated by the `hydra.yaml` loader in Phase 2.1).

Dependencies added in this phase (verified against crates.io before use, per PRD §0): `serde` 1.0.230 (derive), `serde_json` 1.0.157, `thiserror` 2.0.21.

## Canonicalization, hashing & signing (Phase 1.3)

`hydra-core` now provides the cryptographic primitives every Hydra hash and signature is built on (PRD §4.1, §4.8):

- **RFC 8785 JCS canonicalization** (`canonicalize`, `canonicalize_value`): via `serde_json_canonicalizer` 0.4.1 (ECMAScript value semantics — UTF-16 key ordering, minimal string escaping, `Number::toString` float formatting via `ryu-js`). Verified byte-exactly against the **official RFC 8785 test vectors** (`cyberphone/json-canonicalization` `testdata/`, committed under `crates/hydra-core/tests/vectors/`; git blob SHAs verified against upstream). Numbers in parsed `Value`s are first normalized through the nearest IEEE-754 double (§3.2.1) so a JavaScript verifier computes identical bytes.
- **SHA-256** (`sha256`, `sha256_hex`): `sha2` 0.10.9; verified against FIPS 180-4 known answers.
- **`action_hash`** (§4.1): `ActionRequest::action_hash()` = `lowercase_hex(SHA-256(JCS({"type": ..., "params": ...})))`; `canonical_payload_bytes()` returns the exact bytes stored as the §4.8 `payloads` row.
- **Ed25519 signing** (`SigningKey`, `VerifyingKey`): `ed25519-dalek` 2.2.0 over 32-byte digests; `sign_base64`/`verify_base64` implement §4.8's `signature = base64(Ed25519_sign(32_digest_bytes))`. Verified against RFC 8032 §7.1 TEST 1–3; signing is deterministic, tampering fails verification.

Dependencies added in this phase (verified against crates.io before use, per PRD §0): `serde_json_canonicalizer` 0.4.1, `sha2` 0.10.9, `ed25519-dalek` 2.1.1 (raised to 2.2.0 in Phase 1.4), `base64` 0.22.1.

## AGT spike (Phase 1.4)

`hydra-policy` now wraps the pinned Microsoft AGT engine (`agentmesh = "=4.0.0"`, `serde_yaml` 0.9 — both isolated to this crate per §3.1) behind a fail-closed adapter (`hydra_policy::AgtAdapter`). The spike verified the real 4.0.0 API against its pinned source and rewrote PRD §2/§4.3 accordingly: the provisional types from the pre-spike draft (`AgtToolsContext`, `VerificationResult`, `signed_attestation`, …) do not exist in 4.0.0. What exists — and what the adapter uses — is:

- **Load**: `PolicyEngine::load_from_yaml` / `load_from_file` returning `Result<_, PolicyError>`; invalid YAML/schema and missing files are hard errors (fail-closed-on-invalid / fail-closed-on-missing).
- **Evaluate**: infallible `evaluate(action, Option<&HashMap<String, serde_yaml::Value>>) -> PolicyDecision::{Allow, Deny(String), RequiresApproval(String), RateLimited}`. The adapter maps these to Hydra `Decision::{Allow, Deny, NeedsApproval}` (rate-limited → deny with retry reason).
- **Fail-open hazard, guarded**: the raw engine allows everything when no profile is loaded (and allows actions no rule matches). The adapter denies on the unloaded engine (`agt_not_loaded`); the registry check in `hydra-core` (§4.6 step 1) handles unregistered action types before AGT runs.

Proven by 11 integration tests in `crates/hydra-policy/tests/agt_spike.rs` (full-profile load, allow/deny/approval mapping, case-sensitive context conditions, invalid/missing fail-closed, unloaded deny, rate-limit mapping). The Phase 2.2 `evaluate_agt` integration on this adapter is described in the next section; the Hydra rules engine is Phase 2.3.

> Architecture note (PRD §2): AGT acts as the first capability gate for action-type allow/deny/requires-approval. Hydra's own rule and cap engine enforces field predicates, minor-unit amounts, and rolling spend limits. An allow from AGT never overrides a Hydra deny. (Also stated in `README.md` per PRD §2 — this is that statement.)

## Config loader (Phase 2.1)

`hydra-policy` now loads `hydra.yaml` strictly (`hydra_policy::HydraConfig::parse` / `load_from_file`, §4.2). Unknown keys at any level are a hard startup error, as are duplicate YAML keys (checked during deserialization, since `serde_yaml` would otherwise silently collapse them). Actions reference connectors by name, and every referenced connector must be defined — an unknown name fails startup, not first execution.

- **Schema → registry**: each `actions.<type>.params` entry `{type, required}` maps onto the Phase 1.2 domain types (`integer`/`string`/`boolean`/`array`/`object`/`any` → `ParamKind`; `required: bool` → `ParamSpec`) and `HydraConfig::registry()` builds the `ActionRegistry` the strict parser enforces. The suffixed `_minor` rule (T03) is already enforced by `hydra-core`'s parser before schema checks run.
- **Action defaults**: §4.2 `default:` accepts `allow` / `deny` / `require_approval` (alias `needs_approval`), the fallback when no Hydra rule matches (§4.6 step 4; Phase 2.3).
- **Connectors (§4.2 complete schemas)**: `mock` (required `kind`, `idempotent`); `http_webhook` — required `kind`, `idempotent`, `url` (https URL with host), `secret_env` (env var *name*; the secret itself is loaded from the environment at startup, never from YAML), optional `timeout_secs` (default 10); `llm` — required `kind`, `idempotent`, optional `adapter` (default `mock`), `base_url`, `model`, `api_key_env`, `timeout_secs` (default 30), where `adapter: openai_compatible` requires `base_url` + `model` + `api_key_env`.
- **Context**: operator string lists under `context:` (e.g. `approved_vendors`) exposed by name for Hydra rules' `value_from: context.<name>` lookups (§4.4, Phase 2.3); absent `context:` means no lists.

Proven by 20 integration tests in `crates/hydra-policy/tests/config_spike.rs` (valid parse + registry enforcement incl. T01, unknown top-level/param keys, duplicate YAML keys, bad version/default/param type, unknown connector references and kinds, https URL enforcement, LLM adapter requirements, file round-trip).

## AGT gate (Phase 2.2)

`hydra-policy` now wires the §4.6 decision path's first three steps around the spike adapter: `HydraConfig::load_agt()` loads the `agt_policy` profile at startup (a missing, empty, or invalid `policies/agt.yaml` aborts startup — T05, PRD §2 "missing, empty, or invalid"), and `AgtAdapter::evaluate_agt(&registry, &action)` runs the gate.

- **Registry check first (T02)**: an unregistered action type denies as `unknown_action` (§4.6 step 1) **without consulting AGT** — the engine's allow-by-default fall-through never applies to unknown types, and unknown calls never consume engine state such as rate-limit counters. §4.6 step 2 (`invalid_action`) remains the strict parser's job and runs before this gate in the daemon path (Phase 4).
- **Param-derived context (§4.5)**: the AGT condition context is built from the request params (`hydra_policy::agt_context`) — each top-level param key maps to a context entry, nested objects/arrays preserved for the engine's protocol facets, integers staying exact. There is no request-principal type in the §4.5 contract (the §4.11 bearer-token identity is an HTTP-layer concern owned by Phase 4), so the params are the whole evaluation context. Rule `conditions` match case-sensitively (pinned-engine semantics).
- **Decision mapping (§2)**: AGT `Allow` → allow, `Deny` → deny, `RequiresApproval` → `needs_approval`, `RateLimited` → deny with a retry reason; an unloaded engine denies (`agt_not_loaded`). `evaluate` is infallible in 4.0.0, so availability failures surface at load time only.
- **Empty-profile guard**: the pinned engine accepts `policies: []` as loaded (then allows everything); the adapter refuses empty profiles at load (`AgtError::EmptyProfile`) and mirrors the engine's `..`-traversal path rejection in `load_from_file`.

Proven by 12 integration tests in `crates/hydra-policy/tests/agt_gate.rs` (unknown-action ordering incl. rate-limit isolation, param-conditioned deny/allow, case-sensitive conditions through the gate, approval/unloaded mapping, context shape, empty/traversal/missing fail-closed, `load_agt` round-trip).

## Hydra rules, caps & rule_set_hash (Phase 2.3)

`hydra-policy` now implements the Hydra half of the §4.6 decision path: `HydraConfig::load_rules()` loads `policies/rules.yaml` at startup (a missing or invalid file aborts startup — T05, rules half), and `Ruleset::evaluate(&config, &agt, &action)` runs §4.6 steps 3–7 statically (§4.7 empty-window cap semantics; the transactional SQLite reservation check lands in Phase 4). Steps 1–2 remain the registry/parser's job; step 3 is the Phase 2.2 AGT gate.

- **Strict loader (§4.4)**: duplicate YAML keys rejected (same scanner as `hydra.yaml`), unknown keys at every level are hard errors, and every rule/cap is cross-checked against `hydra.yaml` at startup — registered `applies_to` types, declared `params.<name>` fields, existing `context.<name>` lists, exactly one of `value`/`value_from`, numeric literals for ordering ops, collection literals for `in`/`not_in`, unique rule/cap ids, integer minor-unit cap sums with `d`/`h`/`m`/`s` windows. A typo fails startup, never silently widens policy.
- **Operators**: `eq`, `ne`, `gt`, `gte`, `lt`, `lte`, `in`, `not_in` over flat `params.<name>` fields, `when.all` conjunction only; string comparison is exact and case-sensitive.
- **Precedence (§4.6 step 4)**: AGT deny short-circuits; else any matched deny rule decides; else any require_approval (Hydra rule, else recorded AGT approval) → `needs_approval`; else any matched allow rule; else the action `default:`. The reported `rule_id`/`reason`/`llm_reason` come from the first matched rule carrying the decisive effect, with special ids `agt`, `default`, `rule_error`, and `cap:<id>` when no Hydra rule is decisive. `matched_rules` lists every match in (`priority` ASC, `id` ASC) evaluation order.
- **Static caps (§4.4/§4.7)**: checked only when not denied; deny iff the action amount alone exceeds the limit. Currency-scoped caps apply only to their currency; an unscoped cap covers only currencies no scoped cap for the same `applies_to`/`sum` pair covers.
- **Faults (T24)**: a missing optional field, type mismatch, missing context list, or missing/invalid cap sum denies as `rule_error` with generic safe messages — distinct from step-2 `invalid_action` for missing *required* params.
- **Sanitization (T04, §4.6 step 7)**: rendered `message` templates (`{params.<name>}` substitution) have control characters stripped, HTML escaped, and are truncated to 200 characters. `llm_reason` is the decisive rule's `llm_message` sanitized **without** param substitution (request values never reach it), else `"Blocked by policy"` / `"Allowed"`; the system never injects numeric thresholds.
- **`rule_set_hash` (§5 Phase 2.3)**: `lowercase_hex(SHA-256(JCS({config, agt_policy, rules})))` over the three exact source documents — any byte edit to `hydra.yaml`, `agt.yaml`, or `rules.yaml` changes it. Fails closed when no AGT profile is loaded.

Proven by 29 integration tests in `crates/hydra-policy/tests/rules.rs` (§4.4 example end-to-end, precedence + tie-breaking, all operators, AGT short-circuit/approval/unloaded, T24 `rule_error` cases, static cap limits + currency scoping, T04 hostile-value handling, loader rejections incl. T05 missing-file, `rule_set_hash` determinism/sensitivity/fail-closed).

## CLI: `hydra init` / `hydra check` / `hydra test` (Phase 2.4)

The `hydra` binary now implements the stateless §4.12 surface (`crates/hydra-cli`, clap derive pinned to `=4.6.8`; `tokio` is deferred to the Phase 4 daemon). This closes the Phase 2 exit gate (T01–T05 + T24 pass; a new user gets an explained decision in under 30 seconds — G1).

- **`hydra init [--dir <DIR>]`**: creates `<DIR>/.hydra/` (mode 0700) with distinct 32-byte agent/admin bearer tokens (`tokens.json`, 0600) and an Ed25519 keypair (`signing_key.json`, 0600), plus starter `hydra.yaml` and `policies/agt.yaml`/`policies/rules.yaml` from the §4.2–4.4 templates. Files are create-new only — existing files are never overwritten. The resulting stack is self-validated (loads + `rule_set_hash`) before success is reported; secrets are never printed (only the signing public key).
- **`hydra check <action.json>`**: stateless dry-run (§4.6 steps 1–2 via the strict parser/registry, steps 3–7 via `Ruleset::evaluate`); prints the §4.5 decision JSON (`decision`, `rule_id`, `matched_rules`, `reason`, `llm_reason`, `action_hash`, `rule_set_hash`, `latency_us`, `dry_run: true`; no `run_id`/`trace_id` until the Phase 4 daemon). Exit codes: 0 allow, 1 deny, 2 error, 3 needs approval. Caps are evaluated statically against the action's own amount (§4.7 empty-window). `--db <path>` makes the check stateful (live rolling caps + signed audit append, Phase 3 §5.3; default DB `<data_dir>/state.db`).
- **`hydra test <tests.yaml>`**: runs deterministic policy cases through the same real pipeline and prints a per-case `PASS`/`FAIL` report with totals and `rule_set_hash`. Loader lives in `hydra-policy` (§3.1 boundary: only that crate may use `serde_yaml`).
- **Later commands**: `serve`/`approve`/`reject` (Phase 4), `resolve` (Phase 5), and `kill` (Phase 6) are implemented, below; `run` (Phase 7) is implemented; no behavior is invented ahead of its phase. (`log` landed in Phase 3, below.)

**`tests.yaml` schema** (PRD §4.12 requires the command but never defines the format; owner-approved 2026-12-12): strict loader (unknown keys and duplicate YAML keys are hard errors, case names unique/non-empty, `params` must be a mapping, integer precision preserved for the `_minor` checks) with cases `{ name, action: { request_id, type, params }, expect: { decision, rule_id? } }` and `version: 1`. Each case runs the real pipeline, so parse failures expect `deny`/`invalid_action` and unregistered types expect `deny`/`unknown_action`.

```yaml
version: 1
cases:
  - name: small-approved-payment
    action:
      request_id: test-1
      type: payment.create
      params: { amount_minor: 980000, currency: INR, vendor: Acme }
    expect:
      decision: allow
      rule_id: normal-payment
```

Proven by 16 binary-level integration tests in `crates/hydra-cli/tests/cli.rs` (init layout/permissions/never-overwrite via `CARGO_BIN_EXE_hydra` in scratch dirs, `check` exit codes 0/1/2/3 incl. unknown_action/invalid_action/static-cap cases, `test` pass/fail/missing exits, later-phase stubs, help text). Full workspace suite: 139 tests passing.

## Persistent store, signed audit chain & `hydra log` (Phase 3)

`hydra-store` implements the §4.7/§4.8/§5.3 durable layer (no `tokio`; MSRV 1.81):

- **SQLite WAL + FULL sync** (`rusqlite`, bundled): every event-log append runs in one `BEGIN IMMEDIATE` transaction together with the derived `runs`/`reservations`/`payloads` updates — a crash mid-batch leaves the log untouched; replay on open rebuilds derived state from scratch, so reopening is bit-identical (T06). A single-writer advisory lock (`fs4` on `<lock_dir>/.hydra.lock`) serializes writers; contended opens fail closed.
- **Hash chain + signatures (§4.8)**: each event body is JCS-canonicalized; `hash = SHA-256(JCS(body))` chaining to `prev_hash`; every hash is Ed25519-signed. Payloads live in their own table addressed by `payload_hash`; event bodies carry hashes only, never raw params. A signed `head_path` checkpoint (`{seq, hash, signature}` over the tail) makes tail/all deletion detectable (T08).
- **Rolling caps, atomically (§4.7)**: `append_decision` verdicts caps inside the write transaction — summing active `held`/`committed` reservations in the rolling window and rejecting any overflow with **no events persisted** (T10). `needs_approval`/`allow` hold reservations; an approval grant keeps them held; rejection/expiry release them via explicit `reservation_released` events in the same transaction. Replays fold strictly: unknown kinds, illegal transitions, and duplicate `request_id`s are rejected.
- **`hydra check --db <path>`** (stateful, `dry_run: false`, §4.5 `run_id` = the action's `request_id`): loads the §4.11 signing key (cross-checking the recorded public key), verdicts caps against the live window (overflow denies as `cap:<id>`), and appends the signed decision batch. Unregistered/invalid actions are refused (exit 2) rather than recorded; a repeated `request_id` with an identical payload replays the recorded decision (idempotent retry), and a changed payload is a 409-class conflict. Stateless `check` (steps 1–7) is unchanged.
- **`hydra log verify [--db <path>]`** (§4.12; also `hydra log --db <path> verify`): opens read-only and verifies the full chain — every hash, signature, payload integrity, replay foldability, and the `head_path` checkpoint. Prints per-failure lines to stderr and a summary; exit 0 when valid, 1 when invalid, 2 on error. Any single-byte tamper of body, hash, signature, or payload fails verify (T07).
- **`hydra log [-f] [--db <path>]`**: prints redacted events in `seq` order (`#<seq> <hash-prefix> <kind> <run_id>` followed by the JSON body, which contains hashes only — no raw payload params). `-f` polls for new events every 250 ms until Ctrl-C.

Proven by 20 store tests in `crates/hydra-store/tests/store.rs` (T06 replay identity, T07 body/hash/signature/payload/JSON tamper, T08 tail/all-deletion vs head, missing head, empty store, cap-overflow atomicity, release-on-reject, duplicate request_id, grant-keeps-held, lock contention, checkpoint signature, strict body parsing) plus binary-level CLI tests (stateful allow/idempotent-retry/conflict/needs_approval, live-cap accumulation across processes ending in a `cap:daily-payments` deny, `log verify` ok, redacted tail). Phase 4 (daemon, HTTP approval endpoints) builds on `append_approval`, which is implemented here so the §4.9 shapes live in one place.

## Daemon, rolling caps & approvals (Phase 4)

`hydra-server` implements the §4.1–§4.4 and §4.9–§4.12 daemon surface (`tokio` multi-thread; side-effect execution arrives in Phase 5, below):

- **HTTP API + bearer auth**: `POST /v1/actions` (agent), `GET /v1/runs/{run_id}` (agent/admin), `POST /v1/runs/{run_id}/approval` (admin only), `GET /v1/events` (admin only; JSON pages or SSE follow), and `POST /v1/chaos/kill` (`--chaos` only). Empty configured tokens never authenticate.
- **Server-generated ids**: `run_id` and `trace_id` are UUIDv7 values generated by the daemon (48-bit millisecond timestamp, version/variant bits, OS randomness); caller-supplied ids are never trusted.
- **Raw-body handling**: request bodies are read raw and capped at 64 KiB before parsing, so oversized payloads map to `413 payload_too_large` while duplicate-key and unknown-field detection still reaches the strict parser.
- **Live rolling caps**: decisions are made and appended under the store lock, so the idempotency check, rolling-window cap verdict, and atomic append are one critical section. Five 999,900-minor INR payments fit under the 5,000,000 cap; the sixth denies as `cap:daily-payments` (T09). Concurrent near-cap payments produce exactly one allow and one cap deny (T10).
- **Idempotency**: an identical `request_id` + payload retry replays the recorded decision and run without new events or reservations; a changed payload returns `409 request_id_conflict` (T11).
- **Approvals**: approve requires the stored `action_hash` (`409 action_hash_mismatch` otherwise, with no state change); reject carries no hash and may carry a note. Agent tokens receive `403` on approval endpoints, and an `approved: true` param is an unregistered-param parse deny with zero effect (T12). Rejection and lazy/tick expiry release held cap reservations via explicit `reservation_released` events (T13).
- **Events + SSE**: `GET /v1/events?after=<seq>&limit=<n>` validates the cursor (`400 invalid_cursor` when missing/invalid), returns redacted `{seq, kind, run_id, action_hash, ts}` pages with `next_after`, and follows live commits as `data: {...}\n\n` frames when `Accept: text/event-stream` is sent.
- **Loopback guard**: binding a non-loopback address over plaintext HTTP is refused unless `--allow-insecure-listen` is supplied (§4.11).
- **CLI wiring**: `hydra serve [--chaos] [--allow-insecure-listen]` boots the daemon from `hydra.yaml`; `hydra approve <run_id> --hash <hash>` and `hydra reject <run_id> [--note <text>]` POST to the daemon with the admin token (`HYDRA_TOKEN` env or `<data_dir>/tokens.json`).

Proven by 11 integration tests in `crates/hydra-server/tests/daemon.rs` driving the real router over TCP (UUIDv7 ids, T09–T13, 413, events pagination/cursor validation, SSE replay frames, and non-loopback refusal). Full workspace gates: `cargo test --all-features`, `cargo clippy --all-targets --all-features -- -D warnings`, and `cargo fmt --check` pass.

## Safe execution (Phase 5)

`hydra-runtime` implements the §4.9 intent → execute → result protocol and the §4.10 `Connector` trait; `hydra-server` executes synchronously after an `allow` decision and after an approval grant (the response still reports the decision; the run's terminal state is visible via `GET /v1/runs/{id}`):

- **Execution protocol (§4.9 steps 1–4)**: re-verify the stored payload's SHA-256 against the approved `action_hash` (T16) → commit `intent_recorded` with `idempotency_key = SHA-256(run_id + ":" + step_id)` (empty step id for direct actions) and the current attempt → attempt-fence → invoke the connector under a 30 s deadline (timeout → `Unknown`) → attempt-fence → commit `result_recorded` plus the reservation settle (`committed` on success, `released (execution_failed)` on confirmed failure, stays `held` on unknown) in one batch.
- **Connectors (§4.2/§4.10)**: `mock` appends to a JSONL ledger under `<data_dir>/ledger/` and fsyncs before returning, deduping by idempotency key across restarts (T14); `http_webhook` POSTs with `Idempotency-Key` + bearer auth and redirects disabled over rustls only (`default-features = false` — no `openssl-sys` in the dependency tree), reporting 2xx → `Success`, any other answered status → `Failed`, transport failure/timeout → `Unknown`. Both take their `idempotent` flag from `hydra.yaml`; connectors are built from the validated `hydra_policy::Connector` enum at startup (the §3.1 boundary: only `hydra-policy` parses YAML), and a missing webhook `secret_env` aborts startup. `llm` connectors are implemented in Phase 7 (mock and OpenAI-compatible adapters).
- **Crash recovery (§4.9/§5.3)**: at startup the daemon settles orphaned intents (intent without result) before accepting traffic — idempotent connectors re-execute with the same key (the ledger dedupe keeps exactly one side effect, T14); non-idempotent connectors commit `result_recorded (unknown)` and halt in `needs_reconciliation` (T15).
- **Resolution (§4.11/§4.12)**: `POST /v1/runs/{run_id}/resolve` (admin only; `{outcome, note}`, both required) settles a `needs_reconciliation` run via `run_state_changed` + reservation commit/release; wrong state → `409`, agent token → `403`. `hydra resolve <run_id> --outcome <succeeded|failed> --note <text>` drives it.
- **Failpoints (§5.4)**: behind the `failpoints` cargo feature, `failpoint!("after_intent" | "after_side_effect")` SIGKILLs the process when `$HYDRA_FAILPOINT` matches. T14/T15 are real process-termination tests (`crates/hydra-runtime/tests/crash.rs` spawns the `hydra-crash-harness` child, kills it mid-protocol, restarts, and asserts on the reopened store + ledger); T16 mutates the `payloads` row via raw SQL and asserts the hash check fires before execute; T17 proves a timed-out attempt 1 settles `unknown` and only attempt 2's result can commit as success.

## Supervision: spawn_guard + deadlines/backoff/dead_letter + chaos kill (Phase 6)

`hydra-runtime::spawn_guard` wraps a worker future in `FutureExt::catch_unwind()` (futures-util 0.3, verified against the pinned Cargo.lock source; requires the workspace `panic = "unwind"`, PRD §3.2) and spawns it on tokio: a panicking worker resolves to `GuardError::Panicked { worker, message }` from the join handle instead of crashing the daemon (T18). The inline `run_guarded` form offers the same conversion for directly-awaited futures.

Phase 6.2 (`hydra-runtime::supervision`) builds the §4.9 policy on top of the guard:

- **Step deadlines (T20)**: `run_supervised` runs a worker under `tokio::time::timeout(deadline, run_guarded(..))`; on expiry the future is dropped — the hung worker is abandoned cleanly and any late result is discarded by the attempt fence. The executor applies this to every connector call (the existing `ExecuteConfig::timeout`, §4.9), so a hanging connector settles `unknown` instead of blocking the daemon.
- **`worker_failed` recording**: every panic/deadline expiry commits a §4.8 `worker_failed {worker, attempt, error, failure_count_60s}` event (rolling `(now−60s, now]` count scanned from the committed log, so it survives restarts). Below the budget the attempt settles `unknown` exactly as in Phase 5 (T17 unchanged).
- **Windowed restart limit (T19)**: at 5 failures within 60 s the run transitions to `dead_letter` (`run_state_changed`; from `executing` the reservation is released `execution_failed`, from `needs_reconciliation` it stays `held` for operator resolution — §4.9 rows 13–14). The transition replays verbatim on reopen.
- **Jittered exponential backoff**: `BackoffPolicy` computes `min(cap, base·2^(n−1))·U[0,1]` (`rand 0.8.6`, already pinned in Cargo.lock). The synchronous executor never sleeps under the store lock — it exposes the computed delay via `Executor::pending_backoff(run_id)`; background/step workers use `run_supervised_with_retry`, which sleeps between rounds, records every failure, and resets the `FailureTracker` on recovery.

- **Chaos kill (6.3, §4.12)**: `hydra kill <worker> [--mode panic|crash]` (default `panic`) POSTs `{worker, mode}` to the admin-only `POST /v1/chaos/kill` with the admin token (`HYDRA_TOKEN` env or `<data_dir>/tokens.json`). The endpoint exists only under `serve --chaos` (404 otherwise, so the CLI exits 2), rejects agent tokens (403) and bad bodies (400) with no commit, and commits a §4.8 `chaos_injected {worker, mode}` event **before** faulting. In `panic` mode the handler faults the named worker in a detached `spawn_guard` task and returns `200` — the guard catches the panic (T18) and the daemon keeps serving; in `crash` mode the process exits after the commit (no response). Never enable `--chaos` in production.

Proven by the Phase 6.3 daemon/CLI tests (404 disabled, 403 agent token, 400 bad mode/missing worker — all commit nothing; panic → 200 + committed `chaos_injected` + daemon still serves; CLI gate/mode validation). Full gates: `cargo test --all-features`, `cargo clippy --all-targets --all-features -- -D warnings`, and `cargo fmt --check` pass.

## Workflows & LLM Loop (Phase 7)

Phase 7 implements the static YAML workflow runner (PRD §4.13) with LLM adapters:

- **7.1 Static YAML parser & runner**: `hydra-policy::parse_workflow` / `load_workflow_file` validate the strict PRD schema (`llm`, `propose_action`, `wait_approval`, `execute`), enforce path confinement (PRD §4.13), token accounting, and the v1 single-execute-step limit. The `WorkflowRunner` in `hydra-runtime` drives step-by-step execution with persisted checkpoints (`workflow_step_recorded` events + payload rows) so any crashed step replays from its output bytes without re-calling the LLM (T21).
- **7.2 LLM adapters**: `MockLlmAdapter` (deterministic, offline — extracts `params` from prompt/input for `propose_action`) and `OpenAiCompatibleAdapter` (`POST /chat/completions`, Bearer key from startup-loaded env var, redirects disabled, non-2xx is a fault). Both implement the `LlmAdapter` trait; selection via the `hydra.yaml` `llm` connector block (`adapter: mock` or `adapter: openai_compatible`).
- **7.3 Crash replay & limits**: Every step attempt commits a checkpoint (T21). On restart the runner rebuilds attempt/token totals from `workflow_step_recorded` payloads (T22), enforces `max_attempts` (per-step across restarts) and `max_tokens` (sum across all `llm` steps). A deny decision records its `action_hash`; re-proposing the identical hash in the same run aborts without re-prompting (PRD §7.3).

Exit gate: T21 (checkpoint replay), T22 (persisted limits survive restart) pass, and `examples/invoice.yaml` runs end-to-end with the mock adapter. Phase 7 merged via PR #25.

`hydra run <workflow.yaml>` is implemented (Phase 7 exit gate met).

## Telegram operator control plane (Phase 8)

Owner decision `0005` (2026-12-14) re-scopes Phase 8: Telegram replaces the embedded dashboard in v1 (dashboard deferred post-v1, former T23). Contract: `HYDRA_PRD.md` §4.14, §5 Phase 8, §6 T25–T27.

### 8.1 core + setup + read-only (merged via PR #26)

- **Read-only commands:** `/start`, `/help`, `/status`, `/runs`, `/run <id>` answer from the daemon's store. At 8.1 everything else got the generic not-supported refusal (8.2 below adds approve/reject/resolve); non-owner chats and non-private chats are silently ignored with zero state change (T25). Enable with a non-secret `telegram:` block in `hydra.yaml` (`enabled: true`; token never in YAML — see below).
- **Easy terminal setup:** create a bot via `@BotFather`, then `hydra telegram setup` (no-echo token prompt, or `$HYDRA_TELEGRAM_BOT_TOKEN` / `--token-env`; owner chat id auto-discovered from your `/start` within 60 s, or `--chat-id <id>`). Setup validates the bot (`getMe`), sends a test message, and only then writes `<data_dir>/telegram.json` (`0600`, create-new; `--force` to replace) — token never printed. `hydra telegram test` re-sends the test message; `hydra telegram status` prints bot username + owner chat id (both exit 2 when unconfigured).
- **Secrets & state:** token + owner chat id live in `<data_dir>/telegram.json` (`0600`); the poll offset lives in `<data_dir>/telegram-state.json` and is persisted after each batch so restarts never re-reply. Malformed/absent state fails closed (Telegram disabled, loud warning, loopback HTTP unaffected). `HYDRA_TELEGRAM_API_BASE` overrides the Bot API base (default `https://api.telegram.org`) — diagnostic/testing seam only.
- **Daemon seam:** admin-only `GET /v1/runs` (`state` filter → `400` on invalid, `limit` default 50 clamped `1..=200`, pending-first then newest, lazy expiry sweep, redacted `RunSummary` with 12-char `action_hash_prefix`). Outbound-only `getUpdates` long-poll — no webhook, no new port; shutdown aborts the poll task. `hydra serve` now installs a `tracing-subscriber` fmt layer (fixed `INFO`, stderr) — previously the daemon had **no** subscriber, so every `warn!`/`info!` line (incl. Telegram's required loud enabled/disabled lines) was silently dropped; smoke-tested live.

Proven by 23 new tests: config parsing/validation (`hydra-policy`, 9), server router/client/runs-list/offset persistence incl. T25 zero-state-change (`hydra-server`, 8), and binary-level `setup|test|status` against a fake Bot API (`hydra-cli`, 6) — plus a live daemon smoke (fake Bot API + `hydra serve`: owner `/status` answered, stranger ignored, offset persisted and resumed across restart with no duplicate replies, `telegram: polling enabled … resume offset` log line visible). Full gates: `cargo test --all-features`, `cargo clippy --all-targets --all-features -- -D warnings`, and `cargo fmt --check` pass.

### 8.2 mutating commands + inline buttons (merged via PR #26)

- **Mutating chat commands** thread through the shared §4.11 cores (`apply_approval`/`apply_resolve`) so Telegram, HTTP, and CLI share one refusal/error shape and one audit trail: `/approve <run_id> <action_hash>` (hash fence — a mismatched hash refuses with `action_hash_mismatch` and zero store change, T25), `/reject <run_id> [note]` (releases the reservation), `/resolve <run_id> <succeeded|failed> <note>` (settles `needs_reconciliation`; missing note or bad outcome refuses before touching the store). Acting identity is recorded as `telegram:<chat_id>` in the signed log. `/pending` sweeps expired approvals first (§4.9), then renders each pending run with Approve/Reject inline buttons bound to single-use nonces (`v1|a|…` / `v1|r|…`, 64-char payload cap): the first tap expunges both sibling nonces, executes once, answers the callback once, and edits the message to strike the buttons; stale/double taps are answered with a refusal toast and have no second effect (T26/T27). Malformed usage gets a `Usage:` reply; non-owner/group/stranger updates (incl. callback taps) stay ignored/unanswered with zero state change.
- **Exactly-once (T27 shape):** decisions/effects run under the store lock; Telegram delivery (`sendMessage`/`answerCallbackQuery`/`editMessageText`) happens after lock release; delivery failures are logged (sanitized) and never retried inline, and the persisted offset still advances — repeat delivery is refused by the nonce/state/hash re-checks, never re-executed. Owner-only + private-chat allowlist is enforced before any nonce is consumed, so strangers cannot burn a nonce or act as an oracle.

Proven by 6 new tests in `crates/hydra-server/tests/telegram.rs` (hash-mismatch refusal, text approve execution + `telegram:<chat_id>` identity, resolve flow incl. note/unknown-run guards, button approve + double-tap/sibling refusal, button + text reject, non-owner mutation ignore) plus all 8.1 tests still green. Full gates: `cargo test --all-features`, `cargo clippy --all-targets --all-features -- -D warnings`, `cargo fmt --check`.

### 8.3 proactive alerts (merged via PR #26)

- **Alert watcher task** (spawned beside the poll loop whenever Telegram is enabled + configured, aborted on shutdown): tails the committed event log every 250 ms after a persisted cursor (`alert_seq` in `telegram-state.json`, shared with the poll offset — both writers max-merge on save so neither cursor can regress or clobber the other) and pushes an owner-chat message on `approval_requested` ("needs approval" with run id, full defused `action_hash`, and `expires_at`), runs entering `dead_letter` (`run_state_changed`), and runs entering `needs_reconciliation` (`run_state_changed` **or** `result_recorded{outcome: "unknown"}` — the executing path commits the latter, §4.9). Every alert is defused plain text carrying its §4.11 next action (`/approve <run> <hash>` / `/resolve …` / `/run …`), so the phone flow is one tap/line. Redaction: hashes/short fields only — never raw payloads, params, tokens, or `llm_reason` (§4.14).
- **Failure doctrine (§4.14):** alerts are post-commit and best-effort. The scan reads events under the store lock; delivery happens after release. A failed delivery is logged and the cursor does **not** advance past the failed alert, so the next tick retries it — the committed decision is never blocked, delayed, or rolled back. The cursor persists after each delivered alert, so a restart resumes exactly where the watcher left off and never re-alerts (T26). `hydra telegram status` now also prints the last-alert seq.
- **First-run semantics:** with no prior cursor the watcher alerts on the whole existing backlog on first boot (fail-loud over silent). Operator tip: start Telegram before seeding attention-needing runs, or seed the cursor by running once before real traffic.

Proven by 6 new tests in `crates/hydra-server/tests/telegram.rs` (fail-closed classification table, T26 alert→chat-approve→executes smoke incl. redaction + no-re-alert-across-restart, dead-letter + reconciliation alerts, delivery-failure retry without cursor advance or decision impact, owner-only recipients, shared-state cursor non-clobbering) plus all 8.1/8.2 tests still green. **Phase 8 exit gate met: T25–T27 pass**, `cargo clippy --all-targets --all-features -- -D warnings` and `cargo fmt --check` clean, `cargo test --all-features` green.

Fail-closed invariants (all phases): outbound polling only; only the allowlisted owner chat id is obeyed; the daemon acts with its own stored admin token (chat never carries a token); the signed audit log remains the source of truth; no workflow starts, action submits, `hydra kill`, or config edits from chat.

## Terminal startup banner (pre-Phase-9 branding)

`hydra init` and `hydra serve` open with a compact terminal banner on **stderr** (`crates/hydra-cli/src/banner.rs`, no new dependencies): the solid-block MR HYDRA logo in Rust Orange, `Mr-Hydra <version>`, the tagline, then three status ticks — `✓ Policies loaded`, `✓ Signed log ready`, `✓ Agent Constitution Active` — and a footer (`Run \`hydra --help\` to inspect flags for a specific command`). The same constitution-rules line appears in `hydra --help` (`long_about`).

- **Real terminal only:** when stderr is not a TTY, `NO_COLOR` is set, or `TERM=dumb`, the banner prints nothing and adds zero delay — scripts/pipes/tests stay instant and byte-identical, and `hydra check` JSON is never touched (the banner is never called by `check` or any other command).
- **Smooth 1.80 s boot sequence:** ticks reveal on a 600 ms schedule padded from banner start. Padding only ever delays an already-earned tick — each tick is shown only after its startup step truly passes (init: self-validated policy stack + written signing keypair; serve: daemon bootstrap incl. store open and crash recovery), and startup slower than 1.80 s is never extended.
- **Fail-safe:** banner write failures are ignored; branding can never fail the command it announces.

Proven by 5 unit tests in `banner.rs` (exact logo/wording/layout, orange rendering parity with `full_text()`, ~1.80 s pacing, disabled = silent + instant) and 2 binary tests in `crates/hydra-cli/tests/cli.rs` (piped `init`/`check` emit no banner and no wait; `--help` carries the constitution line).

## Policy evaluation benchmarks (Phase 9.1)

Phase 9.1 publishes criterion benchmarks proving goal **G2** (PRD §1.1: policy evaluation p99 < 5 ms, worst case < 50 ms, excluding the disk fsync commit). The bench lives in `crates/hydra-policy/benches/evaluation.rs` and is dev-only — never linked into the `hydra` binary:

```bash
cargo bench -p hydra-policy --bench evaluation
```

- **What is measured:** the exact in-memory path the stateless `hydra check` (§4.7) runs on every action, against the starter policy stack (one `payment.create` action, the §4.4 starter rules and daily cap): `strict_parse` (§4.1 parser), `evaluate_allow` / `evaluate_large_payment` / `evaluate_denied_unapproved_vendor` (§4.6 steps 3–7 for each starter outcome), and `full_check_path` (fresh parse + evaluate per iteration — the number compared against G2). Config/AGT/rules load once, outside every timed region.
- **Dependency:** `criterion = "=0.7.0"` in `hydra-policy` dev-dependencies — the newest release whose rust-version (1.80, verified via `cargo info`) fits the workspace MSRV 1.81; criterion 0.8.x requires Rust 1.86 and would break the MSRV build. No production dependency changes.

Results (`phase9.1` baseline, 2026-12-15; Intel Core i5-6500 @ 3.20 GHz, Linux x86_64, rustc 1.100.0; 200 samples per bench, 3 s measurement window; p99 = empirical 99th percentile of the per-iteration samples):

| Benchmark | Mean | Empirical p99 | Worst sample |
| --- | ---: | ---: | ---: |
| `strict_parse` | 4.69 µs | 5.7 µs | 5.8 µs |
| `evaluate_allow` | 2.12 µs | 2.7 µs | 2.7 µs |
| `evaluate_large_payment` | 2.82 µs | 3.5 µs | 3.8 µs |
| `evaluate_denied_unapproved_vendor` | 2.81 µs | 3.5 µs | 3.8 µs |
| `full_check_path` | 7.43 µs | 10.4 µs | 10.6 µs |

**G2 verdict:** the combined decision path runs at ~7.4 µs mean (~10 µs p99, ~11 µs worst) — roughly 670× inside the p99 < 5 ms budget and ~4,700× inside the 50 ms worst-case ceiling (disk fsync excluded per G2's scope). Absolute numbers are machine-specific; the published envelope is what G2 asserts. 9.1 merged via PR #29 as part of the 9.1→9.2 stack; 9.2 fuzzing is documented below.

### Ruleset scaling (`rules_scaling`, decisive rule last)

`evaluate` is a plain linear scan over the ruleset (no indexing), so cost grows linearly with rule count. The `rules_scaling` benches place the decisive allow rule **last**, forcing a full scan, against 1 / 100 / 1000 rules (same machine class / `phase9.1` baseline conditions; 100 samples, 3 s window; mean shown with 95% CI):

| Rules | Mean (95% CI) |
| ---: | --- |
| 1 | 2.09 µs [2.02, 2.17] |
| 100 | 12.46 µs [11.93, 13.10] |
| 1000 | 120.27 µs [114.53, 127.12] |

That is ~0.12 µs per additional rule. Even a 1,000-rule stack evaluates in ~120 µs — roughly 40× inside the 5 ms G2 p99 budget — so ruleset size is not a G2 risk at realistic scale.

> **Measurement-integrity note:** an earlier scaling run reported flat ~2 µs at every size. That was a bench artifact, not engine behaviour: the bench action JSON was missing the rule's expected `memo` field, so rule #1 faulted (`rule_error` deny) immediately and the remaining rules were never scanned. The bench now includes `"memo": "bench"` and asserts — outside the timed region — that every scaling case actually reaches the decisive rule (`Allow` via `decisive-allow`) before timing. Treat any flat-with-size curve from this bench as suspect until that guard passes.

## Fuzzing the untrusted parsers (Phase 9.2)

Phase 9.2 fuzzes every untrusted-input parser (PRD §5 Phase 9.2): the strict action-JSON parser (§4.1) and every YAML loader — `hydra.yaml` (§4.2), `policies/rules.yaml` (§4.4), the pinned AGT profile (§4.3), `tests.yaml` (§4.12), and workflows (§4.13, incl. path confinement). The targets live in a **separate Cargo workspace** under `fuzz/` (`fuzz/Cargo.toml`) of libFuzzer (`cargo-fuzz 0.13.2`) binaries, deliberately outside the shipped workspace: libFuzzer links its own `main` and needs nightly sanitizer coverage, neither of which may pollute the MSRV 1.81 build or the `hydra` binary. The invariant every target asserts is **totality**: any input bytes must produce `Ok`/`Err` — never a panic, hang, abort, or unbounded memory.

- **Targets:** `action_json` (duplicate-key scanner + strict parse with/without registry, then JCS/hash on acceptance), `hydra_config`, `rules_yaml` (evaluates the mutated ruleset), `agt_yaml` (pinned `agentmesh` decode + gate evaluation), `testfile_yaml` (parse + mutated case actions through the real parser/rules pipeline — see the accessor note in `fuzz/README.md`), `workflow_yaml`. Each starts from the checked-in seed corpus in `fuzz/corpus/<target>/` (121 files: named starter/adversarial seeds plus a spread of campaign-grown inputs).
- **CI smoke (stable, no nightly):** a `fuzz-smoke` job in `.github/workflows/ci.yml` builds every target as a plain replay binary and runs the checked-in seed corpus through each, so a panic on a known seed fails the build. Real coverage-guided campaigns run manually with nightly: `cd fuzz && cargo +nightly fuzz run --all-features <target>` — `--all-features` is required (it enables the `libfuzzer` runtime link; verified 2026-12-15).
- **Baseline results (2026-12-15; nightly rustc 1.102.0, cargo-fuzz 0.13.2, ASan, i5-6500; 60 s per target):** ~2.12M executions total (`action_json` 734,578; `hydra_config` 304,961; `rules_yaml` 192,204; `agt_yaml` 296,639; `testfile_yaml` 305,792; `workflow_yaml` 283,113) with **zero crashes, leaks, OOMs, or timeouts** — slowest single unit under 1 s on every target, `fuzz/artifacts/` empty. Full per-target stats and notes are in [`fuzz/README.md`](fuzz/README.md). The trimmed corpus was replayed through the stable smoke binaries afterwards: all six targets pass. No shipped-workspace dependency changes (`serde_json` for re-serialization lives only in `fuzz/`).

**Phase 9 status:** 9.1 benchmarks (`c264d7d`) and 9.2 fuzzing (`6658826`) merged via PR #29 (CI green: fmt/clippy/test + fuzz seed replay); 9.3 docs/demo merged via PR #30; the latency close-out merged via PR #31. 9.4 release prep is in progress on its own branch (decision `0007`). The Phase 9 exit gate additionally needs the owner quickstart walk and an approved demo recording (decision `0006`), plus the owner-approved release tag.

## Docs, quickstart & demo (Phase 9.3)

Phase 9.3 finalizes the operator-facing docs (PRD §5 Phase 9.3), merged via PR #30 (scope split and pause points in decision `0006`):

- **Quickstart:** [`docs/quickstart.md`](docs/quickstart.md) — build → `hydra init` → `hydra check` allow / needs-approval / deny (exits 0/3/1) → `hydra test` → `hydra serve` + `hydra approve` → `hydra log verify`. Every command was rehearsed 2026-12-15 in a clean scratch directory against the current binary (including stateful `check --db`); the owner walk on their own machine is still pending, so the Phase 9 exit gate is not claimed yet.
- **Threat model:** [`docs/threat-model.md`](docs/threat-model.md) — in-scope protections (PRD §1.3), credential boundaries, deployment guidance, and explicit out-of-scope items. The headline boundary is unchanged: Hydra stops a bad agent, not a process with OS access to `data_dir`/keys — run the agent as a separate OS user or container.
- **Demo:** [`examples/demo.sh`](examples/demo.sh) runs the full flow non-interactively in a scratch dir (init → three checks → policy test → daemon submit → approve → executed → `log verify` OK; verified exit 0 on 2026-12-15). The terminal **recording** itself awaits owner approval of a recording tool (decision `0006`) — no recording is committed yet.
- **Not in 9.3:** 9.4 release binaries (linux amd64/arm64, macOS) and `deploy/Dockerfile` — needs separate owner release approval.

## License

FSL-1.1-ALv2 (Functional Source License 1.1, Apache-2.0 future license) — see [`LICENSE`](LICENSE), which also carries the Microsoft AGT (`agentmesh`, MIT) attribution.

## Release (Phase 9.4 \u2014 in prep, decision `0007`)

Version `1.0.0` (workspace). Merging the 9.4 prep publishes nothing: downloads appear only when the owner pushes the `v1.0.0` tag, which runs `.github/workflows/release.yml` (linux/amd64, linux/arm64, macOS arm64 tarballs with SHA-256 checksums, created on the same runners that build them). Container: `deploy/Dockerfile` (multi-stage, non-root `hydra` user, `/data` volume; publish the port on host loopback only \u2014 the daemon is plaintext-loopback by design, \u00a74.11).
