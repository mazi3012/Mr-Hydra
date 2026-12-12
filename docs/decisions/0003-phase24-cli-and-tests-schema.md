# 0003: Phase 2.4 CLI surface and `tests.yaml` schema

- **Status:** Accepted (owner-approved 2026-12-12)
- **Date:** 2026-12-12
- **Supersedes:** none. **Related:** PRD §4.12 (CLI commands), §4.6 (evaluation order), §4.7 (`hydra check` statelessness); LTM checkpoint `chk_000016`; branch `feat/phase2.4-cli-check-test`.

## Context

PRD §4.12 requires `hydra init`, `hydra check <action.json>`, and `hydra test <tests.yaml>` for Phase 2.4, but it never defines the `tests.yaml` file format, nor the exact CLI flag surface beyond command names. Phase 2.4 had to implement the stateless CLI on the Phase 2 policy engine without inventing behavior for later phases (§0: build one phase at a time; fail closed). Two gaps therefore needed an owner decision before code:

1. The `tests.yaml` schema (strictness, case shape, expectation semantics).
2. How commands owned by later phases (store, daemon, approvals, execution) must behave when invoked now.

## Decision

1. **`tests.yaml` schema (owner-approved): `version: 1` with `cases: [{ name, action: { request_id, type, params }, expect: { decision, rule_id? } }]`.**
   - The loader is strict: unknown keys and duplicate YAML keys are hard errors, case names are unique and non-empty, `params` must be a mapping, and YAML integers are preserved (i64/u64) so `_minor` checks see exact values.
   - Each case runs the real pipeline (serialize case → §4.6 steps 1–2 parse/registry → steps 3–7 `Ruleset::evaluate`), so a parse failure expects `deny`/`invalid_action` and an unregistered type expects `deny`/`unknown_action`.
   - Rationale: deterministic tests must exercise the same code path as `hydra check`; a looser schema would let fixtures drift from the strict JSON the daemon will accept. The loader lives in `hydra-policy` (`crates/hydra-policy/src/testfile.rs`), honoring the §3.1 boundary that only that crate may use `serde_yaml` (see 0002).
2. **Later-phase commands are fail-closed stubs.** `serve`/`approve`/`reject` (Phase 4), `log` (Phase 3), `resolve` (Phase 5), `kill` (Phase 6), and `run` (Phase 7) exit 2 and name the owning phase; `hydra check --db <path>` is likewise rejected (exit 2) until the Phase 3/4 store exists, with stateless static caps (§4.7) used instead.
   - Rationale: §0 fail-closed — invoking an unbuilt command must produce no side effects and a clear phase pointer, never a silent no-op or a guessed behavior.
3. **`hydra log` exposes `--verify` (flag form), not a `verify` subcommand.** The PRD §4.12 table writes `hydra log verify`; the stub implements `hydra log [-f] [--verify]` and Phase 3 owns the final surface.
   - Rationale: keeps the flag/placeholder surface minimal until Phase 3 defines log/replay semantics; trivially reshaped then.

## Alternatives considered

- Loose `tests.yaml` parsing (ignore unknown keys, accept any mapping shape): rejected — fixtures could silently pass against a pipeline the real API would reject; §4.5/§4.6 strictness must apply to tests too.
- Implement `--db` live-cap checks in Phase 2.4 against a guessed store: rejected — the SQLite store is Phase 3 (§4.8) and transactional caps are Phase 4 (§4.7); guessing now would invent behavior and break the phase gate.
- Hide later-phase commands entirely (clap error): rejected — an explicit "not yet, lands in Phase N" exit-2 message is more navigable for users and still fail-closed.

## Consequences and follow-up

- Phase 2 exit gate is met (T01–T05 + T24 pass; explained decision in under 30 s): `hydra init` scaffolds `.hydra/` (0700) with distinct agent/admin tokens and an Ed25519 keypair (0600, secrets never printed) plus starter policies (create-new only, self-validated); `hydra check` prints the §4.5 decision JSON with exit codes 0/1/2/3; `hydra test` runs the schema above. Proven by 16 binary-level CLI integration tests (`crates/hydra-cli/tests/cli.rs`); full suite 139 passing.
- **`hydra init` with a pre-existing invalid `hydra.yaml`** keeps any other files it created and exits 2 with a clear message (fail-closed, never overwrites). Confirmed acceptable at the Phase 2.4 exit report.
- Follow-ups: Phase 3 implements the store and `hydra log` (decide final `log verify` vs `--verify` surface then); Phase 4 adds `check --db`, `serve`, `approve`/`reject`; `run_id`/`trace_id` appear in check output only with the daemon (Phase 4).
- `tokio` remains deferred to the Phase 4 daemon; `clap` is pinned `=4.6.8` in `hydra-cli` only, `rand =0.8.6` reused from the existing lockfile.
- If a future change alters the `tests.yaml` schema or the stub/exit-code policy above, supersede this record with a new `docs/decisions/NNNN-*.md`.
