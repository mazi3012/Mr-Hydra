# 0002: Hydra v1 build-contract stack — agentmesh pin, deferred heads, SQLite event store

- **Status:** Accepted
- **Date:** 2026-12-11
- **Supersedes:** none. **Related:** LTM checkpoint `chk_000005`; `HYDRA_PRD.md` (Part 1, §0–§7); PRs #8 (PRD rewrite) and #9 (LTM setup).

## Context

`HYDRA_PRD.md` Part 1 is the v1 build contract for the single-binary Rust `hydra` engine. Three architecture choices had to be fixed before Phase 1 so the contract, tests (T01–T24), and phased plan rest on one consistent stack. Microsoft AGT is consumed via the Rust crate `agentmesh`; the PRD previously referenced the older `agent-governance 3.2.2` line.

## Decision

1. **Pin `agentmesh = "=4.0.0"`** (superseding `agent-governance 3.2.2`), keeping `serde_yaml 0.9` isolated strictly inside `hydra-policy`.
   - Rationale: `agentmesh 4.0.0` is the current Microsoft AGT line (verified on crates.io; depends on `serde_yaml 0.9.34`, `cedar-policy 4.11.0`, `regorus`); `agent-governance 3.2.2` is superseded, so pinning it would freeze an old API. `agentmesh 4.0.0` pulls `serde_yaml 0.9` (deprecated/unmaintained since Mar 2024) — therefore only `hydra-policy` may import `agentmesh`/`serde_yaml`, with an exit plan if AGT moves off `serde_yaml`. PRD §2 and §4.3 stay **provisional** until the Phase 1.4 spike verifies them against pinned source.
2. **Defer external plugin heads (`hydra-head-<name>`) to v1.5.** v1 uses in-process connectors (`mock`, `http_webhook`) and includes the Phase 7 workflow/LLM runner and Phase 8 embedded (read-only) dashboard.
   - Rationale: keeps v1 a single deterministic static binary with no head IPC/trust surface before the core safety gate is proven. Heads are an ecosystem expansion gated on v1 launch (see PRD Part 2, v1.5 row).
3. **Use SQLite as the single-writer event store** (WAL + `synchronous=FULL` + signed `head_path` checkpoint) instead of a plain JSONL file.
   - Rationale: provides atomic payload+event commits, transactional cap reservations, and pure replay of runs/reservations from the signed event log (sole source of truth), while the signed `head_path` checkpoint detects tail truncation. A plain JSONL file cannot provide the multi-table atomicity the caps/idempotency protocol needs.

## Alternatives considered

- Stay on `agent-governance 3.2.2`: rejected — superseded API; would freeze an old AGT surface.
- Ship external heads in v1: rejected — expands the trust/IPC surface before the core gate (decision → signed log → execute) is proven.
- Plain JSONL event file: rejected — no multi-table atomicity for payload+event+reservation transactions; weaker replay/truncation guarantees.

## Consequences and follow-up

- PRD §2 (AGT facts) and §4.3 (AGT policy schema) remain provisional until the **Phase 1.4 spike** verifies every row against pinned `agentmesh =4.0.0` source / `Cargo.lock`; any mismatch stops Phase 1 at its exit gate.
- Only `hydra-policy` may depend on `agentmesh`/`serde_yaml 0.9`; other crates must not import them.
- v1 scope is fixed: in-process connectors only — no head discovery, IPC contract, or head signing until v1.5.
- If a future change reverses any item above, supersede this record with a new `docs/decisions/NNNN-*.md` and update `HYDRA_PRD.md` + LTM per `docs/agent-context.md`.
