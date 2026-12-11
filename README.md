# Mr-Hydra

Mr Hydra is a single-binary Rust policy firewall and crash-safe execution runtime for AI agent actions: an agent proposes an action, Hydra validates and evaluates it (Microsoft AGT + Hydra business rules), commits a tamper-evident signed log entry, and only then executes the side effect.

> **Status:** Docs / build-contract stage. The v1 contract in `HYDRA_PRD.md` Part 1 is signed off and Phase 1 may start; **no Rust code exists yet**. See `HYDRA_PRD.md` §5 for the phased plan (Phases 1–9) and §6 for required invariant tests (T01–T24).
>
> **Threat boundary (PRD §1.3):** Hydra protects against a mistaken or prompt-injected agent that can only reach its HTTP API with an agent token. It does **not** protect against a process with direct OS read/write access to `data_dir`, signing keys, or connector credentials — run the agent as a separate OS user or container/sandbox.

## Repository contents

- `HYDRA_PRD.md`: Product and engine requirements — canonical v1 build contract (Part 1, §0–§7) plus v1.5–v4 roadmap (Part 2). §2/§4.3 are provisional until the Phase 1.4 AGT spike.
- [`AGENTS.md`](AGENTS.md): Repository operating rules for agents, including the merged Hydra build rules (PRD §0 + §7, delimited section at the end of the file).
- `.github/copilot-instructions.md`: Copilot-facing pointers to the repository operating rules.
- [`docs/agent-context.md`](docs/agent-context.md): Durable context and decision-record guidelines.
- [`docs/troubleshooting.md`](docs/troubleshooting.md): Troubleshooting checklist and known-issues log (imported from `Kiro-SKILLS`).
- [`docs/decisions/0001-agent-context-policy.md`](docs/decisions/0001-agent-context-policy.md): Accepted policy for keeping durable context in Git.
- [`docs/decisions/0002-hydra-v1-build-contract-stack.md`](docs/decisions/0002-hydra-v1-build-contract-stack.md): v1 stack decisions — pin `agentmesh = "=4.0.0"` (`serde_yaml 0.9` isolated in `hydra-policy`), external heads deferred to v1.5, SQLite (WAL) signed event store.
- `ltm/`, `.agents/`, `.kiro/`: Local Long-Term Memory tooling, stdio MCP wrapper (`hydra-ltm`), and Antigravity/Kiro hooks & rules.

## Building

No code yet — Phase 1 (Cargo workspace foundation) is the first build step; see `HYDRA_PRD.md` §5 (Phase 1) and §0/§7 for per-phase gates (`cargo test --all-features`, `cargo clippy --all-targets --all-features -- -D warnings`, `cargo fmt --check`).
