# Mr Hydra — Threat Model

> This document describes what v1 does and does not protect against. Anything listed under "Out of scope" is a real boundary, not a TODO — do not rely on Hydra for it.

## 1. What Hydra protects against (in scope)

Hydra protects against a **mistaken or prompt-injected AI agent that can only reach Hydra through its HTTP API using an agent bearer token**. Concretely:

- **An agent proposing actions it should not take.** Every action is checked against Microsoft AGT (`agentmesh =4.0.0`, first capability gate) and then Hydra's own rules and spend caps, in a fixed deterministic order. An AGT allow never overrides a Hydra deny. Unknown action types, schema violations, duplicate JSON keys, oversized payloads, and non-integer `_minor` amounts are rejected **before** any rule runs — and before any side effect (fail closed).
- **An agent exceeding business limits.** Rolling, currency-scoped caps are reserved atomically inside the same SQLite transaction that records the decision, so concurrent requests cannot both pass a cap. Approvals waiting on a human hold their reservation until approved, rejected, or expired.
- **A compromised or confused approval path.** Approvals require the admin token and the exact stored `action_hash`; agent tokens get 403, a mismatched hash gets `409 action_hash_mismatch` with zero state change, and an `approved: true` param smuggled into the action has no effect at all.
- **Hostile strings reaching people or downstream tools.** Rendered reasons are stripped of control characters, HTML-escaped, and truncated to 200 chars; request values never reach `llm_reason`, and no numeric policy thresholds are exposed there. Optional fields a rule references but the action omits deny as `rule_error` rather than silently passing.
- **Tampering with the audit trail after the fact.** Every decision, intent, and result is committed to an RFC 8785 (JCS) canonicalized, SHA-256 hash-chained, Ed25519-signed SQLite log. Editing any byte of an event body, hash, signature, or payload fails `hydra log verify`; deleting the tail is caught by the signed head checkpoint. Events carry hashes only — raw params never appear in log output.
- **Double execution after a crash.** Execution follows intent -> execute -> result with attempt fencing: the stored payload hash is re-verified before execute, a timed-out attempt can never commit after a newer attempt started, and an idempotent connector replays its original key after a crash so exactly one side effect lands. When safety cannot be proven automatically, the run halts in `needs_reconciliation` for a human instead of guessing.
- **A panicking or hanging worker taking the daemon down.** Workers run under panic isolation with step deadlines and a windowed restart limit that moves a failing run to `dead_letter` after 5 failures in 60 s.
- **Workflow abuse.** Workflow files are path-confined to their own directory (absolute paths, `..` escapes, and escaping symlinks are rejected at parse time), token/attempt limits persist across restarts, crashed steps replay their checkpointed output without re-calling the LLM, and a denied action hash is never re-proposed into a retry loop.
- **Chat-based attacks (Telegram control plane).** Outbound polling only; only the allowlisted owner chat id is obeyed — strangers are ignored with zero state change, and tokens pasted into chat are ignored. Approvals from chat are hash-fenced and single-use; stale or double taps are refused with no second effect. Alerts are delivered after the decision is committed, so a chat outage delays alerts but never changes a decision.

## 2. Credential and data boundaries

| Secret | Where it lives | Who may use it | Rules |
|---|---|---|---|
| Agent token | `<data_dir>/tokens.json` (0600) | The agent, via `POST /v1/actions` | Submits actions only; cannot approve, resolve, list runs, or read events |
| Admin token | `<data_dir>/tokens.json` (0600), or `HYDRA_TOKEN` env var for the CLI | The operator CLI / Telegram daemon path | Approvals, resolve, run listing, event stream. Never give the agent this token |
| Signing key | `<data_dir>/signing_key.json` (0600) | The daemon only | Signs the audit chain. Anyone holding it can forge a valid-looking log — protect it like a root key |
| Telegram bot token | `<data_dir>/telegram.json` (0600) | The daemon only | Entered via `hydra telegram setup` in the terminal; never paste it into chat or shell history |
| Webhook secret | Environment variable named by `secret_env` in config | The `http_webhook` connector at startup | Loaded from the environment, never from YAML and never committed |
| LLM API key | Environment variable named by `api_key_env` | The OpenAI-compatible LLM adapter | Same rule: env var name in config, value only in the environment |

The data directory (store, `head.json`, keys, tokens, Telegram state) is a single trust unit: back it up and restore it as one unit, and never commit its contents to git.

## 3. Out of scope (explicit non-goals)

- **A process with direct OS read/write access** to `<data_dir>`, the signing key, tokens, or connector credentials. That process *is* the trusted computing base. Run the agent as a separate OS user or container with no read access to `<data_dir>`; give it only its agent token.
- **A compromised host or kernel.** If the machine is owned, Hydra's guarantees do not apply.
- **A stolen admin token.** Whoever holds the admin token can approve actions. Rotate `HYDRA_TOKEN` accordingly, and prefer approving over Telegram (hash-fenced, single-use) or from your own terminal.
- **Whether an LLM-extracted value is factually true.** Hydra checks *policy* — shape, rules, caps, approvals — never truth. An LLM that extracts a wrong-but-well-formed amount still gets the decision that amount earns.
- **A malicious or buggy downstream connector/webhook.** Hydra guarantees the intent/result protocol and idempotency keys; what your webhook does with a valid request is your system's responsibility. Mark `idempotent: false` only when the downstream genuinely cannot dedupe — such runs halt in `needs_reconciliation` after a crash by design.
- **Multi-tenancy, clustering, SSO/RBAC, and billing.** v1 has exactly two roles: agent and admin.
- **The embedded dashboard.** Deferred post-v1; v1's operator surface is the CLI plus Telegram. Nothing in this document should be read as claiming dashboard protections.
- **Compensating rollback of multi-step workflows.** v1 allows at most one side-effecting step per workflow; there is no undo across systems.

## 4. Deployment guidance (v1)

1. **Separate the agent from Hydra.** Different OS user or container; the agent process must have no read access to `<data_dir>` (tokens, signing key, store). Give the agent only its agent token.
2. **Keep the daemon on loopback** (the default). If you must expose it, terminate TLS in front of it and pass `--allow-insecure-listen` only inside that boundary.
3. **Back up `<data_dir>` as a unit** — store, `head.json`, and keys belong together. `hydra log verify` after any restore; a mismatch means the copy is incomplete or tampered, and Hydra correctly refuses to trust it.
4. **Treat `needs_reconciliation` as a stop sign.** Resolve it manually with `hydra resolve` (or `/resolve` in Telegram) after checking the downstream system — never auto-retry a non-idempotent action.
5. **Review alerts, don't just approve them.** Telegram alerts carry the run id and action hash on purpose: verify *what* you are approving before tapping.
6. **Never enable `--chaos` outside a test environment**, and never commit `<data_dir>` contents (tokens, keys, `telegram.json`) to git.

## 5. Known limitations and residual risks

- **AGT allow-by-default fall-through is guarded, not fixed upstream.** The pinned `agentmesh =4.0.0` allows everything when unloaded and allows unmatched actions; Hydra's registry-first check and unloaded-engine deny counter both. If the `hydra.yaml` registry or AGT profile is missing/invalid, startup aborts — that fail-closed load is load-bearing; do not bypass it.
- **`serde_yaml 0.9` is deprecated upstream** and isolated to `hydra-policy`, with fuzz coverage while it remains. Revisit when AGT moves off it.
- **Evaluation latency excludes disk fsync:** the decision path is microseconds, but the durable commit is bounded by your disk. Slow storage shows up as decision latency, not as incorrectness. See the benchmarks in [`../README.md`](../README.md).
- **Telegram alerts are best-effort.** A failed delivery is logged and retried on the next tick without ever blocking or rolling back a committed decision; a long Telegram outage means delayed alerts, never wrong executions.
- **Approval expiry is 24 h by default** (lazy sweep + daemon tick). A run nobody looks at expires and releases its reservation — intended, but do not treat a stale pending run as still approved.
