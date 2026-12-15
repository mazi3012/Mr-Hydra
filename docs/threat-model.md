# Mr Hydra — Threat Model

> Specification: `HYDRA_PRD.md` §1.3 (threat boundary), §2 (AGT facts), §4 (data contracts).
> Implementation evidence: the cited code sections and the invariant tests T01–T27 in PRD §6.
> Scope note: this document describes what v1 does and does not protect against. Anything
> listed under "Out of scope" is a real boundary, not a TODO — do not rely on Hydra for it.

## 1. What Hydra protects against (in scope)

Hydra protects against a **mistaken or prompt-injected AI agent that can only reach
Hydra through its HTTP API using an agent bearer token** (PRD §1.3). Concretely:

- **An agent proposing actions it should not take.** Every action is checked against
  Microsoft AGT (`agentmesh =4.0.0`, first capability gate) and then Hydra's own rules
  and spend caps, in the fixed deterministic order of PRD §4.6. An AGT allow never
  overrides a Hydra deny. Unknown action types, schema violations, duplicate JSON keys,
  oversized payloads, and non-integer `_minor` amounts are rejected **before** any rule
  runs — and before any side effect (fail closed, PRD §0).
- **An agent exceeding business limits.** Rolling, currency-scoped caps (§4.7) are
  reserved atomically inside the same SQLite transaction that records the decision, so
  concurrent requests cannot both pass a cap (T09/T10). `pending_approval` approvals
  hold their reservation until approved, rejected, or expired (T13).
- **A compromised or confused approval path.** Approvals require the admin token and
  the exact stored `action_hash`; agent tokens get 403, a mismatched hash gets
  `409 action_hash_mismatch` with zero state change, and an `approved: true` param
  smuggled into the action has no effect at all (T12, §4.11).
- **Hostile strings reaching people or downstream tools.** Rendered reasons are stripped
  of control characters, HTML-escaped, and truncated to 200 chars; request values never
  reach `llm_reason`, and no numeric policy thresholds are exposed there (T04, §4.6
  step 7). Optional fields a rule references but the action omits deny as `rule_error`
  rather than silently passing (T24).
- **Tampering with the audit trail after the fact.** Every decision, intent, and result
  is committed to an RFC 8785 (JCS) canonicalized, SHA-256 hash-chained, Ed25519-signed
  SQLite log (§4.8). Editing any byte of an event body, hash, signature, or payload
  fails `hydra log verify` (T07); deleting the tail is caught by the signed head
  checkpoint (T08). Events carry hashes only — raw params never appear in log output.
- **Double execution after a crash.** Execution follows intent → execute → result with
  attempt fencing (§4.9): the stored payload hash is re-verified before execute (T16),
  a timed-out attempt can never commit after a newer attempt started (T17), and an
  idempotent connector replays its original key after a crash so exactly one side
  effect lands (T14). When safety cannot be proven automatically, the run halts in
  `needs_reconciliation` for a human (T15, G3) instead of guessing.
- **A panicking or hanging worker taking the daemon down.** Workers run under
  `spawn_guard` (T18) with step deadlines (T20) and a windowed restart limit that
  moves a failing run to `dead_letter` after 5 failures in 60 s (T19).
- **Workflow abuse.** Workflow files are path-confined to their own directory
  (absolute paths, `..` escapes, and escaping symlinks are rejected at parse time,
  §4.13), token/attempt limits persist across restarts (T22), crashed steps replay
  their checkpointed output without re-calling the LLM (T21), and a denied action
  hash is never re-proposed into a retry loop.
- **Chat-based attacks (Telegram control plane, §4.14).** Only the single allowlisted
  owner chat is obeyed; everyone else — including groups and other users of the same
  bot — is silently ignored with zero state change (T25). Buttons carry single-use
  nonces, so stale or double taps cannot approve twice (T27), and alerts are
  post-commit notifications that never gate a decision (T26). No workflow can be
  started, no action submitted, and no token ever travels over chat.
- **Malformed or hostile input to the parsers themselves.** All untrusted parsers
  (action JSON, `hydra.yaml`, rules, AGT profile, `tests.yaml`, workflows) are
  fuzzed for totality — any bytes must yield `Ok`/`Err`, never a panic, hang, or
  unbounded memory — with a CI seed-replay job so a known crash input fails the
  build (Phase 9.2, see `fuzz/README.md`).

## 2. Trust boundaries and credentials

| Secret / capability | Where it lives | Who may use it | Notes |
|---|---|---|---|
| Agent token | `<data_dir>/tokens.json` (`0600`, dir `0700`) | The agent, via `POST /v1/actions` | Cannot approve, resolve, list runs, or read events (403) |
| Admin token | Same file; or `HYDRA_TOKEN` env for admin CLIs | The human operator / admin CLIs | Approvals, resolve, workflow start, event reads |
| Ed25519 signing key | `<data_dir>/signing_key.json` (`0600`) | The daemon only | Signs every log event; never printed |
| Webhook bearer secret | Environment variable named by `secret_env` in `hydra.yaml` | The daemon → downstream webhook | The secret itself is never in YAML (§4.2) |
| Telegram bot token + owner chat id | `<data_dir>/telegram.json` (`0600`) | The daemon only | Never printed, logged, or committed; YAML names only the env var (§4.14) |
| LLM provider key | Environment variable named by `api_key_env` | The daemon → provider | Same env-name discipline as webhook secrets |

Rules that follow from the table:

- **Tokens are bearer credentials over plaintext HTTP.** The daemon therefore binds
  loopback (`127.0.0.1:8080`) by default and refuses a non-loopback bind without an
  explicit `--allow-insecure-listen` (§4.11). TLS termination is out of scope for
  v1 — put Hydra behind a TLS reverse proxy if it must be reachable remotely.
- **Empty tokens never authenticate.** A token file with empty values is not a
  backdoor; it simply matches nothing.
- **`hydra kill` / `--chaos` is test tooling.** The chaos endpoint exists only under
  `serve --chaos`. Never enable it in production.

## 3. Out of scope — what Hydra does NOT protect against

- **A process with direct OS read/write access to `data_dir`, the signing key, or
  connector credentials.** That process can read tokens, forge or rewrite history
  consistently, or use the connectors directly. Hydra's signatures make tampering
  *detectable* (`hydra log verify` fails), not impossible for someone holding the key.
  **Run the agent as a separate OS user or in a container/sandbox** with no access
  to Hydra's data directory (PRD §1.3).
- **A stolen admin token or an unlocked admin terminal.** Whoever holds the admin
  token *is* the operator as far as Hydra is concerned. Protect `tokens.json` and
  `HYDRA_TOKEN` accordingly, and prefer approving over Telegram (hash-fenced,
  single-use) or from your own terminal.
- **Whether an LLM-extracted value is factually true.** Hydra checks *policy* —
  shape, rules, caps, approvals — never truth. An LLM that extracts a wrong-but-
  well-formed amount still gets the decision that amount earns (PRD §1.2).
- **A malicious or buggy downstream connector/webhook.** Hydra guarantees the
  intent/result protocol and idempotency keys; what your webhook does with a valid
  request is your system's responsibility. Mark `idempotent: false` only when the
  downstream genuinely cannot dedupe — such runs halt in `needs_reconciliation`
  after a crash by design.
- **Multi-tenancy, clustering, SSO/RBAC, and billing** (roadmap v2.5/v4, PRD Part 2).
  v1 has exactly two roles: agent and admin.
- **The deferred dashboard.** The embedded dashboard (former T23) is deferred
  post-v1 by decision `0005`; v1's operator surface is the CLI plus Telegram.
  Nothing in this document should be read as claiming dashboard protections.
- **Compensating rollback of multi-step workflows.** v1 allows at most one
  side-effecting step per workflow (§1.2); there is no undo across systems.

## 4. Deployment guidance (v1)

1. **Separate the agent from Hydra.** Different OS user or container; the agent
   process must have no read access to `<data_dir>` (tokens, signing key, store).
   Give the agent only its agent token.
2. **Keep the daemon on loopback** (the default). If you must expose it, terminate
   TLS in front of it and pass `--allow-insecure-listen` only inside that boundary.
3. **Back up `data_dir` as a unit** — store, `head.json`, and keys belong together.
   `hydra log verify` after any restore; a mismatch means the copy is incomplete
   or tampered, and Hydra correctly refuses to trust it.
4. **Treat `needs_reconciliation` as a stop sign.** Resolve it manually with
   `hydra resolve` (or `/resolve` in Telegram) after checking the downstream
   system — never auto-retry a non-idempotent action.
5. **Review alerts, don't just approve them.** Telegram alerts carry the run id and
   action hash on purpose: verify *what* you are approving before tapping.
6. **Never enable `--chaos` outside a test environment**, and never commit
   `<data_dir>` contents (tokens, keys, `telegram.json`) to git.

## 5. Known limitations and residual risks

- **AGT allow-by-default fall-through is guarded, not fixed upstream.** The pinned
  `agentmesh =4.0.0` allows everything when unloaded and allows unmatched actions;
  Hydra's registry-first check and unloaded-engine deny counter both (PRD §2, T02/T05).
  If the `hydra.yaml` registry or AGT profile is missing/invalid, startup aborts —
  that fail-closed load is load-bearing; do not bypass it.
- **`serde_yaml 0.9` is deprecated upstream** and isolated to `hydra-policy` by the
  §3.1 boundary rule, with fuzz coverage (Phase 9.2) while it remains. Revisit when
  AGT moves off it (decision `0002`).
- **Evaluation latency excludes disk fsync** (G2, Phase 9.1 benchmarks): the
  decision path is microseconds, but the durable commit is bounded by your disk.
  Slow storage shows up as decision latency, not as incorrectness.
- **Telegram alerts are best-effort.** A failed delivery is logged and retried on
  the next tick without ever blocking or rolling back a committed decision (§4.14);
  a long Telegram outage means delayed alerts, never wrong executions.
- **Approval expiry is 24 h by default** (lazy sweep + daemon tick, §4.9). A run
  nobody looks at expires and releases its reservation — intended, but do not
  treat a stale pending run as still approved.
