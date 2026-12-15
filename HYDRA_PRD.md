# Mr Hydra — v1 Build Contract & Full Product PRD

| Field | Value |
|---|---|
| Owner | Mazi |
| Binary | `hydra` |
| Language | Rust (edition 2021), single static binary |
| Architecture | Microsoft AGT (`agentmesh = "=4.0.0"`) + Hydra Stateful Runtime |
| Status | Canonical Build Contract — ready for Phase 1 sign-off |
| Provisional sections | §2 (AGT facts) and §4.3 (AGT policy schema) verified against pinned `agentmesh =4.0.0` source in Phase 1.4 (2026-12-12); no provisional sections remain |
| Key decisions | LTM checkpoint `chk_000005`: (1) pin `agentmesh =4.0.0`, `serde_yaml 0.9` isolated in `hydra-policy`; (2) external heads deferred to v1.5, v1 = in-process connectors + Phase 7 workflows + Phase 8 dashboard; (3) SQLite event store replaces a plain JSONL file. **Owner amendment 2026-12-14 (decision record `0005`): Phase 8 is re-scoped — Telegram operator control plane (§4.14) replaces the embedded dashboard in v1; the dashboard is deferred post-v1 (former T23)** |

---

# PART 1 — v1 Build Contract: Mr Hydra Engine

## 0. Rules for the Building Agent

- Read this entire document before writing any code.
- Build one phase at a time. Do not start the next phase until the owner approves.
- Each phase ends with: all required tests passing, `cargo clippy --all-targets --all-features -- -D warnings` clean, `cargo fmt --check` clean, an updated `README.md`, and a concise report of what was built and any uncertainties.
- If this document is silent or contradicts itself, stop and ask. Do not invent behavior.
- Never weaken, skip, or delete a test to make it pass.
- Verify every library API against the pinned source (`Cargo.lock`) before using it.
- **Fail closed:** any error on the decision, storage, or execution path means no side effect.

## 1. Product Overview

Mr Hydra is a single-binary Rust policy firewall and crash-safe execution runtime for AI agent actions. An agent proposes an action; Hydra validates it, evaluates it against Microsoft AGT (`agentmesh`) and Hydra's own business rules, commits a tamper-evident Ed25519-signed log entry, and only then executes the side effect.

**Problem:** AI agents can move money, mutate databases, and send emails. Without a deterministic gate, an agent can violate business limits, and a process crash mid-action can execute the same side effect twice.

**Primary User:** A developer building autonomous or semi-autonomous agents that perform real-world side effects.

### 1.1 Goals

| ID | Goal |
|---|---|
| G1 | Fast setup & check: `hydra init` followed by `hydra check` returns an explained decision in under 30 seconds |
| G2 | Low evaluation latency: policy evaluation p99 under 5 ms, worst case under 50 ms (excluding disk fsync commit) |
| G3 | Zero duplicate side effects: after a crash, no side effect runs twice. If safety cannot be proven automatically, execution halts visibly in `needs_reconciliation` |
| G4 | Tamper-evident auditability: every enforced decision, intent, and result is recorded in an RFC 8785 (JCS) canonicalized, SHA-256 hash-chained, Ed25519-signed SQLite log with an external head checkpoint |
| G5 | Portable single binary: compiles to one static binary for Linux (amd64, arm64) and macOS |

### 1.2 Explicitly Not in v1

- **External plugin heads (`hydra-head-<name>` binaries/processes) — deferred to v1.5.** v1 connectors run in-process only (`mock`, `http_webhook`); there is no head discovery, IPC contract, or head signing in v1 (see Part 2, v1.5 row).
- Visual dashboard rule editor and interactive workflow canvas (v2 / v3.5). The embedded read-only dashboard (former Phase 8 draft) is **deferred post-v1** by owner decision 0005 (2026-12-14); Phase 8 v1 is the Telegram operator control plane (§4.14) instead.
- Starting workflows, submitting actions, `hydra kill`, and any other mutation from Telegram chat (Phase 8 is status, alerts, and approve/reject/resolve only — §4.14).
- GOAP planner or Prolog engine (v3).
- Multi-tenancy, clustering, SSO, billing (v2.5 / v4).
- Multi-step rollback/compensation (v1 workflows allow at most one side-effecting step).
- Windows binary support.
- Fact-checking whether LLM-extracted values are factually true.

### 1.3 Threat Model

Hydra protects against a mistaken or prompt-injected agent that can only reach Hydra's HTTP API using an agent bearer token. It does **not** protect against a process with direct read/write OS access to Hydra's `data_dir`, signing keys, or connector credentials. Run the agent as a separate OS user or container/sandbox. Document this boundary explicitly in `README.md`.

## 2. Facts About Microsoft AGT (`agentmesh`)

> **Verified in Phase 1.4 (2026-12-12)** against the pinned `agentmesh = "=4.0.0"` source (crates.io checksum `d6b48805…`; 4.0.0 is the newest release). The provisional pre-spike draft of this section described an API (`AgtToolsContext`, `VerificationResult`, `signed_attestation`, `ApprovalDecision`, `AttestationContext`, `TrustLevel`, `ApprovalMode`, `kind_for_tool`) that **does not exist** in 4.0.0 (nor in 3.7.0 or `agentmesh-mcp 4.0.0`); it was replaced with the verified facts below. Spike tests: `crates/hydra-policy/tests/agt_spike.rs`.

Pin `agentmesh = "=4.0.0"` in `hydra-policy`'s `Cargo.toml` and commit `Cargo.lock`. Do not depend on `git = ...#main`. Do not use `agent-governance 3.2.2`: that release line is superseded by `agentmesh 4.0.0` (verified on crates.io: `agentmesh 4.0.0` is the current Microsoft AGT Rust crate and depends on `aes-gcm =0.10.3`, `agentmesh-mcp ^4.0.0`, `base64 =0.22.1`, `cedar-policy =4.11.0`, `ed25519-dalek =2.2.0`, `hmac =0.12.1`, `rand =0.8.6`, `regex =1.12.3`, `regorus =0.10.1`, `serde =1.0.228`, `serde_json =1.0.150`, `serde_yaml =0.9.34`, `sha2 =0.10.9`, `thiserror =2.0.18`; optional `clap =4.6.1` behind `cli` and `opentelemetry =0.32.0` behind `telemetry` features — neither is a default feature, and `hydra-policy` enables neither), so pinning the older `agent-governance 3.2.2` would freeze a superseded API. Because `agentmesh 4.0.0` pulls in `serde_yaml 0.9` (deprecated/unmaintained upstream since Mar 2024), `serde_yaml` is kept **strictly inside `hydra-policy`** (the only crate allowed to import `agentmesh` or `serde_yaml`, §3.1), with an exit plan if AGT moves off `serde_yaml`. Note: agentmesh declares `rust_version = "1.70"` but pins `ed25519-dalek =2.2.0` (requires Rust 1.81), so the workspace `rust-version` was raised 1.70 → 1.81 in Phase 1.4 (owner-approved).

**Real 4.0.0 API surface** (`agentmesh::policy` / `agentmesh::types`, re-exported at the crate root): `PolicyEngine::new()` / `with_strategy(ConflictResolutionStrategy)`; `load_from_yaml(&str) -> Result<(), PolicyError>` and `load_from_file(&str) -> Result<(), PolicyError>` (the latter canonicalizes the path and rejects `..` traversal components); `is_loaded() -> bool`; `evaluate(action: &str, context: Option<&HashMap<String, serde_yaml::Value>>) -> PolicyDecision` — infallible, no error channel, no attestation result. `PolicyDecision` is `{ Allow, Deny(String), RequiresApproval(String), RateLimited { retry_after_secs: u64 } }`; `PolicyError` is `{ InvalidYaml, Io, Validation(String), InvalidDuration { rule, window, reason } }` and is returned by the load calls only. A higher-level `AgentMeshClient` (trust scoring + hash-chain audit) exists but Hydra uses `PolicyEngine` directly. There are no trust-level/approval-mode enums and no signed-attestation types in 4.0.0.

| Verified AGT Behavior | Mandatory Hydra Requirement |
|---|---|
| Allows everything when no policy is loaded (`evaluate` returns `Allow` before any profile loads) | Refuse to start if `agt_policy` is missing, empty, or invalid; the `hydra-policy` adapter maps the unloaded engine to deny (`agt_not_loaded`) |
| With a profile loaded, any action no rule matches falls through to allow | Check Hydra's strict action registry before calling AGT (§4.6 step 1) |
| Rule `conditions` support exact match or sequence membership only, case-sensitive (keys and values); a conditioned rule never matches without context | Implement `gt`, `gte`, `lt`, `lte`, `ne`, and spend caps in Hydra |
| `rate_limit` counters live only in volatile memory, keyed by rule name | Do not rely on AGT rate-limit counters; use SQLite-backed caps. Map `RateLimited` to deny with a `retry_after_secs` reason |
| Returns `Allow` / `Deny(reason)` / `RequiresApproval(reason)` / `RateLimited`; `evaluate` never errors | Map `Deny` → deny, `RequiresApproval` → `needs_approval` (§4.6 step 3); load errors abort startup |
| Returns a single first-match decision; no matched-rules list | Collect and return `matched_rules` from Hydra's own rules |

**Architectural Consequence:** AGT acts as the first capability gate for action-type allow, deny, and requires-approval. Hydra's own rule and cap engine enforces field predicates, minor-unit amounts, and rolling spend limits. An allow from AGT never overrides a Hydra deny. State this clearly in `README.md`.

## 3. Architecture & Workspace Layout

```text
agent -> HTTP API -> registry -> validate -> AGT gate -> Hydra rules -> caps
                                                              |
                                   signed event commit <------+
                                                              |
                                     deny | needs_approval | allow -> executor -> connector
```

### 3.1 Repository Layout

```text
Mr-Hydra/
├── Cargo.toml                  # Workspace manifest
├── Cargo.lock                  # Committed lockfile
├── AGENTS.md                   # Merge of Section 0 + Section 7 (Phase 1.1; must not overwrite existing LTM/branching rules)
├── crates/
│   ├── hydra-core/             # Domain types, strict parser, JCS canonical JSON, SHA-256, Ed25519
│   ├── hydra-policy/           # Config loader, action registry, AGT adapter, Hydra rules, rule_set_hash
│   ├── hydra-store/            # SQLite WAL store, single writer, replay, atomic cap reservations
│   ├── hydra-runtime/          # Intent/result executor, connectors, spawn_guard supervisor, workflows
│   ├── hydra-server/           # Axum HTTP API, auth middleware, Telegram control plane (§4.14; daemon-side, outbound polling only)
│   └── hydra-cli/              # `hydra` CLI binary (clap; incl. `hydra telegram setup`, §4.14)
├── ui/
│   └── index.html              # Embedded single-file dashboard (include_str!) — DEFERRED post-v1 (decision 0005); not built in v1
├── examples/                   # Starter configs, policies, tests, invoice workflow
├── docs/                       # Threat model and architecture notes
└── deploy/
    └── Dockerfile              # Multi-arch static container build
```

**Boundary Rule:** Only `hydra-policy` may import `agentmesh` (and therefore `serde_yaml`). No other crate may depend on either.

### 3.2 Pinned Dependencies

`tokio`, `axum`, `clap`, `serde`, `serde_json`, `serde_yaml = "0.9"` (matches AGT 4.0.0 context types; isolated in `hydra-policy`), `rusqlite` (with `bundled` feature), `ed25519-dalek`, `sha2`, `serde_json_canonicalizer` (verified against RFC 8785 test vectors in Phase 1.3), `thiserror`, `tracing`, `futures`, `reqwest` (with `rustls`), `fs4`, `async-trait`. Keep `panic = "unwind"` in `Cargo.toml`.

## 4. Data Contracts

### 4.1 Action Request (`POST /v1/actions`)

```json
{
  "request_id": "inv-8812-pay",
  "type": "payment.create",
  "params": {
    "amount_minor": 500000,
    "currency": "INR",
    "vendor": "Acme"
  }
}
```

- `request_id` is required, 1..=128 ASCII/URL-safe characters, supplied by caller for safe client retries.
- Same `request_id` + identical `action_hash` returns the stored run/decision result. Same `request_id` + different `action_hash` returns HTTP 409 Conflict.
- `action_hash = lowercase_hex(SHA-256(JCS({"type": ..., "params": ...})))`.
- Maximum HTTP payload size: 64 KB (413 Payload Too Large above limit).
- Reject unknown top-level fields, unregistered params fields, and duplicate JSON keys. Duplicate-key rejection requires a custom streaming parser pass before `serde_json` (serde silently keeps the last duplicate): the raw body is scanned token-by-token and any repeated object key at any nesting depth is a parse failure. This check runs before any hash is computed, so a duplicated key can never hide a second meaning of `amount_minor`.
- Any field ending in `_minor` must be a non-negative integer (0..=2^53 − 1); floats and numeric strings are rejected.
- Never pass secrets in `params`.
- **Server-generated IDs:** `run_id` and `trace_id` are generated by Hydra (never accepted from the caller) using UUIDv7 (preferred; time-ordered, sortable) or ULID if UUIDv7 is unavailable in the pinned dependency set. They are returned in every decision response (§4.5). `request_id` remains caller-supplied.
- **Vendor matching:** string comparisons against `context` lists (e.g. `approved_vendors`) are ASCII-trimmed and case-sensitive: leading/trailing ASCII whitespace is stripped, comparison is then exact byte equality. `Acme` ≠ `acme` ≠ ` Acme ` is matched only after trim, so `" Acme "` matches `Acme` but `"acme"` does not. Non-ASCII whitespace is not trimmed. (Telegram messages reuse this redaction/defusing discipline for any rendered field — §4.14.)

### 4.2 Configuration (`hydra.yaml`)

```yaml
version: 1
data_dir: ./.hydra
head_path: ./.hydra/head.json
listen: 127.0.0.1:8080
agt_policy: policies/agt.yaml
rules: policies/rules.yaml

actions:
  payment.create:
    default: deny          # fallback when no Hydra rule matches
    connector: ledger
    params:
      amount_minor: { type: integer, required: true }
      currency: { type: string, required: true }
      vendor: { type: string, required: true }

connectors:
  ledger:
    kind: mock
    idempotent: true

context:
  approved_vendors: [Acme, Globex]
```

Unknown keys in `hydra.yaml` are a hard startup error.

**Complete connector schemas** (unknown keys inside a connector block are likewise a hard startup error):

| Connector `kind` | Required keys | Optional keys | Notes |
|---|---|---|---|
| `mock` | `kind`, `idempotent` (bool) | — | Appends to a local ledger file in `data_dir` |
| `http_webhook` | `kind`, `idempotent` (bool), `url` (https URL), `secret_env` (env var name holding the bearer secret) | `timeout_secs` (default 10) | HTTP POST with `Idempotency-Key` header; redirects disabled; bearer secret loaded from the named env var at startup, never from YAML |
| `llm` | `kind`, `idempotent` (bool) | `adapter` (default `mock`), `base_url`, `model`, `api_key_env`, `timeout_secs` (default 30) | LLM step adapter (§4.13). `adapter: mock` needs no URL/key. `adapter: openai_compatible` requires `base_url`, `model`, and `api_key_env` (env var name) |

### 4.3 AGT Policy (`policies/agt.yaml`)

> **Verified in Phase 1.4 (2026-12-12)** against the pinned `agentmesh =4.0.0` `PolicyProfile`/`PolicyRule` types (see §2). The schema below is the real 4.0.0 profile schema; profiles that do not match it (e.g. the superseded provisional `fail_mode`/`tools` shape) fail `load_from_yaml` with `PolicyError` and must abort startup.

```yaml
version: "1.0"
agent: hydra
policies:
  - name: action-gate
    type: capability
    allowed_actions: ["payment.create"]
    denied_actions: ["shell:*"]
```

### 4.4 Hydra Rules & Caps (`policies/rules.yaml`)

```yaml
version: 1
rules:
  - id: unknown-vendor
    applies_to: payment.create
    priority: 10
    when:
      all:
        - { field: params.vendor, op: not_in, value_from: context.approved_vendors }
    effect: deny
    message: "Vendor {params.vendor} is not approved"
    llm_message: "This vendor is not approved"

  - id: large-payment
    applies_to: payment.create
    priority: 20
    when:
      all:
        - { field: params.amount_minor, op: gt, value: 1000000 }
    effect: require_approval
    message: "Large payment needs approval"
    llm_message: "Payment requires human approval"

  - id: normal-payment
    applies_to: payment.create
    priority: 100
    when:
      all:
        - { field: params.amount_minor, op: lte, value: 1000000 }
    effect: allow
    message: "Within limit"

caps:
  - id: daily-payments
    applies_to: payment.create
    sum: params.amount_minor
    window: 24h
    limit: 5000000
    currency: INR
    message: "Daily payment limit reached"
```

- Supported operators: `eq`, `ne`, `gt`, `gte`, `lt`, `lte`, `in`, `not_in` (no arbitrary expression language).
- `when` supports `all` conjunction only (define separate rules for logical OR).
- **Evaluation order and winner selection:** lower `priority` evaluates first; ties break deterministically by `id ASC`. Rules are evaluated in that order and the **first matching rule is the winner** (`rule_id` in the response). `matched_rules` still lists every rule whose `when` matched, in evaluation order, for auditability — but the decision effect is taken from the winner only, *except* that a `deny` winner is absolute: if any evaluated rule matched with effect `deny`, the decision is `deny` regardless of priority (see §4.6). Priority therefore controls which `reason`/`llm_reason` is reported and whether `allow` vs `require_approval` wins when no deny matches; it never lets a low-priority `allow` override a `deny`.
- **`llm_reason` fallback:** `llm_message` is optional on a rule. When the winning rule omits `llm_message`, `llm_reason` falls back to the safe constant `"Blocked by policy"` for deny/require-approval decisions (or `"Allowed"` for allow). Operator-supplied `llm_message` text is sanitized per §4.6 and must never contain numeric thresholds.
- **Caps are currency-scoped:** a cap with `currency: INR` only sums reservations for actions whose `params.currency` equals that value (exact, case-sensitive after ASCII trim per §4.1). Amounts in different currencies are never summed together. A cap without a `currency` key applies only to currencies not covered by any currency-scoped cap for the same `applies_to`/`sum` pair — v1 starter configs must always set `currency`.
- **Cap windows are rolling:** `window: 24h` means the trailing 24 hours from the evaluation instant (`now − 24h < ts <= now`), computed from RFC 3339 UTC event timestamps — never calendar days, never local time. All stored timestamps (`events.ts`, `reservations.ts`) are RFC 3339 UTC strings (e.g. `2026-12-11T18:19:18Z`), so rolling sums are lexicographically and temporally comparable.

### 4.5 Decision Response

```json
{
  "decision": "allow",
  "rule_id": "normal-payment",
  "matched_rules": ["normal-payment"],
  "reason": "Within limit",
  "llm_reason": "Allowed",
  "action_hash": "<hex>",
  "rule_set_hash": "<hex>",
  "evaluation_latency_us": 420,
  "response_latency_us": 1850,
  "trace_id": "<id>",
  "run_id": "<id>",
  "dry_run": false
}
```

`decision` is one of `allow`, `deny`, or `needs_approval`. `run_id`/`trace_id` are server-generated UUIDv7 (or ULID fallback) per §4.1. Latency is split (close-out Fix 1, PR #31): `evaluation_latency_us` is the G2 policy-evaluation path and equals the signed `data.latency_us` in the `decision_recorded` event (§4.8); `response_latency_us` is end-to-end handler time and is never signed. On an idempotent replay the evaluation value is the originally recorded one; the response value is measured fresh.

### 4.6 Deterministic Evaluation Order

1. Unregistered `action.type` -> deny (`rule_id: "unknown_action"`).
2. Schema, type, duplicate-key, or size failure -> deny (`rule_id: "invalid_action"`). This includes a missing `required: true` param (e.g. missing `amount_minor` when §4.2 marks it required) and a float/string in a `_minor` field.
3. AGT capability gate -> deny or rate-limited maps immediately to deny; requires-approval is recorded.
4. Evaluate all matching Hydra rules in (`priority ASC`, `id ASC`) order. Precedence: any deny -> deny; else any require_approval (from AGT or Hydra) -> needs_approval; else any allow -> allow; else use the action's `default`. The reported `rule_id` is the first matching rule in evaluation order (§4.4 winner selection).
5. If not denied, check every applicable cap; exceeding any cap -> deny.
6. Any missing field referenced by a rule, type mismatch, timeout, or internal error -> deny (`rule_id: "rule_error"`). Note the split: a missing *required* param fails step 2 (`invalid_action`) before rules run; `rule_error` covers a missing *optional* field that a rule's `when` references, and any runtime evaluation fault.
7. Sanitization: strip control characters, HTML-escape rendered `message`, truncate to 200 characters. `llm_reason` must never include numeric thresholds or cap limits; when the winner omits `llm_message`, use the §4.4 safe fallback.

### 4.7 Spend Caps & Atomic Reservations

- Inside the single SQLite writer transaction, Hydra sums active reservations within the rolling window (§4.4) for the cap's currency scope and inserts a new reservation if within limit.
- Reservation states: `held`, `committed`, `released`. `pending_approval` and unknown execution outcomes remain `held` and continue counting against the window (§4.9 defines when they release).
- Reservations transition to `released` only on explicit human rejection, approval expiry, or confirmed execution failure (§4.9).
- **`hydra check` is stateless:** it evaluates registry + AGT gate + Hydra rules + caps *statically* (a cap is evaluated against the action's own amount only, assuming an empty window), writes no log entry, and creates no reservation. Live SQLite cap reservations are consulted **only** when `hydra check --db <path>` is passed (or the daemon path `POST /v1/actions` is used); without `--db`, `check` never reads the store and its cap verdict is advisory. This is stated in `hydra check --help`.

### 4.8 SQLite Event Log, Signing & Checkpoint

```sql
CREATE TABLE events (
  seq INTEGER PRIMARY KEY,
  body TEXT NOT NULL,
  hash TEXT NOT NULL UNIQUE,
  signature TEXT NOT NULL
);

CREATE TABLE payloads (
  hash TEXT PRIMARY KEY,
  body BLOB NOT NULL
);

CREATE TABLE runs (
  run_id TEXT PRIMARY KEY,
  request_id TEXT UNIQUE,
  state TEXT NOT NULL,
  attempt INTEGER NOT NULL
);

CREATE TABLE reservations (
  run_id TEXT,
  cap_id TEXT,
  amount INTEGER,
  currency TEXT NOT NULL DEFAULT '',
  ts TEXT,
  state TEXT,
  PRIMARY KEY (run_id, cap_id)
);
```

- `events` is the sole source of truth; `runs` and `reservations` are deterministically rebuildable from events. The `payloads` table is **not** a second source of truth: it stores the exact raw canonical action bytes keyed by `payload_hash`, written in the **same SQLite transaction** as the event that references it, so a payload can never exist without its event (or vice versa). Replay reads payloads through that same transaction boundary.
- **Canonical event body fields:** `schema_version`, `seq`, `ts`, `prev_hash`, `kind`, `run_id`, `step_id`, `action_hash`, `payload_hash`, `rule_set_hash`, `decision`, `rule_id`, `reason`, `data`.
  - `schema_version` is the integer `1` for all v1 events.
  - `seq` is a monotonically increasing integer assigned by the single writer, starting at `1`.
  - `ts` is an RFC 3339 UTC timestamp string (e.g. `2026-12-11T18:19:18Z`); all timestamps in the store use this format.
  - `prev_hash` is `null` for the genesis event (`seq = 1`); for every later event it is the previous event's `hash`.
  - `payload_hash = lowercase_hex(SHA-256(raw_canonical_bytes))`, where `raw_canonical_bytes` is the JCS canonicalization of `{"type": ..., "params": ...}` — the same bytes whose SHA-256 is `action_hash` (§4.1). `payload_hash` is therefore always equal to `action_hash` for action payloads; the column exists so non-action payloads (e.g. workflow step inputs) can be hashed the same way. It is `null` for events that carry no payload.
  - `step_id` is `null` for non-workflow runs.
  - `hash = lowercase_hex(SHA-256(JCS(body)))`; `signature = base64(Ed25519_sign(32_digest_bytes))`.
- SQLite runs in WAL mode with `synchronous = FULL`, one writer task, and an exclusive `fs4` file lock on `data_dir`. Commit to SQLite first, then update in-memory state; never return a decision before commit succeeds.
- After each commit, atomically update `head_path` with a signed `{seq, hash}` checkpoint. `hydra log verify` fails if the checkpointed event is missing or mismatched (detecting log tail truncation).
- Raw payloads reside in `payloads` (DB file permissions `0600`) for exact replay; redact sensitive fields in logs, HTTP responses, dashboard output, and Telegram messages (§4.14).
- Replay is strictly pure (zero wall-clock reads, RNG, or external I/O) — expiry and sweep outcomes are events in the log (§4.9), never recomputed from the clock during replay.

**Event kinds and `data` schemas (complete — replay must be 100% self-contained from `events` + `payloads`).** Every field listed is present in `data` for that kind unless marked optional; unlisted fields must not appear.

| `kind` | Emitted when | `data` fields |
|---|---|---|
| `action_received` | `POST /v1/actions` (or workflow `propose_action`) accepted for evaluation | `request_id`, `action_type`, `payload_hash` |
| `decision_recorded` | Evaluation completes (§4.6 order) | `decision` (`allow` \| `deny` \| `needs_approval`), `rule_id`, `matched_rules`, `reason`, `llm_reason`, `rule_set_hash`, `latency_us` |
| `reservation_held` | Cap reservation created in the writer transaction (§4.7) | `cap_id`, `amount`, `currency`, `window`, `limit` |
| `reservation_committed` | Execution succeeded; reservation locked in | `cap_id` |
| `reservation_released` | Rejection, expiry, or confirmed failure releases the hold | `cap_id`, `reason` (`rejected` \| `expired` \| `execution_failed`) |
| `approval_requested` | Decision is `needs_approval` | `expires_at` (RFC 3339 UTC), `requested_by` |
| `approval_granted` | Admin approves with matching `action_hash` (§4.9) | `action_hash`, `approver` |
| `approval_rejected` | Admin rejects (§4.9) | `approver`, `note` |
| `approval_expired` | Lazy sweep or daemon tick passes `expires_at` (§4.9) | `expired_at` |
| `intent_recorded` | Executor commits intent before calling the connector | `attempt`, `idempotency_key`, `action_hash` |
| `result_recorded` | Connector outcome committed | `attempt`, `outcome` (`succeeded` \| `failed` \| `unknown`), `detail`, `idempotency_key` |
| `run_state_changed` | Any `runs.state` transition not covered above | `from_state`, `to_state` |
| `workflow_step_recorded` | Workflow step completes/checkpoints (§4.13) | `step_id`, `step_type`, `output_hash`, `token_usage` |
| `worker_failed` | `spawn_guard` catches a panic or deadline (§4.9) | `worker`, `attempt`, `error`, `failure_count_60s` |
| `chaos_injected` | `hydra kill` accepted under `--chaos` (§4.12) | `worker`, `mode` (`panic` \| `crash`) |

> `kind` and `data` are closed sets in v1: adding a kind or field requires a `schema_version` bump. Replay that encounters an unknown `kind` must fail closed (`hydra log verify` reports it) rather than skipping the event.

### 4.9 Run States & Execution Protocol

Run states: `denied`, `pending_approval`, `approved`, `executing`, `succeeded`, `failed`, `needs_reconciliation`, `dead_letter`.

**State-transition table (complete — any transition not listed is illegal and must be rejected):**

| From | Trigger | To | Events emitted | Reservation effect |
|---|---|---|---|---|
| *(new)* | Decision `deny` | `denied` | `action_received`, `decision_recorded` | none created |
| *(new)* | Decision `needs_approval` | `pending_approval` | `action_received`, `decision_recorded`, `reservation_held`, `approval_requested` | `held` |
| *(new)* | Decision `allow` | `executing` | `action_received`, `decision_recorded`, `reservation_held`, `intent_recorded` | `held` |
| `pending_approval` | Admin approve with matching `action_hash` | `approved` | `approval_granted` | stays `held` |
| `approved` | Executor picks up run | `executing` | `intent_recorded` | stays `held` |
| `executing` | Connector success | `succeeded` | `result_recorded`, `reservation_committed` | `committed` |
| `executing` | Connector confirmed failure | `failed` | `result_recorded`, `reservation_released` | `released` (`execution_failed`) |
| `executing` | Unknown outcome / crash after intent | `needs_reconciliation` | `result_recorded` (`outcome: unknown`) or `run_state_changed` | stays `held` |
| `needs_reconciliation` | Admin resolve `succeeded` | `succeeded` | `run_state_changed`, `reservation_committed` | `committed` |
| `needs_reconciliation` | Admin resolve `failed` | `failed` | `run_state_changed`, `reservation_released` | `released` (`execution_failed`) |
| `pending_approval` | Admin reject | `denied` | `approval_rejected`, `reservation_released` | `released` (`rejected`) |
| `pending_approval` | Approval expiry swept | `failed` | `approval_expired`, `reservation_released` | `released` (`expired`) |
| `executing` | Retry budget exhausted (5 failures / 60 s, §4.9 supervision) | `dead_letter` | `worker_failed`, `run_state_changed` | `released` (`execution_failed`) |
| `needs_reconciliation` | Retry budget exhausted | `dead_letter` | `worker_failed`, `run_state_changed` | stays `held` (operator must still resolve) |

- **Direct allow goes straight to `executing`** (never through `approved`); `approved` is reachable only from `pending_approval` via admin approval. Approval is never implicit: an `allow` decision needs no human, a `needs_approval` decision always waits.
- **`attempt` starts at 1** on the first `intent_recorded` and increments by 1 on each retry. The current attempt number is stored on the run and in every intent/result/worker event; a result may commit only while its `attempt` is still the run's current attempt (attempt fencing, T17).
- **Approval expiry:** default **24 h** from `approval_requested` (`expires_in` on a workflow `wait_approval` step overrides it, §4.13). Expiry is applied by a **lazy sweep on read** (any read of a `pending_approval` run first commits `approval_expired` + release if `now > expires_at`) **and on daemon tick** (a periodic sweeper task committing the same events). Because the sweep commits events to the log, replay stays pure (§4.8): replay never re-derives expiry from the clock.
- `succeeded` resolution commits the reservation; `failed` resolution releases it. Approval (grant) does **not** change the reservation — it stays `held` until a terminal outcome.

**Execution steps:**

1. Re-verify stored payload SHA-256 equals the approved `action_hash`.
2. Commit an intent event containing `idempotency_key = SHA-256(run_id + ":" + step_id)` and current `attempt`.
3. Verify `attempt` is still current, then invoke `Connector::execute(&action, &key)`.
4. Verify `attempt` is still current, then commit the result event.

**Crash / timeout recovery:** an intent without a matching result (or a connector timeout) is treated as `Unknown`. Retry with the same `idempotency_key` only if `connector.idempotent() == true`; otherwise transition the run to `needs_reconciliation`.

**Supervision:** a panicking or hung worker is caught by `spawn_guard` (§4.9 / Phase 6). Each failure emits `worker_failed` with a rolling 60 s failure count; at **5 failures within 60 s** the run transitions to `dead_letter`. Step deadlines abandon hung workers cleanly (the underlying future is dropped; its late result, if any, fails the attempt fence and is discarded).

### 4.10 Connector Interface

```rust
#[async_trait]
pub trait Connector: Send + Sync {
    fn idempotent(&self) -> bool;
    async fn execute(&self, action: &Action, key: &str) -> Outcome;
}

pub enum Outcome {
    Success(serde_json::Value),
    Failed(String),
    Unknown(String),
}
```

v1 ships two built-in in-process connectors: `mock` (appends to a local ledger file) and `http_webhook` (HTTP POST with `Idempotency-Key` header, bearer secret loaded from env var per §4.2, redirects disabled). **No external `hydra-head-<name>` processes exist in v1** — heads are deferred to v1.5 (§1.2).

### 4.11 HTTP API

`hydra init` generates two distinct bearer tokens: an agent token and an admin token. The agent token is forbidden (403) from approval, resolution, workflow start, and raw event endpoints.

**Token storage and transport:** tokens are stored in `<data_dir>/tokens.json` (mode `0600`, directory `0700`), loaded at startup and by admin CLIs. The provisioning CLI reads the admin token from `HYDRA_TOKEN` env var if set, else from `<data_dir>/tokens.json`. Tokens are sent as `Authorization: Bearer <token>`. Because tokens are bearer credentials over plaintext HTTP, the daemon binds loopback-only by default (`127.0.0.1:8080`, §4.2 `listen`): startup prints a loud warning if `listen` is non-loopback, and refuses to start a non-loopback bind unless `--allow-insecure-listen` is explicitly passed. TLS termination is out of scope for v1 (put Hydra behind a TLS reverse proxy).

| Method & Path | Required Token | Purpose |
|---|---|---|
| `POST /v1/actions` | agent | Evaluate action, persist decision, and execute if allow |
| `GET /v1/runs/{run_id}` | agent or admin | Query current run state and metadata |
| `GET /v1/runs?state=&limit=` | admin | **Phase 8.1 seam:** list runs (redacted: `run_id`, `state`, `attempt`, short `action_hash`, timestamps) for Telegram `/runs`/`/pending`. Invalid `state` → `400`. No raw payloads/secrets ever. (Does not exist until 8.1; Telegram must not invent a parallel listing.) |
| `POST /v1/runs/{run_id}/approval` | admin | Approve or reject (`{approve: bool, action_hash: string}`) |
| `POST /v1/runs/{run_id}/resolve` | admin | Resolve `needs_reconciliation` (`{outcome: "succeeded"\|"failed", note: string}`) |
| `POST /v1/workflows` | admin | Start a workflow run |
| `GET /v1/events?after={seq}` | admin | Stream/fetch redacted audit events |
| `POST /v1/chaos/kill` | admin | Chaos: inject worker panic/crash (enabled only when `serve --chaos` is active; §4.12) |

**`GET /v1/events` contract:** `after` is a required non-negative integer cursor (400 if missing/malformed). `limit` is optional (default 100, max 1000). Without `Accept: text/event-stream`, returns `200` JSON `{"events": [...], "next_after": <seq>}` (empty array when caught up). With `Accept: text/event-stream`, returns an SSE stream of `data: <event json>\n\n` frames, replaying from `after` then following live commits until disconnect. Events are always redacted (no raw payloads, no secrets).

**Status codes:** `200` decided (including policy deny), `400` malformed request, `401` missing/invalid token, `403` forbidden token role, `404` run not found, `409` `request_id` payload conflict **or** illegal state transition (e.g. approving a run not in `pending_approval`, resolving a run not in `needs_reconciliation`), `413` payload > 64 KB, `503` store unavailable.

**Mismatch responses:** approve with a non-matching `action_hash` -> `409 {"error": "action_hash_mismatch"}` and no state change. Approve/reject/resolve on an unknown `run_id` -> `404`. Agent token on any admin endpoint -> `403`.

### 4.12 CLI Commands (`hydra`)

| Command | Behavior |
|---|---|
| `hydra init` | Generate Ed25519 keypair, agent/admin tokens, `hydra.yaml`, and starter policies (never overwrites existing files) |
| `hydra check <action.json>` | Stateless dry-run (no daemon, no log write, no cap reservation; caps evaluated statically unless `--db <path>` is passed, §4.7). Exit 0 allow, 1 deny, 2 error, 3 needs approval |
| `hydra test <tests.yaml>` | Execute deterministic policy test cases; non-zero exit on any failure |
| `hydra serve [--chaos]` | Start HTTP daemon and single-writer store; starts Telegram polling/alerting when §4.14 `telegram:` is enabled + configured. (Embedded dashboard deferred post-v1 — decision `0005`.) |
| `hydra telegram setup [--chat-id <id>] [--token-env <VAR>] [--force]` | **Phase 8.1 (§4.14):** terminal setup — prompt (no echo) or `$HYDRA_TELEGRAM_BOT_TOKEN` for the bot token, discover owner chat id via `getUpdates` `/start` (or `--chat-id`), validate `getMe`, write `<data_dir>/telegram.json` (`0600`, never printed/overwritten without `--force`), send test message. Fail-closed exit 2 on any failure, nothing written |
| `hydra telegram test` / `hydra telegram status` | **Phase 8.1:** send a test message / report configured bot + chat id + alert cursor (token never shown); exit 2 if unconfigured |
| `hydra approve <run_id> --hash <action_hash>` | Record human approval; `--hash` is **required** and must match the stored `action_hash`, else exit non-zero (`action_hash_mismatch`) with no state change |
| `hydra reject <run_id> [--note <text>]` | Record human rejection (releases the cap reservation) |
| `hydra resolve <run_id> --outcome <succeeded\|failed> --note <text>` | Manually settle a `needs_reconciliation` run; both flags required |
| `hydra run <workflow.yaml>` | Submit a workflow to the daemon |
| `hydra log [-f]` / `hydra log verify` | Tail redacted events or verify full hash chain, signatures, and `head_path` |
| `hydra kill <worker>` | Inject worker panic/crash (enabled only when `serve --chaos` is active) |

**Admin CLI token source:** `hydra approve`, `hydra reject`, `hydra resolve`, `hydra run`, and `hydra kill` read the admin token from the `HYDRA_TOKEN` env var if set, else from `<data_dir>/tokens.json` (§4.11). Missing/unreadable token file -> exit 2 with instructions, never a silent no-op.

**`hydra kill` channel:** when serving with `--chaos`, the daemon exposes the internal admin-only endpoint `POST /v1/chaos/kill` with body `{"worker": "<name>", "mode": "panic"\|"crash"}`; `hydra kill <worker>` POSTs there (default mode `panic`). Without `--chaos` the endpoint returns `404` and the CLI exits non-zero. A successful injection commits a `chaos_injected` event (§4.8) before the worker is faulted. This endpoint and the CLI flag are test/chaos tooling only — never enable `--chaos` in production.

### 4.13 Workflow File (`invoice.yaml`)

```yaml
version: 1
name: invoice-pay
limits:
  max_attempts: 3
  max_tokens: 8000
steps:
  - id: extract
    type: llm
    prompt_file: prompts/extract.txt
    input_file: samples/invoice.txt
  - id: propose
    type: propose_action
    action_type: payment.create
    from: extract
  - id: approval
    type: wait_approval
    expires_in: 24h
  - id: pay
    type: execute
    from: propose
```

Rules:

- `wait_approval` passes immediately when the decision is `allow`. On `deny`, the workflow aborts (the run ends `denied`/`failed` and no execute step runs). On expiry (step `expires_in` or the 24 h default, §4.9), the workflow aborts the same way. A repeated identical `action_hash` after a deny aborts immediately — the LLM must not be re-prompted into a retry loop.
- LLM outputs are untrusted and can never populate `context`. Supported LLM adapters: `mock` and one OpenAI-compatible HTTP endpoint configured in `hydra.yaml` (§4.2 `llm` connector schema).
- **Path confinement:** `prompt_file` and `input_file` must be relative paths resolved under the workflow file's directory. Absolute paths, `..` traversal escaping that directory, and symlinks resolving outside it are rejected at parse time. The resolved canonical path must stay within the workflow directory subtree.
- **`max_tokens` accounting:** `max_tokens` is charged per LLM step from the provider-reported usage when the adapter exposes it. When the provider does not report usage (or for the `mock` adapter), fall back to `ceil(byte_len / 4)` over the step's combined prompt + input + output bytes. Token usage is persisted in `workflow_step_recorded` events (§4.8) so limits survive restart (T22); exceeding `max_tokens` aborts the workflow before the next step.
- `max_attempts` bounds step retries and is persisted with the run; `attempt` numbering follows §4.9 (starts at 1).

### 4.14 Telegram Operator Control Plane (Phase 8; owner decision `0005`, 2026-12-14)

Phase 8 replaces the former embedded-dashboard draft (deferred post-v1) with a Telegram bot that is strictly an operator control plane. The loopback HTTP daemon (§4.11) stays loopback; **no public webhook, no inbound port, no unauthenticated control path is added.** Telegram is a front-end over the existing admin-gated APIs — the signed audit log (§4.8) is unchanged and remains the only source of truth.

**Transport (fail-closed, outbound only):** the daemon (or an optional `hydra telegram` helper) long-polls `getUpdates` against `https://api.telegram.org/bot<TOKEN>/…` and sends via `sendMessage`/`editMessageText`/`answerCallbackQuery`. No `setWebhook` in v1. Any transport error, malformed update, unknown command, or missing/invalid config → ignore/refuse, **zero state change** (fail closed, §0). Telegram outage or a bot-token failure must never block, delay, or alter the decision/execution path — alerts are best-effort notifications after commit; a failed alert is logged and retried next poll, never a side-effect gate.

**Authentication (allowlist, never chat-supplied tokens):**

- Exactly one allowlisted owner `chat_id` (integer; private chat). Messages/callbacks from any other chat, group, or user are ignored silently (no error oracle, no reply that confirms the bot's powers). Empty/missing allowlist = Telegram disabled (fail closed).
- The chat wire never carries a Hydra token. The daemon performs admin actions itself with its own stored admin token (§4.11 `<data_dir>/tokens.json`, loaded at startup) over the same approval/resolve handlers. An agent token can never act via Telegram.
- **Setup credentials live outside `hydra.yaml`:** `<data_dir>/telegram.json` (mode `0600`, dir `0700`, same discipline as §4.11) holds `{bot_token, owner_chat_id}`. It is never printed, logged, committed, or included in events/responses. `hydra.yaml` gains only an optional, non-secret `telegram:` block: `enabled: bool` (default `false`), `token_env` (env var **name** holding the bot token, default `HYDRA_TELEGRAM_BOT_TOKEN`), `poll_timeout_secs` (default `30`). If both `token_env` and `telegram.json` are available, `telegram.json` (written by `hydra telegram setup`) wins — one source of truth, no ambiguity. Unknown keys anywhere in the new block are a hard startup error (§4.2 strictness), and `telegram.enabled: true` with no resolvable token/chat id refuses Telegram startup (the HTTP daemon still starts; Telegram simply stays disabled with a loud warning — it must never silently half-enable).

**Easy terminal setup (owner requirement: connect in the terminal with bot token + chat id, <30 s, G1):**

```bash
# 1. Create the bot in Telegram (@BotFather -> /newbot -> copy the token). Done in Telegram itself; Hydra cannot create bots.
# 2. In the Hydra terminal:
hydra telegram setup                       # prompts for the bot token (no echo), waits up to 60 s for you to open the bot chat and send /start,
                                           # or accepts --chat-id <id> to skip discovery; validates via getMe, writes <data_dir>/telegram.json (0600),
                                           # sends a test message, prints only the bot username + chat id (never the token)
hydra telegram setup --chat-id 123456789   # non-interactive alt: token from HYDRA_TELEGRAM_BOT_TOKEN env or --token-env <VAR>
hydra telegram test                        # re-send the test message (loads telegram.json/env; exit 2 if unconfigured — never silently no-ops)
hydra telegram status                      # configured? bot username, chat id, last-alert seq, poll offset (token never shown)
hydra serve                                # with telegram.enabled + telegram.json present, the daemon starts polling + alerting
```

`hydra telegram setup` must never overwrite an existing `telegram.json` without `--force` (mirror `hydra init` create-new discipline, §4.12), must refuse a token that fails `getMe`, and must fail closed (exit 2, nothing written) on timeout, unreachable `api.telegram.org`, or a chat id that does not answer. The token is read from the prompt/env at setup time only — it is not stored in shell history by Hydra and never echoed back.

**Commands (owner chat only; everything else ignored):**

| Telegram command | Behavior (all reuse §4.11; state re-checked at act time) |
|---|---|
| `/start`, `/help` | Short help: status/pending/approve/reject/resolve only. Explicitly states Hydra cannot start workflows or submit actions from chat. |
| `/status` | Daemon reachable, log-head `seq`, log-verify verdict from the last verify/head checkpoint, counts of `pending_approval` / `needs_reconciliation` / `dead_letter`. |
| `/runs` | Pending first, then most-recent runs (state, `run_id`, short `action_hash`, age). Needs the §4.11 `GET /v1/runs` list seam (Phase 8.1 adds it; admin-only, redacted). |
| `/run <run_id>` | One run's state/attempt/rule via `GET /v1/runs/{run_id}` (§4.11). Unknown id -> "not found". |
| `/pending` | Inline-button list of `pending_approval` runs (Approve/Reject buttons carrying single-use `callback_data` bound to `{run_id, action_hash}`; the full hash is shown defused in the message text so the owner can verify before tapping). |
| `/approve <run_id> <action_hash>` / Approve button | Approve via the §4.11 approval path. **Hash fence:** supplied/shown `action_hash` must equal the stored decision hash, else `409 action_hash_mismatch` and **no state change** (exactly §4.11/§4.12, mirrors T12). Wrong run state -> refusal, no effect. On success the run executes per §4.9. |
| `/reject <run_id> [note]` / Reject button | Reject via §4.11 (releases the reservation, T13). |
| `/resolve <run_id> succeeded\|failed <note>` | Resolve a `needs_reconciliation` run via §4.11 `POST /v1/runs/{run_id}/resolve`. Note is **required** and non-empty (else refused, no effect). |
| anything else | Ignored (unknown command, workflow start, action submit, `kill`, config change, token paste) — generic "not supported" to the owner chat; silent ignore to non-owner chats. |
**Audit identity:** Telegram-initiated approve/reject records `approver = "telegram:<chat_id>"` in the existing §4.8 `approval_granted`/`approval_rejected` `data.approver` field. No new §4.8 event kind and no `schema_version` bump: replay already folds these kinds, and the `approver` string is an existing closed-schema field (§4.8). Resolve records its note through the existing §4.11 path (the §4.8 `run_state_changed` shape is unchanged; the chat + note are in the daemon's structured log, never in a new event field without a `schema_version` bump).

**Replay / double-tap safety:** each inline button's `callback_data` carries a single-use nonce bound to `{run_id, action_hash}`; the daemon expunges it on first use and answers the callback query exactly once. A stale tap, a second tap, a retried `getUpdates` batch, or a tap after the run left `pending_approval` -> refused with no second effect (the §4.11 state + hash re-check is authoritative; Telegram delivery is at-least-once, Hydra effects are exactly-once by §4.9). Poll offsets (`getUpdates` `offset`) and the alert cursor are persisted (in `<data_dir>`, alongside `telegram.json` discipline) so restarts resume without reprocessing or re-alerting.

**Alerts (8.3):** after commit, the daemon watches the redacted event tail and pushes to the owner chat when an event matches: `approval_requested` (-> `pending_approval`: "needs approval" with run id, `action_hash` prefix, `expires_at`), a run entering `dead_letter`, or a run entering `needs_reconciliation`. Message text is escaped for Telegram (`parse_mode` off or fully escaped — never raw HTML/Markdown interpolation of chain-controlled strings; strip control characters, truncate, never include raw payloads, params, secrets, tokens, or `llm_reason` thresholds — §4.6/§4.8 redaction). Each alert carries the §4.11 next action (`/approve ...` with the hash shown, or `/resolve ...`) so the phone flow is one tap/line. Alert delivery failure never blocks or rolls back the committed decision.

**Explicitly out of scope for Phase 8 (refused, not just unimplemented):** starting workflows (`POST /v1/workflows`), submitting actions (`POST /v1/actions`), `hydra kill`/`--chaos`, config/policy edits, token display/rotation, group chats, multiple owners, webhooks/public listeners, and the embedded dashboard. Any of these arriving over Telegram is refused/ignored with zero effect. Adding any of them later requires a new owner-approved PRD amendment + decision record.


## 5. Phased Build Plan

### Phase 1: Foundation

- **1.1** Initialize Cargo workspace, CI checks (`fmt`, `clippy -D warnings`, `test`), `AGENTS.md`, and `LICENSE` (including Microsoft AGT MIT attribution). **Merge** Section 0 + Section 7 into `AGENTS.md` **without overwriting** the existing LTM and branching rules already in that file (append a clearly delimited Hydra build-rules section; if a rule conflicts, stop and ask).
- **1.2** Implement core domain types and strict JSON/minor-unit parser in `hydra-core` (including duplicate-key rejection per §4.1).
- **1.3** Implement RFC 8785 JCS canonicalization, SHA-256 hashing, and Ed25519 signing/verification verified against official RFC 8785 test vectors.
- **1.4** AGT Spike: add `agentmesh = "=4.0.0"` (+ `serde_yaml 0.9`) to `hydra-policy` only and prove the verified §2 behaviors with integration tests (`crates/hydra-policy/tests/agt_spike.rs`): full-profile load, allow/deny/requires-approval/rate-limited mapping, case-sensitive context conditions, fail-closed-on-invalid and fail-closed-on-missing at load, and the adapter's unloaded-engine deny guard. The spike found §2/§4.3 mismatches (reported at the exit gate; owner approved proceeding on the real API): workspace `rust-version` raised 1.70 → 1.81 and §2/§4.3 rewritten to the verified facts.

**Exit Gate:** All Phase 1 tests pass. If any Section 2 / §4.3 AGT behavior or schema differs from pinned source, stop and report before proceeding. *(1.4: differences found, reported, and §2/§4.3 rewritten with owner approval — gate passed.)*

### Phase 2: Policy Engine

- **2.1** Implement `hydra.yaml` strict config loader and action schema registry (§4.2 complete connector schemas).
- **2.2** Build on the Phase 1.4 spike adapter (`hydra_policy::AgtAdapter`): load `policies/agt.yaml` at startup (load failure aborts startup, T05), construct the evaluation context from the request principal/params (§4.5), and run the AGT gate after the registry check (§4.6 steps 1–3). AGT `Allow`/`Deny`/`RequiresApproval`/`RateLimited` map to Hydra decisions per §2; the unloaded-engine case denies. There is no AGT-unavailable error path in 4.0.0 (`evaluate` is infallible) — availability failures surface at load time only.
- **2.3** Implement Hydra rules, static cap evaluation, HTML/length message sanitization, `llm_reason` fallback (§4.4), and `rule_set_hash` (computed over config + AGT policy + rules).
- **2.4** Implement `hydra init`, `hydra check` (stateless per §4.7), and `hydra test`.

**Exit Gate:** T01–T05 (+T24) pass and a new user gets an explained decision in under 30 seconds.

### Phase 3: Signed Log & Replay

- **3.1** Create SQLite schema (WAL, `synchronous = FULL`), single writer task, and `fs4` directory lock.
- **3.2** Implement SHA-256 hash chaining, Ed25519 event signatures, and atomic `head_path` checkpointing.
- **3.3** Implement pure deterministic state replay, `hydra log [-f]`, and `hydra log verify`.

**Exit Gate:** T06–T08 pass.

### Phase 4: Daemon, Caps & Approvals

- **4.1** Implement Axum HTTP API with agent and admin bearer token auth (§4.11 token storage/transport, loopback warning, `/v1/chaos/kill`).
- **4.2** Implement `request_id` idempotency/conflict (409) handling.
- **4.3** Implement transactional cap checking (rolling 24 h, currency-scoped) and held / committed / released reservations.
- **4.4** Implement approve, reject, and approval expiry transitions (§4.9 state table; lazy sweep + daemon tick).

**Exit Gate:** T09–T13 pass (no side-effect execution yet).

### Phase 5: Safe Execution

- **5.1** Implement `Connector` trait, `mock` ledger connector, and `http_webhook` connector.
- **5.2** Implement intent -> execute -> result protocol with attempt fencing tokens and `action_hash` verification.
- **5.3** Implement crash startup recovery and `hydra resolve`.
- **5.4** Add deterministic failpoints behind a test-only Cargo feature (`failpoints`) to simulate crashes mid-execution.

**Exit Gate:** T14–T17 pass via real process termination tests.

### Phase 6: Supervision

- **6.1** Implement `spawn_guard` wrapping spawned futures in `FutureExt::catch_unwind()`.
- **6.2** Implement step deadlines, jittered exponential backoff, windowed restart limits (5 restarts per 60 s), and `dead_letter` transition.
- **6.3** Implement `hydra kill <worker>` gated behind `serve --chaos` (§4.12 chaos endpoint).

**Exit Gate:** T18–T20 pass.

### Phase 7: Workflows & LLM Loop

- **7.1** Implement static YAML workflow parser and runner (`llm`, `propose_action`, `wait_approval`, `execute`) with §4.13 path confinement and token accounting.
- **7.2** Implement `mock` LLM adapter and OpenAI-compatible HTTP adapter.
- **7.3** Checkpoint LLM step outputs once for crash replay; enforce `max_attempts`, `max_tokens`, and immediate abort on repeated identical `action_hash` after a deny.

**Exit Gate:** T21–T22 pass and `examples/invoice.yaml` runs end-to-end.

### Phase 8: Telegram Operator Control Plane (owner amendment 2026-12-14, decision `0005`)

Phase 8 is re-scoped from the embedded dashboard to a Telegram bot that lets the owner run Hydra from a terminal/Telegram (spec: §4.14). Setup is terminal-first (`hydra telegram setup`, bot token + owner chat id, §4.14) and must fit the <30 s fast-setup goal (G1). Fail-closed, outbound-polling only, strictly status/alerts/approve/reject/resolve — no workflow starts or actions from chat.

- **8.1** Telegram core + easy terminal setup: Bot API client (daemon-side, outbound `getUpdates` long-poll only; `reqwest` rustls, already pinned, verified against `Cargo.lock` at implementation), allowlisted owner chat id, fail-closed parsing. `hydra telegram setup` (in the terminal, not chat) prompts for/handshakes the bot token, discovers the owner chat id (`getUpdates` `/start` or `--chat-id`), writes `<data_dir>/telegram.json` (`0600`, never printed), and sends a test message; `hydra telegram test` / `hydra telegram status` verify it. `/start`, `/help`, `/status` (daemon up + log-head/verify status), `/runs` (pending + recent runs; needs the §4.11 `GET /v1/runs` list seam — no list endpoint exists yet), `/run <run_id>` (reuse `GET /v1/runs/{run_id}`, §4.11).
- **8.2** Approvals from Telegram: `/pending` → inline buttons + `/approve`, `/reject` (owner chat only; the daemon executes the same §4.11 approval path with its stored admin token — the chat caller never supplies a token; approve requires the defused `action_hash` shown in the message and a matching stored hash, mismatch/`409` → no state change; reject optional note). `/resolve <run_id> succeeded|failed <note>` for `needs_reconciliation` runs (note required). The acting identity is recorded as `telegram:<chat_id>` in the existing §4.8 `approver` field (no new event kind, no `schema_version` bump). Callback ids are single-use/expunge on first use (stale/double tap → `409`-class refusal, no second effect), and the daemon re-checks run state + hash at act time (the button is advisory, the §4.11 gate is authoritative).
- **8.3** Proactive alerts: on committed events matching `approval_requested` (`pending_approval` → "needs approval"), `dead_letter`, and `needs_reconciliation`, push a Telegram message (defused, redacted — hashes/short fields only, never raw payloads/secrets) to the owner chat. Alert state (last-alerted `seq`) persists across restarts so a restart does not re-alert; alert delivery errors are logged, never block the decision path (fail-closed means no side effect on error — alerts never gate execution). Happy-path smoke: setup → create `needs_approval` run → alert arrives → approve in chat → run executes.

**Exit Gate:** T25–T27 pass, clippy/fmt clean, README/documents updated. Former T23 (dashboard `textContent`) and the `ui/index.html` embed are **deferred post-v1** (decision `0005`) — they do not gate v1 and must be re-approved before build; when built, render all dynamic fields via DOM `textContent` (zero `innerHTML`) and prompt for the admin token in-memory only.

### Phase 9: Hardening & Release

- **9.1** Publish criterion benchmarks proving G2 (p99 < 5 ms, max < 50 ms).
- **9.2** Fuzz action JSON and YAML config parsers.
- **9.3** Finalize `README.md`, threat model docs, quickstart guide, and terminal demo recording.
- **9.4** Build release binaries (linux/amd64, linux/arm64, macos) and `deploy/Dockerfile`.

**Exit Gate:** All required tests (T01–T22, T24–T27; ex-T23 deferred post-v1 by decision `0005`) pass in CI and a clean environment completes the quickstart.

## 6. Required Invariant Tests (T01–T27; ex-T23 deferred post-v1)

| ID | Required Invariant |
|---|---|
| T01 | Missing required `amount_minor` (§4.2 `required: true`) is denied as `invalid_action` (§4.6 step 2), even when the action default is allow |
| T02 | Unregistered `action.type` is denied (`unknown_action`) |
| T03 | Float `10000.50` is rejected at parse time; integer `1000050` succeeds |
| T04 | Hostile HTML/prompt vendor string is escaped, truncated to 200 chars, and excluded from `llm_reason` |
| T05 | Missing or malformed `agt.yaml` or `rules.yaml` aborts daemon startup |
| T06 | Crash between SQLite commit and in-memory update replays to identical state |
| T07 | Editing any byte of event body, hash, or signature fails `hydra log verify` |
| T08 | Deleting the final SQLite event row fails `hydra log verify` against `head_path` |
| T09 | Five payments of `999_900` succeed; the sixth is denied by the 5,000,000 rolling 24 h INR-scoped cap (§4.4/§4.7) |
| T10 | Two concurrent payments near the cap produce exactly one allow and one deny |
| T11 | Retrying identical `request_id` + payload creates no new reservation; changed payload returns 409 |
| T12 | Agent token receives 403 on approval endpoints; `approved: true` in params has zero effect |
| T13 | Human rejection or approval expiry transitions cap reservation to `released` |
| T14 | Crash after side effect on an `idempotent: true` connector produces exactly one ledger entry |
| T15 | Crash after side effect on an `idempotent: false` connector halts in `needs_reconciliation` |
| T16 | Mutating stored payload after approval fails `action_hash` check before execute runs |
| T17 | Timed-out attempt 1 cannot commit a result after attempt 2 has started |
| T18 | A panicking worker task is caught by `spawn_guard` without crashing the daemon |
| T19 | Exceeding 5 failures in 60 s transitions the run to `dead_letter` |
| T20 | A hung worker exceeds its deadline and is abandoned cleanly |
| T21 | Resuming a crashed workflow replays checkpointed LLM output without re-calling the LLM |
| T22 | Persisted attempt and token limits survive a daemon restart |
| T23 | **DEFERRED post-v1 (decision `0005`, 2026-12-14):** Dashboard renders hostile strings safely as plain text (`textContent`). Not a v1 gate; re-approve before building the dashboard. Original text retained for the future phase |
| T24 | A rule referencing a missing *optional* field is denied as `rule_error` (§4.6 step 6) — distinct from T01's required-field `invalid_action` |
| T25 | Telegram: non-owner chat / unknown command / malformed update / missing allowlist → ignored or refused, zero state change; owner `/approve` with mismatched `action_hash` → `409 action_hash_mismatch`, no state change (mirrors T12/§4.11) |
| T26 | Telegram: a `needs_approval` run alerts the owner chat; owner approves in chat → run executes (approval grant recorded, §4.9); alert cursor survives restart without re-alerting |
| T27 | Telegram: `hydra telegram setup` writes `<data_dir>/telegram.json` (`0600`) with token + owner chat id (token never printed/logged) and the test message arrives; a replayed/stale callback or double-tap cannot approve twice |

## 7. Prompt to Start Each Phase

> Read `HYDRA_PRD.md` completely before writing any code. Implement Phase `<N>` only, strictly following Section 0 and all invariants and tests (Txx–Tyy) required for this phase.
>
> Before finishing Phase `<N>`, verify:
>
> - Every new and existing test passes (`cargo test --all-features`).
> - `cargo clippy --all-targets --all-features -- -D warnings` passes cleanly.
> - `cargo fmt --check` passes cleanly.
> - `README.md` is updated to reflect what now works.
>
> Stop after Phase `<N>`, report what was built and any uncertainties or AGT API findings, and wait for owner approval before starting Phase `<N+1>`.

# PART 2 — Full Product Roadmap (v1.5 – v4)

| Release | Theme | Scope | Gate to Start |
|---|---|---|---|
| v1.5 | Ecosystem & Open Heads | Python/TypeScript/Go SDKs, LangGraph & MCP adapters, plugin head contract (`hydra-head-<name>`), webhook approval notifications | v1 launch + 100+ GitHub stars |
| v2 | Teams & Policy UI | Embedded read-only dashboard (former Phase 8 draft / ex-T23, deferred post-v1 by decision `0005` — build only on owner re-approval), form-based dashboard rule builder, dry-run against historical logs, rule versioning & review, Postgres backend, RBAC | 3 design partners using v1.x |
| v2.5 | Managed Cloud | Multi-tenant hosted workspaces, API keys, usage metering, billing, SIEM audit export | Design partners request hosted cloud |
| v3 | GOAP Planning | Deterministic A* GOAP planner in Rust (<10 ms, zero LLM tokens for planning), automatic replanning on policy denial | Static YAML workflows prove limiting |
| v3.5 | Live Canvas | Real-time interactive workflow canvas (pause, inspect, live-edit running state, time-travel log replay) | Demand from non-developer operators |
| v4 | Enterprise | SSO/SAML, SCIM, multi-node clustering, data residency, on-prem commercial license, SOC 2 | Enterprise pipeline |

**Licensing & Commercial Model**

- *Public Repository (FSL-1.1):* Source-visible, free for personal and internal business use; prohibits competing hosted or resold offerings; converts to permissive open source after 2 years. External contributions require a signed CLA.
- *Paid Offerings:* Managed Cloud (Team, Business, Enterprise tiers), vertical policy packs (invoices, refunds, outbound email, DB writes), and commercial OEM licenses.
