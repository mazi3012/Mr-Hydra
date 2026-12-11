# Hydra — v1 Engine PRD and Full Product PRD

Working name: Mr Hydra OS · Owner: Mazi · Status: Draft 1

# PART 0 — Revised v1: Hydra umbrella CLI on Microsoft AGT

This part wins wherever it conflicts with Part 1 or Part 2. Part 1 stays as the original engine design and as a source of requirements.

## 0.1 Decision

Hydra v1 is one Python CLI, the umbrella, with an open head contract and one working head: the action gate built on Microsoft’s MIT-licensed Agent Governance Toolkit (AGT). Sandbox and package heads, including Pumpkin-Shell and SlopSeal, are left out of v1 on purpose. Their slots exist in the config and the CLI, so any head can be connected later without changing the core. Hydra writes no rule engine of its own.

**One-liner:** one command line that gates risky agent actions with a policy engine, signs a log of every decision, and accepts new guard modules (heads) over an open contract.

## 0.2 Why this scope

- A policy engine is already built, free, and maintained by Microsoft. Hydra wraps it and does not compete with it.
- What Hydra adds in v1 is the open head contract, one policy file, and one signed log.
- Which heads to connect (sandbox, packages, others) is decided after v1 exists and after talking to users.
- Honest risk: an action gate alone is thin next to AGT. v1 is a foundation, not a launch. Go public once a second head is connected or users ask for it.

## 0.3 What happens to the Part 1 requirements

| Part 1 requirement | Fate in v1 | How |
| --- | --- | --- |
| Rule engine, CEL rules (FR-1 to FR-9) | Replaced | AGT policy engine (YAML, Rego, Cedar) behind one `evaluate(action, context)` function. FR-9 stays: nothing else imports AGT directly. |
| Rule hardening (FR-25 to FR-32) | Verify, then fill gaps | Spike tests each one against AGT. Hydra adds only what AGT lacks (payload limit, integer money, template escaping, aggregate counters). |
| Blackboard and in-memory state (FR-10 to FR-12, FR-33 to FR-39) | Replaced | One hash-chained, signed JSONL log shared by all heads. Redact before append (FR-39) and keep the hash chain. |
| Workers, supervisor, idempotency (FR-13 to FR-17, FR-40 to FR-46, FR-49) | Deferred to v1.1 | Hydra gates actions from outside agents and does not run workflows in v1. |
| Action-hash binding (FR-47) | Kept | The decision record stores the action hash. |
| Trusted context (FR-48) | Kept | `context` comes only from `hydra.yaml` and CLI flags, never from agent output. |
| Coarse deny reasons to the LLM (FR-50) | Kept | Agent-facing reasons omit thresholds; humans see the full reason in the log. |
| Workflow runner and LLM adapter (FR-18 to FR-21) | Dropped | Not part of an umbrella firewall. |
| Dashboard (FR-22 to FR-24) | Deferred | `hydra log` prints a unified timeline; a read-only page comes later. |
| Failure-mode test matrix (6.9) | Kept | Rows 1 to 6 run in the spike; the log rows run for the shared log. |

## 0.4 Architecture

```
hydra CLI (Python)
   |
   +-- hydra.yaml (one policy file, one block per head)
   |
   +-- Core: head discovery, protocol, log writer, doctor
   |
   +-- Head: actions  --&gt; AGT policy engine (pinned version)   [built in v1]
   +-- Head slots     --&gt; hydra-head-&lt;name&gt; executables        [later]
   |
   +-- Shared log: hash-chained, signed JSONL
```

Rules for the design:

- Each head is a separate executable with its own tests. The core speaks the protocol and never imports a head.
- A head that is not installed answers “not connected” and the CLI still works.
- Pin the exact AGT version. It is a public preview and its APIs change.
- Heads emit events. Only the core writes, chains, and signs the log, so a head cannot forge history.
- The core is authoritative for trusted context and aggregate reservations. It passes both to a head for evaluation and serializes reservation plus decision logging; a head never owns shared counters or writes the log.
- The core returns an allow decision only after its signed log append succeeds.

## 0.5 `hydra.yaml`

```yaml
version: 1
log:
  path: ~/.local/share/hydra/log.jsonl
signing:
  # Generated once by `hydra init`; keep outside the repository and log.
  key_dir: ~/.config/hydra/keys
heads:
  actions:
    engine: agt
    policy_dir: policies/
    default: deny
  # Later heads add their own block, for example:
  # sandbox:  { ... }
  # packages: { ... }
```

## 0.6 Commands

| Command | Purpose |
| --- | --- |
| `hydra init` | Create `hydra.yaml` and three starter policies |
| `hydra doctor` | List heads: installed, version, contract version, ready |
| `hydra check &lt;action.json&gt;` | Evaluate one action; exit 0 allow, 1 deny, 2 error |
| `hydra test &lt;tests.yaml&gt;` | Run policy test cases |
| `hydra heads` | List discovered heads and their manifests |
| `hydra head test &lt;name&gt;` | Run a head through the conformance test |
| `hydra log [-f]` | Timeline of all events |
| `hydra log verify` | Check the hash chain and signatures |

## 0.7 Shared contracts

A `spec/` folder holds the only things all heads depend on.

**Event record**

| Field | Meaning |
| --- | --- |
| `schema_version` | Version of this record format |
| `seq`, `ts` | Order and timestamp |
| `prev_hash`, `hash`, `signature` | Tamper evidence, added by the core |
| `layer` | Free string naming the head’s layer, such as `action`, `package`, or `sandbox` |
| `subject` | What was judged (action type, package, host) |
| `action_hash` | Hash of the exact action judged |
| `decision` | `allow`, `deny`, or `quarantine` |
| `rule_id`, `reason` | Why, in full for humans |

**Head interface:** defined in 0.13. Unknown fields in events are kept, never rejected.

The core serializes the base event (all fields except `hash` and `signature`, including `prev_hash`) with RFC 8785 JSON Canonicalization Scheme (JCS), then computes `hash = SHA-256(canonical_base_event)`. The Ed25519 signature signs the 32 digest bytes. The JSONL record is the JCS serialization of the complete event followed by one newline. The first sequence is 1 with `prev_hash: null`; subsequent events refer to the prior event's lowercase SHA-256 hash. Verification checks sequence, previous hash, digest, signature, and trusted key ID. Unknown event fields are included in JCS and therefore covered by the hash.

The core signs events with Ed25519. A signature contains the algorithm, a lowercase SHA-256 fingerprint of the raw public key as `key_id`, and the base64-encoded signature value. `hydra init` creates one per-install keypair in the per-user configuration directory; on POSIX, the directory is mode `0700` and the private key is mode `0600`. The private key is never stored in the repository or event log. The public-key fingerprint is shown at initialization and can be exported as a trust anchor. Signing commands fail visibly if the private key is missing or invalid; they never silently generate a replacement. Verification can use the public key independently of the private key. This protects against edits to the log when the public key is trusted separately, not against an attacker controlling the same user account. Key rotation and stronger key stores are later work.

## 0.8 Spike (half a day, before anything else)

1. Install a pinned AGT release and write three policies: payment limit, unknown vendor, dangerous shell command.
2. Run these cases: missing field, unknown action type, int vs float amount, hostile vendor name, five split payments, two concurrent payments near a cap.
3. Measure decision latency and read the shape of AGT’s audit output.
4. Confirm the license text and pin the version.

**Go:** most cases pass. Each failure becomes a Hydra add-on and part of the value.

**No-go:** most cases fail. Fall back to a small YAML and CEL check behind the same `evaluate()` function.

## 0.9 Build plan (about 8 days)

| Days | Deliverable |
| --- | --- |
| 0 | Spike and go/no-go |
| 1 | Repo, `hydra.yaml`, CLI skeleton, `doctor`, shared schemas |
| 2 | Head contract: manifest, JSON-lines process protocol, discovery, `hydra heads`, example head and conformance test |
| 3 | Hash-chained signed log, `log`, `log verify` |
| 4–5 | Standalone actions head on AGT, starter policies, core-mediated atomic reservations, `check`, `test` |
| 6 | Conformance test and a 20-line example head |
| 7 | End-to-end demo, CI smoke test, README |

## 0.10 Demo and acceptance

1. `hydra init` creates the config and starter policies.
2. `hydra check` denies a payment over the limit and prints the reason; exit code 1.
3. `hydra check` allows a payment under the limit.
4. The example head is placed on PATH; `hydra heads` lists it and `hydra head test` passes.
5. `hydra log` shows all events in order, and `hydra log verify` passes.
6. Editing one log line makes `verify` fail.

## 0.11 Risks

| Risk | Mitigation |
| --- | --- |
| AGT is a public preview and its APIs change | Pin the version; one `evaluate()` wrapper; swap path to CEL |
| Hydra looks like a thin wrapper over AGT | Treat v1 as a foundation; launch only when a second head is connected or users ask |
| Head contract is wrong for real heads | Wrap two real tools as heads before freezing contract 1 |
| Python packaging friction | `pipx install hydra`; measure cold start |
| Scope creep back into a platform | Deferred and dropped items stay out until real users ask |

## 0.12 After v1

1. Decide and connect the first extra heads. Candidates: a sandbox, a package guard, a secrets scanner, an MCP server allowlist, a git push gate.
2. Crash-safe execution (intent/result protocol, idempotency keys) for the actions head.
3. A read-only dashboard over the shared log.
4. Ten developer interviews before any pricing work.

## 0.13 Head contract

A head is any executable that speaks this contract. The core never imports a head, so any language works.

- **Discovery:** executables named `hydra-head-&lt;name&gt;` on PATH, or explicitly configured under `heads:` in `hydra.yaml`. The core invokes the executable directly, never through a shell.
- **Manifest:** `hydra-head-&lt;name&gt; manifest` prints one JSON manifest to stdout with `name`, `version`, `contract: 1`, `layer`, `event_types`, and `config_keys`. A contract mismatch makes the head unavailable with a clear diagnostic.
- **Process protocol:** the core starts the executable with no arguments and exchanges one JSON object per line over stdin/stdout. Each request has a unique string `id`; the head returns exactly one response with that same `id`. Stdout is protocol-only; diagnostics go to stderr. Requests are `start` (the head's config block), `status`, `check` (`action`, core-supplied trusted `context`, and `action_hash`), and `stop`. Responses are `status_result`, `decision` (including head-produced events), `stopped`, or `error`.
- **Events:** a head emits unsigned event fields; the core supplies schema version, sequence, timestamp, previous hash, hash, and Ed25519 signature. A head cannot append or sign its own log entries.
- **Config:** a head reads only its own block under `heads:`.
- **Versioning:** the manifest declares `contract: 1`. The core refuses a mismatch with a clear message.
- **Failure:** missing executables, crashes, timeouts, malformed JSON, invalid responses, and contract mismatches are reported as unavailable. Per-head failure behavior is configured in `hydra.yaml`; gating heads default to deny.
- **Limits:** the core bounds message size and response time. It validates every response before using it. Unknown event fields are retained for forward compatibility.
- **Conformance:** `hydra head test &lt;name&gt;` runs start, check, status, a malformed input, and a crash. A head must pass before it is listed.

Example exchange (the core additionally sends trusted context and the approved action hash):

```json
{"type":"check","id":"7","action":{"type":"payment.create","amount":50000},"context":{},"action_hash":"<core-computed digest>"}
{"type":"decision","id":"7","decision":"deny","rule_id":"pay-limit","reason":"Over the 10,000 limit","events":[{"layer":"action","subject":"payment.create","decision":"deny","rule_id":"pay-limit","reason":"Over the 10,000 limit"}]}
```

---

# PART 1 — Original v1 design: Hydra Engine (reference)

## 1. One-liner

A policy firewall for AI agent actions. It blocks bad actions, explains why, and keeps a log. One Go binary, CLI-first.

## 2. Problem

Developers are giving AI agents access to money, databases, and email. Today nothing sits between the LLM’s proposed action and the real side effect. LLM chains also crash silently on timeouts and bad JSON. Existing tools (n8n, LangChain, LangGraph) orchestrate steps but don’t enforce business policy before execution.

## 3. Goals and non-goals

**Goals**

- G1: Any dev can run `hydra check` and see allow or deny plus a human-readable reason in under 30 seconds.
- G2: Rule checks complete in under 50 ms (target p99 under 5 ms for typical rule sets).
- G3: A crashed worker restarts automatically and the run continues without losing session state.
- G4: Every proposal, decision, and reason is stored in an append-only audit log.
- G5: The architecture is clean enough that the dev community can read it, test it, and tear it apart.

**Non-goals for v1**

- No visual workflow builder, no editable canvas.
- No GOAP planner, no Rust, no Prolog.
- No clustering, no multi-tenancy, no billing, no SSO.
- No claim of “hallucination-proof.” v1 enforces policy; it does not verify that extracted data is correct.
- No dashboard rule editor.

## 4. Target users

- **Primary:** developers building agents that touch payments, databases, or outbound email.
- **Secondary:** indie devs and researchers who want to experiment with agent safety.
- **Not yet:** finance and ops people writing rules (v2).

## 5. Core concepts

- **Action:** a structured proposal from an agent, for example `{type: "payment.create", amount: 50000, vendor: "X"}`.
- **Context:** facts the rules may need (approvals, allowlists, time, user role).
- **Rule:** a named condition with an effect and a message.
- **Decision:** `allow` or `deny`, with the matching rule id and reason.
- **Blackboard:** in-memory shared state of facts and events, backed by an append-only SQLite event log.
- **Worker:** a supervised goroutine that executes one workflow step.
- **Supervisor:** restarts crashed workers with backoff.

## 6. Functional requirements

### 6.1 Rule engine (the core)

- FR-1: Load rules from YAML files in a rules directory.
- FR-2: Rule conditions are CEL expressions (`cel-go`) over `action` and `context`.
- FR-3: Each rule has `id`, `applies_to` (action type or glob), `when`, `effect` (`deny` in v1; `allow` and `require_approval` reserved), and `message`.
- FR-4: Messages support templating from action fields, for example `Vendor {{action.vendor}} is not approved`.
- FR-5: Default policy is configurable: `default: allow` (blocklist style) or `default: deny` (allowlist style).
- FR-6: Every decision returns `{decision, rule_id, reason, latency_us, trace_id}`.
- FR-7: All matching deny rules are reported, not just the first. The primary reason is the first by priority.
- FR-8: Rules are validated at load time. Invalid CEL or unknown fields fail loudly with file and line.
- FR-9: The engine sits behind one interface: `Evaluate(action, context) -&gt; Decision`. No other package imports CEL directly.

### 6.2 Blackboard and event log

- FR-10: Facts are typed key-value entries with a timestamp and source.
- FR-11: Every write appends an event to a SQLite log. State can be rebuilt by replaying the log.
- FR-12: Subscribers (the web page, `hydra logs`) receive events in real time.

### 6.3 Workers and supervision

- FR-13: Each workflow step runs in its own goroutine with `recover()` at the boundary.
- FR-14: The supervisor restarts a failed worker with jittered exponential backoff under a windowed restart limit (FR-43).
- FR-15: Every side effect follows the intent/result protocol in FR-44, so a restart resumes rather than repeats.
- FR-16: A crash in one worker must not affect other workers or drop the run.
- FR-17: Side-effecting steps carry an idempotency key derived from run and step ids (FR-45), so a retry cannot double-execute.

### 6.4 Workflow runner

- FR-18: Workflows are static, typed step lists in YAML. Step types: `llm`, `propose_action`, `execute` (mock or HTTP), `wait_approval` (stub).
- FR-19: An `llm` step uses a provider adapter (one real provider plus a built-in mock for offline runs).
- FR-20: `propose_action` always passes through the rule engine. There is no code path from agent output to side effect that skips it.
- FR-21: On deny, the reason is posted to the blackboard and made available to the next `llm` step so the agent can retry with a fix. Retries are hard-capped and the counter is persisted (FR-49).

### 6.5 CLI

One binary `hydra`, built with cobra.

| Command | Purpose |
| --- | --- |
| `hydra serve` | Start the daemon, API, and live page (default `localhost:8080`) |
| `hydra run &lt;workflow.yaml&gt;` | Run a workflow |
| `hydra check &lt;action.json&gt;` | Evaluate one action against the rules; print decision and reason; exit code 0 allow, 1 deny, 2 error |
| `hydra test &lt;tests.yaml&gt;` | Run rule test cases (action, context, expected decision) |
| `hydra kill &lt;worker&gt;` | Crash a worker on purpose (demo and chaos testing) |
| `hydra logs [-f]` | Tail blackboard events |
| `hydra init` | Scaffold starter rules and an example workflow |

`hydra check` and `hydra test` work standalone with no daemon, so the guardrail can be tried and used in CI by itself.

### 6.6 Dashboard (read-only)

- FR-22: A single embedded HTML page (`go:embed`), no framework, WebSocket-fed.
- FR-23: Shows live events, current facts, workers and their restart counts, and the decision feed with reasons.
- FR-24: Shows loaded rules (read-only).

### 6.7 Hardening requirements (binding for v1)

These close the gaps found in the architecture review. Where they conflict with an earlier requirement, these win.

**Rule engine**

- FR-25: Fail closed. A rule that errors (missing field, type mismatch, cost or timeout exceeded) counts as a deny and is reported as a rule error. This holds under both default policies.
- FR-26: An action type missing from the action registry is denied, whatever the default policy. Every side-effecting type must be registered.
- FR-27: Compile each rule once at load. Swap rule sets atomically; every decision records the rule-set hash.
- FR-28: Enforce a CEL cost limit (cost tracking on), a per-evaluation deadline, and a maximum action payload size.
- FR-29: Money is stored as integer minor units (paise, cents). Fields declared as money reject floats. Other numeric fields use cross-type comparison.
- FR-30: Message templates are escaped and truncated to 200 characters. The dashboard renders reasons as text, never HTML. Strings that came from the LLM are marked untrusted when fed back to a model.
- FR-31: Rules evaluate in a stable order (priority, then id). All matches are reported.
- FR-32: Rules can read aggregate counters from context, such as payments\_today\_total. A counter is read and reserved atomically at decision time, so two concurrent payments cannot both pass a daily cap. The starter pack includes a window-total rule that catches payment splitting.

**Blackboard and event log**

- FR-33: One writer goroutine owns the log. Order is: append to SQLite and get the sequence number, then apply to memory. Memory never runs ahead of the log.
- FR-34: SQLite runs in WAL mode with a busy timeout, through a pure-Go driver (`modernc.org/sqlite`) so the binary stays static and cross-compiles. Intent, decision, and result events use full sync; the cost is benchmarked, and durability is relaxed only for non-critical events.
- FR-35: Events carry a schema version and their own timestamp. Apply is deterministic: no clock, randomness, or I/O. A snapshot is taken every N events (default 10,000).
- FR-36: A write that touches several facts is one atomic batch event.
- FR-37: Subscribers get bounded channels. A slow WebSocket client is dropped and never blocks the writer.
- FR-38: Only the daemon opens the database, enforced by a file lock. `hydra check` and `hydra test` need no database; other commands go through the daemon.
- FR-39: Secrets and PII are redacted before append. Each event stores the hash of the previous event for tamper evidence.

**Supervisor and idempotency**

- FR-40: Every goroutine starts through one `safego` helper that recovers panics. A lint rule bans raw `go` statements.
- FR-41: The documented isolation guarantee is panic isolation. Fatal runtime errors (concurrent map writes, out of memory, stack overflow) kill the process; on restart the daemon resumes runs from the log. Risky tools can run as subprocesses.
- FR-42: Every step has a context deadline. A hung worker is abandoned, not killed, so each attempt carries a fencing token (the attempt number). An effect checks its token is still current before it executes and again when it records the result.
- FR-43: The restart limit is a window: at most N restarts in T seconds, with jittered exponential backoff, reset after healthy runtime. When it is exhausted, the run fails visibly and the step moves to a dead-letter list.
- FR-44: Every side effect follows the intent/result protocol: (1) append intent with the action hash and idempotency key, (2) call the target with the key, (3) append the result. On resume, an intent with no result means the outcome is unknown. If the target supports idempotency keys, retry with the same key. If not, mark the step needs\_reconciliation and stop for a human. Never retry blindly.
- FR-45: The idempotency key is a hash of run id and step id. It is never derived from LLM output or the attempt number.
- FR-46: LLM step output is checkpointed once and replayed on resume. A completed LLM step is never called again.
- FR-47: The execute step refuses any action whose hash differs from the hash the decision approved. Nothing between check and execute may alter the action.
- FR-48: `context.*` comes only from trusted sources: config, approvals recorded by humans, and system counters. Facts posted by agents are provenance-tagged and unreachable from `context`, so an agent cannot approve its own action.
- FR-49: Retry loops are capped by attempts and token budget per run. The counter is persisted in the log, so a crash does not reset it. A repeated identical action hash aborts the run.
- FR-50: Deny reasons sent to the LLM are coarse (for example, "blocked by policy: payment limit") and omit exact thresholds. Humans see the full reason in the dashboard and log. A rule can set `llm_message` to override the default.

### 6.8 Documented limits of v1

- No compensation or rollback. A deny after earlier side effects does not undo them. The loader rejects workflows with more than one side-effecting step.
- Panic isolation only, not OTP-grade process isolation.
- Policy enforcement only. The engine does not check that values the LLM extracted are correct.
- Aggregate counters and rate rules work on a single node only.
- `needs_reconciliation` requires a human to resolve it with `hydra resolve &lt;run&gt;`.

### 6.9 Failure-mode test matrix

Every row is a required automated test and runs in CI.

| Failure mode | Test |
| --- | --- |
| Rule errors on a missing field | Action without `amount`; expect deny with a rule error, under both defaults |
| Unknown action type | Unregistered type is denied |
| Int and float mismatch | `10000` and `10000.0` give the same decision |
| Template injection | Vendor name with HTML and prompt text; reason is escaped and truncated |
| Payment splitting | Five payments of 9,999; the window rule blocks the sixth |
| Concurrent cap | Two parallel payments near the cap; only one passes |
| Crash between log append and memory apply | Restart; in-memory state equals the log |
| Crash after side effect, before result | No duplicate; needs\_reconciliation when the target lacks key support |
| Panic in a child goroutine | Process survives; lint fails a raw `go` |
| Hung worker | Deadline fires; the stale attempt cannot execute |
| Restart storm | N+1 failures in the window; the run fails visibly |
| LLM output differs on resume | Same key, no new LLM call |
| Action tampering after check | Execute refuses the changed hash |
| Agent self-approval | Agent posts approved=true; `context` is unchanged |
| Retry loop | Repeated action aborts at the cap; the counter survives a crash |
| Slow WebSocket client | Writer latency stays flat |
| Replay determinism | Two replays produce an identical state hash |

### 6.10 Build order

1. Log-then-apply writer with hash chain, snapshots, and a replay test.
2. Intent/result protocol with fencing tokens and the crash-after-effect test.
3. Supervisor with windowed limits, `safego`, and deadlines.
4. Rule engine with fail-closed behavior and the rule test matrix.
5. Workflow runner, mock LLM, and retry caps.
6. Dashboard and the demo.

Effort rises from about 10 days to about 14 days; Section 12 reflects this.

## 7. Rule file example

```yaml
version: 1
default: allow
rules:
  - id: pay-over-10k
    applies_to: payment.create
    when: "action.amount &gt; 10000 &amp;&amp; !context.approved"
    effect: deny
    message: "Payments over $10,000 need approval."

  - id: unknown-vendor
    applies_to: payment.create
    when: "!(action.vendor in context.approved_vendors)"
    effect: deny
    message: "Vendor {{action.vendor}} is not on the approved list."
```

Test file:

```yaml
tests:
  - name: big payment without approval is blocked
    action: {type: payment.create, amount: 50000, vendor: Acme}
    context: {approved: false, approved_vendors: [Acme]}
    expect: deny
    expect_rule: pay-over-10k
```

## 8. Architecture

```
CLI / HTTP / Unix socket
        |
   Workflow runner ---&gt; LLM adapter (real | mock)
        |
   Supervisor --&gt; Workers (goroutines + recover)
        |
   propose_action --&gt; Rule engine (CEL) --&gt; Decision
        |                                      |
   Blackboard (memory) &lt;--------- events ------+
        |
   SQLite event log        WebSocket --&gt; read-only page
```

Repo layout:

```
hydra/
  cmd/hydra/            main, cobra commands
  internal/rules/       rule loading, CEL eval, Evaluate()
  internal/blackboard/  state, events, SQLite log
  internal/supervisor/  worker lifecycle, backoff
  internal/workflow/    YAML runner, step types
  internal/llm/         provider adapter, mock
  internal/server/      HTTP, WebSocket, embedded UI
  ui/                   single HTML page
  examples/             invoice workflow, starter rules
  deploy/               Dockerfile, multi-arch build
  LICENSE  COMMERCIAL-LICENSE.md  CLA.md  README.md
```

## 9. Non-functional requirements

- **Performance:** rule evaluation under 50 ms worst case, published benchmark with real numbers on a stated machine.
- **Reliability:** chaos tests kill random workers, including between the side effect and its result record. The run must complete with no duplicate effect, or stop in a visible needs\_reconciliation state.
- **Install:** `docker run` works first try with no API key (mock mode). Single static binary for linux/amd64, linux/arm64, darwin, and windows.
- **Determinism:** same action and context always yields the same decision.
- **Safety of the engine itself:** CEL expressions run with a cost limit and timeout so a bad rule cannot hang the engine.
- **Footprint:** idle memory under 50 MB.

## 10. Demo (the acceptance test)

1. `hydra run invoice.yaml` starts the flow in mock mode.
2. The LLM proposes a $50,000 payment.
3. The engine blocks it and posts “Payments over $10,000 need approval.”
4. The agent replans with an approval request or a lower amount, and the second proposal passes.
5. `hydra kill` crashes the payment worker mid-run. The kill lands between the payment call and its result record. On restart the run finds an intent with no result, then either confirms through the idempotency key or stops in needs\_reconciliation. It never pays twice.
6. The dashboard shows all of it live, and the audit log contains every step.

Recorded as a 60-second GIF for the README.

## 11. Testing

- Unit tests for rule parsing, evaluation, templating, and error cases.
- Table-driven tests from `hydra test` files.
- Supervisor tests: panic, timeout, repeated failure, max-restart limit.
- Idempotency test: crash between side effect and checkpoint.
- Benchmark suite for rule evaluation with 10, 100, and 1,000 rules.
- End-to-end test of the demo flow in CI.

## 12. Milestones (about 14 days)

| Days | Deliverable |
| --- | --- |
| 1–3 | Log-then-apply writer, hash-chained SQLite log, snapshots, replay test |
| 4–5 | Intent/result protocol, fencing tokens, crash-after-effect test |
| 6–7 | Supervisor: windowed restarts, safego, deadlines |
| 8–9 | CEL rule engine (fail-closed), starter rules, `check` and `test`, rule test matrix |
| 10–11 | Workflow runner, LLM adapter, mock mode, retry caps |
| 12 | Live page and kill-worker demo |
| 13–14 | Full failure-mode suite, benchmark, README, GIF, Docker build |

## 13. Success metrics

- Works on a stranger’s machine in under 5 minutes.
- Benchmark published, p99 under 50 ms.
- Launch week: 200+ GitHub stars, 20+ people running it, 5+ substantive architecture critiques.
- At least 3 devs or small teams willing to talk about using it on a real agent (design-partner candidates).

## 14. Risks

| Risk | Mitigation |
| --- | --- |
| Scope creep into a platform | Hard non-goals list; anything not in Section 6 waits |
| Rules too hard to write | Starter templates, `hydra test`, clear error messages |
| Crash recovery double-executes side effects | Intent/result protocol, idempotency keys, needs\_reconciliation state |
| Overclaiming | Say “policy-enforced agent actions,” never “hallucination-proof” |
| Licensing mistakes | Lawyer review of FSL-1.1 and CLA before any paid offer |

## 15. Licensing and launch

- License: FSL-1.1 (source-visible, no competing-product use, converts to open source after 2 years). PolyForm Noncommercial is rejected because it blocks companies from even trialing internally, and companies are the buyers. Lawyer review before charging.
- CLA required for external PRs, enforced by a bot.
- Launch: Show HN and r/golang, framed as “experimental, tear the architecture apart,” with the questions “Where does this break?” and “What would you not trust it with?”

## 16. Open questions

- Which LLM provider is the first real adapter?
- Unix socket or localhost HTTP for CLI-to-daemon calls?
- Should `require_approval` ship in v1 as a stub with a manual `hydra approve` command?
- Rule message language: English only in v1?

---

# PART 2 — Full Product PRD: Hydra Platform

## 1. Vision

Become the trusted control layer between AI agents and the real world. Agents propose, Hydra verifies, executes safely, and records everything. Over time, grow from a policy firewall into a self-healing automation platform with planning, a live canvas, and a managed cloud.

## 2. Problem and solution

**Problem:** agent builders fail in production because LLM chains are fragile, burn tokens guessing next steps, crash silently on API timeouts, and perform unsafe or policy-violating actions.

**Solution:** a runtime where specialist agents collaborate on a shared blackboard, a fast planner picks cheap action paths before calling an LLM, a rule engine verifies every side effect, supervised workers heal themselves, and a live canvas lets humans watch and steer.

**Honest positioning:** Hydra enforces policy and recovers from failure. It reduces risk; it does not guarantee the LLM’s extractions are correct. Accuracy checks (cross-validation, confidence thresholds, human review) are added as modules, not promised as magic.

## 3. Users and personas

| Persona | Need | Entry point |
| --- | --- | --- |
| Agent developer | Stop agents from doing something stupid | CLI and rules in git |
| Finance/ops lead | Own the policy without code | Dashboard rule builder |
| Platform/security engineer | Audit, access control, compliance | Cloud, SSO, audit export |
| Indie dev / researcher | Experiment locally | Self-host, free |
| Startup CTO | Production agents with a safety story | Managed cloud |

## 4. Product pillars

1. **Guardrails:** policy enforcement with explainable decisions.
2. **Resilience:** panic-isolated, supervised, recoverable execution.
3. **Shared state:** a blackboard that agents and humans both read and write.
4. **Planning:** cheap deterministic planning before expensive LLM calls.
5. **Visibility and control:** a live view, then a live editing canvas.
6. **Governance:** audit, approvals, permissions, team workflows.

## 5. Release roadmap

| Release | Theme | Contents | Gate to start |
| --- | --- | --- | --- |
| **v1** | Engine | Everything in Part 1 | Now |
| **v1.5** | Integration | HTTP API, Python and TypeScript SDKs (`hydra.check()`), webhook actions, LangGraph and OpenAI-tools adapters, `require_approval` with CLI approvals, rule packs v0 | Launch feedback, 100+ stars |
| **v2** | Teams | Dashboard rule builder (form-based), dry-run against past logs, rule versioning and review, Postgres backend, basic RBAC, Slack/email approval notifications | 3 design partners using v1.x |
| **v2.5** | Cloud | Managed multi-tenant cloud, workspaces, API keys, usage metering, billing, audit export | Partners ask for hosted |
| **v3** | Planning | GOAP planner (Go or Rust module), action library with preconditions and effects, plan explanations on the board | Proof that DAG workflows are limiting |
| **v3.5** | Live canvas | Visual workflow view, pause, inspect, and edit running workflows, live object inspector | Demand from non-dev users |
| **v4** | Enterprise | SSO/SAML, SCIM, fine-grained permissions, data residency, on-prem license, SOC 2 path, multi-node clustering | Enterprise pipeline |

Each release is gated on real demand. If a gate isn’t met, we deepen the previous release instead of building ahead.

## 6. Detailed requirements by module

### 6.1 Guardrail engine (grows from v1)

- Rule effects: `deny`, `allow`, `require_approval`, `redact`, `rate_limit`.
- Rule scopes: global, per workspace, per workflow, per agent.
- Rule packs: curated rules per vertical (invoices, refunds, outbound email, database writes, PII handling), versioned and sold or bundled by tier.
- Dry-run mode: evaluate a draft rule against historical logged actions before activation.
- Change control: draft, review, approve, activate, roll back. Every change is audited.
- Optional LLM-assisted rule drafting; a human must review and test it. An LLM never activates a rule.
- Engine swap path: the `Evaluate` interface allows a Rust or Rego backend later without changing callers.

### 6.2 Blackboard

- Typed facts, goals, files, and status entries with provenance (who wrote it, when, from what).
- In-memory reactive state with durable log; Postgres in v2.
- Subscriptions and filters; per-workspace isolation in cloud.
- Fact retention and redaction policies.

### 6.3 Runtime and workers

- Supervisor trees with restart strategies, backoff, and circuit breakers per tool.
- Timeouts, retries with idempotency keys, dead-letter queue for poisoned steps.
- Tool connectors: HTTP, Stripe-style payments (sandbox first), email, Slack, SQL, Google Sheets.
- Durable execution: resume after full process restart from the event log.
- v4: multi-node clustering with work distribution and state replication.
- Option to delegate durable execution to Temporal if building our own proves a distraction.

### 6.4 Planner (v3)

- GOAP engine: actions defined with preconditions, effects, and costs; A\* finds the cheapest path to a goal state.
- Planning target: under 10 ms for typical graphs, no LLM tokens.
- LLM invoked only for comprehension or generation steps within the plan.
- Replanning on rule denial or step failure.
- Plan visualizer showing why each path was chosen.
- Only built if v1–v2 usage shows static workflows are the bottleneck.

### 6.5 Live canvas (v3.5)

- Nodes for goals, steps, agents, rules, and facts; edges for data and control flow.
- Pause, resume, inspect, and edit a running workflow. Edits are versioned and applied at safe boundaries.
- Time-travel view over the event log.
- Stack: React with WebSockets, or Phoenix-style server-driven UI if the runtime changes.

### 6.6 Governance and audit

- Immutable audit log: proposals, decisions, reasons, approvers, rule versions.
- Export to JSON, CSV, and SIEM destinations.
- Roles: viewer, operator, rule author, approver, admin.
- Approval workflows with expiry and escalation.

### 6.7 SDKs and integrations

- SDKs: Python, TypeScript, Go.
- Framework adapters: LangGraph, OpenAI Agents SDK, Claude tool use, n8n node.
- Embeddable guardrail library (candidate for a Rust crate or WASM module if partners need in-process checks).

## 7. System architecture (target)

- **Edge/API layer:** REST and WebSocket API, auth, rate limits.
- **Control plane:** workflow registry, rule registry, workspace and user management, billing.
- **Data plane:** runtime, supervisors, workers, planner, rule engine.
- **State:** in-memory blackboard, event log in SQLite (self-host) or Postgres (cloud), object storage for files.
- **Observability:** structured logs, metrics, traces per run, decision latency histograms.
- **Deployment:** single container for self-host; Kubernetes for cloud with stateless data-plane nodes.

## 8. Technology decisions

| Area | v1 decision | Revisit when |
| --- | --- | --- |
| Language | Go only | Profiling shows a hot spot, or partners need embedding (then Rust module) |
| Rule language | CEL via `cel-go` | Users ask for Rego/Cedar compatibility |
| State | SQLite | Multi-user or cloud (Postgres) |
| UI | Single embedded HTML page | Canvas phase (React) |
| Planner | None (static DAG) | v3 |
| Clustering | None | v4 |

Elixir/OTP remains the best-in-class option for supervision and clustering; it is rejected for v1 on time-to-demo and learning-cost grounds, not on merit.

## 9. Business model

- **Free (source-available, FSL-1.1):** self-host, all core features, personal and internal use that doesn’t compete with Hydra.
- **Commercial license:** companies embedding Hydra in a competing or resold product.
- **Managed Cloud (paid):** hosted runtime, team workspaces, audit retention, SSO, SLAs.
- **Rule packs and support:** vertical rule packs, onboarding, priority support.

Indicative tiers (to be validated with design partners):

| Tier | For | Includes |
| --- | --- | --- |
| Free | Devs, researchers | Self-host, community support |
| Team | Startups | Cloud, workspaces, audit log, approvals, usage limits |
| Business | Finance/ops teams | RBAC, rule builder, dry-run, longer retention, support |
| Enterprise | Large orgs | SSO/SCIM, on-prem license, data residency, SLA, SOC 2 reports |

Pricing metrics under consideration: decisions per month, seats, retained audit days. Final pricing comes from partner interviews, not guesses.

## 10. Go-to-market

1. **Developer launch:** Show HN, r/golang, agent-builder communities, one strong demo GIF.
2. **Design partners:** recruit 3 from launch feedback; build for their real rules.
3. **Content:** “Why your agent shouldn’t pay invoices unchecked,” benchmark posts, rule recipes.
4. **Vertical wedge:** pick one (invoice/payment approvals) and win it before widening.
5. **Integrations as distribution:** SDKs and adapters for the frameworks developers already use.
6. **Paid motion:** convert design partners to Team or Business tier on cloud launch.

## 11. Repository and licensing structure

- **Public monorepo (FSL-1.1):** `core/` (runtime, blackboard, rules, later planner), `cli/`, `ui/`, `connectors/`, `sdk/`, `deploy/`, plus `LICENSE`, `COMMERCIAL-LICENSE.md`, `CLA.md`.
- **Private cloud repo:** imports public core; adds billing, multi-tenancy, SSO, audit export, team permissions.
- **CI:** unit and rule tests, chaos tests, benchmarks, CLA bot, multi-arch Docker builds.
- **Security:** responsible disclosure policy, dependency scanning, signed releases.

## 12. Security and compliance

- Secrets never written to the blackboard or logs; connector credentials stored encrypted.
- Tenant isolation at the data and process level in cloud.
- Rule engine sandboxed with cost limits.
- Audit log tamper-evident (hash chaining).
- Path to SOC 2 starting at v2.5; GDPR tooling for retention and deletion.

## 13. Success metrics

| Stage | Metric |
| --- | --- |
| v1 | Stars, successful first runs, quality of architecture critiques |
| v1.5 | SDK installs, `hydra check` calls in CI, number of integrations used |
| v2 | 3 design partners in production, rules authored by non-devs |
| v2.5 | First paying customers, monthly decisions processed, retention |
| v3+ | Plan-cost savings vs LLM-only baseline, canvas weekly active users |

## 14. Key risks

| Risk | Mitigation |
| --- | --- |
| Becoming a generic platform vs Temporal, n8n, LangGraph | Stay positioned as the guardrail layer; integrate, don’t replace |
| Rules are hard for customers to write | Templates, packs, form builder, dry-run, LLM drafts reviewed by humans |
| Overpromising safety | Honest claims; document what rules can and cannot catch |
| Solo-founder bandwidth | Strict release gates, small scope, use Temporal for durability if needed |
| Licensing friction | FSL-1.1, lawyer review, clear commercial terms |
| Incumbents add policy features | Move fast on vertical rule packs, audit depth, and developer experience |
| GOAP modeling burden | Only build if usage proves DAGs insufficient |

## 15. Open questions for the full product

- Which vertical first: invoices, refunds, outbound email, or database writes?
- Cloud on own infrastructure or a hyperscaler marketplace?
- When does Rust enter: embeddable library, or never?
- Pricing metric: decisions, seats, or retention?
- Legal review of liability: Hydra blocks policy violations but does not guarantee outcomes.
