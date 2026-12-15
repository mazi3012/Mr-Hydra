# Mr Hydra — Quickstart

From zero to an explained, approval-gated decision in under a minute (goal G1, PRD §1.1).
You need: a Rust toolchain >= 1.81 (the workspace MSRV, `Cargo.toml:24`) — any
recent stable via rustup works — and about 2 minutes for the first build. No daemon, network
service, or account is needed for steps 1–4.

> New here? Read [`docs/threat-model.md`](threat-model.md) before exposing Hydra to a
> real agent — the one-line version: Hydra stops a bad agent, not a process that can
> read Hydra's own data directory.

## 0. Build

```bash
git clone https://github.com/mazi3012/Mr-Hydra.git
cd Mr-Hydra
cargo build --release            # the `hydra` binary lands in target/release/
export PATH="$PWD/target/release:$PATH"
hydra --version                  # hydra 0.1.0
```

(`cargo build` without `--release` also works and puts the binary in
`target/debug/` — just adjust the PATH line.)

## 1. Initialize a workspace

In a **new, empty directory** (init never overwrites existing files):

```bash
mkdir my-hydra && cd my-hydra
hydra init --dir .
```

This creates the starter stack and self-validates it before reporting success:

```text
hydra.yaml               # config: actions, connectors, context, listen address
policies/agt.yaml        # Microsoft AGT capability gate
policies/rules.yaml      # Hydra allow / deny / require-approval rules + daily cap
.hydra/tokens.json       # agent + admin bearer tokens (0600) — never commit this
.hydra/signing_key.json  # Ed25519 signing keypair (0600) — never commit this
```

Only the signing **public** key and the `rule_set_hash` are printed. Secrets are
never printed.

## 2. Ask for a decision (stateless check)

`hydra check` runs the full decision path (strict parser → registry → AGT gate →
Hydra rules → static caps, PRD §4.6) and prints one explained JSON decision.
Exit codes: `0` allow, `1` deny, `2` error, `3` needs approval.

```bash
cat > allow.json <<'JSON'
{"request_id":"q1","type":"payment.create","params":{"amount_minor":980000,"currency":"INR","vendor":"Acme"}}
JSON
hydra check allow.json; echo "exit:$?"   # -> allow / normal-payment, exit 0

cat > large.json <<'JSON'
{"request_id":"q2","type":"payment.create","params":{"amount_minor":1500000,"currency":"INR","vendor":"Acme"}}
JSON
hydra check large.json; echo "exit:$?"   # -> needs_approval / large-payment, exit 3

cat > deny.json <<'JSON'
{"request_id":"q3","type":"payment.create","params":{"amount_minor":1000,"currency":"INR","vendor":"Stranger"}}
JSON
hydra check deny.json; echo "exit:$?"    # -> deny / unknown-vendor, exit 1
```

Why: `Acme` is an approved vendor and 980000 ≤ 1,000,000 (the starter
`normal-payment` rule) → allow. 1,500,000 trips `large-payment` (> 1,000,000) → a
human must approve. `Stranger` is not in `context.approved_vendors` → deny
(`unknown-vendor` wins over the also-matching allow rule). Amounts are integer
minor units (paise/cents) — `10000.50` is a parse failure by design (T03), and
`amount_minor` is required (T01).

Stateless `check` writes nothing and reserves no cap; its cap verdict assumes an
empty window. Live rolling caps need the daemon (step 4). `hydra check --db .hydra/state.db`
also works statefully (live caps + signed append, `run_id` = your `request_id`) —
verified in the rehearsal below.

## 3. Test your policies

`hydra test` runs deterministic cases through the same real pipeline:

```bash
cat > tests.yaml <<'YAML'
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
YAML
hydra test tests.yaml
# PASS small-approved-payment -> allow (normal-payment)
# 1 passed, 0 failed (rule_set_hash ...)
```

Edit `hydra.yaml` / `policies/*.yaml` freely — unknown keys, duplicate keys, and
references to undeclared params/connectors fail startup loudly (T05), never
silently widen policy. The `rule_set_hash` changes with any byte edit to the
three policy files, which is how the audit log pins exactly which policy
version decided each action.

## 4. Run the daemon and approve for real

```bash
hydra serve &        # loopback 127.0.0.1:8080; Ctrl-C stops it
```

In a second terminal (same directory), submit the large payment with the **agent**
token — read it from `.hydra/tokens.json` without printing it into shell history:

```bash
AGENT=$(python3 -c "import json;print(json.load(open('.hydra/tokens.json'))['agent'])")
curl -s -X POST http://127.0.0.1:8080/v1/actions \
  -H "Authorization: Bearer $AGENT" -H 'Content-Type: application/json' \
  -d @large.json
# {"decision":"needs_approval","rule_id":"large-payment",...,"run_id":"<uuidv7>","dry_run":false}
```

Save the `run_id` and `action_hash`, then approve with the **admin** token (the
`hydra approve` CLI reads it itself — the hash is the fence; a wrong hash refuses
with no state change):

```bash
hydra approve <run_id> --hash <action_hash>
# approved <run_id> (action_hash ...)
```

The run now executes through the starter `mock`/ledger connector: exactly one
ledger entry appears under `.hydra/ledger/`, and the run state is `succeeded`.
Stop the daemon (Ctrl-C / `kill %1`), then verify the signed audit log:

```bash
hydra log verify
# log verify OK: N event(s) checked, head seq N matches head_path
hydra log            # redacted events in seq order (hashes only, no raw params)
```

Live caps now apply: five 999,900-minor INR payments fit under the starter
5,000,000 daily cap; the sixth denies as `cap:daily-payments` (T09).

## 5. Workflows (optional)

The starter stack ships a mock LLM connector, so the invoice demo runs fully
offline against a running daemon:

```bash
cp -r /path/to/Mr-Hydra/examples/invoice.yaml /path/to/Mr-Hydra/examples/prompts /path/to/Mr-Hydra/examples/samples .
hydra run invoice.yaml     # terminal 2, daemon from step 4 still running
```

See `examples/invoice.yaml` header for the exact flow: mock LLM extracts
the payment params, Hydra evaluates them, large amounts wait for approval, and
the execute step runs only after that. Workflow files are confined to their own
directory (PRD §4.13).

## 6. Telegram approvals (optional)

Connect your bot in the terminal (never paste the token into shells/chat):

```bash
hydra telegram setup       # no-echo token prompt; send /start to the bot when asked
# enable telegram: in hydra.yaml, then restart: hydra serve
```

After that, `/pending` in Telegram lists approvals with single-use Approve/Reject
buttons, and alerts arrive on `needs_approval` / `dead_letter` /
`needs_reconciliation`. Full contract: PRD §4.14. Tokens entered over Telegram
chat are ignored by design.

## Troubleshooting

| Symptom | Likely cause | Fix |
|---|---|---|
| `hydra: command not found` | Binary not on PATH | Step 0 PATH line, or call `target/release/hydra` directly |
| Startup aborts on a policy file | Missing/invalid `agt.yaml`/`rules.yaml` (T05) | Fix the named file; Hydra fails closed on purpose |
| `decision: deny, rule_id: invalid_action` | Missing required param, float `_minor`, duplicate key (T01/T03) | Match the `params` schema in `hydra.yaml` |
| `decision: deny, rule_id: unknown_action` | Action type not registered (T02) | Register it under `actions:` in `hydra.yaml` |
| `401` from the daemon | Wrong/empty token | Use the agent token for `POST /v1/actions`; admin token only for approvals |
| `403` on approve | Agent token used for an admin endpoint (T12) | `hydra approve` reads the admin token itself — just run it |
| Exit 3 from `check` | `needs_approval` is a normal outcome, not an error | Approve via the daemon/`hydra approve`, or lower the amount in tests |
| `hydra log verify` fails | Store copy incomplete or tampered (T07/T08) | Restore store + `head.json` + keys as one unit (threat model §4) |

## Rehearsal record

- **2026-12-15 (Phase 9.3):** every command above was executed against the current
  binary in a clean scratch directory (init → check allow/large/deny with exits
  0/3/1 → `hydra test` PASS → daemon submit → `hydra approve` → ledger entry =
  `succeeded` → `log verify` OK). The owner walk on their own machine is still
  pending (decision `0006`) — the Phase 9 exit gate is not claimed until then.
