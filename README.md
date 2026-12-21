# Mr-Hydra

A firewall for AI agents. It checks every action before it runs, and asks a human when it's unsure.

Mr Hydra is a single-binary Rust policy firewall and crash-safe execution runtime for AI agent actions. An agent proposes an action; Hydra validates and evaluates it (Microsoft AGT capability gate + Hydra business rules and spend caps), commits a tamper-evident signed log entry, and only then executes the side effect through an in-process connector. Anything doubtful waits for a human approval — or halts visibly instead of guessing.

<!-- TODO: record with asciinema or screen capture showing the three hydra check outcomes -->
![Demo: hydra check returns allow, needs_approval, and deny](docs/assets/demo.gif)

<p align="left">
  <a href="https://github.com/mazi3012/Mr-Hydra/actions/workflows/ci.yml"><img src="https://github.com/mazi3012/Mr-Hydra/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-FSL--1.1--ALv2-blue.svg" alt="License"></a>
  <a href="https://github.com/mazi3012/Mr-Hydra/releases"><img src="https://img.shields.io/github/v/release/mazi3012/Mr-Hydra?display_name=tag&amp;sort=semver" alt="Latest Release"></a>
  <a href="https://www.producthunt.com/products/mr-hydra?embed=true&amp;utm_source=badge-featured&amp;utm_medium=badge&amp;utm_campaign=badge-mr-hydra" target="_blank" rel="noopener noreferrer"><img src="https://api.producthunt.com/widgets/embed-image/v1/featured.svg?post_id=1373324&amp;theme=light&amp;t=1797850137770" alt="Mr-Hydra - A firewall for AI agents that asks you before risky actions | Product Hunt" style="height: 20px; width: auto;" height="20" /></a>
</p>

## 60-second check

`hydra init` creates a starter workspace (`hydra.yaml`, `policies/agt.yaml`, `policies/rules.yaml`, plus tokens and a signing key under `.hydra/`, mode 0600) and self-validates it before reporting success. `hydra check` then runs the full decision path — strict parser -> registry -> AGT gate -> Hydra rules -> caps — and prints one explained JSON decision. Exit codes: `0` allow, `1` deny, `2` error, `3` needs approval.

```bash
mkdir my-hydra && cd my-hydra
hydra init --dir .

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

Why: `Acme` is an approved vendor and 980000 <= 1,000,000 (the starter `normal-payment` rule) -> allow. 1,500,000 trips `large-payment` (> 1,000,000) -> a human must approve. `Stranger` is not in `context.approved_vendors` -> deny. Amounts are integer minor units (paise/cents) — `10000.50` is a parse failure by design, and `amount_minor` is required. Stateless `check` writes nothing and reserves no cap; its cap verdict assumes an empty window. Live rolling caps need the daemon (below).

Test your policies deterministically through the same real pipeline:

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
```

The full walkthrough — daemon, approvals, audit verification, workflows, Telegram, and a troubleshooting table — is in [`docs/quickstart.md`](docs/quickstart.md). [`examples/demo.sh`](examples/demo.sh) runs the whole flow non-interactively in a scratch directory.

> **Threat boundary:** Hydra protects against a mistaken or prompt-injected agent that can only reach its HTTP API with an agent token. It does **not** protect against a process with direct OS read/write access to the data directory, signing keys, or connector credentials — run the agent as a separate OS user or container/sandbox. See [`docs/threat-model.md`](docs/threat-model.md).

## Install

Choose one of the two ways to install Mr-Hydra:

### 1. Direct install from release (recommended & fastest — no Rust toolchain needed)

Download the prebuilt binary for the latest release (`v1.0.2`) for your platform, verify its checksum, and install to `/usr/local/bin`. **Always download both the binary and checksum from the same release tag.**

```bash
# Linux amd64 (latest release v1.0.2)
curl -sSL -O https://github.com/mazi3012/Mr-Hydra/releases/download/v1.0.2/hydra-linux-amd64.tar.gz
curl -sSL -O https://github.com/mazi3012/Mr-Hydra/releases/download/v1.0.2/hydra-linux-amd64.tar.gz.sha256
sha256sum -c hydra-linux-amd64.tar.gz.sha256   # must say "OK"
tar -xzf hydra-linux-amd64.tar.gz
sudo install -m 0755 hydra-linux-amd64 /usr/local/bin/hydra
rm -f hydra-linux-amd64.tar.gz hydra-linux-amd64.tar.gz.sha256 hydra-linux-amd64
```

```bash
# macOS arm64 (Apple Silicon) (latest release v1.0.2)
curl -sSL -O https://github.com/mazi3012/Mr-Hydra/releases/download/v1.0.2/hydra-macos-arm64.tar.gz
curl -sSL -O https://github.com/mazi3012/Mr-Hydra/releases/download/v1.0.2/hydra-macos-arm64.tar.gz.sha256
sha256sum -c hydra-macos-arm64.tar.gz.sha256   # must say "OK"
tar -xzf hydra-macos-arm64.tar.gz
sudo install -m 0755 hydra-macos-arm64 /usr/local/bin/hydra
rm -f hydra-macos-arm64.tar.gz hydra-macos-arm64.tar.gz.sha256 hydra-macos-arm64
```

Verify:

```bash
hydra --version   # hydra 1.0.2
hydra --help
```

---

### 2. Build from source (requires Rust toolchain >= 1.81)

If you want to build from source or contribute:

```bash
git clone https://github.com/mazi3012/Mr-Hydra.git
cd Mr-Hydra
cargo build --release            # the `hydra` binary lands in target/release/
export PATH="$PWD/target/release:$PATH"
hydra --version                  # hydra 1.0.2
```

Tagged releases publish prebuilt tarballs (Linux amd64/arm64, macOS arm64, each with a SHA-256 checksum) via `.github/workflows/release.yml`. A container image is described by [`deploy/Dockerfile`](deploy/Dockerfile) — see [Docker](#docker).

> **Version note:** The `hydra` binary reports the version from `Cargo.toml` (1.0.2). The authoritative download version is the GitHub release tag (v1.0.2); both reference the same build.

## Daemon, approvals, and the signed audit log

`hydra serve` starts the HTTP daemon (loopback plaintext by default; non-loopback binds are refused unless `--allow-insecure-listen` is passed inside a TLS/VPN boundary). Submit actions with the **agent** token, approve or reject with the **admin** token (the `hydra approve`/`reject` CLI reads it itself — the exact `action_hash` is the fence; a wrong hash refuses with no state change), and settle runs whose outcome is unknown with `hydra resolve`. Rolling, currency-scoped caps are reserved atomically in the same transaction that records the decision, so concurrent requests cannot both pass a cap.

Every decision, intent, and result is committed to an RFC 8785 (JCS) canonicalized, SHA-256 hash-chained, Ed25519-signed SQLite log. Verify it any time:

```bash
hydra log verify    # full hash chain + every signature + signed head checkpoint
hydra log           # redacted events in seq order (hashes only, no raw params)
hydra log -f        # follow new events
```

Execution follows intent -> execute -> result with attempt fencing: after a crash, an idempotent connector replays its original key so exactly one side effect lands; when safety cannot be proven automatically the run halts in `needs_reconciliation` for a human instead of guessing. Workers run under supervision (step deadlines, retries with backoff, a windowed restart limit -> `dead_letter`); `hydra kill <worker> [--mode panic|crash]` fault-injects a worker only when the daemon runs with `serve --chaos` (test environments only).

### HTTP API (`/v1`, bearer tokens)

| Method & path | Token | Purpose |
|---|---|---|
| `POST /v1/actions` | agent | Evaluate an action, persist the decision, execute if allowed |
| `GET /v1/runs?state=&limit=` | admin | List runs (redacted; pending first, then newest) |
| `GET /v1/runs/{run_id}` | agent or admin | Query one run's state |
| `POST /v1/runs/{run_id}/approval` | admin | Approve/reject (`{approve, action_hash}`) |
| `POST /v1/runs/{run_id}/resolve` | admin | Settle `needs_reconciliation` (`{outcome, note}`) |
| `POST /v1/workflows` | agent | Submit a workflow |
| `GET /v1/events?after=&limit=` | admin | Redacted audit event stream (polling/SSE follow) |
| `POST /v1/chaos/kill` | admin | Fault injection (`serve --chaos` only) |

There are exactly two roles in v1: agent and admin. An `approved: true` field smuggled into an action has no effect — approvals only happen through the admin endpoints or the chat/CLI flows below.

## Workflows and LLM steps (optional)

YAML workflows chain LLM extraction -> action proposal -> approval wait -> execution, with checkpointed crash replay (a crashed step replays its checkpointed output without re-calling the LLM) and persisted attempt/token limits. Workflow files are path-confined to their own directory. The starter stack ships a mock LLM connector, so the invoice demo runs fully offline:

```bash
cp -r /path/to/Mr-Hydra/examples/invoice.yaml /path/to/Mr-Hydra/examples/prompts /path/to/Mr-Hydra/examples/samples .
hydra run invoice.yaml     # terminal 2, daemon from `hydra serve` still running
```

`examples/invoice.yaml` documents the exact flow. LLM adapters: `mock` (offline) and `openai_compatible` (requires base URL, model, and an env-var-held API key).

## Telegram approvals (optional)

Outbound polling only — no webhook, no new port. Connect your bot in the terminal (never paste the token into shells or chat):

```bash
hydra telegram setup       # no-echo token prompt; send /start to the bot when asked
# enable telegram: in hydra.yaml, then restart: hydra serve
hydra telegram status      # bot username + owner chat id (exit 2 when unconfigured)
```

After that, `/pending` lists approvals with single-use Approve/Reject/Guide buttons and a hash-verified intent line (e.g. `payment.create ₹20000.00 to Acme`) so you see *what* you are approving before tapping; `/guide <run_id> <note>` (or tapping `Guide` and replying to the card) rejects with guidance the agent receives via `GET /v1/runs/{id}`'s `decision_note`. `/resolve` settles unknown-outcome runs, and proactive alerts arrive on `needs_approval` / `dead_letter` / `needs_reconciliation` — always carrying the run id and action hash so you verify *what* you are approving before tapping. Approval alerts carry the same one-tap Approve/Reject/Guide buttons, so the common path needs no typing at all. The bot also registers a browsable command menu (the "/" list next to the chat input) and a persistent Status / Pending / Runs shortcut keyboard, so commands are discoverable without memorizing them. Only the allowlisted owner chat is obeyed; strangers are ignored with zero state change, and tokens sent over chat are ignored by design. Nothing else can be mutated from chat: no workflow starts, no actions, no `hydra kill`, no config edits.

## Docker

```bash
docker build -f deploy/Dockerfile -t hydra:1.0.0 .
docker volume create hydra-data
docker run -d --name hydra \
  -p 127.0.0.1:18080:8080 -v hydra-data:/data hydra:1.0.0 \
  sh -c 'hydra init --dir /data && hydra serve'
```

The daemon is loopback-only plaintext HTTP by design: publish the port on the host loopback only, or put the container behind a TLS reverse proxy / VPN — never expose it directly. One writer lock per data dir: run exactly one container per volume.

## Building from source

Workspace layout: `crates/hydra-core` (domain types, strict parser, JCS/SHA-256/Ed25519), `crates/hydra-policy` (`hydra.yaml` loader, registry, AGT adapter, rules/caps — the only crate that may depend on `agentmesh`/`serde_yaml`), `crates/hydra-store` (SQLite WAL store, signed audit chain), `crates/hydra-runtime` (executor, connectors, supervision, workflows/LLM), `crates/hydra-server` (Axum HTTP API, auth, Telegram control plane), `crates/hydra-cli` (the `hydra` binary). See [`docs/architecture.md`](docs/architecture.md) for the evaluation order, state machine, and invariants.

Run the gates locally before committing:

```bash
cargo fmt --check
cargo clippy --all-targets --all-features -- -D warnings
cargo test --all-features
```

CI (`.github/workflows/ci.yml`) runs the same gates plus a fuzz seed replay. The fuzz targets are a separate workspace under [`fuzz/`](fuzz/README.md) (nightly + libFuzzer for real campaigns; stable seed replay in CI).

### Policy evaluation benchmarks

Criterion benches in `crates/hydra-policy/benches/evaluation.rs` measure the decision path (disk fsync excluded). On the reference machine the combined check path (`full_check_path`: parse + full evaluation) runs at ~7.4 µs mean (~10 µs p99) — roughly 670x inside the 5 ms p99 budget. Ruleset scaling is linear (~0.12 µs per rule, decisive rule last): 1 rule **2.09 µs**, 100 rules **12.46 µs**, 1000 rules **120.27 µs** — even a 1,000-rule stack evaluates in ~120 µs. Absolute numbers are machine-specific. Reproduce with `cargo bench -p hydra-policy`.

> **Measurement-integrity note:** an earlier scaling run reported a flat ~2 µs at every size. That was a bench artifact — the bench action was missing a field the rules reference, so rule #1 faulted (`rule_error` deny) immediately and the scan short-circuited. The bench now includes the field and asserts, outside the timed region, that every scaling case reaches the decisive rule before timing. Treat any flat-with-size curve from this bench as suspect until that guard passes.

## Documentation

- [`docs/quickstart.md`](docs/quickstart.md) — build -> init -> check -> test -> serve -> approve -> verify, with troubleshooting.
- [`docs/threat-model.md`](docs/threat-model.md) — what Hydra does and does not protect against, credential boundaries, deployment guidance.
- [`docs/architecture.md`](docs/architecture.md) — components, evaluation order, run lifecycle, audit chain.
- [`CONTRIBUTING.md`](CONTRIBUTING.md) — how to build, test, and open a PR.
- [`SECURITY.md`](SECURITY.md) — how to report a vulnerability.
- [`CHANGELOG.md`](CHANGELOG.md) — release notes.
- [`fuzz/README.md`](fuzz/README.md) — fuzz targets for the untrusted parsers.
- [`examples/demo.sh`](examples/demo.sh) — runnable end-to-end demo script.

## License

FSL-1.1-ALv2 (Functional Source License 1.1, Apache-2.0 future license) — see [`LICENSE`](LICENSE), which also carries the Microsoft AGT (`agentmesh`, MIT) attribution.
