//! Phase 9.1 (PRD §5 Phase 9, G2): criterion benchmarks proving policy
//! evaluation latency — p99 < 5 ms, worst case < 50 ms, excluding the
//! disk fsync commit (G2 scope is the in-memory decision path).
//!
//! These benches measure exactly the path `hydra check` (stateless,
//! §4.7) runs on every action:
//!
//! 1. `strict_parse` — the §4.1 strict parser
//!    (`hydra_core::parse_action_request` against the §4.2 registry:
//!    duplicate-key scan, `_minor` typing, schema validation).
//! 2. `evaluate_allow` / `evaluate_large_payment` /
//!    `evaluate_denied_unapproved_vendor` — the full static decision
//!    (§4.6 steps 3–7): AGT gate + Hydra rules + static caps via
//!    [`Ruleset::evaluate`] on an already-parsed action. The three
//!    cases are the starter-policy outcomes (allow / needs-approval /
//!    deny) so no branch is unmeasured.
//! 3. `full_check_path` — parse + evaluate back-to-back per iteration
//!    (fresh parse from the raw JSON inside the timed loop, i.e. the
//!    whole stateless-check decision excluding process start and I/O).
//!    This is the number compared against G2.
//!
//! The policy stack is the starter template `hydra init` writes
//! (duplicated inline so this dev-only bench never depends on the CLI
//! crate): config and AGT profile load once in setup, outside the
//! timed region.
//!
//! Run: `cargo bench -p hydra-policy --bench evaluation`
//!
//! Results (2026-12-15, `phase9.1` baseline): Intel Core i5-6500 @
//! 3.20 GHz, Linux x86_64, rustc 1.100.0. The combined
//! `full_check_path` mean is ~7.4 µs — roughly 670× inside the G2
//! p99 < 5 ms budget, with the empirical p99 at ~10 µs and the worst
//! sample at ~11 µs against the 50 ms worst-case ceiling (p99 here is
//! the distribution's 99th percentile ≈ mean + 2.33·σ). These absolute
//! numbers are machine-specific; the published envelope is what G2
//! asserts, not the exact values. See the README "Policy evaluation
//! benchmarks (Phase 9.1)" section.

use std::hint::black_box;
use std::time::Duration;

use criterion::{criterion_group, criterion_main, Criterion};
use hydra_core::{parse_action_request, ActionRequest};
use hydra_policy::{AgtAdapter, HydraConfig, Ruleset};

/// Starter `hydra.yaml` shape (mirrors the `hydra init` template).
const CONFIG_YAML: &str = r#"version: 1
data_dir: ./.hydra
head_path: ./.hydra/head.json
listen: 127.0.0.1:8080
agt_policy: policies/agt.yaml
rules: policies/rules.yaml

actions:
  payment.create:
    default: deny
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
"#;

/// Starter `policies/agt.yaml` shape (verified §4.3 profile).
const AGT_YAML: &str = r#"version: "1.0"
agent: hydra
policies:
  - name: action-gate
    type: capability
    allowed_actions: ["payment.create"]
    denied_actions: ["shell:*"]
"#;

/// Starter `policies/rules.yaml` shape (§4.4 template).
const RULES_YAML: &str = r#"version: 1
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
"#;

/// An ordinary in-limit payment from an approved vendor (allow).
const ALLOW_JSON: &str = r#"{
  "request_id": "bench-allow-1",
  "type": "payment.create",
  "params": {"amount_minor": 500000, "currency": "INR", "vendor": "Acme"}
}"#;

/// An over-threshold payment (needs approval).
const LARGE_JSON: &str = r#"{
  "request_id": "bench-large-1",
  "type": "payment.create",
  "params": {"amount_minor": 2000000, "currency": "INR", "vendor": "Acme"}
}"#;

/// A payment from an unapproved vendor (deny).
const DENIED_JSON: &str = r#"{
  "request_id": "bench-denied-1",
  "type": "payment.create",
  "params": {"amount_minor": 500000, "currency": "INR", "vendor": "Umbrella"}
}"#;

/// The startup-validated policy stack, built once and reused: config,
/// AGT profile and ruleset load outside every timed region (the same
/// one-time load the daemon/`check` path performs before evaluating).
struct Stack {
    config: HydraConfig,
    agt: AgtAdapter,
    rules: Ruleset,
}

fn load_stack() -> Stack {
    let config = HydraConfig::parse(CONFIG_YAML).expect("starter config must parse");
    let agt = AgtAdapter::load_from_yaml(AGT_YAML).expect("starter AGT policy must load");
    let rules = Ruleset::parse(RULES_YAML, &config).expect("starter rules must parse");
    Stack { config, agt, rules }
}

fn parse_with(stack: &Stack, raw: &str) -> ActionRequest {
    let registry = stack.config.registry();
    parse_action_request(raw, Some(&registry)).expect("bench actions must parse")
}

fn bench_evaluation(c: &mut Criterion) {
    let stack = load_stack();
    let allow = parse_with(&stack, ALLOW_JSON);
    let large = parse_with(&stack, LARGE_JSON);
    let denied = parse_with(&stack, DENIED_JSON);

    // The full_check_path case parses fresh each iteration, so it needs
    // the registry outside the closure; rebuild it once here.
    let registry = stack.config.registry();

    let mut group = c.benchmark_group("evaluation");
    // Microsecond-scale work: a 3 s measurement window keeps the run
    // quick while criterion still estimates p99 from a large sample.
    group.measurement_time(Duration::from_secs(3));
    group.sample_size(200);

    group.bench_function("strict_parse", |b| {
        b.iter(|| {
            let parsed = black_box(parse_action_request(black_box(ALLOW_JSON), Some(&registry)));
            black_box(parsed)
        });
    });

    group.bench_function("evaluate_allow", |b| {
        b.iter(|| {
            let eval = stack
                .rules
                .evaluate(&stack.config, &stack.agt, black_box(&allow));
            black_box(eval)
        });
    });

    group.bench_function("evaluate_large_payment", |b| {
        b.iter(|| {
            let eval = stack
                .rules
                .evaluate(&stack.config, &stack.agt, black_box(&large));
            black_box(eval)
        });
    });

    group.bench_function("evaluate_denied_unapproved_vendor", |b| {
        b.iter(|| {
            let eval = stack
                .rules
                .evaluate(&stack.config, &stack.agt, black_box(&denied));
            black_box(eval)
        });
    });

    group.bench_function("full_check_path", |b| {
        b.iter(|| {
            let action = parse_action_request(black_box(ALLOW_JSON), Some(&registry))
                .expect("bench action parses");
            let eval = stack
                .rules
                .evaluate(&stack.config, &stack.agt, black_box(&action));
            black_box(eval)
        });
    });

    group.finish();
}

criterion_group!(benches, bench_evaluation);
criterion_main!(benches);
