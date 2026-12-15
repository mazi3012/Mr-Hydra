//! Shared seeds/valdiation for the Phase 9.2 fuzz targets.
//!
//! Each target feeds raw bytes through `fuzz(input: &[u8])`. The input
//! surface is deliberately raw bytes (not structured `Arbitrary`):
//! libFuzzer mutates bytes, and our parsers take `&str`, so the target
//! converts lossily. Coverage-guided mutation then explores the same
//! space an attacker controls. A panic, abort, hang, or OOM in any
//! parser is the bug class 9.2 hunts — `Ok`/`Err` are both fine.

use std::sync::OnceLock;

use hydra_core::ActionRegistry;
use hydra_policy::{HydraConfig, Ruleset};

/// Lossy UTF-8 view of fuzz bytes. Invalid sequences become U+FFFD;
/// the parsers must still never panic on them.
#[must_use]
pub fn as_text(data: &[u8]) -> String {
    String::from_utf8_lossy(data).into_owned()
}

/// The starter `hydra.yaml` shape (mirrors the `hydra init` template
/// and the 9.1 bench stack). Used for the config seed corpus and to
/// build the registry/rules context the other parsers are checked
/// against.
pub const CONFIG_YAML: &str = r#"version: 1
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

/// The starter `policies/rules.yaml` shape (section 4.4 template).
pub const RULES_YAML: &str = r#"version: 1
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

/// The starter `policies/agt.yaml` shape (section 4.3 profile).
pub const AGT_YAML: &str = r#"version: "1.0"
agent: hydra
policies:
  - name: action-gate
    type: capability
    allowed_actions: ["payment.create"]
    denied_actions: ["shell:*"]
"#;

/// The strict action registry built from [`CONFIG_YAML`] — the same
/// registry `hydra check` validates against. Built once per process
/// (fuzz processes are long-lived); fallible only if the checked-in
/// seed drifts from the loader, which would be a loud setup panic.
#[must_use]
pub fn registry() -> &'static ActionRegistry {
    static REGISTRY: OnceLock<ActionRegistry> = OnceLock::new();
    REGISTRY.get_or_init(|| {
        HydraConfig::parse(CONFIG_YAML)
            .expect("starter config seed must parse")
            .registry()
    })
}

pub struct Stack {
    pub config: HydraConfig,
    pub rules: Ruleset,
}

/// The starter config + ruleset, used to check mutated rule documents
/// against a real cross-reference context (section 4.4 validation).
#[must_use]
pub fn stack() -> &'static Stack {
    static STACK: OnceLock<Stack> = OnceLock::new();
    STACK.get_or_init(|| {
        let config = HydraConfig::parse(CONFIG_YAML).expect("starter config seed must parse");
        let rules = Ruleset::parse(RULES_YAML, &config).expect("starter rules seed must parse");
        Stack { config, rules }
    })
}
