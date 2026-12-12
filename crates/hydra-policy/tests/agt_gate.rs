//! Phase 2.2 `evaluate_agt` gate integration tests (PRD §2, §4.3, §4.6
//! steps 1–3, §5 Phase 2.2).
//!
//! These tests exercise the Phase 2.2 surface built on the Phase 1.4 spike
//! adapter:
//!
//! - **T02 ordering**: an unregistered action type denies as
//!   `unknown_action` before AGT is consulted — even when AGT would
//!   allow it, and without consuming engine state (rate-limit counters).
//! - **Context construction**: the AGT condition context is built from
//!   the request params (top-level keys, nested values preserved).
//! - **§2 mapping**: `Allow`/`Deny`/`RequiresApproval`/`RateLimited`
//!   map onto Hydra decisions; an unloaded engine denies.
//! - **T05 (agt.yaml half)**: missing, empty, or invalid `agt.yaml`
//!   fails load (startup abort); `HydraConfig::load_agt` wires the
//!   `agt_policy` path to the adapter.

use std::path::PathBuf;

use hydra_core::{
    ActionRegistry, ActionRequest, ActionSchema, Decision, ParamKind, ParamSpec, RequestId,
};
use hydra_policy::{agt_context, AgtAdapter, AgtError, HydraConfig};

/// Capability gate profile: allow payments, deny shell, approve DB drops.
const PROFILE: &str = r#"
version: "1.0"
agent: hydra-test
policies:
  - name: payments-allowed
    type: capability
    allowed_actions:
      - "payment.create"
  - name: shell-denied
    type: capability
    denied_actions:
      - "shell:*"
  - name: db-approval
    type: approval
    actions:
      - "db.drop"
    min_approvals: 1
"#;

fn registry() -> ActionRegistry {
    let mut registry = ActionRegistry::new();
    for action_type in ["payment.create", "db.drop", "api.call"] {
        let mut schema = ActionSchema::new();
        schema.register("amount_minor", ParamSpec::required(ParamKind::Integer));
        schema.register("vendor", ParamSpec::required(ParamKind::Str));
        registry.register(action_type, schema);
    }
    registry
}

fn action(action_type: &str, params: serde_json::Value) -> ActionRequest {
    ActionRequest::new(
        RequestId::parse("gate-1").expect("valid request id"),
        action_type.to_owned(),
        params,
    )
    .expect("valid request params")
}

fn payment() -> ActionRequest {
    action(
        "payment.create",
        serde_json::json!({ "amount_minor": 1000, "vendor": "Acme" }),
    )
}

#[test]
fn unknown_type_denies_unknown_action_without_consulting_agt() {
    // T02: the registry check (§4.6 step 1) runs before AGT. The raw
    // engine would allow an unmatched action (spike characterization);
    // through the gate it must deny as unknown_action.
    let adapter = AgtAdapter::load_from_yaml(PROFILE).expect("valid profile must load");
    let verdict =
        adapter.evaluate_agt(&registry(), &action("unknown.thing", serde_json::json!({})));
    assert_eq!(verdict.decision, Decision::Deny);
    assert_eq!(verdict.reason.as_deref(), Some("unknown_action"));
}

#[test]
fn unknown_type_does_not_consume_rate_limit_counter() {
    // T02 ordering, engine-state half: an unknown type must not reach
    // the engine at all. With max_calls = 1, an unknown-type call in
    // between must not consume the single allowed call.
    let yaml = r#"
version: "1.0"
agent: hydra-test
policies:
  - name: api-rate
    type: rate_limit
    actions:
      - "api.call"
    max_calls: 1
    window: "60s"
"#;
    let adapter = AgtAdapter::load_from_yaml(yaml).expect("valid profile must load");
    let registry = registry();

    let unknown = adapter.evaluate_agt(&registry, &action("api.other", serde_json::json!({})));
    assert_eq!(unknown.decision, Decision::Deny);
    assert_eq!(unknown.reason.as_deref(), Some("unknown_action"));

    let first = adapter.evaluate_agt(
        &registry,
        &action(
            "api.call",
            serde_json::json!({ "amount_minor": 1, "vendor": "Acme" }),
        ),
    );
    assert_eq!(
        first.decision,
        Decision::Allow,
        "unknown call consumed the budget"
    );

    let second = adapter.evaluate_agt(
        &registry,
        &action(
            "api.call",
            serde_json::json!({ "amount_minor": 1, "vendor": "Acme" }),
        ),
    );
    assert_eq!(second.decision, Decision::Deny);
    let reason = second.reason.expect("rate-limit deny carries reason");
    assert!(reason.starts_with("agt_rate_limited"), "got: {reason}");
}

#[test]
fn registered_type_runs_through_param_derived_context() {
    // A conditioned deny rule fires only when the request params carry
    // the conditioned value — proof the context comes from the request.
    let yaml = r#"
version: "1.0"
agent: hydra-test
policies:
  - name: block-evil-vendor
    type: capability
    denied_actions: ["payment.create"]
    conditions:
      vendor: EvilCorp
  - name: payments-allowed
    type: capability
    allowed_actions: ["payment.create"]
"#;
    let adapter = AgtAdapter::load_from_yaml(yaml).expect("valid profile must load");
    let registry = registry();

    let blocked = adapter.evaluate_agt(
        &registry,
        &action(
            "payment.create",
            serde_json::json!({ "amount_minor": 100, "vendor": "EvilCorp" }),
        ),
    );
    assert_eq!(blocked.decision, Decision::Deny);
    let reason = blocked.reason.expect("deny carries AGT reason");
    assert!(reason.contains("block-evil-vendor"), "got: {reason}");

    let allowed = adapter.evaluate_agt(&registry, &payment());
    assert_eq!(allowed.decision, Decision::Allow);
}

#[test]
fn conditions_match_case_sensitively_through_the_gate() {
    // Pinned-engine semantics (verified Phase 1.4): keys and values are
    // case-sensitive, so a lowercase condition value never matches.
    let yaml = r#"
version: "1.0"
agent: hydra-test
policies:
  - name: deny-destructive-sql
    type: capability
    denied_actions: ["db.drop"]
    conditions:
      verb: drop
  - name: db-allowed
    type: capability
    allowed_actions: ["db.drop"]
"#;
    let adapter = AgtAdapter::load_from_yaml(yaml).expect("valid profile must load");
    let registry = registry();

    let upper = adapter.evaluate_agt(
        &registry,
        &action(
            "db.drop",
            serde_json::json!({ "amount_minor": 1, "vendor": "Acme", "verb": "DROP" }),
        ),
    );
    assert_eq!(
        upper.decision,
        Decision::Allow,
        "DROP must not match `drop`"
    );

    let lower = adapter.evaluate_agt(
        &registry,
        &action(
            "db.drop",
            serde_json::json!({ "amount_minor": 1, "vendor": "Acme", "verb": "drop" }),
        ),
    );
    assert_eq!(lower.decision, Decision::Deny);
}

#[test]
fn approval_maps_to_needs_approval_through_the_gate() {
    let adapter = AgtAdapter::load_from_yaml(PROFILE).expect("valid profile must load");
    let verdict = adapter.evaluate_agt(&registry(), &action("db.drop", serde_json::json!({})));
    assert_eq!(verdict.decision, Decision::NeedsApproval);
    let reason = verdict.reason.expect("approval carries AGT reason");
    assert!(reason.contains("db-approval"), "got: {reason}");
}

#[test]
fn unloaded_engine_denies_registered_type() {
    // Fail-closed: an adapter with no profile loaded denies even a
    // registered type (PRD §2, `agt_not_loaded`).
    let adapter = AgtAdapter::unloaded();
    let verdict = adapter.evaluate_agt(&registry(), &payment());
    assert_eq!(verdict.decision, Decision::Deny);
    assert_eq!(verdict.reason.as_deref(), Some("agt_not_loaded"));
}

#[test]
fn context_preserves_nested_params_and_integer_types() {
    // agt_context: top-level param keys become context keys; nested
    // objects/arrays are preserved for the engine's protocol facets,
    // and integer amounts stay exact integers (no float widening).
    let request = action(
        "payment.create",
        serde_json::json!({
            "amount_minor": 1000050,
            "vendor": "Acme",
            "sql": { "verb": "DROP", "table": "users" },
            "tags": ["a", "b"],
            "flag": true,
            "note": null,
        }),
    );
    let ctx = agt_context(&request);
    assert_eq!(
        ctx["amount_minor"],
        serde_yaml::Value::Number(1000050.into())
    );
    assert_eq!(ctx["vendor"], serde_yaml::Value::String("Acme".to_owned()));
    assert_eq!(ctx["flag"], serde_yaml::Value::Bool(true));
    assert_eq!(ctx["note"], serde_yaml::Value::Null);
    let sql = ctx["sql"].as_mapping().expect("nested object preserved");
    assert_eq!(
        sql.get(serde_yaml::Value::String("verb".to_owned())),
        Some(&serde_yaml::Value::String("DROP".to_owned()))
    );
    let tags = ctx["tags"].as_sequence().expect("array preserved");
    assert_eq!(tags.len(), 2);
}

#[test]
fn empty_profile_fails_closed_at_load() {
    // T05 (agt half), PRD §2 "missing, empty, or invalid": the pinned
    // engine accepts `policies: []` as loaded; the adapter must refuse.
    let err = AgtAdapter::load_from_yaml("version: \"1.0\"\nagent: hydra-test\npolicies: []\n")
        .err()
        .expect("empty profile must fail load");
    assert!(matches!(err, AgtError::EmptyProfile), "got {err:?}");

    let err = AgtAdapter::load_from_yaml("version: \"1.0\"\nagent: hydra-test\n")
        .err()
        .expect("profile without policies must fail load");
    assert!(matches!(err, AgtError::EmptyProfile), "got {err:?}");
}

#[test]
fn traversal_path_fails_closed_at_load() {
    // The adapter mirrors the engine's `..` rejection instead of letting
    // a traversal path resolve outside the policy directory.
    let err = AgtAdapter::load_from_file("../policies/agt.yaml")
        .err()
        .expect("traversal path must fail load");
    assert!(matches!(err, AgtError::Load(_)), "got {err:?}");
}

/// `AgtAdapter` is not `Debug` (the pinned engine type has no Debug
/// impl), so `unwrap_err` is unavailable; match the error out instead.
fn load_agt_err(result: Result<AgtAdapter, AgtError>) -> AgtError {
    match result {
        Ok(_) => panic!("expected load to fail, but it succeeded"),
        Err(e) => e,
    }
}

fn temp_dir(tag: &str) -> PathBuf {
    std::env::temp_dir().join(format!("hydra-agt-gate-{tag}-{}", std::process::id()))
}

fn config_with_agt_policy(agt_policy: &str) -> HydraConfig {
    let raw = format!(
        "version: 1\ndata_dir: ./.hydra\nhead_path: ./.hydra/head.json\nlisten: 127.0.0.1:8080\nagt_policy: {agt_policy}\nrules: policies/rules.yaml\nactions:\n  payment.create:\n    default: deny\n    connector: ledger\n    params:\n      amount_minor: {{ type: integer, required: true }}\n      vendor: {{ type: string, required: true }}\nconnectors:\n  ledger:\n    kind: mock\n    idempotent: true\n"
    );
    HydraConfig::parse(&raw).expect("config under test must parse")
}

#[test]
fn load_agt_loads_profile_from_config_path() {
    let dir = temp_dir("ok");
    std::fs::create_dir_all(&dir).expect("create temp dir");
    let agt_path = dir.join("agt.yaml");
    std::fs::write(&agt_path, PROFILE).expect("write temp policy");

    let config = config_with_agt_policy(agt_path.to_str().expect("utf-8 temp path"));
    let adapter = config.load_agt().expect("written profile must load");
    assert!(adapter.is_loaded());

    let verdict = adapter.evaluate_agt(&config.registry(), &payment());
    assert_eq!(verdict.decision, Decision::Allow);

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn load_agt_missing_file_aborts_startup() {
    // T05 (agt half): a configured-but-missing agt.yaml aborts startup.
    let config = config_with_agt_policy("/nonexistent/hydra-gate/agt.yaml");
    let err = load_agt_err(config.load_agt());
    assert!(matches!(err, AgtError::Load(_)), "got {err:?}");
}

#[test]
fn load_agt_empty_profile_aborts_startup() {
    // T05 (agt half): an empty profile aborts startup rather than
    // silently allowing every registered action.
    let dir = temp_dir("empty");
    std::fs::create_dir_all(&dir).expect("create temp dir");
    let agt_path = dir.join("agt.yaml");
    std::fs::write(
        &agt_path,
        "version: \"1.0\"\nagent: hydra-test\npolicies: []\n",
    )
    .expect("write temp policy");

    let config = config_with_agt_policy(agt_path.to_str().expect("utf-8 temp path"));
    let err = load_agt_err(config.load_agt());
    assert!(matches!(err, AgtError::EmptyProfile), "got {err:?}");

    let _ = std::fs::remove_dir_all(&dir);
}
