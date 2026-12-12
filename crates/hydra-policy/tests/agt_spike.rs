//! Phase 1.4 AGT spike integration tests (PRD §2, §4.3, §5).
//!
//! Written against the **real** pinned `agentmesh = "=4.0.0"` API
//! (verified against its source, 2026-12-12), not the provisional §2
//! shapes. These tests pin the behaviors Phase 2.2 will build on:
//!
//! - `load_from_yaml` / `load_from_file` are the load paths; invalid
//!   YAML and missing files are hard errors (fail-closed-on-invalid /
//!   fail-closed-on-missing, T05 direction).
//! - `evaluate` is infallible and returns `PolicyDecision` directly.
//! - The raw engine is fail-open (no profile → Allow; no rule match →
//!   Allow); the adapter guards the unloaded case to Deny. The Phase 2.2
//!   `evaluate_agt` gate (`tests/agt_gate.rs`) adds the §4.6 step-1
//!   registry check before AGT is consulted (T02).
//! - Context conditions match case-sensitively (equality / sequence
//!   membership) against an optional `serde_yaml::Value` map.

use std::collections::HashMap;

use hydra_core::{ActionRequest, Decision, RequestId};
use hydra_policy::{AgtAdapter, AgtError};

/// A policy in the real agentmesh 4.0.0 profile schema.
const PROFILE: &str = r#"
version: "1.0"
agent: hydra-spike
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

fn action(action_type: &str) -> ActionRequest {
    ActionRequest::new(
        RequestId::parse("spike-1").expect("valid request id"),
        action_type.to_owned(),
        serde_json::json!({}),
    )
    .expect("empty params object is valid")
}

#[test]
fn full_profile_loads_and_allows_listed_action() {
    let adapter = AgtAdapter::load_from_yaml(PROFILE).expect("valid profile must load");
    assert!(adapter.is_loaded());
    let verdict = adapter.evaluate(&action("payment.create"), None);
    assert_eq!(verdict.decision, Decision::Allow);
    assert_eq!(verdict.reason, None);
}

#[test]
fn denied_action_maps_to_deny_with_reason() {
    let adapter = AgtAdapter::load_from_yaml(PROFILE).expect("valid profile must load");
    let verdict = adapter.evaluate(&action("shell:rm"), None);
    assert_eq!(verdict.decision, Decision::Deny);
    let reason = verdict.reason.expect("deny carries AGT reason");
    assert!(
        reason.contains("shell-denied"),
        "reason should name the rule, got: {reason}"
    );
}

#[test]
fn approval_action_maps_to_needs_approval() {
    let adapter = AgtAdapter::load_from_yaml(PROFILE).expect("valid profile must load");
    let verdict = adapter.evaluate(&action("db.drop"), None);
    assert_eq!(verdict.decision, Decision::NeedsApproval);
    let reason = verdict.reason.expect("approval carries AGT reason");
    assert!(
        reason.contains("db-approval"),
        "reason should name the rule, got: {reason}"
    );
}

#[test]
fn context_conditions_match_case_sensitively() {
    // Real 4.0.0 condition semantics: equality against the context map,
    // sequence expected-value = membership; keys/values case-sensitive.
    let yaml = r#"
version: "1.0"
agent: hydra-spike
policies:
  - name: deny-destructive-sql
    type: capability
    denied_actions: ["*"]
    conditions:
      sql.verb: [DROP, TRUNCATE, DELETE]
"#;
    let adapter = AgtAdapter::load_from_yaml(yaml).expect("valid profile must load");

    let mut ctx: HashMap<String, serde_yaml::Value> = HashMap::new();
    ctx.insert(
        "sql.verb".to_owned(),
        serde_yaml::Value::String("DROP".to_owned()),
    );
    let verdict = adapter.evaluate(&action("db.query"), Some(&ctx));
    assert_eq!(verdict.decision, Decision::Deny);

    // Lowercase does not match (case-sensitive) -> rule skipped -> Allow.
    ctx.insert(
        "sql.verb".to_owned(),
        serde_yaml::Value::String("drop".to_owned()),
    );
    let verdict = adapter.evaluate(&action("db.query"), Some(&ctx));
    assert_eq!(verdict.decision, Decision::Allow);

    // No context at all -> conditioned rule cannot match -> Allow.
    let verdict = adapter.evaluate(&action("db.query"), None);
    assert_eq!(verdict.decision, Decision::Allow);
}

/// Extract the error from a failed load without requiring
/// `AgtAdapter: Debug` (`unwrap_err` would demand it; the pinned
/// engine type intentionally has no Debug impl).
fn load_err(result: Result<AgtAdapter, AgtError>) -> AgtError {
    match result {
        Ok(_) => panic!("expected load to fail, but it succeeded"),
        Err(e) => e,
    }
}

#[test]
fn invalid_yaml_fails_closed_at_load() {
    let err = load_err(AgtAdapter::load_from_yaml("version: [unclosed"));
    assert!(matches!(err, AgtError::Load(_)), "got {err:?}");
}

#[test]
fn wrong_schema_fails_closed_at_load() {
    // The old provisional §4.3 shape (fail_mode/tools) is not a valid
    // agentmesh 4.0.0 profile and must be rejected, not silently loaded.
    let yaml = "fail_mode: deny\ntools:\n  - name: payment.create\n    requires_approval: true\n";
    let err = load_err(AgtAdapter::load_from_yaml(yaml));
    assert!(matches!(err, AgtError::Load(_)), "got {err:?}");
}

#[test]
fn missing_policy_file_fails_closed_at_load() {
    let err = load_err(AgtAdapter::load_from_file(
        "/nonexistent/hydra-spike/agt.yaml",
    ));
    assert!(matches!(err, AgtError::Load(_)), "got {err:?}");
}

#[test]
fn unloaded_adapter_denies_everything() {
    // The raw 4.0.0 engine allows everything with no profile loaded;
    // the adapter must convert that fail-open default into Deny.
    let adapter = AgtAdapter::unloaded();
    assert!(!adapter.is_loaded());
    let verdict = adapter.evaluate(&action("payment.create"), None);
    assert_eq!(verdict.decision, Decision::Deny);
    assert_eq!(verdict.reason.as_deref(), Some("agt_not_loaded"));
}

#[test]
fn loaded_profile_fallthrough_characterization() {
    // Characterization (verified 4.0.0 behavior): with a profile loaded,
    // an action no rule matches falls through to Allow at the AGT layer.
    // Hydra's action registry (§4.6 step 1) denies unregistered types
    // before AGT runs — Phase 2.2 must keep that ordering (T02).
    let adapter = AgtAdapter::load_from_yaml(PROFILE).expect("valid profile must load");
    let verdict = adapter.evaluate(&action("unknown.thing"), None);
    assert_eq!(verdict.decision, Decision::Allow);
}

#[test]
fn rate_limited_maps_to_deny_with_retry_reason() {
    let yaml = r#"
version: "1.0"
agent: hydra-spike
policies:
  - name: api-rate
    type: rate_limit
    actions:
      - "api.call"
    max_calls: 1
    window: "60s"
"#;
    let adapter = AgtAdapter::load_from_yaml(yaml).expect("valid profile must load");
    let first = adapter.evaluate(&action("api.call"), None);
    assert_eq!(first.decision, Decision::Allow);
    let second = adapter.evaluate(&action("api.call"), None);
    assert_eq!(second.decision, Decision::Deny);
    let reason = second.reason.expect("rate-limit deny carries reason");
    assert!(reason.starts_with("agt_rate_limited"), "got: {reason}");
}

#[test]
fn load_from_file_roundtrip() {
    let dir = std::env::temp_dir().join(format!("hydra-agt-spike-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("create temp dir");
    let path = dir.join("agt.yaml");
    std::fs::write(&path, PROFILE).expect("write temp policy");
    let adapter = AgtAdapter::load_from_file(path.to_str().expect("utf-8 temp path"))
        .expect("written profile must load");
    assert!(adapter.is_loaded());
    let verdict = adapter.evaluate(&action("payment.create"), None);
    assert_eq!(verdict.decision, Decision::Allow);
    let _ = std::fs::remove_dir_all(&dir);
}
