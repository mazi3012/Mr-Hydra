//! Strict `tests.yaml` loader and deterministic case runner for
//! `hydra test <tests.yaml>` (PRD §4.12, Phase 2.4).
//!
//! **Schema (owner-approved 2026-12-12):** PRD §4.12 requires
//! `hydra test` to "execute deterministic policy test cases" but never
//! defines the `tests.yaml` format, so the format below was proposed to
//! the owner and approved together with the Phase 2.4 plan. The loader
//! is strict — unknown keys at any level are a hard error, mirroring
//! the `hydra.yaml`/`rules.yaml` loaders, so a typo in an expectation
//! can never silently widen a test pass:
//!
//! ```yaml
//! version: 1
//! cases:
//!   - name: small-approved-payment
//!     action:
//!       request_id: test-1
//!       type: payment.create
//!       params: { amount_minor: 500000, currency: INR, vendor: Acme }
//!     expect:
//!       decision: allow          # allow | deny | needs_approval
//!       rule_id: normal-payment  # optional; omit to check decision only
//! ```
//!
//! Each case is evaluated through the exact request pipeline a live
//! action takes: the case `action` is JSON-serialized and run through
//! [`hydra_core::parse_action_request`] with the config registry
//! (§4.6 steps 1–2), then [`Ruleset::evaluate`](crate::rules::Ruleset::evaluate)
//! (§4.6 steps 3–7, static caps per §4.7). A case whose `action` fails
//! parsing expects `deny` with `rule_id: invalid_action`; an
//! unregistered action `type` expects `deny` with
//! `rule_id: unknown_action` (§4.6 steps 1–2). Any other evaluation
//! fault denies as `rule_error` (§4.6 step 6) via the rules engine.
//!
//! The loader lives in this crate because PRD §3.1 confines
//! `serde_yaml` to `hydra-policy`; the CLI only drives
//! [`run_test_file`] and reports the [`TestReport`].

use std::collections::HashSet;
use std::path::Path;

use hydra_core::{parse_action_request, ActionRequest, Decision};
use serde::Deserialize;
use thiserror::Error;

use crate::agt::AgtAdapter;
use crate::config::{scan_yaml_duplicates, HydraConfig};
use crate::rules::{rule_set_hash, Ruleset};

/// `rule_id` reported when a test case's `action` fails strict parsing
/// (§4.6 step 2). Mirrors the daemon decision contract.
pub const RULE_ID_INVALID_ACTION: &str = "invalid_action";
/// `rule_id` reported for an unregistered action `type` (§4.6 step 1).
pub const RULE_ID_UNKNOWN_ACTION: &str = "unknown_action";

/// Hard error from the `tests.yaml` loader.
#[derive(Debug, Error)]
pub enum TestFileError {
    #[error("tests file error: {0}")]
    Io(#[from] std::io::Error),

    #[error("invalid tests.yaml at {where_}: {message}")]
    Invalid { where_: String, message: String },

    #[error("invalid tests.yaml YAML: {0}")]
    Yaml(#[from] serde_yaml::Error),
}

fn invalid(where_: &str, message: impl Into<String>) -> TestFileError {
    TestFileError::Invalid {
        where_: where_.to_owned(),
        message: message.into(),
    }
}

/// Strict raw `tests.yaml` document. `deny_unknown_fields` makes any
/// unrecognized key a hard error at every derived mapping level.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawTestFile {
    version: u32,
    cases: Vec<RawCase>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawCase {
    name: String,
    action: RawAction,
    expect: RawExpect,
}

/// The `action` block of a case. Only the shape is pinned here; the
/// value is re-serialized to JSON and run through the strict §4.1
/// parser, which owns every request validation rule (unknown fields,
/// `_minor` units, schema checks).
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawAction {
    request_id: String,
    #[serde(rename = "type")]
    type_: String,
    params: serde_yaml::Value,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawExpect {
    decision: String,
    #[serde(default)]
    rule_id: Option<String>,
}

/// One parsed, validated test case ready to run.
#[derive(Debug, Clone, PartialEq)]
pub struct TestCase {
    name: String,
    action: RawActionParts,
    expected_decision: Decision,
    expected_rule_id: Option<String>,
}

/// The validated `action` block of a [`TestCase`], kept in JSON form
/// so the case runs through the real §4.1 parser.
#[derive(Debug, Clone, PartialEq)]
pub struct RawActionParts {
    request_id: String,
    action_type: String,
    params: serde_json::Value,
}

impl TestCase {
    /// The case name (unique within the file).
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    /// The expected decision.
    #[must_use]
    pub const fn expected_decision(&self) -> Decision {
        self.expected_decision
    }

    /// The expected decisive `rule_id`, when the case pins one.
    #[must_use]
    pub fn expected_rule_id(&self) -> Option<&str> {
        self.expected_rule_id.as_deref()
    }

    /// The case action's `request_id` (feeds the strict parser when
    /// the case is re-serialized, e.g. by the Phase 9.2 fuzz target).
    #[must_use]
    pub fn request_id(&self) -> &str {
        &self.action.request_id
    }

    /// The case action's type string (§4.6 step 1 checks it against
    /// the registry).
    #[must_use]
    pub fn action_type(&self) -> &str {
        &self.action.action_type
    }

    /// The case action's params, converted to JSON by the loader.
    #[must_use]
    pub fn params(&self) -> &serde_json::Value {
        &self.action.params
    }
}

/// Outcome of running one [`TestCase`].
#[derive(Debug, Clone)]
pub struct CaseOutcome {
    /// The case that ran.
    pub name: String,
    /// Whether the evaluation matched the expectation.
    pub passed: bool,
    /// The decision the pipeline produced.
    pub actual_decision: Decision,
    /// The decisive `rule_id` the pipeline produced.
    pub actual_rule_id: String,
    /// Human-readable mismatch detail when `passed` is `false`.
    pub detail: Option<String>,
}

/// Aggregate result of a `tests.yaml` run.
#[derive(Debug, Clone)]
pub struct TestReport {
    /// Per-case outcomes, in file order.
    pub outcomes: Vec<CaseOutcome>,
    /// `rule_set_hash` of the loaded config+policies (§5 Phase 2.3).
    pub rule_set_hash: String,
}

impl TestReport {
    /// Number of cases that passed.
    #[must_use]
    pub fn passed(&self) -> usize {
        self.outcomes.iter().filter(|o| o.passed).count()
    }

    /// Number of cases that failed.
    #[must_use]
    pub fn failed(&self) -> usize {
        self.outcomes.len() - self.passed()
    }

    /// Whether every case passed. The loader rejects empty case
    /// lists, so this is never vacuously true via [`run_test_file`].
    #[must_use]
    pub fn all_passed(&self) -> bool {
        self.failed() == 0
    }
}

fn parse_expected_decision(where_: &str, raw: &str) -> Result<Decision, TestFileError> {
    match raw {
        "allow" => Ok(Decision::Allow),
        "deny" => Ok(Decision::Deny),
        "needs_approval" => Ok(Decision::NeedsApproval),
        other => Err(invalid(
            where_,
            format!(
                "unknown expected decision {other:?} (expected allow, deny, or needs_approval)"
            ),
        )),
    }
}

fn yaml_to_json(value: &serde_yaml::Value) -> Result<serde_json::Value, TestFileError> {
    fn convert(
        where_: &str,
        value: &serde_yaml::Value,
    ) -> Result<serde_json::Value, TestFileError> {
        use serde_json::{Map, Value as JsonValue};
        use serde_yaml::Value as YamlValue;
        match value {
            YamlValue::Null => Ok(JsonValue::Null),
            YamlValue::Bool(b) => Ok(JsonValue::Bool(*b)),
            YamlValue::Number(n) => {
                if let Some(i) = n.as_i64() {
                    // Preserve strict integer precision for the §4.1
                    // `_minor` checks; canonicalization normalizes
                    // through f64 later, exactly as for live requests.
                    Ok(JsonValue::Number(i.into()))
                } else if let Some(u) = n.as_u64() {
                    Ok(JsonValue::Number(u.into()))
                } else if let Some(f) = n.as_f64() {
                    let number = serde_json::Number::from_f64(f)
                        .ok_or_else(|| invalid(where_, "non-finite number in test case params"))?;
                    Ok(JsonValue::Number(number))
                } else {
                    Err(invalid(where_, "unsupported number in test case params"))
                }
            }
            YamlValue::String(s) => Ok(JsonValue::String(s.clone())),
            YamlValue::Sequence(items) => items
                .iter()
                .map(|item| convert(where_, item))
                .collect::<Result<Vec<_>, _>>()
                .map(JsonValue::Array),
            YamlValue::Mapping(map) => {
                let mut out = Map::new();
                for (key, val) in map {
                    let YamlValue::String(key) = key else {
                        return Err(invalid(where_, "test case params keys must be strings"));
                    };
                    out.insert(key.clone(), convert(where_, val)?);
                }
                Ok(JsonValue::Object(out))
            }
            YamlValue::Tagged(tagged) => convert(where_, &tagged.value),
        }
    }
    convert("cases[].action.params", value)
}

/// Parse and strictly validate a `tests.yaml` document.
pub fn parse_test_file(raw: &str) -> Result<Vec<TestCase>, TestFileError> {
    // `serde_yaml` silently overwrites duplicate keys in a mapping;
    // reject them up front (same scanner as `hydra.yaml`, Phase 2.1).
    scan_yaml_duplicates(raw).map_err(|message| invalid("tests.yaml", message))?;
    let parsed: RawTestFile = serde_yaml::from_str(raw)?;
    if parsed.version != 1 {
        return Err(invalid(
            "version",
            format!(
                "unsupported tests.yaml version {} (expected 1)",
                parsed.version
            ),
        ));
    }
    if parsed.cases.is_empty() {
        return Err(invalid("cases", "at least one test case is required"));
    }
    let mut seen: HashSet<String> = HashSet::new();
    let mut cases = Vec::with_capacity(parsed.cases.len());
    for (index, case) in parsed.cases.into_iter().enumerate() {
        let where_ = format!("cases[{index}]");
        if case.name.trim().is_empty() {
            return Err(invalid(&where_, "case name must not be empty"));
        }
        if !seen.insert(case.name.clone()) {
            return Err(invalid(
                &where_,
                format!("duplicate test case name {:?}", case.name),
            ));
        }
        let expected_decision =
            parse_expected_decision(&format!("{where_}.expect.decision"), &case.expect.decision)?;
        if let Some(rule_id) = &case.expect.rule_id {
            if rule_id.trim().is_empty() {
                return Err(invalid(
                    &format!("{where_}.expect.rule_id"),
                    "rule_id must not be empty when present",
                ));
            }
        }
        let params = yaml_to_json(&case.action.params)?;
        if !params.is_object() {
            return Err(invalid(
                &format!("{where_}.action.params"),
                "params must be a mapping",
            ));
        }
        cases.push(TestCase {
            name: case.name,
            action: RawActionParts {
                request_id: case.action.request_id,
                action_type: case.action.type_,
                params,
            },
            expected_decision,
            expected_rule_id: case.expect.rule_id,
        });
    }
    Ok(cases)
}

/// Load a `tests.yaml` file from disk and validate it.
pub fn load_test_file(path: impl AsRef<Path>) -> Result<Vec<TestCase>, TestFileError> {
    let raw = std::fs::read_to_string(path.as_ref())?;
    parse_test_file(&raw)
}

/// Run one validated case through the strict pipeline (§4.6 steps
/// 1–2 via the parser, steps 3–7 via [`Ruleset::evaluate`]).
fn run_case(
    case: &TestCase,
    config: &HydraConfig,
    agt: &AgtAdapter,
    rules: &Ruleset,
) -> CaseOutcome {
    let registry = config.registry();
    let (actual_decision, actual_rule_id) = match evaluate_case_action(&case.action, &registry) {
        Case::Parsed(action) => {
            let eval = rules.evaluate(config, agt, &action);
            (eval.decision, eval.rule_id)
        }
        Case::InvalidAction => (Decision::Deny, RULE_ID_INVALID_ACTION.to_owned()),
        Case::UnknownAction => (Decision::Deny, RULE_ID_UNKNOWN_ACTION.to_owned()),
    };
    let decision_ok = actual_decision == case.expected_decision;
    let rule_ok = case
        .expected_rule_id
        .as_deref()
        .map_or(true, |expected| expected == actual_rule_id);
    let passed = decision_ok && rule_ok;
    let detail = if passed {
        None
    } else {
        let mut parts = Vec::new();
        if !decision_ok {
            parts.push(format!(
                "expected decision {}, got {}",
                case.expected_decision.as_str(),
                actual_decision.as_str()
            ));
        }
        if !rule_ok {
            parts.push(format!(
                "expected rule_id {:?}, got {:?}",
                case.expected_rule_id.as_deref().unwrap_or_default(),
                actual_rule_id
            ));
        }
        Some(parts.join("; "))
    };
    CaseOutcome {
        name: case.name.clone(),
        passed,
        actual_decision,
        actual_rule_id,
        detail,
    }
}

enum Case {
    Parsed(ActionRequest),
    InvalidAction,
    UnknownAction,
}

/// §4.6 steps 1–2 for one case action: serialize the validated parts
/// back to JSON and run the strict parser with the registry. The
/// parser returns unregistered types as-is (step 1 is the caller's
/// check); a parse failure is a step-2 `invalid_action`.
fn evaluate_case_action(action: &RawActionParts, registry: &hydra_core::ActionRegistry) -> Case {
    let body = serde_json::json!({
        "request_id": action.request_id,
        "type": action.action_type,
        "params": action.params,
    })
    .to_string();
    match parse_action_request(&body, Some(registry)) {
        Ok(parsed) => {
            if registry.contains(parsed.action_type()) {
                Case::Parsed(parsed)
            } else {
                Case::UnknownAction
            }
        }
        Err(_) => Case::InvalidAction,
    }
}

/// Load `tests.yaml` at `path`, run every case against the loaded
/// config+policies, and return the aggregate report.
///
/// # Errors
/// Returns [`TestFileError`] if the file cannot be read or fails
/// strict validation. Evaluation faults never surface as errors —
/// they deny (`rule_error`, §4.6 step 6) inside the rules engine.
pub fn run_test_file(
    path: impl AsRef<Path>,
    config: &HydraConfig,
    agt: &AgtAdapter,
    rules: &Ruleset,
) -> Result<TestReport, TestFileError> {
    let cases = load_test_file(path)?;
    let mut outcomes = Vec::with_capacity(cases.len());
    for case in &cases {
        outcomes.push(run_case(case, config, agt, rules));
    }
    // `rule_set_hash` fails closed when AGT is unloaded (T05); a
    // caller that loaded properly always succeeds here.
    let hash = rule_set_hash(config, agt, rules).map_err(|source| TestFileError::Invalid {
        where_: "rule_set_hash".to_owned(),
        message: source.to_string(),
    })?;
    Ok(TestReport {
        outcomes,
        rule_set_hash: hash,
    })
}
