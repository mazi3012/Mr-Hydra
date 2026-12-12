//! Hydra rules & caps engine (`policies/rules.yaml`, PRD §4.4) and
//! `rule_set_hash` (§5 Phase 2.3).
//!
//! Phase 2.3 implements the Hydra half of the §4.6 decision path:
//! step 4 (rules), step 5 (static caps — Phase 3/4 own the transactional
//! SQLite reservation check), step 6 (`rule_error` faults, T24), and
//! step 7 (sanitization, T04). Steps 1–3 live in `hydra-core`'s parser
//! and [`crate::agt::AgtAdapter::evaluate_agt`]; [`Ruleset::evaluate`]
//! composes them in §4.6 order.
//!
//! **Precedence (owner decision, 2026-12-12):** §4.6 step 4 governs —
//! any deny > any require_approval (AGT or Hydra) > any allow > the
//! action's `default:`. The reported `rule_id`/`reason`/`llm_reason`
//! come from the first matched rule carrying the *decisive* effect in
//! evaluation order, falling back to the special ids `agt`,
//! `cap:<cap-id>`, or `default` when no Hydra rule is decisive. This
//! resolves the §4.4 "first matching rule wins" text against §4.6's
//! precedence list: priority still orders `matched_rules` and picks
//! among rules with the same decisive effect, but a lower-priority
//! allow never masks a require_approval, and a deny always wins.
//!
//! **Fail closed:** any rule fault (missing optional field, type
//! mismatch, unknown context list) denies as `rule_error` (§4.6 step 6);
//! any loader error aborts startup (T05).

use std::collections::HashSet;
use std::path::Path;

use hydra_core::{hash_of, ActionRequest, Decision, MinorUnit, ParamKind};
use serde::Deserialize;
use serde_json::{json, Value as JsonValue};
use thiserror::Error;

use crate::agt::AgtAdapter;
use crate::config::{scan_yaml_duplicates, HydraConfig};

/// Special `rule_id` values (§4.5/§4.6) for outcomes no Hydra rule names.
pub const RULE_ID_AGT: &str = "agt";
/// `rule_id` for the action-`default:` fallback (§4.6 step 4).
pub const RULE_ID_DEFAULT: &str = "default";
/// `rule_id` for evaluation faults (§4.6 step 6, T24).
pub const RULE_ID_ERROR: &str = "rule_error";

/// Prefix of the `rule_id` reported when a cap deny decides (§4.6 step 5).
pub const RULE_ID_CAP_PREFIX: &str = "cap:";

/// Maximum rendered `reason` length in characters (§4.6 step 7, T04).
pub const MAX_REASON_CHARS: usize = 200;

/// Safe `llm_reason` constants (§4.4 fallback).
pub const LLM_REASON_BLOCKED: &str = "Blocked by policy";
/// Safe `llm_reason` for allows (§4.4 fallback).
pub const LLM_REASON_ALLOWED: &str = "Allowed";

/// Hard startup/evaluation error from the `rules.yaml` loader (§4.4).
#[derive(Debug, Error)]
pub enum RulesError {
    #[error("rules file error: {0}")]
    Io(#[from] std::io::Error),

    #[error("invalid rules.yaml at {where_}: {message}")]
    Invalid { where_: String, message: String },

    #[error("invalid rules.yaml YAML: {0}")]
    Yaml(#[from] serde_yaml::Error),

    /// Canonicalization failed while computing `rule_set_hash`
    /// (unreachable for plain string inputs; fail closed regardless).
    #[error("rule_set_hash canonicalization failed: {0}")]
    Canonicalize(#[from] hydra_core::CanonicalizeError),

    /// `rule_set_hash` needs the exact AGT profile bytes, but the
    /// adapter has no profile loaded (fail closed, T05).
    #[error("rule_set_hash requires a loaded AGT profile")]
    AgtNotLoaded,

    /// An evaluation fault (§4.6 step 6) — surfaced to callers that
    /// insist on errors; [`Ruleset::evaluate`] maps it to a deny.
    #[error("rule evaluation fault: {0}")]
    RuleFault(String),
}

fn invalid(where_: &str, message: impl Into<String>) -> RulesError {
    RulesError::Invalid {
        where_: where_.to_owned(),
        message: message.into(),
    }
}

// ---------------------------------------------------------------------
// Raw `rules.yaml` document (§4.4). `deny_unknown_fields` rejects any
// unrecognized key at every derived mapping level — an operator typo
// must never silently widen policy.
// ---------------------------------------------------------------------

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawRuleset {
    version: u32,
    #[serde(default)]
    rules: Vec<RawRule>,
    #[serde(default)]
    caps: Vec<RawCap>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawRule {
    id: String,
    applies_to: String,
    priority: i64,
    when: RawWhen,
    effect: String,
    message: String,
    #[serde(default)]
    llm_message: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawWhen {
    all: Vec<RawCondition>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawCondition {
    field: String,
    op: String,
    #[serde(default)]
    value: Option<serde_json::Value>,
    #[serde(default)]
    value_from: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawCap {
    id: String,
    applies_to: String,
    sum: String,
    window: String,
    limit: u64,
    #[serde(default)]
    currency: Option<String>,
    message: String,
}

// ---------------------------------------------------------------------
// Validated model.
// ---------------------------------------------------------------------

/// One comparison operator (§4.4). No arbitrary expression language.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Op {
    Eq,
    Ne,
    Gt,
    Gte,
    Lt,
    Lte,
    In,
    NotIn,
}

impl Op {
    fn parse(where_: &str, raw: &str) -> Result<Self, RulesError> {
        match raw {
            "eq" => Ok(Self::Eq),
            "ne" => Ok(Self::Ne),
            "gt" => Ok(Self::Gt),
            "gte" => Ok(Self::Gte),
            "lt" => Ok(Self::Lt),
            "lte" => Ok(Self::Lte),
            "in" => Ok(Self::In),
            "not_in" => Ok(Self::NotIn),
            other => Err(invalid(
                where_,
                format!("unknown op {other:?} (expected eq, ne, gt, gte, lt, lte, in, or not_in)"),
            )),
        }
    }

    const fn is_ordering(self) -> bool {
        matches!(self, Self::Gt | Self::Gte | Self::Lt | Self::Lte)
    }
}

/// One validated `when.all` condition (§4.4): a top-level `params.<name>`
/// field compared against a literal `value` or a `context.<name>` list.
#[derive(Debug, Clone, PartialEq)]
pub struct Condition {
    /// Param name (the `params.` prefix stripped at load).
    pub field: String,
    pub op: Op,
    /// Literal comparison value (mutually exclusive with `value_from`).
    pub value: Option<JsonValue>,
    /// Context list name (the `context.` prefix stripped at load).
    pub value_from: Option<String>,
}

/// One validated Hydra rule (§4.4).
#[derive(Debug, Clone, PartialEq)]
pub struct Rule {
    pub id: String,
    pub applies_to: String,
    /// Lower evaluates first (§4.4); signed so operators can use
    /// negative priorities for urgent rules.
    pub priority: i64,
    pub conditions: Vec<Condition>,
    pub effect: Decision,
    /// `reason` template; `{params.<name>}` placeholders render from the
    /// request, then sanitization applies (§4.6 step 7).
    pub message: String,
    /// Optional `llm_reason` text (§4.4). Rendered *without* param
    /// substitution — request values never reach `llm_reason` (T04).
    pub llm_message: Option<String>,
}

/// One validated spend cap (§4.4/§4.7).
#[derive(Debug, Clone, PartialEq)]
pub struct Cap {
    pub id: String,
    pub applies_to: String,
    /// Param name summed by the cap (the `params.` prefix stripped).
    pub sum: String,
    /// Rolling window length in seconds (`24h` → 86400).
    pub window_secs: u64,
    /// Limit in minor units (§4.4 `limit`); static check denies iff the
    /// action amount alone exceeds it (§4.7 empty-window semantics).
    pub limit: MinorUnit,
    /// Currency scope; `None` covers only currencies not covered by any
    /// currency-scoped cap for the same `applies_to`/`sum` pair (§4.4).
    pub currency: Option<String>,
    pub message: String,
}

/// A validated `rules.yaml` document (§4.4), ready for evaluation.
/// Rules are stored in evaluation order — (`priority` ASC, `id` ASC).
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Ruleset {
    rules: Vec<Rule>,
    caps: Vec<Cap>,
    /// Exact source bytes; hashed into `rule_set_hash` (Phase 2.3).
    raw_yaml: String,
}

impl Ruleset {
    /// Parse and validate a `rules.yaml` document from a string,
    /// cross-checked against `config` (registered `applies_to` types,
    /// declared `params.*` fields, existing `context.<name>` lists).
    ///
    /// # Errors
    /// Returns [`RulesError`] on any malformed YAML, unknown key,
    /// duplicate mapping key, bad version/op/effect, ambiguous
    /// condition (`value` and `value_from` both/neither set), or
    /// cross-reference to something `hydra.yaml` does not declare.
    /// All errors abort startup (T05).
    pub fn parse(raw: &str, config: &HydraConfig) -> Result<Self, RulesError> {
        // `serde_yaml` silently overwrites duplicate keys in a mapping;
        // reject them up front (same scanner as `hydra.yaml`, Phase 2.1).
        scan_yaml_duplicates(raw).map_err(|message| RulesError::Invalid {
            where_: "rules.yaml".to_owned(),
            message,
        })?;
        let raw_set: RawRuleset = serde_yaml::from_str(raw)?;
        Self::validate(raw_set, config, raw)
    }

    /// Load, parse, and validate `rules.yaml` from disk (§4.4).
    ///
    /// # Errors
    /// Returns [`RulesError`] if the file cannot be read or fails
    /// [`Self::parse`] validation (T05).
    pub fn load_from_file(
        path: impl AsRef<Path>,
        config: &HydraConfig,
    ) -> Result<Self, RulesError> {
        let raw = std::fs::read_to_string(path.as_ref())?;
        Self::parse(&raw, config)
    }

    /// All rules, in evaluation order (`priority` ASC, `id` ASC).
    #[must_use]
    pub fn rules(&self) -> &[Rule] {
        &self.rules
    }

    /// All caps, in `id` order.
    #[must_use]
    pub fn caps(&self) -> &[Cap] {
        &self.caps
    }

    /// The exact `rules.yaml` source bytes this set was parsed from.
    #[must_use]
    pub fn raw_yaml(&self) -> &str {
        &self.raw_yaml
    }

    fn validate(raw: RawRuleset, config: &HydraConfig, raw_yaml: &str) -> Result<Self, RulesError> {
        if raw.version != 1 {
            return Err(invalid(
                "version",
                format!("unsupported rules version {} (expected 1)", raw.version),
            ));
        }

        let mut rules: Vec<Rule> = Vec::with_capacity(raw.rules.len());
        let mut seen_rule_ids: HashSet<String> = HashSet::new();
        for raw_rule in raw.rules {
            let where_ = format!("rules.{}", raw_rule.id);
            if !seen_rule_ids.insert(raw_rule.id.clone()) {
                return Err(invalid(&where_, "duplicate rule id"));
            }
            let registered = config
                .registered_action(&raw_rule.applies_to)
                .ok_or_else(|| {
                    invalid(
                        &where_,
                        format!(
                            "applies_to {:?} is not a registered action type in hydra.yaml",
                            raw_rule.applies_to
                        ),
                    )
                })?;
            let effect = parse_effect(&where_, &raw_rule.effect)?;
            let conditions = raw_rule
                .when
                .all
                .into_iter()
                .enumerate()
                .map(|(index, cond)| {
                    let cwhere = format!("{where_}.when.all[{index}]");
                    validate_condition(&cwhere, cond, registered, config)
                })
                .collect::<Result<Vec<_>, _>>()?;
            rules.push(Rule {
                id: raw_rule.id,
                applies_to: raw_rule.applies_to,
                priority: raw_rule.priority,
                conditions,
                effect,
                message: raw_rule.message,
                llm_message: raw_rule.llm_message,
            });
        }
        // §4.4 evaluation order: priority ASC, ties by id ASC.
        rules.sort_by(|a, b| a.priority.cmp(&b.priority).then_with(|| a.id.cmp(&b.id)));

        let mut caps: Vec<Cap> = Vec::with_capacity(raw.caps.len());
        let mut seen_cap_ids: HashSet<String> = HashSet::new();
        for raw_cap in raw.caps {
            let where_ = format!("caps.{}", raw_cap.id);
            if !seen_cap_ids.insert(raw_cap.id.clone()) {
                return Err(invalid(&where_, "duplicate cap id"));
            }
            let registered = config
                .registered_action(&raw_cap.applies_to)
                .ok_or_else(|| {
                    invalid(
                        &where_,
                        format!(
                            "applies_to {:?} is not a registered action type in hydra.yaml",
                            raw_cap.applies_to
                        ),
                    )
                })?;
            let sum = param_name(&where_, "sum", &raw_cap.sum)?;
            let spec = registered.schema.param(&sum).ok_or_else(|| {
                invalid(
                    &where_,
                    format!(
                        "sum references undeclared param {sum:?} of {:?}",
                        raw_cap.applies_to
                    ),
                )
            })?;
            if spec.kind() != ParamKind::Integer {
                return Err(invalid(
                    &where_,
                    format!(
                        "sum param {sum:?} must be declared integer (minor units), got {:?}",
                        spec.kind()
                    ),
                ));
            }
            let window_secs = parse_window(&where_, &raw_cap.window)?;
            let limit = MinorUnit::from_u64(raw_cap.limit).map_err(|e| {
                invalid(
                    &where_,
                    format!(
                        "limit {} is not a valid minor-unit amount: {e}",
                        raw_cap.limit
                    ),
                )
            })?;
            caps.push(Cap {
                id: raw_cap.id,
                applies_to: raw_cap.applies_to,
                sum,
                window_secs,
                limit,
                currency: raw_cap.currency,
                message: raw_cap.message,
            });
        }
        caps.sort_by(|a, b| a.id.cmp(&b.id));

        Ok(Self {
            rules,
            caps,
            raw_yaml: raw_yaml.to_owned(),
        })
    }
}

fn parse_effect(where_: &str, raw: &str) -> Result<Decision, RulesError> {
    match raw {
        "allow" => Ok(Decision::Allow),
        "deny" => Ok(Decision::Deny),
        "require_approval" | "needs_approval" => Ok(Decision::NeedsApproval),
        other => Err(invalid(
            where_,
            format!(
                "unknown effect {other:?} (expected allow, deny, require_approval, or needs_approval)"
            ),
        )),
    }
}

/// Strip the `params.` prefix from a field reference (§4.4 examples are
/// all flat `params.<name>`; nested paths are rejected at load).
fn param_name(where_: &str, key: &str, raw: &str) -> Result<String, RulesError> {
    let name = raw.strip_prefix("params.").ok_or_else(|| {
        invalid(
            where_,
            format!("{key} {raw:?} must be of the form params.<name>"),
        )
    })?;
    if name.is_empty() || name.contains('.') {
        return Err(invalid(
            where_,
            format!("{key} {raw:?} must name a single top-level param (params.<name>)"),
        ));
    }
    Ok(name.to_owned())
}

/// Strip the `context.` prefix from a `value_from` reference (§4.4).
fn context_name(where_: &str, raw: &str) -> Result<String, RulesError> {
    let name = raw.strip_prefix("context.").ok_or_else(|| {
        invalid(
            where_,
            format!("value_from {raw:?} must be of the form context.<name>"),
        )
    })?;
    if name.is_empty() || name.contains('.') {
        return Err(invalid(
            where_,
            format!("value_from {raw:?} must name a single context list (context.<name>)"),
        ));
    }
    Ok(name.to_owned())
}

/// Parse a rolling-window duration (`24h`, `30m`, `7d`, `3600s`) into
/// seconds (§4.4). The unit suffix is mandatory so `24` can never be
/// silently read as seconds vs hours.
fn parse_window(where_: &str, raw: &str) -> Result<u64, RulesError> {
    let (digits, multiplier) = if let Some(d) = raw.strip_suffix('d') {
        (d, 86_400u64)
    } else if let Some(h) = raw.strip_suffix('h') {
        (h, 3_600u64)
    } else if let Some(m) = raw.strip_suffix('m') {
        (m, 60u64)
    } else if let Some(s) = raw.strip_suffix('s') {
        (s, 1u64)
    } else {
        return Err(invalid(
            where_,
            format!("window {raw:?} must end in d, h, m, or s (e.g. 24h)"),
        ));
    };
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return Err(invalid(
            where_,
            format!("window {raw:?} must be a positive integer followed by d, h, m, or s"),
        ));
    }
    let amount: u64 = digits
        .parse()
        .map_err(|_| invalid(where_, format!("window {raw:?} amount is out of range")))?;
    if amount == 0 {
        return Err(invalid(where_, format!("window {raw:?} must be positive")));
    }
    amount
        .checked_mul(multiplier)
        .ok_or_else(|| invalid(where_, format!("window {raw:?} is out of range")))
}

/// Validate one raw condition against the action schema and context
/// lists declared in `hydra.yaml` (startup cross-check, T05): the field
/// must be a declared param, `value_from` must name an existing context
/// list, exactly one of `value`/`value_from` must be set, ordering ops
/// need a numeric literal, and `in`/`not_in` need a collection.
fn validate_condition(
    where_: &str,
    cond: RawCondition,
    registered: &crate::config::RegisteredAction,
    config: &HydraConfig,
) -> Result<Condition, RulesError> {
    let field = param_name(where_, "field", &cond.field)?;
    if registered.schema.param(&field).is_none() {
        return Err(invalid(
            where_,
            format!(
                "field {field:?} is not a declared param of {:?}",
                registered.action_type
            ),
        ));
    }
    let op = Op::parse(where_, &cond.op)?;
    match (&cond.value, &cond.value_from) {
        (Some(_), Some(_)) => {
            return Err(invalid(
                where_,
                "exactly one of value and value_from must be set, not both",
            ));
        }
        (None, None) => {
            return Err(invalid(
                where_,
                "exactly one of value and value_from must be set",
            ));
        }
        _ => {}
    }
    let value_from = match &cond.value_from {
        Some(raw) => {
            let name = context_name(where_, raw)?;
            if config.context_list(&name).is_none() {
                return Err(invalid(
                    where_,
                    format!("value_from references unknown context list {name:?}"),
                ));
            }
            Some(name)
        }
        None => None,
    };
    if let Some(value) = &cond.value {
        if op.is_ordering() && !value.is_number() {
            return Err(invalid(
                where_,
                format!("op {:?} requires a numeric value", cond.op),
            ));
        }
        if matches!(op, Op::In | Op::NotIn) && !value.is_array() {
            return Err(invalid(
                where_,
                format!("op {:?} requires an array value", cond.op),
            ));
        }
    }
    if op.is_ordering() && value_from.is_some() {
        return Err(invalid(
            where_,
            format!(
                "op {:?} requires a numeric literal value, not value_from",
                cond.op
            ),
        ));
    }
    Ok(Condition {
        field,
        op,
        value: cond.value,
        value_from,
    })
}

// ---------------------------------------------------------------------
// Evaluation (§4.6 steps 3–7).
// ---------------------------------------------------------------------

/// Outcome of one static §4.6 evaluation (Phase 2.3): the §4.5 fields
/// Phase 3/4 persist (`decision`, `rule_id`, `matched_rules`, `reason`,
/// `llm_reason`) plus the raw AGT reason when AGT decided.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuleEvaluation {
    /// Final decision (§4.6 steps 3–5).
    pub decision: Decision,
    /// Decisive rule id, or a special id (`agt`, `default`, `rule_error`,
    /// `cap:<id>`).
    pub rule_id: String,
    /// Every matched Hydra rule id, in evaluation order (§4.4). Empty
    /// when AGT deny short-circuits or the default decides.
    pub matched_rules: Vec<String>,
    /// Sanitized, rendered `message` (§4.6 step 7) — control chars
    /// stripped, HTML-escaped, truncated to 200 chars (T04).
    pub reason: String,
    /// Sanitized `llm_message` of the decisive rule, or the §4.4 safe
    /// fallback. Never contains request values or thresholds (T04).
    pub llm_reason: String,
    /// Raw AGT reason when an AGT verdict was decisive or recorded
    /// (approval); `None` otherwise.
    pub agt_reason: Option<String>,
}

impl Ruleset {
    /// Run the §4.6 steps 3–7 statically against `action` (§4.7
    /// empty-window cap semantics — the transactional reservation check
    /// is Phase 4). Steps 1–2 (registry/parser) are the caller's job and
    /// must already have passed: an unregistered type here falls back to
    /// a `rule_error`-style deny rather than evaluating rules blindly.
    ///
    /// Precedence (§4.6 step 4, decisive-rule reporting):
    /// AGT deny → deny (`agt`); else any matched deny rule → deny (first
    /// such rule); else any require_approval (AGT recorded or rule) →
    /// needs_approval (first such rule, else `agt`); else any matched
    /// allow rule → allow (first such rule); else the action `default:`.
    /// Caps run only when not denied (step 5) and override to deny.
    /// Any rule fault denies as `rule_error` (step 6, T24).
    #[must_use]
    pub fn evaluate(
        &self,
        config: &HydraConfig,
        agt: &AgtAdapter,
        action: &ActionRequest,
    ) -> RuleEvaluation {
        match self.evaluate_inner(config, agt, action) {
            Ok(eval) => eval,
            Err(_) => RuleEvaluation {
                decision: Decision::Deny,
                rule_id: RULE_ID_ERROR.to_owned(),
                matched_rules: Vec::new(),
                reason: sanitize_message("Blocked by policy"),
                llm_reason: LLM_REASON_BLOCKED.to_owned(),
                agt_reason: None,
            },
        }
    }

    fn evaluate_inner(
        &self,
        config: &HydraConfig,
        agt: &AgtAdapter,
        action: &ActionRequest,
    ) -> Result<RuleEvaluation, RulesError> {
        let registered = config
            .registered_action(action.action_type())
            .ok_or_else(|| {
                RulesError::RuleFault(format!(
                    "unregistered action type {:?} reached rule evaluation",
                    action.action_type()
                ))
            })?;

        // §4.6 step 3: AGT gate. Deny (incl. rate-limited / unloaded)
        // maps immediately to deny; requires-approval is recorded.
        let verdict = agt.evaluate_agt(&config.registry(), action);
        if verdict.decision == Decision::Deny {
            return Ok(RuleEvaluation {
                decision: Decision::Deny,
                rule_id: RULE_ID_AGT.to_owned(),
                matched_rules: Vec::new(),
                reason: sanitize_message("Blocked by policy"),
                llm_reason: LLM_REASON_BLOCKED.to_owned(),
                agt_reason: verdict.reason,
            });
        }
        let agt_approval_reason = (verdict.decision == Decision::NeedsApproval)
            .then(|| verdict.reason.clone())
            .flatten();

        // §4.6 step 4: evaluate every applicable rule in order (§4.4).
        let mut matched: Vec<&Rule> = Vec::new();
        for rule in self
            .rules
            .iter()
            .filter(|r| r.applies_to == action.action_type())
        {
            if rule_matches(rule, config, action)? {
                matched.push(rule);
            }
        }
        let matched_rules: Vec<String> = matched.iter().map(|r| r.id.clone()).collect();
        let first_with = |effect: Decision| matched.iter().find(|r| r.effect == effect);

        // Decisive-effect selection (§4.6 step 4 + owner decision):
        // deny > require_approval (Hydra rule, else AGT) > allow > default.
        let (decision, rule_id, reason_template, llm_template): (
            Decision,
            String,
            Option<String>,
            Option<String>,
        ) = if let Some(rule) = first_with(Decision::Deny) {
            (
                Decision::Deny,
                rule.id.clone(),
                Some(rule.message.clone()),
                rule.llm_message.clone(),
            )
        } else if let Some(rule) = first_with(Decision::NeedsApproval) {
            (
                Decision::NeedsApproval,
                rule.id.clone(),
                Some(rule.message.clone()),
                rule.llm_message.clone(),
            )
        } else if agt_approval_reason.is_some() {
            (Decision::NeedsApproval, RULE_ID_AGT.to_owned(), None, None)
        } else if let Some(rule) = first_with(Decision::Allow) {
            (
                Decision::Allow,
                rule.id.clone(),
                Some(rule.message.clone()),
                rule.llm_message.clone(),
            )
        } else {
            (registered.default, RULE_ID_DEFAULT.to_owned(), None, None)
        };

        // §4.6 step 5: static caps (only when not denied).
        if decision != Decision::Deny {
            if let Some(cap) = self.check_caps_static(action)? {
                return Ok(RuleEvaluation {
                    decision: Decision::Deny,
                    rule_id: format!("{RULE_ID_CAP_PREFIX}{}", cap.id),
                    matched_rules,
                    reason: render_message(&cap.message, action)?,
                    llm_reason: LLM_REASON_BLOCKED.to_owned(),
                    agt_reason: agt_approval_reason.or(verdict.reason.clone()),
                });
            }
        }

        Ok(RuleEvaluation {
            decision,
            rule_id,
            matched_rules,
            reason: match &reason_template {
                Some(template) => render_message(template, action)?,
                None => sanitize_message(match decision {
                    Decision::Allow => "Allowed",
                    _ => "Blocked by policy",
                }),
            },
            llm_reason: llm_reason_for(decision, llm_template.as_deref()),
            agt_reason: agt_approval_reason.or(verdict.reason.clone()),
        })
    }

    /// Statically check every currency-applicable cap against the
    /// action's own amount (§4.7 empty-window semantics — Phase 4
    /// replaces this with the transactional reservation sum). Returns
    /// the first cap (in `id` order) whose limit the amount exceeds.
    ///
    /// Currency scoping (§4.4): a currency-scoped cap applies only when
    /// `params.currency` equals its scope (exact match); an unscoped cap
    /// applies only to currencies no scoped cap for the same
    /// `applies_to`/`sum` pair covers. A cap whose `sum` param is
    /// missing or not a valid minor amount is a `rule_error` fault
    /// (§4.6 step 6) — fail closed.
    ///
    /// # Errors
    /// Returns [`RulesError::RuleFault`] on a missing/invalid sum param.
    pub fn check_caps_static(&self, action: &ActionRequest) -> Result<Option<&Cap>, RulesError> {
        for (cap, amount) in self.applicable_caps(action)? {
            if amount > cap.limit {
                return Ok(Some(cap));
            }
        }
        Ok(None)
    }

    /// Every currency-applicable cap for this action paired with the
    /// action's amount for that cap's `sum` param, in cap `id` order
    /// (§4.4 currency scoping). The live-store verdict (Phase 3
    /// `hydra check --db`) sums these amounts against the rolling
    /// window instead of comparing each amount against the limit
    /// alone; the static check above is the empty-window special case.
    ///
    /// # Errors
    /// Returns [`RulesError::RuleFault`] when an applicable cap's
    /// `sum` param is missing or not a valid minor amount (§4.6
    /// step 6, fail closed).
    pub fn applicable_caps(
        &self,
        action: &ActionRequest,
    ) -> Result<Vec<(&Cap, MinorUnit)>, RulesError> {
        let currency = action
            .param("currency")
            .and_then(JsonValue::as_str)
            .map(str::to_owned);
        let mut out = Vec::new();
        for cap in self
            .caps
            .iter()
            .filter(|cap| cap.applies_to == action.action_type())
            .filter(|cap| match &cap.currency {
                Some(scope) => currency.as_deref() == Some(scope.as_str()),
                None => {
                    let covered_by_scoped = self.caps.iter().any(|other| {
                        other.applies_to == cap.applies_to
                            && other.sum == cap.sum
                            && other.currency.is_some()
                            && other.currency == currency
                    });
                    !covered_by_scoped
                }
            })
        {
            let amount = action.param(&cap.sum).ok_or_else(|| {
                RulesError::RuleFault(format!(
                    "cap {:?} sum param {:?} is missing from the request",
                    cap.id, cap.sum
                ))
            })?;
            let amount = MinorUnit::from_json(amount).map_err(|e| {
                RulesError::RuleFault(format!(
                    "cap {:?} sum param {:?} is not a valid minor amount: {e}",
                    cap.id, cap.sum
                ))
            })?;
            out.push((cap, amount));
        }
        Ok(out)
    }
}

/// `rule_set_hash` = `lowercase_hex(SHA-256(JCS({config, agt_policy,
/// rules})))` over the three exact source documents (§5 Phase 2.3) —
/// any byte edit to `hydra.yaml`, `agt.yaml`, or `rules.yaml` changes
/// it, which is exactly the audit semantics the §4.8 event log needs.
///
/// # Errors
/// Returns [`RulesError::AgtNotLoaded`] if `agt` has no profile loaded
/// (fail closed, T05) or [`RulesError::Canonicalize`] if JCS fails
/// (unreachable for plain strings; still fail closed).
pub fn rule_set_hash(
    config: &HydraConfig,
    agt: &AgtAdapter,
    rules: &Ruleset,
) -> Result<String, RulesError> {
    let agt_yaml = agt.profile_yaml().ok_or(RulesError::AgtNotLoaded)?;
    let input = json!({
        "config": config.raw_yaml(),
        "agt_policy": agt_yaml,
        "rules": rules.raw_yaml(),
    });
    Ok(hash_of(&input)?)
}

/// Evaluate one rule's `when.all` conjunction against the request.
/// Every condition must hold (§4.4); an empty `all` matches vacuously.
/// A missing field, unknown context list, or type mismatch is a
/// [`RulesError::RuleFault`] (§4.6 step 6, T24) — never a silent miss.
fn rule_matches(
    rule: &Rule,
    config: &HydraConfig,
    action: &ActionRequest,
) -> Result<bool, RulesError> {
    for cond in &rule.conditions {
        if !condition_matches(cond, config, action)? {
            return Ok(false);
        }
    }
    Ok(true)
}

fn condition_matches(
    cond: &Condition,
    config: &HydraConfig,
    action: &ActionRequest,
) -> Result<bool, RulesError> {
    let field_value = action.param(&cond.field).ok_or_else(|| {
        RulesError::RuleFault(format!(
            "rule references missing field params.{:?}",
            cond.field
        ))
    })?;

    // Resolve the comparison operand.
    let literal: Option<JsonValue> = cond.value.clone();
    let context_list: Option<Vec<JsonValue>> = match &cond.value_from {
        Some(name) => Some(
            config
                .context_list(name)
                .ok_or_else(|| {
                    RulesError::RuleFault(format!("rule references unknown context list {name:?}"))
                })?
                .iter()
                .map(|s| JsonValue::String(s.clone()))
                .collect(),
        ),
        None => None,
    };

    match cond.op {
        Op::Eq => {
            let expected = literal.expect("validated: eq has a literal");
            Ok(json_equal(field_value, &expected))
        }
        Op::Ne => {
            let expected = literal.expect("validated: ne has a literal");
            Ok(!json_equal(field_value, &expected))
        }
        Op::Gt | Op::Gte | Op::Lt | Op::Lte => {
            let expected = literal.expect("validated: ordering ops have a numeric literal");
            let (actual, bound) = numeric_pair(field_value, &expected, cond)?;
            Ok(match cond.op {
                Op::Gt => actual > bound,
                Op::Gte => actual >= bound,
                Op::Lt => actual < bound,
                Op::Lte => actual <= bound,
                _ => unreachable!("ordering arm"),
            })
        }
        Op::In | Op::NotIn => {
            let members: Vec<JsonValue> = if let Some(list) = &literal {
                match list.as_array() {
                    Some(items) => items.clone(),
                    None => {
                        return Err(RulesError::RuleFault(format!(
                            "op {:?} requires an array value for field params.{:?}",
                            cond.op, cond.field
                        )));
                    }
                }
            } else if let Some(list) = &context_list {
                list.clone()
            } else {
                return Err(RulesError::RuleFault(
                    "in/not_in condition has neither value nor value_from".to_owned(),
                ));
            };
            let found = members.iter().any(|m| json_equal(field_value, m));
            Ok(if cond.op == Op::In { found } else { !found })
        }
    }
}

/// Numeric comparison pair for ordering ops. Integers compare exactly
/// in `i128`; any float involvement falls back to `f64` (values here
/// are `*_minor` integers or plain rule literals — never money math).
fn numeric_pair(
    actual: &JsonValue,
    expected: &JsonValue,
    cond: &Condition,
) -> Result<(f64, f64), RulesError> {
    let both_int = (actual.as_i64().is_some() || actual.as_u64().is_some())
        && (expected.as_i64().is_some() || expected.as_u64().is_some());
    if both_int {
        let to_i128 = |v: &JsonValue| -> Option<i128> {
            v.as_i64()
                .map(i128::from)
                .or_else(|| v.as_u64().map(i128::from))
        };
        let (a, b) = (
            to_i128(actual).expect("both_int checked"),
            to_i128(expected).expect("both_int checked"),
        );
        // Exact for |value| <= 2^53 — the `*_minor` cap (§4.1) keeps
        // money params inside that range; rule literals beyond it are
        // operator error, not precision-critical input.
        return Ok((a as f64, b as f64));
    }
    match (actual.as_f64(), expected.as_f64()) {
        (Some(a), Some(b)) => Ok((a, b)),
        _ => Err(RulesError::RuleFault(format!(
            "ordering op on params.{:?} requires numeric values, got {actual:?} vs {expected:?}",
            cond.field
        ))),
    }
}

/// Type-strict JSON equality for `eq`/`ne`/`in`/`not_in`: numbers
/// compare by value across int/float representations, everything else
/// by variant + payload. A type mismatch between the field and the
/// literal is simply "not equal" for `eq` (and equal for `ne`) — the
/// strict parser owns shape rejection (§4.6 step 2); ordering ops are
/// the ones that fault on mismatch (see [`numeric_pair`]).
fn json_equal(a: &JsonValue, b: &JsonValue) -> bool {
    match (a, b) {
        (JsonValue::Number(x), JsonValue::Number(y)) => match (x.as_i64(), y.as_i64()) {
            (Some(xi), Some(yi)) => xi == yi,
            _ => match (x.as_f64(), y.as_f64()) {
                (Some(xf), Some(yf)) => xf == yf,
                _ => false,
            },
        },
        _ => a == b,
    }
}

// ---------------------------------------------------------------------
// Message rendering & sanitization (§4.6 step 7, T04).
// ---------------------------------------------------------------------

/// Render a rule/cap `message` template against the request params:
/// `{params.<name>}` placeholders substitute the scalar string form of
/// the param; a missing or non-scalar placeholder is a
/// [`RulesError::RuleFault`] (step 6) — fail closed, never render a
/// half-substituted reason. The rendered text is then sanitized.
/// Render a rule/cap `message` template against `action` params
/// (substitute `{params.<name>}` placeholders, then sanitize §4.6
/// step 7). Public for the live-store cap-deny path (Phase 3
/// `hydra check --db`), which must produce the identical
/// operator-facing reason as the static evaluator.
///
/// # Errors
/// Returns [`RulesError::RuleFault`] on an unterminated/ unsupported
/// placeholder or a missing/non-scalar param (§4.6 step 6).
pub fn render_message(template: &str, action: &ActionRequest) -> Result<String, RulesError> {
    let mut out = String::with_capacity(template.len());
    let mut rest = template;
    while let Some(open) = rest.find('{') {
        out.push_str(&rest[..open]);
        let after = &rest[open + 1..];
        let Some(close) = after.find('}') else {
            return Err(RulesError::RuleFault(
                "unterminated {placeholder} in rule message".to_owned(),
            ));
        };
        let placeholder = &after[..close];
        let name = placeholder.strip_prefix("params.").ok_or_else(|| {
            RulesError::RuleFault(format!(
                "unsupported placeholder {{{placeholder}}} in rule message (expected {{params.<name>}})"
            ))
        })?;
        let value = action.param(name).ok_or_else(|| {
            RulesError::RuleFault(format!(
                "rule message references missing field params.{name:?}"
            ))
        })?;
        out.push_str(&scalar_string(value).ok_or_else(|| {
            RulesError::RuleFault(format!(
                "rule message placeholder params.{name:?} is not a scalar value"
            ))
        })?);
        rest = &after[close + 1..];
    }
    out.push_str(rest);
    Ok(sanitize_message(&out))
}

/// String form of a JSON scalar for message rendering; arrays/objects
/// are not renderable (returns `None` → fault).
fn scalar_string(value: &JsonValue) -> Option<String> {
    match value {
        JsonValue::Null => Some(String::new()),
        JsonValue::Bool(b) => Some(b.to_string()),
        JsonValue::Number(n) => Some(n.to_string()),
        JsonValue::String(s) => Some(s.clone()),
        JsonValue::Array(_) | JsonValue::Object(_) => None,
    }
}

/// §4.6 step 7 sanitization (T04), in PRD order: strip control
/// characters, HTML-escape, truncate to 200 characters.
#[must_use]
pub fn sanitize_message(text: &str) -> String {
    // 1. Strip control characters (C0 controls + DEL; tab/newline go too —
    //    reasons are single-line audit strings).
    let stripped: String = text.chars().filter(|c| !c.is_control()).collect();
    // 2. HTML-escape so hostile param values render as inert text
    //    (dashboard uses textContent regardless; escape is defense in depth).
    let mut escaped = String::with_capacity(stripped.len());
    for ch in stripped.chars() {
        match ch {
            '&' => escaped.push_str("&amp;"),
            '<' => escaped.push_str("&lt;"),
            '>' => escaped.push_str("&gt;"),
            '"' => escaped.push_str("&quot;"),
            '\'' => escaped.push_str("&#39;"),
            _ => escaped.push(ch),
        }
    }
    // 3. Truncate to 200 characters (chars, not bytes — never split UTF-8).
    escaped.chars().take(MAX_REASON_CHARS).collect()
}

/// `llm_reason` for a decision (§4.4 fallback + §4.6 step 7): the
/// decisive rule's `llm_message` when present (sanitized, rendered
/// *without* param substitution so request values — hostile or not —
/// never reach the LLM-facing field, T04), else the safe constant.
/// The system never injects numeric thresholds or cap limits here.
fn llm_reason_for(decision: Decision, llm_message: Option<&str>) -> String {
    match llm_message {
        Some(message) if !message.trim().is_empty() => sanitize_message(message),
        _ => match decision {
            Decision::Allow => LLM_REASON_ALLOWED.to_owned(),
            Decision::Deny | Decision::NeedsApproval => LLM_REASON_BLOCKED.to_owned(),
        },
    }
}
