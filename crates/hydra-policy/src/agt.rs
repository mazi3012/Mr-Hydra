//! Microsoft AGT adapter — Phase 1.4 spike (PRD §2, §4.3, §5 Phase 2.2).
//!
//! Wraps the pinned `agentmesh = "=4.0.0"` [`PolicyEngine`] behind a
//! fail-closed, Hydra-facing surface. Verified against the 4.0.0 pinned
//! source on 2026-12-12:
//!
//! - Loading is `load_from_yaml` / `load_from_file`, returning
//!   `Result<_, PolicyError>` — invalid or missing policy files are hard
//!   errors here, so daemon startup can abort fail-closed (T05).
//! - Evaluation is infallible: `evaluate(action, context)` returns a
//!   [`PolicyDecision`] directly. There is no error channel and no
//!   signed-attestation result type in 4.0.0.
//! - The raw engine is **fail-open**: with no profile loaded it allows
//!   every action, and a loaded profile allows actions no rule matches.
//!   [`AgtAdapter::evaluate`] therefore guards on `is_loaded()` and maps
//!   the unloaded state to [`Decision::Deny`]. (An action matching no AGT
//!   rule still returns Allow from AGT; Hydra's action registry denies
//!   unregistered types separately — §4.6 step 1 / T02.)
//! - Rule `conditions` match against the optional context map
//!   (`HashMap<String, serde_yaml::Value>`): strict equality, or set
//!   membership when the expected value is a YAML sequence. Matching is
//!   case-sensitive for keys and values.
//!
//! Phase 2.2 builds the full [`AgtAdapter::evaluate_agt`] gate on this
//! adapter: the §4.6 registry check (step 1) runs before AGT is consulted
//! (T02), and the AGT condition context is constructed from the request
//! params. There is no request-principal type in the §4.5 contract (the
//! bearer-token identity of §4.11 is an HTTP-layer concern owned by
//! Phase 4), so the evaluation context is exactly the request params —
//! the only request-derived condition surface the pinned engine exposes.

use std::collections::HashMap;

use agentmesh::types::PolicyDecision;
use agentmesh::{PolicyEngine, PolicyError};

/// Re-exported so `load_agt` can name engine load failures without
/// depending on `agentmesh` directly (§3.1 boundary: only this crate's
/// adapter module imports the engine).
pub use agentmesh::PolicyError as AgtPolicyError;
use hydra_core::{ActionRegistry, ActionRequest, Decision};
use thiserror::Error;

/// Errors loading an AGT policy profile (invalid YAML, missing file, …).
#[derive(Debug, Error)]
pub enum AgtError {
    /// The pinned `agentmesh` engine rejected the profile.
    #[error("AGT policy load failed: {0}")]
    Load(#[from] PolicyError),

    /// The profile parsed but declares no policies. The pinned engine
    /// marks such a profile loaded (an empty rule list then allows every
    /// registered action), which PRD §2 expressly forbids: startup must
    /// refuse a missing, **empty**, or invalid `agt_policy` (T05).
    #[error("AGT policy profile is empty: no policies declared")]
    EmptyProfile,
}

/// Outcome of one AGT evaluation, mapped onto Hydra's [`Decision`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgtVerdict {
    /// Hydra decision: Allow / Deny / NeedsApproval.
    pub decision: Decision,
    /// Human-readable reason from AGT (`Deny` / `RequiresApproval` text),
    /// a synthetic marker for adapter-side outcomes (unloaded engine,
    /// rate-limited), or `None` on Allow.
    pub reason: Option<String>,
}

/// Fail-closed wrapper around the pinned AGT [`PolicyEngine`].
pub struct AgtAdapter {
    engine: PolicyEngine,
    /// Exact profile YAML this adapter was loaded from; hashed into
    /// `rule_set_hash` (Phase 2.3). `None` when unloaded.
    profile_yaml: Option<String>,
}

impl AgtAdapter {
    /// Load a policy profile from a YAML string.
    ///
    /// # Errors
    /// Returns [`AgtError::Load`] if the YAML is malformed, does not
    /// match the `agentmesh` profile schema, or carries an invalid
    /// `rate_limit` window. Callers must abort startup on error
    /// (fail-closed-on-invalid, T05) — never fall back to an empty
    /// engine.
    pub fn load_from_yaml(yaml: &str) -> Result<Self, AgtError> {
        reject_empty_profile(yaml)?;
        let engine = PolicyEngine::new();
        engine.load_from_yaml(yaml)?;
        Ok(Self {
            engine,
            profile_yaml: Some(yaml.to_owned()),
        })
    }

    /// Load a policy profile from a YAML file on disk.
    ///
    /// The pinned engine canonicalizes the path and rejects `..`
    /// traversal components before reading.
    ///
    /// # Errors
    /// Returns [`AgtError::Load`] if the file is missing, unreadable,
    /// or invalid (fail-closed-on-missing / fail-closed-on-invalid).
    pub fn load_from_file(path: &str) -> Result<Self, AgtError> {
        // Mirror the pinned engine's `load_from_file` path handling
        // (reject `..` traversal, canonicalize, then read) so the
        // empty-profile guard inspects exactly the bytes the engine loads
        // (fail-closed-on-empty, T05).
        let requested = std::path::Path::new(path);
        if requested
            .components()
            .any(|c| matches!(c, std::path::Component::ParentDir))
        {
            return Err(AgtError::Load(PolicyError::Validation(format!(
                "Policy path '{path}' contains directory traversal"
            ))));
        }
        let canonical = requested
            .canonicalize()
            .map_err(|e| AgtError::Load(PolicyError::Io(e)))?;
        let yaml =
            std::fs::read_to_string(&canonical).map_err(|e| AgtError::Load(PolicyError::Io(e)))?;
        Self::load_from_yaml(&yaml)
    }

    /// An adapter with no profile loaded. [`Self::evaluate`] on it
    /// always denies — the raw engine would allow everything.
    #[must_use]
    pub fn unloaded() -> Self {
        Self {
            engine: PolicyEngine::new(),
            profile_yaml: None,
        }
    }

    /// The exact profile YAML this adapter was loaded from, or `None`
    /// when unloaded. `rule_set_hash` (Phase 2.3) hashes these bytes;
    /// an unloaded adapter makes the hash fail closed.
    #[must_use]
    pub fn profile_yaml(&self) -> Option<&str> {
        self.profile_yaml.as_deref()
    }

    /// Whether a policy profile is loaded.
    #[must_use]
    pub fn is_loaded(&self) -> bool {
        self.engine.is_loaded()
    }

    /// Evaluate `action` against the loaded AGT profile.
    ///
    /// `context` is the condition-matching map exposed by AGT
    /// ([`Self::evaluate_agt`] constructs it from the request params).
    /// Mapping (PRD §4.6 step 3): AGT `Allow` → [`Decision::Allow`];
    /// `Deny` and `RateLimited` → [`Decision::Deny`];
    /// `RequiresApproval` → [`Decision::NeedsApproval`]. An unloaded
    /// engine denies (fail-closed; the raw engine allows).
    #[must_use]
    pub fn evaluate(
        &self,
        action: &ActionRequest,
        context: Option<&HashMap<String, serde_yaml::Value>>,
    ) -> AgtVerdict {
        if !self.engine.is_loaded() {
            return AgtVerdict {
                decision: Decision::Deny,
                reason: Some("agt_not_loaded".to_owned()),
            };
        }
        match self.engine.evaluate(action.action_type(), context) {
            PolicyDecision::Allow => AgtVerdict {
                decision: Decision::Allow,
                reason: None,
            },
            PolicyDecision::Deny(reason) => AgtVerdict {
                decision: Decision::Deny,
                reason: Some(reason),
            },
            PolicyDecision::RequiresApproval(reason) => AgtVerdict {
                decision: Decision::NeedsApproval,
                reason: Some(reason),
            },
            PolicyDecision::RateLimited { retry_after_secs } => AgtVerdict {
                decision: Decision::Deny,
                reason: Some(format!("agt_rate_limited: retry after {retry_after_secs}s")),
            },
        }
    }

    /// Run the AGT capability gate for one request (§4.6 steps 1 and 3).
    ///
    /// Step 1 (registry check, T02) runs first: an unregistered action
    /// type denies as `unknown_action` **without consulting AGT at all**,
    /// so an unknown type can never fall through to the engine's
    /// allow-by-default and never consumes engine state (rate-limit
    /// counters). For a registered type the AGT condition context is
    /// built from the request params ([`agt_context`]) and the verdict
    /// comes from [`Self::evaluate`]. Step 2 (schema validation,
    /// `invalid_action`) is the strict parser's job and runs before this
    /// gate in the daemon path (Phase 4).
    #[must_use]
    pub fn evaluate_agt(&self, registry: &ActionRegistry, action: &ActionRequest) -> AgtVerdict {
        if !registry.contains(action.action_type()) {
            return AgtVerdict {
                decision: Decision::Deny,
                reason: Some("unknown_action".to_owned()),
            };
        }
        let context = agt_context(action);
        self.evaluate(action, Some(&context))
    }
}

/// Build the AGT condition context from the request params.
///
/// The pinned engine matches rule `conditions` against a flat
/// `HashMap<String, serde_yaml::Value>` by exact key (case-sensitive),
/// so each top-level param becomes one context entry under its own key,
/// with the JSON value converted losslessly to the YAML value type
/// (nested objects/arrays preserved — the engine's protocol-facet
/// extractors read nested maps such as `context["sql"]["verb"]`).
/// Params are trusted here: the strict parser (§4.1) has already
/// validated shape, `_minor` units, and (for registered types) the
/// declared schema before the daemon path reaches this gate.
#[must_use]
pub fn agt_context(action: &ActionRequest) -> HashMap<String, serde_yaml::Value> {
    action
        .params()
        .as_object()
        .map(|params| {
            params
                .iter()
                .map(|(key, value)| (key.clone(), json_to_yaml(value)))
                .collect()
        })
        .unwrap_or_default()
}

/// Convert a JSON param value to the `serde_yaml::Value` the pinned
/// engine's condition matching expects. Recursion mirrors the JSON
/// structure; numbers go through `i64` → `u64` → `f64` so integer
/// params (e.g. `amount_minor`) stay exact integers.
fn json_to_yaml(value: &serde_json::Value) -> serde_yaml::Value {
    match value {
        serde_json::Value::Null => serde_yaml::Value::Null,
        serde_json::Value::Bool(b) => serde_yaml::Value::Bool(*b),
        serde_json::Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                serde_yaml::Value::Number(i.into())
            } else if let Some(u) = n.as_u64() {
                serde_yaml::Value::Number(u.into())
            } else if let Some(f) = n.as_f64() {
                serde_yaml::Value::Number(f.into())
            } else {
                serde_yaml::Value::Null
            }
        }
        serde_json::Value::String(s) => serde_yaml::Value::String(s.clone()),
        serde_json::Value::Array(items) => {
            serde_yaml::Value::Sequence(items.iter().map(json_to_yaml).collect())
        }
        serde_json::Value::Object(map) => serde_yaml::Value::Mapping(
            map.iter()
                .map(|(k, v)| (serde_yaml::Value::String(k.clone()), json_to_yaml(v)))
                .collect(),
        ),
    }
}

/// Refuse an empty profile before the engine sees it (T05, PRD §2).
///
/// The pinned engine accepts `policies: []` and marks it loaded, after
/// which every action falls through to Allow — precisely the fail-open
/// outcome §2 forbids at startup ("Refuse to start if `agt_policy` is
/// missing, empty, or invalid"). Malformed YAML is left for the engine
/// to reject as [`AgtError::Load`]; this guard only fires on a document
/// that parses as a profile-shaped mapping with an absent or empty
/// `policies` list.
fn reject_empty_profile(yaml: &str) -> Result<(), AgtError> {
    let Ok(value) = serde_yaml::from_str::<serde_yaml::Value>(yaml) else {
        return Ok(());
    };
    let mapping = value.as_mapping();
    let Some(policies) =
        mapping.and_then(|m| m.get(serde_yaml::Value::String("policies".to_owned())))
    else {
        // A superseded provisional shape (e.g. `fail_mode`/`tools`) is not
        // an empty profile — defer to the engine, which rejects it as
        // `Load` (invalid schema) so the error names the real problem.
        let has_provisional_keys = mapping.is_some_and(|m| {
            ["fail_mode", "tools"]
                .iter()
                .any(|key| m.contains_key(serde_yaml::Value::String((*key).to_owned())))
        });
        return if has_provisional_keys {
            Ok(())
        } else {
            Err(AgtError::EmptyProfile)
        };
    };
    match policies.as_sequence() {
        Some(rules) if rules.is_empty() => Err(AgtError::EmptyProfile),
        _ => Ok(()),
    }
}
