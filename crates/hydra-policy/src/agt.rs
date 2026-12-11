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
//! Phase 2.2 builds the full `evaluate_agt` integration (principal
//! context construction, metrics) on this adapter.

use std::collections::HashMap;

use agentmesh::types::PolicyDecision;
use agentmesh::{PolicyEngine, PolicyError};
use hydra_core::{ActionRequest, Decision};
use thiserror::Error;

/// Errors loading an AGT policy profile (invalid YAML, missing file, …).
#[derive(Debug, Error)]
pub enum AgtError {
    /// The pinned `agentmesh` engine rejected the profile.
    #[error("AGT policy load failed: {0}")]
    Load(#[from] PolicyError),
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
        let engine = PolicyEngine::new();
        engine.load_from_yaml(yaml)?;
        Ok(Self { engine })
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
        let engine = PolicyEngine::new();
        engine.load_from_file(path)?;
        Ok(Self { engine })
    }

    /// An adapter with no profile loaded. [`Self::evaluate`] on it
    /// always denies — the raw engine would allow everything.
    #[must_use]
    pub fn unloaded() -> Self {
        Self {
            engine: PolicyEngine::new(),
        }
    }

    /// Whether a policy profile is loaded.
    #[must_use]
    pub fn is_loaded(&self) -> bool {
        self.engine.is_loaded()
    }

    /// Evaluate `action` against the loaded AGT profile.
    ///
    /// `context` is the condition-matching map exposed by AGT
    /// (Phase 2.2 constructs it from the request principal/params).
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
}
