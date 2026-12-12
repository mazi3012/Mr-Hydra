//! `hydra-policy` — `hydra.yaml` config loader, action schema registry,
//! Microsoft AGT adapter, Hydra rules/caps, and `rule_set_hash`.
//!
//! Phase 1.4 landed the AGT spike: [`agt::AgtAdapter`] wraps the pinned
//! `agentmesh = "=4.0.0"` policy engine behind a fail-closed surface.
//! Phase 2.1 adds the strict `hydra.yaml` config loader ([`config::HydraConfig`])
//! and the action schema registry it builds ([`config::RegisteredAction`],
//! [`config::Connector`]). Phase 2.2 adds the [`agt::AgtAdapter::evaluate_agt`]
//! gate (registry check first, T02; param-derived condition context) and
//! [`config::HydraConfig::load_agt`] startup loading (T05). This is the ONLY
//! crate allowed to depend on
//! `agentmesh` / `serde_yaml` (PRD §3.1 boundary rule; decision 0002).
//! See `HYDRA_PRD.md` §§2, 4.2–4.3, 5.

pub mod agt;
pub mod config;

pub use agt::{agt_context, AgtAdapter, AgtError, AgtPolicyError, AgtVerdict};
pub use config::{ConfigError, Connector, HydraConfig, RegisteredAction};
