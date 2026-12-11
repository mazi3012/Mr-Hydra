//! `hydra-policy` — `hydra.yaml` config loader, action schema registry,
//! Microsoft AGT adapter, Hydra rules/caps, and `rule_set_hash`.
//!
//! Phase 1.4 landed the AGT spike: [`agt::AgtAdapter`] wraps the pinned
//! `agentmesh = "=4.0.0"` policy engine behind a fail-closed surface.
//! This is the ONLY crate allowed to depend on `agentmesh` / `serde_yaml`
//! (PRD §3.1 boundary rule; decision 0002). The config loader, schema
//! registry, Hydra rules engine, and `rule_set_hash` arrive in Phase 2.
//! See `HYDRA_PRD.md` §§2, 4.3, 5.

pub mod agt;

pub use agt::{AgtAdapter, AgtError, AgtVerdict};
