//! `hydra-policy` — `hydra.yaml` config loader, action schema registry,
//! Microsoft AGT adapter, Hydra rules/caps, and `rule_set_hash`.
//!
//! Phase 1.1: workspace skeleton only. This is the ONLY crate allowed to
//! depend on `agentmesh` / `serde_yaml` (PRD section 3.1 boundary rule);
//! that dependency is added in the Phase 1.4 AGT spike after the pinned API
//! is verified. See `HYDRA_PRD.md` sections 2, 4.3, 5 and decision 0002.
