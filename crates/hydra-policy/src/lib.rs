//! `hydra-policy` — `hydra.yaml` config loader, action schema registry,
//! Microsoft AGT adapter, Hydra rules/caps, and `rule_set_hash`.
//!
//! Phase 1.4 landed the AGT spike: [`agt::AgtAdapter`] wraps the pinned
//! `agentmesh = "=4.0.0"` policy engine behind a fail-closed surface.
//! Phase 2.1 adds the strict `hydra.yaml` config loader ([`config::HydraConfig`])
//! and the action schema registry it builds ([`config::RegisteredAction`],
//! [`config::Connector`]). Phase 2.2 adds the [`agt::AgtAdapter::evaluate_agt`]
//! gate (registry check first, T02; param-derived condition context) and
//! [`config::HydraConfig::load_agt`] startup loading (T05). Phase 2.3 adds the
//! Hydra rules/caps engine ([`rules::Ruleset`], §4.4), static §4.6 steps 4–7
//! evaluation, and [`rules::rule_set_hash`]. Phase 2.4 adds the strict
//! `tests.yaml` loader + deterministic case runner ([`testfile`])
//! behind `hydra test` (§4.12). This is the ONLY crate allowed to
//! depend on
//! `agentmesh` / `serde_yaml` (PRD §3.1 boundary rule; decision 0002).
//! See `HYDRA_PRD.md` §§2, 4.2–4.4, 5.

pub mod agt;
pub mod config;
pub mod rules;
pub mod testfile;
pub mod workflow;

pub use agt::{agt_context, AgtAdapter, AgtError, AgtPolicyError, AgtVerdict};
pub use config::{
    ConfigError, Connector, HydraConfig, RegisteredAction, TelegramConfig,
    DEFAULT_TELEGRAM_POLL_TIMEOUT_SECS, DEFAULT_TELEGRAM_TOKEN_ENV, TELEGRAM_POLL_TIMEOUT_MAX,
    TELEGRAM_POLL_TIMEOUT_MIN,
};
pub use rules::{rule_set_hash, Cap, Condition, Op, Rule, RuleEvaluation, RulesError, Ruleset};
pub use testfile::{
    load_test_file, parse_test_file, run_test_file, CaseOutcome, TestCase, TestFileError,
    TestReport,
};
pub use workflow::{
    load_workflow_file, parse_duration_secs, parse_workflow, WorkflowDefinition, WorkflowError,
    WorkflowLimits, WorkflowStep, WorkflowStepKind,
};
