//! Strict static YAML workflow parser (PRD §4.13, Phase 7.1).
//!
//! Schema (the PRD example, verbatim):
//!
//! ```yaml
//! version: 1
//! name: invoice-pay
//! limits:
//!   max_attempts: 3
//!   max_tokens: 8000
//! steps:
//!   - id: extract
//!     type: llm
//!     prompt_file: prompts/extract.txt
//!     input_file: samples/invoice.txt
//!   - id: propose
//!     type: propose_action
//!     action_type: payment.create
//!     from: extract
//!   - id: approval
//!     type: wait_approval
//!     expires_in: 24h
//!   - id: pay
//!     type: execute
//!     from: propose
//! ```
//!
//! Strictness mirrors the `hydra.yaml` loader: unknown keys at any level
//! and duplicate YAML keys are hard errors. Phase 7 decisions where the
//! PRD is silent (documented here and in `README.md`):
//! - `limits:` is optional; missing `max_attempts` defaults to 3 and a
//!   missing `max_tokens` means no token budget (`u64::MAX`).
//! - An `llm` step may carry an optional `connector:` naming the
//!   `hydra.yaml` `llm` connector to use; without it the runner requires
//!   zero-or-one configured `llm` connectors (zero falls back to the
//!   built-in mock adapter, more than one is ambiguous and aborts).
//! - Step ids are 1..=64 chars of `[A-Za-z0-9_-]`, unique; `from:` must
//!   reference an *earlier* step. At most one `execute` step is allowed
//!   (§1.2: at most one side-effecting step in v1).
//!
//! **Path confinement (§4.13):** `prompt_file`/`input_file` must be
//! relative paths under the workflow file's directory; absolute paths,
//! `..` escapes, and symlinks resolving outside are rejected at parse
//! time (the resolved canonical path must stay in the subtree).

use std::collections::HashSet;
use std::path::{Path, PathBuf};

use serde::Deserialize;
use thiserror::Error;

use crate::config::scan_yaml_duplicates;

/// Hard parse error from the workflow loader (§4.13).
#[derive(Debug, Error)]
pub enum WorkflowError {
    #[error("workflow file error: {0}")]
    Io(#[from] std::io::Error),
    #[error("invalid workflow at {where_}: {message}")]
    Invalid { where_: String, message: String },
    #[error("invalid workflow YAML: {0}")]
    Yaml(#[from] serde_yaml::Error),
}

fn invalid(where_: &str, message: impl Into<String>) -> WorkflowError {
    WorkflowError::Invalid {
        where_: where_.to_owned(),
        message: message.into(),
    }
}

/// Per-workflow budgets (§4.13 `limits:`), persisted via the
/// `workflow_step_recorded` events of the run (§4.8, T22).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WorkflowLimits {
    /// Bound on attempts per step (each recorded attempt — success or
    /// failure — counts; `attempt` numbering starts at 1, §4.9).
    pub max_attempts: u64,
    /// Total token budget across all `llm` steps of the run.
    pub max_tokens: u64,
}

impl Default for WorkflowLimits {
    fn default() -> Self {
        Self {
            max_attempts: 3,
            max_tokens: u64::MAX,
        }
    }
}

/// One validated workflow step.
#[derive(Debug, Clone, PartialEq)]
pub struct WorkflowStep {
    pub id: String,
    pub kind: WorkflowStepKind,
}

/// The validated kind-specific payload of a [`WorkflowStep`].
#[derive(Debug, Clone, PartialEq)]
pub enum WorkflowStepKind {
    Llm {
        /// Optional `hydra.yaml` `llm` connector selector.
        connector: Option<String>,
        prompt_path: PathBuf,
        input_path: Option<PathBuf>,
    },
    ProposeAction {
        action_type: String,
        from: Option<String>,
    },
    WaitApproval {
        /// Approval window seconds (`expires_in`, default 24 h, §4.9).
        expires_in_secs: u64,
    },
    Execute {
        from: Option<String>,
    },
}

impl WorkflowStepKind {
    /// The §4.13 `type:` spelling.
    #[must_use]
    pub const fn type_str(&self) -> &'static str {
        match self {
            Self::Llm { .. } => "llm",
            Self::ProposeAction { .. } => "propose_action",
            Self::WaitApproval { .. } => "wait_approval",
            Self::Execute { .. } => "execute",
        }
    }
}

/// A fully validated workflow definition (§4.13), ready for the runner.
#[derive(Debug, Clone, PartialEq)]
pub struct WorkflowDefinition {
    pub name: String,
    pub limits: WorkflowLimits,
    pub steps: Vec<WorkflowStep>,
    /// Canonical workflow directory the file paths resolved under.
    pub workflow_dir: PathBuf,
}

impl WorkflowDefinition {
    /// The first `execute` step, if any (at most one is admitted).
    #[must_use]
    pub fn execute_step(&self) -> Option<&WorkflowStep> {
        self.steps
            .iter()
            .find(|s| matches!(s.kind, WorkflowStepKind::Execute { .. }))
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawWorkflow {
    version: u32,
    name: String,
    #[serde(default)]
    limits: Option<RawLimits>,
    steps: Vec<RawStep>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawLimits {
    #[serde(default)]
    max_attempts: Option<u64>,
    #[serde(default)]
    max_tokens: Option<u64>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawStep {
    id: String,
    #[serde(rename = "type")]
    type_: String,
    #[serde(default)]
    prompt_file: Option<String>,
    #[serde(default)]
    input_file: Option<String>,
    #[serde(default)]
    connector: Option<String>,
    #[serde(default)]
    action_type: Option<String>,
    #[serde(default)]
    from: Option<String>,
    #[serde(default)]
    expires_in: Option<String>,
}

/// Default approval window (§4.9: 24 h).
pub const DEFAULT_EXPIRES_IN_SECS: u64 = 86_400;

fn valid_step_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 64
        && id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
}

/// Parse a §4.4-style duration label (`24h`, `30m`, `45s`, `7d`) into
/// seconds — the same grammar as the store's cap-window parser
/// (`hydra_store::parse_window_secs`), duplicated here because
/// `hydra-policy` sits below `hydra-store` and must not depend on it.
#[must_use]
pub fn parse_duration_secs(text: &str) -> Option<u64> {
    let (num, mult) = if let Some(n) = text.strip_suffix('h') {
        (n, 3_600u64)
    } else if let Some(n) = text.strip_suffix('m') {
        (n, 60)
    } else if let Some(n) = text.strip_suffix('d') {
        (n, 86_400)
    } else {
        (text.strip_suffix('s')?, 1)
    };
    let value: u64 = num.parse().ok()?;
    value.checked_mul(mult)
}

fn reject_step_fields(where_: &str, step: &RawStep, allowed: &[&str]) -> Result<(), WorkflowError> {
    let present: &[(&str, &Option<String>)] = &[
        ("prompt_file", &step.prompt_file),
        ("input_file", &step.input_file),
        ("connector", &step.connector),
        ("action_type", &step.action_type),
        ("from", &step.from),
        ("expires_in", &step.expires_in),
    ];
    for (field, value) in present {
        if value.is_some() && !allowed.contains(field) {
            return Err(invalid(
                where_,
                format!("key {field:?} is not allowed on a {:?} step", step.type_),
            ));
        }
    }
    Ok(())
}

/// Resolve `rel` under `workflow_dir` with §4.13 confinement.
fn confine_path(workflow_dir: &Path, rel: &str, where_: &str) -> Result<PathBuf, WorkflowError> {
    let rel_path = Path::new(rel);
    if rel_path.is_absolute() {
        return Err(invalid(
            where_,
            format!("path {rel:?} must be relative (path confinement, §4.13)"),
        ));
    }
    for component in rel_path.components() {
        if matches!(component, std::path::Component::ParentDir) {
            return Err(invalid(
                where_,
                format!("path {rel:?} contains '..' traversal (path confinement, §4.13)"),
            ));
        }
    }
    let joined = workflow_dir.join(rel_path);
    let canonical = joined.canonicalize().map_err(|e| {
        invalid(
            where_,
            format!(
                "path {rel:?} cannot be resolved under {}: {e}",
                workflow_dir.display()
            ),
        )
    })?;
    let base = workflow_dir
        .canonicalize()
        .map_err(|e| invalid(where_, format!("cannot canonicalize workflow dir: {e}")))?;
    if !canonical.starts_with(&base) {
        return Err(invalid(
            where_,
            format!("path {rel:?} resolves outside the workflow directory subtree (§4.13)"),
        ));
    }
    Ok(canonical)
}
/// Validate + build one step; `earlier` holds ids of preceding steps.
fn validate_step(
    index: usize,
    raw: RawStep,
    earlier: &HashSet<String>,
    workflow_dir: &Path,
) -> Result<WorkflowStep, WorkflowError> {
    let where_ = format!("steps[{index}] ({:?})", raw.id);
    if !valid_step_id(&raw.id) {
        return Err(invalid(
            &where_,
            "step id must be 1..=64 chars of [A-Za-z0-9_-]",
        ));
    }
    let check_from = |from: &Option<String>| -> Result<Option<String>, WorkflowError> {
        match from {
            None => Ok(None),
            Some(name) => {
                if !earlier.contains(name) {
                    return Err(invalid(
                        &where_,
                        format!("from: {name:?} does not reference an earlier step"),
                    ));
                }
                Ok(Some(name.clone()))
            }
        }
    };
    let kind = match raw.type_.as_str() {
        "llm" => {
            reject_step_fields(&where_, &raw, &["prompt_file", "input_file", "connector"])?;
            let prompt = raw
                .prompt_file
                .as_deref()
                .ok_or_else(|| invalid(&where_, "llm step requires prompt_file (§4.13)"))?;
            let prompt_path = confine_path(workflow_dir, prompt, &where_)?;
            let input_path = match &raw.input_file {
                Some(input) => Some(confine_path(workflow_dir, input, &where_)?),
                None => None,
            };
            WorkflowStepKind::Llm {
                connector: raw.connector.clone(),
                prompt_path,
                input_path,
            }
        }
        "propose_action" => {
            reject_step_fields(&where_, &raw, &["action_type", "from"])?;
            let action_type = raw.action_type.as_deref().ok_or_else(|| {
                invalid(&where_, "propose_action step requires action_type (§4.13)")
            })?;
            if action_type.trim().is_empty() {
                return Err(invalid(&where_, "action_type must not be empty"));
            }
            WorkflowStepKind::ProposeAction {
                action_type: action_type.to_owned(),
                from: check_from(&raw.from)?,
            }
        }
        "wait_approval" => {
            reject_step_fields(&where_, &raw, &["expires_in"])?;
            let secs = match &raw.expires_in {
                Some(text) => parse_duration_secs(text).ok_or_else(|| {
                    invalid(
                        &where_,
                        format!("expires_in {text:?} is not a duration like 24h/30m/45s/7d"),
                    )
                })?,
                None => DEFAULT_EXPIRES_IN_SECS,
            };
            if secs == 0 {
                return Err(invalid(&where_, "expires_in must be positive"));
            }
            WorkflowStepKind::WaitApproval {
                expires_in_secs: secs,
            }
        }
        "execute" => {
            reject_step_fields(&where_, &raw, &["from"])?;
            WorkflowStepKind::Execute {
                from: check_from(&raw.from)?,
            }
        }
        other => {
            return Err(invalid(
                &where_,
                format!("unknown step type {other:?} (expected llm, propose_action, wait_approval, or execute)"),
            ));
        }
    };
    Ok(WorkflowStep { id: raw.id, kind })
}
/// Parse + validate a workflow document whose files live under
/// `workflow_dir` (the workflow file's own directory, §4.13).
///
/// # Errors
/// Duplicate YAML keys, unknown fields, bad versions, duplicate step
/// ids, forward `from:` references, more than one `execute` step,
/// unparseable `expires_in`, and path-confinement violations are all
/// hard errors.
pub fn parse_workflow(raw: &str, workflow_dir: &Path) -> Result<WorkflowDefinition, WorkflowError> {
    scan_yaml_duplicates(raw).map_err(|message| invalid("workflow.yaml", message))?;
    let parsed: RawWorkflow = serde_yaml::from_str(raw)?;
    if parsed.version != 1 {
        return Err(invalid(
            "version",
            format!(
                "unsupported workflow version {}; expected 1",
                parsed.version
            ),
        ));
    }
    if parsed.name.trim().is_empty() {
        return Err(invalid("name", "workflow name must not be empty"));
    }
    let limits = match parsed.limits {
        Some(raw_limits) => WorkflowLimits {
            max_attempts: match raw_limits.max_attempts {
                Some(0) => return Err(invalid("limits.max_attempts", "must be at least 1")),
                Some(n) => n,
                None => 3,
            },
            max_tokens: raw_limits.max_tokens.unwrap_or(u64::MAX),
        },
        None => WorkflowLimits::default(),
    };
    if parsed.steps.is_empty() {
        return Err(invalid("steps", "at least one step is required"));
    }
    let mut earlier: HashSet<String> = HashSet::new();
    let mut steps = Vec::with_capacity(parsed.steps.len());
    let mut execute_count = 0usize;
    for (index, raw_step) in parsed.steps.into_iter().enumerate() {
        if earlier.contains(&raw_step.id) {
            return Err(invalid(
                "steps",
                format!("duplicate step id {:?}", raw_step.id),
            ));
        }
        let step = validate_step(index, raw_step, &earlier, workflow_dir)?;
        if matches!(step.kind, WorkflowStepKind::Execute { .. }) {
            execute_count += 1;
            if execute_count > 1 {
                return Err(invalid(
                    "steps",
                    "at most one execute step is allowed in v1 (PRD §1.2)",
                ));
            }
        }
        earlier.insert(step.id.clone());
        steps.push(step);
    }
    Ok(WorkflowDefinition {
        name: parsed.name,
        limits,
        steps,
        workflow_dir: workflow_dir.to_path_buf(),
    })
}

/// Load a workflow file from disk and validate it (paths confine to the
/// file's directory, §4.13).
///
/// # Errors
/// See [`parse_workflow`]; unreadable files surface as IO errors.
pub fn load_workflow_file(path: &Path) -> Result<WorkflowDefinition, WorkflowError> {
    let raw = std::fs::read_to_string(path)?;
    let dir = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .map_or_else(|| PathBuf::from("."), Path::to_path_buf);
    parse_workflow(&raw, &dir)
}
