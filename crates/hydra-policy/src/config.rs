//! Strict `hydra.yaml` configuration loader (PRD §4.2).
//!
//! Phase 2.1: implements 2.1 (strict `hydra.yaml` config loader and action
//! schema registry, §4.2 complete connector schemas). Unknown keys at any
//! level are a hard startup error — an operator typo must never silently
//! widen policy. The loader builds the [`ActionRegistry`] the Phase 1.2
//! strict parser consumes, plus the connector registry Phase 5/6 use.
//!
//! Connector validation follows §4.2 exactly:
//! - `mock`: required `kind`, `idempotent` (bool); no optional keys.
//! - `http_webhook`: required `kind`, `idempotent`, `url` (https URL),
//!   `secret_env` (env var name); optional `timeout_secs` (default 10).
//!   The secret is loaded from the named env var at startup, never from
//!   YAML — the config stores only the variable *name*.
//! - `llm`: required `kind`, `idempotent`; optional `adapter` (default
//!   `mock`), `base_url`, `model`, `api_key_env`, `timeout_secs`
//!   (default 30). `adapter: openai_compatible` requires `base_url`,
//!   `model`, and `api_key_env`.
//!
//! Fail-closed: every loader error aborts startup. Missing required
//! fields are errors; action `connector` references are validated
//! against the connector registry so an unknown name fails startup
//! rather than first use.

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use hydra_core::{ActionRegistry, ActionSchema, Decision, ParamKind, ParamSpec};
use serde::Deserialize;
use thiserror::Error;

use crate::agt::{AgtAdapter, AgtError, AgtPolicyError};

/// Hard startup error from the `hydra.yaml` loader (§4.2).
#[derive(Debug, Error)]
pub enum ConfigError {
    #[error("config file error: {0}")]
    Io(#[from] std::io::Error),

    #[error("invalid hydra.yaml at {where_}: {message}")]
    Invalid { where_: String, message: String },

    #[error("invalid hydra.yaml YAML: {0}")]
    Yaml(#[from] serde_yaml::Error),
}

fn invalid(where_: &str, message: impl Into<String>) -> ConfigError {
    ConfigError::Invalid {
        where_: where_.to_owned(),
        message: message.into(),
    }
}

/// Strict raw `hydra.yaml` document (§4.2). `deny_unknown_fields`
/// rejects any unrecognized key at every derived mapping level.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawConfig {
    version: u32,
    data_dir: PathBuf,
    head_path: PathBuf,
    listen: SocketAddr,
    agt_policy: PathBuf,
    rules: PathBuf,
    actions: BTreeMap<String, RawAction>,
    connectors: BTreeMap<String, serde_yaml::Value>,
    #[serde(default)]
    context: BTreeMap<String, Vec<String>>,
    /// Phase 8.1 (§4.14): optional non-secret Telegram control-plane
    /// block. Kept as a raw `Value` so [`Self::validate`] can reject
    /// unknown keys with the same strictness as every other block
    /// (the bot token itself never lives in YAML — see
    /// [`TelegramConfig`]).
    #[serde(default)]
    telegram: Option<serde_yaml::Value>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawAction {
    default: String,
    connector: String,
    params: BTreeMap<String, RawParam>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawParam {
    #[serde(rename = "type")]
    type_: String,
    required: bool,
}

fn param_kind(where_: &str, type_: &str) -> Result<ParamKind, ConfigError> {
    match type_ {
        "integer" => Ok(ParamKind::Integer),
        "string" => Ok(ParamKind::Str),
        "boolean" => Ok(ParamKind::Bool),
        "array" => Ok(ParamKind::Array),
        "object" => Ok(ParamKind::Object),
        "any" => Ok(ParamKind::Any),
        other => Err(invalid(
            where_,
            format!(
                "unknown param type {other:?} (expected integer, string, boolean, array, object, or any)"
            ),
        )),
    }
}

fn parse_action_default(where_: &str, raw: &str) -> Result<Decision, ConfigError> {
    match raw {
        "allow" => Ok(Decision::Allow),
        "deny" => Ok(Decision::Deny),
        "require_approval" | "needs_approval" => Ok(Decision::NeedsApproval),
        other => Err(invalid(
            where_,
            format!(
                "unknown action default {other:?} (expected allow, deny, require_approval, or needs_approval)"
            ),
        )),
    }
}

/// One validated connector block (§4.2 complete schemas).
#[derive(Debug, Clone, PartialEq)]
pub enum Connector {
    Mock {
        name: String,
        idempotent: bool,
    },
    HttpWebhook {
        name: String,
        idempotent: bool,
        url: String,
        secret_env: String,
        timeout_secs: u64,
    },
    Llm {
        name: String,
        idempotent: bool,
        adapter: String,
        base_url: Option<String>,
        model: Option<String>,
        api_key_env: Option<String>,
        timeout_secs: u64,
    },
}

impl Connector {
    #[must_use]
    pub fn name(&self) -> &str {
        match self {
            Connector::Mock { name, .. }
            | Connector::HttpWebhook { name, .. }
            | Connector::Llm { name, .. } => name,
        }
    }
    #[must_use]
    pub fn idempotent(&self) -> bool {
        match self {
            Connector::Mock { idempotent, .. }
            | Connector::HttpWebhook { idempotent, .. }
            | Connector::Llm { idempotent, .. } => *idempotent,
        }
    }
    #[must_use]
    pub fn kind(&self) -> &'static str {
        match self {
            Connector::Mock { .. } => "mock",
            Connector::HttpWebhook { .. } => "http_webhook",
            Connector::Llm { .. } => "llm",
        }
    }
}

/// A registered action type.
#[derive(Debug, Clone, PartialEq)]
pub struct RegisteredAction {
    pub action_type: String,
    pub default: Decision,
    pub connector: String,
    pub schema: ActionSchema,
}

/// Default env var naming the Telegram bot token (§4.14 `token_env`).
pub const DEFAULT_TELEGRAM_TOKEN_ENV: &str = "HYDRA_TELEGRAM_BOT_TOKEN";

/// Default `getUpdates` long-poll timeout, seconds (§4.14).
pub const DEFAULT_TELEGRAM_POLL_TIMEOUT_SECS: u64 = 30;

/// Inclusive bounds for `telegram.poll_timeout_secs` (§4.14): a
/// zero/negative timeout would busy-spin the poller, and values above
/// the Bot API's practical long-poll window risk proxy timeouts.
pub const TELEGRAM_POLL_TIMEOUT_MIN: u64 = 1;
pub const TELEGRAM_POLL_TIMEOUT_MAX: u64 = 60;

/// Validated non-secret Telegram control-plane settings (§4.14,
/// Phase 8.1). The `hydra.yaml` `telegram:` block carries only these
/// fields — never the bot token, which lives in
/// `<data_dir>/telegram.json` (0600) or the env var named by
/// `token_env`. Absent block = disabled ([`Self::default`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TelegramConfig {
    /// Master switch (default `false`).
    pub enabled: bool,
    /// Name of the env var holding the bot token when no
    /// `telegram.json` exists (default `HYDRA_TELEGRAM_BOT_TOKEN`).
    pub token_env: String,
    /// `getUpdates` long-poll timeout in seconds (default 30,
    /// validated `1..=60`).
    pub poll_timeout_secs: u64,
}

impl Default for TelegramConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            token_env: DEFAULT_TELEGRAM_TOKEN_ENV.to_owned(),
            poll_timeout_secs: DEFAULT_TELEGRAM_POLL_TIMEOUT_SECS,
        }
    }
}

/// Validate the optional `telegram:` block (§4.14). Strict like every
/// other block: unknown keys are a hard startup error, `token_env`
/// must be a valid env var name, and `poll_timeout_secs` must be in
/// `1..=60`. An absent block yields [`TelegramConfig::default`]
/// (disabled). A present-but-empty block is valid (all defaults).
fn validate_telegram(block: Option<&serde_yaml::Value>) -> Result<TelegramConfig, ConfigError> {
    let Some(block) = block else {
        return Ok(TelegramConfig::default());
    };
    let where_ = "telegram";
    let serde_yaml::Value::Mapping(map) = block else {
        return Err(invalid(where_, "telegram block must be a mapping"));
    };
    reject_unknown_keys(where_, map, &["enabled", "token_env", "poll_timeout_secs"])?;
    let enabled = expect_bool(where_, map, "enabled", false)?.unwrap_or(false);
    let token_env = match expect_string(where_, map, "token_env", false)? {
        Some(raw) => validate_env_name(where_, "token_env", &raw)?,
        None => DEFAULT_TELEGRAM_TOKEN_ENV.to_owned(),
    };
    let poll_timeout_secs = expect_u64(
        where_,
        map,
        "poll_timeout_secs",
        DEFAULT_TELEGRAM_POLL_TIMEOUT_SECS,
    )?;
    if !(TELEGRAM_POLL_TIMEOUT_MIN..=TELEGRAM_POLL_TIMEOUT_MAX).contains(&poll_timeout_secs) {
        return Err(invalid(
            where_,
            format!(
                "poll_timeout_secs must be between {TELEGRAM_POLL_TIMEOUT_MIN} and \
                 {TELEGRAM_POLL_TIMEOUT_MAX}, got {poll_timeout_secs}"
            ),
        ));
    }
    Ok(TelegramConfig {
        enabled,
        token_env,
        poll_timeout_secs,
    })
}

/// Fully validated `hydra.yaml` (§4.2), ready for startup.
#[derive(Debug, Clone, PartialEq)]
pub struct HydraConfig {
    version: u32,
    data_dir: PathBuf,
    head_path: PathBuf,
    listen: SocketAddr,
    agt_policy: PathBuf,
    rules_path: PathBuf,
    actions: BTreeMap<String, RegisteredAction>,
    connectors: BTreeMap<String, Connector>,
    context: BTreeMap<String, Vec<String>>,
    /// Validated `telegram:` block (§4.14; defaults when absent).
    telegram: TelegramConfig,
    /// Exact source bytes; hashed into `rule_set_hash` (Phase 2.3).
    raw_yaml: String,
}

impl HydraConfig {
    /// Parse and validate a `hydra.yaml` document from a string.
    ///
    /// # Errors
    /// Returns [`ConfigError`] on any malformed YAML, unknown key,
    /// missing required field, unknown param type / action default /
    /// connector kind, connector schema violation, or action referencing
    /// an unregistered connector. All errors abort startup (§4.2).
    pub fn parse(raw: &str) -> Result<Self, ConfigError> {
        // `serde_yaml` silently overwrites duplicate keys in a mapping;
        // reject them up front so `hydra.yaml` typos like `version: 1`
        // followed by `version: 2` cannot smuggle a second definition.
        reject_yaml_duplicates(raw)?;

        let raw_cfg: RawConfig = serde_yaml::from_str(raw)?;
        Self::validate(raw_cfg, raw)
    }

    /// Load, parse, and validate `hydra.yaml` from disk (§4.2).
    ///
    /// # Errors
    /// Returns [`ConfigError`] if the file cannot be read or fails
    /// [`HydraConfig::parse`] validation.
    pub fn load_from_file(path: impl AsRef<Path>) -> Result<Self, ConfigError> {
        let raw = std::fs::read_to_string(path.as_ref())?;
        Self::parse(&raw)
    }

    fn validate(raw: RawConfig, raw_yaml: &str) -> Result<Self, ConfigError> {
        if raw.version != 1 {
            return Err(invalid(
                "version",
                format!("unsupported config version {}; expected 1", raw.version),
            ));
        }

        // Connectors first: actions reference them by name, and an
        // unknown name must fail here, not at first execution.
        let mut connectors = BTreeMap::new();
        for (name, block) in &raw.connectors {
            let connector = validate_connector(name, block)?;
            connectors.insert(name.clone(), connector);
        }

        let mut actions = BTreeMap::new();
        for (action_type, raw_action) in &raw.actions {
            let where_action = format!("actions.{action_type}");
            let default =
                parse_action_default(&format!("{where_action}.default"), &raw_action.default)?;

            if !connectors.contains_key(&raw_action.connector) {
                return Err(invalid(
                    &format!("{where_action}.connector"),
                    format!(
                        "unknown connector {:?} (not defined under connectors:)",
                        raw_action.connector
                    ),
                ));
            }

            let mut schema = ActionSchema::new();
            for (param_name, raw_param) in &raw_action.params {
                let where_param = format!("{where_action}.params.{param_name}");
                let kind = param_kind(&where_param, &raw_param.type_)?;
                let spec = if raw_param.required {
                    ParamSpec::required(kind)
                } else {
                    ParamSpec::optional(kind)
                };
                if schema.register(param_name.clone(), spec).is_some() {
                    return Err(invalid(
                        &where_param,
                        format!("duplicate param {param_name:?}"),
                    ));
                }
            }

            actions.insert(
                action_type.clone(),
                RegisteredAction {
                    action_type: action_type.clone(),
                    default,
                    connector: raw_action.connector.clone(),
                    schema,
                },
            );
        }

        Ok(Self {
            version: raw.version,
            data_dir: raw.data_dir,
            head_path: raw.head_path,
            listen: raw.listen,
            agt_policy: raw.agt_policy,
            rules_path: raw.rules,
            actions,
            connectors,
            context: raw.context,
            telegram: validate_telegram(raw.telegram.as_ref())?,
            raw_yaml: raw_yaml.to_owned(),
        })
    }

    /// Config format version (must be `1`).
    #[must_use]
    pub fn version(&self) -> u32 {
        self.version
    }

    /// Data directory (§4.2 `data_dir`).
    #[must_use]
    pub fn data_dir(&self) -> &Path {
        &self.data_dir
    }

    /// External head checkpoint path (§4.2 `head_path`).
    #[must_use]
    pub fn head_path(&self) -> &Path {
        &self.head_path
    }

    /// HTTP listen address (§4.2 `listen`).
    #[must_use]
    pub fn listen(&self) -> SocketAddr {
        self.listen
    }

    /// AGT policy file path (§4.2 `agt_policy`).
    #[must_use]
    pub fn agt_policy(&self) -> &Path {
        &self.agt_policy
    }

    /// Hydra rules file path (§4.2 `rules`).
    #[must_use]
    pub fn rules_path(&self) -> &Path {
        &self.rules_path
    }

    /// Operator context lists (§4.2 `context`).
    #[must_use]
    pub fn context(&self) -> &BTreeMap<String, Vec<String>> {
        &self.context
    }

    /// Telegram control-plane settings (§4.14; disabled by default).
    #[must_use]
    pub fn telegram(&self) -> &TelegramConfig {
        &self.telegram
    }

    /// One context list by name (e.g. `"approved_vendors"`).
    #[must_use]
    pub fn context_list(&self, name: &str) -> Option<&Vec<String>> {
        self.context.get(name)
    }

    /// Look up a registered action by type (§4.2 `actions:`).
    #[must_use]
    pub fn registered_action(&self, action_type: &str) -> Option<&RegisteredAction> {
        self.actions.get(action_type)
    }

    /// All registered action types, in deterministic order.
    pub fn action_types(&self) -> impl Iterator<Item = &String> {
        self.actions.keys()
    }

    /// Look up a connector by name (§4.2 `connectors:`).
    #[must_use]
    pub fn connector(&self, name: &str) -> Option<&Connector> {
        self.connectors.get(name)
    }

    /// All connector names, in deterministic order.
    pub fn connector_names(&self) -> impl Iterator<Item = &String> {
        self.connectors.keys()
    }

    /// Build the [`ActionRegistry`] (§4.2 `actions:` → §4.6 step 1/2)
    /// the Phase 1.2 strict parser consumes.
    #[must_use]
    pub fn registry(&self) -> ActionRegistry {
        let mut registry = ActionRegistry::new();
        for action in self.actions.values() {
            registry.register(action.action_type.clone(), action.schema.clone());
        }
        registry
    }

    /// Load the AGT policy profile named by `agt_policy` (§4.3).
    ///
    /// Startup must call this and abort on error — a missing, empty, or
    /// invalid `policies/agt.yaml` is a hard startup failure (T05, PRD
    /// §2); there is no fallback to an unloaded (allow-all) engine.
    ///
    /// # Errors
    /// Returns [`AgtError`] if the file at [`Self::agt_policy`] is missing,
    /// unreadable, empty (no policies declared), or rejected by the pinned
    /// engine.
    pub fn load_agt(&self) -> Result<AgtAdapter, AgtError> {
        let path = self.agt_policy.to_str().ok_or_else(|| {
            AgtError::Load(AgtPolicyError::Validation(
                "agt_policy path is not valid UTF-8".to_owned(),
            ))
        })?;
        AgtAdapter::load_from_file(path)
    }

    /// Load the Hydra rules file named by `rules` (§4.4), cross-checked
    /// against this config (registered action types, declared params,
    /// context lists).
    ///
    /// Startup must call this and abort on error — a missing or
    /// malformed `policies/rules.yaml` is a hard startup failure (T05).
    ///
    /// # Errors
    /// Returns [`crate::rules::RulesError`] if the file at
    /// [`Self::rules_path`] is missing, unreadable, or invalid.
    pub fn load_rules(&self) -> Result<crate::rules::Ruleset, crate::rules::RulesError> {
        crate::rules::Ruleset::load_from_file(&self.rules_path, self)
    }

    /// The exact `hydra.yaml` source bytes this config was parsed from
    /// (hashed into `rule_set_hash`, Phase 2.3).
    #[must_use]
    pub fn raw_yaml(&self) -> &str {
        &self.raw_yaml
    }
}
/// Reject duplicate mapping keys anywhere in the YAML document.
/// `serde_yaml::Value` collapses duplicates during parsing, so this
/// deserializes through a checking wrapper that errors on a repeated
/// key *while* the map is being visited. Mirrors the Phase 1.2
/// duplicate-key scan for JSON action bodies.
fn reject_yaml_duplicates(raw: &str) -> Result<(), ConfigError> {
    scan_yaml_duplicates(raw).map_err(|message| ConfigError::Invalid {
        where_: "hydra.yaml".to_owned(),
        message,
    })
}

/// Shared duplicate-key scanner for both YAML loaders (`hydra.yaml`
/// §4.2 and `rules.yaml` §4.4). Returns the duplicate-key message on
/// failure; malformed YAML also surfaces here (the checking wrapper
/// reports it with location info) — callers map either to their own
/// error type. Note: a document that is valid YAML but fails the
/// *schema* is not this scanner's concern.
pub(crate) fn scan_yaml_duplicates(raw: &str) -> Result<(), String> {
    use serde::de::{self, MapAccess, SeqAccess, Visitor};
    use serde::Deserializer;
    use std::fmt;

    #[derive(Debug)]
    #[allow(dead_code)]
    enum CheckedValue {
        Scalar,
        Seq(Vec<CheckedValue>),
        Map(BTreeMap<String, CheckedValue>),
    }

    impl<'de> Deserialize<'de> for CheckedValue {
        fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
        where
            D: Deserializer<'de>,
        {
            struct V;
            impl<'de> Visitor<'de> for V {
                type Value = CheckedValue;

                fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
                    f.write_str("any YAML value")
                }

                fn visit_bool<E: de::Error>(self, _v: bool) -> Result<CheckedValue, E> {
                    Ok(CheckedValue::Scalar)
                }
                fn visit_i64<E: de::Error>(self, _v: i64) -> Result<CheckedValue, E> {
                    Ok(CheckedValue::Scalar)
                }
                fn visit_u64<E: de::Error>(self, _v: u64) -> Result<CheckedValue, E> {
                    Ok(CheckedValue::Scalar)
                }
                fn visit_f64<E: de::Error>(self, _v: f64) -> Result<CheckedValue, E> {
                    Ok(CheckedValue::Scalar)
                }
                fn visit_str<E: de::Error>(self, _v: &str) -> Result<CheckedValue, E> {
                    Ok(CheckedValue::Scalar)
                }
                fn visit_string<E: de::Error>(self, _v: String) -> Result<CheckedValue, E> {
                    Ok(CheckedValue::Scalar)
                }
                fn visit_none<E: de::Error>(self) -> Result<CheckedValue, E> {
                    Ok(CheckedValue::Scalar)
                }
                fn visit_some<D2>(self, d: D2) -> Result<CheckedValue, D2::Error>
                where
                    D2: Deserializer<'de>,
                {
                    CheckedValue::deserialize(d)
                }
                fn visit_unit<E: de::Error>(self) -> Result<CheckedValue, E> {
                    Ok(CheckedValue::Scalar)
                }
                fn visit_seq<A>(self, mut seq: A) -> Result<CheckedValue, A::Error>
                where
                    A: SeqAccess<'de>,
                {
                    let mut items = Vec::new();
                    while let Some(item) = seq.next_element::<CheckedValue>()? {
                        items.push(item);
                    }
                    Ok(CheckedValue::Seq(items))
                }
                fn visit_map<A>(self, mut map: A) -> Result<CheckedValue, A::Error>
                where
                    A: MapAccess<'de>,
                {
                    let mut out: BTreeMap<String, CheckedValue> = BTreeMap::new();
                    while let Some(key) = map.next_key::<String>()? {
                        if out.contains_key(&key) {
                            return Err(de::Error::custom(format!(
                                "duplicate key {key:?} in mapping"
                            )));
                        }
                        let val: CheckedValue = map.next_value()?;
                        out.insert(key, val);
                    }
                    Ok(CheckedValue::Map(out))
                }
            }
            deserializer.deserialize_any(V)
        }
    }

    // Deserialize straight into CheckedValue (its visitor rejects
    // duplicate map keys as it walks). serde_yaml reports the error
    // with location info.
    let _checked: CheckedValue = serde_yaml::from_str(raw).map_err(|e| e.to_string())?;
    Ok(())
}

/// Connector field helper.
fn connector_field<'a>(
    where_: &str,
    map: &'a serde_yaml::Mapping,
    key: &str,
) -> Result<&'a serde_yaml::Value, ConfigError> {
    map.get(serde_yaml::Value::String(key.to_owned()))
        .ok_or_else(|| invalid(where_, format!("missing required key {key:?}")))
}

fn expect_bool(
    where_: &str,
    map: &serde_yaml::Mapping,
    key: &str,
    required: bool,
) -> Result<Option<bool>, ConfigError> {
    match map.get(serde_yaml::Value::String(key.to_owned())) {
        Some(serde_yaml::Value::Bool(b)) => Ok(Some(*b)),
        Some(_) => Err(invalid(where_, format!("key {key:?} must be a boolean"))),
        None if required => Err(invalid(where_, format!("missing required key {key:?}"))),
        None => Ok(None),
    }
}

fn expect_string(
    where_: &str,
    map: &serde_yaml::Mapping,
    key: &str,
    required: bool,
) -> Result<Option<String>, ConfigError> {
    match map.get(serde_yaml::Value::String(key.to_owned())) {
        Some(serde_yaml::Value::String(s)) => Ok(Some(s.clone())),
        Some(_) => Err(invalid(where_, format!("key {key:?} must be a string"))),
        None if required => Err(invalid(where_, format!("missing required key {key:?}"))),
        None => Ok(None),
    }
}

fn expect_u64(
    where_: &str,
    map: &serde_yaml::Mapping,
    key: &str,
    default: u64,
) -> Result<u64, ConfigError> {
    match map.get(serde_yaml::Value::String(key.to_owned())) {
        Some(serde_yaml::Value::Number(n)) => n.as_u64().ok_or_else(|| {
            invalid(
                where_,
                format!("key {key:?} must be a non-negative integer"),
            )
        }),
        Some(_) => Err(invalid(
            where_,
            format!("key {key:?} must be a non-negative integer"),
        )),
        None => Ok(default),
    }
}

fn reject_unknown_keys(
    where_: &str,
    map: &serde_yaml::Mapping,
    allowed: &[&str],
) -> Result<(), ConfigError> {
    for key in map.keys() {
        let key_str = match key {
            serde_yaml::Value::String(s) => s.clone(),
            other => format!("{other:?}"),
        };
        if !allowed.contains(&key_str.as_str()) {
            return Err(invalid(
                where_,
                format!("unknown key {key_str:?} (allowed: {})", allowed.join(", ")),
            ));
        }
    }
    Ok(())
}

fn validate_https_url(where_: &str, url: &str) -> Result<String, ConfigError> {
    let Some(rest) = url.strip_prefix("https://") else {
        return Err(invalid(
            where_,
            format!("url must be an https URL, got {url:?}"),
        ));
    };
    let host = rest.split(['/', '?', '#']).next().unwrap_or("");
    let host = host.rsplit('@').next().unwrap_or(host);
    let host = host.split(':').next().unwrap_or(host);
    if host.is_empty() {
        return Err(invalid(where_, format!("url has no host: {url:?}")));
    }
    Ok(url.to_owned())
}

fn validate_env_name(where_: &str, field: &str, name: &str) -> Result<String, ConfigError> {
    if name.is_empty() || !name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
        return Err(invalid(
            where_,
            format!(
                "{field} must be a valid env var name (ASCII alphanumeric or '_'), got {name:?}"
            ),
        ));
    }
    Ok(name.to_owned())
}

fn validate_connector(name: &str, block: &serde_yaml::Value) -> Result<Connector, ConfigError> {
    let where_ = format!("connectors.{name}");
    let serde_yaml::Value::Mapping(map) = block else {
        return Err(invalid(&where_, "connector block must be a mapping"));
    };

    let kind = match connector_field(&where_, map, "kind")? {
        serde_yaml::Value::String(s) => s.clone(),
        _ => {
            return Err(invalid(
                &where_,
                "key \"kind\" must be a string (mock, http_webhook, or llm)",
            ));
        }
    };

    match kind.as_str() {
        "mock" => {
            reject_unknown_keys(&where_, map, &["kind", "idempotent"])?;
            let idempotent =
                expect_bool(&where_, map, "idempotent", true)?.expect("required checked above");
            Ok(Connector::Mock {
                name: name.to_owned(),
                idempotent,
            })
        }
        "http_webhook" => {
            reject_unknown_keys(
                &where_,
                map,
                &["kind", "idempotent", "url", "secret_env", "timeout_secs"],
            )?;
            let idempotent =
                expect_bool(&where_, map, "idempotent", true)?.expect("required checked above");
            let url_raw =
                expect_string(&where_, map, "url", true)?.expect("required checked above");
            let url = validate_https_url(&where_, &url_raw)?;
            let secret_raw =
                expect_string(&where_, map, "secret_env", true)?.expect("required checked above");
            let secret_env = validate_env_name(&where_, "secret_env", &secret_raw)?;
            let timeout_secs = expect_u64(&where_, map, "timeout_secs", 10)?;
            Ok(Connector::HttpWebhook {
                name: name.to_owned(),
                idempotent,
                url,
                secret_env,
                timeout_secs,
            })
        }
        "llm" => {
            reject_unknown_keys(
                &where_,
                map,
                &[
                    "kind",
                    "idempotent",
                    "adapter",
                    "base_url",
                    "model",
                    "api_key_env",
                    "timeout_secs",
                ],
            )?;
            let idempotent =
                expect_bool(&where_, map, "idempotent", true)?.expect("required checked above");
            let adapter =
                expect_string(&where_, map, "adapter", false)?.unwrap_or_else(|| "mock".to_owned());
            let base_url = expect_string(&where_, map, "base_url", false)?;
            let model = expect_string(&where_, map, "model", false)?;
            let api_key_env = expect_string(&where_, map, "api_key_env", false)?;
            let timeout_secs = expect_u64(&where_, map, "timeout_secs", 30)?;

            if adapter == "openai_compatible" {
                if base_url.is_none() {
                    return Err(invalid(
                        &where_,
                        "adapter \"openai_compatible\" requires \"base_url\"",
                    ));
                }
                if model.is_none() {
                    return Err(invalid(
                        &where_,
                        "adapter \"openai_compatible\" requires \"model\"",
                    ));
                }
                if api_key_env.is_none() {
                    return Err(invalid(
                        &where_,
                        "adapter \"openai_compatible\" requires \"api_key_env\"",
                    ));
                }
            } else if adapter != "mock" {
                return Err(invalid(
                    &where_,
                    format!("unknown llm adapter {adapter:?} (expected mock or openai_compatible)"),
                ));
            }

            let api_key_env = match api_key_env {
                Some(raw) => Some(validate_env_name(&where_, "api_key_env", &raw)?),
                None => None,
            };

            Ok(Connector::Llm {
                name: name.to_owned(),
                idempotent,
                adapter,
                base_url,
                model,
                api_key_env,
                timeout_secs,
            })
        }
        other => Err(invalid(
            &where_,
            format!("unknown connector kind {other:?} (expected mock, http_webhook, or llm)"),
        )),
    }
}
