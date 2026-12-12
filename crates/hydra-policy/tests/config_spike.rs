//! Phase 2.1 tests: strict `hydra.yaml` config loader + action schema
//! registry (§4.2).

use hydra_core::{parse_action_request, Decision, ParamKind};
use hydra_policy::{Connector, HydraConfig};

fn valid_config() -> &'static str {
    "version: 1\ndata_dir: ./.hydra\nhead_path: ./.hydra/head.json\nlisten: 127.0.0.1:8080\nagt_policy: policies/agt.yaml\nrules: policies/rules.yaml\n\nactions:\n  payment.create:\n    default: deny\n    connector: ledger\n    params:\n      amount_minor: { type: integer, required: true }\n      currency: { type: string, required: true }\n      vendor: { type: string, required: true }\n\nconnectors:\n  ledger:\n    kind: mock\n    idempotent: true\n\ncontext:\n  approved_vendors: [Acme, Globex]\n"
}

#[test]
fn parses_valid_config_and_builds_registry() {
    let cfg = HydraConfig::parse(valid_config()).expect("config must parse");
    assert_eq!(cfg.version(), 1);
    assert_eq!(cfg.action_types().count(), 1);
    assert_eq!(cfg.connector_names().count(), 1);
    let action = cfg
        .registered_action("payment.create")
        .expect("action registered");
    assert_eq!(action.connector, "ledger");
    assert_eq!(action.default, Decision::Deny);
    assert_eq!(cfg.connector("ledger").map(|c| c.kind()), Some("mock"));
    let reg = cfg.registry();
    assert!(reg.contains("payment.create"));
    let ok = r#"{"request_id": "inv-1", "type": "payment.create", "params": {"amount_minor": 5, "currency": "INR", "vendor": "Acme"}}"#;
    assert!(parse_action_request(ok, Some(&reg)).is_ok());
    let missing_required = r#"{"request_id": "inv-1", "type": "payment.create", "params": {"amount_minor": 5, "currency": "INR"}}"#;
    assert!(
        parse_action_request(missing_required, Some(&reg)).is_err(),
        "T01: missing required vendor must fail"
    );
}

#[test]
fn unknown_top_level_key_is_error() {
    let bad = format!("{}\nextra_key: 1\n", valid_config().trim_end());
    assert!(HydraConfig::parse(&bad).is_err());
}

#[test]
fn unknown_param_key_is_error() {
    let bad = valid_config().replace(
        "amount_minor: { type: integer, required: true }",
        "amount_minor: { type: integer, required: true, wrong: 1 }",
    );
    assert!(HydraConfig::parse(&bad).is_err());
}

#[test]
fn duplicate_yaml_key_is_error() {
    let bad = format!("{}\nversion: 2\n", valid_config().trim_end());
    assert!(HydraConfig::parse(&bad).is_err());
}

#[test]
fn unknown_action_default_is_error() {
    let bad = valid_config().replace("default: deny", "default: block");
    assert!(HydraConfig::parse(&bad).is_err());
}

#[test]
fn unknown_param_type_is_error() {
    let bad = valid_config().replace(
        "{ type: integer, required: true }",
        "{ type: float, required: true }",
    );
    assert!(HydraConfig::parse(&bad).is_err());
}

#[test]
fn action_with_unknown_connector_is_error() {
    let bad = valid_config().replace("connector: ledger", "connector: ghost");
    assert!(HydraConfig::parse(&bad).is_err());
}

#[test]
fn missing_connector_kind_is_error() {
    let bad = valid_config().replace("kind: mock\n    idempotent: true", "idempotent: true");
    assert!(HydraConfig::parse(&bad).is_err());
}

#[test]
fn unknown_connector_kind_is_error() {
    let bad = valid_config().replace("kind: mock", "kind: ftp");
    assert!(HydraConfig::parse(&bad).is_err());
}

#[test]
fn mock_with_unknown_key_is_error() {
    let bad = valid_config().replace("idempotent: true", "idempotent: true\n    bogus: 1");
    assert!(HydraConfig::parse(&bad).is_err());
}

fn empty_actions_with(connector_block: &str) -> String {
    format!("version: 1\ndata_dir: ./.hydra\nhead_path: ./.hydra/head.json\nlisten: 127.0.0.1:8080\nagt_policy: policies/agt.yaml\nrules: policies/rules.yaml\nactions: {{}}\nconnectors:\n{connector_block}\ncontext: {{}}\n")
}

#[test]
fn http_webhook_requires_https_url() {
    let bad = empty_actions_with("  hook:\n    kind: http_webhook\n    idempotent: true\n    url: http://example.com/hook\n    secret_env: HOOK_SECRET");
    assert!(
        HydraConfig::parse(&bad).is_err(),
        "http (non-https) URL must be rejected"
    );
}

#[test]
fn http_webhook_valid_https_url_parses_with_default_timeout() {
    let good = empty_actions_with("  hook:\n    kind: http_webhook\n    idempotent: true\n    url: https://example.com/hook\n    secret_env: HOOK_SECRET");
    let cfg = HydraConfig::parse(&good).expect("https webhook must parse");
    match cfg.connector("hook") {
        Some(Connector::HttpWebhook {
            timeout_secs,
            url,
            secret_env,
            idempotent,
            ..
        }) => {
            assert_eq!(*timeout_secs, 10);
            assert_eq!(url.as_str(), "https://example.com/hook");
            assert_eq!(secret_env.as_str(), "HOOK_SECRET");
            assert!(*idempotent);
        }
        other => panic!("expected HttpWebhook, got {other:?}"),
    }
}

#[test]
fn http_webhook_missing_secret_env_is_error() {
    let bad = empty_actions_with(
        "  hook:\n    kind: http_webhook\n    idempotent: true\n    url: https://example.com/hook",
    );
    assert!(HydraConfig::parse(&bad).is_err());
}

#[test]
fn llm_mock_adapter_needs_nothing_extra() {
    let good = empty_actions_with("  llm1:\n    kind: llm\n    idempotent: false");
    let cfg = HydraConfig::parse(&good).expect("mock llm must parse");
    match cfg.connector("llm1") {
        Some(Connector::Llm {
            adapter,
            timeout_secs,
            base_url,
            ..
        }) => {
            assert_eq!(adapter.as_str(), "mock");
            assert_eq!(*timeout_secs, 30);
            assert!(base_url.is_none());
        }
        other => panic!("expected Llm, got {other:?}"),
    }
}

#[test]
fn llm_openai_compatible_requires_base_url_model_and_key() {
    let missing_base = empty_actions_with("  llm1:\n    kind: llm\n    idempotent: false\n    adapter: openai_compatible\n    model: gpt\n    api_key_env: LLM_API_KEY");
    assert!(HydraConfig::parse(&missing_base).is_err());
    let missing_model = empty_actions_with("  llm1:\n    kind: llm\n    idempotent: false\n    adapter: openai_compatible\n    base_url: https://api.example.com\n    api_key_env: LLM_API_KEY");
    assert!(HydraConfig::parse(&missing_model).is_err());
    let missing_key = empty_actions_with("  llm1:\n    kind: llm\n    idempotent: false\n    adapter: openai_compatible\n    base_url: https://api.example.com\n    model: gpt");
    assert!(HydraConfig::parse(&missing_key).is_err());
    let good = empty_actions_with("  llm1:\n    kind: llm\n    idempotent: false\n    adapter: openai_compatible\n    base_url: https://api.example.com\n    model: gpt\n    api_key_env: LLM_API_KEY");
    assert!(HydraConfig::parse(&good).is_ok());
}

#[test]
fn llm_unknown_adapter_is_error() {
    let bad =
        empty_actions_with("  llm1:\n    kind: llm\n    idempotent: false\n    adapter: anthropic");
    assert!(HydraConfig::parse(&bad).is_err());
}

#[test]
fn bad_version_is_error() {
    let bad = valid_config().replace("version: 1", "version: 2");
    assert!(HydraConfig::parse(&bad).is_err());
}

#[test]
fn context_is_parsed() {
    let cfg = HydraConfig::parse(valid_config()).unwrap();
    assert_eq!(
        cfg.context_list("approved_vendors").map(|v| v.as_slice()),
        Some(&["Acme".to_string(), "Globex".to_string()][..])
    );
}

#[test]
fn registered_action_reports_schema() {
    let cfg = HydraConfig::parse(valid_config()).unwrap();
    let action = cfg.registered_action("payment.create").unwrap();
    let amount = action.schema.param("amount_minor").unwrap();
    assert_eq!(amount.kind(), ParamKind::Integer);
    assert!(amount.is_required());
    let vendor = action.schema.param("vendor").unwrap();
    assert_eq!(vendor.kind(), ParamKind::Str);
    assert!(vendor.is_required());
    assert_eq!(action.schema.len(), 3);
}

#[test]
fn load_from_file_roundtrip() {
    let dir = std::env::temp_dir().join(format!("hydra-cfg-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("hydra.yaml");
    std::fs::write(&path, valid_config()).unwrap();
    let cfg = HydraConfig::load_from_file(&path).expect("load_from_file");
    assert!(cfg.registry().contains("payment.create"));
    let _ = std::fs::remove_dir_all(&dir);
}
