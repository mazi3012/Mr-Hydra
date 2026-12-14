//! Phase 8.1 tests: the optional non-secret `telegram:` block in
//! `hydra.yaml` (PRD §4.14).
//!
//! The block is disabled by default, every key is optional, unknown
//! keys are a hard startup error (the §4.2 strictness rule), the
//! `token_env` name is validated like every other env-var reference,
//! and `poll_timeout_secs` is bounded to `1..=60`.

use hydra_policy::{HydraConfig, TelegramConfig};

fn base_config() -> &'static str {
    "version: 1\ndata_dir: ./.hydra\nhead_path: ./.hydra/head.json\nlisten: 127.0.0.1:8080\nagt_policy: policies/agt.yaml\nrules: policies/rules.yaml\n\nactions:\n  payment.create:\n    default: deny\n    connector: ledger\n    params:\n      amount_minor: { type: integer, required: true }\n      vendor: { type: string, required: true }\n\nconnectors:\n  ledger:\n    kind: mock\n    idempotent: true\n"
}

fn with_telegram(block: &str) -> String {
    format!(
        "{base}\ntelegram:\n{block}",
        base = base_config().trim_end()
    )
}

#[test]
fn telegram_absent_is_disabled_with_defaults() {
    let cfg = HydraConfig::parse(base_config()).expect("config must parse");
    assert_eq!(cfg.telegram(), &TelegramConfig::default());
    assert!(!cfg.telegram().enabled);
    assert_eq!(cfg.telegram().token_env, "HYDRA_TELEGRAM_BOT_TOKEN");
    assert_eq!(cfg.telegram().poll_timeout_secs, 30);
}

#[test]
fn telegram_empty_block_is_valid_defaults() {
    let cfg = HydraConfig::parse(&with_telegram("")).expect("empty block must parse");
    assert_eq!(cfg.telegram(), &TelegramConfig::default());
}

#[test]
fn telegram_full_block_parses() {
    let cfg = HydraConfig::parse(&with_telegram(
        "  enabled: true\n  token_env: MY_BOT_TOKEN\n  poll_timeout_secs: 45\n",
    ))
    .expect("full telegram block must parse");
    assert!(cfg.telegram().enabled);
    assert_eq!(cfg.telegram().token_env, "MY_BOT_TOKEN");
    assert_eq!(cfg.telegram().poll_timeout_secs, 45);
}

#[test]
fn telegram_partial_block_uses_defaults_for_rest() {
    let cfg = HydraConfig::parse(&with_telegram("  poll_timeout_secs: 1\n"))
        .expect("partial telegram block must parse");
    assert!(!cfg.telegram().enabled);
    assert_eq!(cfg.telegram().token_env, "HYDRA_TELEGRAM_BOT_TOKEN");
    assert_eq!(cfg.telegram().poll_timeout_secs, 1);
}

#[test]
fn telegram_unknown_key_is_hard_error() {
    let err = HydraConfig::parse(&with_telegram(
        "  enabled: true\n  bot_token: should-never-be-in-yaml\n",
    ));
    assert!(err.is_err(), "token in yaml must be refused: {err:?}");
}

#[test]
fn telegram_non_mapping_block_is_hard_error() {
    let bad = format!("{}\ntelegram: enabled\n", base_config().trim_end());
    assert!(HydraConfig::parse(&bad).is_err());
}

#[test]
fn telegram_bad_token_env_name_is_hard_error() {
    let err = HydraConfig::parse(&with_telegram("  token_env: \"BAD-NAME!\"\n"));
    assert!(err.is_err(), "invalid env var name must fail: {err:?}");
}

#[test]
fn telegram_poll_timeout_bounds_are_enforced() {
    for bad in [0u64, 61, 3600] {
        let err = HydraConfig::parse(&with_telegram(&format!("  poll_timeout_secs: {bad}\n")));
        assert!(err.is_err(), "poll_timeout_secs {bad} must fail: {err:?}");
    }
    for good in [1u64, 60] {
        let cfg = HydraConfig::parse(&with_telegram(&format!("  poll_timeout_secs: {good}\n")))
            .expect("boundary timeout must parse");
        assert_eq!(cfg.telegram().poll_timeout_secs, good);
    }
}

#[test]
fn telegram_wrong_types_are_hard_errors() {
    assert!(HydraConfig::parse(&with_telegram("  enabled: \"yes\"\n")).is_err());
    assert!(HydraConfig::parse(&with_telegram("  poll_timeout_secs: soon\n")).is_err());
    assert!(HydraConfig::parse(&with_telegram("  poll_timeout_secs: -1\n")).is_err());
}
