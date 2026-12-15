#![cfg_attr(feature = "libfuzzer", no_main)]
//! Phase 9.2: fuzz the strict `policies/rules.yaml` loader (section 4.4).
//!
//! `Ruleset::parse` runs the YAML duplicate-key scanner, the decode,
//! and the startup cross-checks against `hydra.yaml` (registered
//! action types, declared params, context lists, operator/value
//! shapes). Every outcome must be `Ok`/`Err` — never panic or hang.
//! On `Ok`, the ruleset is evaluated against a fixed parsed action so
//! mutated rule/cap documents also exercise the section 4.6 steps 4-6
//! evaluation paths (deny > require_approval > allow, static caps,
//! `rule_error` faults) under fuzz.
//!
//! Run: `cargo +nightly fuzz run rules_yaml` (seed corpus in
//! `fuzz/corpus/rules_yaml/`).

mod common;

use std::hint::black_box;

use hydra_core::parse_action_request;
use hydra_policy::{AgtAdapter, Ruleset};

const EVAL_ACTION: &str = r#"{
  "request_id": "fuzz-eval-1",
  "type": "payment.create",
  "params": {"amount_minor": 500000, "currency": "INR", "vendor": "Acme"}
}"#;

fn fuzz(data: &[u8]) {
    let raw = common::as_text(data);
    let stack = common::stack();
    let config = &stack.config;
    if let Ok(rules) = Ruleset::parse(&raw, config) {
        // Exercise evaluation with the mutated document: an unloaded
        // AGT adapter denies at the gate (fail-closed), a loaded one
        // runs rules/caps — either way evaluation must be total.
        let agt = AgtAdapter::load_from_yaml(common::AGT_YAML).expect("starter AGT seed must load");
        let registry = config.registry();
        if let Ok(action) = parse_action_request(EVAL_ACTION, Some(&registry)) {
            let eval = rules.evaluate(config, &agt, &action);
            black_box(eval);
        }
        black_box(rules);
    }
}

#[cfg(feature = "libfuzzer")]
libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    fuzz(data);
});

/// Plain-build entry point (CI smoke without nightly/libFuzzer):
/// reads each file given on the command line and runs it through
/// [`fuzz`], so a panic on a seed fails the build. With no arguments
/// there is nothing to replay (libFuzzer's runtime drives `fuzz`
/// directly). Excluded when the `libfuzzer` feature supplies `main`.
#[cfg(not(feature = "libfuzzer"))]
fn main() {
    for path in std::env::args().skip(1) {
        let data = std::fs::read(&path).expect("seed file must be readable");
        fuzz(&data);
    }
}
