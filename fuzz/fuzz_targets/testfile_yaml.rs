#![cfg_attr(feature = "libfuzzer", no_main)]
//! Phase 9.2: fuzz the strict `tests.yaml` loader (section 4.12).
//!
//! `parse_test_file` runs the duplicate-key scanner, the decode, and
//! the case-shape validation (unique names, expected decisions,
//! params mapping conversion). Every outcome must be `Ok`/`Err` —
//! never panic or hang. On `Ok`, cases are run through the real
//! pipeline (`run_test_file`) against the starter stack, exercising
//! the mutated action payloads end-to-end.
//!
//! Run: `cargo +nightly fuzz run testfile_yaml` (seed corpus in
//! `fuzz/corpus/testfile_yaml/`).

mod common;

use std::hint::black_box;

use hydra_policy::{parse_test_file, AgtAdapter};

fn fuzz(data: &[u8]) {
    let raw = common::as_text(data);
    if let Ok(cases) = parse_test_file(&raw) {
        let stack = common::stack();
        let agt = AgtAdapter::load_from_yaml(common::AGT_YAML).expect("starter AGT seed must load");
        // `run_test_file` is the disk-loading twin of this exact
        // parse-then-evaluate pipeline, so exercising the parsed
        // cases in memory covers the same code without temp files:
        // each case's action params are serialized back to JSON and
        // run through the strict parser + rules evaluation, exactly
        // as `run_case` does. The mutated params therefore reach the
        // real evaluation path instead of a fixed action. Outcomes
        // (pass/fail vs. the case's expectation) are not asserted —
        // mutated documents may legitimately mismatch; totality is
        // the invariant (never panic, hang, or abort).
        let registry = stack.config.registry();
        for case in &cases {
            black_box(case.name());
            black_box(case.expected_decision());
            black_box(case.expected_rule_id());
            let body = serde_json::json!({
                "request_id": case.request_id(),
                "type": case.action_type(),
                "params": case.params(),
            })
            .to_string();
            if let Ok(action) = hydra_core::parse_action_request(&body, Some(&registry)) {
                if registry.contains(action.action_type()) {
                    let eval = stack.rules.evaluate(&stack.config, &agt, &action);
                    black_box(eval);
                }
            }
        }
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
