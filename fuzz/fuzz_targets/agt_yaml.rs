#![cfg_attr(feature = "libfuzzer", no_main)]
//! Phase 9.2: fuzz the AGT policy loader (section 4.3) via the adapter.
//!
//! `AgtAdapter::load_from_yaml` runs the empty-profile guard, then the
//! pinned `agentmesh` engine decode. Both must return `Ok`/`Err` and
//! never panic or hang on arbitrary bytes (the pinned engine is
//! third-party code parsing untrusted YAML — exactly the surface 9.2
//! exists to probe). On `Ok`, the loaded engine evaluates the starter
//! actions, which must also be total.
//!
//! Run: `cargo +nightly fuzz run agt_yaml` (seed corpus in
//! `fuzz/corpus/agt_yaml/`).

mod common;

use std::hint::black_box;

use hydra_core::parse_action_request;
use hydra_policy::AgtAdapter;

const EVAL_ACTION: &str = r#"{
  "request_id": "fuzz-eval-1",
  "type": "payment.create",
  "params": {"amount_minor": 500000, "currency": "INR", "vendor": "Acme"}
}"#;

fn fuzz(data: &[u8]) {
    let raw = common::as_text(data);
    if let Ok(agt) = AgtAdapter::load_from_yaml(&raw) {
        let registry = common::registry();
        if let Ok(action) = parse_action_request(EVAL_ACTION, Some(registry)) {
            let verdict = agt.evaluate_agt(registry, &action);
            black_box(verdict);
        }
        black_box(agt);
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
