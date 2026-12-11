//! `hydra-runtime` — intent -> execute -> result protocol, in-process
//! connectors (`mock`, `http_webhook`), `spawn_guard` supervision, and the
//! static YAML workflow / LLM runner.
//!
//! Phase 1.1: workspace skeleton only. Implementation lands in Phases 5-7
//! (PRD section 5). No external `hydra-head-*` processes exist in v1.
