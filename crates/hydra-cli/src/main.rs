//! The `hydra` CLI binary (PRD §4.12).
//!
//! Phase 2.4: thin entry point — parse argv with clap and dispatch
//! through [`hydra_cli::run`], which maps every result to the §4.12
//! exit codes (0 allow/ok, 1 deny/test-failure, 2 error, 3
//! needs approval).

use std::process::ExitCode;

use clap::Parser;
use hydra_cli::{run, Cli};

fn main() -> ExitCode {
    run(Cli::parse())
}
