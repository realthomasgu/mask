//! The `mask` binary: CLI, launcher, TUI.

use std::process::ExitCode;

const VERSION: &str = env!("CARGO_PKG_VERSION");

fn main() -> ExitCode {
    let mut args = std::env::args().skip(1);
    match args.next().as_deref() {
        Some("--version" | "-V") => {
            println!("mask {VERSION}");
            ExitCode::SUCCESS
        }
        _ => {
            eprintln!("mask {VERSION}: no commands yet. Phase 1 adds `mask run` and `mask serve`.");
            ExitCode::from(2)
        }
    }
}
