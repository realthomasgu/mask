//! The `mask` binary: CLI, launcher, TUI.

mod key;
mod run;
mod scan;
mod serve;
mod terms;
mod upstream;

use std::ffi::OsString;
use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Parser, Subcommand};

#[derive(Parser)]
#[command(
    name = "mask",
    version,
    about = "Swap private values for realistic fakes before a prompt reaches a cloud model.",
    arg_required_else_help = true
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Run a command with its model traffic routed through Mask.
    ///
    /// Example: mask run claude
    Run {
        /// Append each outbound request and each inbound response to FILE as JSONL.
        #[arg(long, value_name = "FILE")]
        tap: Option<PathBuf>,

        /// The command and its arguments. Put `--` first if you pass `mask run` flags.
        #[arg(
            required = true,
            trailing_var_arg = true,
            allow_hyphen_values = true,
            value_name = "COMMAND"
        )]
        command: Vec<OsString>,
    },

    /// Run the proxy on a fixed port until you stop it.
    Serve {
        /// Port on 127.0.0.1. Port 0 picks a free one.
        #[arg(long, default_value_t = 6275)]
        port: u16,

        /// Append each outbound request and each inbound response to FILE as JSONL.
        #[arg(long, value_name = "FILE")]
        tap: Option<PathBuf>,
    },

    /// Print FILE, or stdin, with private values swapped for fakes.
    Redact {
        file: Option<PathBuf>,

        /// Skip the names tied to this machine (user, host, git identity).
        #[arg(long)]
        no_env: bool,
    },

    /// List what Mask finds in each file. Exits 1 if it finds anything.
    Check {
        #[arg(required = true, value_name = "FILE")]
        files: Vec<PathBuf>,

        /// Skip the names tied to this machine (user, host, git identity).
        #[arg(long)]
        no_env: bool,
    },
}

/// Masking arrives in Phase 3. Until then each start says so on stderr.
const UNMASKED_WARNING: &str =
    "mask: warning: this build forwards requests unmasked. Masking arrives in a later phase.";

fn main() -> ExitCode {
    let cli = Cli::parse();
    // these two need no proxy and no runtime
    let command = match cli.command {
        Command::Redact { file, no_env } => return finish(scan::redact(file, no_env)),
        Command::Check { files, no_env } => return finish(scan::check(files, no_env)),
        other => other,
    };
    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(error) => {
            eprintln!("mask: cannot start the async runtime: {error}");
            return ExitCode::FAILURE;
        }
    };
    let outcome = match command {
        Command::Run { tap, command } => runtime.block_on(run::run(tap, command)),
        Command::Serve { port, tap } => runtime.block_on(serve::serve(port, tap)),
        Command::Redact { .. } | Command::Check { .. } => unreachable!("handled above"),
    };
    // Open client connections must not hold the process after the work ends.
    runtime.shutdown_background();
    finish(outcome)
}

fn finish(outcome: Result<ExitCode, String>) -> ExitCode {
    match outcome {
        Ok(code) => code,
        Err(message) => {
            eprintln!("mask: {message}");
            ExitCode::FAILURE
        }
    }
}
