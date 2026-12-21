//! `mask run [--] <cmd>`: start the proxy on a free port, point the child at
//! it, and return the child's exit code.

use std::ffi::OsString;
use std::io::IsTerminal;
use std::os::unix::process::ExitStatusExt;
use std::path::PathBuf;
use std::process::{ExitCode, ExitStatus};
use std::time::Duration;

use mask_proxy::{Proxy, ProxyConfig};
use nix::sys::signal::{Signal, kill};
use nix::unistd::Pid;
use tokio::process::Command;
use tokio::signal::unix::{SignalKind, signal};
use tokio::sync::oneshot;

use crate::scan::proxy_config;
use crate::upstream::routes_from_env;

/// The shell convention for "command found but not runnable" and "command not found".
const EXIT_CANNOT_RUN: u8 = 126;
const EXIT_NOT_FOUND: u8 = 127;

pub async fn run(tap: Option<PathBuf>, command: Vec<OsString>) -> Result<ExitCode, String> {
    let Some((program, args)) = command.split_first() else {
        return Err("no command given".to_owned());
    };
    let config = ProxyConfig {
        routes: routes_from_env(None)?,
        tap,
        mask: Some(proxy_config()?),
        ..ProxyConfig::default()
    };

    // Handlers go in before the child exists, so no signal slips between
    // the spawn and the first `select!`.
    let signal_error = |error| format!("cannot install a signal handler: {error}");
    let mut terminate = signal(SignalKind::terminate()).map_err(signal_error)?;
    let mut hangup = signal(SignalKind::hangup()).map_err(signal_error)?;
    let mut interrupt = signal(SignalKind::interrupt()).map_err(signal_error)?;
    let mut quit = signal(SignalKind::quit()).map_err(signal_error)?;

    let proxy = Proxy::bind(config, 0).await.map_err(|e| e.to_string())?;
    let base = format!("http://{}", proxy.local_addr());
    let (stop, stopped) = oneshot::channel::<()>();
    let server = tokio::spawn(proxy.serve(async {
        let _ = stopped.await;
    }));

    let mut child = Command::new(program);
    child
        .args(args)
        .env("ANTHROPIC_BASE_URL", format!("{base}/anthropic"))
        .env("OPENAI_BASE_URL", format!("{base}/openai/v1"))
        .env("OPENAI_API_BASE", format!("{base}/openai/v1"));
    for (name, value) in no_proxy_for_loopback() {
        child.env(name, value);
    }
    let mut child = match child.spawn() {
        Ok(child) => child,
        Err(error) => {
            eprintln!("mask: cannot run {}: {error}", program.to_string_lossy());
            let code = if error.kind() == std::io::ErrorKind::NotFound {
                EXIT_NOT_FOUND
            } else {
                EXIT_CANNOT_RUN
            };
            return Ok(ExitCode::from(code));
        }
    };
    let pid = child.id().and_then(|id| i32::try_from(id).ok());
    let forward = |signal: Signal| {
        if let Some(pid) = pid {
            // An error here means the child already exited.
            let _ = kill(Pid::from_raw(pid), signal);
        }
    };

    // Ctrl-C and Ctrl-\ come from the terminal, which signals the whole
    // foreground group. The child has its copy, and a second one would count
    // as a double press. With no terminal, the sender targeted Mask alone.
    let terminal = std::io::stdin().is_terminal()
        || std::io::stdout().is_terminal()
        || std::io::stderr().is_terminal();

    let status = loop {
        tokio::select! {
            status = child.wait() => break status,
            _ = terminate.recv() => forward(Signal::SIGTERM),
            _ = hangup.recv() => forward(Signal::SIGHUP),
            _ = interrupt.recv() => if !terminal { forward(Signal::SIGINT) },
            _ = quit.recv() => if !terminal { forward(Signal::SIGQUIT) },
        }
    };

    // The child is gone, so its connections are closed or closing.
    let _ = stop.send(());
    let _ = tokio::time::timeout(Duration::from_secs(2), server).await;

    let status = status.map_err(|error| format!("lost track of the child process: {error}"))?;
    Ok(ExitCode::from(exit_code(status)))
}

/// The child's exit code, or 128 plus the signal number as a shell reports it.
fn exit_code(status: ExitStatus) -> u8 {
    let code = match (status.code(), status.signal()) {
        (Some(code), _) => code,
        (None, Some(signal)) => 128 + signal,
        (None, None) => 1,
    };
    u8::try_from(code & 0xff).unwrap_or(1)
}

/// If the environment sends HTTP through a forward proxy, the child must
/// still reach Mask direct. Returns the `NO_PROXY` values to set.
fn no_proxy_for_loopback() -> Vec<(&'static str, String)> {
    let proxied = [
        "HTTP_PROXY",
        "http_proxy",
        "HTTPS_PROXY",
        "https_proxy",
        "ALL_PROXY",
        "all_proxy",
    ]
    .iter()
    .any(|name| std::env::var_os(name).is_some_and(|value| !value.is_empty()));
    if !proxied {
        return Vec::new();
    }
    ["NO_PROXY", "no_proxy"]
        .into_iter()
        .map(|name| {
            let current = std::env::var(name).unwrap_or_default();
            (name, extend_no_proxy(&current))
        })
        .collect()
}

fn extend_no_proxy(current: &str) -> String {
    let mut entries: Vec<&str> = current
        .split(',')
        .map(str::trim)
        .filter(|entry| !entry.is_empty())
        .collect();
    for host in ["127.0.0.1", "localhost"] {
        if !entries.contains(&host) {
            entries.push(host);
        }
    }
    entries.join(",")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn no_proxy_gains_loopback_once() {
        assert_eq!(extend_no_proxy(""), "127.0.0.1,localhost");
        assert_eq!(
            extend_no_proxy("corp.example, localhost"),
            "corp.example,localhost,127.0.0.1"
        );
        assert_eq!(
            extend_no_proxy("127.0.0.1,localhost"),
            "127.0.0.1,localhost"
        );
    }

    #[test]
    fn exit_codes_follow_the_shell() {
        assert_eq!(exit_code(ExitStatus::from_raw(7 << 8)), 7);
        assert_eq!(exit_code(ExitStatus::from_raw(0)), 0);
        // Raw status 15 means "killed by SIGTERM".
        assert_eq!(exit_code(ExitStatus::from_raw(15)), 143);
    }
}
