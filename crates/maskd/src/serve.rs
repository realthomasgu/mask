//! `mask serve`: the proxy on a fixed port.

use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Duration;

use mask_proxy::{Proxy, ProxyConfig};
use tokio::signal::unix::{SignalKind, signal};
use tokio::sync::watch;

use crate::scan::proxy_config;
use crate::upstream::routes_from_env;

/// How long open streams may run after a stop signal.
const GRACE: Duration = Duration::from_secs(5);

pub async fn serve(port: u16, tap: Option<PathBuf>) -> Result<ExitCode, String> {
    let own_port = (port != 0).then_some(port);
    let config = ProxyConfig {
        routes: routes_from_env(own_port)?,
        tap,
        mask: Some(proxy_config()?),
        ..ProxyConfig::default()
    };
    let signal_error = |error| format!("cannot install a signal handler: {error}");
    let mut interrupt = signal(SignalKind::interrupt()).map_err(signal_error)?;
    let mut terminate = signal(SignalKind::terminate()).map_err(signal_error)?;

    let proxy = Proxy::bind(config, port).await.map_err(|e| e.to_string())?;
    let base = format!("http://{}", proxy.local_addr());
    eprintln!("mask: listening on {base}");
    eprintln!("  ANTHROPIC_BASE_URL={base}/anthropic");
    eprintln!("  OPENAI_BASE_URL={base}/openai/v1");

    // The first signal stops the listener. Streams in flight get a grace
    // period, so one long reply cannot hold the process open.
    let (stopping, stopped) = watch::channel(false);
    tokio::spawn(async move {
        tokio::select! {
            _ = interrupt.recv() => {}
            _ = terminate.recv() => {}
        }
        let _ = stopping.send(true);
    });
    let mut on_stop = stopped.clone();
    let graceful = async move {
        let _ = on_stop.wait_for(|stop| *stop).await;
    };
    let mut on_deadline = stopped;
    let deadline = async move {
        let _ = on_deadline.wait_for(|stop| *stop).await;
        tokio::time::sleep(GRACE).await;
    };

    tokio::select! {
        result = proxy.serve(graceful) => {
            result.map_err(|error| format!("the proxy stopped: {error}"))?;
        }
        () = deadline => {}
    }
    Ok(ExitCode::SUCCESS)
}
