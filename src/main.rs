use std::{error::Error, io, net::IpAddr, process::ExitCode, sync::Arc};

use clap::Parser;
use sli_proxy::{config::Config, dns::DohResolver, proxy::run_server};
use tokio::net::{TcpListener, lookup_host};
use tracing::level_filters::LevelFilter;
use tracing_subscriber::EnvFilter;

#[tokio::main]
async fn main() -> ExitCode {
    let config = Config::parse();
    init_logging(config.log_level);
    match run(&config).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            tracing::error!("{error}");
            ExitCode::FAILURE
        }
    }
}

async fn run(config: &Config) -> Result<(), Box<dyn Error>> {
    let shutdown = shutdown_signal()?;
    let doh_ips = doh_server_ips(config).await?;
    let resolver = DohResolver::new(config.doh_url.clone(), &doh_ips, config.ip_preference)?;
    let listener = TcpListener::bind(config.listen)
        .await
        .map_err(|error| format!("cannot listen on {}: {error}", config.listen))?;

    tracing::info!(
        listen = %listener.local_addr()?,
        doh_url = %config.doh_url,
        split_mode = ?config.split_mode,
        ip_preference = ?config.ip_preference,
        "proxy started"
    );
    run_server(listener, Arc::new(resolver), config.into(), shutdown).await;
    tracing::info!("proxy stopped");
    Ok(())
}

/// Resolves a hostname-based DoH URL once, because the resolver cannot look up its own server.
async fn doh_server_ips(config: &Config) -> Result<Vec<IpAddr>, String> {
    if let Some(ip) = config.doh_ip {
        return Ok(vec![ip]);
    }
    let Some(host) = config.doh_url.domain() else {
        return Ok(Vec::new());
    };
    tracing::warn!(
        host,
        "resolving the DoH server with the system resolver, set --doh-ip to avoid this"
    );
    let addrs = lookup_host((host, 0))
        .await
        .map_err(|error| format!("cannot resolve DoH server {host}: {error}"))?;
    Ok(addrs.map(|addr| addr.ip()).collect())
}

#[cfg(unix)]
fn shutdown_signal() -> io::Result<impl Future<Output = ()>> {
    use tokio::signal::unix::{SignalKind, signal};

    let mut interrupt = signal(SignalKind::interrupt())?;
    let mut terminate = signal(SignalKind::terminate())?;
    Ok(async move {
        tokio::select! {
            _ = interrupt.recv() => {}
            _ = terminate.recv() => {}
        }
    })
}

#[cfg(windows)]
fn shutdown_signal() -> io::Result<impl Future<Output = ()>> {
    let mut interrupt = tokio::signal::windows::ctrl_c()?;
    Ok(async move {
        interrupt.recv().await;
    })
}

fn init_logging(level: LevelFilter) {
    let dependency_level = level.min(LevelFilter::WARN);
    let filter = EnvFilter::new(format!("{dependency_level},sli_proxy={level}"));
    tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_writer(io::stderr)
        .init();
}
