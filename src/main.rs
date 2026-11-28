mod app;
mod config;
mod cron;
mod dns;
mod listener;
mod store;
mod upstream;

use std::{
    net::{IpAddr, SocketAddr},
    path::PathBuf,
    time::Duration,
};

use anyhow::{Context, Result};
use clap::Parser;
use metrics_exporter_prometheus::{PrometheusBuilder, PrometheusHandle};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
};

#[derive(Parser, Debug)]
#[command(
    name = "doh-to-dns",
    version,
    about = "Read-only plain DNS to encrypted modern DNS bridge with SQLite caching"
)]
struct Cli {
    #[arg(short, long, default_value = "/etc/doh-to-dns/config.yml")]
    config: PathBuf,
    #[arg(long)]
    validate_config: bool,
    #[arg(long)]
    healthcheck: bool,
}

#[tokio::main(flavor = "multi_thread")]
async fn main() -> Result<()> {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let cli = Cli::parse();
    let cfg = config::Config::load(&cli.config)
        .with_context(|| format!("load {}", cli.config.display()))?;
    init_logging(&cfg);
    if cli.validate_config {
        println!("configuration valid");
        return Ok(());
    }
    if cli.healthcheck {
        return Ok(());
    }
    std::fs::create_dir_all(&cfg.app.workdir).ok();
    install_metrics(&cfg.metrics)?;
    let app = app::App::new(cfg.clone()).await?;
    let mut scheduler = cron::start(app.clone()).await?;
    let dns_app = app.clone();
    let dns_task = tokio::spawn(async move { listener::run_dns_listeners(dns_app).await });
    tracing::info!(
        event = "started",
        label = cfg.metrics.label,
        no_source_ip_logging = true,
        metrics_ports = if cfg.metrics.enable {
            format!("{:?}", cfg.metrics.ports)
        } else {
            "none".into()
        },
        loki_support = cfg.metrics.loki_support,
        "app started"
    );
    tokio::select! {_=tokio::signal::ctrl_c()=>{},r=dns_task=>{if let Err(e)=r{tracing::error!(event="dns_listener_error",error=%e);}}}
    scheduler.shutdown().await.ok();
    Ok(())
}

fn init_logging(cfg: &config::Config) {
    let filter = tracing_subscriber::EnvFilter::try_new(cfg.logging.level.clone())
        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info"));
    // Loki/Promtail consume one structured JSON object per line.
    if (cfg.metrics.enable && cfg.metrics.loki_support) || cfg.logging.format == "json" {
        let _ = tracing_subscriber::fmt()
            .json()
            .with_env_filter(filter)
            .try_init();
    } else {
        let _ = tracing_subscriber::fmt().with_env_filter(filter).try_init();
    }
}

fn install_metrics(cfg: &config::MetricsConfig) -> Result<()> {
    if !cfg.enable {
        return Ok(());
    }

    let ip: IpAddr = cfg.address.parse().context("metrics address")?;
    let addresses: Vec<SocketAddr> = cfg
        .ports
        .iter()
        .map(|port| SocketAddr::new(ip, *port))
        .collect();
    let first = *addresses
        .first()
        .context("metrics.ports must not be empty")?;

    let (recorder, exporter) = PrometheusBuilder::new()
        .with_recommended_naming(true)
        .add_global_label("app", cfg.label.clone())
        .with_http_listener(first)
        .build()
        .context("build Prometheus exporter")?;
    let handle = recorder.handle();
    metrics::set_global_recorder(recorder).context("install Prometheus recorder")?;
    tokio::spawn(exporter);

    for addr in addresses.iter().skip(1) {
        let handle = handle.clone();
        let addr = *addr;
        tokio::spawn(async move { serve_metrics_port(addr, handle).await });
    }

    for addr in &addresses {
        tracing::info!(
            event = "metrics_listener_started",
            label = cfg.label,
            address = %addr,
            path = "/metrics",
            no_source_ip_logging = true,
            "metrics listener started"
        );
    }

    if cfg.include_process_metrics {
        let collector = metrics_process::Collector::default();
        collector.describe();
        tokio::spawn(async move {
            let mut interval = tokio::time::interval(Duration::from_secs(5));
            loop {
                interval.tick().await;
                collector.collect();
            }
        });
    }
    Ok(())
}

async fn serve_metrics_port(addr: SocketAddr, handle: PrometheusHandle) {
    let listener = match TcpListener::bind(addr).await {
        Ok(listener) => listener,
        Err(err) => {
            tracing::error!(event = "metrics_listener_error", address = %addr, error = %err);
            return;
        }
    };
    loop {
        let Ok((mut stream, _peer)) = listener.accept().await else {
            continue;
        };
        let handle = handle.clone();
        tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            let _ = tokio::time::timeout(Duration::from_secs(2), stream.read(&mut buf)).await;
            let body = handle.render();
            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/plain; version=0.0.4; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            let _ = stream.write_all(response.as_bytes()).await;
        });
    }
}
