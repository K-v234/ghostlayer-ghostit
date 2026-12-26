//! Ghost IT Agent — Userspace Daemon
//! 
//! Reads kernel events from eBPF ring buffer,
//! normalizes them, and forwards to the telemetry pipeline.
//!
//! Copyright (c) 2026 Ghost Layer Technologies. All rights reserved.

use anyhow::Result;
use tracing::info;
use tracing_subscriber::EnvFilter;

mod config;
mod coalesce;
mod lossreport;
mod ratelimit;
mod events;
mod exec_argv;
mod auth_tail;
mod automation;
mod grpc_transport;
mod pipeline;
mod proc_start;
mod protection;

#[tokio::main]
async fn main() -> Result<()> {
    // Initialize structured logging
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| EnvFilter::new("info"))
        )
        .with_target(false)
        .with_thread_ids(false)
        .json()
        .init();

    rustls::crypto::aws_lc_rs::default_provider()
        .install_default()
        .expect("failed to install rustls crypto provider");

    info!(
        version = env!("CARGO_PKG_VERSION"),
        "Ghost IT Agent starting"
    );

    // Load configuration
    let config = config::AgentConfig::load()?;
    info!(
        "Configuration loaded"
    );

    // Start self-protection watchdog (C6)
    protection::start_watchdog(&config).await?;

    // Start pipeline forwarder
    let pipeline = pipeline::PipelineForwarder::new().await?;

    // SSH failed-login source for the T1110 detector (reads the auth log; off with GHOST_AUTH_TAIL=0)
    auth_tail::spawn(pipeline.outbox());

    // Tells the platform when this endpoint loses telemetry (kernel ring overflow, full channels); silent while nothing is lost
    lossreport::spawn(pipeline.outbox());

    // Command channel (blueprint 05 C): runs only when GHOST_CONTROL_URL is set
    ghostit_control::spawn_from_env(env!("CARGO_PKG_VERSION"));

    // Start eBPF event loop (C1)
    info!("Starting eBPF event loop");
    events::run_event_loop(pipeline, &config).await?;

    info!("Ghost IT Agent stopped");
    Ok(())
}
