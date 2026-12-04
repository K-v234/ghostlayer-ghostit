//! Standalone command-channel daemon: the same loop the agent embeds. Used for tests and for hosts that run the
//! command channel without the eBPF agent. Configuration is read from the environment (see client::Config::from_env).
use std::time::Duration;

#[tokio::main]
async fn main() {
    tracing_subscriber::fmt().with_env_filter(tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into())).init();
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    match ghostit_control::Config::from_env(env!("CARGO_PKG_VERSION")) {
        None => eprintln!("GHOST_CONTROL_URL is not set"),
        Some(Err(e)) => eprintln!("bad configuration: {e}"),
        Some(Ok(cfg)) => {
            let secs: u64 = std::env::var("GHOST_CONTROL_RUN_SECONDS").ok().and_then(|v| v.parse().ok()).unwrap_or(0);
            if secs == 0 {
                ghostit_control::run(cfg).await;
            } else {
                let _ = tokio::time::timeout(Duration::from_secs(secs), ghostit_control::run(cfg)).await;
            }
        }
    }
}
