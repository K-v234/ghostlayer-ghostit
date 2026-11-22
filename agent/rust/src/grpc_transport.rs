//! gRPC transport glue (GHOST_TRANSPORT=grpc): events go to the durable
//! sequence-indexed outbox; a background task delivers them to the gateway
//! over mTLS and deletes them only after a durable acknowledgement.
//!
//! env: GHOST_GW_URL (https://host:9443)  GHOST_GW_DOMAIN (name in gateway cert)
//!      GHOST_GW_CA / GHOST_GW_CERT / GHOST_GW_KEY (PEM file paths)
//!      GHOST_OUTBOX_DIR (default /var/lib/ghostit/outbox-v2)
use anyhow::{Context, Result};
use ghostit_sender::outbox::{linux_boot_id, Outbox};
use ghostit_sender::{mapper, sender};
use serde_json::Value;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

fn env(k: &str) -> Result<String> {
    std::env::var(k).with_context(|| format!("missing env {k}"))
}

pub fn start() -> Result<Arc<Outbox>> {
    let dir = std::env::var("GHOST_OUTBOX_DIR").unwrap_or_else(|_| "/var/lib/ghostit/outbox-v2".into());
    let outbox = Arc::new(Outbox::open(Path::new(&dir), &linux_boot_id())?);
    let cfg = sender::Config {
        endpoint: env("GHOST_GW_URL")?,
        domain: env("GHOST_GW_DOMAIN")?,
        ca_pem: std::fs::read(env("GHOST_GW_CA")?).context("read GHOST_GW_CA")?,
        cert_pem: std::fs::read(env("GHOST_GW_CERT")?).context("read GHOST_GW_CERT")?,
        key_pem: std::fs::read(env("GHOST_GW_KEY")?).context("read GHOST_GW_KEY")?,
        platform: "linux".into(),
        batch_size: 500,
        max_backoff: Duration::from_secs(30),
    };
    tokio::spawn(sender::run(outbox.clone(), cfg));
    // group commit for non-critical events: one fsync per 50 ms instead of per event
    let ob = outbox.clone();
    tokio::spawn(async move {
        let mut t = tokio::time::interval(Duration::from_millis(50));
        loop {
            t.tick().await;
            let _ = ob.sync();
        }
    });
    Ok(outbox)
}

/// Critical events are fsynced before this returns; standard events are group-committed.
pub fn push(outbox: &Outbox, event: Value) {
    let critical = mapper::is_critical(&event);
    if let Err(e) = tokio::task::block_in_place(|| outbox.push_with(event, critical)) {
        tracing::error!(error = %e, "gRPC outbox write failed -- event lost");
    }
}
