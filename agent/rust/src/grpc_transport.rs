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
    // sequence floor = now in microseconds: never reuses numbers the gateway has already seen
    let floor = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_micros() as u64)
        .unwrap_or(1);
    let outbox = Arc::new(Outbox::open_with_floor(Path::new(&dir), &linux_boot_id(), floor)?);
    outbox.set_sensor("ebpf");
    let cfg = sender::Config {
        endpoint: env("GHOST_GW_URL")?,
        domain: env("GHOST_GW_DOMAIN")?,
        ca_pem: std::fs::read(env("GHOST_GW_CA")?).context("read GHOST_GW_CA")?,
        cert_pem: std::fs::read(env("GHOST_GW_CERT")?).context("read GHOST_GW_CERT")?,
        key_pem: std::fs::read(env("GHOST_GW_KEY")?).context("read GHOST_GW_KEY")?,
        platform: "linux".into(),
        batch_size: 500,
        max_backoff: Duration::from_secs(30),
        agent_build: sender::build_id("linux-ebpf", env!("CARGO_PKG_VERSION"), option_env!("GHOST_BUILD_SHA")),
    };
    tokio::spawn(sender::run(outbox.clone(), cfg));
    // group commit for non-critical events: one fsync per 50 ms instead of per event
    let ob = outbox.clone();
    tokio::spawn(async move {
        let mut t = tokio::time::interval(Duration::from_millis(50));
        loop {
            t.tick().await;
            if let Err(e) = ob.sync() {
                // Group commit failed (disk full or I/O error): the standard events in the page cache are not on disk. Say so, at most every 10 s.
                use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
                static LAST: AtomicU64 = AtomicU64::new(0);
                let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
                if now >= LAST.load(Relaxed) + 10 {
                    LAST.store(now, Relaxed);
                    tracing::error!(error = %e, "outbox sync failed: standard events may not be on disk");
                }
            }
        }
    });
    Ok(outbox)
}

/// Critical events are fsynced before this returns; standard events are group-committed.
pub fn push(outbox: &Outbox, event: Value) {
    let critical = mapper::is_critical(&event);
    // A critical event is tried a few times (a full disk is sometimes freed within seconds by log rotation); a failed attempt leaves
    // the outbox unchanged, so retrying cannot duplicate it. Standard events get one try.
    let attempts = if critical { 5 } else { 1 };
    let mut last = None;
    for n in 0..attempts {
        match tokio::task::block_in_place(|| outbox.push_with(event.clone(), critical)) {
            Ok(_) => return,
            Err(e) => {
                last = Some(e);
                if n + 1 < attempts {
                    std::thread::sleep(Duration::from_millis(200 * (n as u64 + 1)));
                }
            }
        }
    }
    if let Some(e) = last {
        tracing::error!(error = %e, critical, attempts, "gRPC outbox write failed -- event lost");
    }
}

/// Event from the agent's critical ring buffer: tagged so the mapper routes it to
/// the critical lane whatever its type is called.
pub fn push_critical(outbox: &Outbox, mut event: Value) {
    if let Value::Object(m) = &mut event {
        m.insert("lane".to_string(), Value::String("critical".to_string()));
    }
    push(outbox, event);
}
