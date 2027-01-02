//! ghostit-winsidecar: loopback JSON-lines in, durable mTLS gRPC out.
//! env: GHOST_GW_URL GHOST_GW_DOMAIN GHOST_GW_CA GHOST_GW_CERT GHOST_GW_KEY (as the Linux agent)
//!      GHOST_OUTBOX_DIR (default C:\ProgramData\GhostIT\outbox-v2 on Windows)
//!      GHOST_SIDECAR_LISTEN (default 127.0.0.1:9100; must be a loopback address)
use ghostit_sender::{outbox::Outbox, sender};
use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;
use tokio::net::TcpListener;
use tokio::sync::Semaphore;

fn env(k: &str) -> Result<String, String> {
    std::env::var(k).map_err(|_| format!("missing env {k}"))
}
fn rd(k: &str) -> Result<Vec<u8>, String> {
    let p = env(k)?;
    std::fs::read(&p).map_err(|e| format!("read {k}: {e}"))
}

/// Stable id for this install, kept next to the outbox so unacked records survive restarts.
fn boot_id(dir: &Path) -> String {
    let f = dir.join("boot_id");
    if let Ok(s) = std::fs::read_to_string(&f) {
        let s = s.trim().to_string();
        if !s.is_empty() {
            return s;
        }
    }
    let ns = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(1);
    let id = format!("win-{ns:x}");
    let _ = std::fs::write(&f, &id);
    id
}

async fn real() -> Result<(), String> {
    let default_dir = if cfg!(windows) { r"C:\ProgramData\GhostIT\outbox-v2" } else { "/var/lib/ghostit/outbox-win" };
    let dir = std::env::var("GHOST_OUTBOX_DIR").unwrap_or_else(|_| default_dir.into());
    std::fs::create_dir_all(&dir).map_err(|e| format!("create {dir}: {e}"))?;
    let listen: SocketAddr = std::env::var("GHOST_SIDECAR_LISTEN")
        .unwrap_or_else(|_| "127.0.0.1:9100".into())
        .parse()
        .map_err(|e| format!("GHOST_SIDECAR_LISTEN: {e}"))?;
    if !listen.ip().is_loopback() {
        return Err("GHOST_SIDECAR_LISTEN must be a loopback address".into());
    }
    let floor = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_micros() as u64)
        .unwrap_or(1);
    let outbox = Arc::new(
        Outbox::open_with_floor(Path::new(&dir), &boot_id(Path::new(&dir)), floor).map_err(|e| format!("outbox: {e}"))?,
    );
    outbox.set_sensor("etw");
    let cfg = sender::Config {
        endpoint: env("GHOST_GW_URL")?,
        domain: env("GHOST_GW_DOMAIN")?,
        ca_pem: rd("GHOST_GW_CA")?,
        cert_pem: rd("GHOST_GW_CERT")?,
        key_pem: rd("GHOST_GW_KEY")?,
        platform: "windows".into(),
        batch_size: 500,
        max_backoff: Duration::from_secs(30),
        agent_build: sender::build_id("windows-sidecar", env!("CARGO_PKG_VERSION"), option_env!("GHOST_BUILD_SHA")),
    };
    tokio::spawn(sender::run(outbox.clone(), cfg));
    let ob = outbox.clone();
    tokio::spawn(async move {
        let mut t = tokio::time::interval(Duration::from_millis(50));
        loop {
            t.tick().await;
            let _ = ob.sync();
        }
    });
    let key = winsidecar::resolve_key(
        std::env::var("GHOST_SIDECAR_KEY").ok(),
        std::env::var("GHOST_SIDECAR_KEY_FILE").ok(),
        std::env::var("GHOST_SIDECAR_REQUIRE_KEY").map(|v| v == "1").unwrap_or(false),
        |p| std::fs::read_to_string(p),
    )?;
    if key.is_none() {
        eprintln!("ghostit-winsidecar: WARNING: no sidecar key is configured, so any local process can send events to {listen}. Set GHOST_SIDECAR_KEY_FILE and GHOST_SIDECAR_REQUIRE_KEY=1 (scripts/windows/register_tasks.ps1 does this).");
    }
    let key: Arc<Option<String>> = Arc::new(key);
    let listener = TcpListener::bind(listen).await.map_err(|e| format!("bind {listen}: {e}"))?;
    eprintln!("ghostit-winsidecar: listening on {listen}, outbox {dir}");
    let gate = Arc::new(Semaphore::new(16));
    loop {
        let (sock, _) = listener.accept().await.map_err(|e| format!("accept: {e}"))?;
        let permit = match gate.clone().try_acquire_owned() {
            Ok(p) => p,
            Err(_) => continue, // too many collectors: drop the connection
        };
        let ob = outbox.clone();
        let key = key.clone();
        tokio::spawn(async move {
            let st = winsidecar::handle_conn_duplex_keyed(sock, &ob, key.as_deref()).await;
            // Every close is logged: a collector that keeps reconnecting is the first sign of trouble.
            eprintln!("ghostit-winsidecar: connection closed: {st:?}");
            drop(permit);
        });
    }
}

#[tokio::main]
async fn main() {
    if let Err(e) = real().await {
        eprintln!("ghostit-winsidecar: {e}");
        std::process::exit(1);
    }
}
