//! Ghost IT — C6: Agent Self-Protection
//!
//! Layer 1: systemd watchdog notification
//! Layer 2: separate-process watcher (agent_watchdog.py, installed by install.sh as ghostit-agent-watch.service; it alerts through Telegram when configured, else at critical level in the journal)
//! Layer 3: SHA-256 hash watchdog (advisory: Rekor lookup only when GHOST_REKOR_LOG_INDEX is set; mismatch logs a warning)
//! Layer 4: liveness is reported by the control service from the agent's command channel (control/liveness.py);
//!          the old signed heartbeat to the legacy pipeline (port 9001) was removed
//!
//! Copyright (c) 2026 Ghost Layer Technologies. All rights reserved.

use anyhow::Result;
use std::process;
use tracing::{info, warn, error};
use crate::config::AgentConfig;

pub async fn start_watchdog(_config: &AgentConfig) -> Result<()> {
    info!("Self-protection watchdog started (C6)");

    notify_systemd_ready();
    write_pid_file()?;
    // The hash check reads the whole binary and runs curl: keep it off the async worker threads.
    let _ = tokio::task::spawn_blocking(verify_binary_hash);

    tokio::spawn(async move {
        let mut ticker = tokio::time::interval(tokio::time::Duration::from_secs(60));
        loop {
            ticker.tick().await;
            notify_systemd_watchdog();
            let _ = tokio::task::spawn_blocking(verify_binary_hash);
        }
    });

    Ok(())
}

fn hex_encode(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{:02x}", b)).collect()
}

fn write_pid_file() -> Result<()> {
    let pid = process::id();
    let pid_path = "/var/run/ghost-agent.pid";
    match std::fs::write(pid_path, pid.to_string()) {
        Ok(_)  => info!(pid, "PID file written: {}", pid_path),
        Err(e) => warn!("Cannot write PID file: {} — continuing", e),
    }
    Ok(())
}

fn verify_binary_hash() {
    let binary_path = std::env::current_exe().unwrap_or_default();
    match std::fs::read(&binary_path) {
        Ok(bytes) => {
            use sha2::{Sha256, Digest};
            let local_hash = hex_encode(&Sha256::digest(&bytes));
            info!(
                binary = %binary_path.display(),
                hash = %local_hash,
                "Binary SHA-256 computed (C6 Layer 3)"
            );
            // Fetch expected hash from Rekor transparency log
            fetch_rekor_hash(&local_hash);
        }
        Err(e) => error!("Cannot read binary for hash check: {}", e),
    }
}

fn fetch_rekor_hash(local_hash: &str) {
    // Rekor log index from the release's cosign bundle. Advisory check only: with no index configured it is skipped
    // (a fixed default would fail for every new release, whose hash differs).
    let log_index = match std::env::var("GHOST_REKOR_LOG_INDEX") {
        Ok(v) if !v.trim().is_empty() && v.trim().chars().all(|c| c.is_ascii_digit()) => v.trim().to_string(),
        Ok(v) if !v.trim().is_empty() => {
            warn!("GHOST_REKOR_LOG_INDEX is not a number - Rekor check skipped");
            return;
        }
        _ => {
            info!("GHOST_REKOR_LOG_INDEX not set - Rekor check skipped (advisory only)");
            return;
        }
    };

    let url = format!(
        "https://rekor.sigstore.dev/api/v1/log/entries?logIndex={}",
        log_index
    );

    // Use std blocking HTTP via curl subprocess (avoids async complexity in sync context)
    match std::process::Command::new("curl")
        .args(["-sf", "--max-time", "10", &url])
        .output()
    {
        Ok(out) if out.status.success() => {
            let body = String::from_utf8_lossy(&out.stdout);
            // Rekor returns base64-encoded body — hash is nested inside
            // Search for hash value directly in raw JSON (it appears as a plain string)
            let hash_needle = format!("\"value\":\"{}\"", local_hash);
            let hash_needle2 = format!("\"hash\":\"{}\"", local_hash);
            if body.contains(local_hash) || body.contains(&hash_needle) || body.contains(&hash_needle2) {
                info!(
                    log_index = %log_index,
                    hash = %local_hash,
                    "Rekor hash verification PASSED (C6 Layer 3)"
                );
            } else {
                // Decode base64 body and search within
                // Extract body field and check decoded content
                if let Some(start) = body.find("\"body\":\"") {
                    let b64_start = start + 8;
                    if let Some(end) = body[b64_start..].find('"') {
                        let b64 = &body[b64_start..b64_start+end];
                        // Decode in-process; never build code from network data.
                        let decoded = decode_base64(b64);
                        if decoded.contains(local_hash) {
                            info!(
                                log_index = %log_index,
                                hash = %local_hash,
                                "Rekor hash verification PASSED (C6 Layer 3)"
                            );
                            return;
                        }
                    }
                }
                warn!(
                    log_index = %log_index,
                    local_hash = %local_hash,
                    "Rekor hash not matched — binary may not be registered or was updated"
                );
            }
        }
        Ok(_) => {
            warn!("Rekor fetch returned error — offline or rate limited");
        }
        Err(e) => {
            warn!("Cannot reach Rekor (C6 Layer 3): {} — continuing offline", e);
        }
    }
}

/// Minimal standard-alphabet base64 decoder (padding and whitespace tolerated); invalid input yields "".
fn decode_base64(input: &str) -> String {
    let mut buf: u32 = 0;
    let mut bits = 0u32;
    let mut out: Vec<u8> = Vec::new();
    for c in input.bytes() {
        let v = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            b'=' | b'\n' | b'\r' | b' ' => continue,
            _ => return String::new(),
        };
        buf = (buf << 6) | v as u32;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((buf >> bits) as u8);
            buf &= (1 << bits) - 1;
        }
    }
    String::from_utf8_lossy(&out).to_string()
}

#[cfg(test)]
mod tests {
    use super::decode_base64;
    #[test]
    fn decodes_base64() {
        assert_eq!(decode_base64("aGVsbG8="), "hello");
        assert_eq!(decode_base64("aGVsbG8gd29ybGQ="), "hello world");
        assert_eq!(decode_base64("a$b"), "");
    }
}

fn notify_systemd_ready() {
    if std::env::var("NOTIFY_SOCKET").is_ok() {
        let _ = std::process::Command::new("systemd-notify")
            .arg("--ready").status();
        info!("systemd: READY notified");
    }
}

fn notify_systemd_watchdog() {
    if std::env::var("NOTIFY_SOCKET").is_ok() {
        let _ = std::process::Command::new("systemd-notify")
            .arg("WATCHDOG=1").status();
    }
}
