//! SSH failed-login source for the T1110 (brute force) detector.
//!
//! Replaces scripts/auth_watcher.py, which sent over the removed legacy TCP path. This tails the auth log and puts one
//! `auth_failure` event per failed password into the same durable outbox as every other event, so it travels over the
//! gateway's mTLS channel and gets a sequence number, a boot id and tenant stamping like the rest.
//! Event shape (what detection/engine.py reads): type=auth_failure, daddr=<source address>, args=<user name>.
//!
//! env: GHOST_AUTH_LOG (default /var/log/auth.log; use /var/log/secure on RHEL-like systems), GHOST_AUTH_TAIL=0 to turn off.
//! A system with no auth log file (journald only) is logged once a minute and nothing else happens: the agent keeps running.
use serde_json::{json, Value};
use std::io::{BufRead, BufReader, Seek, SeekFrom};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tracing::{info, warn};

/// At most this many events per minute leave the tailer; a password-spraying flood is already well past any threshold.
const MAX_PER_MINUTE: u32 = 600;

/// "Failed password for [invalid user ]NAME from ADDR port N ssh2" -> (NAME, ADDR). IPv4 and IPv6.
pub fn parse_failed_password(line: &str) -> Option<(String, String)> {
    let rest = &line[line.find("Failed password for ")? + "Failed password for ".len()..];
    let rest = rest.strip_prefix("invalid user ").unwrap_or(rest);
    let (user, rest) = rest.split_once(" from ")?;
    let addr = rest.split_whitespace().next()?;
    if user.is_empty() || user.contains(' ') || addr.is_empty() || !addr.chars().all(|c| c.is_ascii_hexdigit() || c == '.' || c == ':') {
        return None;
    }
    // the word "port" must follow, otherwise this is some other message that happens to contain the phrase
    if rest.split_whitespace().nth(1) != Some("port") {
        return None;
    }
    Some((user.chars().take(64).collect(), addr.to_string()))
}

pub fn event(user: &str, addr: &str, now_secs: f64) -> Value {
    json!({"type": "auth_failure", "comm": "sshd", "pid": 0, "uid": 0, "daddr": addr, "args": user, "timestamp": now_secs})
}

fn inode(p: &str) -> Option<u64> {
    use std::os::unix::fs::MetadataExt;
    std::fs::metadata(p).ok().map(|m| m.ino())
}

/// Start the tailer on its own thread. Does nothing when GHOST_AUTH_TAIL=0.
pub fn spawn(outbox: Arc<ghostit_sender::outbox::Outbox>) {
    if std::env::var("GHOST_AUTH_TAIL").map(|v| v == "0").unwrap_or(false) {
        info!("auth log tail disabled (GHOST_AUTH_TAIL=0)");
        return;
    }
    let path = std::env::var("GHOST_AUTH_LOG").unwrap_or_else(|_| "/var/log/auth.log".into());
    std::thread::Builder::new()
        .name("auth-tail".into())
        .spawn(move || run(&path, &outbox))
        .ok();
}

fn run(path: &str, outbox: &ghostit_sender::outbox::Outbox) {
    let mut missing_logged = 0u32;
    loop {
        let file = match std::fs::File::open(path) {
            Ok(f) => f,
            Err(e) => {
                if missing_logged % 60 == 0 {
                    warn!(path, error = %e, "auth log not readable; SSH brute-force detection has no data until it is");
                }
                missing_logged += 1;
                std::thread::sleep(Duration::from_secs(60));
                continue;
            }
        };
        missing_logged = 0;
        info!(path, "tailing auth log for failed SSH logins");
        let ino = inode(path);
        let mut rd = BufReader::new(file);
        let _ = rd.seek(SeekFrom::End(0)); // only new lines: old failures are not replayed after a restart
        let (mut window_start, mut sent) = (std::time::Instant::now(), 0u32);
        let mut line = String::new();
        loop {
            line.clear();
            match rd.read_line(&mut line) {
                Ok(0) => {
                    std::thread::sleep(Duration::from_millis(500));
                    // rotated (new file under the same name) or truncated: reopen
                    let rotated = inode(path) != ino;
                    let len = rd.get_ref().metadata().map(|m| m.len()).unwrap_or(0);
                    let pos = rd.stream_position().unwrap_or(0);
                    if rotated || len < pos {
                        break;
                    }
                }
                Ok(_) => {
                    if let Some((user, addr)) = parse_failed_password(&line) {
                        if window_start.elapsed() >= Duration::from_secs(60) {
                            window_start = std::time::Instant::now();
                            sent = 0;
                        }
                        if sent < MAX_PER_MINUTE {
                            sent += 1;
                            let now = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs_f64()).unwrap_or(0.0);
                            crate::grpc_transport::push(outbox, event(&user, &addr, now));
                        }
                    }
                }
                Err(_) => break, // unreadable bytes or I/O error: reopen
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_valid_and_invalid_user_lines() {
        let l = "Dec 24 10:00:01 vm sshd[123]: Failed password for invalid user bob from 192.168.1.7 port 51234 ssh2";
        assert_eq!(parse_failed_password(l), Some(("bob".into(), "192.168.1.7".into())));
        let l = "Dec 24 10:00:01 vm sshd[123]: Failed password for root from 2001:db8::1 port 22 ssh2";
        assert_eq!(parse_failed_password(l), Some(("root".into(), "2001:db8::1".into())));
    }

    #[test]
    fn ignores_other_lines() {
        for l in [
            "Dec 24 sshd[1]: Accepted password for alice from 10.0.0.1 port 22 ssh2",
            "Dec 24 sshd[1]: Failed password for from 10.0.0.1 port 22",
            "Dec 24 sshd[1]: Failed password for bob from not-an-ip!! port 22",
            "Dec 24 sshd[1]: Failed password for bob from 10.0.0.1 something else",
            "",
        ] {
            assert_eq!(parse_failed_password(l), None, "{l}");
        }
    }

    #[test]
    fn event_has_the_fields_the_detector_reads() {
        let e = event("bob", "10.0.0.9", 1.0);
        assert_eq!(e["type"], "auth_failure");
        assert_eq!(e["daddr"], "10.0.0.9");
        assert_eq!(e["args"], "bob");
        assert!(ghostit_sender::mapper::is_critical(&e));
    }
}
