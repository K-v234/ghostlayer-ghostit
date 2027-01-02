//! mTLS gRPC delivery with durable-ack semantics and exponential backoff.
use crate::mapper::map_event;
use crate::outbox::Outbox;
use crate::pb::ingest_client::IngestClient;
use crate::pb::EventBatch;
use std::time::Duration;
use tonic::transport::{Certificate, Channel, ClientTlsConfig, Endpoint, Identity};

#[derive(Clone)]
pub struct Config {
    pub endpoint: String, // https://host:9443
    pub domain: String,   // name expected in the gateway certificate
    pub ca_pem: Vec<u8>,
    pub cert_pem: Vec<u8>,
    pub key_pem: Vec<u8>,
    pub platform: String, // "linux" | "windows"
    pub batch_size: usize,
    pub max_backoff: Duration,
    /// Which agent build sent the event (`<component>/<version>[+<sha>]`, see `build_id`). Empty = send nothing.
    pub agent_build: String,
}

/// Longest build text sent with an event (the gateway limits attribute values).
pub const BUILD_ID_MAX: usize = 64;

/// `<component>/<version>` or `<component>/<version>+<sha>`. Only letters, digits and `. _ - +` are kept (anything else becomes `_`),
/// and the text is cut at `BUILD_ID_MAX`, so a bad build string can never make the gateway refuse a batch.
pub fn build_id(component: &str, version: &str, sha: Option<&str>) -> String {
    let mut s = format!("{component}/{version}");
    if let Some(h) = sha.filter(|h| !h.is_empty()) {
        s.push('+');
        s.push_str(h);
    }
    s.chars().map(|c| if c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | '+' | '/') { c } else { '_' }).take(BUILD_ID_MAX).collect()
}

/// Adds the agent build to an event as attribute `agent_build`, unless the event already carries one or no build is configured.
pub fn stamp_build(e: &mut crate::pb::Event, build: &str) {
    if !build.is_empty() {
        e.attributes.entry("agent_build".to_string()).or_insert_with(|| build.to_string());
    }
}

#[derive(Debug)]
pub enum SendError {
    Transport(String),
    Rpc(tonic::Status),
    NotDurable,
    Io(std::io::Error),
}
impl std::fmt::Display for SendError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{:?}", self)
    }
}
impl std::error::Error for SendError {}

pub async fn connect(cfg: &Config) -> Result<IngestClient<Channel>, SendError> {
    let tls = ClientTlsConfig::new()
        .ca_certificate(Certificate::from_pem(&cfg.ca_pem))
        .identity(Identity::from_pem(&cfg.cert_pem, &cfg.key_pem))
        .domain_name(cfg.domain.clone());
    let ch = Endpoint::from_shared(cfg.endpoint.clone())
        .map_err(|e| SendError::Transport(e.to_string()))?
        .tls_config(tls)
        .map_err(|e| SendError::Transport(e.to_string()))?
        .connect_timeout(Duration::from_secs(5))
        .timeout(Duration::from_secs(15))
        .connect()
        .await
        .map_err(|e| SendError::Transport(e.to_string()))?;
    Ok(IngestClient::new(ch))
}

enum Outcome {
    Done(usize),
    Rejected(String), // permanent: the gateway will never accept this content
}

async fn send_once(
    outbox: &Outbox,
    client: &mut IngestClient<Channel>,
    cfg: &Config,
    recs: &[crate::outbox::Record],
) -> Result<Outcome, SendError> {
    let boot = recs[0].boot_id.clone();
    let batch = EventBatch { events: recs.iter().map(|r| { let mut e = map_event(r, &cfg.platform); stamp_build(&mut e, &cfg.agent_build); e }).collect() };
    match client.send_batch(batch).await {
        Ok(resp) => {
            let ack = resp.into_inner();
            if !ack.durable {
                return Err(SendError::NotDurable);
            }
            // never trust an ack beyond what this batch contained
            let last = recs.last().unwrap().seq;
            let through = ack.accepted_through_sequence.min(last);
            outbox.ack_through(&boot, through).map(Outcome::Done).map_err(SendError::Io)
        }
        Err(st) if st.code() == tonic::Code::InvalidArgument => Ok(Outcome::Rejected(st.message().to_string())),
        Err(st) => Err(SendError::Rpc(st)),
    }
}

/// Sends one batch. Records are removed only up to the sequence the gateway
/// confirmed as durable. A permanently rejected batch is split so one bad event
/// can never block the others: the bad event goes to rejected.log and is skipped.
/// Transient errors (unavailable, not durable, ...) leave everything in place.
pub async fn send_one_batch(
    outbox: &Outbox,
    client: &mut IngestClient<Channel>,
    cfg: &Config,
) -> Result<usize, SendError> {
    let recs = outbox.peek_batch(cfg.batch_size);
    if recs.is_empty() {
        return Ok(0);
    }
    match send_once(outbox, client, cfg, &recs).await? {
        Outcome::Done(n) => Ok(n),
        Outcome::Rejected(first_reason) => {
            let mut removed = 0;
            let mut reason = first_reason;
            if recs.len() > 1 {
                for r in &recs {
                    match send_once(outbox, client, cfg, std::slice::from_ref(r)).await? {
                        Outcome::Done(n) => removed += n,
                        Outcome::Rejected(why) => {
                            outbox.dead_letter(r, &why).map_err(SendError::Io)?;
                            removed += outbox.ack_through(&r.boot_id, r.seq).map_err(SendError::Io)?;
                        }
                    }
                }
            } else {
                outbox.dead_letter(&recs[0], &reason).map_err(SendError::Io)?;
                removed += outbox.ack_through(&recs[0].boot_id, recs[0].seq).map_err(SendError::Io)?;
                reason.clear();
            }
            Ok(removed)
        }
    }
}

/// Drains the outbox completely, or returns the first error (records stay).
pub async fn drain(
    outbox: &Outbox,
    client: &mut IngestClient<Channel>,
    cfg: &Config,
) -> Result<usize, SendError> {
    let mut total = 0;
    loop {
        let n = send_one_batch(outbox, client, cfg).await?;
        if n == 0 {
            return Ok(total);
        }
        total += n;
    }
}

/// Records that must have been delivered before a drained queue triggers a heap trim (GHOST_SENDER_TRIM_AFTER, 0 = never).
fn trim_after_from_env() -> usize {
    std::env::var("GHOST_SENDER_TRIM_AFTER").ok().and_then(|v| v.trim().parse().ok()).unwrap_or(20_000)
}

/// True when a real backlog has been delivered and nothing is queued any more.
fn should_trim(delivered_since_trim: usize, trim_after: usize, outbox_empty: bool) -> bool {
    trim_after > 0 && delivered_since_trim >= trim_after && outbox_empty
}

/// Gives freed heap pages back to the OS (glibc only). A drained backlog leaves the allocator's arenas fragmented, so the
/// process keeps its peak memory otherwise (measured 27 Nov: 96 MB during the backlog, 131 MB after the drain).
#[cfg(all(target_os = "linux", target_env = "gnu"))]
fn release_memory() {
    unsafe {
        libc::malloc_trim(0);
    }
}
#[cfg(not(all(target_os = "linux", target_env = "gnu")))]
fn release_memory() {}

/// Long-running loop: reconnects with exponential backoff, wakes on new events.
/// Run it in a task and abort the task to stop it.
pub async fn run(outbox: std::sync::Arc<Outbox>, cfg: Config) {
    let mut backoff = Duration::from_millis(500);
    let mut client: Option<IngestClient<Channel>> = None;
    let mut since_trim = 0usize;
    let trim_after = trim_after_from_env();
    loop {
        if client.is_none() {
            match connect(&cfg).await {
                Ok(c) => client = Some(c),
                Err(e) => {
                    eprintln!("ghostit-sender: connect failed: {e}");
                    tokio::time::sleep(backoff).await;
                    backoff = (backoff * 2).min(cfg.max_backoff);
                    continue;
                }
            }
        }
        match drain(&outbox, client.as_mut().unwrap(), &cfg).await {
            Ok(n) => {
                since_trim += n;
                if should_trim(since_trim, trim_after, outbox.is_empty()) {
                    release_memory();
                    eprintln!("ghostit-sender: released memory after delivering {since_trim} records");
                    since_trim = 0;
                }
                backoff = Duration::from_millis(500);
                tokio::select! {
                    _ = outbox.notify.notified() => {}
                    _ = tokio::time::sleep(Duration::from_secs(5)) => {}
                }
            }
            Err(e) => {
                eprintln!("ghostit-sender: send failed, will retry: {e}");
                client = None;
                tokio::time::sleep(backoff).await;
                backoff = (backoff * 2).min(cfg.max_backoff);
            }
        }
    }
}

#[cfg(test)]
mod trim_tests {
    use super::*;

    #[test]
    fn trim_rules() {
        assert!(!should_trim(100_000, 0, true), "0 disables it");
        assert!(!should_trim(1_000, 20_000, true), "a small backlog is not worth a trim");
        assert!(!should_trim(50_000, 20_000, false), "not while records are still queued");
        assert!(should_trim(50_000, 20_000, true));
    }

    #[cfg(all(target_os = "linux", target_env = "gnu"))]
    fn rss_anon_kb() -> usize {
        std::fs::read_to_string("/proc/self/status").unwrap().lines()
            .find(|l| l.starts_with("RssAnon:")).and_then(|l| l.split_whitespace().nth(1)?.parse().ok()).unwrap()
    }

    #[cfg(all(target_os = "linux", target_env = "gnu"))]
    #[test]
    fn release_memory_returns_a_fragmented_heap() {
        let mut keep: Vec<Vec<u8>> = Vec::new();
        let all: Vec<Vec<u8>> = (0..200_000).map(|_| vec![7u8; 512]).collect();
        for (i, v) in all.into_iter().enumerate() {
            if i % 50 == 0 { keep.push(v); }   // survivors scatter through the heap so it cannot shrink from the top
        }
        let before = rss_anon_kb();
        release_memory();
        let after = rss_anon_kb();
        assert!(after + 20_000 < before, "RssAnon before {before} kB, after trim {after} kB");
        drop(keep);
    }

    fn ev() -> crate::pb::Event {
        let rec = crate::outbox::Record { boot_id: "b".into(), seq: 1, event_id: "e".into(), time_ns: 1, event: serde_json::json!({"type": "exec", "pid": 4}) };
        map_event(&rec, "linux")
    }

    #[test]
    fn build_id_has_component_version_and_optional_sha() {
        assert_eq!(build_id("linux-ebpf", "0.3.1", None), "linux-ebpf/0.3.1");
        assert_eq!(build_id("linux-ebpf", "0.3.1", Some("ab12cd")), "linux-ebpf/0.3.1+ab12cd");
        assert_eq!(build_id("windows-sidecar", "0.1.0", Some("")), "windows-sidecar/0.1.0", "an empty sha is not added");
    }

    #[test]
    fn build_id_is_safe_and_bounded() {
        let b = build_id("a b", "1.0 \"x\"\n", Some(&"f".repeat(200)));
        assert!(b.len() <= BUILD_ID_MAX);
        assert!(b.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | '+' | '/')), "{b}");
        assert!(b.starts_with("a_b/1.0__x__"), "{b}");
    }

    #[test]
    fn stamp_adds_the_build_once_and_never_overwrites() {
        let mut e = ev();
        assert!(!e.attributes.contains_key("agent_build"));
        stamp_build(&mut e, "linux-ebpf/0.3.1");
        assert_eq!(e.attributes.get("agent_build").map(String::as_str), Some("linux-ebpf/0.3.1"));
        stamp_build(&mut e, "other/9");
        assert_eq!(e.attributes.get("agent_build").map(String::as_str), Some("linux-ebpf/0.3.1"), "an existing value is kept");
    }

    #[test]
    fn an_empty_build_sends_nothing() {
        let mut e = ev();
        stamp_build(&mut e, "");
        assert!(!e.attributes.contains_key("agent_build"));
    }
}
