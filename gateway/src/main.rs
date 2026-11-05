//! Ghost Gateway (Phase 1, legacy JSON adapter)
//!
//! Accepts the current agent wire format (first line = API key, then
//! newline-delimited JSON; each line is one event object or an array of
//! event objects), authenticates the key, wraps every event in a versioned
//! envelope and publishes it to the Redpanda/Kafka topic.
//!
//! Limits: bounded connections, bounded line size, bounded batch size, idle
//! timeout, one in-flight publish per connection (TCP backpressure).
//! The legacy protocol has no acknowledgement frame. On a publish failure the
//! connection is closed so the agent sees a send error and keeps its outbox.

use std::collections::{BTreeMap, HashMap};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde_json::{json, Value};
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncReadExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Semaphore;
use tokio::time::timeout;

const SCHEMA_VERSION: u32 = 1;
const AUTH_LINE_MAX: usize = 256;
const AUTH_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_INVALID_LINES: u32 = 20;

// ------------------------------------------------------------------ //
// Configuration                                                       //
// ------------------------------------------------------------------ //

pub struct Config {
    pub keys_path: String,
    pub max_conn: usize,
    pub max_line: usize,
    pub max_batch: usize,
    pub idle: Duration,
    pub partitions: i32,
}

fn env_or<T: std::str::FromStr>(name: &str, default: T) -> T {
    std::env::var(name).ok().and_then(|v| v.parse().ok()).unwrap_or(default)
}

fn log(msg: &str) {
    println!("{} [gateway] {}", chrono::Utc::now().format("%Y-%m-%dT%H:%M:%S"), msg);
}

// ------------------------------------------------------------------ //
// Publisher abstraction (Kafka in production, memory in tests)        //
// ------------------------------------------------------------------ //

#[async_trait::async_trait]
pub trait Publisher: Send + Sync {
    /// Returns Ok only after the broker has confirmed the write.
    async fn publish(&self, partition: i32, key: Vec<u8>, values: Vec<Vec<u8>>) -> Result<(), String>;
}

pub struct KafkaPublisher {
    clients: Vec<rskafka::client::partition::PartitionClient>,
}

impl KafkaPublisher {
    pub async fn connect(brokers: Vec<String>, topic: &str, partitions: i32) -> Result<Self, String> {
        use rskafka::client::{partition::UnknownTopicHandling, ClientBuilder};
        let client = ClientBuilder::new(brokers).build().await.map_err(|e| e.to_string())?;
        let mut clients = Vec::new();
        for p in 0..partitions {
            let pc = client
                .partition_client(topic.to_string(), p, UnknownTopicHandling::Retry)
                .await
                .map_err(|e| e.to_string())?;
            clients.push(pc);
        }
        Ok(Self { clients })
    }
}

#[async_trait::async_trait]
impl Publisher for KafkaPublisher {
    async fn publish(&self, partition: i32, key: Vec<u8>, values: Vec<Vec<u8>>) -> Result<(), String> {
        use rskafka::client::partition::Compression;
        use rskafka::record::Record;
        let client = self.clients.get(partition as usize).ok_or("partition out of range")?;
        let records: Vec<Record> = values
            .into_iter()
            .map(|v| Record {
                key: Some(key.clone()),
                value: Some(v),
                headers: BTreeMap::new(),
                timestamp: chrono::Utc::now(),
            })
            .collect();
        client
            .produce(records, Compression::NoCompression)
            .await
            .map(|_| ())
            .map_err(|e| e.to_string())
    }
}

// ------------------------------------------------------------------ //
// Pure helpers (unit tested)                                          //
// ------------------------------------------------------------------ //

#[derive(Debug, PartialEq)]
pub enum ParseError {
    NotJson,
    NotEventShape,
    BatchTooLarge,
}

/// Wrap every legacy event in a versioned envelope. The original event is
/// kept verbatim under "event" so no field is lost during the transition.
pub fn build_envelopes(
    line: &[u8],
    tenant: &str,
    peer_ip: &str,
    now_ns: u64,
    max_batch: usize,
    mut new_id: impl FnMut() -> String,
) -> Result<Vec<Vec<u8>>, ParseError> {
    let value: Value = serde_json::from_slice(line).map_err(|_| ParseError::NotJson)?;
    let events = match value {
        Value::Array(a) => a,
        Value::Object(o) => vec![Value::Object(o)],
        _ => return Err(ParseError::NotEventShape),
    };
    if events.len() > max_batch {
        return Err(ParseError::BatchTooLarge);
    }
    let mut out = Vec::with_capacity(events.len());
    for ev in events {
        if !ev.is_object() {
            return Err(ParseError::NotEventShape);
        }
        let env = json!({
            "schema_version": SCHEMA_VERSION,
            "tenant_id": tenant,
            "event_id": new_id(),
            "ingest_time_ns": now_ns,
            "source_addr": peer_ip,
            "event": ev,
        });
        out.push(serde_json::to_vec(&env).map_err(|_| ParseError::NotJson)?);
    }
    Ok(out)
}

/// Stable FNV-1a hash so an agent always maps to the same partition.
pub fn partition_for(tenant: &str, peer_ip: &str, partitions: i32) -> i32 {
    let mut h: u64 = 0xcbf29ce484222325;
    for b in tenant.bytes().chain(std::iter::once(b'|')).chain(peer_ip.bytes()) {
        h ^= b as u64;
        h = h.wrapping_mul(0x100000001b3);
    }
    (h % partitions.max(1) as u64) as i32
}

#[derive(Debug, PartialEq)]
pub enum ReadLine {
    Line,
    Eof,
    TooLong,
}

/// Read one newline-terminated line of at most `limit` bytes (excluding the newline).
pub async fn read_line_bounded<R: AsyncBufRead + Unpin>(
    r: &mut R,
    buf: &mut Vec<u8>,
    limit: usize,
) -> std::io::Result<ReadLine> {
    buf.clear();
    let n = (&mut *r).take(limit as u64 + 1).read_until(b'\n', buf).await?;
    if n == 0 {
        return Ok(ReadLine::Eof);
    }
    if buf.ends_with(b"\n") {
        buf.pop();
        if buf.ends_with(b"\r") {
            buf.pop();
        }
        return Ok(ReadLine::Line);
    }
    if buf.len() > limit {
        return Ok(ReadLine::TooLong);
    }
    Ok(ReadLine::Eof) // unterminated trailing data: never publish a partial line
}

async fn load_keys(path: &str) -> HashMap<String, String> {
    match tokio::fs::read_to_string(path).await {
        Ok(s) => match serde_json::from_str(&s) {
            Ok(map) => map,
            Err(e) => {
                log(&format!("cannot parse key file {}: {}", path, e));
                HashMap::new()
            }
        },
        Err(e) => {
            log(&format!("cannot read key file {}: {}", path, e));
            HashMap::new()
        }
    }
}

// ------------------------------------------------------------------ //
// Connection handling                                                 //
// ------------------------------------------------------------------ //

#[derive(Default)]
pub struct Stats {
    pub connections: AtomicU64,
    pub refused_busy: AtomicU64,
    pub auth_failed: AtomicU64,
    pub accepted_events: AtomicU64,
    pub invalid_lines: AtomicU64,
    pub oversize_lines: AtomicU64,
    pub publish_errors: AtomicU64,
}

fn now_ns() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_nanos() as u64).unwrap_or(0)
}

async fn handle_conn(stream: TcpStream, peer: SocketAddr, cfg: Arc<Config>, publisher: Arc<dyn Publisher>, stats: Arc<Stats>) {
    let peer_ip = peer.ip().to_string();
    let mut reader = BufReader::new(stream);
    let mut buf = Vec::with_capacity(4096);

    // 1. Authenticate: first line is the API key.
    let tenant = match timeout(AUTH_TIMEOUT, read_line_bounded(&mut reader, &mut buf, AUTH_LINE_MAX)).await {
        Ok(Ok(ReadLine::Line)) => {
            let key = String::from_utf8_lossy(&buf).trim().to_string();
            let keys = load_keys(&cfg.keys_path).await;
            match keys.get(&key) {
                Some(t) => t.clone(),
                None => {
                    stats.auth_failed.fetch_add(1, Ordering::Relaxed);
                    log(&format!("[{}] REJECTED -- invalid or missing API key", peer_ip));
                    return;
                }
            }
        }
        _ => {
            stats.auth_failed.fetch_add(1, Ordering::Relaxed);
            return;
        }
    };
    log(&format!("[{}] Authenticated as tenant={}", peer_ip, tenant));
    let key_bytes = format!("{}|{}", tenant, peer_ip).into_bytes();
    let partition = partition_for(&tenant, &peer_ip, cfg.partitions);

    // 2. Stream events.
    let mut invalid = 0u32;
    loop {
        match timeout(cfg.idle, read_line_bounded(&mut reader, &mut buf, cfg.max_line)).await {
            Ok(Ok(ReadLine::Line)) => {
                if buf.is_empty() {
                    continue;
                }
                let built = build_envelopes(&buf, &tenant, &peer_ip, now_ns(), cfg.max_batch, || {
                    uuid::Uuid::new_v4().to_string()
                });
                match built {
                    Ok(values) if values.is_empty() => {}
                    Ok(values) => {
                        let n = values.len() as u64;
                        match publisher.publish(partition, key_bytes.clone(), values).await {
                            Ok(()) => {
                                stats.accepted_events.fetch_add(n, Ordering::Relaxed);
                            }
                            Err(e) => {
                                stats.publish_errors.fetch_add(1, Ordering::Relaxed);
                                log(&format!("[{}] publish failed, closing connection: {}", peer_ip, e));
                                return; // agent keeps its outbox and reconnects
                            }
                        }
                    }
                    Err(_) => {
                        stats.invalid_lines.fetch_add(1, Ordering::Relaxed);
                        invalid += 1;
                        if invalid >= MAX_INVALID_LINES {
                            log(&format!("[{}] too many invalid lines, closing", peer_ip));
                            return;
                        }
                    }
                }
            }
            Ok(Ok(ReadLine::TooLong)) => {
                stats.oversize_lines.fetch_add(1, Ordering::Relaxed);
                log(&format!("[{}] line exceeds {} bytes, closing", peer_ip, cfg.max_line));
                return;
            }
            Ok(Ok(ReadLine::Eof)) | Ok(Err(_)) | Err(_) => return,
        }
    }
}

pub async fn serve(listener: TcpListener, cfg: Arc<Config>, publisher: Arc<dyn Publisher>, stats: Arc<Stats>) {
    let slots = Arc::new(Semaphore::new(cfg.max_conn));
    loop {
        let (stream, peer) = match listener.accept().await {
            Ok(x) => x,
            Err(_) => continue,
        };
        let permit = match slots.clone().try_acquire_owned() {
            Ok(p) => p,
            Err(_) => {
                stats.refused_busy.fetch_add(1, Ordering::Relaxed);
                continue; // dropping the stream refuses the connection
            }
        };
        stats.connections.fetch_add(1, Ordering::Relaxed);
        let (cfg, publisher, stats) = (cfg.clone(), publisher.clone(), stats.clone());
        tokio::spawn(async move {
            handle_conn(stream, peer, cfg, publisher, stats).await;
            drop(permit);
        });
    }
}

// ------------------------------------------------------------------ //
// Entry point                                                         //
// ------------------------------------------------------------------ //

#[tokio::main]
async fn main() {
    let listen: String = env_or("GHOST_GW_LISTEN", "0.0.0.0:9100".to_string());
    let brokers: String = env_or("GHOST_GW_BROKERS", "redpanda:9092".to_string());
    let topic: String = env_or("GHOST_GW_TOPIC", "ghost.events.v1".to_string());
    let cfg = Arc::new(Config {
        keys_path: env_or("GHOST_API_KEYS_PATH", "/etc/ghostit/secrets/api_keys.json".to_string()),
        max_conn: env_or("GHOST_GW_MAX_CONN", 1024usize),
        max_line: env_or("GHOST_GW_MAX_LINE", 1_048_576usize),
        max_batch: env_or("GHOST_GW_MAX_BATCH", 1000usize),
        idle: Duration::from_secs(env_or("GHOST_GW_IDLE_SECS", 120u64)),
        partitions: env_or("GHOST_GW_PARTITIONS", 3i32),
    });

    log(&format!("connecting to broker(s) {} topic {} ({} partitions)", brokers, topic, cfg.partitions));
    let publisher = loop {
        match KafkaPublisher::connect(brokers.split(',').map(|s| s.to_string()).collect(), &topic, cfg.partitions).await {
            Ok(p) => break Arc::new(p),
            Err(e) => {
                log(&format!("broker not ready ({}), retrying in 3s", e));
                tokio::time::sleep(Duration::from_secs(3)).await;
            }
        }
    };

    let listener = TcpListener::bind(&listen).await.expect("cannot bind listen address");
    log(&format!("listening on {}", listen));
    let stats = Arc::new(Stats::default());

    let s = stats.clone();
    tokio::spawn(async move {
        let mut last = 0u64;
        loop {
            tokio::time::sleep(Duration::from_secs(10)).await;
            let acc = s.accepted_events.load(Ordering::Relaxed);
            let sig = acc + s.auth_failed.load(Ordering::Relaxed) + s.publish_errors.load(Ordering::Relaxed)
                + s.invalid_lines.load(Ordering::Relaxed) + s.refused_busy.load(Ordering::Relaxed);
            if sig != last {
                last = sig;
                log(&format!(
                    "stats accepted={} auth_failed={} invalid_lines={} oversize={} publish_errors={} refused_busy={}",
                    acc,
                    s.auth_failed.load(Ordering::Relaxed),
                    s.invalid_lines.load(Ordering::Relaxed),
                    s.oversize_lines.load(Ordering::Relaxed),
                    s.publish_errors.load(Ordering::Relaxed),
                    s.refused_busy.load(Ordering::Relaxed),
                ));
            }
        }
    });

    tokio::select! {
        _ = serve(listener, cfg, publisher, stats) => {}
        _ = tokio::signal::ctrl_c() => { log("shutting down"); }
    }
}

// ------------------------------------------------------------------ //
// Tests                                                               //
// ------------------------------------------------------------------ //

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;
    use tokio::io::AsyncWriteExt;

    fn ids() -> impl FnMut() -> String {
        let mut n = 0;
        move || {
            n += 1;
            format!("id-{}", n)
        }
    }

    #[test]
    fn array_batch_becomes_one_envelope_per_event() {
        let line = br#"[{"pid":1,"comm":"a.exe"},{"pid":2,"comm":"b.exe"}]"#;
        let out = build_envelopes(line, "t1", "10.0.0.5", 42, 1000, ids()).unwrap();
        assert_eq!(out.len(), 2);
        let v: Value = serde_json::from_slice(&out[1]).unwrap();
        assert_eq!(v["tenant_id"], "t1");
        assert_eq!(v["event_id"], "id-2");
        assert_eq!(v["schema_version"], 1);
        assert_eq!(v["event"]["comm"], "b.exe"); // original event preserved verbatim
        assert_eq!(v["source_addr"], "10.0.0.5");
    }

    #[test]
    fn single_object_is_accepted() {
        let out = build_envelopes(br#"{"pid":7}"#, "t", "ip", 1, 10, ids()).unwrap();
        assert_eq!(out.len(), 1);
    }

    #[test]
    fn bad_shapes_are_rejected() {
        assert_eq!(build_envelopes(b"not json", "t", "ip", 1, 10, ids()), Err(ParseError::NotJson));
        assert_eq!(build_envelopes(b"42", "t", "ip", 1, 10, ids()), Err(ParseError::NotEventShape));
        assert_eq!(build_envelopes(b"[1,2]", "t", "ip", 1, 10, ids()), Err(ParseError::NotEventShape));
        assert_eq!(
            build_envelopes(br#"[{"a":1},{"a":2},{"a":3}]"#, "t", "ip", 1, 2, ids()),
            Err(ParseError::BatchTooLarge)
        );
    }

    #[test]
    fn partition_is_stable_and_in_range() {
        let a = partition_for("tenant", "10.0.0.9", 3);
        assert_eq!(a, partition_for("tenant", "10.0.0.9", 3));
        for i in 0..200 {
            let p = partition_for("tenant", &format!("10.0.0.{}", i), 3);
            assert!((0..3).contains(&p));
        }
        assert_eq!(partition_for("x", "y", 0), 0);
    }

    #[tokio::test]
    async fn bounded_reader_handles_normal_long_and_unterminated() {
        let mut buf = Vec::new();
        let mut r = BufReader::new(&b"hello\r\nworld"[..]);
        assert_eq!(read_line_bounded(&mut r, &mut buf, 16).await.unwrap(), ReadLine::Line);
        assert_eq!(buf, b"hello");
        assert_eq!(read_line_bounded(&mut r, &mut buf, 16).await.unwrap(), ReadLine::Eof); // no newline
        let mut r2 = BufReader::new(&b"0123456789ABCDEFGHIJ\n"[..]);
        assert_eq!(read_line_bounded(&mut r2, &mut buf, 8).await.unwrap(), ReadLine::TooLong);
    }

    #[derive(Default)]
    struct MemoryPublisher {
        records: Mutex<Vec<(i32, Vec<u8>, Vec<Vec<u8>>)>>,
        fail: bool,
    }

    #[async_trait::async_trait]
    impl Publisher for MemoryPublisher {
        async fn publish(&self, partition: i32, key: Vec<u8>, values: Vec<Vec<u8>>) -> Result<(), String> {
            if self.fail {
                return Err("broker down".into());
            }
            self.records.lock().unwrap().push((partition, key, values));
            Ok(())
        }
    }

    async fn start(publisher: Arc<MemoryPublisher>, keys_json: &str) -> (SocketAddr, Arc<Stats>) {
        let path = std::env::temp_dir().join(format!("gw-keys-{}.json", uuid::Uuid::new_v4()));
        std::fs::write(&path, keys_json).unwrap();
        let cfg = Arc::new(Config {
            keys_path: path.to_string_lossy().to_string(),
            max_conn: 8,
            max_line: 4096,
            max_batch: 100,
            idle: Duration::from_secs(5),
            partitions: 3,
        });
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let stats = Arc::new(Stats::default());
        tokio::spawn(serve(listener, cfg, publisher, stats.clone()));
        (addr, stats)
    }

    async fn wait_for(stats: &Stats, f: impl Fn(&Stats) -> bool) {
        for _ in 0..100 {
            if f(stats) {
                return;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        panic!("condition not reached");
    }

    #[tokio::test]
    async fn valid_key_events_are_published_with_tenant() {
        let p = Arc::new(MemoryPublisher::default());
        let (addr, stats) = start(p.clone(), r#"{"goodkey":"customer-test-001"}"#).await;
        let mut c = TcpStream::connect(addr).await.unwrap();
        c.write_all(b"goodkey\n[{\"pid\":1,\"comm\":\"mshta.exe\"}]\n").await.unwrap();
        wait_for(&stats, |s| s.accepted_events.load(Ordering::Relaxed) == 1).await;
        let recs = p.records.lock().unwrap();
        let v: Value = serde_json::from_slice(&recs[0].2[0]).unwrap();
        assert_eq!(v["tenant_id"], "customer-test-001");
        assert_eq!(v["event"]["comm"], "mshta.exe");
    }

    #[tokio::test]
    async fn invalid_key_is_rejected_and_nothing_is_published() {
        let p = Arc::new(MemoryPublisher::default());
        let (addr, stats) = start(p.clone(), r#"{"goodkey":"t"}"#).await;
        let mut c = TcpStream::connect(addr).await.unwrap();
        c.write_all(b"wrongkey\n[{\"pid\":1}]\n").await.unwrap();
        wait_for(&stats, |s| s.auth_failed.load(Ordering::Relaxed) == 1).await;
        assert!(p.records.lock().unwrap().is_empty());
        assert_eq!(stats.accepted_events.load(Ordering::Relaxed), 0);
    }

    #[tokio::test]
    async fn broker_failure_closes_connection_and_counts_error() {
        let p = Arc::new(MemoryPublisher { fail: true, ..Default::default() });
        let (addr, stats) = start(p, r#"{"k":"t"}"#).await;
        let mut c = TcpStream::connect(addr).await.unwrap();
        c.write_all(b"k\n[{\"pid\":1}]\n").await.unwrap();
        wait_for(&stats, |s| s.publish_errors.load(Ordering::Relaxed) == 1).await;
        assert_eq!(stats.accepted_events.load(Ordering::Relaxed), 0);
    }

    #[tokio::test]
    async fn oversize_line_is_refused() {
        let p = Arc::new(MemoryPublisher::default());
        let (addr, stats) = start(p.clone(), r#"{"k":"t"}"#).await;
        let mut c = TcpStream::connect(addr).await.unwrap();
        let mut payload = b"k\n".to_vec();
        payload.extend(vec![b'x'; 9000]);
        payload.push(b'\n');
        c.write_all(&payload).await.unwrap();
        wait_for(&stats, |s| s.oversize_lines.load(Ordering::Relaxed) == 1).await;
        assert!(p.records.lock().unwrap().is_empty());
    }
}
