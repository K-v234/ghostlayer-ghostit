//! Ghost Gateway v2 (blueprint sections 05 and 06)
//!
//! Protobuf over gRPC with mutual TLS. For every batch the gateway:
//!   1. requires a client certificate and derives tenant/endpoint identity from it,
//!   2. validates the whole batch (schema, limits, identity fields, sequence order),
//!   3. skips events that are already durable (replay protection per endpoint/boot),
//!   4. stamps identity and ingest time, then publishes to the replicated log
//!      (critical lane first),
//!   5. acknowledges with `durable = true` ONLY after the broker confirmed the write.
//! Any error means the agent keeps the batch in its outbox and retries.
//!
//! Delivery is at-least-once: a retry after a partial failure may re-publish
//! events, so consumers must deduplicate on `event_id`.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use prost::Message;
use tokio::sync::Semaphore;
use tonic::transport::{Certificate, Identity, Server, ServerTlsConfig};
use tonic::{Request, Response, Status};

mod revoked;

pub mod pb {
    tonic::include_proto!("ghostit.v1");
}
use pb::ingest_server::{Ingest, IngestServer};
use pb::{BatchAck, Event, EventBatch, Priority};

// ------------------------------------------------------------------ //
// Helpers                                                             //
// ------------------------------------------------------------------ //

/// rskafka's TLS feature switches on rustls' ring backend next to aws-lc-rs, so rustls can no longer
/// choose a default provider on its own. Install aws-lc-rs process-wide (idempotent; a second call is a no-op).
mod otel;

fn install_crypto_provider() {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
}

/// Optional TLS for the broker connection: a CA file (PEM) the broker certificate must chain to.
/// Unset means plaintext (unchanged behaviour); an unreadable or empty CA file is an error, not a silent downgrade.
fn tls_from(ca_file: Option<String>) -> Result<Option<Arc<rustls::ClientConfig>>, String> {
    use rustls::pki_types::{pem::PemObject, CertificateDer};
    let path = match ca_file {
        Some(p) if !p.is_empty() => p,
        _ => return Ok(None),
    };
    let mut roots = rustls::RootCertStore::empty();
    let mut n = 0usize;
    for cert in CertificateDer::pem_file_iter(&path).map_err(|e| format!("cannot read the broker CA file: {e}"))? {
        let cert = cert.map_err(|e| format!("invalid certificate in the broker CA file: {e}"))?;
        roots.add(cert).map_err(|e| format!("unusable CA certificate: {e}"))?;
        n += 1;
    }
    if n == 0 {
        return Err("the broker CA file holds no certificate".to_string());
    }
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let cfg = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| e.to_string())?
        .with_root_certificates(roots)
        .with_no_client_auth();
    Ok(Some(Arc::new(cfg)))
}

/// Optional SASL/SCRAM-SHA-256 settings for the broker connection (user and a file holding the password).
/// Neither set means no authentication (unchanged behaviour); a user without a readable password file is an error.
fn sasl_from(user: Option<String>, pass_file: Option<String>) -> Result<Option<rskafka::client::SaslConfig>, String> {
    let user = match user {
        Some(u) if !u.is_empty() => u,
        _ => return Ok(None),
    };
    let file = pass_file.ok_or_else(|| "GHOST_GW_SASL_USER is set but GHOST_GW_SASL_PASS_FILE is not".to_string())?;
    let pw = std::fs::read_to_string(&file).map_err(|e| format!("cannot read the broker password file: {e}"))?;
    let pw = pw.trim().to_string();
    if pw.is_empty() {
        return Err("the broker password file is empty".to_string());
    }
    Ok(Some(rskafka::client::SaslConfig::ScramSha256(rskafka::client::Credentials::new(user, pw))))
}

fn env_or<T: std::str::FromStr>(name: &str, default: T) -> T {
    std::env::var(name).ok().and_then(|v| v.parse().ok()).unwrap_or(default)
}

fn log(msg: &str) {
    println!("{} [gateway] {}", chrono::Utc::now().format("%Y-%m-%dT%H:%M:%S"), msg);
}

fn now_ns() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_nanos() as u64).unwrap_or(0)
}

/// Stable FNV-1a hash so one endpoint always maps to the same partition.
pub fn partition_for(key: &str, partitions: i32) -> i32 {
    let mut h: u64 = 0xcbf29ce484222325;
    for b in key.bytes() {
        h ^= b as u64;
        h = h.wrapping_mul(0x100000001b3);
    }
    (h % partitions.max(1) as u64) as i32
}

// ------------------------------------------------------------------ //
// Publisher (Redpanda in production, memory in tests)                 //
// ------------------------------------------------------------------ //

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Lane {
    Critical,
    Standard,
}

#[async_trait::async_trait]
pub trait Publisher: Send + Sync {
    /// Returns Ok only after the broker has confirmed the write.
    async fn publish(&self, lane: Lane, partition: i32, key: Vec<u8>, values: Vec<Vec<u8>>) -> Result<(), String>;
}

pub struct KafkaPublisher {
    critical: Vec<rskafka::client::partition::PartitionClient>,
    standard: Vec<rskafka::client::partition::PartitionClient>,
}

impl KafkaPublisher {
    pub async fn connect(
        brokers: Vec<String>,
        critical_topic: &str,
        standard_topic: &str,
        partitions: i32,
    ) -> Result<Self, String> {
        use rskafka::client::{partition::UnknownTopicHandling, ClientBuilder};
        let mut builder = ClientBuilder::new(brokers);
        if let Some(sasl) = sasl_from(std::env::var("GHOST_GW_SASL_USER").ok(), std::env::var("GHOST_GW_SASL_PASS_FILE").ok())? {
            builder = builder.sasl_config(sasl);
        }
        if let Some(tls) = tls_from(std::env::var("GHOST_GW_KAFKA_CA_FILE").ok())? {
            builder = builder.tls_config(tls);
        }
        let client = builder.build().await.map_err(|e| e.to_string())?;
        let mut critical = Vec::new();
        let mut standard = Vec::new();
        for p in 0..partitions {
            critical.push(
                client
                    .partition_client(critical_topic.to_string(), p, UnknownTopicHandling::Retry)
                    .await
                    .map_err(|e| e.to_string())?,
            );
            standard.push(
                client
                    .partition_client(standard_topic.to_string(), p, UnknownTopicHandling::Retry)
                    .await
                    .map_err(|e| e.to_string())?,
            );
        }
        Ok(Self { critical, standard })
    }
}

#[async_trait::async_trait]
impl Publisher for KafkaPublisher {
    async fn publish(&self, lane: Lane, partition: i32, key: Vec<u8>, values: Vec<Vec<u8>>) -> Result<(), String> {
        use rskafka::client::partition::Compression;
        use rskafka::record::Record;
        let set = if lane == Lane::Critical { &self.critical } else { &self.standard };
        let client = set.get(partition as usize).ok_or("partition out of range")?;
        let records: Vec<Record> = values
            .into_iter()
            .map(|v| Record {
                key: Some(key.clone()),
                value: Some(v),
                headers: Default::default(),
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
// Identity from the client certificate                                //
// ------------------------------------------------------------------ //

#[derive(Debug, Clone, PartialEq)]
pub struct AgentIdentity {
    pub tenant: String,
    pub endpoint: String,
    pub uri: String,
}

/// Identity URI prefix. The trust domain defaults to ghostit.local and can be set with GHOST_GW_TRUST_DOMAIN
/// (match the agent control client's GHOST_CTL_TRUST_DOMAIN).
fn uri_prefix() -> &'static str {
    static P: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    P.get_or_init(|| {
        let d = std::env::var("GHOST_GW_TRUST_DOMAIN").ok().filter(|d| valid_name(d)).unwrap_or_else(|| "ghostit.local".to_string());
        format!("spiffe://{}/tenant/", d)
    })
}

/// A client may not move its replay window forward by more than this in one batch, and no sequence may exceed
/// MAX_SEQUENCE: otherwise one huge value would make the gateway drop every later event of that boot as a duplicate.
/// The agent starts each process at the current time in MICROseconds (agent/rust/src/grpc_transport.rs), so a legitimate restart
/// jumps forward by the time since the previous start: 2^32 us is only 71 minutes, and an agent that had run longer was refused
/// after every restart (24 Dec 2026, vm-test). 2^46 us is about 2.2 years, longer than a boot is expected to last.
const MAX_SEQ_JUMP: u64 = 1 << 46;
/// A jump this large inside one stream is a sender that restarted (its first number is the clock in microseconds), not lost events.
const RESTART_JUMP: u64 = 1 << 24;
const MAX_SEQUENCE: u64 = 1 << 62;

fn valid_name(s: &str) -> bool {
    !s.is_empty() && s.len() <= 128 && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'_' || b == b'-')
}

/// Identity URI format: spiffe://ghostit.local/tenant/<tenant>/endpoint/<endpoint>
/// Certificate serial number as canonical lowercase hex (no leading zeros), for the revocation list.
pub fn serial_hex_from_der(der: &[u8]) -> Result<String, String> {
    let (_, cert) = x509_parser::parse_x509_certificate(der).map_err(|e| format!("bad certificate: {e}"))?;
    Ok(revoked::serial_hex(cert.raw_serial()))
}

pub fn identity_from_der(der: &[u8]) -> Result<AgentIdentity, String> {
    use x509_parser::extensions::GeneralName;
    let (_, cert) = x509_parser::parse_x509_certificate(der).map_err(|e| format!("bad certificate: {e}"))?;
    let san = cert
        .subject_alternative_name()
        .map_err(|e| format!("bad SAN extension: {e}"))?
        .ok_or("certificate has no subject alternative name")?;
    for name in &san.value.general_names {
        if let GeneralName::URI(uri) = name {
            if let Some(rest) = uri.strip_prefix(uri_prefix()) {
                if let Some((tenant, endpoint)) = rest.split_once("/endpoint/") {
                    if valid_name(tenant) && valid_name(endpoint) {
                        return Ok(AgentIdentity {
                            tenant: tenant.to_string(),
                            endpoint: endpoint.to_string(),
                            uri: uri.to_string(),
                        });
                    }
                }
            }
        }
    }
    Err("no valid Ghost IT identity URI in the client certificate".into())
}

// ------------------------------------------------------------------ //
// Validation                                                          //
// ------------------------------------------------------------------ //

pub fn validate_batch(events: &[Event], max_batch: usize, id: &AgentIdentity) -> Result<(), Status> {
    if events.is_empty() {
        return Err(Status::invalid_argument("empty batch"));
    }
    if events.len() > max_batch {
        return Err(Status::invalid_argument(format!("batch of {} events exceeds the limit of {}", events.len(), max_batch)));
    }
    let boot = &events[0].boot_id;
    let mut prev_seq = 0u64;
    for (i, e) in events.iter().enumerate() {
        let bad = |why: &str| Status::invalid_argument(format!("event {i}: {why}"));
        if (!e.tenant_id.is_empty() && e.tenant_id != id.tenant)
            || (!e.endpoint_id.is_empty() && e.endpoint_id != id.endpoint)
            || (!e.agent_identity.is_empty() && e.agent_identity != id.uri)
        {
            return Err(Status::permission_denied(format!("event {i}: identity fields contradict the client certificate")));
        }
        if e.schema_version != 1 {
            return Err(bad("schema_version must be 1"));
        }
        if e.event_id.is_empty() || e.event_id.len() > 64 {
            return Err(bad("event_id missing or longer than 64 bytes"));
        }
        if e.boot_id.is_empty() || e.boot_id.len() > 64 {
            return Err(bad("boot_id missing or longer than 64 bytes"));
        }
        if &e.boot_id != boot {
            return Err(bad("all events of a batch must share one boot_id"));
        }
        if e.monotonic_sequence == 0 || e.monotonic_sequence <= prev_seq {
            return Err(bad("monotonic_sequence must start at 1 and strictly increase within the batch"));
        }
        prev_seq = e.monotonic_sequence;
        if e.event_time_ns == 0 {
            return Err(bad("event_time_ns missing"));
        }
        if e.source_platform != "linux" && e.source_platform != "windows" {
            return Err(bad("source_platform must be \"linux\" or \"windows\""));
        }
        if e.event_type.is_empty() || e.event_type.len() > 64 {
            return Err(bad("event_type missing or longer than 64 bytes"));
        }
        match Priority::try_from(e.priority) {
            Ok(Priority::Standard) | Ok(Priority::Critical) => {}
            _ => return Err(bad("priority must be STANDARD or CRITICAL")),
        }
        if e.privacy_class.len() > 32 {
            return Err(bad("privacy_class too long"));
        }
        if e.attributes.len() > 64 || e.attributes.iter().any(|(k, v)| k.len() > 64 || v.len() > 1024) {
            return Err(bad("too many attributes or an attribute is too large"));
        }
        if let Some(p) = &e.process {
            if p.comm.len() > 256 || p.exe_path.len() > 4096 || p.cmdline.len() > 8192 {
                return Err(bad("process field too large"));
            }
        }
        if let Some(u) = &e.user {
            if u.user.len() > 256 || u.session_id.len() > 128 {
                return Err(bad("user field too large"));
            }
        }
    }
    Ok(())
}

// ------------------------------------------------------------------ //
// Service                                                             //
// ------------------------------------------------------------------ //

#[derive(Default)]
pub struct Stats {
    pub batches_ok: AtomicU64,
    pub accepted: AtomicU64,
    pub duplicates: AtomicU64,
    pub sequence_gaps: AtomicU64,
    pub sender_restarts: AtomicU64,
    pub rejected_identity: AtomicU64,
    pub rejected_revoked: AtomicU64,
    pub rejected_invalid: AtomicU64,
    pub publish_errors: AtomicU64,
    pub busy: AtomicU64,
    /// "tenant/endpoint" -> when its last batch was accepted (since this gateway started). Only ever exposed as counts, never as labels.
    pub last_seen: Mutex<HashMap<String, std::time::Instant>>,
}

impl Stats {
    const MAX_TRACKED_ENDPOINTS: usize = 100_000;

    pub fn touch(&self, key: &str) {
        let mut m = self.last_seen.lock().unwrap();
        if m.len() >= Self::MAX_TRACKED_ENDPOINTS && !m.contains_key(key) {
            return; // bounded: a flood of new identities cannot grow memory without limit
        }
        m.insert(key.to_string(), std::time::Instant::now());
    }

    /// (endpoints heard from since start, of which silent for longer than `after`)
    pub fn endpoint_counts(&self, after: std::time::Duration) -> (usize, usize) {
        let m = self.last_seen.lock().unwrap();
        (m.len(), m.values().filter(|t| t.elapsed() > after).count())
    }
}

pub struct Config {
    pub max_batch: usize,
    pub max_inflight: usize,
    pub partitions: i32,
}

/// Saves the replay window if it changed since the last save: temporary file, flush to disk, rename, flush the directory.
/// A crash between two saves loses at most the last second of windows; those batches can then be published twice (event ids are
/// stable, so downstream drops the copy), never skipped.
pub struct ReplaySaver {
    path: Option<std::path::PathBuf>,
    seen: Arc<Mutex<HashMap<String, (String, u64)>>>,
    dirty: Arc<std::sync::atomic::AtomicBool>,
}

impl ReplaySaver {
    pub fn persist(&self) -> std::io::Result<()> {
        let Some(path) = &self.path else { return Ok(()) };
        if !self.dirty.swap(false, Ordering::AcqRel) {
            return Ok(());
        }
        let text: String = {
            let seen = self.seen.lock().unwrap();
            seen.iter()
                .filter(|(k, (b, _))| !k.contains(['\t', '\n']) && !b.contains(['\t', '\n']))
                .map(|(k, (b, n))| format!("{k}\t{b}\t{n}\n"))
                .collect()
        };
        let r = (|| {
            use std::io::Write;
            let tmp = path.with_extension("tmp");
            let mut f = std::fs::File::create(&tmp)?;
            f.write_all(text.as_bytes())?;
            f.sync_all()?;
            std::fs::rename(&tmp, path)?;
            if let Some(d) = path.parent().filter(|d| !d.as_os_str().is_empty()) {
                std::fs::File::open(d)?.sync_all()?;
            }
            Ok(())
        })();
        if r.is_err() {
            self.dirty.store(true, Ordering::Release); // try again on the next tick
        }
        r
    }
}

pub struct Gateway {
    publisher: Arc<dyn Publisher>,
    cfg: Config,
    /// "tenant/endpoint" -> (boot_id, highest durable sequence). One entry per endpoint.
    seen: Arc<Mutex<HashMap<String, (String, u64)>>>,
    /// One async lock per endpoint: serialises check -> publish -> advance so concurrent batches cannot both publish.
    endpoint_locks: Mutex<HashMap<String, Arc<tokio::sync::Mutex<()>>>>,
    inflight: Semaphore,
    pub stats: Arc<Stats>,
    pub otel: Option<Arc<otel::Otel>>,
    revoked: Arc<revoked::Revocations>,
    /// Where the replay window is saved so it survives a restart (None = memory only, as before).
    replay_path: Option<std::path::PathBuf>,
    replay_dirty: Arc<std::sync::atomic::AtomicBool>,
}

impl Gateway {
    pub fn new(publisher: Arc<dyn Publisher>, cfg: Config) -> Self {
        let inflight = Semaphore::new(cfg.max_inflight);
        Self { publisher, cfg, seen: Arc::new(Mutex::new(HashMap::new())), endpoint_locks: Mutex::new(HashMap::new()), inflight, stats: Arc::new(Stats::default()), otel: None, revoked: Arc::new(revoked::Revocations::none()), replay_path: None, replay_dirty: Arc::new(std::sync::atomic::AtomicBool::new(false)) }
    }

    /// Keep the replay window (per endpoint: boot id and highest durable sequence) in `path`. It is loaded now and saved by
    /// a `ReplaySaver` (the server calls it every second). Without this, a gateway restart forgets every window and an agent that
    /// re-sends a batch it had not seen acknowledged gets it published a second time.
    pub fn with_replay_state(mut self, path: std::path::PathBuf, reset: bool) -> Result<Self, String> {
        // REL-02: a state file that exists but cannot be read, or has damaged lines, must NOT be treated as "nothing seen yet": that
        // would let every agent's re-sent batch be published a second time. The gateway refuses to start instead; the operator either
        // fixes the file or starts with GHOST_GW_REPLAY_RESET=1, which keeps the bad file aside (as evidence) and starts empty.
        let problem: Option<String> = match std::fs::read_to_string(&path) {
            Ok(text) => {
                let (entries, bad) = parse_replay_state(&text);
                if bad == 0 {
                    let mut seen = self.seen.lock().unwrap();
                    for (k, b, n) in entries {
                        seen.insert(k, (b, n));
                    }
                    log(&format!("replay state loaded: {} endpoint(s) from {}", seen.len(), path.display()));
                    None
                } else {
                    Some(format!("{bad} damaged line(s) in {}", path.display()))
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
            Err(e) => Some(format!("{} is unreadable ({e})", path.display())),
        };
        if let Some(why) = problem {
            if !reset {
                return Err(format!("replay state: {why}. Not starting, because an empty replay window would publish re-sent batches twice. Fix the file, or start once with GHOST_GW_REPLAY_RESET=1 to keep it aside and begin empty."));
            }
            let stamp = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
            let aside = path.with_extension(format!("bad-{stamp}"));
            match std::fs::rename(&path, &aside) {
                Ok(()) => log(&format!("replay state: {why}; GHOST_GW_REPLAY_RESET=1: kept as {} and starting empty", aside.display())),
                Err(e) => log(&format!("replay state: {why}; GHOST_GW_REPLAY_RESET=1: could not move it aside ({e}); starting empty and it will be overwritten")),
            }
        }
        self.replay_path = Some(path);
        Ok(self)
    }

    /// A handle that saves the replay window; the server keeps one and calls `persist()` every second.
    pub fn replay_saver(&self) -> ReplaySaver {
        ReplaySaver { path: self.replay_path.clone(), seen: self.seen.clone(), dirty: self.replay_dirty.clone() }
    }

    pub fn with_otel(mut self, o: Option<Arc<otel::Otel>>) -> Self {
        self.otel = o;
        self
    }

    pub fn with_revocations(mut self, r: revoked::Revocations) -> Self {
        self.revoked = Arc::new(r);
        self
    }
}

impl Gateway {
    async fn send_batch_inner(&self, request: Request<EventBatch>) -> Result<Response<BatchAck>, Status> {
        let _permit = self.inflight.try_acquire().map_err(|_| {
            self.stats.busy.fetch_add(1, Ordering::Relaxed);
            Status::resource_exhausted("gateway busy, retry with backoff")
        })?;

        // 1. Identity comes only from the verified client certificate.
        let (id, serial) = match request.peer_certs().as_ref().and_then(|c| c.first()) {
            Some(der) => {
                let id = identity_from_der(der.as_ref()).map_err(|e| {
                    self.stats.rejected_identity.fetch_add(1, Ordering::Relaxed);
                    log(&format!("rejected: {e}"));
                    Status::unauthenticated(e)
                })?;
                (id, serial_hex_from_der(der.as_ref()).unwrap_or_default())
            }
            None => {
                self.stats.rejected_identity.fetch_add(1, Ordering::Relaxed);
                return Err(Status::unauthenticated("client certificate required"));
            }
        };
        if self.revoked.is_revoked(&id.uri, &id.tenant, &id.endpoint, &serial) {
            self.stats.rejected_revoked.fetch_add(1, Ordering::Relaxed);
            log(&format!("[{}/{}] rejected: certificate or endpoint is revoked", id.tenant, id.endpoint));
            return Err(Status::unauthenticated("certificate revoked"));
        }

        // 2. Validate the whole batch before anything is published.
        let mut events = request.into_inner().events;
        if let Err(s) = validate_batch(&events, self.cfg.max_batch, &id) {
            if s.code() == tonic::Code::PermissionDenied {
                self.stats.rejected_identity.fetch_add(1, Ordering::Relaxed);
                log(&format!("[{}/{}] identity spoofing attempt: {}", id.tenant, id.endpoint, s.message()));
            } else {
                self.stats.rejected_invalid.fetch_add(1, Ordering::Relaxed);
            }
            return Err(s);
        }

        // 3. Replay protection: skip what is already durable for this endpoint and boot.
        let key = format!("{}/{}", id.tenant, id.endpoint);
        let boot = events[0].boot_id.clone();
        let max_seq = events.last().map(|e| e.monotonic_sequence).unwrap_or(0);
        let ep_lock = {
            let mut locks = self.endpoint_locks.lock().unwrap();
            locks.entry(key.clone()).or_insert_with(|| Arc::new(tokio::sync::Mutex::new(()))).clone()
        };
        let _ep_guard = ep_lock.lock().await;
        let last_seen = {
            let seen = self.seen.lock().unwrap();
            match seen.get(&key) {
                Some((b, last)) if *b == boot => *last,
                _ => 0,
            }
        };
        if max_seq > MAX_SEQUENCE || (last_seen > 0 && max_seq > last_seen && max_seq - last_seen > MAX_SEQ_JUMP) {
            self.stats.rejected_invalid.fetch_add(1, Ordering::Relaxed);
            log(&format!("[{}] rejected: implausible sequence jump ({} after {})", key, max_seq, last_seen));
            return Err(Status::invalid_argument("monotonic_sequence jumps implausibly far ahead"));
        }
        let total = events.len();
        events.retain(|e| e.monotonic_sequence > last_seen);
        let duplicates = (total - events.len()) as u32;
        if let Some(first) = events.first() {
            if last_seen > 0 && first.monotonic_sequence > last_seen + 1 {
                let jump = first.monotonic_sequence - last_seen - 1;
                if jump >= RESTART_JUMP {
                    self.stats.sender_restarts.fetch_add(1, Ordering::Relaxed);
                } else {
                    self.stats.sequence_gaps.fetch_add(jump, Ordering::Relaxed);
                }
            }
        }

        // 4. Stamp identity and ingest time, then publish (critical lane first).
        if !events.is_empty() {
            let ingest = now_ns();
            let (mut critical, mut standard) = (Vec::new(), Vec::new());
            for e in events.iter_mut() {
                e.tenant_id = id.tenant.clone();
                e.endpoint_id = id.endpoint.clone();
                e.agent_identity = id.uri.clone();
                e.ingest_time_ns = ingest;
                let bytes = e.encode_to_vec();
                if e.priority == Priority::Critical as i32 {
                    critical.push(bytes);
                } else {
                    standard.push(bytes);
                }
            }
            let kafka_key = key.clone().into_bytes();
            let partition = partition_for(&key, self.cfg.partitions);
            for (lane, values) in [(Lane::Critical, critical), (Lane::Standard, standard)] {
                if values.is_empty() {
                    continue;
                }
                if let Err(e) = self.publisher.publish(lane, partition, kafka_key.clone(), values).await {
                    self.stats.publish_errors.fetch_add(1, Ordering::Relaxed);
                    log(&format!("[{}] broker did not confirm the write: {}", key, e));
                    return Err(Status::unavailable("broker did not confirm the write; keep the batch and retry"));
                }
            }
            // 5. Only now does the replay window advance.
            let mut seen = self.seen.lock().unwrap();
            let entry = seen.entry(key.clone()).or_insert((boot.clone(), 0));
            if entry.0 != boot {
                *entry = (boot.clone(), 0);
            }
            entry.1 = entry.1.max(max_seq);
            self.replay_dirty.store(true, Ordering::Release);
        }

        self.stats.touch(&format!("{}/{}", id.tenant, id.endpoint));
        self.stats.batches_ok.fetch_add(1, Ordering::Relaxed);
        self.stats.accepted.fetch_add(events.len() as u64, Ordering::Relaxed);
        self.stats.duplicates.fetch_add(duplicates as u64, Ordering::Relaxed);
        Ok(Response::new(BatchAck {
            accepted_through_sequence: max_seq,
            durable: true,
            accepted: events.len() as u32,
            duplicates,
        }))
    }
}

#[tonic::async_trait]
impl Ingest for Gateway {
    async fn send_batch(&self, request: Request<EventBatch>) -> Result<Response<BatchAck>, Status> {
        let span = self.otel.as_ref().and_then(|o| o.begin());
        let events = request.get_ref().events.len() as i64;
        let r = self.send_batch_inner(request).await;
        if let (Some(o), Some(s)) = (self.otel.as_ref(), span) {
            let mut attrs = vec![("events", otel::Attr::Int(events))];
            match &r {
                Ok(a) => {
                    let a = a.get_ref();
                    attrs.push(("accepted", otel::Attr::Int(a.accepted as i64)));
                    attrs.push(("duplicates", otel::Attr::Int(a.duplicates as i64)));
                    attrs.push(("code", otel::Attr::Str("Ok".to_string())));
                }
                Err(e) => attrs.push(("code", otel::Attr::Str(format!("{:?}", e.code())))),
            }
            o.end(s, "gateway.send_batch", attrs, r.is_err());
        }
        r
    }
}

/// Message size limits of the ingest service. main() and the test server both use these.
pub const MAX_REQUEST_BYTES: usize = 4 * 1024 * 1024;
pub const MAX_RESPONSE_BYTES: usize = 64 * 1024;

pub fn tls_config(cert_pem: Vec<u8>, key_pem: Vec<u8>, client_ca_pem: Vec<u8>) -> ServerTlsConfig {
    ServerTlsConfig::new()
        .identity(Identity::from_pem(cert_pem, key_pem))
        .client_ca_root(Certificate::from_pem(client_ca_pem)) // clients without a valid cert cannot connect
}

// ------------------------------------------------------------------ //
// Entry point                                                         //
// ------------------------------------------------------------------ //


/// Prometheus text exposition of the gateway counters (read-only).
/// Parses the replay state file: `endpoint<TAB>boot_id<TAB>sequence` per line. Returns the entries and how many non-empty lines were damaged.
pub fn parse_replay_state(text: &str) -> (Vec<(String, String, u64)>, usize) {
    let mut out = Vec::new();
    let mut bad = 0;
    for l in text.lines() {
        if l.trim().is_empty() {
            continue;
        }
        let mut p = l.split('\t');
        match (p.next(), p.next(), p.next(), p.next()) {
            (Some(k), Some(b), Some(n), None) if !k.is_empty() && !b.is_empty() => match n.parse::<u64>() {
                Ok(n) => out.push((k.to_string(), b.to_string(), n)),
                Err(_) => bad += 1,
            },
            _ => bad += 1,
        }
    }
    (out, bad)
}

/// REL-07: when GHOST_GW_METRICS_TOKEN is set, /metrics needs `Authorization: Bearer <token>` (Prometheus: `authorization.credentials_file`).
pub fn metrics_authorized(request_head: &str, token: Option<&str>) -> bool {
    let Some(want) = token.filter(|t| !t.is_empty()) else { return true };
    for line in request_head.lines().skip(1) {
        if let Some((name, value)) = line.split_once(':') {
            if name.trim().eq_ignore_ascii_case("authorization") {
                let v = value.trim();
                if v.len() > 7 && v[..7].eq_ignore_ascii_case("bearer ") {
                    let got = v[7..].trim();
                    return got.len() == want.len() && got.bytes().zip(want.bytes()).fold(0u8, |a, (x, y)| a | (x ^ y)) == 0;
                }
            }
        }
    }
    false
}

pub fn render_metrics(s: &Stats) -> String {
    let g = |c: &AtomicU64| c.load(Ordering::Relaxed);
    let rows: [(&str, &str, u64); 10] = [
        ("batches_ok", "Batches accepted and published", g(&s.batches_ok)),
        ("events_accepted", "Events accepted", g(&s.accepted)),
        ("events_duplicate", "Events dropped as duplicates", g(&s.duplicates)),
        ("sequence_gaps", "Missing sequence numbers detected", g(&s.sequence_gaps)),
        ("sender_restarts", "Times a sender restarted (large sequence jump, not counted as lost events)", g(&s.sender_restarts)),
        ("rejected_identity", "Batches rejected for identity or certificate", g(&s.rejected_identity)),
        ("rejected_revoked", "Batches rejected because the certificate or endpoint is revoked", g(&s.rejected_revoked)),
        ("rejected_invalid", "Batches rejected as invalid", g(&s.rejected_invalid)),
        ("publish_errors", "Broker publish failures", g(&s.publish_errors)),
        ("busy", "Batches refused because the gateway was busy", g(&s.busy)),
    ];
    let mut out = String::new();
    for (n, h, v) in rows {
        out.push_str(&format!("# HELP ghost_gateway_{n}_total {h}\n# TYPE ghost_gateway_{n}_total counter\nghost_gateway_{n}_total {v}\n"));
    }
    // WI-DL-08: how many endpoints are talking and how many went quiet. Counts only: no tenant or endpoint name leaves the process.
    let silent_after: u64 = std::env::var("GHOST_GW_SILENT_AFTER_S").ok().and_then(|v| v.parse().ok()).filter(|v| *v > 0).unwrap_or(300);
    let (known, silent) = s.endpoint_counts(std::time::Duration::from_secs(silent_after));
    out.push_str(&format!("# HELP ghost_gateway_endpoints_known Endpoints that sent a batch since this gateway started\n# TYPE ghost_gateway_endpoints_known gauge\nghost_gateway_endpoints_known {known}\n"));
    out.push_str(&format!("# HELP ghost_gateway_endpoints_silent Of those, endpoints whose last accepted batch is older than GHOST_GW_SILENT_AFTER_S (default 300)\n# TYPE ghost_gateway_endpoints_silent gauge\nghost_gateway_endpoints_silent {silent}\n"));
    out
}

async fn serve_metrics(listen: SocketAddr, stats: Arc<Stats>, token: Option<String>) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let l = match tokio::net::TcpListener::bind(listen).await {
        Ok(l) => l,
        Err(e) => { log(&format!("metrics listener not started: {e}")); return; }
    };
    log(&format!("metrics on http://{listen}/metrics{}", if token.is_some() { " (bearer token required)" } else { "" }));
    if token.is_none() && !listen.ip().is_loopback() {
        log(&format!("WARNING: metrics on {listen} are served without authentication or TLS. Keep this port inside the container network (do not publish it), or set GHOST_GW_METRICS_TOKEN."));
    }
    loop {
        let Ok((mut sock, _)) = l.accept().await else { continue };
        let st = stats.clone();
        let token = token.clone();
        tokio::spawn(async move {
            let mut buf = [0u8; 1024];
            let n = tokio::time::timeout(Duration::from_secs(3), sock.read(&mut buf)).await.ok().and_then(|r| r.ok()).unwrap_or(0);
            let head = String::from_utf8_lossy(&buf[..n]);
            let (code, body) = if !head.starts_with("GET /metrics ") {
                ("404 Not Found", "not found\n".to_string())
            } else if !metrics_authorized(&head, token.as_deref()) {
                ("401 Unauthorized", "unauthorized\n".to_string())
            } else {
                ("200 OK", render_metrics(&st))
            };
            let extra = if code.starts_with("401") { "WWW-Authenticate: Bearer\r\n" } else { "" };
            let resp = format!("HTTP/1.1 {code}\r\nContent-Type: text/plain; version=0.0.4\r\n{extra}Content-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
            let _ = sock.write_all(resp.as_bytes()).await;
        });
    }
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    install_crypto_provider();
    let listen: SocketAddr = env_or("GHOST_GW_LISTEN", "0.0.0.0:9443".to_string()).parse()?;
    let brokers: String = env_or("GHOST_GW_BROKERS", "redpanda:9092".to_string());
    let standard_topic: String = env_or("GHOST_GW_TOPIC_STANDARD", "ghost.events.v2".to_string());
    let critical_topic: String = env_or("GHOST_GW_TOPIC_CRITICAL", "ghost.events.critical.v2".to_string());
    let partitions: i32 = env_or("GHOST_GW_PARTITIONS", 3);
    let pki: String = env_or("GHOST_GW_PKI_DIR", "/etc/ghostit/secrets/pki".to_string());
    let cert = std::fs::read(env_or("GHOST_GW_TLS_CERT", format!("{pki}/gateway.crt")))?;
    let key = std::fs::read(env_or("GHOST_GW_TLS_KEY", format!("{pki}/gateway.key")))?;
    let ca = std::fs::read(env_or("GHOST_GW_CLIENT_CA", format!("{pki}/ca.crt")))?;

    log(&format!("connecting to broker(s) {brokers}, topics {standard_topic} + {critical_topic} ({partitions} partitions)"));
    let publisher = loop {
        match KafkaPublisher::connect(
            brokers.split(',').map(|s| s.to_string()).collect(),
            &critical_topic,
            &standard_topic,
            partitions,
        )
        .await
        {
            Ok(p) => break Arc::new(p),
            Err(e) => {
                log(&format!("broker not ready ({e}), retrying in 3s"));
                tokio::time::sleep(Duration::from_secs(3)).await;
            }
        }
    };

    let gateway = Gateway::new(
        publisher,
        Config {
            max_batch: env_or("GHOST_GW_MAX_BATCH", 1000usize),
            max_inflight: env_or("GHOST_GW_MAX_INFLIGHT", 256usize),
            partitions,
        },
    )
    .with_otel(otel::Otel::from_env())
    .with_revocations(revoked::Revocations::from_env());
    let gateway = match std::env::var("GHOST_GW_REPLAY_STATE").ok().filter(|p| !p.is_empty()) {
        Some(p) => gateway
            .with_replay_state(std::path::PathBuf::from(p), std::env::var("GHOST_GW_REPLAY_RESET").map(|v| v == "1").unwrap_or(false))?,
        None => {
            log("GHOST_GW_REPLAY_STATE is not set: the replay window is kept in memory only and is lost on restart");
            gateway
        }
    };
    {
        let g = gateway.replay_saver();
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(Duration::from_secs(1)).await;
                if let Err(e) = g.persist() {
                    log(&format!("replay state not saved: {e}"));
                }
            }
        });
    }
    let stats = gateway.stats.clone();
    tokio::spawn(serve_metrics(
        env_or("GHOST_GW_METRICS_LISTEN", "0.0.0.0:9445".to_string()).parse()?,
        stats.clone(),
        std::env::var("GHOST_GW_METRICS_TOKEN").ok().filter(|t| !t.is_empty()),
    ));
    tokio::spawn(async move {
        let mut last = 0u64;
        loop {
            tokio::time::sleep(Duration::from_secs(10)).await;
            let g = |c: &AtomicU64| c.load(Ordering::Relaxed);
            let sig = g(&stats.batches_ok) + g(&stats.rejected_identity) + g(&stats.rejected_invalid) + g(&stats.rejected_revoked)
                + g(&stats.publish_errors) + g(&stats.busy);
            if sig != last {
                last = sig;
                log(&format!(
                    "stats batches_ok={} accepted={} duplicates={} sequence_gaps={} rejected_identity={} rejected_revoked={} rejected_invalid={} publish_errors={} busy={}",
                    g(&stats.batches_ok), g(&stats.accepted), g(&stats.duplicates), g(&stats.sequence_gaps),
                    g(&stats.rejected_identity), g(&stats.rejected_revoked), g(&stats.rejected_invalid), g(&stats.publish_errors), g(&stats.busy)
                ));
            }
        }
    });

    log(&format!("gRPC + mTLS listening on {listen}"));
    Server::builder()
        .tls_config(tls_config(cert, key, ca))?
        .concurrency_limit_per_connection(16)
        .timeout(Duration::from_secs(15))
        .add_service(
            IngestServer::new(gateway)
                .max_decoding_message_size(MAX_REQUEST_BYTES)
                .max_encoding_message_size(MAX_RESPONSE_BYTES),
        )
        .serve_with_shutdown(listen, async {
            let _ = tokio::signal::ctrl_c().await;
            log("shutting down");
        })
        .await?;
    Ok(())
}

// ------------------------------------------------------------------ //
// Tests (real TLS handshakes against certificates from scripts/pki.sh) //
// ------------------------------------------------------------------ //

#[cfg(test)]
mod tests {
    use super::*;
    use pb::ingest_client::IngestClient;
    use std::path::{Path, PathBuf};
    use std::process::Command;
    use std::sync::atomic::AtomicBool;
    use tokio::net::TcpListener;
    use tokio_stream::wrappers::TcpListenerStream;
    use tonic::transport::{Channel, ClientTlsConfig};

    static DIR_COUNTER: AtomicU64 = AtomicU64::new(0);

    fn pki_script() -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../scripts/pki.sh")
    }

    fn run_pki(args: &[&str]) {
        let ok = Command::new("bash").arg(pki_script()).args(args).output().unwrap();
        assert!(ok.status.success(), "pki.sh failed: {}", String::from_utf8_lossy(&ok.stderr));
    }

    fn new_dir() -> PathBuf {
        let d = std::env::temp_dir().join(format!("gwpki-{}-{}", std::process::id(), DIR_COUNTER.fetch_add(1, Ordering::Relaxed)));
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    struct Pki {
        dir: PathBuf,
    }

    impl Pki {
        fn new() -> Self {
            let dir = new_dir();
            let d = dir.to_str().unwrap();
            run_pki(&["init", d]);
            run_pki(&["gateway", d, "localhost", "127.0.0.1"]);
            run_pki(&["agent", d, "customer-test-001", "laptop-1"]);
            Pki { dir }
        }
        fn ca(&self) -> PathBuf {
            self.dir.join("ca.crt")
        }
        fn agent(&self) -> (PathBuf, PathBuf) {
            (
                self.dir.join("agents/customer-test-001__laptop-1.crt"),
                self.dir.join("agents/customer-test-001__laptop-1.key"),
            )
        }
    }

    #[test]
    fn replay_window_survives_a_restart() {
        let dir = std::env::temp_dir().join(format!("gw-replay-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("replay.state");
        let _ = std::fs::remove_file(&path);
        let mk = || Gateway::new(Arc::new(MemPub::default()), Config { max_batch: 10, max_inflight: 4, partitions: 3 }).with_replay_state(path.clone(), false).unwrap();
        let a = mk();
        a.seen.lock().unwrap().insert("t1/ep1".into(), ("boot-9".into(), 42));
        a.replay_dirty.store(true, Ordering::Release);
        a.replay_saver().persist().unwrap();
        let b = mk();
        assert_eq!(b.seen.lock().unwrap().get("t1/ep1"), Some(&("boot-9".to_string(), 42)));
        // nothing changed since: no rewrite needed
        assert!(b.replay_saver().persist().is_ok());
        // REL-02: a damaged state file makes the gateway refuse to start (an empty window would publish re-sent batches twice)
        std::fs::write(&path, "garbage\nt2/ep2\tboot-1\t7\nt3/ep3\tboot-1\tnotanumber\n").unwrap();
        let mk_try = |reset| Gateway::new(Arc::new(MemPub::default()), Config { max_batch: 10, max_inflight: 4, partitions: 3 }).with_replay_state(path.clone(), reset);
        let err = mk_try(false).err().expect("damaged state must be refused");
        assert!(err.contains("GHOST_GW_REPLAY_RESET"), "{err}");
        assert!(path.exists(), "the damaged file must stay untouched when refusing");
        // explicit reset: kept aside as evidence, starts empty
        let c = mk_try(true).unwrap();
        assert!(c.seen.lock().unwrap().is_empty());
        assert!(!path.exists());
        let aside = std::fs::read_dir(&dir).unwrap().filter_map(|e| e.ok()).any(|e| e.file_name().to_string_lossy().contains("bad-"));
        assert!(aside, "the damaged file must be kept aside");
        // a missing file is a normal first start
        assert!(mk_try(false).is_ok());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[derive(Default)]
    struct MemPub {
        records: Mutex<Vec<(Lane, i32, Vec<u8>, Vec<Vec<u8>>)>>,
        fail: AtomicBool,
        fail_standard: AtomicBool,
    }

    #[async_trait::async_trait]
    impl Publisher for MemPub {
        async fn publish(&self, lane: Lane, partition: i32, key: Vec<u8>, values: Vec<Vec<u8>>) -> Result<(), String> {
            if self.fail.load(Ordering::Relaxed) {
                return Err("broker down".into());
            }
            if lane == Lane::Standard && self.fail_standard.load(Ordering::Relaxed) {
                return Err("standard lane down".into());
            }
            self.records.lock().unwrap().push((lane, partition, key, values));
            Ok(())
        }
    }

    impl MemPub {
        fn events(&self) -> Vec<(Lane, Event)> {
            let mut out = Vec::new();
            for (lane, _, _, values) in self.records.lock().unwrap().iter() {
                for v in values {
                    out.push((*lane, Event::decode(v.as_slice()).unwrap()));
                }
            }
            out
        }
    }

    async fn start(publisher: Arc<MemPub>, pki: &Pki, max_batch: usize) -> (u16, Arc<Stats>) {
        start_with(publisher, pki, max_batch, crate::revoked::Revocations::none()).await
    }

    async fn start_with(publisher: Arc<MemPub>, pki: &Pki, max_batch: usize, rev: crate::revoked::Revocations) -> (u16, Arc<Stats>) {
        let gw = Gateway::new(publisher, Config { max_batch, max_inflight: 64, partitions: 3 }).with_revocations(rev);
        let stats = gw.stats.clone();
        let tls = tls_config(
            std::fs::read(pki.dir.join("gateway.crt")).unwrap(),
            std::fs::read(pki.dir.join("gateway.key")).unwrap(),
            std::fs::read(pki.ca()).unwrap(),
        );
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(
            Server::builder()
                .tls_config(tls)
                .unwrap()
                .add_service(IngestServer::new(gw).max_decoding_message_size(crate::MAX_REQUEST_BYTES).max_encoding_message_size(crate::MAX_RESPONSE_BYTES))
                .serve_with_incoming(TcpListenerStream::new(listener)),
        );
        (port, stats)
    }

    fn ev(seq: u64, critical: bool) -> Event {
        Event {
            schema_version: 1,
            event_id: format!("evt-{seq}"),
            boot_id: "boot-1".into(),
            monotonic_sequence: seq,
            event_time_ns: 1_700_000_000_000_000_000 + seq,
            source_platform: "linux".into(),
            event_type: "process_exec".into(),
            priority: if critical { Priority::Critical as i32 } else { Priority::Standard as i32 },
            ..Default::default()
        }
    }

    async fn send(port: u16, ca: &Path, identity: Option<(PathBuf, PathBuf)>, events: Vec<Event>) -> Result<BatchAck, String> {
        let mut tls = ClientTlsConfig::new()
            .ca_certificate(Certificate::from_pem(std::fs::read(ca).unwrap()))
            .domain_name("localhost");
        if let Some((c, k)) = identity {
            tls = tls.identity(Identity::from_pem(std::fs::read(c).unwrap(), std::fs::read(k).unwrap()));
        }
        let channel: Channel = Channel::from_shared(format!("https://127.0.0.1:{port}"))
            .unwrap()
            .tls_config(tls)
            .unwrap()
            .connect()
            .await
            .map_err(|e| format!("connect: {e}"))?;
        IngestClient::new(channel)
            .send_batch(EventBatch { events })
            .await
            .map(|r| r.into_inner())
            .map_err(|s| format!("{:?}: {}", s.code(), s.message()))
    }

    #[tokio::test]
    async fn oversize_message_is_rejected_with_the_production_limit_and_the_server_stays_up() {
        crate::install_crypto_provider();
        let pki = Pki::new();
        let p = Arc::new(MemPub::default());
        let (port, _stats) = start(p.clone(), &pki, 100).await;
        let mut big = ev(1, false);
        big.event_id = "x".repeat(crate::MAX_REQUEST_BYTES + 1024);
        let err = send(port, &pki.ca(), Some(pki.agent()), vec![big]).await.expect_err("an oversize batch must be rejected");
        assert!(err.contains("OutOfRange") || err.contains("ResourceExhausted") || err.contains("too large"), "unexpected error: {err}");
        assert_eq!(p.events().len(), 0);
        let ack = send(port, &pki.ca(), Some(pki.agent()), vec![ev(1, false)]).await.unwrap();
        assert!(ack.durable);
        assert_eq!(ack.accepted, 1);
    }

    #[tokio::test]
    async fn an_implausible_sequence_jump_is_rejected_and_does_not_blind_the_endpoint() {
        crate::install_crypto_provider();
        let pki = Pki::new();
        let p = Arc::new(MemPub::default());
        let (port, _stats) = start(p.clone(), &pki, 100).await;
        let ack = send(port, &pki.ca(), Some(pki.agent()), vec![ev(1, false)]).await.unwrap();
        assert_eq!(ack.accepted, 1);
        let err = send(port, &pki.ca(), Some(pki.agent()), vec![ev(1u64 << 63, false)]).await.expect_err("a huge jump must be rejected");
        assert!(err.contains("InvalidArgument"), "unexpected error: {err}");
        let ack = send(port, &pki.ca(), Some(pki.agent()), vec![ev(2, false)]).await.unwrap();
        assert_eq!(ack.accepted, 1);
    }

    #[tokio::test]
    async fn an_agent_restarted_after_hours_is_accepted() {
        // The agent's first sequence after a restart is the clock in microseconds: here 77 minutes after the previous start.
        crate::install_crypto_provider();
        let pki = Pki::new();
        let p = Arc::new(MemPub::default());
        let (port, stats) = start(p.clone(), &pki, 100).await;
        let first = 1_798_107_832_764_090u64;
        let ack = send(port, &pki.ca(), Some(pki.agent()), vec![ev(first, false)]).await.unwrap();
        assert_eq!(ack.accepted, 1);
        let after_restart = first + 77 * 60 * 1_000_000;
        let ack = send(port, &pki.ca(), Some(pki.agent()), vec![ev(after_restart, false)]).await.unwrap();
        assert_eq!(ack.accepted, 1);
        assert_eq!(stats.rejected_invalid.load(Ordering::Relaxed), 0);
        // a restart is counted as a restart, not as 4.6 billion lost events
        assert_eq!(stats.sequence_gaps.load(Ordering::Relaxed), 0);
        assert_eq!(stats.sender_restarts.load(Ordering::Relaxed), 1);
    }

    fn rev_file(text: &str) -> PathBuf {
        let p = std::env::temp_dir().join(format!("gwrev-it-{}-{}.txt", std::process::id(), DIR_COUNTER.fetch_add(1, Ordering::Relaxed)));
        std::fs::write(&p, text).unwrap();
        p
    }

    fn agent_serial(pki: &Pki) -> String {
        let pem = std::fs::read(pki.agent().0).unwrap();
        let (_, p) = x509_parser::pem::parse_x509_pem(&pem).unwrap();
        crate::serial_hex_from_der(&p.contents).unwrap()
    }

    #[tokio::test]
    async fn a_revoked_endpoint_is_refused_before_anything_is_published_and_counted() {
        crate::install_crypto_provider();
        let pki = Pki::new();
        let p = Arc::new(MemPub::default());
        let f = rev_file("# test\ncustomer-test-001/laptop-1\n");
        let (port, stats) = start_with(p.clone(), &pki, 100, crate::revoked::Revocations::from_file(&f)).await;
        let err = send(port, &pki.ca(), Some(pki.agent()), vec![ev(1, false)]).await.expect_err("revoked endpoint must be refused");
        assert!(err.contains("Unauthenticated") && err.contains("revoked"), "unexpected error: {err}");
        assert_eq!(p.events().len(), 0);
        assert_eq!(stats.rejected_revoked.load(Ordering::Relaxed), 1);
        assert_eq!(stats.batches_ok.load(Ordering::Relaxed), 0);
        let _ = std::fs::remove_file(&f);
    }

    #[tokio::test]
    async fn a_revoked_certificate_serial_and_a_revoked_tenant_are_refused_and_other_lines_are_not() {
        crate::install_crypto_provider();
        let pki = Pki::new();
        let serial = agent_serial(&pki);
        for line in [format!("serial:{serial}"), "customer-test-001/*".to_string()] {
            let p = Arc::new(MemPub::default());
            let f = rev_file(&format!("{line}\n"));
            let (port, _s) = start_with(p.clone(), &pki, 100, crate::revoked::Revocations::from_file(&f)).await;
            assert!(send(port, &pki.ca(), Some(pki.agent()), vec![ev(1, false)]).await.is_err(), "{line} must revoke");
            let _ = std::fs::remove_file(&f);
        }
        let p = Arc::new(MemPub::default());
        let f = rev_file("customer-test-001/laptop-2\nother/*\nserial:deadbeef\n");
        let (port, _s) = start_with(p.clone(), &pki, 100, crate::revoked::Revocations::from_file(&f)).await;
        assert!(send(port, &pki.ca(), Some(pki.agent()), vec![ev(1, false)]).await.unwrap().durable);
        let _ = std::fs::remove_file(&f);
    }

    #[tokio::test]
    async fn valid_agent_gets_durable_ack_and_identity_is_stamped_from_certificate() {
        crate::install_crypto_provider();
        let pki = Pki::new();
        let p = Arc::new(MemPub::default());
        let (port, stats) = start(p.clone(), &pki, 100).await;
        let ack = send(port, &pki.ca(), Some(pki.agent()), vec![ev(1, false), ev(2, true), ev(3, false)]).await.unwrap();
        assert!(ack.durable);
        assert_eq!((ack.accepted, ack.duplicates, ack.accepted_through_sequence), (3, 0, 3));
        let got = p.events();
        assert_eq!(got.len(), 3);
        for (_, e) in &got {
            assert_eq!(e.tenant_id, "customer-test-001");
            assert_eq!(e.endpoint_id, "laptop-1");
            assert_eq!(e.agent_identity, "spiffe://ghostit.local/tenant/customer-test-001/endpoint/laptop-1");
            assert!(e.ingest_time_ns > 0);
        }
        // critical lane is published first and kept separate
        assert_eq!(p.records.lock().unwrap()[0].0, Lane::Critical);
        assert_eq!(got.iter().filter(|(l, _)| *l == Lane::Critical).count(), 1);
        assert_eq!(stats.accepted.load(Ordering::Relaxed), 3);
    }

    #[tokio::test]
    async fn client_without_certificate_is_refused() {
        crate::install_crypto_provider();
        let pki = Pki::new();
        let p = Arc::new(MemPub::default());
        let (port, _) = start(p.clone(), &pki, 100).await;
        let r = send(port, &pki.ca(), None, vec![ev(1, false)]).await;
        assert!(r.is_err(), "unexpectedly accepted: {:?}", r);
        assert!(p.records.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn certificate_from_another_ca_is_refused() {
        crate::install_crypto_provider();
        let pki = Pki::new();
        let rogue = Pki::new(); // different CA, same names
        let p = Arc::new(MemPub::default());
        let (port, _) = start(p.clone(), &pki, 100).await;
        let r = send(port, &pki.ca(), Some(rogue.agent()), vec![ev(1, false)]).await;
        assert!(r.is_err(), "unexpectedly accepted: {:?}", r);
        assert!(p.records.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn spoofed_tenant_is_rejected() {
        crate::install_crypto_provider();
        let pki = Pki::new();
        let p = Arc::new(MemPub::default());
        let (port, stats) = start(p.clone(), &pki, 100).await;
        let mut e = ev(1, false);
        e.tenant_id = "someone-else".into();
        let r = send(port, &pki.ca(), Some(pki.agent()), vec![e]).await;
        assert!(r.unwrap_err().starts_with("PermissionDenied"));
        assert!(p.records.lock().unwrap().is_empty());
        assert_eq!(stats.rejected_identity.load(Ordering::Relaxed), 1);
    }

    #[tokio::test]
    async fn any_event_naming_another_endpoint_or_identity_rejects_the_whole_batch_and_is_counted() {
        crate::install_crypto_provider();
        let pki = Pki::new();
        let p = Arc::new(MemPub::default());
        let (port, stats) = start(p.clone(), &pki, 100).await;
        // endpoint field of the LAST event contradicts the certificate: the good first event must not be stored either
        let mut bad_ep = ev(2, false);
        bad_ep.endpoint_id = "other-endpoint".into();
        let r = send(port, &pki.ca(), Some(pki.agent()), vec![ev(1, false), bad_ep]).await;
        assert!(r.unwrap_err().starts_with("PermissionDenied"));
        let mut bad_uri = ev(1, false);
        bad_uri.agent_identity = "spiffe://ghostit.local/tenant/x/endpoint/y".into();
        let r = send(port, &pki.ca(), Some(pki.agent()), vec![bad_uri]).await;
        assert!(r.unwrap_err().starts_with("PermissionDenied"));
        assert!(p.records.lock().unwrap().is_empty(), "nothing from a contradicting batch may be published");
        assert_eq!(stats.rejected_identity.load(Ordering::Relaxed), 2);
        assert!(render_metrics(&stats).contains("ghost_gateway_rejected_identity_total 2"));
    }

    #[tokio::test]
    async fn stored_identity_is_always_the_certificate_even_when_the_event_leaves_fields_empty() {
        crate::install_crypto_provider();
        let pki = Pki::new();
        let p = Arc::new(MemPub::default());
        let (port, _stats) = start(p.clone(), &pki, 100).await;
        let mut e = ev(1, false);
        e.tenant_id.clear();
        e.endpoint_id.clear();
        e.agent_identity.clear();
        send(port, &pki.ca(), Some(pki.agent()), vec![e]).await.unwrap();
        let got = p.events();
        assert_eq!(got.len(), 1);
        assert!(!got[0].1.tenant_id.is_empty() && !got[0].1.endpoint_id.is_empty());
        assert!(got[0].1.agent_identity.starts_with("spiffe://"));
    }

    /// WI-ID-06: bytes written by earlier senders must keep decoding with the current schema. These files are frozen; if a field
    /// number or type changes, this test fails and the change needs a new schema_version and a migration plan.
    #[test]
    fn frozen_v1_fixtures_still_decode_and_validate() {
        use prost::Message;
        let full = pb::Event::decode(&include_bytes!("../tests/fixtures/event_v1_full.bin")[..]).unwrap();
        assert_eq!((full.schema_version, full.event_id.as_str(), full.monotonic_sequence), (1, "etw.1790000000000.7", 42));
        assert_eq!((full.tenant_id.as_str(), full.endpoint_id.as_str(), full.source_platform.as_str()), ("customer-test-001", "win-test-01", "windows"));
        let p = full.process.as_ref().unwrap();
        assert_eq!((p.pid, p.ppid, p.comm.as_str(), p.cmdline.as_str()), (4242, 4, "cmd.exe", "cmd.exe /c whoami"));
        assert_eq!((p.start_time_ns, p.parent_start_time_ns), (1790000000000000001, 5));
        assert_eq!(full.user.as_ref().unwrap().user, "CORP\\alice");
        assert_eq!(full.attributes.get("canonical_type").map(String::as_str), Some("process_exec"));
        // re-encoding gives the identical bytes (field numbers and types unchanged)
        assert_eq!(full.encode_to_vec(), include_bytes!("../tests/fixtures/event_v1_full.bin").to_vec());
        let id = AgentIdentity { uri: full.agent_identity.clone(), tenant: full.tenant_id.clone(), endpoint: full.endpoint_id.clone() };
        validate_batch(&[full.clone()], 10, &id).unwrap();
        let mini = pb::Event::decode(&include_bytes!("../tests/fixtures/event_v1_minimal_linux.bin")[..]).unwrap();
        let mid = AgentIdentity { uri: "u".into(), tenant: "t".into(), endpoint: "e".into() };
        validate_batch(&[mini], 10, &mid).unwrap();
    }

    /// A newer sender may add fields; this gateway must still read the ones it knows and ignore the rest.
    #[test]
    fn unknown_future_fields_are_ignored_not_fatal() {
        use prost::Message;
        let e = pb::Event::decode(&include_bytes!("../tests/fixtures/event_future_unknown_field.bin")[..]).unwrap();
        assert_eq!((e.event_id.as_str(), e.monotonic_sequence), ("etw.1790000000000.7", 42));
    }

    #[tokio::test]
    async fn an_accepted_batch_marks_its_endpoint_as_alive() {
        crate::install_crypto_provider();
        let pki = Pki::new();
        let p = Arc::new(MemPub::default());
        let (port, stats) = start(p.clone(), &pki, 100).await;
        send(port, &pki.ca(), Some(pki.agent()), vec![ev(1, false)]).await.unwrap();
        assert_eq!(stats.endpoint_counts(std::time::Duration::from_secs(300)), (1, 0));
    }

    #[tokio::test]
    async fn replayed_batch_is_acknowledged_but_not_republished() {
        crate::install_crypto_provider();
        let pki = Pki::new();
        let p = Arc::new(MemPub::default());
        let (port, stats) = start(p.clone(), &pki, 100).await;
        let batch = vec![ev(1, false), ev(2, false)];
        send(port, &pki.ca(), Some(pki.agent()), batch.clone()).await.unwrap();
        let ack = send(port, &pki.ca(), Some(pki.agent()), batch).await.unwrap();
        assert_eq!((ack.accepted, ack.duplicates, ack.durable), (0, 2, true));
        assert_eq!(p.events().len(), 2);
        // a gap is counted, not rejected
        send(port, &pki.ca(), Some(pki.agent()), vec![ev(6, false)]).await.unwrap();
        assert_eq!(stats.sequence_gaps.load(Ordering::Relaxed), 3);
    }

    #[tokio::test]
    async fn broker_failure_means_no_ack_and_retry_succeeds_without_loss() {
        crate::install_crypto_provider();
        let pki = Pki::new();
        let p = Arc::new(MemPub::default());
        let (port, stats) = start(p.clone(), &pki, 100).await;
        p.fail.store(true, Ordering::Relaxed);
        let r = send(port, &pki.ca(), Some(pki.agent()), vec![ev(1, false), ev(2, false)]).await;
        assert!(r.unwrap_err().starts_with("Unavailable"));
        assert_eq!(stats.publish_errors.load(Ordering::Relaxed), 1);
        p.fail.store(false, Ordering::Relaxed);
        let ack = send(port, &pki.ca(), Some(pki.agent()), vec![ev(1, false), ev(2, false)]).await.unwrap();
        assert_eq!((ack.accepted, ack.duplicates), (2, 0)); // the failed attempt did not advance the window
        assert_eq!(p.events().len(), 2);
    }

    struct SlowPub(std::time::Duration);

    #[async_trait::async_trait]
    impl Publisher for SlowPub {
        async fn publish(&self, _lane: Lane, _partition: i32, _key: Vec<u8>, _values: Vec<Vec<u8>>) -> Result<(), String> {
            tokio::time::sleep(self.0).await;
            Ok(())
        }
    }

    #[tokio::test]
    async fn overload_is_refused_with_resource_exhausted_and_counted() {
        crate::install_crypto_provider();
        let pki = Pki::new();
        let slow = Arc::new(SlowPub(std::time::Duration::from_millis(1500)));
        let gw = Gateway::new(slow, Config { max_batch: 100, max_inflight: 1, partitions: 3 });
        let stats = gw.stats.clone();
        let tls = tls_config(
            std::fs::read(pki.dir.join("gateway.crt")).unwrap(),
            std::fs::read(pki.dir.join("gateway.key")).unwrap(),
            std::fs::read(pki.ca()).unwrap(),
        );
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(
            Server::builder().tls_config(tls).unwrap().add_service(IngestServer::new(gw)).serve_with_incoming(TcpListenerStream::new(listener)),
        );
        let ca = pki.ca();
        let first = send(port, &ca, Some(pki.agent()), vec![ev(1, false)]);
        let second = async {
            tokio::time::sleep(std::time::Duration::from_millis(400)).await;
            send(port, &ca, Some(pki.agent()), vec![ev(2, false)]).await
        };
        let (a, b) = tokio::join!(first, second);
        assert!(a.is_ok(), "the request holding the permit must succeed: {:?}", a);
        assert!(b.unwrap_err().starts_with("ResourceExhausted"), "second request must be refused while the first is in flight");
        assert_eq!(stats.busy.load(Ordering::Relaxed), 1);
    }

    #[tokio::test]
    async fn batch_with_some_seen_events_publishes_only_the_new_ones() {
        crate::install_crypto_provider();
        let pki = Pki::new();
        let p = Arc::new(MemPub::default());
        let (port, stats) = start(p.clone(), &pki, 100).await;
        send(port, &pki.ca(), Some(pki.agent()), vec![ev(1, false), ev(2, false), ev(3, false)]).await.unwrap();
        let ack = send(port, &pki.ca(), Some(pki.agent()), vec![ev(2, false), ev(3, false), ev(4, false), ev(5, false)]).await.unwrap();
        assert_eq!((ack.accepted, ack.duplicates, ack.accepted_through_sequence), (2, 2, 5));
        let ids: Vec<String> = p.events().into_iter().map(|(_, e)| e.event_id).collect();
        assert_eq!(ids, vec!["evt-1", "evt-2", "evt-3", "evt-4", "evt-5"]);
        assert_eq!(stats.duplicates.load(Ordering::Relaxed), 2);
    }

    #[tokio::test]
    async fn failure_on_the_standard_lane_after_critical_was_written_is_retried_at_least_once() {
        crate::install_crypto_provider();
        let pki = Pki::new();
        let p = Arc::new(MemPub::default());
        let (port, _) = start(p.clone(), &pki, 100).await;
        let batch = vec![ev(1, true), ev(2, false)];
        p.fail_standard.store(true, Ordering::Relaxed);
        let r = send(port, &pki.ca(), Some(pki.agent()), batch.clone()).await;
        assert!(r.unwrap_err().starts_with("Unavailable"));
        assert_eq!(p.events().len(), 1, "the critical lane was already written when the standard lane failed");
        p.fail_standard.store(false, Ordering::Relaxed);
        let ack = send(port, &pki.ca(), Some(pki.agent()), batch).await.unwrap();
        assert_eq!((ack.accepted, ack.duplicates), (2, 0), "the failed attempt did not advance the replay window");
        let ids: Vec<String> = p.events().into_iter().map(|(_, e)| e.event_id).collect();
        // at-least-once: the critical event is written twice, downstream must de-duplicate on event_id
        assert_eq!(ids.iter().filter(|i| i.as_str() == "evt-1").count(), 2);
        assert_eq!(ids.iter().filter(|i| i.as_str() == "evt-2").count(), 1);
    }

    #[tokio::test]
    async fn spans_carry_counts_but_no_identity() {
        crate::install_crypto_provider();
        let pki = Pki::new();
        let (rport, rx) = crate::otel::test_receiver().await;
        let o = crate::otel::Otel::with_endpoint(format!("127.0.0.1:{rport}"), 1.0, Duration::from_millis(100));
        let p = Arc::new(MemPub::default());
        let gw = Gateway::new(p.clone(), Config { max_batch: 100, max_inflight: 64, partitions: 3 }).with_otel(Some(o));
        let tls = tls_config(
            std::fs::read(pki.dir.join("gateway.crt")).unwrap(),
            std::fs::read(pki.dir.join("gateway.key")).unwrap(),
            std::fs::read(pki.ca()).unwrap(),
        );
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(
            Server::builder().tls_config(tls).unwrap().add_service(IngestServer::new(gw)).serve_with_incoming(TcpListenerStream::new(listener)),
        );
        let ack = send(port, &pki.ca(), Some(pki.agent()), vec![ev(1, false), ev(2, true)]).await.unwrap();
        assert_eq!(ack.accepted, 2);
        let req = tokio::time::timeout(Duration::from_secs(6), rx).await.expect("no span arrived").unwrap();
        assert!(req.contains("gateway.send_batch"));
        assert!(req.contains(r#""key":"accepted","value":{"intValue":"2"}"#), "{req}");
        assert!(!req.contains("customer-test-001") && !req.contains("laptop-1"), "identities must not appear on spans");
    }

    #[tokio::test]
    async fn invalid_batches_are_rejected_before_publishing() {
        crate::install_crypto_provider();
        let pki = Pki::new();
        let p = Arc::new(MemPub::default());
        let (port, _) = start(p.clone(), &pki, 3).await;
        let id = || Some(pki.agent());
        let mut no_id = ev(1, false);
        no_id.event_id.clear();
        assert!(send(port, &pki.ca(), id(), vec![no_id]).await.unwrap_err().starts_with("InvalidArgument"));
        assert!(send(port, &pki.ca(), id(), vec![ev(2, false), ev(1, false)]).await.unwrap_err().starts_with("InvalidArgument"));
        let mut other_boot = ev(2, false);
        other_boot.boot_id = "boot-2".into();
        assert!(send(port, &pki.ca(), id(), vec![ev(1, false), other_boot]).await.unwrap_err().starts_with("InvalidArgument"));
        let mut bad_platform = ev(1, false);
        bad_platform.source_platform = "macos".into();
        assert!(send(port, &pki.ca(), id(), vec![bad_platform]).await.unwrap_err().starts_with("InvalidArgument"));
        let too_big: Vec<Event> = (1..=4).map(|i| ev(i, false)).collect();
        assert!(send(port, &pki.ca(), id(), too_big).await.unwrap_err().starts_with("InvalidArgument"));
        assert!(send(port, &pki.ca(), id(), vec![]).await.unwrap_err().starts_with("InvalidArgument"));
        assert!(p.records.lock().unwrap().is_empty());
    }

    #[test]
    fn identity_parsing_and_partitioning() {
        crate::install_crypto_provider();
        let pki = Pki::new();
        let out = Command::new("openssl")
            .args(["x509", "-in", pki.agent().0.to_str().unwrap(), "-outform", "DER"])
            .output()
            .unwrap();
        assert!(out.status.success());
        let id = identity_from_der(&out.stdout).unwrap();
        assert_eq!((id.tenant.as_str(), id.endpoint.as_str()), ("customer-test-001", "laptop-1"));
        assert!(identity_from_der(b"garbage").is_err());
        let p = partition_for("customer-test-001/laptop-1", 3);
        assert_eq!(p, partition_for("customer-test-001/laptop-1", 3));
        assert!((0..3).contains(&p));
    }
}

#[cfg(test)]
mod metrics_tests {
    #[test]
    fn replay_state_parser_counts_damage() {
        let (e, bad) = super::parse_replay_state("a\tb\t1\n\nc\td\tx\nonly-two\tfields\na\tb\t1\textra\n");
        assert_eq!(e.len(), 1);
        assert_eq!(bad, 3);
    }

    #[test]
    fn metrics_token_is_enforced() {
        use super::metrics_authorized as ok;
        let h = |a: &str| format!("GET /metrics HTTP/1.1\r\nHost: x\r\n{a}\r\n\r\n");
        assert!(ok(&h(""), None));
        assert!(ok(&h(""), Some("")));
        assert!(!ok(&h(""), Some("s3cret-token-value")));
        assert!(ok(&h("Authorization: Bearer s3cret-token-value"), Some("s3cret-token-value")));
        assert!(ok(&h("authorization: bearer s3cret-token-value"), Some("s3cret-token-value")));
        assert!(!ok(&h("Authorization: Bearer s3cret-token-valuX"), Some("s3cret-token-value")));
        assert!(!ok(&h("Authorization: Bearer s3cret"), Some("s3cret-token-value")));
        assert!(!ok(&h("Authorization: Basic s3cret-token-value"), Some("s3cret-token-value")));
    }

    use super::*;
    #[test]
    fn renders_counters() {
        crate::install_crypto_provider();
        let s = Stats::default();
        s.accepted.fetch_add(7, Ordering::Relaxed);
        let t = render_metrics(&s);
        assert!(t.contains("ghost_gateway_events_accepted_total 7"));
        assert!(t.contains("# TYPE ghost_gateway_busy_total counter"));
    }

    #[test]
    fn silent_endpoints_are_counted_without_naming_anyone() {
        crate::install_crypto_provider();
        let s = Stats::default();
        s.touch("acme/pc-1");
        s.touch("acme/pc-2");
        // backdate one endpoint
        s.last_seen.lock().unwrap().insert("acme/pc-2".into(), std::time::Instant::now() - std::time::Duration::from_secs(1000));
        assert_eq!(s.endpoint_counts(std::time::Duration::from_secs(300)), (2, 1));
        let t = render_metrics(&s);
        assert!(t.contains("ghost_gateway_endpoints_known 2") && t.contains("ghost_gateway_endpoints_silent 1"));
        assert!(!t.contains("acme") && !t.contains("pc-1"), "no tenant or endpoint name in the metrics");
    }
}


#[cfg(test)]
mod sasl_tests {
    use super::sasl_from;

    fn pwfile(name: &str, body: &str) -> String {
        let path = std::env::temp_dir().join(format!("ghost_gw_sasl_{}_{}", std::process::id(), name));
        std::fs::write(&path, body).unwrap();
        path.to_string_lossy().to_string()
    }

    #[test]
    fn unset_means_no_authentication() {
        crate::install_crypto_provider();
        assert!(sasl_from(None, None).unwrap().is_none());
        assert!(sasl_from(Some(String::new()), Some("/nonexistent".into())).unwrap().is_none());
    }

    #[test]
    fn user_and_password_file_give_scram() {
        crate::install_crypto_provider();
        let f = pwfile("ok", "s3cret\n");
        let c = sasl_from(Some("svc-gateway".into()), Some(f.clone())).unwrap().unwrap();
        match c {
            rskafka::client::SaslConfig::ScramSha256(cr) => {
                assert_eq!(cr.username, "svc-gateway");
                assert_eq!(cr.password, "s3cret");
            }
            _ => panic!("expected SCRAM-SHA-256"),
        }
        let _ = std::fs::remove_file(f);
    }

    #[test]
    fn misconfiguration_is_an_error_not_a_silent_downgrade() {
        crate::install_crypto_provider();
        assert!(sasl_from(Some("svc".into()), None).is_err());
        assert!(sasl_from(Some("svc".into()), Some("/nonexistent/pw".into())).is_err());
        let f = pwfile("empty", "  \n");
        assert!(sasl_from(Some("svc".into()), Some(f.clone())).is_err());
        let _ = std::fs::remove_file(f);
    }
}


#[cfg(test)]
mod tls_tests {
    use super::tls_from;

    const TEST_CA: &str = r#"-----BEGIN CERTIFICATE-----
MIIBeDCCAR+gAwIBAgIUP78LUeTxlsBPy2oTB4Ckzk1Xp1UwCgYIKoZIzj0EAwIw
EjEQMA4GA1UEAwwHdGVzdC1jYTAeFw0yNjEyMDMxNjQzNThaFw0zNjExMzAxNjQz
NThaMBIxEDAOBgNVBAMMB3Rlc3QtY2EwWTATBgcqhkjOPQIBBggqhkjOPQMBBwNC
AATej5/FMNWLlmSHDRhk2ruqSdfzTJvm8LavuOivzjPPudJ/0PGpEYrS2d/6t/Xb
Y82BIgLGnSr+2npEdNTIJvAio1MwUTAdBgNVHQ4EFgQUquGlVMTZqLhqK4/SoCuT
qrGrsgswHwYDVR0jBBgwFoAUquGlVMTZqLhqK4/SoCuTqrGrsgswDwYDVR0TAQH/
BAUwAwEB/zAKBggqhkjOPQQDAgNHADBEAiBrMDERdkJ/cK/Yt9UQ/p9ZjePDdfwX
iH4VPqaqXB6vegIgF+MdGtcieaw6PXoWjhxPWZsFmItloxqQ1fPok3PX5QY=
-----END CERTIFICATE-----"#;

    fn file(name: &str, body: &str) -> String {
        let path = std::env::temp_dir().join(format!("ghost_gw_tls_{}_{}", std::process::id(), name));
        std::fs::write(&path, body).unwrap();
        path.to_string_lossy().to_string()
    }

    #[test]
    fn unset_means_plaintext() {
        assert!(tls_from(None).unwrap().is_none());
        assert!(tls_from(Some(String::new())).unwrap().is_none());
    }

    #[test]
    fn a_valid_ca_file_gives_a_client_config() {
        let f = file("ok", TEST_CA);
        assert!(tls_from(Some(f.clone())).unwrap().is_some());
        let _ = std::fs::remove_file(f);
    }

    #[test]
    fn misconfiguration_is_an_error_not_a_silent_downgrade() {
        assert!(tls_from(Some("/nonexistent/ca.crt".into())).is_err());
        let f = file("empty", "not a certificate\n");
        assert!(tls_from(Some(f.clone())).is_err());
        let _ = std::fs::remove_file(f);
    }
}
