use ghostit_sender::outbox::Outbox;
use ghostit_sender::pb::ingest_server::{Ingest, IngestServer};
use ghostit_sender::pb::{BatchAck, EventBatch, Priority};
use ghostit_sender::sender::{connect, drain, Config};
use ghostit_sender::{mapper, sender};
use serde_json::json;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tonic::transport::{Certificate, Identity, Server, ServerTlsConfig};
use tonic::{Request, Response, Status};

struct Pki { ca: String, srv_cert: String, srv_key: String, cli_cert: String, cli_key: String }

fn pki() -> Pki {
    use rcgen::*;
    let ca_key = KeyPair::generate().unwrap();
    let mut p = CertificateParams::new(vec![]).unwrap();
    p.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    p.distinguished_name.push(DnType::CommonName, "test-ca");
    let ca = p.self_signed(&ca_key).unwrap();
    let mk = |name: &str| {
        let k = KeyPair::generate().unwrap();
        let c = CertificateParams::new(vec![name.to_string()]).unwrap().signed_by(&k, &ca, &ca_key).unwrap();
        (c.pem(), k.serialize_pem())
    };
    let (sc, sk) = mk("localhost");
    let (cc, ck) = mk("agent");
    Pki { ca: ca.pem(), srv_cert: sc, srv_key: sk, cli_cert: cc, cli_key: ck }
}

#[derive(Default)]
struct State { batches: Vec<Vec<(u64, String, i32)>>, fail_next: u32, non_durable_next: u32 }
struct Mock(Arc<Mutex<State>>);

#[tonic::async_trait]
impl Ingest for Mock {
    async fn send_batch(&self, req: Request<EventBatch>) -> Result<Response<BatchAck>, Status> {
        let mut s = self.0.lock().unwrap();
        if s.fail_next > 0 { s.fail_next -= 1; return Err(Status::unavailable("broker down")); }
        let evs = req.into_inner().events;
        if evs.iter().any(|e| e.attributes.contains_key("poison")) {
            return Err(Status::invalid_argument("event: too many attributes or an attribute is too large"));
        }
        let last = evs.last().unwrap().monotonic_sequence;
        s.batches.push(evs.iter().map(|e| (e.monotonic_sequence, e.event_id.clone(), e.priority)).collect());
        if s.non_durable_next > 0 {
            s.non_durable_next -= 1;
            return Ok(Response::new(BatchAck { accepted_through_sequence: last, durable: false, accepted: 0, duplicates: 0 }));
        }
        Ok(Response::new(BatchAck { accepted_through_sequence: last, durable: true, accepted: evs.len() as u32, duplicates: 0 }))
    }
}

async fn start(p: &Pki, require_client: bool) -> (String, Arc<Mutex<State>>) {
    let st = Arc::new(Mutex::new(State::default()));
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    let mut tls = ServerTlsConfig::new().identity(Identity::from_pem(&p.srv_cert, &p.srv_key));
    if require_client { tls = tls.client_ca_root(Certificate::from_pem(&p.ca)); }
    let svc = IngestServer::new(Mock(st.clone()));
    tokio::spawn(async move {
        Server::builder().tls_config(tls).unwrap().add_service(svc)
            .serve_with_incoming(tokio_stream::wrappers::TcpListenerStream::new(l)).await.unwrap();
    });
    (format!("https://localhost:{}", addr.port()), st)
}

fn cfg(p: &Pki, endpoint: &str, with_identity: bool) -> Config {
    Config {
        endpoint: endpoint.into(), domain: "localhost".into(), ca_pem: p.ca.clone().into_bytes(),
        cert_pem: if with_identity { p.cli_cert.clone().into_bytes() } else { vec![] },
        key_pem: if with_identity { p.cli_key.clone().into_bytes() } else { vec![] },
        platform: "linux".into(), batch_size: 3, max_backoff: Duration::from_secs(1), agent_build: String::new(),
    }
}

#[test]
fn outbox_persists_and_acks_only_through_sequence() {
    let d = tempfile::tempdir().unwrap();
    let o = Outbox::open(d.path(), "boot-A").unwrap();
    for i in 0..5 { assert_eq!(o.push(json!({"type":"exec","i":i})).unwrap(), i + 1); }
    assert_eq!(o.ack_through("boot-A", 3).unwrap(), 3);
    drop(o);
    let o = Outbox::open(d.path(), "boot-A").unwrap();
    let left: Vec<u64> = o.peek_batch(10).iter().map(|r| r.seq).collect();
    assert_eq!(left, vec![4, 5]);
    assert_eq!(o.push(json!({"type":"exec"})).unwrap(), 6, "sequence continues within a boot");
    // a different boot's ack must not delete this boot's records
    assert_eq!(o.ack_through("boot-B", 100).unwrap(), 0);
    // new boot: old records drain first, then sequence restarts at 1
    let o2 = Outbox::open(d.path(), "boot-C").unwrap();
    assert_eq!(o2.push(json!({"type":"exec"})).unwrap(), 1);
    assert!(o2.peek_batch(10).iter().all(|r| r.boot_id == "boot-A"), "a batch never mixes boots");
}

#[test]
fn torn_last_line_is_skipped() {
    let d = tempfile::tempdir().unwrap();
    let o = Outbox::open(d.path(), "b").unwrap();
    o.push(json!({"type":"exec"})).unwrap();
    drop(o);
    use std::io::Write;
    std::fs::OpenOptions::new().append(true).open(d.path().join("outbox.log")).unwrap().write_all(b"{\"b\":\"b\",\"s\":2,\"id\"").unwrap();
    let o = Outbox::open(d.path(), "b").unwrap();
    assert_eq!(o.len(), 1);
}

#[test]
fn mapper_routes_critical_and_keeps_extras() {
    let d = tempfile::tempdir().unwrap();
    let o = Outbox::open(d.path(), "b").unwrap();
    o.push(json!({"type":"credential_dump","pid":42,"comm":"x","timestamp":1_700_000_000.5,"dst_ip":"1.2.3.4"})).unwrap();
    o.push(json!({"type":"exec","pid":7,"severity":"critical"})).unwrap();
    o.push(json!({"type":"exec","pid":8})).unwrap();
    let r = o.peek_batch(10);
    let e0 = mapper::map_event(&r[0], "linux");
    assert_eq!(e0.priority, Priority::Critical as i32);
    assert_eq!(e0.process.as_ref().unwrap().pid, 42);
    assert_eq!(e0.attributes.get("dst_ip").unwrap(), "1.2.3.4");
    assert_eq!(e0.event_time_ns, 1_700_000_000_500_000_000);
    assert_eq!(mapper::map_event(&r[1], "linux").priority, Priority::Critical as i32);
    assert_eq!(mapper::map_event(&r[2], "linux").priority, Priority::Standard as i32);
}

#[tokio::test]
async fn delivers_everything_over_mtls_and_empties_outbox() {
    let p = pki();
    let (url, st) = start(&p, true).await;
    let d = tempfile::tempdir().unwrap();
    let o = Outbox::open(d.path(), "b").unwrap();
    for i in 0..7 { o.push(json!({"type":"exec","i":i})).unwrap(); }
    let c = cfg(&p, &url, true);
    let mut client = connect(&c).await.unwrap();
    assert_eq!(drain(&o, &mut client, &c).await.unwrap(), 7);
    assert!(o.is_empty());
    let got: Vec<u64> = st.lock().unwrap().batches.iter().flatten().map(|e| e.0).collect();
    assert_eq!(got, (1..=7).collect::<Vec<_>>());
}

#[tokio::test]
async fn failure_keeps_events_and_retry_reuses_event_ids() {
    let p = pki();
    let (url, st) = start(&p, true).await;
    st.lock().unwrap().fail_next = 1;
    let d = tempfile::tempdir().unwrap();
    let o = Outbox::open(d.path(), "b").unwrap();
    for i in 0..3 { o.push(json!({"type":"exec","i":i})).unwrap(); }
    let ids: Vec<String> = o.peek_batch(10).iter().map(|r| r.event_id.clone()).collect();
    let c = cfg(&p, &url, true);
    let mut client = connect(&c).await.unwrap();
    assert!(drain(&o, &mut client, &c).await.is_err());
    assert_eq!(o.len(), 3, "nothing deleted after a failed send");
    assert_eq!(drain(&o, &mut client, &c).await.unwrap(), 3);
    let sent: Vec<String> = st.lock().unwrap().batches.iter().flatten().map(|e| e.1.clone()).collect();
    assert_eq!(sent, ids);
}

#[tokio::test]
async fn non_durable_ack_deletes_nothing() {
    let p = pki();
    let (url, st) = start(&p, true).await;
    st.lock().unwrap().non_durable_next = 1;
    let d = tempfile::tempdir().unwrap();
    let o = Outbox::open(d.path(), "b").unwrap();
    o.push(json!({"type":"exec"})).unwrap();
    let c = cfg(&p, &url, true);
    let mut client = connect(&c).await.unwrap();
    assert!(drain(&o, &mut client, &c).await.is_err());
    assert_eq!(o.len(), 1);
    assert_eq!(drain(&o, &mut client, &c).await.unwrap(), 1);
}

#[tokio::test]
async fn client_without_certificate_cannot_deliver() {
    let p = pki();
    let (url, _st) = start(&p, true).await;
    let d = tempfile::tempdir().unwrap();
    let o = Outbox::open(d.path(), "b").unwrap();
    o.push(json!({"type":"exec"})).unwrap();
    let c = cfg(&p, &url, false);
    let r = match connect(&c).await { Ok(mut cl) => drain(&o, &mut cl, &c).await.map(|_| ()), Err(e) => Err(e) };
    assert!(r.is_err());
    assert_eq!(o.len(), 1);
}

#[tokio::test]
async fn run_loop_survives_outage_and_delivers() {
    let p = pki();
    // reserve a port, start the server only after the sender is already retrying
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    drop(l);
    let d = tempfile::tempdir().unwrap();
    let o = Arc::new(Outbox::open(d.path(), "b").unwrap());
    o.push(json!({"type":"exec"})).unwrap();
    let c = cfg(&p, &format!("https://localhost:{port}"), true);
    let h = tokio::spawn(sender::run(o.clone(), c));
    tokio::time::sleep(Duration::from_millis(800)).await;
    assert_eq!(o.len(), 1);
    let st = Arc::new(Mutex::new(State::default()));
    let l = tokio::net::TcpListener::bind(("127.0.0.1", port)).await.unwrap();
    let tls = ServerTlsConfig::new().identity(Identity::from_pem(&p.srv_cert, &p.srv_key)).client_ca_root(Certificate::from_pem(&p.ca));
    let svc = IngestServer::new(Mock(st.clone()));
    tokio::spawn(async move { Server::builder().tls_config(tls).unwrap().add_service(svc).serve_with_incoming(tokio_stream::wrappers::TcpListenerStream::new(l)).await.unwrap(); });
    for _ in 0..40 { if o.is_empty() { break; } tokio::time::sleep(Duration::from_millis(250)).await; }
    h.abort();
    assert!(o.is_empty(), "sender recovered after the outage");
}

#[test]
fn buffered_push_survives_reopen_after_sync() {
    let d = tempfile::tempdir().unwrap();
    let o = Outbox::open(d.path(), "b").unwrap();
    for i in 0..100 { o.push_with(json!({"type":"exec","i":i}), false).unwrap(); }
    o.sync().unwrap();
    drop(o);
    let o = Outbox::open(d.path(), "b").unwrap();
    assert_eq!(o.len(), 100);
    assert_eq!(o.push(json!({"type":"exec"})).unwrap(), 101);
}

#[test]
fn restart_in_same_boot_never_reuses_sequence_numbers() {
    let d = tempfile::tempdir().unwrap();
    let o = Outbox::open(d.path(), "b").unwrap();
    for _ in 0..3 { o.push(json!({"type":"exec"})).unwrap(); }
    o.ack_through("b", 3).unwrap();
    drop(o);
    let o = Outbox::open(d.path(), "b").unwrap();
    assert_eq!(o.len(), 0);
    assert_eq!(o.push(json!({"type":"exec"})).unwrap(), 4, "gateway would drop a reused sequence as a replay");
}

#[test]
fn compaction_keeps_live_records_and_sequence_floor() {
    let d = tempfile::tempdir().unwrap();
    let o = Outbox::open(d.path(), "b").unwrap();
    o.set_compact_threshold(10);
    for _ in 0..50 { o.push(json!({"type":"exec"})).unwrap(); }
    for s in (5..=40).step_by(5) { o.ack_through("b", s).unwrap(); }
    drop(o);
    let size = std::fs::metadata(d.path().join("outbox.log")).unwrap().len();
    let o = Outbox::open(d.path(), "b").unwrap();
    let left: Vec<u64> = o.peek_batch(100).iter().map(|r| r.seq).collect();
    assert_eq!(left, (41..=50).collect::<Vec<_>>());
    assert_eq!(o.push(json!({"type":"exec"})).unwrap(), 51);
    assert!(size < 50 * 120, "file was compacted ({size} bytes)");
}

#[test]
fn cap_drops_standard_but_never_critical() {
    let d = tempfile::tempdir().unwrap();
    let o = Outbox::open(d.path(), "b").unwrap();
    o.set_max_live(5);
    for _ in 0..10 { o.push_with(json!({"type":"exec"}), false).unwrap(); }
    assert_eq!(o.len(), 5);
    assert_eq!(o.dropped(), 5);
    o.push_with(json!({"type":"credential_dump"}), true).unwrap();
    assert_eq!(o.len(), 6);
}

#[tokio::test]
async fn poison_event_is_quarantined_and_does_not_block_the_rest() {
    let p = pki();
    let (url, st) = start(&p, true).await;
    let d = tempfile::tempdir().unwrap();
    let o = Outbox::open(d.path(), "b").unwrap();
    for i in 0..5 {
        let ev = if i == 2 { json!({"type":"tls_client_hello","poison":"x"}) } else { json!({"type":"exec","i":i}) };
        o.push(ev).unwrap();
    }
    let mut c = cfg(&p, &url, true);
    c.batch_size = 100;
    let mut client = connect(&c).await.unwrap();
    assert_eq!(drain(&o, &mut client, &c).await.unwrap(), 5);
    assert!(o.is_empty(), "nothing left blocking the outbox");
    assert_eq!(o.rejected(), 1);
    let rej = std::fs::read_to_string(d.path().join("rejected.log")).unwrap();
    assert_eq!(rej.lines().count(), 1);
    assert!(rej.contains("too many attributes"));
    let got: Vec<u64> = st.lock().unwrap().batches.iter().flatten().map(|e| e.0).collect();
    assert_eq!(got, vec![1, 2, 4, 5]);
}

#[test]
fn lane_marker_from_agent_routes_critical_and_is_not_an_attribute() {
    let d = tempfile::tempdir().unwrap();
    let o = Outbox::open(d.path(), "b").unwrap();
    o.push(json!({"type":"exec","pid":1,"lane":"critical"})).unwrap();
    let r = o.peek_batch(1);
    let e = mapper::map_event(&r[0], "linux");
    assert_eq!(e.priority, Priority::Critical as i32);
    assert!(!e.attributes.contains_key("lane"));
}

#[test]
fn lost_state_with_time_floor_never_goes_backwards() {
    let d = tempfile::tempdir().unwrap();
    let o = Outbox::open_with_floor(d.path(), "b", 1_000_000).unwrap();
    for _ in 0..3 { o.push(json!({"type":"exec"})).unwrap(); }
    o.ack_through("b", 1_000_002).unwrap();
    drop(o);
    std::fs::remove_file(d.path().join("outbox.log")).unwrap(); // state lost, same boot
    let o = Outbox::open_with_floor(d.path(), "b", 2_000_000).unwrap();
    assert_eq!(o.push(json!({"type":"exec"})).unwrap(), 2_000_000);
}

#[test]
fn oversized_fields_are_clipped_to_gateway_limits_not_rejected() {
    let d = tempfile::tempdir().unwrap();
    let o = Outbox::open(d.path(), "b").unwrap();
    let hello = "ab".repeat(2048); // the real tls_client_hello case: 4096 hex chars
    let mut ev = json!({"type":"tls_client_hello","pid":1,"comm":"curl","file":hello,"daddr":"1.2.3.4"});
    for i in 0..100 { ev[format!("zz_extra_{i}")] = json!("v"); }
    ev[ "k".repeat(200) ] = json!("é".repeat(900)); // multi-byte value > 1024 bytes
    o.push(ev).unwrap();
    let e = mapper::map_event(&o.peek_batch(1)[0], "linux");
    assert!(e.attributes.len() <= 64);
    assert!(e.attributes.iter().all(|(k, v)| k.len() <= 64 && v.len() <= 1024));
    assert_eq!(e.attributes.get("file").unwrap().len(), 1024);
    assert_eq!(e.attributes.get("file_orig_len").unwrap(), "4096");
    assert!(e.attributes.contains_key("attrs_dropped"));
    assert_eq!(e.process.unwrap().comm, "curl");
}

#[test]
fn ts_is_preserved_opaquely_and_types_are_recorded() {
    let d = tempfile::tempdir().unwrap();
    let o = Outbox::open(d.path(), "b").unwrap();
    // real eBPF event: ts is nanoseconds since boot, NOT an epoch value
    o.push(json!({"type":"read","pid":7,"ts":8182774485194u64,"flags":7,"ok":true,"path":"123"})).unwrap();
    let r = o.peek_batch(1);
    let e = mapper::map_event(&r[0], "linux");
    assert_eq!(e.attributes.get("ts").unwrap(), "8182774485194");
    let nums: Vec<&str> = e.attributes.get("_num").unwrap().split(',').collect();
    assert!(nums.contains(&"flags") && nums.contains(&"ts") && !nums.contains(&"path"));
    assert_eq!(e.attributes.get("_bool").unwrap(), "ok");
    assert_eq!(e.attributes.get("path").unwrap(), "123");
    // the contract time is the capture wall-clock (push time), a sane 2020s epoch value
    assert!(e.event_time_ns > 1_600_000_000_000_000_000 && e.event_time_ns < 4_000_000_000_000_000_000, "{}", e.event_time_ns);
}
