//! Minimal OTLP/HTTP (JSON) span exporter for the gateway: no extra crates, opt-in, never blocks a request.
//! Enabled only when OTEL_EXPORTER_OTLP_ENDPOINT is an http:// URL. Spans carry counts and an outcome code,
//! never tenant or endpoint identities and never event contents. Sampling: GHOST_OTEL_SAMPLE (default 0.1).
use std::collections::hash_map::RandomState;
use std::hash::{BuildHasher, Hasher};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::mpsc;

pub enum Attr {
    Int(i64),
    Str(String),
}

pub struct Span {
    start_ns: u64,
    trace_id: u128,
    span_id: u64,
}

struct Done {
    span: Span,
    end_ns: u64,
    name: &'static str,
    attrs: Vec<(&'static str, Attr)>,
    error: bool,
}

pub struct Otel {
    tx: mpsc::Sender<Done>,
    threshold: u64,
    pub dropped: AtomicU64,
    pub exported: Arc<AtomicU64>,
    pub failed: Arc<AtomicU64>,
}

fn now_ns() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_nanos() as u64).unwrap_or(0)
}

fn rand64() -> u64 {
    static CTR: AtomicU64 = AtomicU64::new(0);
    let mut h = RandomState::new().build_hasher();
    h.write_u64(now_ns());
    h.write_u64(CTR.fetch_add(1, Ordering::Relaxed));
    h.finish()
}

fn threshold(sample: f64) -> u64 {
    if !(sample > 0.0) {
        0
    } else if sample >= 1.0 {
        u64::MAX
    } else {
        (sample * u64::MAX as f64) as u64
    }
}

/// "http://host:4318[/...]" -> "host:4318". Anything else (https, empty) is refused.
pub fn parse_endpoint(s: &str) -> Option<String> {
    let rest = s.trim().strip_prefix("http://")?;
    let hostport = rest.split('/').next().unwrap_or("");
    if hostport.is_empty() {
        return None;
    }
    Some(if hostport.contains(':') { hostport.to_string() } else { format!("{hostport}:4318") })
}

fn esc(s: &str) -> String {
    let mut o = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '"' => o.push_str("\\\""),
            '\\' => o.push_str("\\\\"),
            c if (c as u32) < 0x20 => o.push(' '),
            c => o.push(c),
        }
    }
    o
}

fn span_json(d: &Done) -> String {
    let mut a = String::new();
    for (i, (k, v)) in d.attrs.iter().enumerate() {
        if i > 0 {
            a.push(',');
        }
        match v {
            Attr::Int(n) => a.push_str(&format!(r#"{{"key":"{}","value":{{"intValue":"{}"}}}}"#, esc(k), n)),
            Attr::Str(s) => a.push_str(&format!(r#"{{"key":"{}","value":{{"stringValue":"{}"}}}}"#, esc(k), esc(s))),
        }
    }
    format!(
        r#"{{"traceId":"{:032x}","spanId":"{:016x}","name":"{}","kind":2,"startTimeUnixNano":"{}","endTimeUnixNano":"{}","attributes":[{}],"status":{{"code":{}}}}}"#,
        d.span.trace_id,
        d.span.span_id,
        esc(d.name),
        d.span.start_ns,
        d.end_ns,
        a,
        if d.error { 2 } else { 1 }
    )
}

fn payload(batch: &[Done]) -> String {
    let head = r#"{"resourceSpans":[{"resource":{"attributes":[{"key":"service.name","value":{"stringValue":"ghost-gateway"}}]},"scopeSpans":[{"scope":{"name":"ghost-gateway"},"spans":["#;
    let spans: Vec<String> = batch.iter().map(span_json).collect();
    let mut s = String::from(head);
    s.push_str(&spans.join(","));
    s.push_str("]}]}]}");
    s
}

async fn post(addr: &str, body: &str) -> Result<(), String> {
    let mut s = tokio::time::timeout(Duration::from_secs(3), TcpStream::connect(addr))
        .await
        .map_err(|_| "connect timeout".to_string())?
        .map_err(|e| e.to_string())?;
    let req = format!(
        "POST /v1/traces HTTP/1.1\r\nHost: {addr}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    let r = tokio::time::timeout(Duration::from_secs(3), async {
        s.write_all(req.as_bytes()).await.map_err(|e| e.to_string())?;
        let mut buf = vec![0u8; 256];
        let n = s.read(&mut buf).await.map_err(|e| e.to_string())?;
        let head = String::from_utf8_lossy(&buf[..n]).to_string();
        if head.starts_with("HTTP/1.1 200") || head.starts_with("HTTP/1.0 200") {
            Ok::<(), String>(())
        } else {
            Err(format!("unexpected response: {}", head.lines().next().unwrap_or("")))
        }
    })
    .await;
    match r {
        Ok(v) => v,
        Err(_) => Err("response timeout".to_string()),
    }
}

async fn flush_batch(addr: &str, batch: &mut Vec<Done>, ok: &AtomicU64, bad: &AtomicU64) {
    if batch.is_empty() {
        return;
    }
    let n = batch.len() as u64;
    let body = payload(batch);
    batch.clear();
    match post(addr, &body).await {
        Ok(()) => {
            ok.fetch_add(n, Ordering::Relaxed);
        }
        Err(e) => {
            let f = bad.fetch_add(n, Ordering::Relaxed) + n;
            if f.is_power_of_two() || f == n {
                crate::log(&format!("tracing export failed ({e}); {f} spans lost so far"));
            }
        }
    }
}

impl Otel {
    /// Needs a running tokio runtime (spawns the sender).
    pub fn with_endpoint(addr: String, sample: f64, flush: Duration) -> Arc<Otel> {
        let (tx, mut rx) = mpsc::channel::<Done>(2048);
        let exported = Arc::new(AtomicU64::new(0));
        let failed = Arc::new(AtomicU64::new(0));
        let (ex, fa) = (exported.clone(), failed.clone());
        tokio::spawn(async move {
            let mut batch: Vec<Done> = Vec::new();
            let mut tick = tokio::time::interval(flush);
            loop {
                tokio::select! {
                    m = rx.recv() => match m {
                        Some(d) => {
                            batch.push(d);
                            if batch.len() >= 100 {
                                flush_batch(&addr, &mut batch, &ex, &fa).await;
                            }
                        }
                        None => {
                            flush_batch(&addr, &mut batch, &ex, &fa).await;
                            break;
                        }
                    },
                    _ = tick.tick() => {
                        flush_batch(&addr, &mut batch, &ex, &fa).await;
                    }
                }
            }
        });
        Arc::new(Otel { tx, threshold: threshold(sample), dropped: AtomicU64::new(0), exported, failed })
    }

    pub fn from_env() -> Option<Arc<Otel>> {
        let ep = std::env::var("OTEL_EXPORTER_OTLP_ENDPOINT").ok()?;
        if ep.trim().is_empty() {
            return None;
        }
        let addr = match parse_endpoint(&ep) {
            Some(a) => a,
            None => {
                crate::log("OTEL_EXPORTER_OTLP_ENDPOINT must be an http:// URL; tracing stays off");
                return None;
            }
        };
        let sample: f64 = std::env::var("GHOST_OTEL_SAMPLE").ok().and_then(|v| v.parse().ok()).unwrap_or(0.1);
        crate::log(&format!("tracing on: OTLP/HTTP to {addr}, sample {sample}"));
        Some(Otel::with_endpoint(addr, sample, Duration::from_secs(5)))
    }

    pub fn begin(&self) -> Option<Span> {
        if self.threshold == 0 || rand64() > self.threshold {
            return None;
        }
        Some(Span { start_ns: now_ns(), trace_id: ((rand64() as u128) << 64) | rand64() as u128, span_id: rand64() | 1 })
    }

    pub fn end(&self, span: Span, name: &'static str, attrs: Vec<(&'static str, Attr)>, error: bool) {
        let d = Done { span, end_ns: now_ns(), name, attrs, error };
        if self.tx.try_send(d).is_err() {
            self.dropped.fetch_add(1, Ordering::Relaxed);
        }
    }
}

/// Test helper: a one-shot local OTLP receiver. Returns its port and a handle yielding the raw request it got.
#[cfg(test)]
pub async fn test_receiver() -> (u16, tokio::task::JoinHandle<String>) {
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    let h = tokio::spawn(async move {
        let (mut s, _) = l.accept().await.unwrap();
        let mut data: Vec<u8> = Vec::new();
        let mut buf = [0u8; 4096];
        loop {
            let n = s.read(&mut buf).await.unwrap();
            if n == 0 {
                break;
            }
            data.extend_from_slice(&buf[..n]);
            let text = String::from_utf8_lossy(&data).to_string();
            if let Some(i) = text.find("\r\n\r\n") {
                let cl = text
                    .lines()
                    .find_map(|l| l.strip_prefix("Content-Length: "))
                    .and_then(|v| v.trim().parse::<usize>().ok())
                    .unwrap_or(0);
                if data.len() >= i + 4 + cl {
                    break;
                }
            }
        }
        s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}").await.unwrap();
        String::from_utf8_lossy(&data).to_string()
    });
    (port, h)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Instant;

    fn mk(sample: f64) -> Otel {
        let (tx, _rx) = mpsc::channel(4096);
        Otel { tx, threshold: threshold(sample), dropped: AtomicU64::new(0), exported: Arc::new(AtomicU64::new(0)), failed: Arc::new(AtomicU64::new(0)) }
    }

    #[test]
    fn endpoint_parsing() {
        assert_eq!(parse_endpoint("http://ghostit-tempo:4318"), Some("ghostit-tempo:4318".to_string()));
        assert_eq!(parse_endpoint("http://h/"), Some("h:4318".to_string()));
        assert!(parse_endpoint("https://x:1").is_none());
        assert!(parse_endpoint("").is_none());
        assert!(parse_endpoint("http://").is_none());
    }

    #[test]
    fn sampling_extremes() {
        let never = mk(0.0);
        assert!((0..2000).all(|_| never.begin().is_none()));
        let always = mk(1.0);
        assert!((0..2000).all(|_| always.begin().is_some()));
        let bad = mk(f64::NAN);
        assert!(bad.begin().is_none());
    }

    #[test]
    fn json_is_escaped_and_well_formed() {
        let d = Done {
            span: Span { start_ns: 10, trace_id: 0xabc, span_id: 0x7 },
            end_ns: 20,
            name: "gateway.send_batch",
            attrs: vec![("code", Attr::Str("a\"b\\c".to_string())), ("events", Attr::Int(7))],
            error: true,
        };
        let j = span_json(&d);
        assert!(j.contains(r#""stringValue":"a\"b\\c""#), "{j}");
        assert!(j.contains(r#""intValue":"7""#));
        assert!(j.contains(r#""status":{"code":2}"#));
        let t = j.split("\"traceId\":\"").nth(1).unwrap();
        assert_eq!(&t[32..33], "\"");
        assert_eq!(j.matches('{').count(), j.matches('}').count());
        let p = payload(&[d]);
        assert_eq!(p.matches('{').count(), p.matches('}').count());
        assert_eq!(p.matches('[').count(), p.matches(']').count());
        assert!(p.contains("\"service.name\"") && p.contains("ghost-gateway"));
    }

    #[tokio::test]
    async fn exports_a_span_over_http_to_a_local_receiver() {
        let (port, srv) = test_receiver().await;
        let o = Otel::with_endpoint(format!("127.0.0.1:{port}"), 1.0, Duration::from_millis(100));
        let s = o.begin().unwrap();
        o.end(s, "gateway.send_batch", vec![("events", Attr::Int(3))], false);
        let t = Instant::now();
        while o.exported.load(Ordering::Relaxed) < 1 && t.elapsed() < Duration::from_secs(4) {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert_eq!(o.exported.load(Ordering::Relaxed), 1, "span was not exported");
        let req = srv.await.unwrap();
        assert!(req.starts_with("POST /v1/traces HTTP/1.1"));
        assert!(req.contains("gateway.send_batch") && req.contains("ghost-gateway"));
    }

    #[tokio::test]
    async fn unreachable_receiver_never_blocks_and_is_counted() {
        let o = Otel::with_endpoint("127.0.0.1:1".to_string(), 1.0, Duration::from_millis(50));
        let t = Instant::now();
        for _ in 0..5000 {
            if let Some(s) = o.begin() {
                o.end(s, "x", vec![], false);
            }
        }
        assert!(t.elapsed() < Duration::from_millis(500), "recording spans must not wait for the receiver");
        assert!(o.dropped.load(Ordering::Relaxed) > 0, "a full queue must drop and count, not block");
        let t = Instant::now();
        while o.failed.load(Ordering::Relaxed) == 0 && t.elapsed() < Duration::from_secs(4) {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(o.failed.load(Ordering::Relaxed) > 0);
    }
}
