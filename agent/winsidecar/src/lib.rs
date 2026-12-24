//! Windows sidecar: accepts the C++ ETW collector's JSON lines on loopback,
//! normalizes them to the keys the sender's mapper understands, and pushes them
//! into the durable outbox (delivered over mTLS gRPC by ghostit_sender::sender).
use ghostit_sender::{mapper, outbox::Outbox};
use serde_json::Value;
use std::collections::HashMap;
use std::time::{Duration, Instant};
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, BufReader};

pub const MAX_LINE: u64 = 65536;

#[derive(Debug, PartialEq)]
pub enum Skip {
    Heartbeat,
    Invalid,
}

#[derive(Debug, Default, PartialEq)]
pub struct Stats {
    pub accepted: u64,
    pub heartbeats: u64,
    pub invalid: u64,
    pub failed: u64,
    pub oversize: bool,
    pub collapsed: u64,
    /// The connection was dropped because a key is configured and the first line did not match it.
    pub unauthenticated: bool,
}


/// Collapses exact repeats: the same process writing the same file again and again (a virtual machine rewriting its disk image, a database
/// log) is one event with `coalesced = N`, not N events. Only `file_write` events with the same pid AND the same path are collapsed, inside
/// one window (default 1 s); a write to a different file is never collapsed, so detectors that count distinct files (ransomware: files
/// rewritten or renamed per process) see exactly what they saw before, and the stored `sum(coalesced)` still equals the real number of writes.
/// The first write of a window goes out at once, the repeats are counted, and the count goes out as one more record when the window has
/// passed (on the next event for that file, a sweep, or the end of the connection). Nothing is exempted by process name.
/// Off with GHOST_WIN_COLLAPSE_REPEATS=0; window GHOST_WIN_COLLAPSE_MS (100..10000).
pub struct Collapser {
    window: Duration,
    max_keys: usize,
    seen: HashMap<(u64, String), Slot>,
    since_sweep: u32,
    pub collapsed: u64,
}

struct Slot {
    start: Instant,
    first: Value,
    repeats: u64,
}

impl Collapser {
    pub fn new(window: Duration) -> Self {
        Collapser { window, max_keys: 8192, seen: HashMap::new(), since_sweep: 0, collapsed: 0 }
    }

    /// None when disabled.
    pub fn from_env() -> Option<Self> {
        if std::env::var("GHOST_WIN_COLLAPSE_REPEATS").map(|v| v == "0").unwrap_or(false) {
            return None;
        }
        let ms = std::env::var("GHOST_WIN_COLLAPSE_MS").ok().and_then(|v| v.parse::<u64>().ok()).unwrap_or(1000).clamp(100, 10_000);
        Some(Self::new(Duration::from_millis(ms)))
    }

    fn key(ev: &Value) -> Option<(u64, String)> {
        if ev.get("event_type").and_then(Value::as_str) != Some("file_write") {
            return None;
        }
        let path = ev.get("path").and_then(Value::as_str)?;
        let pid = ev.get("pid").and_then(Value::as_u64)?;
        Some((pid, path.to_string()))
    }

    fn summary(slot: Slot) -> Option<Value> {
        if slot.repeats == 0 {
            return None;
        }
        let mut v = slot.first;
        if let Some(o) = v.as_object_mut() {
            o.insert("coalesced".into(), Value::from(slot.repeats));
            o.insert("collapsed_repeats".into(), Value::Bool(true));
        }
        Some(v)
    }

    /// The events to push now for one incoming event (zero, one or two).
    pub fn offer(&mut self, ev: Value, now: Instant) -> Vec<Value> {
        let mut out = Vec::new();
        self.since_sweep += 1;
        if self.since_sweep >= 512 {
            self.since_sweep = 0;
            out.extend(self.sweep(now));
        }
        let Some(k) = Self::key(&ev) else {
            out.push(ev);
            return out;
        };
        // an event that already stands for several (coalesced > 1) or is critical is never merged
        if ev.get("coalesced").and_then(Value::as_u64).unwrap_or(1) > 1 || mapper::is_critical(&ev) {
            out.push(ev);
            return out;
        }
        match self.seen.get_mut(&k) {
            Some(slot) if now.duration_since(slot.start) < self.window => {
                slot.repeats += 1;
                self.collapsed += 1; // dropped here, counted in the summary
            }
            Some(_) => {
                let old = self.seen.remove(&k).unwrap();
                out.extend(Self::summary(old));
                self.seen.insert(k, Slot { start: now, first: ev.clone(), repeats: 0 });
                out.push(ev);
            }
            None => {
                if self.seen.len() >= self.max_keys {
                    out.extend(self.sweep(now));
                    if self.seen.len() >= self.max_keys {
                        out.push(ev); // table full of live windows: pass through unmerged rather than lose or hide anything
                        return out;
                    }
                }
                self.seen.insert(k, Slot { start: now, first: ev.clone(), repeats: 0 });
                out.push(ev);
            }
        }
        out
    }

    /// Summaries for windows that have ended.
    pub fn sweep(&mut self, now: Instant) -> Vec<Value> {
        let window = self.window;
        let ended: Vec<_> = self.seen.iter().filter(|(_, s)| now.duration_since(s.start) >= window).map(|(k, _)| k.clone()).collect();
        ended.into_iter().filter_map(|k| self.seen.remove(&k)).filter_map(Self::summary).collect()
    }

    /// Everything still counted (end of the connection).
    pub fn finish(&mut self) -> Vec<Value> {
        self.seen.drain().filter_map(|(_, s)| Self::summary(s)).collect()
    }
}

/// Collector JSON -> mapper-friendly JSON.
pub fn normalize(line: &str) -> Result<Value, Skip> {
    let v: Value = serde_json::from_str(line.trim()).map_err(|_| Skip::Invalid)?;
    let mut m = match v {
        Value::Object(m) => m,
        _ => return Err(Skip::Invalid),
    };
    let ty = m.get("type").and_then(Value::as_str).unwrap_or("").to_string();
    if ty == "heartbeat" {
        return Err(Skip::Heartbeat);
    }
    if ty.is_empty() {
        return Err(Skip::Invalid);
    }
    m.remove("type");
    if let Some(ts) = m.remove("ts") {
        if ts.as_f64().is_some() {
            m.insert("timestamp".into(), ts); // nanoseconds; the mapper detects the scale
        }
    }
    if m.get("priority").and_then(Value::as_str) == Some("critical") {
        m.insert("severity".into(), Value::String("critical".into()));
    }
    if ty == "process_exec" || ty == "process_exit" {
        if let Some(p) = m.get("path").cloned() {
            m.insert("exe".into(), p);
        }
    }
    // The Windows collector reports no account for a process. The sender maps a missing uid to 0, which the identity rule reads as
    // "root", so every shell on Windows looked like a service account starting a shell. Say plainly that the account is unknown.
    // The collector always writes "uid": 0 (the field is never filled in), so a zero uid is not an account either.
    let named = ["user", "username"].iter().any(|k| m.get(*k).map_or(false, |v| !v.is_null() && v.as_str() != Some("")));
    let real_uid = m.get("uid").and_then(Value::as_u64).map_or(false, |u| u != 0);
    let has_account = named || real_uid;
    if !has_account {
        m.insert("uid_known".into(), Value::Bool(false));
    }
    m.insert("event_type".into(), Value::String(ty));
    Ok(Value::Object(m))
}

fn push(outbox: &Outbox, ev: Value, st: &mut Stats) {
    let critical = mapper::is_critical(&ev);
    // push_with can fsync: keep it off the async worker threads where the runtime allows it.
    let multi = matches!(
        tokio::runtime::Handle::try_current().map(|h| h.runtime_flavor()),
        Ok(tokio::runtime::RuntimeFlavor::MultiThread)
    );
    let res = if multi { tokio::task::block_in_place(|| outbox.push_with(ev, critical)) } else { outbox.push_with(ev, critical) };
    match res {
        Ok(_) => st.accepted += 1,
        Err(e) => {
            eprintln!("ghostit-winsidecar: outbox write failed: {e}");
            st.failed += 1;
        }
    }
}

/// Reads one connection to the end. The first line is the API-key line sent by the Windows agent (anything not starting with '{').
/// When GHOST_SIDECAR_KEY is set, that line must equal it, or the connection is dropped before any event is read; without it, the line is
/// discarded and loopback is the only trust boundary (any local process could then inject events).
pub async fn handle_conn<R: AsyncRead + Unpin>(r: R, outbox: &Outbox) -> Stats {
    let key = std::env::var("GHOST_SIDECAR_KEY").ok().filter(|k| !k.is_empty());
    handle_conn_keyed(r, outbox, key.as_deref()).await
}

pub async fn handle_conn_keyed<R: AsyncRead + Unpin>(r: R, outbox: &Outbox, key: Option<&str>) -> Stats {
    let mut rd = BufReader::new(r);
    let mut st = Stats::default();
    let mut collapser = Collapser::from_env();
    let mut first = true;
    let mut buf = String::new();
    loop {
        buf.clear();
        let n = match (&mut rd).take(MAX_LINE).read_line(&mut buf).await {
            Ok(n) => n,
            Err(_) => break,
        };
        if n == 0 {
            break;
        }
        if !buf.ends_with('\n') && n as u64 >= MAX_LINE {
            st.oversize = true;
            break;
        }
        let line = buf.trim();
        if line.is_empty() {
            continue;
        }
        if first {
            first = false;
            if let Some(k) = key {
                // Constant-time comparison; an event line (starts with '{') in place of the key is also a failure.
                let ok = line.len() == k.len() && line.bytes().zip(k.bytes()).fold(0u8, |a, (x, y)| a | (x ^ y)) == 0;
                if !ok {
                    st.unauthenticated = true;
                    break;
                }
                continue;
            }
            if !line.starts_with('{') {
                continue;
            }
        }
        match normalize(line) {
            Ok(ev) => {
                let batch = match collapser.as_mut() {
                    Some(c) => c.offer(ev, Instant::now()),
                    None => vec![ev],
                };
                for ev in batch {
                    push(outbox, ev, &mut st);
                }
            }
            Err(Skip::Heartbeat) => st.heartbeats += 1,
            Err(Skip::Invalid) => st.invalid += 1,
        }
    }
    if let Some(c) = collapser.as_mut() {
        for ev in c.finish() {
            push(outbox, ev, &mut st);
        }
        st.collapsed = c.collapsed;
    }
    st
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn heartbeat_and_garbage_are_skipped() {
        assert_eq!(normalize(r#"{"type":"heartbeat","agent":"windows-c9","ts":1}"#), Err(Skip::Heartbeat));
        assert_eq!(normalize("not json"), Err(Skip::Invalid));
        assert_eq!(normalize("[1,2]"), Err(Skip::Invalid));
        assert_eq!(normalize(r#"{"pid":4}"#), Err(Skip::Invalid));
    }

    #[test]
    fn events_without_an_account_say_so_and_events_with_one_do_not() {
        let a = normalize(r#"{"ts":1,"type":"process_exec","pid":4,"comm":"cmd.exe"}"#).unwrap();
        assert_eq!(a["uid_known"], serde_json::json!(false));
        let b = normalize(r#"{"ts":1,"type":"process_exec","pid":4,"comm":"cmd.exe","user":"CORP\\alice"}"#).unwrap();
        assert!(b.get("uid_known").is_none());
        let c = normalize(r#"{"ts":1,"type":"process_exec","pid":4,"uid":1001}"#).unwrap();
        assert!(c.get("uid_known").is_none());
        // the real collector always sends uid 0: that is "no account", not root
        let d = normalize(r#"{"ts":1,"type":"process_exec","pid":4,"uid":0,"comm":"powershell.exe"}"#).unwrap();
        assert_eq!(d["uid_known"], serde_json::json!(false));
    }

    #[test]
    fn process_event_is_normalized() {
        let v = normalize(r#"{"ts":1790000000123456789,"pid":4,"ppid":1,"type":"process_exec","priority":"medium","comm":"cmd.exe","path":"C:\\Windows\\cmd.exe","machine_id":"WIN1","agent":"windows-c9"}"#).unwrap();
        assert_eq!(v["event_type"], "process_exec");
        assert_eq!(v["exe"], "C:\\Windows\\cmd.exe");
        assert!(v.get("type").is_none() && v.get("ts").is_none());
        assert!(v["timestamp"].as_f64().unwrap() > 1e17);
        assert!(!mapper::is_critical(&v));
    }

    #[test]
    fn critical_priority_takes_the_critical_lane() {
        let v = normalize(r#"{"ts":1,"type":"file_write","priority":"critical","path":"C:\\x"}"#).unwrap();
        assert!(mapper::is_critical(&v));
        let v = normalize(r#"{"ts":1,"type":"canary_hit","priority":"critical"}"#).unwrap();
        assert!(mapper::is_critical(&v));
    }

    #[tokio::test]
    async fn connection_discards_key_line_and_counts() {
        let dir = tempfile::tempdir().unwrap();
        let ob = Outbox::open(dir.path(), "win-test").unwrap();
        let data = b"some-api-key\n{\"ts\":1790000000000000000,\"type\":\"net_connect\",\"pid\":9,\"daddr\":\"10.0.0.1\",\"dport\":443}\n{\"type\":\"heartbeat\",\"ts\":2}\nbroken\n\n{\"ts\":1790000000000000001,\"type\":\"file_write\",\"priority\":\"critical\"}\n";
        let st = handle_conn(&data[..], &ob).await;
        assert_eq!(st, Stats { accepted: 2, heartbeats: 1, invalid: 1, failed: 0, oversize: false, collapsed: 0, unauthenticated: false });
        assert_eq!(ob.len(), 2);
    }

    #[tokio::test]
    async fn with_a_key_configured_a_wrong_or_missing_key_line_drops_the_connection() {
        let dir = tempfile::tempdir().unwrap();
        let ob = Outbox::open(dir.path(), "win-test").unwrap();
        let ev = "{\"ts\":1790000000000000000,\"type\":\"process_exit\",\"pid\":1}\n";
        for first in ["wrong-key\n", ""] {
            let data = format!("{first}{ev}");
            let st = handle_conn_keyed(data.as_bytes(), &ob, Some("s3cret")).await;
            assert!(st.unauthenticated && st.accepted == 0, "{first:?}");
        }
        assert_eq!(ob.len(), 0); // nothing from an unauthenticated peer reached the outbox
        let good = format!("s3cret\n{ev}");
        let st = handle_conn_keyed(good.as_bytes(), &ob, Some("s3cret")).await;
        assert!(!st.unauthenticated && st.accepted == 1);
        assert_eq!(ob.len(), 1);
    }

    #[tokio::test]
    async fn event_first_line_is_not_swallowed_as_a_key() {
        let dir = tempfile::tempdir().unwrap();
        let ob = Outbox::open(dir.path(), "win-test").unwrap();
        let data = b"{\"ts\":1790000000000000000,\"type\":\"process_exit\",\"pid\":1}\n";
        let st = handle_conn(&data[..], &ob).await;
        assert_eq!(st.accepted, 1);
    }

    #[tokio::test]
    async fn oversize_line_closes_the_connection() {
        let dir = tempfile::tempdir().unwrap();
        let ob = Outbox::open(dir.path(), "win-test").unwrap();
        let mut data = b"key\n{\"type\":\"file_write\",\"path\":\"".to_vec();
        data.extend(std::iter::repeat(b'A').take(70000));
        data.extend(b"\"}\n{\"ts\":1,\"type\":\"file_open\"}\n");
        let st = handle_conn(&data[..], &ob).await;
        assert!(st.oversize);
        assert_eq!(st.accepted, 0);
        assert_eq!(ob.len(), 0);
    }

    fn w(pid: u64, path: &str) -> Value {
        normalize(&serde_json::json!({"ts": 1790000000000000000u64, "type": "file_write", "pid": pid, "path": path}).to_string()).unwrap()
    }
    fn total(v: &[Value]) -> u64 {
        v.iter().map(|e| e.get("coalesced").and_then(Value::as_u64).unwrap_or(1)).sum()
    }

    #[test]
    fn repeated_writes_to_one_file_become_one_event_plus_a_count() {
        let mut c = Collapser::new(Duration::from_secs(1));
        let t0 = Instant::now();
        let mut sent = c.offer(w(7, "C:\\vm\\disk.vmdk"), t0);
        assert_eq!(sent.len(), 1); // the first write goes out at once
        for i in 1..=999 {
            sent.extend(c.offer(w(7, "C:\\vm\\disk.vmdk"), t0 + Duration::from_millis(i / 2)));
        }
        assert_eq!(sent.len(), 1);
        sent.extend(c.finish());
        assert_eq!(sent.len(), 2);
        assert_eq!(sent[1]["coalesced"], 999);
        assert_eq!(sent[1]["collapsed_repeats"], true);
        assert_eq!(total(&sent) - 1, 999); // first (1) + summary (999) = 1000 writes, nothing lost
        assert_eq!(c.collapsed, 999);
    }

    #[test]
    fn different_files_or_processes_are_never_merged() {
        // ransomware rewrites MANY files: every one of them must still arrive as its own event
        let mut c = Collapser::new(Duration::from_secs(1));
        let t0 = Instant::now();
        let mut sent = Vec::new();
        for i in 0..300 {
            sent.extend(c.offer(w(9, &format!("C:\\Users\\a\\Documents\\f{i}.docx")), t0));
        }
        sent.extend(c.offer(w(10, "C:\\Users\\a\\Documents\\f0.docx"), t0)); // same path, other process
        sent.extend(c.finish());
        assert_eq!(sent.len(), 301);
        assert_eq!(c.collapsed, 0);
        let paths: std::collections::HashSet<_> = sent.iter().filter(|e| e["pid"] == 9).map(|e| e["path"].as_str().unwrap().to_string()).collect();
        assert_eq!(paths.len(), 300);
    }

    #[test]
    fn a_new_window_starts_after_the_old_one_and_reports_it() {
        let mut c = Collapser::new(Duration::from_secs(1));
        let t0 = Instant::now();
        let mut sent = c.offer(w(1, "C:\\x"), t0);
        sent.extend(c.offer(w(1, "C:\\x"), t0 + Duration::from_millis(10)));
        sent.extend(c.offer(w(1, "C:\\x"), t0 + Duration::from_millis(20)));
        sent.extend(c.offer(w(1, "C:\\x"), t0 + Duration::from_millis(1500))); // window over: summary of 2, then a fresh first write
        assert_eq!(sent.len(), 3);
        assert_eq!(sent[1]["coalesced"], 2);
        assert!(sent[2].get("coalesced").is_none());
        assert_eq!(total(&sent) + c.finish().len() as u64, 4);
    }

    #[test]
    fn sweep_reports_ended_windows_without_a_new_event() {
        let mut c = Collapser::new(Duration::from_secs(1));
        let t0 = Instant::now();
        c.offer(w(1, "C:\\x"), t0);
        c.offer(w(1, "C:\\x"), t0);
        assert!(c.sweep(t0 + Duration::from_millis(500)).is_empty());
        let s = c.sweep(t0 + Duration::from_secs(2));
        assert_eq!(s.len(), 1);
        assert_eq!(s[0]["coalesced"], 1);
    }

    #[test]
    fn other_event_types_critical_and_already_coalesced_events_pass_untouched() {
        let mut c = Collapser::new(Duration::from_secs(1));
        let t0 = Instant::now();
        let open = normalize(r#"{"ts":1790000000000000000,"type":"file_open","pid":1,"path":"C:\\x"}"#).unwrap();
        assert_eq!(c.offer(open.clone(), t0).len() + c.offer(open, t0).len(), 2);
        let crit = normalize(r#"{"ts":1790000000000000000,"type":"file_write","priority":"critical","pid":1,"path":"C:\\x"}"#).unwrap();
        assert_eq!(c.offer(crit.clone(), t0).len() + c.offer(crit, t0).len(), 2);
        let sum = normalize(r#"{"ts":1790000000000000000,"type":"file_write","pid":1,"path":"C:\\y","coalesced":5}"#).unwrap();
        assert_eq!(c.offer(sum.clone(), t0).len() + c.offer(sum, t0).len(), 2);
        assert_eq!(c.collapsed, 0);
    }

    #[test]
    fn a_full_table_passes_events_through_instead_of_hiding_them() {
        let mut c = Collapser::new(Duration::from_secs(60));
        c.max_keys = 4;
        let t0 = Instant::now();
        let mut sent = Vec::new();
        for i in 0..10 {
            sent.extend(c.offer(w(1, &format!("C:\\f{i}")), t0));
        }
        assert_eq!(sent.len(), 10);
    }

    #[tokio::test]
    async fn a_connection_collapses_repeats_and_stores_the_count() {
        let dir = tempfile::tempdir().unwrap();
        let ob = Outbox::open(dir.path(), "win-test").unwrap();
        let line = "{\"ts\":1790000000000000000,\"type\":\"file_write\",\"pid\":5,\"path\":\"C:\\\\v\\\\d.vmdk\"}\n";
        let mut data = b"{\"type\":\"heartbeat\",\"ts\":1}\n".to_vec();
        for _ in 0..200 {
            data.extend(line.as_bytes());
        }
        let st = handle_conn(&data[..], &ob).await;
        assert_eq!(st.heartbeats, 1);
        assert_eq!(st.collapsed, 199);
        assert_eq!(st.accepted, 2); // first write + one summary carrying 199
        assert_eq!(ob.len(), 2);
    }
}
