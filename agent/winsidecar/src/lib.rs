//! Windows sidecar: accepts the C++ ETW collector's JSON lines on loopback,
//! normalizes them to the keys the sender's mapper understands, and pushes them
//! into the durable outbox (delivered over mTLS gRPC by ghostit_sender::sender).
use ghostit_sender::{mapper, outbox::Outbox};
use serde_json::Value;
use std::collections::HashMap;
use std::time::{Duration, Instant};
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader};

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
    /// Highest line count acknowledged to the collector on this connection (0 when it never asked for acknowledgements).
    pub acked: u64,
    /// The collector asked for acknowledgements (sent `#HELLO`) and this side agreed.
    pub ack_mode: bool,
    /// Outbox pushes that took 200 ms or more, and the longest push: a reader stuck in the outbox is the collector's send timeout.
    pub slow_pushes: u64,
    pub max_push_ms: u64,
    /// Acknowledgements that could not be written (the collector was not reading).
    pub ack_write_failures: u64,
}

/// Acknowledgement protocol (WIN-07), version 1. Every line below starts with `#`, which no event line does.
///   collector -> sidecar: `#HELLO v1`          right after its key line; says "I keep unacknowledged events and can replay them"
///   sidecar -> collector: `#READY v1`          only in answer to `#HELLO`; an old sidecar never says it, so the collector falls back
///   sidecar -> collector: `#ACK <n>`           cumulative: the first n event lines of this connection are safely in the outbox
/// An event line counts once it is handled: stored, or rejected as invalid. Heartbeats, the key line and `#` lines are not counted.
/// "Safely in the outbox" means written to the outbox file (it survives this process dying); the outbox is fsynced every 50 ms by
/// main, and at once for critical events. A line the outbox refused is never acknowledged, and neither is anything after it.
pub const HELLO: &str = "#HELLO";
pub const READY_LINE: &str = "#READY v1\n";
const ACK_EVERY: u64 = 512;
/// A connection that has handled lines writes one status line to stderr this often (also while data keeps arriving).
const STATS_EVERY: Duration = Duration::from_secs(10);
/// A single outbox push this slow is counted and written to stderr.
const SLOW_PUSH: Duration = Duration::from_millis(200);
const TICK: Duration = Duration::from_millis(250);
const ACK_WRITE_TIMEOUT: Duration = Duration::from_secs(1);

/// Decides how far the collector may be told its events are safe. Pure, so the rule is tested without sockets.
#[derive(Debug, Default, PartialEq)]
pub struct AckTracker {
    handled: u64,
    acked: u64,
    frozen: bool,
}

impl AckTracker {
    /// A counted line was read; returns its 1-based position on this connection.
    pub fn line(&mut self) -> u64 {
        self.handled += 1;
        self.handled
    }
    /// The outbox refused something. Nothing more is acknowledged on this connection: the collector times out and replays what it
    /// still holds (a duplicate is possible, a loss is not).
    pub fn freeze(&mut self) {
        self.frozen = true;
    }
    /// The highest count that may be acknowledged. `min_held` is the position of the oldest line that is only a count in the
    /// collapser so far: it and everything after it must wait for the summary to be stored.
    pub fn limit(&self, min_held: Option<u64>) -> u64 {
        if self.frozen {
            return self.acked;
        }
        match min_held {
            Some(h) => h.saturating_sub(1).min(self.handled).max(self.acked),
            None => self.handled,
        }
    }
    /// Records a new acknowledgement; Some(n) when there is something new to say.
    pub fn advance(&mut self, limit: u64) -> Option<u64> {
        if limit > self.acked {
            self.acked = limit;
            Some(limit)
        } else {
            None
        }
    }
    pub fn acked(&self) -> u64 {
        self.acked
    }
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
    /// Position (on the connection) of the first repeat swallowed into this slot; 0 when positions are not tracked.
    held_from: u64,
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
            // The summary is a copy of the first write, so it still holds that write's `src` (its event id). Sent as it is, it would carry
            // the first write's id, and the archive writer would drop it as a repeat: the count would be lost. Give it its own name,
            // derived from the first write's, so a replayed window produces the same summary id again. An id that becomes too long or
            // invalid falls back to the normal outbox id.
            if let Some(src) = o.get("src").and_then(Value::as_str).filter(|s| !s.is_empty()).map(|s| format!("{s}.c")) {
                o.insert("src".into(), Value::String(src));
            }
        }
        Some(v)
    }

    /// The events to push now for one incoming event (zero, one or two).
    pub fn offer(&mut self, ev: Value, now: Instant) -> Vec<Value> {
        self.offer_at(ev, now, 0)
    }

    /// Same, and remembers the connection position `pos` of an event that is swallowed, so an acknowledgement can wait for it.
    pub fn offer_at(&mut self, ev: Value, now: Instant, pos: u64) -> Vec<Value> {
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
                if slot.repeats == 0 {
                    slot.held_from = pos;
                }
                slot.repeats += 1;
                self.collapsed += 1; // dropped here, counted in the summary
            }
            Some(_) => {
                let old = self.seen.remove(&k).unwrap();
                out.extend(Self::summary(old));
                self.seen.insert(k, Slot { start: now, first: ev.clone(), repeats: 0, held_from: 0 });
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
                self.seen.insert(k, Slot { start: now, first: ev.clone(), repeats: 0, held_from: 0 });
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

    /// Position of the oldest line that exists only as a count right now (None when every line is stored or tracking is off).
    pub fn min_held(&self) -> Option<u64> {
        self.seen.values().filter(|s| s.repeats > 0 && s.held_from > 0).map(|s| s.held_from).min()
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

/// The collector stamps every event with `src` ("<collector start>.<counter>") when the event is created, and keeps it on every replay.
/// The sidecar turns it into the event id (`etw.<src>`), so a replayed line carries the id of its first copy. A missing or malformed
/// `src` (an old collector, a summary made here) gives the normal outbox id.
pub fn source_event_id(ev: &mut Value) -> Option<String> {
    let src = ev.as_object_mut()?.remove("src")?;
    let src = src.as_str().filter(|s| !s.is_empty())?;
    let id = format!("etw.{src}");
    ghostit_sender::outbox::valid_event_key(&id).then_some(id)
}

fn push(outbox: &Outbox, mut ev: Value, st: &mut Stats, tracker: &mut AckTracker) {
    let key = source_event_id(&mut ev);
    let critical = mapper::is_critical(&ev);
    // push_with can fsync: keep it off the async worker threads where the runtime allows it.
    let multi = matches!(
        tokio::runtime::Handle::try_current().map(|h| h.runtime_flavor()),
        Ok(tokio::runtime::RuntimeFlavor::MultiThread)
    );
    let t = Instant::now();
    let res = if multi { tokio::task::block_in_place(|| outbox.push_keyed(ev, critical, key)) } else { outbox.push_keyed(ev, critical, key) };
    let took = t.elapsed();
    st.max_push_ms = st.max_push_ms.max(took.as_millis() as u64);
    if took >= SLOW_PUSH {
        st.slow_pushes += 1;
        if st.slow_pushes <= 5 || st.slow_pushes % 100 == 0 {
            eprintln!("ghostit-winsidecar: slow outbox push: {} ms (slow pushes on this connection: {})", took.as_millis(), st.slow_pushes);
        }
    }
    match res {
        Ok(_) => st.accepted += 1,
        Err(e) => {
            eprintln!("ghostit-winsidecar: outbox write failed: {e}");
            st.failed += 1;
            tracker.freeze();
        }
    }
}

/// Reads one connection to the end, without acknowledgements (a reader that cannot be written to). The first line is the API-key line
/// sent by the Windows agent (anything not starting with '{'). When GHOST_SIDECAR_KEY is set, that line must equal it, or the
/// connection is dropped before any event is read; without it, the line is discarded and loopback is the only trust boundary.
pub async fn handle_conn<R: AsyncRead + Unpin>(r: R, outbox: &Outbox) -> Stats {
    let key = std::env::var("GHOST_SIDECAR_KEY").ok().filter(|k| !k.is_empty());
    handle_conn_keyed(r, outbox, key.as_deref()).await
}

pub async fn handle_conn_keyed<R: AsyncRead + Unpin>(r: R, outbox: &Outbox, key: Option<&str>) -> Stats {
    serve(r, None::<tokio::io::Sink>, outbox, key, Collapser::from_env()).await
}

/// Where the shared sidecar key comes from and whether it is mandatory (WIN-05, WIN-06).
/// Order: `GHOST_SIDECAR_KEY` (the value), else `GHOST_SIDECAR_KEY_FILE` (a file with the value, which can be limited to SYSTEM and
/// Administrators; unreadable or empty means an error, never "no key"). With `GHOST_SIDECAR_REQUIRE_KEY=1` a missing or short
/// (under 16 characters) key stops the program from starting, so a loopback listener without authentication cannot come up by
/// accident on a new install.
pub fn resolve_key(
    env_key: Option<String>,
    file_path: Option<String>,
    require: bool,
    read: impl Fn(&str) -> std::io::Result<String>,
) -> Result<Option<String>, String> {
    let from_env = env_key.map(|k| k.trim().to_string()).filter(|k| !k.is_empty());
    let key = if let Some(k) = from_env {
        Some(k)
    } else if let Some(p) = file_path.filter(|p| !p.trim().is_empty()) {
        let text = read(&p).map_err(|e| format!("GHOST_SIDECAR_KEY_FILE {p}: {e}"))?;
        let k = text.trim().to_string();
        if k.is_empty() {
            return Err(format!("GHOST_SIDECAR_KEY_FILE {p} is empty"));
        }
        Some(k)
    } else {
        None
    };
    match (&key, require) {
        (None, true) => Err("GHOST_SIDECAR_REQUIRE_KEY=1 but no key is configured (GHOST_SIDECAR_KEY or GHOST_SIDECAR_KEY_FILE)".into()),
        (Some(k), true) if k.len() < 16 => Err("GHOST_SIDECAR_REQUIRE_KEY=1 but the key is shorter than 16 characters".into()),
        _ => Ok(key),
    }
}

/// Same as `handle_conn_duplex` with the key chosen by the caller (see `resolve_key`).
pub async fn handle_conn_duplex_keyed<S: AsyncRead + AsyncWrite + Unpin>(sock: S, outbox: &Outbox, key: Option<&str>) -> Stats {
    let (r, w) = tokio::io::split(sock);
    serve(r, Some(w), outbox, key, Collapser::from_env()).await
}

/// A real connection: reads events and, when the collector says `#HELLO`, answers `#READY` and sends `#ACK` lines.
pub async fn handle_conn_duplex<S: AsyncRead + AsyncWrite + Unpin>(sock: S, outbox: &Outbox) -> Stats {
    let key = std::env::var("GHOST_SIDECAR_KEY").ok().filter(|k| !k.is_empty());
    let (r, w) = tokio::io::split(sock);
    serve(r, Some(w), outbox, key.as_deref(), Collapser::from_env()).await
}

async fn write_line<W: AsyncWrite + Unpin>(w: &mut W, line: &str) -> bool {
    let io = async {
        w.write_all(line.as_bytes()).await?;
        w.flush().await
    };
    matches!(tokio::time::timeout(ACK_WRITE_TIMEOUT, io).await, Ok(Ok(())))
}

pub async fn serve<R: AsyncRead + Unpin, W: AsyncWrite + Unpin>(
    r: R,
    mut w: Option<W>,
    outbox: &Outbox,
    key: Option<&str>,
    mut collapser: Option<Collapser>,
) -> Stats {
    enum Wake {
        Data(std::io::Result<usize>),
        Tick,
    }
    let mut rd = BufReader::new(r);
    let mut st = Stats::default();
    let mut tracker = AckTracker::default();
    let mut first = true;
    let mut buf = String::new();
    let mut since_ack: u64 = 0;
    let mut tick = tokio::time::interval(TICK);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let opened = Instant::now();
    let mut last_stats = Instant::now();
    loop {
        if last_stats.elapsed() >= STATS_EVERY {
            last_stats = Instant::now();
            if tracker.acked() > 0 || st.accepted > 0 {
                eprintln!(
                    "ghostit-winsidecar: connection {} s: accepted={} acked={} failed={} invalid={} slow_pushes={} max_push_ms={} ack_write_failures={}",
                    opened.elapsed().as_secs(), st.accepted, tracker.acked(), st.failed, st.invalid, st.slow_pushes, st.max_push_ms, st.ack_write_failures
                );
            }
        }
        // Wait for data or the timer. fill_buf is cancellation safe; read_line below is only called once data is there.
        let wake = tokio::select! {
            biased;
            r = rd.fill_buf() => Wake::Data(r.map(|b| b.len())),
            _ = tick.tick() => Wake::Tick,
        };
        match wake {
            Wake::Tick => {
                // A quiet connection must not keep summaries (and the acknowledgement behind them) waiting.
                if let Some(c) = collapser.as_mut() {
                    for ev in c.sweep(Instant::now()) {
                        push(outbox, ev, &mut st, &mut tracker);
                    }
                }
                maybe_ack(&mut w, &mut tracker, &collapser, &mut st, &mut since_ack).await;
                continue;
            }
            Wake::Data(Err(_)) | Wake::Data(Ok(0)) => break,
            Wake::Data(Ok(_)) => {}
        }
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
        // `#` lines are protocol, not events. With a key configured the first line must be the key, so it is checked first.
        if line.starts_with('#') && !(first && key.is_some()) {
            if line.starts_with(HELLO) && !st.ack_mode {
                if let Some(wr) = w.as_mut() {
                    if write_line(wr, READY_LINE).await {
                        st.ack_mode = true;
                    }
                }
            }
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
                let pos = tracker.line();
                since_ack += 1;
                let batch = match collapser.as_mut() {
                    Some(c) => c.offer_at(ev, Instant::now(), pos),
                    None => vec![ev],
                };
                for ev in batch {
                    push(outbox, ev, &mut st, &mut tracker);
                }
            }
            Err(Skip::Heartbeat) => st.heartbeats += 1,
            Err(Skip::Invalid) => {
                // Nothing to retry for a line that is not an event: it counts as handled so the numbers stay in step.
                tracker.line();
                since_ack += 1;
                st.invalid += 1;
            }
        }
        if since_ack >= ACK_EVERY || rd.buffer().is_empty() {
            maybe_ack(&mut w, &mut tracker, &collapser, &mut st, &mut since_ack).await;
        }
    }
    if let Some(c) = collapser.as_mut() {
        for ev in c.finish() {
            push(outbox, ev, &mut st, &mut tracker);
        }
        st.collapsed = c.collapsed;
    }
    // One last acknowledgement if the peer is still listening (a clean close from the collector's side).
    maybe_ack(&mut w, &mut tracker, &collapser, &mut st, &mut since_ack).await;
    st
}

async fn maybe_ack<W: AsyncWrite + Unpin>(
    w: &mut Option<W>,
    tracker: &mut AckTracker,
    collapser: &Option<Collapser>,
    st: &mut Stats,
    since_ack: &mut u64,
) {
    if !st.ack_mode {
        return;
    }
    let held = collapser.as_ref().and_then(|c| c.min_held());
    let limit = tracker.limit(held);
    if let Some(n) = tracker.advance(limit) {
        if let Some(wr) = w.as_mut() {
            if write_line(wr, &format!("#ACK {n}\n")).await {
                st.acked = n;
                *since_ack = 0;
            } else {
                st.ack_mode = false; // the collector is not reading: it will time out and replay
                st.ack_write_failures += 1;
                eprintln!("ghostit-winsidecar: could not write #ACK {n} within 1 s: the collector is not reading; acknowledgements stop on this connection");
            }
        }
    }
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

    /// WI-DL-03: the collector's telemetry_loss line (windows-agent/src/loss_report.h) must reach the platform on the durable lane with its
    /// numbers in the stored text; the line below is what that code writes.
    #[test]
    fn collector_loss_report_takes_the_critical_lane_and_keeps_its_numbers() {
        let line = r#"{"src":"1777000000000.9","type":"telemetry_loss","priority":"critical","agent":"windows-c9","ts":1790000000000000000,"comm":"ghost-collector","sensor":"etw","events_lost":12,"rt_buffers_lost":1,"queue_dropped":0,"interval_s":31,"total_events_lost":25,"total_rt_buffers_lost":1,"total_queue_dropped":3,"cmdline":"new: events_lost=12 rt_buffers_lost=1 queue_dropped=0 | totals: events_lost=25 rt_buffers_lost=1 queue_dropped=3"}"#;
        let mut v = normalize(line).unwrap();
        assert_eq!(source_event_id(&mut v).as_deref(), Some("etw.1777000000000.9"));
        assert!(mapper::is_critical(&v), "a loss report that could be shed would hide the overload it reports");
        let rec = ghostit_sender::outbox::Record { boot_id: "b".into(), seq: 1, event_id: "etw.1777000000000.9".into(), time_ns: 1, event: v };
        let e = mapper::map_event(&rec, "windows");
        assert_eq!(e.event_type, "telemetry_loss");
        assert_eq!(e.attributes.get("events_lost").map(String::as_str), Some("12"));
        assert!(e.process.as_ref().map_or(false, |p| p.cmdline.contains("totals: events_lost=25")), "numbers must reach the stored args column");
    }

    #[test]
    fn critical_priority_takes_the_critical_lane() {
        let v = normalize(r#"{"ts":1,"type":"file_write","priority":"critical","path":"C:\\x"}"#).unwrap();
        assert!(mapper::is_critical(&v));
        let v = normalize(r#"{"ts":1,"type":"canary_hit","priority":"critical"}"#).unwrap();
        assert!(mapper::is_critical(&v));
    }

    #[test]
    fn source_id_becomes_the_event_id_and_is_not_forwarded() {
        let mut v = serde_json::json!({"type":"x","src":"1777.42"});
        assert_eq!(source_event_id(&mut v).as_deref(), Some("etw.1777.42"));
        assert!(v.get("src").is_none());
        for bad in [serde_json::json!({"src":""}), serde_json::json!({"src":"a b"}), serde_json::json!({"src":7}), serde_json::json!({"src":"x".repeat(70)}), serde_json::json!({})] {
            let mut b = bad;
            assert_eq!(source_event_id(&mut b), None, "{b}");
        }
    }

    /// WI-DL-09: the hash-checked corpus in testdata/replay (verified by scripts/production_readiness/replay_corpus.py) goes through the
    /// sidecar and must come out with exactly the ids and counts the manifest lists, in order.
    #[tokio::test]
    async fn the_replay_corpus_yields_exactly_the_expected_ids() {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../testdata/replay");
        let man: Value = serde_json::from_str(&std::fs::read_to_string(root.join("MANIFEST.json")).unwrap()).unwrap();
        let name = "windows_collector_v1.jsonl";
        let bytes = std::fs::read(root.join(name)).unwrap();
        // integrity (sha256 of the file against the manifest) is checked by scripts/production_readiness/replay_corpus.py verify,
        // which CI runs before this test; here the expected ids come from the manifest.
        let exp = &man["expected"][name];
        let dir = tempfile::tempdir().unwrap();
        let ob = Outbox::open(dir.path(), "win-test").unwrap();
        ob.set_sensor("etw");
        let mut data = b"hello-key-line\n".to_vec();
        data.extend_from_slice(&bytes);
        let st = handle_conn(&data[..], &ob).await;
        assert_eq!(st.accepted as u64, exp["stored"].as_u64().unwrap());
        let got: Vec<String> = ob.peek_batch(1_000_000).iter().map(|r| r.event_id.clone()).collect();
        let keyed: Vec<String> = got.iter().filter(|i| !i.starts_with("etw.win-test.")).cloned().collect();
        let want: Vec<String> = exp["keyed_ids"].as_array().unwrap().iter().map(|v| v.as_str().unwrap().to_string()).collect();
        assert_eq!(keyed, want, "ids and their order must match the manifest");
        assert_eq!(got.len() - keyed.len(), exp["unkeyed"].as_u64().unwrap() as usize);
        let distinct: std::collections::HashSet<&String> = keyed.iter().collect();
        assert_eq!(distinct.len() as u64, exp["distinct_keyed_ids"].as_u64().unwrap());
    }

    #[tokio::test]
    async fn a_replayed_line_keeps_its_event_id_a_new_line_gets_a_new_one() {
        let dir = tempfile::tempdir().unwrap();
        let ob = Outbox::open(dir.path(), "win-test").unwrap();
        ob.set_sensor("etw");
        // line 1 sent, connection broke, the collector replays it, then sends line 2; one line has no src (old collector)
        let a = r#"{"ts":1790000000000000000,"src":"900.1","type":"process_exec","pid":4,"comm":"a.exe"}"#;
        let b = r#"{"ts":1790000000000000001,"src":"900.2","type":"process_exec","pid":5,"comm":"b.exe"}"#;
        let old = r#"{"ts":1790000000000000002,"type":"process_exec","pid":6,"comm":"c.exe"}"#;
        let data = format!("{a}\n{a}\n{b}\n{old}\n");
        let st = handle_conn(data.as_bytes(), &ob).await;
        assert_eq!(st.accepted, 4);
        let ids: Vec<String> = ob.peek_batch(10).iter().map(|r| r.event_id.clone()).collect();
        assert_eq!(ids[0], "etw.900.1");
        assert_eq!(ids[1], "etw.900.1", "the replay carries the first copy's id");
        assert_eq!(ids[2], "etw.900.2");
        assert!(ids[3].starts_with("etw.win-test."), "no src: the deterministic outbox id, got {}", ids[3]);
    }

    #[tokio::test]
    async fn a_collapse_summary_gets_its_own_event_id_not_the_first_copys() {
        // Five writes of one file by one process, each named by the collector. The first goes out at once; the other four are counted and
        // leave as ONE summary. The summary was a copy of the first line and kept its src, so it got the first line's event id and the
        // archive writer dropped it as a duplicate: the stored sum(coalesced) lost the whole count.
        let dir = tempfile::tempdir().unwrap();
        let ob = Outbox::open(dir.path(), "win-test").unwrap();
        ob.set_sensor("etw");
        let mut data = String::new();
        for n in 1..=5 {
            data.push_str(&format!("{{\"ts\":1790000000000000000,\"src\":\"900.{n}\",\"type\":\"file_write\",\"pid\":7,\"path\":\"C:\\\\vm\\\\disk.vmdk\"}}\n"));
        }
        let st = handle_conn(data.as_bytes(), &ob).await;
        assert_eq!(st.collapsed, 4);
        let recs = ob.peek_batch(10);
        assert_eq!(recs.len(), 2, "first write + one summary");
        assert_eq!(recs[0].event_id, "etw.900.1");
        assert_eq!(recs[1].event["coalesced"], 4);
        assert_ne!(recs[1].event_id, recs[0].event_id, "the summary must not share the first write's event id");
        assert_eq!(recs[1].event_id, "etw.900.1.c", "a summary of a replayed window gets the same id again");
    }

    #[tokio::test]
    async fn connection_discards_key_line_and_counts() {
        let dir = tempfile::tempdir().unwrap();
        let ob = Outbox::open(dir.path(), "win-test").unwrap();
        let data = b"some-api-key\n{\"ts\":1790000000000000000,\"type\":\"net_connect\",\"pid\":9,\"daddr\":\"10.0.0.1\",\"dport\":443}\n{\"type\":\"heartbeat\",\"ts\":2}\nbroken\n\n{\"ts\":1790000000000000001,\"type\":\"file_write\",\"priority\":\"critical\"}\n";
        let st = handle_conn(&data[..], &ob).await;
        // the longest push is a timing, not part of what is being checked
        assert_eq!(Stats { max_push_ms: 0, ..st }, Stats { accepted: 2, heartbeats: 1, invalid: 1, ..Default::default() });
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

    #[test]
    fn the_key_comes_from_the_value_or_a_file_and_a_bad_file_is_an_error() {
        let no_file = |_: &str| -> std::io::Result<String> { Err(std::io::Error::new(std::io::ErrorKind::NotFound, "nope")) };
        assert_eq!(resolve_key(None, None, false, no_file).unwrap(), None);
        assert_eq!(resolve_key(Some("  abc  ".into()), None, false, no_file).unwrap(), Some("abc".into()));
        assert_eq!(resolve_key(Some("".into()), None, false, no_file).unwrap(), None);
        let file = |p: &str| -> std::io::Result<String> { assert_eq!(p, "C:/k"); Ok("filekey-0123456789abcdef\r\n".into()) };
        assert_eq!(resolve_key(None, Some("C:/k".into()), false, file).unwrap(), Some("filekey-0123456789abcdef".into()));
        assert_eq!(resolve_key(Some("envkey".into()), Some("C:/k".into()), false, file).unwrap(), Some("envkey".into())); // the value wins
        // a configured but unreadable or empty file must never turn into "no key"
        assert!(resolve_key(None, Some("C:/k".into()), false, no_file).is_err());
        let empty = |_: &str| -> std::io::Result<String> { Ok(" \r\n".into()) };
        assert!(resolve_key(None, Some("C:/k".into()), false, empty).is_err());
    }

    #[test]
    fn requiring_a_key_refuses_to_start_without_a_strong_one() {
        let no_file = |_: &str| -> std::io::Result<String> { Err(std::io::Error::new(std::io::ErrorKind::NotFound, "nope")) };
        assert!(resolve_key(None, None, true, no_file).is_err());
        assert!(resolve_key(Some("short".into()), None, true, no_file).is_err());
        assert_eq!(resolve_key(Some("0123456789abcdef".into()), None, true, no_file).unwrap(), Some("0123456789abcdef".into()));
        let file = |_: &str| -> std::io::Result<String> { Ok("0123456789abcdef0123456789abcdef".into()) };
        assert!(resolve_key(None, Some("p".into()), true, file).unwrap().is_some());
    }

    // ---- WIN-07: acknowledgements -------------------------------------------------------------------------------------------

    use std::sync::Arc;
    use tokio::io::{duplex, BufReader as TBufReader};

    fn evl(pid: u64) -> String {
        format!("{{\"ts\":1790000000000000000,\"type\":\"process_exit\",\"pid\":{pid}}}\n")
    }
    fn wr(pid: u64, path: &str) -> String {
        format!("{{\"ts\":1790000000000000000,\"type\":\"file_write\",\"pid\":{pid},\"path\":\"{path}\"}}\n")
    }
    fn stored_pids(ob: &Outbox) -> Vec<u64> {
        let mut v: Vec<u64> = ob.peek_batch(1_000_000).iter().filter_map(|r| r.event.get("pid").and_then(Value::as_u64)).collect();
        v.sort_unstable();
        v
    }
    /// Reads `#ACK n` lines (skipping `#READY`) until one reaches `at_least`; None on timeout or close.
    async fn wait_ack<R: AsyncRead + Unpin>(rd: &mut TBufReader<R>, at_least: u64, secs: u64) -> Option<u64> {
        let end = tokio::time::Instant::now() + Duration::from_secs(secs);
        loop {
            let mut l = String::new();
            let left = end.checked_duration_since(tokio::time::Instant::now())?;
            match tokio::time::timeout(left, rd.read_line(&mut l)).await {
                Ok(Ok(n)) if n > 0 => {
                    if let Some(n) = l.trim().strip_prefix("#ACK ").and_then(|x| x.parse::<u64>().ok()) {
                        if n >= at_least {
                            return Some(n);
                        }
                    }
                }
                _ => return None,
            }
        }
    }

    #[test]
    fn the_tracker_acknowledges_what_is_handled_and_never_goes_backwards() {
        let mut t = AckTracker::default();
        assert_eq!(t.limit(None), 0);
        for _ in 0..5 {
            t.line();
        }
        assert_eq!(t.limit(None), 5);
        assert_eq!(t.advance(5), Some(5));
        assert_eq!(t.advance(5), None);
        t.line();
        assert_eq!(t.limit(None), 6);
    }

    #[test]
    fn the_tracker_waits_for_the_oldest_held_line() {
        let mut t = AckTracker::default();
        for _ in 0..10 {
            t.line();
        }
        assert_eq!(t.limit(Some(4)), 3); // lines 1..3 are stored, line 4 is only a count so far
        assert_eq!(t.advance(3), Some(3));
        assert_eq!(t.limit(Some(2)), 3); // never lower than what was already said
        assert_eq!(t.limit(Some(99)), 10); // a held position beyond the handled lines cannot hold anything back
    }

    #[test]
    fn after_a_refused_write_nothing_more_is_acknowledged() {
        let mut t = AckTracker::default();
        for _ in 0..3 {
            t.line();
        }
        t.advance(t.limit(None));
        t.line();
        t.freeze();
        t.line();
        assert_eq!(t.limit(None), 3);
        assert_eq!(t.limit(Some(2)), 3);
    }

    #[test]
    fn the_collapser_reports_the_oldest_swallowed_position() {
        let mut c = Collapser::new(Duration::from_secs(60));
        let now = Instant::now();
        let ev = |p: u64| normalize(wr(p, "C:/a.txt").trim()).unwrap();
        assert_eq!(c.min_held(), None);
        assert_eq!(c.offer_at(ev(1), now, 1).len(), 1); // first write: stored at once
        assert_eq!(c.min_held(), None); // nothing held yet
        assert!(c.offer_at(ev(1), now, 2).is_empty()); // repeat: only a count
        assert!(c.offer_at(ev(1), now, 3).is_empty());
        assert_eq!(c.min_held(), Some(2));
        let other = normalize(wr(2, "C:/b.txt").trim()).unwrap();
        c.offer_at(other.clone(), now, 4);
        c.offer_at(other, now, 5);
        assert_eq!(c.min_held(), Some(2)); // the older of the two slots
        let out = c.finish();
        assert_eq!(out.len(), 2);
    }

    #[tokio::test]
    async fn hello_is_answered_and_every_event_is_acknowledged_after_it_is_stored() {
        let dir = tempfile::tempdir().unwrap();
        let ob = Arc::new(Outbox::open(dir.path(), "win-test").unwrap());
        let (client, server) = duplex(1 << 20);
        let (sr, sw) = tokio::io::split(server);
        let ob2 = ob.clone();
        let task = tokio::spawn(async move { serve(sr, Some(sw), &ob2, None, None).await });
        let (cr, mut cw) = tokio::io::split(client);
        let mut cr = TBufReader::new(cr);
        cw.write_all(b"the-key-line\n#HELLO v1\n").await.unwrap();
        let mut l = String::new();
        cr.read_line(&mut l).await.unwrap();
        assert_eq!(l, READY_LINE);
        for pid in 1..=300u64 {
            cw.write_all(evl(pid).as_bytes()).await.unwrap();
        }
        cw.write_all(b"{\"type\":\"heartbeat\",\"ts\":1}\nnot json\n").await.unwrap(); // a heartbeat is not counted, garbage is
        let n = wait_ack(&mut cr, 301, 5).await.expect("ack");
        assert_eq!(n, 301);
        assert_eq!(stored_pids(&ob).len(), 300, "an acknowledged line must already be in the outbox");
        cw.shutdown().await.unwrap();
        drop(cr);
        let st = task.await.unwrap();
        assert!(st.ack_mode && st.accepted == 300 && st.invalid == 1 && st.heartbeats == 1 && st.acked == 301, "{st:?}");
    }

    #[tokio::test]
    async fn a_collector_that_never_says_hello_gets_nothing_back() {
        let dir = tempfile::tempdir().unwrap();
        let ob = Arc::new(Outbox::open(dir.path(), "win-test").unwrap());
        let (client, server) = duplex(1 << 16);
        let (sr, sw) = tokio::io::split(server);
        let ob2 = ob.clone();
        let task = tokio::spawn(async move { serve(sr, Some(sw), &ob2, None, None).await });
        let (mut cr, mut cw) = tokio::io::split(client);
        cw.write_all(b"key\n").await.unwrap();
        for pid in 1..=20u64 {
            cw.write_all(evl(pid).as_bytes()).await.unwrap();
        }
        cw.shutdown().await.unwrap();
        let st = task.await.unwrap();
        let mut rest = Vec::new();
        cr.read_to_end(&mut rest).await.unwrap();
        assert!(rest.is_empty(), "old collectors never read the socket, so nothing may be written to it: {rest:?}");
        assert!(!st.ack_mode && st.accepted == 20 && st.acked == 0);
    }

    #[tokio::test]
    async fn hello_works_with_an_empty_key_line_and_with_a_configured_key() {
        // empty key line (the collector's default config): the blank line is skipped, then #HELLO, then events
        let dir = tempfile::tempdir().unwrap();
        let ob = Arc::new(Outbox::open(dir.path(), "win-test").unwrap());
        let (client, server) = duplex(1 << 16);
        let (sr, sw) = tokio::io::split(server);
        let ob2 = ob.clone();
        let task = tokio::spawn(async move { serve(sr, Some(sw), &ob2, None, None).await });
        let (cr, mut cw) = tokio::io::split(client);
        let mut cr = TBufReader::new(cr);
        cw.write_all(format!("\n#HELLO v1\n{}", evl(7)).as_bytes()).await.unwrap();
        assert_eq!(wait_ack(&mut cr, 1, 5).await, Some(1));
        cw.shutdown().await.unwrap();
        let st = task.await.unwrap();
        assert!(st.ack_mode && st.accepted == 1, "{st:?}");

        // key configured: the key line comes first and counts as the key, not as a control line
        let dir2 = tempfile::tempdir().unwrap();
        let ob = Arc::new(Outbox::open(dir2.path(), "win-test").unwrap());
        let (client, server) = duplex(1 << 16);
        let (sr, sw) = tokio::io::split(server);
        let ob2 = ob.clone();
        let task = tokio::spawn(async move { serve(sr, Some(sw), &ob2, Some("s3cret"), None).await });
        let (cr, mut cw) = tokio::io::split(client);
        let mut cr = TBufReader::new(cr);
        cw.write_all(format!("s3cret\n#HELLO v1\n{}", evl(8)).as_bytes()).await.unwrap();
        assert_eq!(wait_ack(&mut cr, 1, 5).await, Some(1));
        cw.shutdown().await.unwrap();
        assert!(task.await.unwrap().ack_mode);

        // key configured and #HELLO sent in place of the key: refused, nothing stored, no READY
        let dir3 = tempfile::tempdir().unwrap();
        let ob = Outbox::open(dir3.path(), "win-test").unwrap();
        let data = format!("#HELLO v1\n{}", evl(9));
        let st = serve(data.as_bytes(), None::<tokio::io::Sink>, &ob, Some("s3cret"), None).await;
        assert!(st.unauthenticated && ob.len() == 0);
    }

    #[tokio::test]
    async fn a_repeated_write_holds_the_acknowledgement_until_its_count_is_stored() {
        let dir = tempfile::tempdir().unwrap();
        let ob = Arc::new(Outbox::open(dir.path(), "win-test").unwrap());
        let (client, server) = duplex(1 << 16);
        let (sr, sw) = tokio::io::split(server);
        let ob2 = ob.clone();
        let c = Collapser::new(Duration::from_millis(100));
        let task = tokio::spawn(async move { serve(sr, Some(sw), &ob2, None, Some(c)).await });
        let (cr, mut cw) = tokio::io::split(client);
        let mut cr = TBufReader::new(cr);
        cw.write_all(b"key\n#HELLO v1\n").await.unwrap();
        // lines: 1 = first write (stored), 2 and 3 = repeats (only counted), 4 = unrelated event
        for l in [wr(5, "C:/x.bin"), wr(5, "C:/x.bin"), wr(5, "C:/x.bin"), evl(6)] {
            cw.write_all(l.as_bytes()).await.unwrap();
        }
        // The acknowledgement may reach line 1 at once, but not line 2 or beyond, while the repeats are only a count.
        let first = wait_ack(&mut cr, 1, 5).await.expect("ack");
        assert_eq!(first, 1, "acknowledged past a line that was not stored yet");
        assert_eq!(stored_pids(&ob).len(), 2); // line 1 and line 4
        // After the window the sweep stores the summary and the acknowledgement catches up.
        assert_eq!(wait_ack(&mut cr, 4, 5).await, Some(4));
        let all = ob.peek_batch(100);
        let total: u64 = all.iter().filter(|r| r.event.get("pid").and_then(Value::as_u64) == Some(5)).map(|r| r.event.get("coalesced").and_then(Value::as_u64).unwrap_or(1)).sum();
        assert_eq!(total, 3, "the summary stands for the two repeats");
        cw.shutdown().await.unwrap();
        task.await.unwrap();
    }

    /// The property that matters: whatever the sidecar acknowledged is in the outbox even if the sidecar is killed at once, and a
    /// collector that replays what it never saw acknowledged loses nothing. Run many times with different kill moments over real TCP.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn kill_and_replay_loses_nothing_and_never_acknowledges_ahead_of_storage() {
        use std::collections::HashSet;
        use tokio::net::{TcpListener, TcpStream};
        const N: u64 = 1500;
        for round in 0..24u64 {
            let dir = tempfile::tempdir().unwrap();
            let ob = Arc::new(Outbox::open(dir.path(), "win-test").unwrap());
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let handles: Arc<std::sync::Mutex<Vec<tokio::task::JoinHandle<Stats>>>> = Arc::default();
            let (obs, hs) = (ob.clone(), handles.clone());
            let acceptor = tokio::spawn(async move {
                loop {
                    let Ok((sock, _)) = listener.accept().await else { break };
                    let ob = obs.clone();
                    hs.lock().unwrap().push(tokio::spawn(async move { handle_conn_duplex(sock, &ob).await }));
                }
            });

            // connection 1: send everything, then the sidecar is killed after a different moment each round
            let mut c = TcpStream::connect(addr).await.unwrap();
            c.write_all(b"\n#HELLO v1\n").await.unwrap();
            let mut rd = TBufReader::new(c);
            let mut l = String::new();
            rd.read_line(&mut l).await.unwrap();
            assert_eq!(l, READY_LINE);
            let mut payload = String::new();
            for pid in 1..=N {
                payload.push_str(&evl(pid));
            }
            rd.get_mut().write_all(payload.as_bytes()).await.unwrap();
            tokio::time::sleep(Duration::from_micros(round * 150)).await;
            for h in handles.lock().unwrap().iter() {
                h.abort(); // the process dies: whatever is in socket buffers is gone
            }
            // what the collector learned before the connection ended
            let mut acked = 0u64;
            loop {
                let mut l = String::new();
                match tokio::time::timeout(Duration::from_millis(300), rd.read_line(&mut l)).await {
                    Ok(Ok(n)) if n > 0 => {
                        if let Some(n) = l.trim().strip_prefix("#ACK ").and_then(|x| x.parse::<u64>().ok()) {
                            acked = acked.max(n);
                        }
                    }
                    _ => break,
                }
            }
            let after_kill: HashSet<u64> = stored_pids(&ob).into_iter().collect();
            for pid in 1..=acked {
                assert!(after_kill.contains(&pid), "round {round}: line {pid} was acknowledged ({acked}) but is not in the outbox");
            }

            // connection 2: the collector replays everything after the last acknowledgement
            let mut c = TcpStream::connect(addr).await.unwrap();
            c.write_all(b"\n#HELLO v1\n").await.unwrap();
            let mut rd = TBufReader::new(c);
            let mut l = String::new();
            rd.read_line(&mut l).await.unwrap();
            assert_eq!(l, READY_LINE);
            let mut payload = String::new();
            for pid in (acked + 1)..=N {
                payload.push_str(&evl(pid));
            }
            rd.get_mut().write_all(payload.as_bytes()).await.unwrap();
            let want = N - acked;
            if want > 0 {
                assert_eq!(wait_ack(&mut rd, want, 10).await, Some(want), "round {round}");
            }
            let got = stored_pids(&ob);
            let distinct: HashSet<u64> = got.iter().copied().collect();
            assert_eq!(distinct.len() as u64, N, "round {round}: lost events (acked {acked})");
            assert!(got.len() as u64 - N <= N - acked, "round {round}: more duplicates than the replayed window");
            acceptor.abort();
        }
    }
}
