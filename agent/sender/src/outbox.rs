//! Sequence-indexed durable outbox (append-only log + ack markers).
//!
//! Every event gets (boot_id, monotonic_sequence, event_id) when it is pushed.
//! Records are removed ONLY by `ack_through(boot_id, seq)` after the gateway
//! returned a durable acknowledgement covering that sequence. Acks are appended as
//! small marker lines; the file is compacted only when most of it is dead, so the
//! cost per ack is O(1) amortised. Ack markers also persist the highest sequence
//! used per boot, so a restart within the same boot never reuses sequence numbers
//! (which the gateway would treat as replays).
use serde_json::{json, Value};
use std::collections::{HashMap, VecDeque};
use std::fs::{File, OpenOptions};
use std::io::{BufRead, BufReader, BufWriter, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use tokio::sync::Notify;

/// A lock wait, an fsync or a compaction that takes this long is written to stderr (at most one line a second, with the number of
/// lines held back). It is how a stalled intake shows up in the log: the sidecar's reader waits on this lock for every event.
const SLOW: std::time::Duration = std::time::Duration::from_millis(250);
static LAST_SLOW_MS: AtomicU64 = AtomicU64::new(0);
static HELD_BACK: AtomicU64 = AtomicU64::new(0);

fn slow_note(what: &str, took: std::time::Duration) {
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_millis() as u64).unwrap_or(0);
    let last = LAST_SLOW_MS.load(Ordering::Relaxed);
    if now.saturating_sub(last) < 1000 || LAST_SLOW_MS.compare_exchange(last, now, Ordering::Relaxed, Ordering::Relaxed).is_err() {
        HELD_BACK.fetch_add(1, Ordering::Relaxed);
        return;
    }
    let held = HELD_BACK.swap(0, Ordering::Relaxed);
    eprintln!("ghostit-sender: outbox slow: {what} took {} ms ({held} similar line(s) held back)", took.as_millis());
}

#[derive(Clone, Debug)]
pub struct Record {
    pub boot_id: String,
    pub seq: u64,
    pub event_id: String,
    pub time_ns: u64,
    pub event: Value,
}

/// What is kept in memory for a queued event: the serialized event text, NOT the parsed JSON tree
/// (a parsed tree costs about ten times as much heap). It is parsed again only when a batch is sent.
struct Stored {
    boot_id: Arc<str>,
    seq: u64,
    event_id: String,
    time_ns: u64,
    event_json: String,
}

struct Inner {
    recs: VecDeque<Stored>,   // in-memory window: the OLDEST queued records
    sizes: VecDeque<usize>,   // parallel to recs
    mem_bytes: usize,         // bytes held by the window
    mem_max: usize,           // window budget (GHOST_OUTBOX_MEM_MB)
    spilled: usize,           // queued records that exist only in the log, newer than the window
    cursor: u64,              // log offset just after the last record that is in the window
    file_len: u64,
    next_seq: u64,
    file: File,
    acked_hw: HashMap<String, u64>, // highest acked sequence per boot
    dead_lines: usize,              // acked records + marker lines still in the file
    compact_min: usize,
    max_live: usize,
    max_bytes: usize,               // cap on the whole queue (window + spilled), GHOST_OUTBOX_MAX_MB
    live_bytes: usize,              // whole queue
    sensor: String,                 // namespace of the event id, see `event_id_for`
}

pub struct Outbox {
    dir: PathBuf,
    path: PathBuf,
    boot_id: String,
    boot: Arc<str>,
    inner: Mutex<Inner>,
    dropped: AtomicU64,
    rejected: AtomicU64,
    pub notify: Notify,
}

fn now_ns() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0)
}

/// Sensor namespace used when the program does not name one.
pub const DEFAULT_SENSOR: &str = "agent";
const EVENT_ID_MAX: usize = 64; // the gateway refuses longer ids

/// Stable identity of one event: `<sensor>.<boot_id>.<sequence>`. The same (sensor, boot, sequence) always gives the same id, so a record
/// that is read back from the outbox, retried or re-sent keeps its id; two different events never share one, because the sequence is
/// strictly increasing inside a boot and a restart inside the same boot continues it. The id is NOT derived from the payload: two
/// identical events at different sequences are different events. If the text would exceed the gateway limit (a boot id longer than
/// the standard 36 characters) a random id is used instead and the determinism is lost for that event; this never happens with the
/// Linux boot id or the UUID the Windows sidecar generates.
pub fn event_id_for(sensor: &str, boot: &str, seq: u64) -> String {
    let id = format!("{sensor}.{boot}.{seq}");
    if id.len() <= EVENT_ID_MAX { id } else { uuid::Uuid::new_v4().to_string() }
}

/// True for an id the gateway accepts and a consumer can store: 1 to 64 bytes of ASCII letters, digits, `.`, `_`, `-`.
pub fn valid_event_key(k: &str) -> bool {
    !k.is_empty() && k.len() <= EVENT_ID_MAX && k.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

/// Identifies one boot of this machine; changes on every reboot.
pub fn linux_boot_id() -> String {
    std::fs::read_to_string("/proc/sys/kernel/random/boot_id")
        .map(|s| s.trim().to_string())
        .ok()
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| uuid::Uuid::new_v4().to_string())
}

fn stored_size(r: &Stored) -> usize { r.event_json.len() + r.boot_id.len() + 96 }

fn live(acked: &HashMap<String, u64>, r: &Stored) -> bool {
    acked.get(&*r.boot_id).map_or(true, |hw| r.seq > *hw)
}

/// Total queue size cap in MB (GHOST_OUTBOX_MAX_MB, default 512): standard events beyond it are dropped and
/// counted, critical events never. Most of the queue lives in the log on disk, not in memory.
fn max_bytes_from_env() -> usize {
    std::env::var("GHOST_OUTBOX_MAX_MB").ok().and_then(|v| v.parse::<usize>().ok()).filter(|v| *v > 0).unwrap_or(512) * 1024 * 1024
}

/// In-memory window in MB (GHOST_OUTBOX_MEM_MB, default 8): only the oldest queued events are held in memory.
fn mem_max_from_env() -> usize {
    std::env::var("GHOST_OUTBOX_MEM_MB").ok().and_then(|v| v.parse::<usize>().ok()).filter(|v| *v > 0).unwrap_or(8) * 1024 * 1024
}

fn jstr(s: &str) -> String {
    serde_json::to_string(s).unwrap_or_else(|_| "\"\"".to_string())
}

/// Same line layout as before (keys b, s, id, t, e); readers parse it as JSON, so key order does not matter.
fn to_line(r: &Stored) -> String {
    format!(
        "{{\"b\":{},\"s\":{},\"id\":{},\"t\":{},\"e\":{}}}",
        jstr(&r.boot_id), r.seq, jstr(&r.event_id), r.time_ns, r.event_json
    )
}

enum Line {
    Rec(Stored),
    Ack(String, u64),
}

fn from_line(l: &str) -> Option<Line> {
    let v: Value = serde_json::from_str(l).ok()?;
    if let Some(a) = v.get("ack") {
        return Some(Line::Ack(a.get(0)?.as_str()?.to_string(), a.get(1)?.as_u64()?));
    }
    Some(Line::Rec(Stored {
        boot_id: Arc::from(v.get("b")?.as_str()?),
        seq: v.get("s")?.as_u64()?,
        event_id: v.get("id")?.as_str()?.to_string(),
        time_ns: v.get("t")?.as_u64()?,
        event_json: v.get("e")?.to_string(),
    }))
}

impl Outbox {
    pub fn open(dir: &Path, boot_id: &str) -> std::io::Result<Outbox> {
        Self::open_with_floor(dir, boot_id, 1)
    }

    /// `floor`: the first sequence number is never below this. The agent passes the
    /// current time in microseconds, so sequences stay strictly increasing even if the
    /// state directory was lost without a reboot (the gateway would otherwise treat
    /// reused numbers as replays and silently skip those events).
    pub fn open_with_floor(dir: &Path, boot_id: &str, floor: u64) -> std::io::Result<Outbox> {
        Self::open_inner(dir, boot_id, floor, mem_max_from_env())
    }

    /// Like `open`, with an explicit in-memory window in bytes.
    pub fn open_with_mem(dir: &Path, boot_id: &str, mem_max: usize) -> std::io::Result<Outbox> {
        Self::open_inner(dir, boot_id, 1, mem_max)
    }

    fn open_inner(dir: &Path, boot_id: &str, floor: u64, mem_max: usize) -> std::io::Result<Outbox> {
        std::fs::create_dir_all(dir)?;
        let path = dir.join("outbox.log");
        let _ = std::fs::remove_file(path.with_extension("tmp")); // left behind by a compaction that failed (for example on a full disk)
        let mut acked_hw: HashMap<String, u64> = HashMap::new();
        let mut lines = 0usize;
        let mut file_len = 0u64;
        let mut recs: VecDeque<Stored> = VecDeque::new();
        let mut sizes: VecDeque<usize> = VecDeque::new();
        let (mut mem_bytes, mut spilled, mut live_bytes, mut cursor, mut live_max) = (0usize, 0usize, 0usize, 0u64, 0u64);
        if path.exists() {
            // pass 1: ack markers and line count (a torn last line is skipped)
            let mut rd = BufReader::new(File::open(&path)?);
            let mut buf = String::new();
            loop {
                buf.clear();
                let n = rd.read_line(&mut buf)?;
                if n == 0 { break; }
                file_len += n as u64;
                let l = buf.trim_end();
                if l.starts_with("{\"ack\"") {
                    if let Some(Line::Ack(b, s)) = from_line(l) {
                        let e = acked_hw.entry(b).or_insert(0);
                        *e = (*e).max(s);
                        lines += 1;
                    }
                } else if l.ends_with('}') {
                    lines += 1;
                }
            }
            // pass 2: the oldest live records fill the window, the rest are only counted
            let mut rd = BufReader::new(File::open(&path)?);
            let mut pos = 0u64;
            loop {
                buf.clear();
                let n = rd.read_line(&mut buf)?;
                if n == 0 { break; }
                pos += n as u64;
                if let Some(Line::Rec(r)) = from_line(buf.trim_end()) {
                    if live(&acked_hw, &r) {
                        let sz = stored_size(&r);
                        live_bytes += sz;
                        if &*r.boot_id == boot_id { live_max = live_max.max(r.seq); }
                        if spilled == 0 && mem_bytes < mem_max {
                            mem_bytes += sz;
                            sizes.push_back(sz);
                            recs.push_back(r);
                            cursor = pos;
                        } else {
                            spilled += 1;
                        }
                    }
                }
            }
        }
        let dead_lines = lines.saturating_sub(recs.len() + spilled);
        let next_seq = (live_max.max(acked_hw.get(boot_id).copied().unwrap_or(0)) + 1).max(floor);
        let file = OpenOptions::new().create(true).append(true).open(&path)?;
        Ok(Outbox {
            dir: dir.to_path_buf(),
            path,
            boot_id: boot_id.to_string(),
            boot: Arc::from(boot_id),
            inner: Mutex::new(Inner {
                recs, sizes, mem_bytes, mem_max, spilled, cursor, file_len, next_seq, file, acked_hw, dead_lines,
                compact_min: 20_000, max_live: 5_000_000,
                max_bytes: max_bytes_from_env(), live_bytes,
                sensor: DEFAULT_SENSOR.to_string(),
            }),
            dropped: AtomicU64::new(0),
            rejected: AtomicU64::new(0),
            notify: Notify::new(),
        })
    }

    pub fn boot_id(&self) -> &str { &self.boot_id }
    /// Names the sensor namespace of the event ids (for example `ebpf`, `etw`). Call once at start, before the first push; at most 8 bytes.
    pub fn set_sensor(&self, sensor: &str) {
        assert!(!sensor.is_empty() && sensor.len() <= 8 && !sensor.contains('.'), "bad sensor name");
        self.inner.lock().unwrap().sensor = sensor.to_string();
    }
    /// Records queued in total (memory window + spilled to the log).
    /// Locks the queue and notes a long wait (`what` says who waited).
    fn lock_timed(&self, what: &str) -> std::sync::MutexGuard<'_, Inner> {
        let t = std::time::Instant::now();
        let g = self.inner.lock().unwrap();
        let w = t.elapsed();
        if w >= SLOW {
            slow_note(&format!("waiting for the outbox lock in {what}"), w);
        }
        g
    }

    pub fn len(&self) -> usize { let g = self.inner.lock().unwrap(); g.recs.len() + g.spilled }
    pub fn is_empty(&self) -> bool { self.len() == 0 }
    /// Standard events dropped because the outbox hit its size cap.
    pub fn dropped(&self) -> u64 { self.dropped.load(Ordering::Relaxed) }
    /// Events the gateway permanently refused (moved to rejected.log).
    pub fn rejected(&self) -> u64 { self.rejected.load(Ordering::Relaxed) }
    pub fn set_compact_threshold(&self, n: usize) { self.inner.lock().unwrap().compact_min = n; }
    pub fn set_max_live(&self, n: usize) { self.inner.lock().unwrap().max_live = n; }
    pub fn set_max_bytes(&self, n: usize) { self.inner.lock().unwrap().max_bytes = n; }
    pub fn set_mem_bytes(&self, n: usize) { self.inner.lock().unwrap().mem_max = n; }
    /// Size of the whole queue (window + spilled).
    pub fn live_bytes(&self) -> usize { self.inner.lock().unwrap().live_bytes }
    /// Bytes held in memory by the window.
    pub fn mem_bytes(&self) -> usize { self.inner.lock().unwrap().mem_bytes }

    /// Durably stores the event (fsync before returning), returns its sequence number.
    pub fn push(&self, event: Value) -> std::io::Result<u64> {
        self.push_with(event, true)
    }

    /// `durable=true` (critical): fsync before returning and never dropped.
    /// `durable=false` (standard): group commit - in the OS page cache until the next
    /// `sync()` - and dropped (counted, returns Ok(0)) when the whole queue is at its cap.
    pub fn push_with(&self, event: Value, durable: bool) -> std::io::Result<u64> {
        self.push_keyed(event, durable, None)
    }

    /// Like `push_with`, with an identity chosen by the SOURCE of the event. A source that can send the same event again (the Windows
    /// collector replays its unconfirmed window after a broken connection) names each event once, when it is created, and puts that
    /// name on every copy: all copies then carry the same `event_id`, so a consumer can tell a replay from a new event. The
    /// sequence number stays new for every push (the gateway's ordering and acknowledgement depend on it).
    /// A key that is empty, longer than 64 bytes or has characters outside `[A-Za-z0-9._-]` is refused: the event gets the normal id.
    pub fn push_keyed(&self, event: Value, durable: bool, key: Option<String>) -> std::io::Result<u64> {
        let key = key.filter(|k| valid_event_key(k));
        let mut g = self.lock_timed("push");
        if !durable && (g.recs.len() + g.spilled >= g.max_live || g.live_bytes >= g.max_bytes) {
            self.dropped.fetch_add(1, Ordering::Relaxed);
            return Ok(0);
        }
        let rec = Stored {
            boot_id: self.boot.clone(),
            seq: g.next_seq,
            event_id: key.unwrap_or_else(|| event_id_for(&g.sensor, &self.boot, g.next_seq)),
            time_ns: now_ns(),
            event_json: event.to_string(),
        };
        drop(event);
        let mut line = to_line(&rec);
        line.push('\n');
        // A write or sync that fails (disk full, I/O error) must leave NO trace: a half-written line would be glued to the next record,
        // and a record that was written but not synced would come back after a restart with a sequence number already reused.
        // So on any failure the log is cut back to its length before this push, and the sequence number is not used.
        let before = g.file_len;
        let written = g.file.write_all(line.as_bytes()).and_then(|_| if durable { g.file.sync_data() } else { Ok(()) });
        if let Err(e) = written {
            let _ = g.file.set_len(before);
            return Err(e);
        }
        g.file_len += line.len() as u64;
        g.next_seq += 1;
        let seq = rec.seq;
        let sz = stored_size(&rec);
        g.live_bytes += sz;
        if g.spilled == 0 && g.mem_bytes < g.mem_max {
            g.mem_bytes += sz;
            g.sizes.push_back(sz);
            g.recs.push_back(rec);
            g.cursor = g.file_len;
        } else {
            g.spilled += 1; // only in the log; read back in order when the window drains
        }
        drop(g);
        self.notify.notify_one();
        Ok(seq)
    }

    /// Flushes buffered (non-durable) pushes to disk. Call every few tens of ms.
    pub fn sync(&self) -> std::io::Result<()> {
        let g = self.lock_timed("sync");
        let t = std::time::Instant::now();
        let r = g.file.sync_data();
        let took = t.elapsed();
        if took >= SLOW {
            slow_note("fsync of the outbox file (the lock is held meanwhile)", took);
        }
        r
    }

    /// Moves spilled records from the log into the window while there is room. Order is preserved.
    fn refill(&self, g: &mut Inner) -> std::io::Result<()> {
        if g.spilled == 0 || g.mem_bytes >= g.mem_max {
            return Ok(());
        }
        let mut rd = BufReader::new(File::open(&self.path)?);
        rd.seek(SeekFrom::Start(g.cursor))?;
        let mut buf = String::new();
        let mut pos = g.cursor;
        while g.spilled > 0 && g.mem_bytes < g.mem_max {
            buf.clear();
            let n = rd.read_line(&mut buf)?;
            if n == 0 {
                g.spilled = 0; // the log has nothing more: heal a wrong count instead of retrying forever
                break;
            }
            pos += n as u64;
            if let Some(Line::Rec(r)) = from_line(buf.trim_end()) {
                g.spilled -= 1;
                let sz = stored_size(&r);
                if live(&g.acked_hw, &r) {
                    g.mem_bytes += sz;
                    g.sizes.push_back(sz);
                    g.recs.push_back(r);
                } else {
                    g.live_bytes = g.live_bytes.saturating_sub(sz); // acked while still on disk
                }
            }
            g.cursor = pos;
        }
        Ok(())
    }

    /// Oldest records that share one boot_id (a batch must not mix boots). Only these are parsed.
    pub fn peek_batch(&self, max: usize) -> Vec<Record> {
        let mut g = self.lock_timed("peek_batch");
        if g.recs.is_empty() {
            if let Err(e) = self.refill(&mut g) {
                eprintln!("ghostit-sender: outbox refill failed: {e}");
            }
        }
        let Some(first) = g.recs.front() else { return vec![] };
        g.recs
            .iter()
            .take_while(|r| r.boot_id == first.boot_id)
            .take(max)
            .map(|s| Record {
                boot_id: s.boot_id.to_string(),
                seq: s.seq,
                event_id: s.event_id.clone(),
                time_ns: s.time_ns,
                event: serde_json::from_str(&s.event_json).unwrap_or(Value::Null),
            })
            .collect()
    }

    /// Removes records of `boot_id` with seq <= through. Nothing else is touched.
    pub fn ack_through(&self, boot_id: &str, through: u64) -> std::io::Result<usize> {
        let mut g = self.lock_timed("ack_through");
        let t_all = std::time::Instant::now();
        let before = g.recs.len();
        {
            let inner = &mut *g;
            let old_r = std::mem::take(&mut inner.recs);
            let old_s = std::mem::take(&mut inner.sizes);
            for (r, sz) in old_r.into_iter().zip(old_s) {
                if &*r.boot_id == boot_id && r.seq <= through {
                    inner.live_bytes = inner.live_bytes.saturating_sub(sz);
                    inner.mem_bytes = inner.mem_bytes.saturating_sub(sz);
                } else {
                    inner.recs.push_back(r);
                    inner.sizes.push_back(sz);
                }
            }
        }
        let removed = before - g.recs.len();
        let hw = g.acked_hw.entry(boot_id.to_string()).or_insert(0);
        if through > *hw {
            *hw = through;
        }
        let mut marker = json!({"ack": [boot_id, through]}).to_string();
        marker.push('\n');
        g.file.write_all(marker.as_bytes())?;
        g.file_len += marker.len() as u64;
        g.dead_lines += removed + 1;
        if let Err(e) = self.refill(&mut g) {
            eprintln!("ghostit-sender: outbox refill failed: {e}");
        }
        let total = g.recs.len() + g.spilled;
        if g.dead_lines > g.compact_min && g.dead_lines > total {
            let t = std::time::Instant::now();
            self.compact(&mut g)?;
            let took = t.elapsed();
            if took >= SLOW {
                slow_note(&format!("compaction of the outbox log (queue {total} records)"), took);
            }
        }
        let took = t_all.elapsed();
        if took >= SLOW {
            slow_note("ack_through while holding the lock", took);
        }
        Ok(removed)
    }

    /// Rewrites the log with the ack high-water marks, the window and the still-live spilled tail.
    fn compact(&self, g: &mut Inner) -> std::io::Result<()> {
        let tmp = self.path.with_extension("tmp");
        let mut new_len = 0u64;
        let new_cursor;
        let mut kept = 0usize;
        {
            let mut f = BufWriter::new(File::create(&tmp)?);
            for (b, s) in &g.acked_hw {
                let mut l = json!({"ack": [b, s]}).to_string(); // keeps the sequence high-water mark
                l.push('\n');
                f.write_all(l.as_bytes())?;
                new_len += l.len() as u64;
            }
            for r in &g.recs {
                let mut l = to_line(r);
                l.push('\n');
                f.write_all(l.as_bytes())?;
                new_len += l.len() as u64;
            }
            new_cursor = new_len;
            if g.spilled > 0 {
                let mut rd = BufReader::new(File::open(&self.path)?);
                rd.seek(SeekFrom::Start(g.cursor))?;
                let mut buf = String::new();
                loop {
                    buf.clear();
                    let n = rd.read_line(&mut buf)?;
                    if n == 0 { break; }
                    if let Some(Line::Rec(r)) = from_line(buf.trim_end()) {
                        if live(&g.acked_hw, &r) {
                            let mut l = buf.trim_end().to_string();
                            l.push('\n');
                            f.write_all(l.as_bytes())?;
                            new_len += l.len() as u64;
                            kept += 1;
                        } else {
                            g.live_bytes = g.live_bytes.saturating_sub(stored_size(&r));
                        }
                    }
                }
            }
            f.flush()?;
            f.get_ref().sync_all()?;
        }
        std::fs::rename(&tmp, &self.path)?;
        if let Ok(d) = File::open(&self.dir) {
            let _ = d.sync_all(); // make the rename itself durable
        }
        g.file = OpenOptions::new().append(true).open(&self.path)?;
        g.file_len = new_len;
        g.cursor = new_cursor;
        g.spilled = kept;
        g.dead_lines = g.acked_hw.len();
        Ok(())
    }

    /// Records a permanently refused event in rejected.log (for inspection).
    pub fn dead_letter(&self, rec: &Record, reason: &str) -> std::io::Result<()> {
        let mut f = OpenOptions::new().create(true).append(true).open(self.dir.join("rejected.log"))?;
        writeln!(f, "{}", json!({"reason": reason, "boot": rec.boot_id, "seq": rec.seq, "event": rec.event}))?;
        self.rejected.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }
}

#[cfg(test)]
mod compact_memory_tests {
    use super::*;

    fn ev(i: u64) -> Value {
        json!({"type": "exec", "pid": i, "comm": "héllo ☃", "n": 1.5, "ok": true, "nested": {"a": [1, 2, 3]}, "cmdline": "x".repeat(100)})
    }

    #[test]
    fn records_round_trip_through_the_compact_store() {
        let d = tempfile::tempdir().unwrap();
        let ob = Outbox::open(d.path(), "b1").unwrap();
        for i in 0..50 {
            ob.push_with(ev(i), i % 2 == 0).unwrap();
        }
        ob.sync().unwrap();
        let b = ob.peek_batch(100);
        assert_eq!(b.len(), 50);
        assert_eq!(b[7].event, ev(7));
        assert_eq!(b[7].boot_id, "b1");
        assert!(b.windows(2).all(|w| w[1].seq == w[0].seq + 1));
        drop(ob);
        let ob = Outbox::open(d.path(), "b1").unwrap(); // a restart reads the same file format
        assert_eq!(ob.peek_batch(100).len(), 50);
        assert_eq!(ob.peek_batch(1)[0].event, ev(0));
        assert_eq!(ob.ack_through("b1", b[24].seq).unwrap(), 25);
        assert_eq!(ob.len(), 25);
    }

    #[test]
    fn lines_written_by_the_previous_version_still_load() {
        let d = tempfile::tempdir().unwrap();
        std::fs::write(
            d.path().join("outbox.log"),
            "{\"b\":\"old\",\"e\":{\"type\":\"exec\",\"pid\":7},\"id\":\"x-1\",\"s\":5,\"t\":123}\n",
        )
        .unwrap();
        let ob = Outbox::open(d.path(), "old").unwrap();
        let b = ob.peek_batch(10);
        assert_eq!(b.len(), 1);
        assert_eq!(b[0].seq, 5);
        assert_eq!(b[0].event["pid"], 7);
    }

    #[cfg(target_os = "linux")]
    fn rss_bytes() -> usize {
        std::fs::read_to_string("/proc/self/status")
            .unwrap()
            .lines()
            .find(|l| l.starts_with("VmRSS"))
            .and_then(|l| l.split_whitespace().nth(1)?.parse::<usize>().ok())
            .unwrap_or(0)
            * 1024
    }

    /// 100,000 queued events must cost about their text size in memory, not ten times that.
    #[cfg(target_os = "linux")]
    #[test]
    fn queued_events_cost_about_their_text_size_in_memory() {
        let d = tempfile::tempdir().unwrap();
        let ob = Outbox::open(d.path(), "b1").unwrap();
        ob.set_max_bytes(usize::MAX);
        let before = rss_bytes();
        for i in 0..100_000u64 {
            ob.push_with(ev(i), false).unwrap();
        }
        let after = rss_bytes();
        let raw: usize = ob.live_bytes();
        let growth = after.saturating_sub(before);
        eprintln!("queued text {} MB, RSS growth {} MB", raw >> 20, growth >> 20);
        assert!(growth < raw * 3, "RSS grew {} MB for {} MB of queued text", growth >> 20, raw >> 20);
    }
}

#[cfg(test)]
mod spill_tests {
    use super::*;

    fn ev(i: u64) -> Value {
        json!({"type": "exec", "pid": i, "comm": "héllo ☃", "cmdline": "x".repeat(200)})
    }

    fn drain(ob: &Outbox, boot: &str) -> Vec<u64> {
        let mut seen = vec![];
        loop {
            let b = ob.peek_batch(5);
            if b.is_empty() { break; }
            for r in &b { seen.push(r.seq); }
            ob.ack_through(boot, b.last().unwrap().seq).unwrap();
        }
        seen
    }

    #[test]
    fn only_a_small_window_is_in_memory_and_order_is_kept_across_refills() {
        let d = tempfile::tempdir().unwrap();
        let ob = Outbox::open_with_mem(d.path(), "b1", 2000).unwrap();
        for i in 0..200u64 { ob.push_with(ev(i), false).unwrap(); }
        assert_eq!(ob.len(), 200);
        assert!(ob.peek_batch(1000).len() < 20, "the window must stay small");
        assert!(ob.mem_bytes() < 4000);
        let seen = drain(&ob, "b1");
        assert_eq!(seen.len(), 200);
        assert!(seen.windows(2).all(|w| w[1] == w[0] + 1));
        assert_eq!(ob.len(), 0);
    }

    #[test]
    fn an_ack_that_covers_spilled_records_skips_them_and_a_restart_resumes() {
        let d = tempfile::tempdir().unwrap();
        let ob = Outbox::open_with_mem(d.path(), "b1", 2000).unwrap();
        for i in 0..100u64 { ob.push_with(ev(i), i % 3 == 0).unwrap(); }
        ob.sync().unwrap();
        ob.ack_through("b1", 10).unwrap(); // covers the window and some spilled records
        assert_eq!(ob.len(), 90);
        drop(ob);
        let ob = Outbox::open_with_mem(d.path(), "b1", 2000).unwrap();
        assert_eq!(ob.len(), 90);
        let seen = drain(&ob, "b1");
        assert_eq!(seen.first().copied(), Some(11));
        assert_eq!(seen.len(), 90);
        assert!(seen.windows(2).all(|w| w[1] == w[0] + 1));
    }

    #[test]
    fn compaction_with_a_spilled_tail_loses_nothing() {
        let d = tempfile::tempdir().unwrap();
        let ob = Outbox::open_with_mem(d.path(), "b1", 2000).unwrap();
        ob.set_compact_threshold(10);
        for i in 0..300u64 { ob.push_with(ev(i), false).unwrap(); }
        let seen = drain(&ob, "b1");
        assert_eq!(seen.len(), 300);
        assert!(seen.windows(2).all(|w| w[1] == w[0] + 1));
        assert_eq!(ob.len(), 0);
        let len = std::fs::metadata(d.path().join("outbox.log")).unwrap().len();
        assert!(len < 2000, "the log must be compacted after a full drain, was {len} bytes");
    }

    #[test]
    fn the_total_cap_still_drops_standard_events_but_never_critical() {
        let d = tempfile::tempdir().unwrap();
        let ob = Outbox::open_with_mem(d.path(), "b1", 2000).unwrap();
        ob.set_max_bytes(10_000);
        for i in 0..100u64 { ob.push_with(ev(i), false).unwrap(); }
        assert!(ob.dropped() > 0);
        let before = ob.len();
        ob.push_with(ev(999), true).unwrap();
        assert_eq!(ob.len(), before + 1);
    }
}

#[cfg(all(test, unix))]
mod failure_tests {
    use super::*;
    use serde_json::json;

    fn ev(i: u64) -> Value { json!({"type": "t", "i": i}) }

    #[test]
    fn a_failed_write_leaves_the_outbox_unchanged_and_reuses_no_sequence_number() {
        let d = tempfile::tempdir().unwrap();
        let ob = Outbox::open(d.path(), "b1").unwrap();
        // from now on the log file is /dev/full: every write fails with "no space left on device"
        ob.inner.lock().unwrap().file = OpenOptions::new().write(true).open("/dev/full").unwrap();
        for durable in [true, false] {
            let e = ob.push_with(ev(1), durable);
            assert!(e.is_err(), "durable={durable}");
        }
        assert_eq!(ob.len(), 0);          // nothing is queued for an event that was never stored
        assert_eq!(ob.live_bytes(), 0);
    }

    #[test]
    fn after_a_failed_push_the_log_is_cut_back_so_the_next_record_is_not_glued_to_a_torn_line() {
        let d = tempfile::tempdir().unwrap();
        let ob = Outbox::open(d.path(), "b1").unwrap();
        let s1 = ob.push_with(ev(1), true).unwrap();
        // simulate a torn write by a failed push: partial bytes, then the cut-back that push_with performs
        let path = d.path().join("outbox.log");
        {
            let mut g = ob.inner.lock().unwrap();
            let before = g.file_len;
            g.file.write_all(b"{\"boot\":\"b1\",\"seq\":2,\"tor").unwrap();
            g.file.set_len(before).unwrap();
        }
        let s2 = ob.push_with(ev(2), true).unwrap();
        assert_eq!(s2, s1 + 1);
        drop(ob);
        let again = Outbox::open(d.path(), "b2").unwrap();
        assert_eq!(again.len(), 2, "both records survive a restart: {}", std::fs::read_to_string(&path).unwrap());
    }
}

#[cfg(test)]
mod event_identity_tests {
    use super::*;
    use serde_json::json;

    const BOOT: &str = "0a1b2c3d-0000-4000-8000-123456789abc";

    #[test]
    fn id_is_sensor_boot_sequence_and_fits_the_gateway_limit() {
        let id = event_id_for("ebpf", BOOT, u64::MAX);
        assert_eq!(id, format!("ebpf.{BOOT}.{}", u64::MAX));
        assert!(id.len() <= 64, "{} bytes", id.len());
        assert_eq!(event_id_for("etw", BOOT, 7), event_id_for("etw", BOOT, 7), "same input, same id");
    }

    #[test]
    fn identical_payloads_get_different_ids() {
        let d = tempfile::tempdir().unwrap();
        let ob = Outbox::open(d.path(), BOOT).unwrap();
        ob.set_sensor("ebpf");
        let e = json!({"type": "exec", "pid": 1, "comm": "same"});
        ob.push(e.clone()).unwrap();
        ob.push(e).unwrap();
        let b = ob.peek_batch(10);
        assert_eq!(b.len(), 2);
        assert_ne!(b[0].event_id, b[1].event_id, "two identical but distinct events are two events");
    }

    #[test]
    fn retry_and_restart_keep_the_id() {
        let d = tempfile::tempdir().unwrap();
        let first: Vec<String>;
        {
            let ob = Outbox::open(d.path(), BOOT).unwrap();
            ob.set_sensor("etw");
            for i in 0..5 { ob.push(json!({"i": i})).unwrap(); }
            first = ob.peek_batch(10).iter().map(|r| r.event_id.clone()).collect();
            let again: Vec<String> = ob.peek_batch(10).iter().map(|r| r.event_id.clone()).collect();
            assert_eq!(first, again, "a re-read for a retry keeps the ids");
        }
        let ob = Outbox::open(d.path(), BOOT).unwrap(); // restart in the same boot
        let after: Vec<String> = ob.peek_batch(10).iter().map(|r| r.event_id.clone()).collect();
        assert_eq!(first, after, "ids read back from the log are the stored ones");
        ob.set_sensor("etw");
        ob.push(json!({"i": 5})).unwrap();
        let all: Vec<String> = ob.peek_batch(10).iter().map(|r| r.event_id.clone()).collect();
        let mut uniq = all.clone(); uniq.sort(); uniq.dedup();
        assert_eq!(all.len(), 6);
        assert_eq!(uniq.len(), 6, "a restart inside the boot continues the sequence, no id is reused");
    }

    #[test]
    fn a_source_key_is_kept_on_every_copy_and_bad_keys_are_ignored() {
        let d = tempfile::tempdir().unwrap();
        let ob = Outbox::open(d.path(), BOOT).unwrap();
        ob.set_sensor("etw");
        let e = json!({"type": "process_exec", "pid": 4});
        ob.push_keyed(e.clone(), false, Some("etw.1777.42".into())).unwrap();
        ob.push_keyed(e.clone(), false, Some("etw.1777.42".into())).unwrap(); // the replayed copy
        ob.push_keyed(e.clone(), false, Some("bad key\n".into())).unwrap();
        ob.push_keyed(e, false, Some("x".repeat(65))).unwrap();
        let b = ob.peek_batch(10);
        assert_eq!(b[0].event_id, "etw.1777.42");
        assert_eq!(b[1].event_id, "etw.1777.42", "a replay carries the same id");
        assert_ne!(b[0].seq, b[1].seq, "but the gateway still sees a new sequence");
        assert!(b[2].event_id.starts_with("etw.") && b[2].event_id.contains(BOOT), "invalid key: normal deterministic id");
        assert!(b[3].event_id.len() <= 64);
    }

    #[test]
    fn a_new_boot_never_reuses_an_id_even_at_the_same_sequence() {
        assert_ne!(event_id_for("ebpf", BOOT, 1), event_id_for("ebpf", "ffffffff-0000-4000-8000-000000000000", 1));
        assert_ne!(event_id_for("ebpf", BOOT, 1), event_id_for("etw", BOOT, 1), "sensor namespaces differ");
    }

    #[test]
    fn too_long_a_boot_id_falls_back_to_a_valid_random_id() {
        let long = "x".repeat(60);
        let id = event_id_for("ebpf", &long, 1);
        assert!(id.len() <= 64 && !id.contains(&long));
    }

    #[test]
    #[should_panic]
    fn sensor_name_with_a_dot_is_refused() {
        let d = tempfile::tempdir().unwrap();
        Outbox::open(d.path(), BOOT).unwrap().set_sensor("a.b");
    }
}
