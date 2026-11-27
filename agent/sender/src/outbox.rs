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
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use tokio::sync::Notify;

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
    recs: VecDeque<Stored>,
    next_seq: u64,
    file: File,
    acked_hw: HashMap<String, u64>, // highest acked sequence per boot
    dead_lines: usize,              // acked records + marker lines still in the file
    compact_min: usize,
    max_live: usize,
    max_bytes: usize,
    live_bytes: usize,
    sizes: VecDeque<usize>,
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

/// Identifies one boot of this machine; changes on every reboot.
pub fn linux_boot_id() -> String {
    std::fs::read_to_string("/proc/sys/kernel/random/boot_id")
        .map(|s| s.trim().to_string())
        .ok()
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| uuid::Uuid::new_v4().to_string())
}

fn stored_size(r: &Stored) -> usize { r.event_json.len() + r.boot_id.len() + 96 }

/// Memory budget for queued standard events (GHOST_OUTBOX_MAX_MB, default 64).
fn max_bytes_from_env() -> usize {
    std::env::var("GHOST_OUTBOX_MAX_MB").ok().and_then(|v| v.parse::<usize>().ok()).filter(|v| *v > 0).unwrap_or(64) * 1024 * 1024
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
        std::fs::create_dir_all(dir)?;
        let path = dir.join("outbox.log");
        let mut recs: VecDeque<Stored> = VecDeque::new();
        let mut acked_hw: HashMap<String, u64> = HashMap::new();
        let mut lines = 0usize;
        if path.exists() {
            for line in BufReader::new(File::open(&path)?).lines() {
                // a torn last line (crash mid-write) is skipped
                match from_line(&line?) {
                    Some(Line::Rec(r)) => { recs.push_back(r); lines += 1; }
                    Some(Line::Ack(b, s)) => {
                        let e = acked_hw.entry(b).or_insert(0);
                        *e = (*e).max(s);
                        lines += 1;
                    }
                    None => {}
                }
            }
        }
        recs.retain(|r| acked_hw.get(&*r.boot_id).map_or(true, |hw| r.seq > *hw));
        let dead_lines = lines - recs.len();
        let sizes: VecDeque<usize> = recs.iter().map(stored_size).collect();
        let live_bytes: usize = sizes.iter().sum();
        let live_max = recs.iter().filter(|r| &*r.boot_id == boot_id).map(|r| r.seq).max().unwrap_or(0);
        let next_seq = (live_max.max(acked_hw.get(boot_id).copied().unwrap_or(0)) + 1).max(floor);
        let file = OpenOptions::new().create(true).append(true).open(&path)?;
        Ok(Outbox {
            dir: dir.to_path_buf(),
            path,
            boot_id: boot_id.to_string(),
            boot: Arc::from(boot_id),
            inner: Mutex::new(Inner {
                recs, next_seq, file, acked_hw, dead_lines,
                compact_min: 20_000, max_live: 500_000,
                max_bytes: max_bytes_from_env(), live_bytes, sizes,
            }),
            dropped: AtomicU64::new(0),
            rejected: AtomicU64::new(0),
            notify: Notify::new(),
        })
    }

    pub fn boot_id(&self) -> &str { &self.boot_id }
    pub fn len(&self) -> usize { self.inner.lock().unwrap().recs.len() }
    pub fn is_empty(&self) -> bool { self.len() == 0 }
    /// Standard events dropped because the outbox hit its size cap.
    pub fn dropped(&self) -> u64 { self.dropped.load(Ordering::Relaxed) }
    /// Events the gateway permanently refused (moved to rejected.log).
    pub fn rejected(&self) -> u64 { self.rejected.load(Ordering::Relaxed) }
    pub fn set_compact_threshold(&self, n: usize) { self.inner.lock().unwrap().compact_min = n; }
    pub fn set_max_live(&self, n: usize) { self.inner.lock().unwrap().max_live = n; }
    pub fn set_max_bytes(&self, n: usize) { self.inner.lock().unwrap().max_bytes = n; }
    pub fn live_bytes(&self) -> usize { self.inner.lock().unwrap().live_bytes }

    /// Durably stores the event (fsync before returning), returns its sequence number.
    pub fn push(&self, event: Value) -> std::io::Result<u64> {
        self.push_with(event, true)
    }

    /// `durable=true` (critical): fsync before returning and never dropped.
    /// `durable=false` (standard): group commit - in the OS page cache until the next
    /// `sync()` - and dropped (counted, returns Ok(0)) when the outbox is at its cap.
    pub fn push_with(&self, event: Value, durable: bool) -> std::io::Result<u64> {
        let mut g = self.inner.lock().unwrap();
        if !durable && (g.recs.len() >= g.max_live || g.live_bytes >= g.max_bytes) {
            self.dropped.fetch_add(1, Ordering::Relaxed);
            return Ok(0);
        }
        let rec = Stored {
            boot_id: self.boot.clone(),
            seq: g.next_seq,
            event_id: uuid::Uuid::new_v4().to_string(),
            time_ns: now_ns(),
            event_json: event.to_string(),
        };
        drop(event);
        writeln!(g.file, "{}", to_line(&rec))?;
        if durable {
            g.file.sync_data()?;
        }
        g.next_seq += 1;
        let seq = rec.seq;
        let sz = stored_size(&rec);
        g.live_bytes += sz;
        g.sizes.push_back(sz);
        g.recs.push_back(rec);
        drop(g);
        self.notify.notify_one();
        Ok(seq)
    }

    /// Flushes buffered (non-durable) pushes to disk. Call every few tens of ms.
    pub fn sync(&self) -> std::io::Result<()> {
        self.inner.lock().unwrap().file.sync_data()
    }

    /// Oldest records that share one boot_id (a batch must not mix boots). Only these are parsed.
    pub fn peek_batch(&self, max: usize) -> Vec<Record> {
        let g = self.inner.lock().unwrap();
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
        let mut g = self.inner.lock().unwrap();
        let before = g.recs.len();
        {
            let inner = &mut *g;
            let old_r = std::mem::take(&mut inner.recs);
            let old_s = std::mem::take(&mut inner.sizes);
            for (r, sz) in old_r.into_iter().zip(old_s) {
                if &*r.boot_id == boot_id && r.seq <= through {
                    inner.live_bytes = inner.live_bytes.saturating_sub(sz);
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
        writeln!(g.file, "{}", json!({"ack": [boot_id, through]}))?;
        g.dead_lines += removed + 1;
        if g.dead_lines > g.compact_min && g.dead_lines > g.recs.len() {
            self.compact(&mut g)?;
        }
        Ok(removed)
    }

    fn compact(&self, g: &mut Inner) -> std::io::Result<()> {
        let tmp = self.path.with_extension("tmp");
        {
            let mut f = File::create(&tmp)?;
            for (b, s) in &g.acked_hw {
                writeln!(f, "{}", json!({"ack": [b, s]}))?; // keeps the sequence high-water mark
            }
            for r in &g.recs {
                writeln!(f, "{}", to_line(r))?;
            }
            f.sync_all()?;
        }
        std::fs::rename(&tmp, &self.path)?;
        g.file = OpenOptions::new().append(true).open(&self.path)?;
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
