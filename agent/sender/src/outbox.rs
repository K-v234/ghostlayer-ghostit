//! Sequence-indexed durable outbox.
//!
//! Every event gets (boot_id, monotonic_sequence, event_id) when it is pushed and
//! is fsynced to disk before `push` returns. Records are removed ONLY by
//! `ack_through(boot_id, seq)`, which the sender calls after the gateway returned
//! a durable acknowledgement covering that sequence. A crash, a refused
//! connection or a non-durable ack therefore never loses an event, and a resend
//! reuses the same event_id so the gateway can deduplicate.
use serde_json::{json, Value};
use std::collections::VecDeque;
use std::fs::{File, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use tokio::sync::Notify;

#[derive(Clone, Debug)]
pub struct Record {
    pub boot_id: String,
    pub seq: u64,
    pub event_id: String,
    pub time_ns: u64,
    pub event: Value,
}

struct Inner {
    recs: VecDeque<Record>,
    next_seq: u64,
    file: File,
}

pub struct Outbox {
    path: PathBuf,
    boot_id: String,
    inner: Mutex<Inner>,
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

fn to_line(r: &Record) -> String {
    json!({"b": r.boot_id, "s": r.seq, "id": r.event_id, "t": r.time_ns, "e": r.event}).to_string()
}

fn from_line(l: &str) -> Option<Record> {
    let v: Value = serde_json::from_str(l).ok()?;
    Some(Record {
        boot_id: v.get("b")?.as_str()?.to_string(),
        seq: v.get("s")?.as_u64()?,
        event_id: v.get("id")?.as_str()?.to_string(),
        time_ns: v.get("t")?.as_u64()?,
        event: v.get("e")?.clone(),
    })
}

impl Outbox {
    pub fn open(dir: &Path, boot_id: &str) -> std::io::Result<Outbox> {
        std::fs::create_dir_all(dir)?;
        let path = dir.join("outbox.log");
        let mut recs = VecDeque::new();
        if path.exists() {
            for line in BufReader::new(File::open(&path)?).lines() {
                // a torn last line (crash mid-write) is skipped: that event was never acknowledged to its producer
                if let Some(r) = from_line(&line?) {
                    recs.push_back(r);
                }
            }
        }
        let next_seq = recs
            .iter()
            .filter(|r| r.boot_id == boot_id)
            .map(|r| r.seq)
            .max()
            .map_or(1, |m| m + 1);
        let file = OpenOptions::new().create(true).append(true).open(&path)?;
        Ok(Outbox {
            path,
            boot_id: boot_id.to_string(),
            inner: Mutex::new(Inner { recs, next_seq, file }),
            notify: Notify::new(),
        })
    }

    pub fn boot_id(&self) -> &str {
        &self.boot_id
    }

    pub fn len(&self) -> usize {
        self.inner.lock().unwrap().recs.len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Durably stores the event (fsync before returning), returns its sequence number.
    pub fn push(&self, event: Value) -> std::io::Result<u64> {
        self.push_with(event, true)
    }

    /// `durable=false` skips the per-event fsync (group commit): the record is in the
    /// OS page cache, survives an agent crash, and is made power-loss-safe by the
    /// next `sync()`. Use durable=true for critical events.
    pub fn push_with(&self, event: Value, durable: bool) -> std::io::Result<u64> {
        let mut g = self.inner.lock().unwrap();
        let rec = Record {
            boot_id: self.boot_id.clone(),
            seq: g.next_seq,
            event_id: uuid::Uuid::new_v4().to_string(),
            time_ns: now_ns(),
            event,
        };
        writeln!(g.file, "{}", to_line(&rec))?;
        if durable {
            g.file.sync_data()?;
        }
        g.next_seq += 1;
        let seq = rec.seq;
        g.recs.push_back(rec);
        drop(g);
        self.notify.notify_one();
        Ok(seq)
    }

    /// Flushes buffered (non-durable) pushes to disk. Call every few tens of ms.
    pub fn sync(&self) -> std::io::Result<()> {
        self.inner.lock().unwrap().file.sync_data()
    }

    /// Oldest records that share one boot_id (a batch must not mix boots).
    pub fn peek_batch(&self, max: usize) -> Vec<Record> {
        let g = self.inner.lock().unwrap();
        let Some(first) = g.recs.front() else { return vec![] };
        g.recs
            .iter()
            .take_while(|r| r.boot_id == first.boot_id)
            .take(max)
            .cloned()
            .collect()
    }

    /// Removes records of `boot_id` with seq <= through. Nothing else is touched.
    pub fn ack_through(&self, boot_id: &str, through: u64) -> std::io::Result<usize> {
        let mut g = self.inner.lock().unwrap();
        let before = g.recs.len();
        g.recs.retain(|r| !(r.boot_id == boot_id && r.seq <= through));
        let removed = before - g.recs.len();
        if removed > 0 {
            let tmp = self.path.with_extension("tmp");
            {
                let mut f = File::create(&tmp)?;
                for r in &g.recs {
                    writeln!(f, "{}", to_line(r))?;
                }
                f.sync_all()?;
            }
            std::fs::rename(&tmp, &self.path)?;
            g.file = OpenOptions::new().append(true).open(&self.path)?;
        }
        Ok(removed)
    }
}
