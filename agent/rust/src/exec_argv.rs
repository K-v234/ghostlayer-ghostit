//! Command-line arguments of an exec, from the optional `exec_detail` eBPF object (docs/runbooks/ebpf-argv-capture-design.md).
//! The kernel program copies up to 8 arguments of 64 bytes at the execve itself, so a program that lives a few milliseconds is not missed
//! (reading /proc/<pid>/cmdline afterwards loses that race). This module turns those records into one redacted string per exec, keeps them
//! for a few seconds keyed by process id, and `GhostEvent::from_raw` attaches the string to the matching EXEC event as `cmdline`
//! (the sender maps `cmdline` to the stored `args`).
//!
//! OFF unless GHOST_EXEC_ARGV_OBJ names the compiled object (agent/ebpf/exec_detail.bpf.o). If it fails to load or attach, the agent logs
//! it and goes on: the existing EXEC events are untouched. argv can hold secrets: values after password/token/secret style options and
//! `key=value` pairs with such names are replaced by `***` BEFORE anything is cached, and the result is cut at 512 characters.
use std::collections::HashMap;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Condvar, Mutex, OnceLock};
use std::time::{Duration, Instant};

pub const MAX_ARGS: usize = 8;
pub const ARG_SLOT: usize = 64;
const ARGV_BYTES: usize = MAX_ARGS * ARG_SLOT;
/// sizeof(struct exec_detail_event) in agent/ebpf/src/exec_detail.bpf.c: 8+4+4+4+4+8+4+1+3 = 40 bytes of header, then argv.
pub const RECORD_SIZE: usize = 40 + ARGV_BYTES;
pub const MAX_CMDLINE_CHARS: usize = 512;
/// An EXEC event and its detail record must be this close in time (ns) to be joined: process ids are reused.
pub const JOIN_WINDOW_NS: u64 = 2_000_000_000;
const KEEP_NS: u64 = 5_000_000_000;
const PER_PID: usize = 4;
const MAX_PIDS: usize = 8192;
/// The reader thread and the collector race: the collector can build the EXEC event before the reader has stored its record. A miss waits this
/// long for the record (woken at once when it arrives), but after SKIP_AFTER misses in a row it stops waiting until a lookup hits again, so a
/// systematic miss (ring buffer overflow, feature broken) cannot stall the collector.
const WAIT: Duration = Duration::from_millis(5);
const SKIP_AFTER: u32 = 64;
static MISSES: AtomicU32 = AtomicU32::new(0);

#[derive(Debug, PartialEq)]
pub struct ExecArgv {
    pub ts_ns: u64,
    pub tgid: u32,
    pub cgroup_id: u64,
    pub truncated: bool,
    pub args: Vec<String>,
}

fn u32_at(d: &[u8], o: usize) -> u32 { u32::from_ne_bytes([d[o], d[o + 1], d[o + 2], d[o + 3]]) }
fn u64_at(d: &[u8], o: usize) -> u64 { u64::from_ne_bytes([d[o], d[o + 1], d[o + 2], d[o + 3], d[o + 4], d[o + 5], d[o + 6], d[o + 7]]) }

/// Decode one record. None if it is too short or reports an impossible argument count.
pub fn parse(d: &[u8]) -> Option<ExecArgv> {
    if d.len() < RECORD_SIZE {
        return None;
    }
    let argc = u32_at(d, 20) as usize;
    if argc > MAX_ARGS || u32_at(d, 32) as usize != ARGV_BYTES {
        return None;
    }
    let mut args = Vec::with_capacity(argc);
    for i in 0..argc {
        let slot = &d[40 + i * ARG_SLOT..40 + (i + 1) * ARG_SLOT];
        let end = slot.iter().position(|b| *b == 0).unwrap_or(ARG_SLOT);
        args.push(String::from_utf8_lossy(&slot[..end]).to_string());
    }
    Some(ExecArgv { ts_ns: u64_at(d, 0), tgid: u32_at(d, 12), cgroup_id: u64_at(d, 24), truncated: d[36] != 0, args })
}

fn secret_name(name: &str) -> bool {
    let n = name.trim_start_matches('-').to_ascii_lowercase();
    ["password", "passwd", "pwd", "token", "secret", "apikey", "api-key", "api_key", "credential", "private-key", "access-key"]
        .iter().any(|s| n.contains(s)) || n == "key"
}

/// Replace secret values by `***`. Covers `--password VALUE`, `--password=VALUE`, `token=VALUE`, `-pVALUE` / `-p VALUE` (not a bare port number),
/// and a bearer token argument. Keeps the option name so rules still see what was used.
pub fn redact(args: &[String]) -> Vec<String> {
    let mut out = Vec::with_capacity(args.len());
    let mut hide_next = false;
    for a in args {
        if hide_next {
            hide_next = false;
            out.push("***".to_string());
            continue;
        }
        if let Some((k, _)) = a.split_once('=') {
            if secret_name(k) {
                out.push(format!("{}=***", k));
                continue;
            }
        }
        if a.starts_with('-') && !a.contains('=') {
            if secret_name(a) {
                hide_next = true;
                out.push(a.clone());
                continue;
            }
            if a == "-p" {
                hide_next = true;      // the next argument is hidden unless it is a plain number (a port): decided below
                out.push(a.clone());
                continue;
            }
            if a.len() > 2 && a.starts_with("-p") && !a.starts_with("--") && !a[2..].chars().all(|c| c.is_ascii_digit()) {
                out.push("-p***".to_string());     // mysql style: the value is glued to the option
                continue;
            }
        }
        if a.len() > 7 && a[..7].eq_ignore_ascii_case("bearer ") {
            out.push("Bearer ***".to_string());
            continue;
        }
        out.push(a.clone());
    }
    // "-p 22": the hidden value was a port number, not a secret: put it back
    let mut fixed = out;
    for i in 1..fixed.len() {
        if fixed[i] == "***" && fixed[i - 1] == "-p" && args.get(i).map(|v| !v.is_empty() && v.chars().all(|c| c.is_ascii_digit())).unwrap_or(false) {
            fixed[i] = args[i].clone();
        }
    }
    fixed
}

/// The arguments after the program name, space separated, at most MAX_CMDLINE_CHARS characters ("..." marks a cut).
pub fn render(args: &[String], truncated: bool) -> String {
    let mut s = redact(args.get(1..).unwrap_or(&[])).join(" ");
    if s.chars().count() > MAX_CMDLINE_CHARS {
        s = s.chars().take(MAX_CMDLINE_CHARS).collect();
        s.push_str("...");
    } else if truncated {
        s.push_str(" ...");
    }
    s
}

#[derive(Default)]
pub struct Cache {
    map: HashMap<u32, Vec<(u64, String)>>,
}

impl Cache {
    pub fn put(&mut self, tgid: u32, ts_ns: u64, text: String) {
        if self.map.len() >= MAX_PIDS && !self.map.contains_key(&tgid) {
            self.map.clear();
        }
        let v = self.map.entry(tgid).or_default();
        v.retain(|(t, _)| ts_ns.saturating_sub(*t) <= KEEP_NS);
        if v.len() >= PER_PID {
            v.remove(0);
        }
        v.push((ts_ns, text));
    }
    /// The record for `tgid` closest in time to the EXEC event at `exec_ts_ns`, if within JOIN_WINDOW_NS. The record is REMOVED: it belongs to one
    /// exec. Without that, a second exec by the same process id a moment later (bash -c 'sleep 1' execs bash, then sleep) took the first one's
    /// arguments when its own record had not arrived yet.
    pub fn take(&mut self, tgid: u32, exec_ts_ns: u64) -> Option<String> {
        let v = self.map.get_mut(&tgid)?;
        let i = v.iter().enumerate()
            .filter(|(_, (t, _))| t.abs_diff(exec_ts_ns) <= JOIN_WINDOW_NS)
            .min_by_key(|(_, (t, _))| t.abs_diff(exec_ts_ns))
            .map(|(i, _)| i)?;
        let (_, s) = v.remove(i);
        if v.is_empty() { self.map.remove(&tgid); }
        Some(s)
    }
}

static CACHE: OnceLock<(Mutex<Cache>, Condvar)> = OnceLock::new();
fn cache() -> &'static (Mutex<Cache>, Condvar) { CACHE.get_or_init(|| (Mutex::new(Cache::default()), Condvar::new())) }

/// The redacted arguments of the exec of process `pid` at `exec_ts_ns`, when the detail program saw it. Empty cache (feature off) is None.
/// Takes the record (one record, one exec); if it has not arrived yet, waits up to WAIT for it unless recent lookups kept missing.
pub fn lookup(pid: u32, exec_ts_ns: u64) -> Option<String> {
    let (m, cv) = cache();
    let mut g = m.lock().ok()?;
    if let Some(s) = g.take(pid, exec_ts_ns) {
        MISSES.store(0, Ordering::Relaxed);
        return Some(s).filter(|s| !s.is_empty());
    }
    if MISSES.load(Ordering::Relaxed) >= SKIP_AFTER { return None; }
    let deadline = Instant::now() + WAIT;
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() { MISSES.fetch_add(1, Ordering::Relaxed); return None; }
        g = cv.wait_timeout(g, left).ok()?.0;
        if let Some(s) = g.take(pid, exec_ts_ns) {
            MISSES.store(0, Ordering::Relaxed);
            return Some(s).filter(|s| !s.is_empty());
        }
    }
}

fn ingest(data: &[u8]) {
    if let Some(r) = parse(data) {
        let text = render(&r.args, r.truncated);
        let (m, cv) = cache();
        if let Ok(mut c) = m.lock() {
            c.put(r.tgid, r.ts_ns, text);
            cv.notify_all();
        }
    }
}

/// Start the reader if GHOST_EXEC_ARGV_OBJ is set. Never fails the agent: any problem is logged and the feature stays off.
#[cfg(target_os = "linux")]
pub fn start_from_env() {
    use tracing::{info, warn};
    let Ok(path) = std::env::var("GHOST_EXEC_ARGV_OBJ") else { return };
    if path.trim().is_empty() {
        return;
    }
    let spawned = std::thread::Builder::new().name("exec-argv".into()).spawn(move || {
        use libbpf_rs::{MapCore, ObjectBuilder, RingBufferBuilder};
        let mut builder = ObjectBuilder::default();
        let obj = match builder.open_file(&path).and_then(|o| o.load()) {
            Ok(o) => o,
            Err(e) => { warn!(path = %path, error = %e, "exec argv object not loaded; command lines of Linux execs stay empty"); return; }
        };
        let mut links = Vec::new();
        let mut counters = Vec::new();
        for prog in obj.progs_mut() {
            crate::events::open_tp_counters_for(&prog, &mut counters);
            match prog.attach() {
                Ok(l) => links.push(l),
                Err(e) => warn!(error = %e, "exec argv program not attached"),
            }
        }
        let maps: Vec<_> = obj.maps().collect();
        let Some(rb_map) = maps.iter().find(|m| m.name().to_string_lossy() == "exec_detail_rb") else {
            warn!("exec argv object has no exec_detail_rb ring buffer");
            return;
        };
        let mut rb = RingBufferBuilder::new();
        if let Err(e) = rb.add(rb_map, |data: &[u8]| { ingest(data); 0 }) {
            warn!(error = %e, "exec argv ring buffer not opened");
            return;
        }
        let ring = match rb.build() { Ok(r) => r, Err(e) => { warn!(error = %e, "exec argv ring buffer not built"); return; } };
        info!(attached = links.len(), "exec argv capture running");
        loop {
            let _ = ring.poll(std::time::Duration::from_millis(100));
        }
    });
    if let Err(e) = spawned {
        warn!(error = %e, "exec argv thread not started");
    }
}

#[cfg(not(target_os = "linux"))]
pub fn start_from_env() {}

#[cfg(test)]
mod tests {
    use super::*;

    fn record(ts: u64, tgid: u32, args: &[&str], truncated: bool) -> Vec<u8> {
        let mut d = vec![0u8; RECORD_SIZE];
        d[0..8].copy_from_slice(&ts.to_ne_bytes());
        d[8..12].copy_from_slice(&tgid.to_ne_bytes());
        d[12..16].copy_from_slice(&tgid.to_ne_bytes());
        d[20..24].copy_from_slice(&(args.len() as u32).to_ne_bytes());
        d[24..32].copy_from_slice(&77u64.to_ne_bytes());
        d[32..36].copy_from_slice(&(ARGV_BYTES as u32).to_ne_bytes());
        d[36] = truncated as u8;
        for (i, a) in args.iter().enumerate() {
            let b = a.as_bytes();
            d[40 + i * ARG_SLOT..40 + i * ARG_SLOT + b.len().min(ARG_SLOT - 1)].copy_from_slice(&b[..b.len().min(ARG_SLOT - 1)]);
        }
        d
    }
    fn v(a: &[&str]) -> Vec<String> { a.iter().map(|s| s.to_string()).collect() }

    #[test]
    fn a_record_is_decoded_with_its_arguments() {
        let r = parse(&record(5, 4242, &["/usr/bin/curl", "-s", "http://x/y"], false)).unwrap();
        assert_eq!((r.ts_ns, r.tgid, r.cgroup_id, r.truncated), (5, 4242, 77, false));
        assert_eq!(r.args, v(&["/usr/bin/curl", "-s", "http://x/y"]));
    }
    #[test]
    fn short_or_inconsistent_records_are_refused() {
        assert!(parse(&[0u8; 10]).is_none());
        let mut d = record(1, 1, &["a"], false);
        d[20..24].copy_from_slice(&9u32.to_ne_bytes());      // more arguments than slots
        assert!(parse(&d).is_none());
        let mut d = record(1, 1, &["a"], false);
        d[32..36].copy_from_slice(&1u32.to_ne_bytes());      // layout size does not match this build
        assert!(parse(&d).is_none());
    }
    #[test]
    fn secrets_are_hidden_and_ports_are_not() {
        assert_eq!(redact(&v(&["--password", "hunter2", "--user", "bob"])), v(&["--password", "***", "--user", "bob"]));
        assert_eq!(redact(&v(&["--token=abc", "api_key=zzz", "name=ok"])), v(&["--token=***", "api_key=***", "name=ok"]));
        assert_eq!(redact(&v(&["-phunter2"])), v(&["-p***"]));
        assert_eq!(redact(&v(&["-p", "hunter2"])), v(&["-p", "***"]));
        assert_eq!(redact(&v(&["-p", "22", "host"])), v(&["-p", "22", "host"]));       // ssh -p 22 is a port
        assert_eq!(redact(&v(&["-p22"])), v(&["-p22"]));
        assert_eq!(redact(&v(&["Bearer abc.def"])), v(&["Bearer ***"]));
        assert_eq!(redact(&v(&["-H", "x"])), v(&["-H", "x"]));
    }
    #[test]
    fn rendering_drops_the_program_and_caps_the_length() {
        assert_eq!(render(&v(&["/bin/sh", "-c", "id"]), false), "-c id");
        assert_eq!(render(&v(&["/bin/sh", "-c", "id"]), true), "-c id ...");
        assert_eq!(render(&v(&["/bin/true"]), false), "");
        let long = "x".repeat(600);
        let s = render(&v(&["p", &long]), false);
        assert!(s.chars().count() == MAX_CMDLINE_CHARS + 3 && s.ends_with("..."));
    }
    #[test]
    fn the_nearest_record_in_time_wins_and_reused_ids_do_not_match() {
        let mut c = Cache::default();
        c.put(10, 1_000_000_000, "old".into());
        c.put(10, 9_000_000_000, "new".into());
        assert_eq!(c.take(10, 9_000_500_000).as_deref(), Some("new"));
        assert_eq!(c.take(10, 1_100_000_000), None);                         // the earlier record was dropped when the later one arrived (older than 5 s)
        assert_eq!(c.take(10, 30_000_000_000), None);                        // a reused pid much later: no match
        assert_eq!(c.take(11, 9_000_000_000), None);
    }
    #[test]
    fn a_record_is_used_once_so_a_second_exec_of_the_same_pid_never_gets_the_first_ones_arguments() {
        let mut c = Cache::default();
        c.put(10, 1_000_000_000, "-c sleep 1".into());                       // bash -c 'sleep 1' execs bash ...
        assert_eq!(c.take(10, 1_000_100_000).as_deref(), Some("-c sleep 1"));
        assert_eq!(c.take(10, 1_003_000_000), None);                         // ... then sleep, whose own record has not arrived: nothing, not bash's
        c.put(10, 1_002_900_000, "1 --x".into());
        assert_eq!(c.take(10, 1_003_000_000).as_deref(), Some("1 --x"));
    }
    #[test]
    fn a_lookup_waits_for_a_record_that_arrives_late_and_gives_up_otherwise() {
        let (m, cv) = cache();
        let t = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(1));
            let (m, cv) = cache();
            m.lock().unwrap().put(424242, 5_000_000_000, "late args".into());
            cv.notify_all();
        });
        let _ = (m, cv);
        assert_eq!(lookup(424242, 5_000_100_000).as_deref(), Some("late args"));
        t.join().unwrap();
        let started = Instant::now();
        assert_eq!(lookup(424243, 5_000_000_000), None);                     // never arrives
        assert!(started.elapsed() < Duration::from_millis(200));
    }
    #[test]
    fn the_cache_is_bounded() {
        let mut c = Cache::default();
        for i in 0..(MAX_PIDS as u32 + 10) { c.put(i, 1, "x".into()); }
        assert!(c.map.len() <= MAX_PIDS);
        for i in 0..10 { c.put(1, 1 + i, "y".into()); }
        assert!(c.map[&1].len() <= PER_PID);
    }
}
