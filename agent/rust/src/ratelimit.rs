//! Per-process rate limit for the standard event lane (after coalescing; the critical lane is never limited).
//!
//! Each process (pid + start time, so a reused pid is a different process) may pass `limit` events per second.
//! Event types the ransomware and exfiltration detectors count (default write, rename, unlink; GHOST_RATE_LIMIT_PROTECTED)
//! have their own, higher budget per process and second (default 10 x the limit; GHOST_RATE_LIMIT_PROTECTED_PER_PID),
//! so a low limit cannot blind them, and a normal-type flood does not use it up.
//! The excess is dropped, but never silently: when the window ends, one `rate_limited` record goes out with
//! `coalesced = number dropped`, carrying the process's name, pid and start time (its path says `protected_dropped=N`
//! when protected types were dropped), so the flood itself is visible and the stored `sum(coalesced)` still adds up.
//! Off unless GHOST_RATE_LIMIT_PER_PID is greater than 0.

use std::collections::HashMap;
use std::time::{Duration, Instant};

use crate::events::GhostEvent;

const WINDOW: Duration = Duration::from_secs(1);
const DEFAULT_MAX_PROCS: usize = 20_000;
const SWEEP_EVERY: Duration = Duration::from_millis(100);
const STATS_EVERY: Duration = Duration::from_secs(60);
const DEFAULT_PROTECTED: [&str; 3] = ["write", "rename", "unlink"];
const PROTECTED_FACTOR: u32 = 10;

#[derive(Hash, PartialEq, Eq, Clone, Copy)]
struct Key {
    pid: u32,
    start: u64,
}

struct Entry {
    win_start: Instant,
    passed: u32,
    passed_p: u32,
    dropped: u64,
    dropped_p: u64,
    last: Option<GhostEvent>,
}

#[derive(Default, Clone, Copy, Debug)]
pub struct Stats {
    pub passed: u64,
    pub dropped: u64,
    pub dropped_protected: u64,
    pub summaries: u64,
    pub bypassed: u64,
}

pub struct RateLimiter {
    limit: u32,
    protected_limit: u32,
    protected: Vec<String>,
    max_procs: usize,
    map: HashMap<Key, Entry>,
    last_sweep: Option<Instant>,
    last_log: Option<Instant>,
    logged: Stats,
    pub stats: Stats,
    top: Option<(String, u32, u64)>,
}

fn take_summary(en: &mut Entry) -> Option<(GhostEvent, u64)> {
    if en.dropped == 0 {
        return None;
    }
    let n = en.dropped;
    let dp = en.dropped_p;
    en.dropped = 0;
    en.dropped_p = 0;
    let mut ev = en.last.take()?;
    ev.event_type = "rate_limited".to_string();
    ev.path = if dp > 0 { Some(format!("protected_dropped={}", dp)) } else { None };
    ev.flags = 0;
    ev.score = 0;
    ev.exe = None;
    ev.coalesced = Some(n.min(u32::MAX as u64) as u32);
    Some((ev, n))
}

fn note_top(top: &mut Option<(String, u32, u64)>, ev: &GhostEvent, n: u64) {
    let better = match top {
        Some((_, _, m)) => n > *m,
        None => true,
    };
    if better {
        *top = Some((ev.comm.clone(), ev.pid, n));
    }
}

impl RateLimiter {
    pub fn new(limit: u32) -> Self {
        Self::with_limits(limit, DEFAULT_MAX_PROCS)
    }

    pub fn with_limits(limit: u32, max_procs: usize) -> Self {
        RateLimiter {
            limit,
            protected_limit: limit.saturating_mul(PROTECTED_FACTOR),
            protected: DEFAULT_PROTECTED.iter().map(|s| s.to_string()).collect(),
            max_procs,
            map: HashMap::new(),
            last_sweep: None,
            last_log: None,
            logged: Stats::default(),
            stats: Stats::default(),
            top: None,
        }
    }

    pub fn with_protected(mut self, types: &[&str], cap: u32) -> Self {
        self.protected = types.iter().map(|s| s.to_string()).collect();
        self.protected_limit = cap;
        self
    }

    pub fn from_env() -> Self {
        let n = std::env::var("GHOST_RATE_LIMIT_PER_PID").ok().and_then(|v| v.parse::<u32>().ok()).unwrap_or(0);
        let mut l = Self::new(n);
        if let Ok(v) = std::env::var("GHOST_RATE_LIMIT_PROTECTED") {
            l.protected = v.split(',').map(|s| s.trim().to_string()).filter(|s| !s.is_empty()).collect();
        }
        if let Some(c) = std::env::var("GHOST_RATE_LIMIT_PROTECTED_PER_PID").ok().and_then(|v| v.parse::<u32>().ok()) {
            l.protected_limit = c;
        }
        tracing::info!(per_process_per_second = n, protected_per_second = l.protected_limit, protected_types = %l.protected.join(","),
            "per-process rate limit {}", if n > 0 { "on" } else { "off" });
        l
    }

    pub fn enabled(&self) -> bool {
        self.limit > 0
    }

    /// Events to forward now, in order (a summary of the previous window may precede the event).
    pub fn push(&mut self, ev: GhostEvent, now: Instant) -> Vec<GhostEvent> {
        if !self.enabled() {
            return vec![ev];
        }
        let key = Key { pid: ev.pid, start: ev.start_time_ns };
        let limit = self.limit;
        let protected_limit = self.protected_limit;
        let is_p = self.protected.iter().any(|t| *t == ev.event_type);
        let mut out = Vec::new();
        if let Some(en) = self.map.get_mut(&key) {
            if now.duration_since(en.win_start) >= WINDOW {
                if let Some((s, n)) = take_summary(en) {
                    self.stats.summaries += 1;
                    note_top(&mut self.top, &s, n);
                    out.push(s);
                }
                en.win_start = now;
                en.passed = 0;
                en.passed_p = 0;
            }
            let (cnt, cap) = if is_p { (&mut en.passed_p, protected_limit) } else { (&mut en.passed, limit) };
            if *cnt < cap {
                *cnt += 1;
                self.stats.passed += 1;
                out.push(ev);
            } else {
                en.dropped += 1;
                self.stats.dropped += 1;
                if is_p {
                    en.dropped_p += 1;
                    self.stats.dropped_protected += 1;
                }
                en.last = Some(ev);
            }
            return out;
        }
        if self.map.len() >= self.max_procs {
            self.stats.bypassed += 1;
            return vec![ev];
        }
        let (p, pp) = if is_p { (0, 1) } else { (1, 0) };
        self.map.insert(key, Entry { win_start: now, passed: p, passed_p: pp, dropped: 0, dropped_p: 0, last: None });
        self.stats.passed += 1;
        vec![ev]
    }

    /// Summaries of finished windows; forgets processes whose window ended. Cheap: works at most every 100 ms.
    pub fn sweep(&mut self, now: Instant) -> Vec<GhostEvent> {
        if let Some(t) = self.last_sweep {
            if now.duration_since(t) < SWEEP_EVERY {
                return Vec::new();
            }
        }
        self.last_sweep = Some(now);
        let mut out = Vec::new();
        let mut dead = Vec::new();
        for (k, en) in self.map.iter_mut() {
            if now.duration_since(en.win_start) >= WINDOW {
                if let Some((s, n)) = take_summary(en) {
                    self.stats.summaries += 1;
                    note_top(&mut self.top, &s, n);
                    out.push(s);
                }
                dead.push(*k);
            }
        }
        for k in dead {
            self.map.remove(&k);
        }
        out
    }

    pub fn log_stats_if_due(&mut self, now: Instant) {
        if !self.enabled() {
            return;
        }
        match self.last_log {
            None => {
                self.last_log = Some(now);
                return;
            }
            Some(t) if now.duration_since(t) < STATS_EVERY => return,
            _ => {}
        }
        self.last_log = Some(now);
        let d = Stats {
            passed: self.stats.passed - self.logged.passed,
            dropped: self.stats.dropped - self.logged.dropped,
            dropped_protected: self.stats.dropped_protected - self.logged.dropped_protected,
            summaries: self.stats.summaries - self.logged.summaries,
            bypassed: self.stats.bypassed - self.logged.bypassed,
        };
        self.logged = self.stats;
        if d.dropped > 0 || d.bypassed > 0 {
            let (comm, pid, n) = self.top.take().unwrap_or_default();
            tracing::warn!(limit = self.limit, passed = d.passed, dropped = d.dropped, dropped_protected = d.dropped_protected,
                summaries = d.summaries, bypassed = d.bypassed, top_comm = %comm, top_pid = pid, top_dropped = n,
                "per-process rate limit, last minute");
        } else {
            self.top = None;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ev(pid: u32, start: u64) -> GhostEvent {
        GhostEvent {
            ts: 1, pid, ppid: 1, uid: 1000, gid: 1000, comm: "noisy".to_string(), event_type: "read".to_string(),
            priority: 1, path: Some("/x".to_string()), flags: 0, score: 0, start_time_ns: start,
            parent_start_time_ns: 0, exe: None, coalesced: None, platform_container: false, entropy: None, host_automation: None, exe_trusted: false, cmdline: None,
        }
    }

    fn evt(pid: u32, ty: &str) -> GhostEvent {
        let mut e = ev(pid, 0);
        e.event_type = ty.to_string();
        e
    }

    fn represented(out: &[GhostEvent]) -> u64 {
        out.iter().map(|e| if e.event_type == "rate_limited" { e.coalesced.unwrap_or(1) as u64 } else { 1 }).sum()
    }

    #[test]
    fn off_passes_everything() {
        let mut l = RateLimiter::new(0);
        let t = Instant::now();
        for _ in 0..100 {
            assert_eq!(l.push(ev(1, 0), t).len(), 1);
        }
        assert!(l.sweep(t + Duration::from_secs(5)).is_empty());
    }

    #[test]
    fn excess_is_dropped_then_summarised() {
        let mut l = RateLimiter::new(3);
        let t = Instant::now();
        let mut passed = 0;
        for _ in 0..10 {
            passed += l.push(ev(1, 0), t).len();
        }
        assert_eq!(passed, 3);
        assert!(l.sweep(t + Duration::from_millis(500)).is_empty());
        let s = l.sweep(t + Duration::from_millis(1100));
        assert_eq!(s.len(), 1);
        assert_eq!(s[0].event_type, "rate_limited");
        assert_eq!(s[0].coalesced, Some(7));
        assert_eq!(s[0].pid, 1);
        assert_eq!(s[0].comm, "noisy");
        assert!(s[0].path.is_none());
        assert!(l.sweep(t + Duration::from_millis(1300)).is_empty());
    }

    #[test]
    fn next_window_resets_and_flushes_the_old_summary() {
        let mut l = RateLimiter::new(2);
        let t = Instant::now();
        for _ in 0..5 {
            l.push(ev(1, 0), t);
        }
        let first = l.push(ev(1, 0), t + Duration::from_millis(1200));
        assert_eq!(first.len(), 2);
        assert_eq!(first[0].event_type, "rate_limited");
        assert_eq!(first[0].coalesced, Some(3));
        assert_eq!(first[1].event_type, "read");
        let mut passed = 1;
        for _ in 0..5 {
            passed += l.push(ev(1, 0), t + Duration::from_millis(1200)).len();
        }
        assert_eq!(passed, 2);
    }

    #[test]
    fn processes_and_reused_pids_are_independent() {
        let mut l = RateLimiter::new(2);
        let t = Instant::now();
        for _ in 0..20 {
            l.push(ev(1, 0), t);
        }
        let p2: usize = (0..3).map(|_| l.push(ev(2, 0), t).len()).sum();
        assert_eq!(p2, 2);
        let reused: usize = (0..3).map(|_| l.push(ev(1, 99), t).len()).sum();
        assert_eq!(reused, 2);
    }

    #[test]
    fn full_table_bypasses_and_counts() {
        let mut l = RateLimiter::with_limits(1, 2);
        let t = Instant::now();
        l.push(ev(1, 0), t);
        l.push(ev(2, 0), t);
        assert_eq!(l.push(ev(3, 0), t).len(), 1);
        assert_eq!(l.push(ev(3, 0), t).len(), 1);
        assert_eq!(l.stats.bypassed, 2);
    }

    #[test]
    fn conservation_over_random_traffic() {
        let mut l = RateLimiter::new(5);
        let base = Instant::now();
        let mut seed: u64 = 12345;
        let n = 5000u64;
        let mut total = 0u64;
        for i in 0..n {
            seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
            let pid = 1 + ((seed >> 33) % 5) as u32;
            let t = base + Duration::from_millis(i / 3 * 7);
            total += represented(&l.push(ev(pid, 0), t));
            if i % 50 == 0 {
                total += represented(&l.sweep(t));
            }
        }
        total += represented(&l.sweep(base + Duration::from_secs(3600)));
        assert_eq!(total, n);
    }

    #[test]
    fn protected_types_have_their_own_higher_budget() {
        let mut l = RateLimiter::new(3); // protected cap = 30
        let t = Instant::now();
        let normal: usize = (0..100).map(|_| l.push(evt(1, "read"), t).len()).sum();
        assert_eq!(normal, 3);
        let prot: usize = (0..100).map(|_| l.push(evt(1, "rename"), t).len()).sum();
        assert_eq!(prot, 30);
    }

    #[test]
    fn protected_drops_are_marked_in_the_summary() {
        let mut l = RateLimiter::new(1); // protected cap = 10
        let t = Instant::now();
        for _ in 0..25 {
            l.push(evt(1, "write"), t);
        }
        for _ in 0..5 {
            l.push(evt(1, "read"), t);
        }
        let s = l.sweep(t + Duration::from_millis(1200));
        assert_eq!(s.len(), 1);
        assert_eq!(s[0].coalesced, Some(15 + 4));
        assert_eq!(s[0].path.as_deref(), Some("protected_dropped=15"));
        assert_eq!(l.stats.dropped_protected, 15);
    }

    #[test]
    fn custom_protected_list_and_cap() {
        let mut l = RateLimiter::new(2).with_protected(&["exec"], 5);
        let t = Instant::now();
        let e: usize = (0..20).map(|_| l.push(evt(1, "exec"), t).len()).sum();
        assert_eq!(e, 5);
        let w: usize = (0..20).map(|_| l.push(evt(1, "write"), t).len()).sum();
        assert_eq!(w, 2);
    }

    #[test]
    fn conservation_with_protected_types() {
        let mut l = RateLimiter::new(4);
        let base = Instant::now();
        let mut seed: u64 = 777;
        let n = 6000u64;
        let mut total = 0u64;
        for i in 0..n {
            seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
            let pid = 1 + ((seed >> 33) % 4) as u32;
            let ty = match (seed >> 20) % 3 { 0 => "write", 1 => "rename", _ => "read" };
            let t = base + Duration::from_millis(i / 4 * 5);
            total += represented(&l.push(evt(pid, ty), t));
            if i % 40 == 0 {
                total += represented(&l.sweep(t));
            }
        }
        total += represented(&l.sweep(base + Duration::from_secs(3600)));
        assert_eq!(total, n);
    }
}
