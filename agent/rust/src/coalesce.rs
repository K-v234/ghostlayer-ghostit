//! Duplicate suppression for high-volume, low-information event types (accept, recvmsg, sendmsg, socket, connect).
//!
//! The first event of each (pid, type, destination, flags) in a window passes at once, so a new peer, a new process or
//! a new destination is never delayed. Identical repeats inside the window are counted, and one summary record that
//! stands for n occurrences (`coalesced = n`) goes out when the window ends, so the number of occurrences is preserved
//! and nothing is dropped silently. On by default (1000 ms); GHOST_COALESCE_WINDOW_MS=0 turns it off.

use std::collections::HashMap;
use std::time::{Duration, Instant};

use crate::events::GhostEvent;

const DEFAULT_MAX_KEYS: usize = 20_000;
const SWEEP_EVERY: Duration = Duration::from_millis(100);
const DEFAULT_WINDOW_MS: u64 = 1000;

/// Window from the environment value: unset or unparsable = the default (on, 1000 ms); "0" turns coalescing off.
fn window_ms_from(v: Option<&str>) -> u64 {
    v.and_then(|s| s.trim().parse::<u64>().ok()).unwrap_or(DEFAULT_WINDOW_MS)
}
const STATS_EVERY: Duration = Duration::from_secs(60);

pub fn eligible(event_type: &str) -> bool {
    matches!(event_type, "accept4" | "tcp_accept" | "recvmsg" | "sendmsg" | "socket" | "connect" | "tcp_connect")
}

#[derive(Hash, PartialEq, Eq)]
struct Key {
    pid: u32,
    ty: String,
    path: Option<String>,
    flags: u16,
}

struct Entry {
    start: Instant,
    suppressed: u32,
    last: Option<GhostEvent>,
}

#[derive(Default, Clone, Copy, Debug)]
pub struct Stats {
    pub passed: u64,
    pub suppressed: u64,
    pub summaries: u64,
    pub bypassed: u64,
    /// Events of types the coalescer never touches (file, process, ...). Counted so the log shows the real standard-lane rate.
    pub ineligible: u64,
}

pub struct Coalescer {
    window: Duration,
    max_keys: usize,
    map: HashMap<Key, Entry>,
    last_sweep: Option<Instant>,
    last_log: Option<Instant>,
    logged: Stats,
    pub stats: Stats,
}

fn take_summary(en: &mut Entry) -> Option<GhostEvent> {
    if en.suppressed == 0 {
        return None;
    }
    let n = en.suppressed;
    en.suppressed = 0;
    let mut s = en.last.take()?;
    if n >= 2 {
        s.coalesced = Some(n);
    }
    Some(s)
}

impl Coalescer {
    pub fn new(window: Duration) -> Self {
        Self::with_limits(window, DEFAULT_MAX_KEYS)
    }

    pub fn with_limits(window: Duration, max_keys: usize) -> Self {
        Coalescer {
            window,
            max_keys,
            map: HashMap::new(),
            last_sweep: None,
            last_log: None,
            logged: Stats::default(),
            stats: Stats::default(),
        }
    }

    pub fn from_env() -> Self {
        let ms = window_ms_from(std::env::var("GHOST_COALESCE_WINDOW_MS").ok().as_deref());
        tracing::info!(window_ms = ms, "event coalescing {}", if ms > 0 { "on" } else { "off" });
        Self::new(Duration::from_millis(ms))
    }

    pub fn enabled(&self) -> bool {
        !self.window.is_zero()
    }

    /// Events to forward now, in order.
    pub fn push(&mut self, ev: GhostEvent, now: Instant) -> Vec<GhostEvent> {
        if !self.enabled() {
            return vec![ev];
        }
        if !eligible(&ev.event_type) {
            self.stats.ineligible += 1;
            return vec![ev];
        }
        let key = Key { pid: ev.pid, ty: ev.event_type.clone(), path: ev.path.clone(), flags: ev.flags };
        let window = self.window;
        if let Some(en) = self.map.get_mut(&key) {
            if now.saturating_duration_since(en.start) < window {
                en.suppressed += 1;
                en.last = Some(ev);
                self.stats.suppressed += 1;
                return Vec::new();
            }
            let mut out = Vec::with_capacity(2);
            if let Some(s) = take_summary(en) {
                out.push(s);
                self.stats.summaries += 1;
            }
            en.start = now;
            self.stats.passed += 1;
            out.push(ev);
            return out;
        }
        if self.map.len() >= self.max_keys {
            self.stats.bypassed += 1;
            return vec![ev];
        }
        self.map.insert(key, Entry { start: now, suppressed: 0, last: None });
        self.stats.passed += 1;
        vec![ev]
    }

    /// Summaries of windows that have ended. Cheap to call often: it does real work at most every 100 ms.
    pub fn sweep(&mut self, now: Instant) -> Vec<GhostEvent> {
        if let Some(l) = self.last_sweep {
            if now.saturating_duration_since(l) < SWEEP_EVERY {
                return Vec::new();
            }
        }
        self.last_sweep = Some(now);
        let window = self.window;
        let mut out = Vec::new();
        let mut summaries = 0u64;
        self.map.retain(|_, en| {
            if now.saturating_duration_since(en.start) < window {
                return true;
            }
            if let Some(s) = take_summary(en) {
                out.push(s);
                summaries += 1;
            }
            false
        });
        self.stats.summaries += summaries;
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
            Some(l) if now.saturating_duration_since(l) < STATS_EVERY => return,
            _ => {}
        }
        self.last_log = Some(now);
        let (s, p) = (self.stats, self.logged);
        self.logged = s;
        tracing::info!(
            passed = s.passed - p.passed,
            suppressed = s.suppressed - p.suppressed,
            summaries = s.summaries - p.summaries,
            bypassed = s.bypassed - p.bypassed,
            ineligible = s.ineligible - p.ineligible,
            keys = self.map.len() as u64,
            "coalescing, last minute"
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ev(pid: u32, ty: &str, path: Option<&str>) -> GhostEvent {
        GhostEvent {
            ts: 1, pid, ppid: 1, uid: 0, gid: 0, comm: "t".to_string(), event_type: ty.to_string(), priority: 1,
            path: path.map(|s| s.to_string()), flags: 0, score: 0, start_time_ns: 0, parent_start_time_ns: 0,
            exe: None, coalesced: None, platform_container: false, entropy: None, host_automation: None, exe_trusted: false, cmdline: None,
        }
    }

    fn count(v: &[GhostEvent]) -> u64 {
        v.iter().map(|e| e.coalesced.unwrap_or(1) as u64).sum()
    }

    #[test]
    fn first_passes_repeats_are_counted_and_flushed_by_the_sweep() {
        let mut c = Coalescer::new(Duration::from_millis(1000));
        let t0 = Instant::now();
        assert_eq!(c.push(ev(1, "accept4", None), t0).len(), 1);
        for i in 1..=5u64 {
            assert!(c.push(ev(1, "accept4", None), t0 + Duration::from_millis(10 * i)).is_empty());
        }
        assert!(c.sweep(t0 + Duration::from_millis(500)).is_empty());
        let out = c.sweep(t0 + Duration::from_millis(1200));
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].coalesced, Some(5));
    }

    #[test]
    fn next_event_after_the_window_flushes_the_summary_first() {
        let mut c = Coalescer::new(Duration::from_millis(1000));
        let t0 = Instant::now();
        c.push(ev(1, "recvmsg", None), t0);
        for i in 1..=3u64 {
            c.push(ev(1, "recvmsg", None), t0 + Duration::from_millis(i));
        }
        let out = c.push(ev(1, "recvmsg", None), t0 + Duration::from_millis(1500));
        assert_eq!(out.len(), 2);
        assert_eq!(out[0].coalesced, Some(3));
        assert_eq!(out[1].coalesced, None);
    }

    #[test]
    fn a_single_repeat_goes_out_as_a_plain_event() {
        let mut c = Coalescer::new(Duration::from_millis(1000));
        let t0 = Instant::now();
        c.push(ev(1, "socket", None), t0);
        assert!(c.push(ev(1, "socket", None), t0 + Duration::from_millis(5)).is_empty());
        let out = c.sweep(t0 + Duration::from_millis(1500));
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].coalesced, None);
    }

    #[test]
    fn different_pid_destination_or_type_never_share_a_window() {
        let mut c = Coalescer::new(Duration::from_millis(1000));
        let t0 = Instant::now();
        assert_eq!(c.push(ev(1, "connect", Some("1.1.1.1:53")), t0).len(), 1);
        assert_eq!(c.push(ev(2, "connect", Some("1.1.1.1:53")), t0).len(), 1);
        assert_eq!(c.push(ev(1, "connect", Some("2.2.2.2:80")), t0).len(), 1);
        assert_eq!(c.push(ev(1, "tcp_connect", Some("1.1.1.1:53")), t0).len(), 1);
    }

    #[test]
    fn other_types_always_pass_and_a_zero_window_disables_everything() {
        let mut c = Coalescer::new(Duration::from_millis(1000));
        let t0 = Instant::now();
        for _ in 0..5 {
            assert_eq!(c.push(ev(1, "exec", None), t0).len(), 1);
            assert_eq!(c.push(ev(1, "read", Some("/etc/passwd")), t0).len(), 1);
        }
        let mut off = Coalescer::new(Duration::ZERO);
        for _ in 0..5 {
            assert_eq!(off.push(ev(1, "accept4", None), t0).len(), 1);
        }
    }

    #[test]
    fn events_of_other_types_are_counted_not_coalesced() {
        let mut c = Coalescer::new(Duration::from_secs(1));
        let t0 = Instant::now();
        for _ in 0..3 {
            assert_eq!(c.push(ev(1, "openat", Some("/tmp/x")), t0).len(), 1);
        }
        assert_eq!(c.stats.ineligible, 3);
        assert_eq!(c.stats.passed, 0);
    }

    #[test]
    fn a_full_table_bypasses_instead_of_growing() {
        let mut c = Coalescer::with_limits(Duration::from_secs(1), 2);
        let t0 = Instant::now();
        c.push(ev(1, "accept4", None), t0);
        c.push(ev(2, "accept4", None), t0);
        assert_eq!(c.push(ev(3, "accept4", None), t0).len(), 1);
        assert_eq!(c.stats.bypassed, 1);
    }

    #[test]
    fn every_occurrence_is_accounted_for() {
        let mut c = Coalescer::new(Duration::from_millis(1000));
        let t0 = Instant::now();
        let (mut total_in, mut total_out) = (0u64, 0u64);
        let mut x: u64 = 12345;
        for i in 0..5000u64 {
            x = x.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
            let pid = ((x >> 33) % 6) as u32;
            let ty = ["accept4", "recvmsg", "connect", "exec"][((x >> 40) % 4) as usize];
            let path = if ty == "connect" { Some(["1.1.1.1:53", "2.2.2.2:80"][((x >> 45) % 2) as usize]) } else { None };
            let now = t0 + Duration::from_millis(i * 37);
            total_in += 1;
            total_out += count(&c.push(ev(pid, ty, path), now));
            total_out += count(&c.sweep(now));
        }
        total_out += count(&c.sweep(t0 + Duration::from_secs(3600)));
        assert_eq!(total_in, total_out);
    }
}

#[cfg(test)]
mod default_tests {
    use super::window_ms_from;

    #[test]
    fn default_is_on_at_one_second() {
        assert_eq!(window_ms_from(None), 1000);
    }

    #[test]
    fn zero_turns_it_off() {
        assert_eq!(window_ms_from(Some("0")), 0);
    }

    #[test]
    fn explicit_value_wins() {
        assert_eq!(window_ms_from(Some(" 250 ")), 250);
    }

    #[test]
    fn unparsable_falls_back_to_the_default() {
        assert_eq!(window_ms_from(Some("abc")), 1000);
    }
}
