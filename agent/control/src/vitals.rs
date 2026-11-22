//! Shared, lock-free view of the eBPF collector. The event loop publishes into it; the command channel reads it
//! (report_status, probe_collector) and asks it to restart (restart_collector).
//!
//! `stop_requested` also carries a debug-build-only fault injector (GHOST_FAULT_DETACH_AFTER_S) that makes the
//! collector disappear exactly once, so self-healing can be exercised against a real instrumentation loss.
//! It is compiled out of release builds.
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering::SeqCst};
use std::time::{SystemTime, UNIX_EPOCH};

const RESTART_MIN_INTERVAL_S: u64 = 60;

pub struct Vitals {
    attached: AtomicU32,
    up: AtomicBool,
    stop: AtomicBool,
    restart: AtomicBool,
    generation: AtomicU32,
    events: AtomicU64,
    last_event_unix: AtomicU64,
    last_restart_unix: AtomicU64,
    first_start_unix: AtomicU64,
    fault_fired: AtomicBool,
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Snapshot {
    pub up: bool,
    pub attached: u32,
    pub generation: u32,
    pub events: u64,
    pub last_event_age_s: Option<u64>,
}

pub static VITALS: Vitals = Vitals::new();

fn now_unix() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

impl Vitals {
    pub const fn new() -> Self {
        Self {
            attached: AtomicU32::new(0),
            up: AtomicBool::new(false),
            stop: AtomicBool::new(false),
            restart: AtomicBool::new(false),
            generation: AtomicU32::new(0),
            events: AtomicU64::new(0),
            last_event_unix: AtomicU64::new(0),
            last_restart_unix: AtomicU64::new(0),
            first_start_unix: AtomicU64::new(0),
            fault_fired: AtomicBool::new(false),
        }
    }

    /// The ring buffer is built and polling: the collector is really running.
    pub fn collector_started(&self, attached: u32) {
        self.attached.store(attached, SeqCst);
        self.generation.fetch_add(1, SeqCst);
        let _ = self.first_start_unix.compare_exchange(0, now_unix(), SeqCst, SeqCst);
        self.up.store(true, SeqCst);
    }

    /// The polling session ended and its programs are detached.
    pub fn collector_exited(&self) {
        self.up.store(false, SeqCst);
        self.attached.store(0, SeqCst);
    }

    /// One event made it all the way from the kernel to the forwarder.
    pub fn note_event(&self) {
        self.events.fetch_add(1, SeqCst);
        self.last_event_unix.store(now_unix(), SeqCst);
    }

    /// Polled by the BPF thread every ~100 ms.
    pub fn stop_requested(&self) -> bool {
        #[cfg(debug_assertions)]
        self.maybe_inject_fault();
        self.stop.load(SeqCst)
    }

    #[cfg(debug_assertions)]
    fn maybe_inject_fault(&self) {
        let after: u64 = match std::env::var("GHOST_FAULT_DETACH_AFTER_S").ok().and_then(|v| v.parse().ok()) {
            Some(a) => a,
            None => return,
        };
        let first = self.first_start_unix.load(SeqCst);
        if first != 0 && now_unix() >= first + after && !self.fault_fired.swap(true, SeqCst) {
            tracing::warn!(after_s = after, "FAULT INJECTION (debug build): detaching the collector once");
            self.stop.store(true, SeqCst); // stop without a restart request: nothing brings it back by itself
        }
    }

    pub fn clear_stop(&self) {
        self.stop.store(false, SeqCst);
    }

    /// Ask the event loop to detach and re-attach. Refused if the last restart was less than a minute ago.
    pub fn request_restart(&self) -> Result<(), &'static str> {
        let now = now_unix();
        let last = self.last_restart_unix.load(SeqCst);
        if last != 0 && now < last + RESTART_MIN_INTERVAL_S {
            return Err("restart_rate_limited");
        }
        self.last_restart_unix.store(now, SeqCst);
        self.restart.store(true, SeqCst);
        self.stop.store(true, SeqCst);
        Ok(())
    }

    pub fn take_restart_request(&self) -> bool {
        self.restart.swap(false, SeqCst)
    }

    pub fn collector_up(&self) -> bool {
        self.up.load(SeqCst)
    }

    pub fn snapshot(&self) -> Snapshot {
        let last = self.last_event_unix.load(SeqCst);
        Snapshot {
            up: self.up.load(SeqCst),
            attached: self.attached.load(SeqCst),
            generation: self.generation.load(SeqCst),
            events: self.events.load(SeqCst),
            last_event_age_s: if last == 0 { None } else { Some(now_unix().saturating_sub(last)) },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lifecycle_is_reflected_in_the_snapshot() {
        let v = Vitals::new();
        assert_eq!(v.snapshot(), Snapshot { up: false, attached: 0, generation: 0, events: 0, last_event_age_s: None });
        v.collector_started(49);
        v.note_event();
        let s = v.snapshot();
        assert!(s.up && s.attached == 49 && s.generation == 1 && s.events == 1 && s.last_event_age_s == Some(0));
        v.collector_exited();
        let s = v.snapshot();
        assert!(!s.up && s.attached == 0 && s.generation == 1);
        v.collector_started(49);
        assert_eq!(v.snapshot().generation, 2);
    }

    #[test]
    fn restart_is_rate_limited_and_sets_the_stop_flag() {
        let v = Vitals::new();
        assert!(!v.stop_requested());
        assert_eq!(v.request_restart(), Ok(()));
        assert!(v.stop_requested() && v.take_restart_request() && !v.take_restart_request());
        assert_eq!(v.request_restart(), Err("restart_rate_limited"));
        v.clear_stop();
        assert!(!v.stop_requested());
    }
}
