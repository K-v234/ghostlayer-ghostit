//! Loss report (AG-01): telemetry the agent lost is told to the platform, not only written to the local log.
//!
//! Three places can lose events before they leave the endpoint: the kernel ring buffers (the reader was too slow), the in-agent
//! standard channel (full, the event is dropped) and the critical channel (full, the reader waits and the kernel ring then fills).
//! Each already counted its losses and logged them locally. A server that sees only the log of a healthy-looking endpoint cannot
//! tell that the endpoint is going blind (an attacker flooding the host can cause exactly that), so every INTERVAL the agent
//! compares the counters with the last report and, if any moved, sends one `telemetry_loss` event on the critical (fsynced) lane.
//! Nothing is sent while nothing is lost.
use serde_json::{json, Value};
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tracing::{info, warn};

/// Kernel ring overflow totals (index 0 = critical ring, 1 = standard ring), stored by the event loop each time it reads the map.
pub static RING: [AtomicU64; 2] = [AtomicU64::new(0), AtomicU64::new(0)];

#[derive(Clone, Copy, Default, PartialEq, Debug)]
pub struct Totals {
    pub ring_critical: u64,
    pub ring_standard: u64,
    pub channel_standard: u64,
    pub critical_waits: u64,
}

impl Totals {
    pub fn current() -> Totals {
        let (channel_standard, critical_waits) = crate::events::channel_loss_totals();
        Totals { ring_critical: RING[0].load(Relaxed), ring_standard: RING[1].load(Relaxed), channel_standard, critical_waits }
    }
    pub fn is_zero(&self) -> bool {
        *self == Totals::default()
    }
}

/// New losses since `last`. A counter that went DOWN was reset (a new BPF session after a collector restart): its new value is
/// all new loss.
pub fn since(now: &Totals, last: &Totals) -> Totals {
    let d = |n: u64, l: u64| if n >= l { n - l } else { n };
    Totals {
        ring_critical: d(now.ring_critical, last.ring_critical),
        ring_standard: d(now.ring_standard, last.ring_standard),
        channel_standard: d(now.channel_standard, last.channel_standard),
        critical_waits: d(now.critical_waits, last.critical_waits),
    }
}

/// The event for the platform. `lane: critical` sends it through the durable lane (see sender/src/mapper.rs); the numbers become
/// event attributes.
pub fn event(new: &Totals, total: &Totals, interval_s: u64, pid: u32, now_secs: f64) -> Value {
    // The platform table has no column for free attributes, but it stores a process's command line (`args`), so the numbers also
    // travel as one readable text there (found live on 25 Dec 2026: the event arrived, its numbers were not stored).
    let cmdline = format!(
        "new: ring_critical={} ring_standard={} channel_standard={} critical_waits={} in {}s | totals: ring_critical={} ring_standard={} channel_standard={} critical_waits={}",
        new.ring_critical, new.ring_standard, new.channel_standard, new.critical_waits, interval_s,
        total.ring_critical, total.ring_standard, total.channel_standard, total.critical_waits
    );
    json!({
        "type": "telemetry_loss", "comm": "ghost-agent", "pid": pid, "uid": 0, "lane": "critical", "timestamp": now_secs,
        "cmdline": cmdline,
        "interval_s": interval_s,
        "ring_critical": new.ring_critical, "ring_standard": new.ring_standard,
        "channel_standard": new.channel_standard, "critical_waits": new.critical_waits,
        "ring_critical_total": total.ring_critical, "ring_standard_total": total.ring_standard,
        "channel_standard_total": total.channel_standard, "critical_waits_total": total.critical_waits,
    })
}

/// One tick: Some(event) when something was lost since the last report (and `last` is moved up), None otherwise.
pub fn next_report(last: &mut Totals, now: Totals, interval_s: u64, pid: u32, now_secs: f64) -> Option<Value> {
    let new = since(&now, last);
    if new.is_zero() {
        *last = now; // keeps a reset counter from hiding later losses
        return None;
    }
    *last = now;
    Some(event(&new, &now, interval_s, pid, now_secs))
}

/// Start the reporter thread. Off with GHOST_LOSS_REPORT=0; GHOST_LOSS_REPORT_SECS sets the interval (default 30, 5 to 3600).
pub fn spawn(outbox: Arc<ghostit_sender::outbox::Outbox>) {
    if std::env::var("GHOST_LOSS_REPORT").map(|v| v == "0").unwrap_or(false) {
        info!("telemetry loss report disabled (GHOST_LOSS_REPORT=0)");
        return;
    }
    let secs = std::env::var("GHOST_LOSS_REPORT_SECS").ok().and_then(|v| v.trim().parse::<u64>().ok()).unwrap_or(30).clamp(5, 3600);
    let started = std::thread::Builder::new().name("loss-report".into()).spawn(move || {
        let mut last = Totals::current();
        loop {
            std::thread::sleep(Duration::from_secs(secs));
            let now_secs = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs_f64()).unwrap_or(0.0);
            if let Some(ev) = next_report(&mut last, Totals::current(), secs, std::process::id(), now_secs) {
                warn!(interval_s = secs, "telemetry was lost on this endpoint; reporting it to the platform");
                crate::grpc_transport::push(&outbox, ev);
            }
        }
    });
    if let Err(e) = started {
        warn!(error = %e, "telemetry loss report could not start; losses stay visible only in the local log");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn t(rc: u64, rs: u64, cs: u64, cw: u64) -> Totals {
        Totals { ring_critical: rc, ring_standard: rs, channel_standard: cs, critical_waits: cw }
    }

    #[test]
    fn nothing_lost_sends_nothing() {
        let mut last = t(0, 0, 0, 0);
        assert!(next_report(&mut last, t(0, 0, 0, 0), 30, 7, 1.0).is_none());
        let mut last = t(5, 6, 7, 8);
        assert!(next_report(&mut last, t(5, 6, 7, 8), 30, 7, 1.0).is_none(), "old losses are not reported again");
    }

    #[test]
    fn reports_only_the_new_losses_and_the_totals() {
        let mut last = t(0, 100, 50, 0);
        let ev = next_report(&mut last, t(0, 130, 50, 4), 30, 7, 12.5).expect("moved");
        assert_eq!(ev["type"], "telemetry_loss");
        assert_eq!(ev["lane"], "critical");
        assert_eq!(ev["ring_standard"], 30);
        assert_eq!(ev["critical_waits"], 4);
        assert_eq!(ev["ring_critical"], 0);
        assert_eq!(ev["channel_standard"], 0);
        assert_eq!(ev["ring_standard_total"], 130);
        assert_eq!(ev["timestamp"], 12.5);
        let c = ev["cmdline"].as_str().unwrap();
        assert!(c.contains("new: ring_critical=0 ring_standard=30 channel_standard=0 critical_waits=4 in 30s"), "{c}");
        assert!(c.contains("totals: ring_critical=0 ring_standard=130 channel_standard=50 critical_waits=4"), "{c}");
        assert_eq!(last, t(0, 130, 50, 4));
        assert!(next_report(&mut last, t(0, 130, 50, 4), 30, 7, 13.0).is_none(), "the same losses are never sent twice");
    }

    #[test]
    fn a_reset_counter_counts_as_new_loss_and_later_losses_are_not_hidden() {
        // the BPF session restarted: the kernel map starts again from zero
        let mut last = t(1000, 1000, 0, 0);
        let ev = next_report(&mut last, t(3, 0, 0, 0), 30, 7, 1.0).expect("3 new critical-ring drops");
        assert_eq!(ev["ring_critical"], 3);
        assert_eq!(ev["ring_standard"], 0);
        assert_eq!(last, t(3, 0, 0, 0));
        let ev = next_report(&mut last, t(3, 9, 0, 0), 30, 7, 2.0).expect("9 more on the other ring");
        assert_eq!(ev["ring_standard"], 9);
        assert_eq!(ev["ring_critical"], 0);
    }

    #[test]
    fn a_reset_to_zero_is_quiet_but_resets_the_baseline() {
        let mut last = t(1000, 0, 0, 0);
        assert!(next_report(&mut last, t(0, 0, 0, 0), 30, 7, 1.0).is_none());
        assert_eq!(last, t(0, 0, 0, 0));
        assert!(next_report(&mut last, t(2, 0, 0, 0), 30, 7, 2.0).is_some(), "a drop after the reset is reported");
    }
}
