//! Process start time for the event contract (Blueprint 05: PIDs are reused, so pid + start time identifies a process).
//! The value is nanoseconds since boot (/proc/PID/stat field 22 in clock ticks, USER_HZ = 100). Together with the event's
//! boot_id it is an exact, stable key; 0 means "unknown" (process already gone or /proc unreadable).
//! Read at capture time (the mapper runs later, when the PID may belong to someone else) and cached per PID with a short
//! TTL; the cache entry is dropped on exec/fork/clone/vfork/exit so a reused PID is read fresh. Bounded: cleared at CAP.
use std::collections::HashMap;
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

const NS_PER_TICK: u64 = 10_000_000; // 1e9 / USER_HZ (100)
const CAP: usize = 8192;
const TTL: Duration = Duration::from_secs(30);

/// Field 22 of a /proc/PID/stat line. comm (field 2) may contain spaces and ')', so cut after the LAST ')'.
pub fn parse_stat_start_ticks(stat: &str) -> Option<u64> {
    let tail = &stat[stat.rfind(')')? + 1..];
    tail.split_whitespace().nth(19)?.parse().ok() // tail starts at field 3, so field 22 is index 19
}

fn read_start_ns(pid: u32) -> Option<u64> {
    let s = std::fs::read_to_string(format!("/proc/{}/stat", pid)).ok()?;
    parse_stat_start_ticks(&s)?.checked_mul(NS_PER_TICK)
}

type Cache = Mutex<HashMap<u32, (u64, Instant)>>;
fn cache() -> &'static Cache {
    static C: OnceLock<Cache> = OnceLock::new();
    C.get_or_init(|| Mutex::new(HashMap::new()))
}

pub fn forget(pid: u32) {
    cache().lock().unwrap_or_else(|e| e.into_inner()).remove(&pid);
}

pub fn lookup(pid: u32) -> u64 {
    if pid == 0 {
        return 0;
    }
    {
        let g = cache().lock().unwrap_or_else(|e| e.into_inner());
        if let Some((v, t)) = g.get(&pid) {
            if t.elapsed() < TTL {
                return *v;
            }
        }
    }
    let v = read_start_ns(pid).unwrap_or(0);
    if v != 0 {
        let mut g = cache().lock().unwrap_or_else(|e| e.into_inner());
        if g.len() >= CAP {
            g.clear();
        }
        g.insert(pid, (v, Instant::now()));
    }
    v
}

#[cfg(test)]
mod proc_start_tests {
    use super::*;
    fn line(comm: &str) -> String {
        format!("42 ({}) S 1 {}987654 0 0", comm, "0 ".repeat(17))
    }
    #[test]
    fn parses_plain_and_odd_comm() {
        assert_eq!(parse_stat_start_ticks(&line("bash")), Some(987654));
        assert_eq!(parse_stat_start_ticks(&line("we ird) x")), Some(987654));
        assert_eq!(parse_stat_start_ticks(&line("a(b)c")), Some(987654));
    }
    #[test]
    fn rejects_garbage() {
        assert_eq!(parse_stat_start_ticks(""), None);
        assert_eq!(parse_stat_start_ticks("42 (x) S 1 2"), None);
        assert_eq!(parse_stat_start_ticks("no parens at all"), None);
    }
    #[test]
    fn ticks_convert_to_ns() {
        assert_eq!(987654u64 * NS_PER_TICK, 9_876_540_000_000);
    }
    #[test]
    fn own_process_is_known_and_stable() {
        let me = std::process::id();
        forget(me);
        let a = lookup(me);
        assert!(a > 0);
        assert_eq!(lookup(me), a);
        forget(me);
        assert_eq!(lookup(me), a); // re-read gives the same start time
    }
    #[test]
    fn unknown_pids_are_zero() {
        assert_eq!(lookup(0), 0);
        assert_eq!(lookup(4_000_000_000), 0);
    }
}
