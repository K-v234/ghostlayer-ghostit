//! Maps the agent's existing JSON events onto the protobuf contract.
use crate::outbox::Record;
use crate::pb::{Event, Priority, ProcessIdentity, UserSession};
use serde_json::Value;
use std::collections::HashMap;

/// Event types that take the critical lane (separate topic, drained first).
/// Name-based fallback only: the Linux agent does not emit most of these names; it routes by the
/// `lane=critical` tag (its critical ring buffer) or `severity=critical` (Windows), checked in `is_critical`.
pub const CRITICAL_TYPES: &[&str] = &[
    "ransomware", "privilege_escalation", "credential_dump", "auth_failure",
    "process_injection", "kernel_module_load", "log_tampering",
];

fn first_str<'a>(v: &'a Value, keys: &[&str]) -> Option<&'a str> {
    keys.iter().find_map(|k| v.get(*k).and_then(Value::as_str))
}
fn first_u64(v: &Value, keys: &[&str]) -> Option<u64> {
    keys.iter().find_map(|k| v.get(*k).and_then(Value::as_u64))
}

// Gateway validation limits (gateway/src/main.rs). Anything above them is clipped here
// so one oversized field never costs the whole event.
const MAX_ATTRS: usize = 64;
const MAX_KEY: usize = 64;
const MAX_VALUE: usize = 1024;
const MAX_EVENT_TYPE: usize = 64;
const MAX_COMM: usize = 256;
const MAX_EXE: usize = 4096;
const MAX_CMDLINE: usize = 8192;
const MAX_USER: usize = 256;

/// Clips to at most `max` bytes on a char boundary.
fn clip(mut s: String, max: usize) -> String {
    if s.len() > max {
        let mut n = max;
        while !s.is_char_boundary(n) { n -= 1; }
        s.truncate(n);
    }
    s
}

fn to_ns(x: f64) -> u64 {
    let ns = if x > 1e17 { x } else if x > 1e14 { x * 1e3 } else if x > 1e11 { x * 1e6 } else { x * 1e9 };
    ns as u64
}

pub fn is_critical(v: &Value) -> bool {
    // the agent marks events that came from its critical ring buffer with lane=critical
    if first_str(v, &["lane"]) == Some("critical") {
        return true;
    }
    let ty = first_str(v, &["event_type", "type"]).unwrap_or("");
    CRITICAL_TYPES.contains(&ty)
        || first_str(v, &["severity"]).map_or(false, |s| s.eq_ignore_ascii_case("critical"))
}

pub fn map_event(rec: &Record, platform: &str) -> Event {
    let v = &rec.event;
    let event_type = first_str(v, &["event_type", "type"]).unwrap_or("unknown").to_string();
    let time_ns = v
        .get("timestamp") // wall-clock seconds, if the producer supplies one
        .and_then(Value::as_f64)
        .map(to_ns)
        .filter(|t| *t > 0)
        .unwrap_or(rec.time_ns);

    let known = [
        "event_type", "type", "pid", "ppid", "comm", "process", "exe", "exe_path", "cmdline",
        "uid", "user", "username", "timestamp", "lane",
    ];
    let mut attributes = HashMap::new();
    let mut truncated: Vec<(String, usize)> = Vec::new();
    let mut dropped = 0usize;
    let mut nums: Vec<String> = Vec::new();
    let mut bools: Vec<String> = Vec::new();
    if let Some(obj) = v.as_object() {
        for (k, val) in obj {
            if known.contains(&k.as_str()) {
                continue;
            }
            let s = match val {
                Value::String(s) => s.clone(),
                Value::Null => continue,
                other => other.to_string(),
            };
            if attributes.len() >= MAX_ATTRS - 6 {
                dropped += 1; // keep room for the bookkeeping attributes below
                continue;
            }
            let key = clip(k.clone(), MAX_KEY);
            // attributes are strings on the wire; remember which were numbers/booleans
            if val.is_number() { nums.push(key.clone()); } else if val.is_boolean() { bools.push(key.clone()); }
            if s.len() > MAX_VALUE {
                truncated.push((key.clone(), s.len()));
            }
            attributes.insert(key, clip(s, MAX_VALUE));
        }
    }
    // record what was clipped so downstream knows the value is incomplete
    for (k, orig) in truncated.into_iter().take(3) {
        attributes.insert(clip(format!("{}_orig_len", k), MAX_KEY), orig.to_string());
    }
    if !nums.is_empty() {
        attributes.insert("_num".to_string(), clip(nums.join(","), MAX_VALUE));
    }
    if !bools.is_empty() {
        attributes.insert("_bool".to_string(), clip(bools.join(","), MAX_VALUE));
    }
    if dropped > 0 {
        attributes.insert("attrs_dropped".to_string(), dropped.to_string());
    }

    Event {
        schema_version: 1,
        tenant_id: String::new(),   // set by the gateway from the certificate
        endpoint_id: String::new(), // set by the gateway from the certificate
        agent_identity: String::new(),
        event_id: rec.event_id.clone(),
        boot_id: rec.boot_id.clone(),
        monotonic_sequence: rec.seq,
        event_time_ns: time_ns,
        ingest_time_ns: 0,
        source_platform: platform.to_string(),
        event_type: clip(event_type, MAX_EVENT_TYPE),
        priority: if is_critical(v) { Priority::Critical } else { Priority::Standard } as i32,
        process: Some(ProcessIdentity {
            pid: first_u64(v, &["pid"]).unwrap_or(0) as u32,
            start_time_ns: first_u64(v, &["start_time_ns"]).unwrap_or(0),
            ppid: first_u64(v, &["ppid"]).unwrap_or(0) as u32,
            parent_start_time_ns: first_u64(v, &["parent_start_time_ns"]).unwrap_or(0),
            comm: clip(first_str(v, &["comm", "process"]).unwrap_or("").to_string(), MAX_COMM),
            exe_path: clip(first_str(v, &["exe", "exe_path"]).unwrap_or("").to_string(), MAX_EXE),
            cmdline: clip(first_str(v, &["cmdline"]).unwrap_or("").to_string(), MAX_CMDLINE),
        }),
        user: Some(UserSession {
            uid: first_u64(v, &["uid"]).unwrap_or(0) as u32,
            user: clip(first_str(v, &["user", "username"]).unwrap_or("").to_string(), MAX_USER),
            session_id: String::new(),
        }),
        attributes,
        privacy_class: String::new(),
    }
}

#[cfg(test)]
mod loss_report_tests {
    use super::*;
    use serde_json::json;

    /// The agent's `telemetry_loss` notice (agent/rust/src/lossreport.rs) must take the durable lane: a lost-events report that
    /// can itself be dropped under pressure would hide exactly the pressure it reports.
    #[test]
    fn telemetry_loss_notice_takes_the_critical_lane_and_keeps_its_numbers() {
        let v = json!({"type": "telemetry_loss", "comm": "ghost-agent", "pid": 9, "uid": 0, "lane": "critical", "timestamp": 1.0e9,
                       "interval_s": 30, "ring_standard": 12, "channel_standard": 0, "critical_waits": 3, "cmdline": "new: ring_standard=12"});
        assert!(is_critical(&v));
        let rec = crate::outbox::Record { boot_id: "b".into(), seq: 1, event_id: "e".into(), time_ns: 1, event: v };
        let e = map_event(&rec, "linux");
        assert_eq!(e.event_type, "telemetry_loss");
        assert_eq!(e.priority, Priority::Critical as i32);
        assert_eq!(e.attributes.get("ring_standard").map(String::as_str), Some("12"));
        assert_eq!(e.attributes.get("critical_waits").map(String::as_str), Some("3"));
        assert_eq!(e.process.as_ref().map(|p| p.cmdline.as_str()), Some("new: ring_standard=12"), "the numbers must reach the stored args column");
    }
}
