//! Maps the agent's existing JSON events onto the protobuf contract.
use crate::outbox::Record;
use crate::pb::{Event, Priority, ProcessIdentity, UserSession};
use serde_json::Value;
use std::collections::HashMap;

/// Event types that take the critical lane (separate topic, drained first).
/// Adjust to the agent's real type names.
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
        .get("timestamp")
        .or_else(|| v.get("ts"))
        .and_then(Value::as_f64)
        .map(to_ns)
        .filter(|t| *t > 0)
        .unwrap_or(rec.time_ns);

    let known = [
        "event_type", "type", "pid", "ppid", "comm", "process", "exe", "exe_path", "cmdline",
        "uid", "user", "username", "timestamp", "ts", "lane",
    ];
    let mut attributes = HashMap::new();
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
            attributes.insert(k.clone(), s);
        }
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
        event_type,
        priority: if is_critical(v) { Priority::Critical } else { Priority::Standard } as i32,
        process: Some(ProcessIdentity {
            pid: first_u64(v, &["pid"]).unwrap_or(0) as u32,
            start_time_ns: 0,
            ppid: first_u64(v, &["ppid"]).unwrap_or(0) as u32,
            parent_start_time_ns: 0,
            comm: first_str(v, &["comm", "process"]).unwrap_or("").to_string(),
            exe_path: first_str(v, &["exe", "exe_path"]).unwrap_or("").to_string(),
            cmdline: first_str(v, &["cmdline"]).unwrap_or("").to_string(),
        }),
        user: Some(UserSession {
            uid: first_u64(v, &["uid"]).unwrap_or(0) as u32,
            user: first_str(v, &["user", "username"]).unwrap_or("").to_string(),
            session_id: String::new(),
        }),
        attributes,
        privacy_class: String::new(),
    }
}
