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

/// Canonical event name shared by Linux and Windows (WI-ID-04). The wire `event_type` is NOT changed: existing rules read the
/// original spelling. Consumers that want one name for both platforms read the `canonical_type` attribute instead.
/// Unknown names are returned unchanged, so nothing is hidden by the mapping. Several native names can share a canonical one
/// (fork, vfork and clone are all process_fork): the native name stays in `event_type`, so no difference is lost.
pub fn canonical_type(original: &str) -> &str {
    match original {
        "exec" | "execve" | "process_exec" => "process_exec",
        "exit" | "process_exit" => "process_exit",
        "connect" | "tcp_connect" | "net_connect" => "net_connect",
        "open" | "file_open" => "file_open",
        "write" | "file_write" => "file_write",
        "rename" | "file_rename" => "file_rename",
        "unlink" | "file_delete" => "file_delete",
        // Names defined in telemetry/type_defs.py (Ghost Event Contract v1). Generated from that table; a test keeps the two equal.
        "fork" | "vfork" | "clone" => "process_fork",
        "prctl" => "process_control",
        "ptrace" => "process_trace",
        "setuid" | "setgid" | "setreuid" | "setregid" => "credential_change",
        "capset" => "capability_change",
        "cap_check" => "capability_check",
        "setns" => "namespace_change",
        "mmap_exec" | "memory_exec" => "memory_exec_map",
        "mprotect" => "memory_protect",
        "openat2" => "file_open",
        "lsm_open" => "file_open_hook",
        "inode_perm" => "file_permission_check",
        "read" => "file_read",
        "chmod" | "chown" => "file_attr_change",
        "entropy_read" => "random_device_open",
        "perf_open" => "perf_event_open",
        "socket" => "net_socket_create",
        "bind" => "net_bind",
        "listen" => "net_listen",
        "accept" | "accept4" | "tcp_accept" => "net_accept",
        "tcp_close" => "net_close",
        "sendto" | "sendmsg" | "udp_send" => "net_send",
        "recvfrom" | "recvmsg" | "udp_recv" => "net_recv",
        "tls_client_hello" => "net_tls_client_hello",
        "kill" | "tgkill" => "signal_send",
        "dup2" | "dup3" => "fd_duplicate",
        "heartbeat" => "agent_heartbeat",
        "coverage_report" => "agent_coverage_report",
        "rate_limited" => "agent_rate_summary",
        "telemetry_loss" => "agent_loss_report",
        other => other,
    }
}

/// Process and user fields the producer did not supply, in a fixed order. `pid`, `ppid` and `uid` are absent when the key is missing, null or
/// not a number (a literal 0 can be real: uid 0 is root). A start time of 0 is never a real start, so it counts as absent too. The agent's
/// log-derived `auth_failure` event writes fixed placeholder 0 values for `pid` and `uid`; those are reported absent as well.
pub fn absent_fields(v: &Value, event_type: &str) -> Vec<&'static str> {
    let mut out = Vec::new();
    for (name, key, zero_is_absent) in [("pid", "pid", false), ("ppid", "ppid", false), ("uid", "uid", false),
                                        ("start_time_ns", "start_time_ns", true), ("parent_start_time_ns", "parent_start_time_ns", true)] {
        let placeholder = event_type == "auth_failure" && (name == "pid" || name == "uid");
        match first_u64(v, &[key]) {
            None => out.push(name),
            Some(0) if zero_is_absent || placeholder => out.push(name),
            Some(_) if placeholder => out.push(name),
            Some(_) => {}
        }
    }
    out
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
            if attributes.len() >= MAX_ATTRS - 7 {
                dropped += 1; // keep room for the bookkeeping attributes below (incl. absent_fields)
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
    // Ghost Event Contract v1: the wire fields below are plain numbers, so a value the producer did not send arrives as 0, the same as a real 0
    // (uid 0 is root). Say which ones were not sent; the values themselves are unchanged. Not detectable here: a producer that writes a 0
    // for an unknown value (then only the per-type notes in telemetry/type_defs.py help).
    attributes.remove("absent_fields"); // only the mapper states this; a producer cannot
    let absent = absent_fields(v, &event_type);
    if !absent.is_empty() {
        attributes.insert("absent_fields".to_string(), absent.join(","));
    }
    // WI-ID-04: one platform-neutral name next to the untouched original (`event_type`)
    attributes.insert("canonical_type".to_string(), canonical_type(&event_type).to_string());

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

#[cfg(test)]
mod canonical_type_tests {
    use super::*;
    use serde_json::json;

    fn map(ty: &str, platform: &str) -> Event {
        let rec = crate::outbox::Record { boot_id: "b".into(), seq: 1, event_id: "e".into(), time_ns: 1, event: json!({"type": ty, "pid": 1}) };
        map_event(&rec, platform)
    }

    /// Golden table: every name either platform emits today maps to one canonical name, and the wire `event_type` stays as sent.
    #[test]
    fn both_platforms_share_canonical_names_and_the_original_is_untouched() {
        let golden = [
            ("exec", "linux", "process_exec"), ("process_exec", "windows", "process_exec"),
            ("exit", "linux", "process_exit"), ("process_exit", "windows", "process_exit"),
            ("connect", "linux", "net_connect"), ("net_connect", "windows", "net_connect"),
            ("open", "linux", "file_open"), ("file_open", "windows", "file_open"),
            ("write", "linux", "file_write"), ("file_write", "windows", "file_write"),
            ("rename", "linux", "file_rename"), ("file_rename", "windows", "file_rename"),
            ("unlink", "linux", "file_delete"), ("file_delete", "windows", "file_delete"),
        ];
        for (orig, plat, canon) in golden {
            let e = map(orig, plat);
            assert_eq!(e.event_type, orig, "wire event_type must stay as sent");
            assert_eq!(e.attributes.get("canonical_type").map(String::as_str), Some(canon), "{orig} on {plat}");
        }
    }

    #[test]
    fn unknown_names_pass_through_unchanged_never_hidden() {
        for ty in ["canary_hit", "process_injection", "entropy_canary", "something_new"] {
            let e = map(ty, "linux");
            assert_eq!(e.attributes.get("canonical_type").map(String::as_str), Some(ty));
        }
    }

    #[test]
    fn contract_v1_names_map_to_their_canonical_type() {
        for (orig, canon) in [("setuid", "credential_change"), ("vfork", "process_fork"), ("clone", "process_fork"), ("mmap_exec", "memory_exec_map"),
                              ("memory_exec", "memory_exec_map"), ("listen", "net_listen"), ("net_listen", "net_listen"), ("openat2", "file_open"),
                              ("tcp_accept", "net_accept"), ("telemetry_loss", "agent_loss_report"), ("heartbeat", "agent_heartbeat")] {
            let e = map(orig, "linux");
            assert_eq!(e.event_type, orig, "wire event_type must stay as sent");
            assert_eq!(e.attributes.get("canonical_type").map(String::as_str), Some(canon), "{orig}");
        }
    }

    fn absent(ty: &str, ev: serde_json::Value) -> Option<String> {
        let mut v = ev;
        v["type"] = json!(ty);
        let rec = crate::outbox::Record { boot_id: "b".into(), seq: 1, event_id: "e".into(), time_ns: 1, event: v };
        map_event(&rec, "linux").attributes.get("absent_fields").cloned()
    }

    #[test]
    fn absent_fields_names_what_the_producer_did_not_send_and_keeps_the_values() {
        assert_eq!(absent("open", json!({})).as_deref(), Some("pid,ppid,uid,start_time_ns,parent_start_time_ns"));
        assert_eq!(absent("open", json!({"pid": 5, "ppid": 1, "uid": 1000, "start_time_ns": 9, "parent_start_time_ns": 8})), None);
        // a real zero uid (root) and a real zero ppid are present, not absent
        assert_eq!(absent("open", json!({"pid": 5, "ppid": 0, "uid": 0, "start_time_ns": 9, "parent_start_time_ns": 8})), None);
        // a start time of 0 is never real: absent
        assert_eq!(absent("open", json!({"pid": 5, "ppid": 1, "uid": 0, "start_time_ns": 0, "parent_start_time_ns": 0})).as_deref(),
                   Some("start_time_ns,parent_start_time_ns"));
        // null and non-numbers count as not sent
        assert_eq!(absent("open", json!({"pid": null, "ppid": "x", "uid": 1, "start_time_ns": 1, "parent_start_time_ns": 1})).as_deref(), Some("pid,ppid"));
        // the wire values are unchanged (still 0) so nothing that reads them today moves
        let rec = crate::outbox::Record { boot_id: "b".into(), seq: 1, event_id: "e".into(), time_ns: 1, event: json!({"type": "open"}) };
        let e = map_event(&rec, "linux");
        assert_eq!(e.process.as_ref().map(|p| (p.pid, p.ppid, p.start_time_ns)), Some((0, 0, 0)));
        assert_eq!(e.user.as_ref().map(|u| u.uid), Some(0));
    }

    #[test]
    fn auth_failure_placeholder_zeros_are_reported_absent() {
        let ev = json!({"comm": "sshd", "pid": 0, "uid": 0, "daddr": "1.2.3.4", "args": "root", "timestamp": 1.0e9});
        let a = absent("auth_failure", ev).unwrap();
        assert!(a.starts_with("pid,ppid,uid"), "{a}");
        // the same numbers on another type are real zeros
        assert_eq!(absent("open", json!({"pid": 0, "ppid": 0, "uid": 0, "start_time_ns": 1, "parent_start_time_ns": 1})), None);
        // even a non-zero placeholder value on auth_failure is not an observed process
        assert!(absent("auth_failure", json!({"pid": 7, "uid": 0, "ppid": 1, "start_time_ns": 1, "parent_start_time_ns": 1})).unwrap().starts_with("pid,uid"));
    }

    #[test]
    fn a_producer_cannot_pre_set_absent_fields() {
        let rec = crate::outbox::Record { boot_id: "b".into(), seq: 1, event_id: "e".into(), time_ns: 1,
            event: json!({"type": "open", "pid": 1, "ppid": 1, "uid": 1, "start_time_ns": 1, "parent_start_time_ns": 1, "absent_fields": "pid"}) };
        assert_eq!(map_event(&rec, "linux").attributes.get("absent_fields"), None, "nothing is missing, so nothing is claimed");
        let rec = crate::outbox::Record { boot_id: "b".into(), seq: 1, event_id: "e".into(), time_ns: 1,
            event: json!({"type": "open", "pid": 1, "uid": 1, "start_time_ns": 1, "parent_start_time_ns": 1, "absent_fields": "pid"}) };
        assert_eq!(map_event(&rec, "linux").attributes.get("absent_fields").map(String::as_str), Some("ppid"), "the mapper's own statement wins");
    }

    #[test]
    fn a_producer_cannot_pre_set_canonical_type() {
        let rec = crate::outbox::Record { boot_id: "b".into(), seq: 1, event_id: "e".into(), time_ns: 1,
            event: json!({"type": "exec", "canonical_type": "file_open"}) };
        assert_eq!(map_event(&rec, "linux").attributes.get("canonical_type").map(String::as_str), Some("process_exec"));
    }
}
