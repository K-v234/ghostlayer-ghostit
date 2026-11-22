//! Actions the agent implements. Each is idempotent and bounded. Anything else is rejected before this point.
use crate::envelope::Envelope;
use crate::pb::Outcome;
use serde_json::json;
use std::time::Instant;

pub const SUPPORTED: &[&str] = &["ping", "report_status"];

pub fn execute(env: &Envelope, agent_version: &str, started: Instant) -> (i32, String) {
    match env.action_class.as_str() {
        "ping" => {
            let echo = match env.parameters.get("echo") {
                Some(serde_json::Value::String(s)) => s.clone(),
                Some(v) => v.to_string(),
                None => String::new(),
            };
            (Outcome::Succeeded as i32, json!({ "pong": echo }).to_string())
        }
        "report_status" => {
            let hostname = std::fs::read_to_string("/proc/sys/kernel/hostname").unwrap_or_default().trim().to_string();
            (
                Outcome::Succeeded as i32,
                json!({
                    "agent_version": agent_version,
                    "pid": std::process::id(),
                    "uptime_s": started.elapsed().as_secs(),
                    "hostname": hostname,
                    "platform": "linux",
                })
                .to_string(),
            )
        }
        other => (Outcome::Rejected as i32, json!({ "reason": "unsupported_action", "action": other }).to_string()),
    }
}
