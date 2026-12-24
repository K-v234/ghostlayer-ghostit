//! Actions the agent implements. Each is idempotent and bounded. Anything else is rejected before this point.
//!   ping              echo (functional round trip through the command channel)
//!   report_status     agent facts, collector vitals, binary digest (self-reported evidence)
//!   probe_collector   run a harmless process and see whether the collector observes events: separates a quiet
//!                     machine from a broken collector
//!   restart_collector detach and re-attach the eBPF programs, then prove it with a fresh probe
//!   isolate_network / release_isolation  nftables isolation that keeps the management path open (see isolation.rs)
use crate::envelope::Envelope;
use crate::pb::Outcome;
use crate::vitals::{Vitals, VITALS};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::sync::OnceLock;
use std::time::{Duration, Instant};

#[cfg(target_os = "linux")]
pub const SUPPORTED: &[&str] = &["ping", "report_status", "probe_collector", "restart_collector", "isolate_network", "release_isolation"];
// Windows: check-in, status and network isolation (Windows Firewall block rules, see fwrules.rs). There is no collector link
// (restart/probe) in this build, so those actions are refused before they reach the executor (see execute_with).
#[cfg(windows)]
pub const SUPPORTED: &[&str] = &["ping", "report_status", "isolate_network", "release_isolation"];
#[cfg(not(any(target_os = "linux", windows)))]
pub const SUPPORTED: &[&str] = &["ping", "report_status", "probe_collector", "restart_collector"];

const COMEBACK_WAIT: Duration = Duration::from_secs(15);
const PROBE_WAIT: Duration = Duration::from_secs(5);

fn binary_sha256() -> &'static str {
    static H: OnceLock<String> = OnceLock::new();
    H.get_or_init(|| {
        #[cfg(target_os = "linux")]
        let read = std::fs::read("/proc/self/exe");
        #[cfg(not(target_os = "linux"))]
        let read = std::env::current_exe().and_then(std::fs::read);
        match read {
            Ok(b) => hex::encode(Sha256::digest(&b)),
            Err(_) => String::new(),
        }
    })
}

/// The machine's name: the kernel hostname on Linux, the COMPUTERNAME environment variable on Windows (always set for services).
pub fn hostname() -> String {
    #[cfg(target_os = "linux")]
    {
        std::fs::read_to_string("/proc/sys/kernel/hostname").unwrap_or_default().trim().to_string()
    }
    #[cfg(not(target_os = "linux"))]
    {
        std::env::var("COMPUTERNAME").or_else(|_| std::env::var("HOSTNAME")).unwrap_or_default().trim().to_string()
    }
}

/// "linux" or "windows" (what the dashboard shows and what the server stores).
pub fn platform() -> &'static str {
    std::env::consts::OS
}

fn collector_json(v: &Vitals) -> Value {
    let s = v.snapshot();
    json!({ "up": s.up, "attached": s.attached, "generation": s.generation, "events_total": s.events, "last_event_age_s": s.last_event_age_s })
}

/// Run a harmless process and wait for the collector to report any new event.
async fn probe(v: &Vitals, wait: Duration) -> bool {
    let s = v.snapshot();
    if !s.up {
        return false;
    }
    let before = s.events;
    let _ = std::process::Command::new("true").status();
    let end = Instant::now() + wait;
    while Instant::now() < end {
        if v.snapshot().events > before {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    false
}

pub async fn execute(env: &Envelope, agent_version: &str, started: Instant) -> (i32, String) {
    execute_with(env, agent_version, started, &VITALS).await
}

pub async fn execute_with(env: &Envelope, agent_version: &str, started: Instant, v: &Vitals) -> (i32, String) {
    let ok = Outcome::Succeeded as i32;
    // Defence in depth: whatever the envelope check let through, never run an action this platform does not list.
    if !SUPPORTED.contains(&env.action_class.as_str()) {
        return (Outcome::Rejected as i32, json!({ "reason": "unsupported_action", "action": env.action_class }).to_string());
    }
    match env.action_class.as_str() {
        "ping" => {
            let echo = match env.parameters.get("echo") {
                Some(Value::String(s)) => s.clone(),
                Some(x) => x.to_string(),
                None => String::new(),
            };
            (ok, json!({ "pong": echo }).to_string())
        }
        "report_status" => {
            #[cfg(any(target_os = "linux", windows))]
            let isolation = tokio::task::spawn_blocking(|| crate::isolation::Isolation::from_env().status()).await.unwrap_or(Value::Null);
            #[cfg(not(any(target_os = "linux", windows)))]
            let isolation = json!({ "supported": false });
            (
            ok,
            json!({
                "agent_version": agent_version,
                "pid": std::process::id(),
                "uptime_s": started.elapsed().as_secs(),
                "hostname": hostname(),
                "platform": platform(),
                "collector": collector_json(v),
                "binary_sha256": binary_sha256(),
                "isolation": isolation,
            })
            .to_string(),
            )
        }
        "isolate_network" | "release_isolation" => {
            let (id, params, release) = (env.command_id.clone(), env.parameters.clone(), env.action_class == "release_isolation");
            let now = chrono::Utc::now().timestamp();
            let run = tokio::task::spawn_blocking(move || {
                let iso = crate::isolation::Isolation::from_env();
                if release { iso.release(&id, &params, now) } else { iso.isolate(&id, &params, now) }
            });
            run.await.unwrap_or_else(|_| (Outcome::Failed as i32, json!({ "reason": "internal_error" }).to_string()))
        }
        "probe_collector" => {
            let seen = probe(v, PROBE_WAIT).await;
            let s = v.snapshot();
            (ok, json!({ "collector_up": s.up, "attached": s.attached, "generation": s.generation, "probe_event_seen": seen }).to_string())
        }
        "restart_collector" => {
            let before = v.snapshot();
            if let Err(reason) = v.request_restart() {
                return (Outcome::Failed as i32, json!({ "reason": reason, "restarted": false }).to_string());
            }
            let end = Instant::now() + COMEBACK_WAIT;
            loop {
                let s = v.snapshot();
                if s.up && s.generation > before.generation {
                    break;
                }
                if Instant::now() >= end {
                    return (
                        Outcome::Failed as i32,
                        json!({ "reason": "collector_did_not_come_back", "restarted": true, "generation": s.generation }).to_string(),
                    );
                }
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
            let seen = probe(v, PROBE_WAIT).await;
            let s = v.snapshot();
            let result = json!({
                "restarted": true, "generation": s.generation, "generation_before": before.generation,
                "attached": s.attached, "probe_event_seen": seen,
            })
            .to_string();
            (if seen { ok } else { Outcome::Failed as i32 }, result)
        }
        other => (Outcome::Rejected as i32, json!({ "reason": "unsupported_action", "action": other }).to_string()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    fn env(action: &str) -> Envelope {
        serde_json::from_str(&format!(
            r#"{{"v":1,"command_id":"c","tenant_id":"t","endpoint_id":"e","action_class":"{action}","parameters":{{"echo":"x"}},"created_at":"2026-01-01T00:00:00Z","not_before":"2026-01-01T00:00:00Z","expires_at":"2026-01-01T00:15:00Z","policy_version":0,"actor":"a","idempotency_key":"","verification":[],"signer":"s"}}"#
        ))
        .unwrap()
    }
    fn js(r: &(i32, String)) -> Value {
        serde_json::from_str(&r.1).unwrap()
    }

    /// Stands in for the agent's event loop: restarts the collector when asked and emits events while it is up.
    fn fake_event_loop(v: Arc<Vitals>, emit_events: bool) {
        tokio::spawn(async move {
            loop {
                if v.take_restart_request() {
                    v.collector_exited();
                    tokio::time::sleep(Duration::from_millis(200)).await;
                    v.clear_stop();
                    v.collector_started(49);
                }
                if emit_events && v.collector_up() {
                    v.note_event();
                }
                tokio::time::sleep(Duration::from_millis(40)).await;
            }
        });
    }

    #[tokio::test]
    async fn report_status_carries_collector_vitals_and_binary_digest() {
        let v = Vitals::new();
        v.collector_started(49);
        let r = execute_with(&env("report_status"), "9.9", Instant::now(), &v).await;
        let j = js(&r);
        assert_eq!((r.0, j["agent_version"].as_str()), (Outcome::Succeeded as i32, Some("9.9")));
        assert_eq!((j["collector"]["up"].as_bool(), j["collector"]["attached"].as_u64()), (Some(true), Some(49)));
        assert_eq!(j["binary_sha256"].as_str().unwrap().len(), 64);
    }

    #[tokio::test]
    async fn isolation_actions_need_a_fencing_token() {
        let v = Vitals::new();
        for a in ["isolate_network", "release_isolation"] {
            let r = execute_with(&env(a), "1", Instant::now(), &v).await;
            assert_eq!((r.0, js(&r)["reason"].as_str()), (Outcome::Rejected as i32, Some("fencing_token_required")));
        }
    }

    #[cfg(not(windows))] // probe_collector and restart_collector are not supported actions on Windows (separate collector)
    #[tokio::test]
    async fn probe_tells_a_working_collector_from_a_dead_or_stalled_one() {
        let v = Arc::new(Vitals::new());
        // never started: down
        assert_eq!(js(&execute_with(&env("probe_collector"), "1", Instant::now(), &v).await)["collector_up"], false);
        // up and events flowing: the probe sees them
        v.collector_started(49);
        fake_event_loop(v.clone(), true);
        let j = js(&execute_with(&env("probe_collector"), "1", Instant::now(), &v).await);
        assert_eq!((j["collector_up"].as_bool(), j["probe_event_seen"].as_bool()), (Some(true), Some(true)));
        // up but nothing arrives (stalled)
        let stalled = Arc::new(Vitals::new());
        stalled.collector_started(49);
        let r = tokio::time::timeout(Duration::from_secs(8), execute_with(&env("probe_collector"), "1", Instant::now(), &stalled)).await.unwrap();
        assert_eq!(js(&r)["probe_event_seen"], false);
    }

    #[cfg(not(windows))] // probe_collector and restart_collector are not supported actions on Windows (separate collector)
    #[tokio::test]
    async fn restart_reattaches_proves_it_with_a_probe_and_is_rate_limited() {
        let v = Arc::new(Vitals::new());
        v.collector_started(49);
        fake_event_loop(v.clone(), true);
        let r = execute_with(&env("restart_collector"), "1", Instant::now(), &v).await;
        let j = js(&r);
        assert_eq!(r.0, Outcome::Succeeded as i32);
        assert_eq!((j["restarted"].as_bool(), j["probe_event_seen"].as_bool(), j["generation"].as_u64(), j["generation_before"].as_u64()), (Some(true), Some(true), Some(2), Some(1)));
        let again = execute_with(&env("restart_collector"), "1", Instant::now(), &v).await;
        assert_eq!((again.0, js(&again)["reason"].as_str()), (Outcome::Failed as i32, Some("restart_rate_limited")));
        assert_eq!(js(&again)["restarted"], false);
    }

    #[cfg(not(windows))] // probe_collector and restart_collector are not supported actions on Windows (separate collector)
    #[tokio::test]
    async fn restart_that_does_not_produce_events_is_reported_as_failed() {
        let v = Arc::new(Vitals::new());
        v.collector_started(49);
        fake_event_loop(v.clone(), false); // comes back, but the collector sees nothing
        let r = tokio::time::timeout(Duration::from_secs(20), execute_with(&env("restart_collector"), "1", Instant::now(), &v)).await.unwrap();
        assert_eq!((r.0, js(&r)["probe_event_seen"].as_bool()), (Outcome::Failed as i32, Some(false)));
    }
}
