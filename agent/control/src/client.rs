use crate::envelope::{self, Trust};
use crate::exec;
use crate::pb::control_client::ControlClient;
use crate::pb::{CheckInRequest, CommandResult, Outcome, PollRequest};
use crate::state::Executed;
use chrono::{DateTime, Utc};
use serde_json::json;
use std::path::PathBuf;
use std::time::{Duration, Instant};
use tonic::transport::{Certificate, Channel, ClientTlsConfig, Endpoint, Identity as TlsIdentity};
use tracing::{error, info, warn};
use x509_parser::extensions::GeneralName;

const SKEW_S: i64 = 60;

pub struct Config {
    pub endpoint: String, // https://host:9444
    pub domain: String,   // name expected in the control service certificate
    pub ca_pem: Vec<u8>,
    pub cert_pem: Vec<u8>,
    pub key_pem: Vec<u8>,
    pub trust: Trust,
    pub trust_domain: String,
    pub state_path: PathBuf,
    pub agent_version: String,
    pub max_backoff: Duration,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Identity {
    pub tenant: String,
    pub endpoint: String,
}

fn env(name: &str) -> Option<String> {
    std::env::var(name).ok().filter(|v| !v.is_empty())
}

fn read(name: &str) -> Result<Vec<u8>, String> {
    let p = env(name).ok_or_else(|| format!("{name} is not set"))?;
    std::fs::read(&p).map_err(|e| format!("cannot read {name}={p}: {e}"))
}

impl Config {
    /// None when the command channel is not configured (GHOST_CONTROL_URL unset): the agent then runs without it.
    pub fn from_env(agent_version: &str) -> Option<Result<Config, String>> {
        let endpoint = env("GHOST_CONTROL_URL")?;
        Some((|| {
            let trust_path = env("GHOST_COMMAND_TRUST").ok_or("GHOST_COMMAND_TRUST is not set (public command-signing keys)")?;
            let trust = envelope::parse_trust(&std::fs::read_to_string(&trust_path).map_err(|e| format!("cannot read {trust_path}: {e}"))?)?;
            let state_dir = env("GHOST_CONTROL_STATE_DIR")
                .or_else(|| env("GHOST_OUTBOX_DIR").map(|d| format!("{d}/control")))
                .unwrap_or_else(|| "/var/lib/ghostit/control".to_string());
            Ok(Config {
                domain: env("GHOST_CONTROL_DOMAIN").or_else(|| env("GHOST_GW_DOMAIN")).unwrap_or_else(|| "localhost".into()),
                ca_pem: read("GHOST_GW_CA")?,
                cert_pem: read("GHOST_GW_CERT")?,
                key_pem: read("GHOST_GW_KEY")?,
                trust,
                trust_domain: env("GHOST_CTL_TRUST_DOMAIN").unwrap_or_else(|| "ghostit.local".into()),
                state_path: PathBuf::from(state_dir).join("executed.log"),
                agent_version: agent_version.to_string(),
                max_backoff: Duration::from_secs(60),
                endpoint,
            })
        })())
    }
}

/// tenant and endpoint from the agent's own certificate (SPIFFE URI SAN), never from anything the server says.
pub fn identity_from_cert(cert_pem: &[u8], trust_domain: &str) -> Result<Identity, String> {
    let (_, pem) = x509_parser::pem::parse_x509_pem(cert_pem).map_err(|e| format!("bad certificate PEM: {e}"))?;
    let cert = pem.parse_x509().map_err(|e| format!("bad certificate: {e}"))?;
    let san = cert.subject_alternative_name().map_err(|e| format!("bad SAN: {e}"))?.ok_or("certificate has no SAN")?;
    let prefix = format!("spiffe://{trust_domain}/tenant/");
    for gn in &san.value.general_names {
        if let GeneralName::URI(u) = gn {
            if let Some(rest) = u.strip_prefix(&prefix) {
                if let Some((t, e)) = rest.split_once("/endpoint/") {
                    if !t.is_empty() && !e.is_empty() && !t.contains('/') && !e.contains('/') {
                        return Ok(Identity { tenant: t.to_string(), endpoint: e.to_string() });
                    }
                }
            }
        }
    }
    Err("certificate carries no Ghost IT identity".into())
}

/// Decide and perform one command. Returns the outcome and result to report. Pure apart from the state file.
pub async fn process(
    cmd: &crate::pb::Command,
    trust: &Trust,
    me: &Identity,
    now: DateTime<Utc>,
    store: &mut Executed,
    agent_version: &str,
    started: Instant,
) -> (i32, String) {
    let rejected = |reason: &str| (Outcome::Rejected as i32, json!({ "reason": reason }).to_string());
    let env = match envelope::verify(&cmd.envelope, &cmd.signature, trust) {
        Some(e) => e,
        None => return rejected("bad_signature"), // not recorded: a forged id must not poison replay protection
    };
    if env.command_id != cmd.command_id {
        return rejected("id_mismatch");
    }
    if let Some((o, j)) = store.get(&env.command_id) {
        return (*o, j.clone()); // redelivered because our report was lost: report the stored outcome, never run twice
    }
    let result = match envelope::check(&env, &me.tenant, &me.endpoint, now, &|id| store.contains(id), exec::SUPPORTED, SKEW_S) {
        Some(reason) => rejected(reason),
        None => exec::execute(&env, agent_version, started).await,
    };
    if let Err(e) = store.record(&env.command_id, result.0, &result.1) {
        error!(error = %e, "cannot persist execution state");
    }
    result
}

async fn connect(cfg: &Config) -> Result<Channel, String> {
    let tls = ClientTlsConfig::new()
        .ca_certificate(Certificate::from_pem(&cfg.ca_pem))
        .identity(TlsIdentity::from_pem(&cfg.cert_pem, &cfg.key_pem))
        .domain_name(cfg.domain.clone());
    Endpoint::from_shared(cfg.endpoint.clone())
        .map_err(|e| e.to_string())?
        .tls_config(tls)
        .map_err(|e| e.to_string())?
        .connect_timeout(Duration::from_secs(5))
        .timeout(Duration::from_secs(15))
        .connect()
        .await
        .map_err(|e| e.to_string())
}

async fn session(cfg: &Config, me: &Identity, store: &mut Executed, started: Instant, backoff: &mut Duration) -> Result<(), String> {
    let mut client = ControlClient::new(connect(cfg).await?);
    let hostname = std::fs::read_to_string("/proc/sys/kernel/hostname").unwrap_or_default().trim().to_string();
    let hello = client
        .check_in(CheckInRequest { hostname, platform: "linux".into(), agent_version: cfg.agent_version.clone(), attributes: Default::default() })
        .await
        .map_err(|s| format!("check-in: {s}"))?
        .into_inner();
    if hello.tenant_id != me.tenant || hello.endpoint_id != me.endpoint {
        return Err(format!("server sees us as {}/{} but our certificate says {}/{}", hello.tenant_id, hello.endpoint_id, me.tenant, me.endpoint));
    }
    let every = Duration::from_secs(hello.poll_interval_s.clamp(1, 60) as u64);
    info!(tenant = %me.tenant, endpoint = %me.endpoint, poll_s = every.as_secs(), "command channel connected");
    loop {
        let cmds = client.poll_commands(PollRequest { max: 10 }).await.map_err(|s| format!("poll: {s}"))?.into_inner().commands;
        *backoff = Duration::from_secs(1);
        for c in cmds {
            let (outcome, result_json) = process(&c, &cfg.trust, me, Utc::now(), store, &cfg.agent_version, started).await;
            info!(command_id = %c.command_id, outcome, "command processed");
            if let Err(s) = client.report_result(CommandResult { command_id: c.command_id.clone(), outcome, result_json }).await {
                warn!(command_id = %c.command_id, error = %s, "result not delivered; it will be re-reported when the command is redelivered");
            }
        }
        tokio::time::sleep(every).await;
    }
}

pub async fn run(cfg: Config) {
    let me = match identity_from_cert(&cfg.cert_pem, &cfg.trust_domain) {
        Ok(i) => i,
        Err(e) => return error!(error = %e, "command channel disabled"),
    };
    let mut store = match Executed::open(&cfg.state_path) {
        Ok(s) => s,
        Err(e) => return error!(error = %e, path = %cfg.state_path.display(), "command channel disabled: cannot open execution state"),
    };
    let started = Instant::now();
    let mut backoff = Duration::from_secs(1);
    loop {
        if let Err(e) = session(&cfg, &me, &mut store, started, &mut backoff).await {
            warn!(error = %e, retry_in_s = backoff.as_secs(), "command channel session ended");
        }
        tokio::time::sleep(backoff).await;
        backoff = (backoff * 2).min(cfg.max_backoff);
    }
}

/// For the agent's main(): start the command channel in the background when it is configured. Never fails the agent.
pub fn spawn_from_env(agent_version: &str) {
    match Config::from_env(agent_version) {
        None => info!("command channel not configured (GHOST_CONTROL_URL unset)"),
        Some(Err(e)) => error!(error = %e, "command channel disabled: bad configuration"),
        Some(Ok(cfg)) => {
            tokio::spawn(run(cfg));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pb::Command;
    use ed25519_dalek::{Signer, SigningKey};

    fn key() -> SigningKey {
        SigningKey::from_bytes(&[9u8; 32])
    }
    fn trust() -> Trust {
        envelope::parse_trust(&format!(r#"{{"k1":{{"ed25519":"{}"}}}}"#, hex::encode(key().verifying_key().to_bytes()))).unwrap()
    }
    fn me() -> Identity {
        Identity { tenant: "acme".into(), endpoint: "laptop-7".into() }
    }
    fn env_text(id: &str, action: &str, exp: &str, endpoint: &str) -> String {
        format!(r#"{{"action_class":"{action}","actor":"t","command_id":"{id}","created_at":"2026-01-01T00:00:00Z","endpoint_id":"{endpoint}","expires_at":"{exp}","idempotency_key":"","not_before":"2026-01-01T00:00:00Z","parameters":{{"echo":"hi"}},"policy_version":0,"signer":"k1","tenant_id":"acme","v":1,"verification":[]}}"#)
    }
    fn cmd(id: &str, text: &str) -> Command {
        Command { command_id: id.into(), envelope: text.as_bytes().to_vec(), signature: key().sign(text.as_bytes()).to_bytes().to_vec(), signer: "k1".into() }
    }
    fn now() -> DateTime<Utc> {
        DateTime::parse_from_rfc3339("2026-01-01T00:05:00Z").unwrap().with_timezone(&Utc)
    }
    async fn run1(c: &Command, s: &mut Executed) -> (i32, String) {
        process(c, &trust(), &me(), now(), s, "1.0", Instant::now()).await
    }

    #[tokio::test]
    async fn runs_a_valid_command_once_and_re_reports_the_stored_outcome_on_redelivery() {
        let d = tempfile::tempdir().unwrap();
        let mut s = Executed::open(&d.path().join("e.log")).unwrap();
        let c = cmd("c1", &env_text("c1", "ping", "2026-01-01T00:15:00Z", "laptop-7"));
        let first = run1(&c, &mut s).await;
        assert_eq!(first, (Outcome::Succeeded as i32, r#"{"pong":"hi"}"#.to_string()));
        assert_eq!(run1(&c, &mut s).await, first); // same outcome, not a rejection, and not executed again
        let mut reopened = Executed::open(&d.path().join("e.log")).unwrap(); // and it survives an agent restart
        assert_eq!(run1(&c, &mut reopened).await, first);
    }

    #[tokio::test]
    async fn rejects_forged_expired_misdirected_and_unsupported_commands() {
        let d = tempfile::tempdir().unwrap();
        let mut s = Executed::open(&d.path().join("e.log")).unwrap();
        let reason = |r: (i32, String)| {
            assert_eq!(r.0, Outcome::Rejected as i32);
            serde_json::from_str::<serde_json::Value>(&r.1).unwrap()["reason"].as_str().unwrap().to_string()
        };
        let good = env_text("c2", "ping", "2026-01-01T00:15:00Z", "laptop-7");
        let mut forged = cmd("c2", &good);
        forged.envelope = good.replace("ping", "report_status").into_bytes();
        assert_eq!(reason(run1(&forged, &mut s).await), "bad_signature");
        assert!(!s.contains("c2")); // a forgery is not recorded
        assert_eq!(reason(run1(&cmd("other", &good), &mut s).await), "id_mismatch");
        assert_eq!(reason(run1(&cmd("c3", &env_text("c3", "ping", "2026-01-01T00:02:00Z", "laptop-7")), &mut s).await), "expired");
        assert_eq!(reason(run1(&cmd("c4", &env_text("c4", "ping", "2026-01-01T00:15:00Z", "someone-else")), &mut s).await), "wrong_target");
        assert_eq!(reason(run1(&cmd("c5", &env_text("c5", "isolate_network", "2026-01-01T00:15:00Z", "laptop-7")), &mut s).await), "unsupported_action");
        assert!(s.contains("c3") && s.contains("c5")); // legitimate refusals are recorded and re-reportable
    }

    #[tokio::test]
    async fn report_status_returns_agent_facts() {
        let d = tempfile::tempdir().unwrap();
        let mut s = Executed::open(&d.path().join("e.log")).unwrap();
        let (o, j) = run1(&cmd("c6", &env_text("c6", "report_status", "2026-01-01T00:15:00Z", "laptop-7")), &mut s).await;
        assert_eq!(o, Outcome::Succeeded as i32);
        let v: serde_json::Value = serde_json::from_str(&j).unwrap();
        assert_eq!((v["agent_version"].as_str(), v["platform"].as_str()), (Some("1.0"), Some("linux")));
    }
}
