use crate::envelope::{self, Trust};
use crate::exec;
use crate::pb::control_client::ControlClient;
use crate::pb::{CheckInRequest, CommandResult, Outcome, PollRequest, TrustRequest};
use crate::state::Executed;
use chrono::{DateTime, Utc};
use serde_json::json;
use std::path::PathBuf;
use std::time::{Duration, Instant};
use tonic::transport::{Certificate, Channel, ClientTlsConfig, Endpoint, Identity as TlsIdentity};
use tracing::{error, info, warn};
use x509_parser::extensions::GeneralName;

const SKEW_S: i64 = 60;
const MAX_CLOCK_SKEW_S: i64 = 300; // agent clock vs server clock: beyond this no command is run

pub struct Config {
    pub endpoint: String, // https://host:9444
    pub domain: String,   // name expected in the control service certificate
    pub ca_pem: Vec<u8>,
    pub cert_pem: Vec<u8>,
    pub key_pem: Vec<u8>,
    pub trust: Trust,
    pub trust_path: PathBuf,
    pub anchor: Option<envelope::Anchor>,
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
            // GHOST_COMMAND_TRUST_ANCHOR (optional): public keys of the only signer allowed to sign the trust file; when set, the
            // trust file must carry a valid <file>.trust.sig from that signer or the command channel does not start.
            let anchor = match env("GHOST_COMMAND_TRUST_ANCHOR") {
                Some(p) => Some(envelope::parse_anchor(&std::fs::read_to_string(&p).map_err(|e| format!("cannot read GHOST_COMMAND_TRUST_ANCHOR={p}: {e}"))?)?),
                None => None,
            };
            let (trust, serial) = load_trust_serial(std::path::Path::new(&trust_path), anchor.as_ref())?;
            if anchor.is_some() {
                enforce_serial_floor(&state_dir(), serial)?;
            }
            let state_dir = state_dir().to_string_lossy().into_owned();
            Ok(Config {
                domain: env("GHOST_CONTROL_DOMAIN").or_else(|| env("GHOST_GW_DOMAIN")).unwrap_or_else(|| "localhost".into()),
                ca_pem: read("GHOST_GW_CA")?,
                cert_pem: read("GHOST_GW_CERT")?,
                key_pem: read("GHOST_GW_KEY")?,
                trust,
                trust_path: PathBuf::from(&trust_path),
                anchor,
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

/// Decide and perform one command using only the agent's own clock (callers without a server time).
pub async fn process(
    cmd: &crate::pb::Command,
    trust: &Trust,
    me: &Identity,
    now: DateTime<Utc>,
    store: &mut Executed,
    agent_version: &str,
    started: Instant,
) -> (i32, String) {
    process_clocked(cmd, trust, me, now, None, store, agent_version, started).await
}

/// Verification contract: every name listed in the signed envelope must be proven by the result. "ack" means the action ran and
/// succeeded; any other name is proven only by a boolean true field of that name in the result. An unknown name is not proven.
/// A succeeded command whose contract is not met is reported as failed, with the proof attached.
fn verified(env: &envelope::Envelope, done: (i32, String)) -> (i32, String) {
    let (outcome, result_json) = done;
    if env.verification.is_empty() {
        return (outcome, result_json);
    }
    let mut v: serde_json::Value = serde_json::from_str(&result_json).unwrap_or_else(|_| json!({}));
    let ok = outcome == Outcome::Succeeded as i32;
    let mut proof = serde_json::Map::new();
    let mut missing: Vec<String> = Vec::new();
    for name in &env.verification {
        let proven = ok && (name == "ack" || v.get(name.as_str()).and_then(|x| x.as_bool()) == Some(true));
        proof.insert(name.clone(), json!(proven));
        if !proven {
            missing.push(name.clone());
        }
    }
    if let Some(o) = v.as_object_mut() {
        o.insert("verified".into(), json!(proof));
        if ok && !missing.is_empty() {
            o.insert("verification_failed".into(), json!(missing));
        }
    }
    let out = if ok && !missing.is_empty() { Outcome::Failed as i32 } else { outcome };
    (out, v.to_string())
}

/// `server_now` is the agent's estimate of server time (its own clock plus the offset measured at check-in). When it is known, a
/// command must be valid under BOTH clocks, and a disagreement beyond MAX_CLOCK_SKEW_S refuses everything (clock_skew, not recorded).
/// So neither a lying server nor a wrong local clock can make an expired command run. A command signed under an older policy version
/// than one already executed is refused (stale_policy).
pub async fn process_clocked(
    cmd: &crate::pb::Command,
    trust: &Trust,
    me: &Identity,
    now: DateTime<Utc>,
    server_now: Option<DateTime<Utc>>,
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
    if store.interrupted(&env.command_id) {
        // The agent stopped after starting this command and before saving its result. It may have taken effect; it is NOT run again.
        let out = (Outcome::Failed as i32, json!({ "reason": "interrupted", "detail": "agent stopped while running this command; it was not run again" }).to_string());
        let _ = store.record(&env.command_id, out.0, &out.1);
        return out;
    }
    // The signing key itself must be usable now (revocation, window), by the agent's clock and by the server estimate.
    let key_problem = envelope::signer_status(trust, &env.signer, now)
        .or_else(|| server_now.and_then(|sn| envelope::signer_status(trust, &env.signer, sn)));
    if let Some(why) = key_problem {
        return rejected(why); // not recorded: a revoked or expired key's commands must leave no trace that blocks a later valid one
    }
    if let Some(sn) = server_now {
        if (sn - now).num_seconds().abs() > MAX_CLOCK_SKEW_S {
            return rejected("clock_skew"); // not recorded: it may well run once the clock is right
        }
    }
    let mut verdict = envelope::check(&env, &me.tenant, &me.endpoint, now, &|id| store.contains(id), exec::SUPPORTED, SKEW_S);
    if verdict.is_none() {
        if let Some(sn) = server_now {
            verdict = envelope::check(&env, &me.tenant, &me.endpoint, sn, &|id| store.contains(id), exec::SUPPORTED, SKEW_S);
        }
    }
    if verdict.is_none() && env.policy_version < store.policy_floor() {
        verdict = Some("stale_policy");
    }
    // Fail closed: a floor file that cannot be read means the agent does not know what it has already executed.
    if verdict.is_none() {
        if let Some(why) = store.floor_problem() {
            error!(reason = %why, "policy floor unusable: refusing to run commands");
            return rejected("floor_unreadable"); // not recorded: it may run once the floor is repaired
        }
    }
    let result = match verdict {
        Some(reason) => rejected(reason),
        None => {
            // 1. The floor must be stored BEFORE anything runs. If it cannot be, nothing runs and the command is not recorded, so a
            //    later redelivery can still run it once the disk is healthy.
            if let Err(e) = store.raise_policy_floor(env.policy_version) {
                error!(error = %e, "cannot persist policy floor: command not run");
                return rejected("state_unwritable");
            }
            // 2. Durably record that the action is starting. If this cannot be written, nothing runs: a crash after the action must never
            //    leave a log that looks as if the command never started.
            if let Err(e) = store.begin(&env.command_id) {
                error!(error = %e, "cannot record the start of the command: command not run");
                return rejected("state_unwritable");
            }
            verified(&env, exec::execute(&env, agent_version, started).await)
        }
    };
    if let Err(e) = store.record(&env.command_id, result.0, &result.1) {
        // The action may have run. The "executing" marker is already on disk, so a redelivery will not run it a second time; the
        // report we return now still reaches the server. Say so loudly, and report the real outcome.
        error!(error = %e, command = %env.command_id, "cannot persist the result: the executing marker stays, a redelivery will not run it again");
    }
    result
}

/// Read the trust file; with an anchor it must carry a valid hybrid signature (<file>.trust.sig) from the anchored signer.
/// The agent's state directory (same rule as Config::from_env).
pub(crate) fn state_dir() -> PathBuf {
    #[cfg(windows)]
    const DEFAULT: &str = r"C:\ProgramData\GhostIT\control";
    #[cfg(not(windows))]
    const DEFAULT: &str = "/var/lib/ghostit/control";
    PathBuf::from(env("GHOST_CONTROL_STATE_DIR").or_else(|| env("GHOST_OUTBOX_DIR").map(|d| format!("{d}/control"))).unwrap_or_else(|| DEFAULT.to_string()))
}

/// Split the signer map from the serial. "_serial" (a non-negative integer inside the signed bytes) is not a signer; a file
/// without one counts as serial 0.
fn split_serial(bytes: &[u8]) -> Result<(u64, String), String> {
    let mut v: serde_json::Value = serde_json::from_slice(bytes).map_err(|e| format!("bad trust file: {e}"))?;
    let serial = match v.as_object_mut().and_then(|o| o.remove("_serial")) {
        None => 0,
        Some(s) => s.as_u64().ok_or("trust file _serial must be a non-negative integer")?,
    };
    Ok((serial, v.to_string()))
}

/// Rollback protection: refuse a signed trust file whose serial is below the highest this agent has accepted (an older signed file
/// would bring back a revoked signer). The floor only rises. A corrupt floor file fails closed, and so does a floor that cannot be written.
fn enforce_serial_floor(dir: &std::path::Path, serial: u64) -> Result<(), String> {
    let p = dir.join("trust_serial");
    let floor = match std::fs::read_to_string(&p) {
        Ok(t) => t.trim().parse::<u64>().map_err(|_| format!("{} is corrupt: refusing to guess a floor", p.display()))?,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => 0,
        Err(e) => return Err(format!("cannot read {}: {e}", p.display())),
    };
    if serial < floor {
        return Err(format!("trust file serial {serial} is older than the highest accepted ({floor}): rollback refused"));
    }
    if serial > floor {
        // Stored durably BEFORE the new trust file is accepted. If it cannot be stored the file is refused, because otherwise a restart
        // would forget the serial and an older signed file (with a revoked signer) could be installed again.
        if let Err(e) = crate::state::write_durable(&p, &serial.to_string()) {
            return Err(format!("cannot persist the trust serial floor ({e}): trust file refused"));
        }
    }
    Ok(())
}

#[cfg(test)]
fn load_trust(path: &std::path::Path, anchor: Option<&envelope::Anchor>) -> Result<Trust, String> {
    load_trust_serial(path, anchor).map(|(t, _)| t)
}

fn load_trust_serial(path: &std::path::Path, anchor: Option<&envelope::Anchor>) -> Result<(Trust, u64), String> {
    let bytes = std::fs::read(path).map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    if let Some(a) = anchor {
        let sig_path = format!("{}.trust.sig", path.display());
        let sig = std::fs::read_to_string(&sig_path).map_err(|e| format!("cannot read {sig_path}: {e}"))?;
        envelope::verify_trust_file(&bytes, &sig, a).map_err(|e| format!("trust file refused: {e}"))?;
    }
    let text = String::from_utf8(bytes).map_err(|e| format!("trust file is not UTF-8: {e}"))?;
    let (serial, body) = split_serial(text.as_bytes())?;
    Ok((envelope::parse_trust(&body)?, serial))
}

/// Pick up an edited trust file (new signer, expiry, revocation) without a restart. A file that cannot be read or parsed is
/// ignored: the previous trust stays in force, so a broken edit can never un-revoke a key.
fn reload_trust(path: &std::path::Path, trust: &mut Trust, seen: &mut Option<std::time::SystemTime>, anchor: Option<&envelope::Anchor>) {
    let mut m = std::fs::metadata(path).and_then(|m| m.modified()).ok();
    if anchor.is_some() {
        // the signature is a separate file: a re-sign after the edit must be noticed too
        let ms = std::fs::metadata(format!("{}.trust.sig", path.display())).and_then(|m| m.modified()).ok();
        if ms > m {
            m = ms;
        }
    }
    if m == *seen {
        return;
    }
    *seen = m;
    match load_trust_serial(path, anchor) {
        Ok((t, serial)) => {
            if anchor.is_some() {
                if let Err(e) = enforce_serial_floor(&state_dir(), serial) {
                    warn!(error = %e, "command trust file refused: keeping the previous trust");
                    return;
                }
            }
            info!(signers = t.len(), serial, "command trust file reloaded");
            *trust = t;
        }
        Err(e) => warn!(error = %e, "command trust file changed but is unusable: keeping the previous trust"),
    }
}

const MAX_TRUST_BYTES: usize = 512 * 1024;
const TRUST_FETCH_EVERY: u32 = 12;

fn read_floor(dir: &std::path::Path) -> Result<u64, String> {
    let p = dir.join("trust_serial");
    match std::fs::read_to_string(&p) {
        Ok(t) => t.trim().parse::<u64>().map_err(|_| format!("{} is corrupt: refusing to guess a floor", p.display())),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(0),
        Err(e) => Err(format!("cannot read {}: {e}", p.display())),
    }
}

/// Verify a fetched trust file against the anchor in temp files and, only if it is signed, not below the floor and newer
/// than the file in use, rename it into place. Ok(true) = installed, Ok(false) = nothing newer. Any failure leaves the
/// installed pair untouched; the existing reload then picks the new pair up and raises the floor.
fn install_fetched(path: &std::path::Path, anchor: &envelope::Anchor, data: &[u8], sig: &[u8], current: Option<u64>, floor: u64) -> Result<bool, String> {
    if data.is_empty() || sig.is_empty() {
        return Err("server sent an empty trust file or signature".into());
    }
    if data.len() > MAX_TRUST_BYTES || sig.len() > MAX_TRUST_BYTES {
        return Err("fetched trust file is too large".into());
    }
    let tmp = PathBuf::from(format!("{}.fetch", path.display()));
    let tmp_sig = PathBuf::from(format!("{}.trust.sig", tmp.display()));
    let r = (|| -> Result<bool, String> {
        std::fs::write(&tmp, data).map_err(|e| format!("cannot write {}: {e}", tmp.display()))?;
        std::fs::write(&tmp_sig, sig).map_err(|e| format!("cannot write {}: {e}", tmp_sig.display()))?;
        let (_t, serial) = load_trust_serial(&tmp, Some(anchor))?;
        if serial < floor {
            return Err(format!("fetched trust file serial {serial} is older than the highest accepted ({floor}): rollback refused"));
        }
        if let Some(c) = current {
            if serial <= c {
                return Ok(false);
            }
        }
        let final_sig = format!("{}.trust.sig", path.display());
        std::fs::rename(&tmp_sig, &final_sig).map_err(|e| format!("cannot install the signature: {e}"))?;
        std::fs::rename(&tmp, path).map_err(|e| format!("cannot install the trust file: {e}"))?;
        Ok(true)
    })();
    let _ = std::fs::remove_file(&tmp);
    let _ = std::fs::remove_file(&tmp_sig);
    r
}

fn apply_fetched(path: &std::path::Path, anchor: &envelope::Anchor, data: &[u8], sig: &[u8]) -> Result<bool, String> {
    let floor = read_floor(&state_dir())?;
    let current = load_trust_serial(path, Some(anchor)).ok().map(|(_, s)| s);
    install_fetched(path, anchor, data, sig, current, floor)
}

async fn fetch_trust(client: &mut ControlClient<Channel>, cfg: &Config) {
    let Some(anchor) = cfg.anchor.as_ref() else { return };
    match client.get_trust(TrustRequest {}).await {
        Ok(r) => {
            let r = r.into_inner();
            match apply_fetched(&cfg.trust_path, anchor, &r.trust_file, &r.signature) {
                Ok(true) => info!("a newer signed command trust file was fetched and installed"),
                Ok(false) => {}
                Err(e) => warn!(error = %e, "fetched command trust file not installed: keeping the current one"),
            }
        }
        Err(s) if s.code() == tonic::Code::Unimplemented || s.code() == tonic::Code::NotFound => {}
        Err(s) => warn!(error = %s, "could not fetch the command trust file"),
    }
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
    let hostname = crate::exec::hostname();
    let hello = client
        .check_in(CheckInRequest { hostname, platform: crate::exec::platform().into(), agent_version: cfg.agent_version.clone(), attributes: Default::default() })
        .await
        .map_err(|s| format!("check-in: {s}"))?
        .into_inner();
    if hello.tenant_id != me.tenant || hello.endpoint_id != me.endpoint {
        return Err(format!("server sees us as {}/{} but our certificate says {}/{}", hello.tenant_id, hello.endpoint_id, me.tenant, me.endpoint));
    }
    let every = Duration::from_secs(hello.poll_interval_s.clamp(1, 60) as u64);
    let server_offset_s: Option<i64> =
        if hello.server_time_ns > 0 { Some((hello.server_time_ns / 1_000_000_000) as i64 - Utc::now().timestamp()) } else { None };
    match server_offset_s {
        Some(o) if o.abs() > MAX_CLOCK_SKEW_S => {
            warn!(offset_s = o, "agent clock and server clock disagree beyond the allowed skew: commands will be refused");
        }
        Some(_) => {}
        None => warn!("server sent no time: the agent's own clock decides"),
    }
    info!(tenant = %me.tenant, endpoint = %me.endpoint, poll_s = every.as_secs(), "command channel connected");
    let mut trust = cfg.trust.clone();
    let mut trust_seen = std::fs::metadata(&cfg.trust_path).and_then(|m| m.modified()).ok();
    let mut tick: u32 = 0;
    loop {
        if cfg.anchor.is_some() && tick % TRUST_FETCH_EVERY == 0 {
            fetch_trust(&mut client, cfg).await;
        }
        tick = tick.wrapping_add(1);
        reload_trust(&cfg.trust_path, &mut trust, &mut trust_seen, cfg.anchor.as_ref());
        let cmds = client.poll_commands(PollRequest { max: 10 }).await.map_err(|s| format!("poll: {s}"))?.into_inner().commands;
        *backoff = Duration::from_secs(1);
        for c in cmds {
            let now = Utc::now();
            let server_now = server_offset_s.map(|o| now + chrono::Duration::seconds(o));
            let (outcome, result_json) = process_clocked(&c, &trust, me, now, server_now, store, &cfg.agent_version, started).await;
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
    tokio::spawn(crate::isolation::watchdog()); // keeps an isolation alive across restarts and enforces its deadline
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
        assert_eq!(reason(run1(&cmd("c5", &env_text("c5", "format_disk", "2026-01-01T00:15:00Z", "laptop-7")), &mut s).await), "unsupported_action");
        assert!(s.contains("c3") && s.contains("c5")); // legitimate refusals are recorded and re-reportable
    }

    #[tokio::test]
    async fn report_status_returns_agent_facts() {
        let d = tempfile::tempdir().unwrap();
        let mut s = Executed::open(&d.path().join("e.log")).unwrap();
        let (o, j) = run1(&cmd("c6", &env_text("c6", "report_status", "2026-01-01T00:15:00Z", "laptop-7")), &mut s).await;
        assert_eq!(o, Outcome::Succeeded as i32);
        let v: serde_json::Value = serde_json::from_str(&j).unwrap();
        assert_eq!((v["agent_version"].as_str(), v["platform"].as_str()), (Some("1.0"), Some(if cfg!(windows) { "windows" } else { "linux" })));
    }

    fn env_pv(id: &str, action: &str, exp: &str, pv: i64, verification: &str) -> String {
        format!(r#"{{"action_class":"{action}","actor":"t","command_id":"{id}","created_at":"2026-01-01T00:00:00Z","endpoint_id":"laptop-7","expires_at":"{exp}","idempotency_key":"","not_before":"2026-01-01T00:00:00Z","parameters":{{"echo":"hi"}},"policy_version":{pv},"signer":"k1","tenant_id":"acme","v":1,"verification":{verification}}}"#)
    }
    async fn run_at(c: &Command, s: &mut Executed, server_now: Option<DateTime<Utc>>) -> (i32, String) {
        process_clocked(c, &trust(), &me(), now(), server_now, s, "1.0", Instant::now()).await
    }
    fn reason_of(r: &(i32, String)) -> String {
        serde_json::from_str::<serde_json::Value>(&r.1).unwrap()["reason"].as_str().unwrap_or("").to_string()
    }

    #[tokio::test]
    async fn a_command_must_be_valid_under_both_the_agent_clock_and_the_server_clock() {
        let d = tempfile::tempdir().unwrap();
        let mut s = Executed::open(&d.path().join("e.log")).unwrap();
        let ok = cmd("k1", &env_pv("k1", "ping", "2026-01-01T00:15:00Z", 0, "[]"));
        assert_eq!(run_at(&ok, &mut s, Some(now() + chrono::Duration::seconds(30))).await.0, Outcome::Succeeded as i32);
        // valid by the agent's clock but already expired by the server's (4 minutes ahead, inside the skew limit)
        let late = cmd("k2", &env_pv("k2", "ping", "2026-01-01T00:05:30Z", 0, "[]"));
        let r = run_at(&late, &mut s, Some(now() + chrono::Duration::seconds(240))).await;
        assert_eq!((r.0, reason_of(&r)), (Outcome::Rejected as i32, "expired".to_string()));
        // with no server time the agent's own clock decides, as before
        let late2 = cmd("k3", &env_pv("k3", "ping", "2026-01-01T00:05:30Z", 0, "[]"));
        assert_eq!(run_at(&late2, &mut s, None).await.0, Outcome::Succeeded as i32);
    }

    #[tokio::test]
    async fn a_large_disagreement_between_the_clocks_refuses_commands_and_records_nothing() {
        let d = tempfile::tempdir().unwrap();
        let mut s = Executed::open(&d.path().join("e.log")).unwrap();
        let c = cmd("k4", &env_pv("k4", "ping", "2026-01-01T00:15:00Z", 0, "[]"));
        for off in [3600i64, -3600] {
            let r = run_at(&c, &mut s, Some(now() + chrono::Duration::seconds(off))).await;
            assert_eq!((r.0, reason_of(&r)), (Outcome::Rejected as i32, "clock_skew".to_string()));
            assert!(!s.contains("k4")); // may run once the clock is right
        }
        assert_eq!(run_at(&c, &mut s, Some(now())).await.0, Outcome::Succeeded as i32);
    }

    #[tokio::test]
    async fn a_command_signed_under_an_older_policy_than_one_already_executed_is_refused() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("e.log");
        let mut s = Executed::open(&p).unwrap();
        let mk = |id: &str, pv: i64| cmd(id, &env_pv(id, "ping", "2026-01-01T00:15:00Z", pv, "[]"));
        assert_eq!(run_at(&mk("p1", 5), &mut s, None).await.0, Outcome::Succeeded as i32);
        let r = run_at(&mk("p2", 3), &mut s, None).await;
        assert_eq!((r.0, reason_of(&r)), (Outcome::Rejected as i32, "stale_policy".to_string()));
        assert_eq!(run_at(&mk("p3", 5), &mut s, None).await.0, Outcome::Succeeded as i32);
        assert_eq!(run_at(&mk("p4", 6), &mut s, None).await.0, Outcome::Succeeded as i32);
        let mut reopened = Executed::open(&p).unwrap(); // the floor survives a restart
        let r = run_at(&mk("p5", 5), &mut reopened, None).await;
        assert_eq!((r.0, reason_of(&r)), (Outcome::Rejected as i32, "stale_policy".to_string()));
    }

    fn reason_in(r: &(i32, String)) -> String {
        serde_json::from_str::<serde_json::Value>(&r.1).unwrap()["reason"].as_str().unwrap_or("").to_string()
    }
    fn good(id: &str, pv: i64) -> Command {
        cmd(id, &env_pv(id, "ping", "2026-01-01T00:15:00Z", pv, "[]"))
    }

    #[tokio::test]
    async fn the_policy_floor_survives_log_compaction() {
        let d = tempfile::tempdir().unwrap();
        let log = d.path().join("e.log");
        let mut s = Executed::open(&log).unwrap();
        assert_eq!(run1(&good("f1", 7), &mut s).await.0, Outcome::Succeeded as i32);
        {
            use std::io::Write;
            let mut f = std::fs::OpenOptions::new().append(true).open(&log).unwrap(); // one write, not 20,500 synced ones: fast on Windows too
            let mut text = String::new();
            for i in 0..20_500 {
                text.push_str(&format!("filler{i}\t1\t{{}}\n")); // pushes the log past its compaction point
            }
            f.write_all(text.as_bytes()).unwrap();
        }
        let mut again = Executed::open(&log).unwrap(); // reopening compacts the log
        assert_eq!(again.policy_floor(), 7);
        let r = run1(&good("f2", 3), &mut again).await;
        assert_eq!((r.0, reason_in(&r).as_str()), (Outcome::Rejected as i32, "stale_policy"));
    }

    #[tokio::test]
    async fn an_unreadable_floor_stops_every_command() {
        let d = tempfile::tempdir().unwrap();
        std::fs::write(d.path().join("policy_floor"), "garbage").unwrap();
        let mut s = Executed::open(&d.path().join("e.log")).unwrap();
        assert!(s.floor_problem().is_some());
        let r = run1(&good("g1", 1), &mut s).await;
        assert_eq!((r.0, reason_in(&r).as_str()), (Outcome::Rejected as i32, "floor_unreadable"));
        assert!(!s.contains("g1")); // not recorded: it can run once the floor is repaired
    }

    #[tokio::test]
    async fn a_floor_that_cannot_be_stored_means_the_command_is_not_run() {
        let d = tempfile::tempdir().unwrap();
        std::fs::create_dir(d.path().join("policy_floor.tmp")).unwrap(); // the temp file cannot be created, even for root
        let mut s = Executed::open(&d.path().join("e.log")).unwrap();
        let r = run1(&good("h1", 4), &mut s).await;
        assert_eq!((r.0, reason_in(&r).as_str()), (Outcome::Rejected as i32, "state_unwritable"));
        assert!(!s.contains("h1"));
        std::fs::remove_dir(d.path().join("policy_floor.tmp")).unwrap();
        assert_eq!(run1(&good("h1", 4), &mut s).await.0, Outcome::Succeeded as i32); // runs once the disk is healthy
        assert_eq!(s.policy_floor(), 4);
    }

    #[tokio::test]
    async fn a_command_that_was_started_but_never_finished_is_not_run_again() {
        let d = tempfile::tempdir().unwrap();
        let log = d.path().join("e.log");
        let mut s = Executed::open(&log).unwrap();
        s.begin("i1").unwrap(); // the agent died after starting it
        drop(s);
        let mut s = Executed::open(&log).unwrap();
        assert!(s.interrupted("i1"));
        let r = run1(&good("i1", 0), &mut s).await;
        assert_eq!((r.0, reason_in(&r).as_str()), (Outcome::Failed as i32, "interrupted"));
        assert!(!s.interrupted("i1")); // the failure is now the stored outcome and is re-reported
        assert_eq!(run1(&good("i1", 0), &mut s).await, r);
    }

    #[tokio::test]
    async fn a_legacy_in_log_floor_is_honoured_and_moved() {
        let d = tempfile::tempdir().unwrap();
        let log = d.path().join("e.log");
        std::fs::write(&log, "__policy_floor\t9\t{}\n").unwrap();
        let s = Executed::open(&log).unwrap();
        assert_eq!(s.policy_floor(), 9);
        assert_eq!(std::fs::read_to_string(d.path().join("policy_floor")).unwrap(), "9");
    }

    #[tokio::test]
    async fn the_verification_contract_is_proven_or_the_command_is_reported_failed() {
        let d = tempfile::tempdir().unwrap();
        let mut s = Executed::open(&d.path().join("e.log")).unwrap();
        let (o, j) = run_at(&cmd("v1", &env_pv("v1", "ping", "2026-01-01T00:15:00Z", 0, r#"["ack"]"#)), &mut s, None).await;
        let v: serde_json::Value = serde_json::from_str(&j).unwrap();
        assert_eq!((o, v["verified"]["ack"].as_bool(), v["pong"].as_str()), (Outcome::Succeeded as i32, Some(true), Some("hi")));
        let (o, j) = run_at(&cmd("v2", &env_pv("v2", "ping", "2026-01-01T00:15:00Z", 0, r#"["ack","probe_event_seen"]"#)), &mut s, None).await;
        let v: serde_json::Value = serde_json::from_str(&j).unwrap();
        assert_eq!(o, Outcome::Failed as i32);
        assert_eq!(v["verification_failed"][0].as_str(), Some("probe_event_seen"));
        assert_eq!(v["verified"]["ack"].as_bool(), Some(true));
    }


    #[tokio::test]
    async fn a_revoked_or_expired_signer_is_refused_without_recording() {
        let d = tempfile::tempdir().unwrap();
        let mut s = Executed::open(&d.path().join("e.log")).unwrap();
        let pubhex = hex::encode(key().verifying_key().to_bytes());
        let mk = |meta: &str| envelope::parse_trust(&format!(r#"{{"k1":{{"ed25519":"{pubhex}"{meta}}}}}"#)).unwrap();
        let c = cmd("s1", &env_pv("s1", "ping", "2026-01-01T00:15:00Z", 0, "[]"));
        let revoked = mk(r#","revoked":"true""#);
        let expired = mk(r#","not_after":"2026-01-01T00:01:00Z""#);
        for (t, why) in [(&revoked, "signer_revoked"), (&expired, "signer_expired")] {
            let r = process_clocked(&c, t, &me(), now(), None, &mut s, "1.0", Instant::now()).await;
            assert_eq!((r.0, reason_of(&r)), (Outcome::Rejected as i32, why.to_string()));
            assert!(!s.contains("s1")); // not recorded
        }
        // the server's clock counts too: inside the window by the agent's clock, past it by the server's
        let soon = mk(r#","not_after":"2026-01-01T00:05:30Z""#);
        let r = process_clocked(&c, &soon, &me(), now(), Some(now() + chrono::Duration::seconds(240)), &mut s, "1.0", Instant::now()).await;
        assert_eq!((r.0, reason_of(&r)), (Outcome::Rejected as i32, "signer_expired".to_string()));
        let fine = mk(r#","not_after":"2027-01-01T00:00:00Z""#);
        let r = process_clocked(&c, &fine, &me(), now(), None, &mut s, "1.0", Instant::now()).await;
        assert_eq!(r.0, Outcome::Succeeded as i32);
    }

    #[test]
    fn the_trust_file_is_reloaded_when_it_changes_and_a_bad_edit_keeps_the_old_trust() {
        use std::time::{Duration as D, SystemTime};
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("trust.json");
        let write = |text: &str, bump: u64| {
            std::fs::write(&p, text).unwrap();
            let f = std::fs::OpenOptions::new().write(true).open(&p).unwrap();
            f.set_modified(SystemTime::now() + D::from_secs(bump)).unwrap();
        };
        let mut trust = Trust::new();
        let mut seen = None;
        write(r#"{"a":{"ed25519":"00"}}"#, 1);
        reload_trust(&p, &mut trust, &mut seen, None);
        assert!(trust.contains_key("a"));
        write(r#"{"a":{"ed25519":"00","revoked":"true"}}"#, 2);
        reload_trust(&p, &mut trust, &mut seen, None);
        assert_eq!(trust["a"].get("revoked").map(String::as_str), Some("true"));
        write("garbage", 3);
        reload_trust(&p, &mut trust, &mut seen, None);
        assert_eq!(trust["a"].get("revoked").map(String::as_str), Some("true")); // the broken edit changed nothing
    }

}

#[cfg(test)]
mod anchor_tests {
    use super::*;
    use serde_json::Value;
    use std::path::{Path, PathBuf};

    fn vector() -> Value {
        serde_json::from_str(include_str!("../testdata/trust_file_vector.json")).unwrap()
    }
    fn anchor(v: &Value) -> envelope::Anchor {
        envelope::parse_anchor(&v["anchor"].to_string()).unwrap()
    }
    fn dir(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("ghost_anchor_{}_{}", std::process::id(), name));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }
    fn put(p: &Path, data: &str, sig: Option<&str>) {
        std::fs::write(p, data).unwrap();
        let sp = format!("{}.trust.sig", p.display());
        match sig {
            Some(s) => std::fs::write(sp, s).unwrap(),
            None => {
                let _ = std::fs::remove_file(sp);
            }
        }
    }

    #[test]
    fn a_signed_file_loads_with_the_anchor() {
        let v = vector();
        let p = dir("ok").join("command_trust.json");
        put(&p, v["data"].as_str().unwrap(), Some(&v["bundle"].to_string()));
        assert!(load_trust(&p, Some(&anchor(&v))).is_ok());
    }

    #[test]
    fn an_unsigned_or_altered_file_is_refused_with_the_anchor() {
        let v = vector();
        let p = dir("bad").join("command_trust.json");
        put(&p, v["data"].as_str().unwrap(), None);
        assert!(load_trust(&p, Some(&anchor(&v))).is_err());
        put(&p, r#"{"k1":{"ed25519":"11"}}"#, Some(&v["bundle"].to_string()));
        assert!(load_trust(&p, Some(&anchor(&v))).is_err());
    }

    #[test]
    fn without_an_anchor_nothing_changes() {
        let v = vector();
        let p = dir("noanchor").join("command_trust.json");
        put(&p, v["data"].as_str().unwrap(), None);
        assert!(load_trust(&p, None).is_ok());
    }

    #[test]
    fn an_unsigned_edit_keeps_the_previous_trust_and_a_later_signature_is_picked_up() {
        let v = vector();
        let a = anchor(&v);
        let p = dir("reload").join("command_trust.json");
        put(&p, v["data"].as_str().unwrap(), Some(&v["bundle"].to_string()));
        let mut trust = load_trust(&p, Some(&a)).unwrap();
        let mut seen = None;
        reload_trust(&p, &mut trust, &mut seen, Some(&a));
        assert!(trust.contains_key("k1"));
        std::thread::sleep(std::time::Duration::from_millis(50));
        // an attacker edits the file and cannot sign it: the old trust (with k1) stays
        put(&p, r#"{"evil":{"ed25519":"11"}}"#, Some(&v["bundle"].to_string()));
        reload_trust(&p, &mut trust, &mut seen, Some(&a));
        assert!(trust.contains_key("k1") && !trust.contains_key("evil"));
        std::thread::sleep(std::time::Duration::from_millis(50));
        // the original, validly signed content is restored: accepted again
        put(&p, v["data"].as_str().unwrap(), Some(&v["bundle"].to_string()));
        reload_trust(&p, &mut trust, &mut seen, Some(&a));
        assert!(trust.contains_key("k1"));
    }
}

#[cfg(test)]
mod serial_tests {
    use super::*;

    fn dir(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("ghost_serial_{}_{}", std::process::id(), name));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn a_file_without_a_serial_counts_as_zero_and_is_unchanged() {
        let (s, body) = split_serial(br#"{"a":{"ed25519":"00"}}"#).unwrap();
        assert_eq!(s, 0);
        assert!(envelope::parse_trust(&body).unwrap().contains_key("a"));
    }

    #[test]
    fn the_serial_is_read_and_is_not_a_signer() {
        let (s, body) = split_serial(br#"{"_serial":7,"a":{"ed25519":"00"}}"#).unwrap();
        let t = envelope::parse_trust(&body).unwrap();
        assert_eq!((s, t.len(), t.contains_key("_serial")), (7, 1, false));
    }

    #[test]
    fn a_bad_serial_is_refused() {
        for bad in [r#"{"_serial":-1}"#, r#"{"_serial":"7"}"#, r#"{"_serial":1.5}"#, r#"{"_serial":null}"#] {
            assert!(split_serial(bad.as_bytes()).is_err(), "{bad}");
        }
    }

    #[test]
    fn an_older_serial_is_refused_and_the_floor_only_rises() {
        let d = dir("floor");
        assert!(enforce_serial_floor(&d, 5).is_ok());
        assert_eq!(std::fs::read_to_string(d.join("trust_serial")).unwrap(), "5");
        assert!(enforce_serial_floor(&d, 4).unwrap_err().contains("rollback refused"));
        assert!(enforce_serial_floor(&d, 5).is_ok());
        assert!(enforce_serial_floor(&d, 9).is_ok());
        assert_eq!(std::fs::read_to_string(d.join("trust_serial")).unwrap(), "9");
        assert!(enforce_serial_floor(&d, 8).is_err());
    }

    #[test]
    fn a_corrupt_floor_file_fails_closed() {
        let d = dir("corrupt");
        std::fs::write(d.join("trust_serial"), "abc").unwrap();
        assert!(enforce_serial_floor(&d, 100).is_err());
    }

    #[test]
    fn a_trust_serial_that_cannot_be_stored_refuses_the_file() {
        let d = dir("nostore");
        std::fs::create_dir_all(d.join("trust_serial.tmp")).unwrap();
        let e = enforce_serial_floor(&d, 5).unwrap_err();
        assert!(e.contains("cannot persist"), "{e}");
    }

    #[test]
    fn the_floor_directory_is_created_when_missing() {
        let d = dir("mk").join("sub").join("deeper");
        assert!(enforce_serial_floor(&d, 3).is_ok());
        assert_eq!(std::fs::read_to_string(d.join("trust_serial")).unwrap(), "3");
    }

    #[test]
    fn load_trust_without_an_anchor_strips_the_serial() {
        let d = dir("load");
        let p = d.join("t.json");
        std::fs::write(&p, r#"{"_serial":9,"a":{"ed25519":"00"}}"#).unwrap();
        let (t, s) = load_trust_serial(&p, None).unwrap();
        assert_eq!((s, t.keys().cloned().collect::<Vec<_>>()), (9, vec!["a".to_string()]));
        assert!(load_trust(&p, None).unwrap().contains_key("a"));
    }
}

#[cfg(test)]
mod fetch_tests {
    use super::*;
    use serde_json::Value;
    use std::path::PathBuf;

    fn vector() -> Value {
        serde_json::from_str(include_str!("../testdata/trust_file_vector.json")).unwrap()
    }
    fn anchor(v: &Value) -> envelope::Anchor {
        envelope::parse_anchor(&v["anchor"].to_string()).unwrap()
    }
    fn dir(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("ghost_fetch_{}_{}", std::process::id(), name));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn a_signed_file_is_installed_and_loads_and_no_temp_files_remain() {
        let v = vector();
        let a = anchor(&v);
        let d = dir("ok");
        let p = d.join("command_trust.json");
        let r = install_fetched(&p, &a, v["data"].as_str().unwrap().as_bytes(), v["bundle"].to_string().as_bytes(), None, 0);
        assert_eq!(r, Ok(true));
        assert!(load_trust(&p, Some(&a)).is_ok());
        let names: Vec<String> = std::fs::read_dir(&d).unwrap().map(|e| e.unwrap().file_name().to_string_lossy().into_owned()).collect();
        assert!(!names.iter().any(|n| n.contains(".fetch")), "{names:?}");
    }

    #[test]
    fn an_altered_or_unsigned_file_is_refused_and_nothing_is_installed() {
        let v = vector();
        let a = anchor(&v);
        let p = dir("bad").join("command_trust.json");
        let sig = v["bundle"].to_string();
        assert!(install_fetched(&p, &a, br#"{"k1":{"ed25519":"11"}}"#, sig.as_bytes(), None, 0).is_err());
        assert!(install_fetched(&p, &a, v["data"].as_str().unwrap().as_bytes(), b"{}", None, 0).is_err());
        assert!(!p.exists());
    }

    #[test]
    fn a_file_below_the_floor_is_refused_as_a_rollback() {
        let v = vector();
        let p = dir("floor").join("command_trust.json");
        let e = install_fetched(&p, &anchor(&v), v["data"].as_str().unwrap().as_bytes(), v["bundle"].to_string().as_bytes(), None, 5).unwrap_err();
        assert!(e.contains("rollback refused"), "{e}");
        assert!(!p.exists());
    }

    #[test]
    fn a_file_that_is_not_newer_than_the_one_in_use_is_ignored() {
        let v = vector();
        let p = dir("same").join("command_trust.json");
        let r = install_fetched(&p, &anchor(&v), v["data"].as_str().unwrap().as_bytes(), v["bundle"].to_string().as_bytes(), Some(0), 0);
        assert_eq!(r, Ok(false));
        assert!(!p.exists());
    }

    #[test]
    fn an_empty_answer_is_refused() {
        let v = vector();
        let p = dir("empty").join("command_trust.json");
        assert!(install_fetched(&p, &anchor(&v), b"", b"", None, 0).is_err());
    }
}
