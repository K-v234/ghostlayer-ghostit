//! Network isolation: the `isolate_network` and `release_isolation` actions.
//!
//! Isolation is ONE nftables table (`inet ghost_isolation`) with input and output base chains that drop everything except loopback,
//! ICMPv6 neighbour discovery and the management addresses (control service and gateway). Those addresses come from the agent's own
//! configuration (GHOST_CONTROL_URL, GHOST_GW_URL, optional GHOST_ISOLATION_ALLOW), never from the command, so a signed command cannot widen
//! or narrow what stays reachable. Release deletes the table, so the host's own firewall rules are never touched.
//!
//! Safety properties:
//!  1. The management addresses must resolve, or isolation is refused (no self-lockout).
//!  2. Every isolation has a deadline (default 1 h, at most 24 h); the agent removes it by itself when the deadline passes.
//!  3. The command carries a fencing token (the recovery lease number). A token lower than the highest this endpoint has accepted is refused.
//!  4. State survives an agent restart; if the kernel table is gone (reboot) the agent re-applies it until the deadline.
//!  5. A rule set that cannot be read back, or state that cannot be saved, is rolled back: no unrecorded isolation is left behind.
use crate::pb::Outcome;
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};
use std::io::Write;
use std::net::{IpAddr, ToSocketAddrs};
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::Duration;

pub const TABLE: &str = "ghost_isolation";
pub const DEFAULT_SECONDS: u64 = 3600;
pub const MIN_SECONDS: u64 = 60;
pub const MAX_SECONDS: u64 = 86400;
const STATE_FILE: &str = "isolation.json";

#[derive(Debug, Clone, PartialEq)]
pub struct Params {
    pub fencing_token: u64,
    pub seconds: u64,
    pub reason: String,
}

pub fn parse_params(p: &Map<String, Value>) -> Result<Params, &'static str> {
    let fencing_token = match p.get("fencing_token") {
        None => return Err("fencing_token_required"),
        Some(Value::Number(n)) => n.as_u64().filter(|t| *t >= 1).ok_or("bad_fencing_token")?,
        Some(_) => return Err("bad_fencing_token"),
    };
    let seconds = match p.get("max_seconds") {
        None => DEFAULT_SECONDS,
        Some(Value::Number(n)) => n.as_u64().filter(|s| (MIN_SECONDS..=MAX_SECONDS).contains(s)).ok_or("bad_max_seconds")?,
        Some(_) => return Err("bad_max_seconds"),
    };
    let reason = match p.get("reason") {
        None => String::new(),
        Some(Value::String(s)) if s.len() <= 200 => s.clone(),
        Some(_) => return Err("bad_reason"),
    };
    Ok(Params { fencing_token, seconds, reason })
}

/// (host, port) of a URL such as https://host:9444/path, https://[::1]:9443 or https://user@host. Port defaults to 443.
fn host_port(url: &str) -> Option<(String, u16)> {
    let rest = url.split("://").nth(1).unwrap_or(url);
    let authority = rest.split('/').next()?.rsplit('@').next()?;
    if authority.is_empty() {
        return None;
    }
    if let Some(r) = authority.strip_prefix('[') {
        let (h, tail) = r.split_once(']')?;
        let port = tail.strip_prefix(':').and_then(|p| p.parse().ok()).unwrap_or(443);
        return Some((h.to_string(), port));
    }
    match authority.rsplit_once(':') {
        Some((h, p)) if p.parse::<u16>().is_ok() => Some((h.to_string(), p.parse().ok()?)),
        _ => Some((authority.to_string(), 443)),
    }
}

/// Every management URL must resolve to at least one address; an empty list or an unresolvable name refuses isolation.
pub fn management_addrs(urls: &[String]) -> Result<Vec<String>, String> {
    if urls.is_empty() {
        return Err("no_management_address".into());
    }
    let mut out: Vec<String> = Vec::new();
    for u in urls {
        let (h, port) = host_port(u).ok_or_else(|| format!("bad_management_url:{u}"))?;
        let ips: Vec<IpAddr> = match h.parse::<IpAddr>() {
            Ok(ip) => vec![ip],
            Err(_) => (h.as_str(), port).to_socket_addrs().map(|it| it.map(|s| s.ip()).collect()).unwrap_or_default(),
        };
        if ips.is_empty() {
            return Err(format!("management_unresolvable:{h}"));
        }
        for ip in ips {
            let s = ip.to_string();
            if !out.contains(&s) {
                out.push(s);
            }
        }
    }
    Ok(out)
}

/// Operator-configured extra addresses (GHOST_ISOLATION_ALLOW): comma separated `ip` or `ip/prefix`. Anything else is an error.
pub fn parse_extra(s: &str) -> Result<Vec<String>, String> {
    let mut out = Vec::new();
    for item in s.split(',').map(str::trim).filter(|x| !x.is_empty()) {
        let (addr, prefix) = match item.split_once('/') {
            Some((a, p)) => (a, Some(p)),
            None => (item, None),
        };
        let ip: IpAddr = addr.parse().map_err(|_| format!("bad_allow_entry:{item}"))?;
        if let Some(p) = prefix {
            let n: u8 = p.parse().map_err(|_| format!("bad_allow_entry:{item}"))?;
            if n > if ip.is_ipv4() { 32 } else { 128 } {
                return Err(format!("bad_allow_entry:{item}"));
            }
        }
        out.push(item.to_string());
    }
    Ok(out)
}

/// The nft script: replace the table if it exists, then create it with the drop policy and the allowances.
pub fn ruleset(allow: &[String]) -> String {
    let v4: Vec<&str> = allow.iter().filter(|a| !a.contains(':')).map(|s| s.as_str()).collect();
    let v6: Vec<&str> = allow.iter().filter(|a| a.contains(':')).map(|s| s.as_str()).collect();
    let nd = "icmpv6 type { nd-neighbor-solicit, nd-neighbor-advert, nd-router-solicit, nd-router-advert } accept";
    let chain = |name: &str, iface: &str, dir: &str| {
        let mut c = format!("  chain {name} {{\n    type filter hook {name} priority -150; policy drop;\n    {iface} \"lo\" accept\n");
        if !v4.is_empty() {
            c += &format!("    ip {dir} {{ {} }} accept\n", v4.join(", "));
        }
        if !v6.is_empty() {
            c += &format!("    ip6 {dir} {{ {} }} accept\n", v6.join(", "));
        }
        c += &format!("    {nd}\n  }}\n");
        c
    };
    format!(
        "table inet {TABLE}\ndelete table inet {TABLE}\ntable inet {TABLE} {{\n{}{}}}\n",
        chain("output", "oifname", "daddr"),
        chain("input", "iifname", "saddr")
    )
}

#[derive(Serialize, Deserialize, Default, Clone, Debug, PartialEq)]
pub struct State {
    pub active: bool,
    pub highest_token: u64,
    pub since: i64,
    pub expires_at: i64,
    pub rule_hash: String,
    pub command_id: String,
    pub allow: Vec<String>,
    pub reason: String,
}

fn trunc(s: &str, n: usize) -> String {
    s.chars().take(n).collect()
}

fn hash(s: &str) -> String {
    hex::encode(Sha256::digest(s.as_bytes()))
}

fn rejected(reason: &str) -> (i32, String) {
    (Outcome::Rejected as i32, json!({ "reason": reason }).to_string())
}

fn failed(reason: &str, detail: &str) -> (i32, String) {
    (Outcome::Failed as i32, json!({ "reason": reason, "detail": trunc(detail, 300) }).to_string())
}

/// Which firewall carries the isolation: nftables (Linux) or Windows Firewall block rules through netsh (see fwrules.rs).
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Kind {
    Nft,
    Netsh,
}

pub struct Isolation {
    pub dir: PathBuf,
    pub kind: Kind,
    pub netsh: String,
    pub nft: String,
    pub urls: Vec<String>,
    pub extra_allow: String,
}

impl Isolation {
    pub fn from_env() -> Self {
        let get = |n: &str| std::env::var(n).ok().filter(|v| !v.is_empty());
        Isolation {
            dir: crate::client::state_dir(),
            kind: if cfg!(windows) { Kind::Netsh } else { Kind::Nft },
            netsh: get("GHOST_ISOLATION_NETSH").unwrap_or_else(|| r"C:\Windows\System32\netsh.exe".into()),
            nft: get("GHOST_ISOLATION_NFT").unwrap_or_else(|| "/usr/sbin/nft".into()),
            urls: ["GHOST_CONTROL_URL", "GHOST_GW_URL"].iter().filter_map(|n| get(n)).collect(),
            extra_allow: get("GHOST_ISOLATION_ALLOW").unwrap_or_default(),
        }
    }

    fn state_path(&self) -> PathBuf {
        self.dir.join(STATE_FILE)
    }

    /// A missing file is the empty state; a corrupt one is set aside (kept as .corrupt) so the agent stays usable.
    fn load(&self) -> State {
        let p = self.state_path();
        match std::fs::read_to_string(&p) {
            Ok(t) => serde_json::from_str(&t).unwrap_or_else(|_| {
                let _ = std::fs::rename(&p, p.with_extension("corrupt"));
                State::default()
            }),
            Err(_) => State::default(),
        }
    }

    fn save(&self, st: &State) -> std::io::Result<()> {
        std::fs::create_dir_all(&self.dir)?;
        let p = self.state_path();
        let tmp = p.with_extension("tmp");
        let mut o = std::fs::OpenOptions::new();
        o.create(true).write(true).truncate(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            o.mode(0o600);
        }
        let mut f = o.open(&tmp)?;
        f.write_all(serde_json::to_string(st).unwrap_or_default().as_bytes())?;
        f.sync_all()?;
        std::fs::rename(&tmp, &p)
    }

    fn run_nft(&self, args: &[&str], stdin: Option<&str>) -> Result<String, String> {
        let mut child = Command::new(&self.nft)
            .args(args)
            .stdin(if stdin.is_some() { Stdio::piped() } else { Stdio::null() })
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| format!("cannot run nft: {e}"))?;
        if let (Some(s), Some(mut i)) = (stdin, child.stdin.take()) {
            i.write_all(s.as_bytes()).map_err(|e| format!("cannot write to nft: {e}"))?;
        }
        let out = child.wait_with_output().map_err(|e| format!("nft failed: {e}"))?;
        if out.status.success() {
            Ok(String::from_utf8_lossy(&out.stdout).into_owned())
        } else {
            Err(trunc(&String::from_utf8_lossy(&out.stderr), 300))
        }
    }

    fn run_netsh(&self, args: &[String]) -> Result<String, String> {
        let out = Command::new(&self.netsh)
            .args(args)
            .stdin(Stdio::null())
            .output()
            .map_err(|e| format!("cannot run netsh: {e}"))?;
        if out.status.success() {
            Ok(String::from_utf8_lossy(&out.stdout).into_owned())
        } else {
            // netsh prints its errors on stdout
            Err(trunc(&format!("{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr)).replace(['\r', '\n'], " "), 300))
        }
    }

    fn netsh_args(tail: &[&str]) -> Vec<String> {
        ["advfirewall", "firewall"].iter().chain(tail.iter()).map(|s| s.to_string()).collect()
    }

    /// Put the isolation in place (replacing an earlier one). Windows: remove our rules, add all six; any failure removes them again.
    fn apply_rules(&self, allow: &[String]) -> Result<(), String> {
        match self.kind {
            Kind::Nft => self.run_nft(&["-f", "-"], Some(&ruleset(allow))).map(|_| ()),
            Kind::Netsh => {
                let rules = crate::fwrules::rules(allow)?;
                let _ = self.remove_netsh_rules();
                for r in &rules {
                    let mut a = Self::netsh_args(&["add", "rule"]);
                    a.extend(r.args.iter().cloned());
                    if let Err(e) = self.run_netsh(&a) {
                        let _ = self.remove_netsh_rules();
                        return Err(format!("{}: {e}", r.name));
                    }
                }
                Ok(())
            }
        }
    }

    fn remove_netsh_rules(&self) -> Result<(), String> {
        for n in crate::fwrules::rule_names() {
            let _ = self.run_netsh(&Self::netsh_args(&["delete", "rule", &format!("name={n}")]));
        }
        // none may be left, whether the set was whole or partial
        let left: Vec<String> = crate::fwrules::rule_names()
            .into_iter()
            .filter(|n| self.run_netsh(&Self::netsh_args(&["show", "rule", &format!("name={n}")])).is_ok())
            .collect();
        if left.is_empty() { Ok(()) } else { Err(format!("rules_still_present:{}", left.join(","))) }
    }

    /// All six rules must exist; the text of their definitions is what gets hashed (so a changed or missing rule changes the hash).
    fn netsh_listing(&self) -> Result<String, String> {
        let mut all = String::new();
        for n in crate::fwrules::rule_names() {
            all += &self.run_netsh(&Self::netsh_args(&["show", "rule", &format!("name={n}")]))?;
        }
        Ok(all)
    }

    fn table_listing(&self) -> Result<String, String> {
        match self.kind {
            Kind::Nft => self.run_nft(&["list", "table", "inet", TABLE], None),
            Kind::Netsh => self.netsh_listing(),
        }
    }

    fn remove_table(&self) -> Result<(), String> {
        if self.kind == Kind::Netsh {
            // a partial set (some rules gone) still has to be cleaned: delete every name, then require that none is left
            return self.remove_netsh_rules();
        }
        if self.table_listing().is_err() {
            return Ok(()); // already absent
        }
        self.run_nft(&["delete", "table", "inet", TABLE], None)?;
        match self.table_listing() {
            Ok(_) => Err("table_still_present".into()),
            Err(_) => Ok(()),
        }
    }

    fn allow_list(&self) -> Result<Vec<String>, String> {
        let mut a = management_addrs(&self.urls)?;
        for x in parse_extra(&self.extra_allow)? {
            if !a.contains(&x) {
                a.push(x);
            }
        }
        Ok(a)
    }

    pub fn isolate(&self, command_id: &str, params: &Map<String, Value>, now: i64) -> (i32, String) {
        let p = match parse_params(params) {
            Ok(p) => p,
            Err(r) => return rejected(r),
        };
        let prev = self.load();
        if p.fencing_token < prev.highest_token {
            return (Outcome::Rejected as i32, json!({ "reason": "stale_fencing_token", "highest_token": prev.highest_token }).to_string());
        }
        let allow = match self.allow_list() {
            Ok(a) => a,
            Err(e) => return failed("management_path_unsafe", &e), // never isolate when the control path cannot be kept open
        };
        if let Err(e) = self.apply_rules(&allow) {
            let _ = self.remove_table();
            return failed("firewall_apply_failed", &e);
        }
        let rule_hash = match self.table_listing() {
            Ok(l) => hash(&l),
            Err(e) => {
                let _ = self.remove_table();
                return failed("firewall_readback_failed", &e);
            }
        };
        let st = State {
            active: true,
            highest_token: p.fencing_token.max(prev.highest_token),
            since: if prev.active { prev.since } else { now },
            expires_at: now + p.seconds as i64,
            rule_hash: rule_hash.clone(),
            command_id: command_id.to_string(),
            allow: allow.clone(),
            reason: p.reason,
        };
        if let Err(e) = self.save(&st) {
            let _ = self.remove_table();
            return failed("state_not_saved", &e.to_string());
        }
        (
            Outcome::Succeeded as i32,
            json!({ "isolated": true, "rule_hash": rule_hash, "expires_at": st.expires_at, "allow": allow, "fencing_token": p.fencing_token }).to_string(),
        )
    }

    pub fn release(&self, _command_id: &str, params: &Map<String, Value>, _now: i64) -> (i32, String) {
        let p = match parse_params(params) {
            Ok(p) => p,
            Err(r) => return rejected(r),
        };
        let mut st = self.load();
        if p.fencing_token < st.highest_token {
            return (Outcome::Rejected as i32, json!({ "reason": "stale_fencing_token", "highest_token": st.highest_token }).to_string());
        }
        let was_active = st.active;
        if let Err(e) = self.remove_table() {
            return failed("release_failed", &e);
        }
        st.active = false;
        st.highest_token = p.fencing_token;
        if let Err(e) = self.save(&st) {
            return failed("state_not_saved", &e.to_string());
        }
        (Outcome::Succeeded as i32, json!({ "released": true, "was_active": was_active, "table_present": false, "fencing_token": p.fencing_token }).to_string())
    }

    /// Watchdog step: remove an expired isolation, or re-apply a live one whose kernel table has vanished (reboot, flush).
    pub fn tick(&self, now: i64) -> Option<String> {
        let mut st = self.load();
        if !st.active {
            return None;
        }
        if now >= st.expires_at {
            return match self.remove_table() {
                Ok(()) => {
                    st.active = false;
                    let _ = self.save(&st);
                    Some("isolation_expired_and_released".into())
                }
                Err(e) => Some(format!("expiry_release_failed:{e}")),
            };
        }
        if self.table_listing().is_err() {
            return match self.apply_rules(&st.allow) {
                Ok(_) => {
                    if let Ok(l) = self.table_listing() {
                        st.rule_hash = hash(&l);
                        let _ = self.save(&st);
                    }
                    Some("isolation_reapplied".into())
                }
                Err(e) => Some(format!("reapply_failed:{e}")),
            };
        }
        None
    }

    /// Evidence for report_status: what the state file says and what the kernel actually holds right now.
    pub fn status(&self) -> Value {
        let st = self.load();
        if !st.active {
            return json!({ "active": false, "highest_fencing_token": st.highest_token });
        }
        let live = self.table_listing();
        json!({
            "active": true, "table_present": live.is_ok(), "live_rule_hash": live.as_ref().map(|l| hash(l)).unwrap_or_default(),
            "applied_rule_hash": st.rule_hash, "since": st.since, "expires_at": st.expires_at,
            "highest_fencing_token": st.highest_token, "allow": st.allow, "command_id": st.command_id,
        })
    }
}

/// Background loop run by the agent: restores isolation after a restart or reboot and enforces the deadline.
pub async fn watchdog() {
    loop {
        let now = chrono::Utc::now().timestamp();
        if let Ok(Some(msg)) = tokio::task::spawn_blocking(move || Isolation::from_env().tick(now)).await {
            tracing::warn!(event = %msg, "network isolation watchdog");
        }
        tokio::time::sleep(Duration::from_secs(10)).await;
    }
}

// These tests run fake `nft` and `netsh` shell scripts, so they run on Unix only. The real Windows firewall code is exercised on the lab PC.
#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    const FAKE_NFT: &str = r#"#!/bin/sh
D=$(dirname "$0")
case "$1 $2" in
  "-f -") if [ -f "$D/fail" ]; then cat >/dev/null; echo boom >&2; exit 1; fi; cat > "$D/applied.txt"; touch "$D/present"; exit 0;;
  "list table") if [ -f "$D/present" ]; then cat "$D/applied.txt"; exit 0; fi; echo "No such file or directory" >&2; exit 1;;
  "delete table") if [ -f "$D/present" ]; then rm "$D/present"; exit 0; fi; exit 1;;
esac
exit 2
"#;

    // The fake nft script is written ONCE per test run and hard-linked into every test's folder. Writing a script and executing it straight
    // away races with other test threads that fork: the forked child briefly holds the file open for writing and the exec fails with
    // "text file busy" (ETXTBSY), which made isolation tests fail at random. After the one-time write the script is executed once until that
    // error can no longer occur; nothing opens the file for writing again, so the per-test links are safe.
    fn shared_nft() -> &'static std::path::PathBuf {
        static SHARED: std::sync::OnceLock<std::path::PathBuf> = std::sync::OnceLock::new();
        SHARED.get_or_init(|| {
            let dir = std::env::temp_dir().join(format!("ghostit-fake-nft-{}", std::process::id()));
            std::fs::create_dir_all(&dir).unwrap();
            let f = dir.join("nft");
            std::fs::write(&f, FAKE_NFT).unwrap();
            std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o755)).unwrap();
            for _ in 0..500 {
                match std::process::Command::new(&f).arg("probe").status() {
                    Err(e) if e.raw_os_error() == Some(26) => std::thread::sleep(std::time::Duration::from_millis(10)),
                    _ => break,
                }
            }
            f
        })
    }

    const FAKE_NETSH: &str = r#"#!/bin/sh
D=$(dirname "$0"); R="$D/rules"; mkdir -p "$R"
verb="$3"
name=""
for a in "$@"; do case "$a" in name=*) name="${a#name=}";; esac; done
case "$verb" in
  add) if [ -f "$D/failadd" ] && [ "$name" = "$(cat "$D/failadd")" ]; then echo "The parameter is incorrect."; exit 1; fi
       printf '%s\n' "$@" > "$R/$name"; echo "Ok."; exit 0;;
  delete) if [ -f "$R/$name" ]; then rm "$R/$name"; echo "Deleted 1 rule(s)."; exit 0; fi; echo "No rules match the specified criteria."; exit 1;;
  show) if [ -f "$R/$name" ]; then cat "$R/$name"; exit 0; fi; echo "No rules match the specified criteria."; exit 1;;
esac
exit 2
"#;

    // Same one-time write as shared_nft (see the comment there): avoids "text file busy" when tests run in parallel.
    fn shared_netsh() -> &'static std::path::PathBuf {
        static SHARED: std::sync::OnceLock<std::path::PathBuf> = std::sync::OnceLock::new();
        SHARED.get_or_init(|| {
            let dir = std::env::temp_dir().join(format!("ghostit-fake-netsh-{}", std::process::id()));
            std::fs::create_dir_all(&dir).unwrap();
            let f = dir.join("netsh");
            std::fs::write(&f, FAKE_NETSH).unwrap();
            std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o755)).unwrap();
            for _ in 0..500 {
                match std::process::Command::new(&f).arg("probe").status() {
                    Err(e) if e.raw_os_error() == Some(26) => std::thread::sleep(std::time::Duration::from_millis(10)),
                    _ => break,
                }
            }
            f
        })
    }

    fn rig_win(urls: &[&str]) -> (tempfile::TempDir, Isolation) {
        let d = tempfile::tempdir().unwrap();
        let ns = d.path().join("netsh");
        std::fs::hard_link(shared_netsh(), &ns).expect("hard link the fake netsh into the test folder");
        let iso = Isolation {
            dir: d.path().join("state"),
            kind: Kind::Netsh,
            netsh: ns.to_string_lossy().into_owned(),
            nft: String::new(),
            urls: urls.iter().map(|s| s.to_string()).collect(),
            extra_allow: String::new(),
        };
        (d, iso)
    }
    fn win_rules(d: &tempfile::TempDir) -> usize {
        std::fs::read_dir(d.path().join("rules")).map(|r| r.count()).unwrap_or(0)
    }

    fn rig(urls: &[&str]) -> (tempfile::TempDir, Isolation) {
        let d = tempfile::tempdir().unwrap();
        let nft = d.path().join("nft");
        std::fs::hard_link(shared_nft(), &nft).expect("hard link the fake nft into the test folder");
        let iso = Isolation {
            dir: d.path().join("state"),
            kind: Kind::Nft,
            netsh: String::new(),
            nft: nft.to_string_lossy().into_owned(),
            urls: urls.iter().map(|s| s.to_string()).collect(),
            extra_allow: String::new(),
        };
        (d, iso)
    }
    fn present(d: &tempfile::TempDir) -> bool {
        d.path().join("present").exists()
    }
    fn p(v: Value) -> Map<String, Value> {
        v.as_object().unwrap().clone()
    }
    fn js(r: &(i32, String)) -> Value {
        serde_json::from_str(&r.1).unwrap()
    }
    const OK: i32 = Outcome::Succeeded as i32;
    const REJ: i32 = Outcome::Rejected as i32;
    const FAIL: i32 = Outcome::Failed as i32;

    #[test]
    fn parameters_are_validated() {
        assert_eq!(parse_params(&p(json!({}))), Err("fencing_token_required"));
        assert_eq!(parse_params(&p(json!({"fencing_token": 0}))), Err("bad_fencing_token"));
        assert_eq!(parse_params(&p(json!({"fencing_token": "7"}))), Err("bad_fencing_token"));
        assert_eq!(parse_params(&p(json!({"fencing_token": 3, "max_seconds": 5}))), Err("bad_max_seconds"));
        assert_eq!(parse_params(&p(json!({"fencing_token": 3, "max_seconds": 999999}))), Err("bad_max_seconds"));
        assert_eq!(parse_params(&p(json!({"fencing_token": 3, "reason": 5}))), Err("bad_reason"));
        let ok = parse_params(&p(json!({"fencing_token": 3}))).unwrap();
        assert_eq!((ok.fencing_token, ok.seconds), (3, DEFAULT_SECONDS));
    }

    #[test]
    fn management_addresses_come_from_urls_and_must_resolve() {
        let a = management_addrs(&["https://127.0.0.1:9444".into(), "https://[::1]:9443/x".into(), "https://u@127.0.0.1:9443".into()]).unwrap();
        assert_eq!(a, vec!["127.0.0.1".to_string(), "::1".to_string()]);
        assert_eq!(management_addrs(&[]), Err("no_management_address".into()));
        assert!(management_addrs(&["https://no-such-host.invalid:9444".into()]).unwrap_err().starts_with("management_unresolvable"));
    }

    #[test]
    fn extra_allow_entries_are_validated() {
        assert_eq!(parse_extra("10.0.0.0/8, 172.18.0.9").unwrap(), vec!["10.0.0.0/8", "172.18.0.9"]);
        assert!(parse_extra("evil;rm -rf").is_err());
        assert!(parse_extra("10.0.0.0/33").is_err());
        assert!(parse_extra("fd00::/129").is_err());
        assert_eq!(parse_extra("").unwrap(), Vec::<String>::new());
    }

    #[test]
    fn ruleset_drops_everything_except_loopback_and_management() {
        let r = ruleset(&["172.18.0.9".into(), "::1".into()]);
        assert!(r.contains("policy drop"));
        assert!(r.contains("oifname \"lo\" accept") && r.contains("iifname \"lo\" accept"));
        assert!(r.contains("ip daddr { 172.18.0.9 } accept") && r.contains("ip saddr { 172.18.0.9 } accept"));
        assert!(r.contains("ip6 daddr { ::1 } accept"));
        assert!(r.starts_with("table inet ghost_isolation\ndelete table inet ghost_isolation\n"));
        assert_eq!(r.matches("hook output").count() + r.matches("hook input").count(), 2);
    }

    #[test]
    fn isolate_applies_records_and_reports_the_rule_hash() {
        let (d, iso) = rig(&["https://127.0.0.1:9444"]);
        let r = iso.isolate("c1", &p(json!({"fencing_token": 5, "max_seconds": 120, "reason": "canary"})), 1000);
        assert_eq!(r.0, OK);
        let j = js(&r);
        assert_eq!((j["isolated"].as_bool(), j["expires_at"].as_i64()), (Some(true), Some(1120)));
        assert_eq!(j["rule_hash"].as_str().unwrap().len(), 64);
        assert!(present(&d));
        let st = iso.load();
        assert_eq!((st.active, st.highest_token, st.command_id.as_str(), st.reason.as_str()), (true, 5, "c1", "canary"));
    }

    #[test]
    fn stale_fencing_token_is_refused_equal_or_newer_accepted() {
        let (d, iso) = rig(&["https://127.0.0.1:9444"]);
        assert_eq!(iso.isolate("c1", &p(json!({"fencing_token": 5})), 1000).0, OK);
        let stale = iso.isolate("c2", &p(json!({"fencing_token": 4})), 1001);
        assert_eq!((stale.0, js(&stale)["reason"].as_str()), (REJ, Some("stale_fencing_token")));
        assert_eq!(iso.isolate("c3", &p(json!({"fencing_token": 5})), 1002).0, OK);
        assert_eq!(iso.isolate("c4", &p(json!({"fencing_token": 6})), 1003).0, OK);
        assert_eq!(iso.load().highest_token, 6);
        let stale_release = iso.release("c5", &p(json!({"fencing_token": 5})), 1004);
        assert_eq!((stale_release.0, js(&stale_release)["reason"].as_str()), (REJ, Some("stale_fencing_token")));
        assert!(present(&d)); // a stale controller cannot lift the isolation
    }

    #[test]
    fn missing_fencing_token_is_rejected_and_nothing_is_applied() {
        let (d, iso) = rig(&["https://127.0.0.1:9444"]);
        let r = iso.isolate("c1", &p(json!({})), 1000);
        assert_eq!((r.0, js(&r)["reason"].as_str()), (REJ, Some("fencing_token_required")));
        assert!(!present(&d));
    }

    #[test]
    fn isolation_is_refused_when_the_management_path_cannot_be_kept_open() {
        let (d, iso) = rig(&["https://no-such-host.invalid:9444"]);
        let r = iso.isolate("c1", &p(json!({"fencing_token": 1})), 1000);
        assert_eq!((r.0, js(&r)["reason"].as_str()), (FAIL, Some("management_path_unsafe")));
        assert!(!present(&d) && !iso.load().active);
        let (d2, none) = rig(&[]);
        assert_eq!(none.isolate("c1", &p(json!({"fencing_token": 1})), 1000).0, FAIL);
        assert!(!present(&d2));
    }

    #[test]
    fn nft_failure_leaves_nothing_active() {
        let (d, iso) = rig(&["https://127.0.0.1:9444"]);
        std::fs::write(d.path().join("fail"), "").unwrap();
        let r = iso.isolate("c1", &p(json!({"fencing_token": 1})), 1000);
        assert_eq!((r.0, js(&r)["reason"].as_str()), (FAIL, Some("firewall_apply_failed")));
        assert!(!present(&d) && !iso.load().active);
    }

    #[test]
    fn state_that_cannot_be_saved_rolls_the_rules_back() {
        let (d, mut iso) = rig(&["https://127.0.0.1:9444"]);
        iso.dir = d.path().join("nft"); // a file, not a directory: create_dir_all fails
        let r = iso.isolate("c1", &p(json!({"fencing_token": 1})), 1000);
        assert_eq!((r.0, js(&r)["reason"].as_str()), (FAIL, Some("state_not_saved")));
        assert!(!present(&d));
    }

    #[test]
    fn release_removes_the_table_and_is_idempotent() {
        let (d, iso) = rig(&["https://127.0.0.1:9444"]);
        iso.isolate("c1", &p(json!({"fencing_token": 5})), 1000);
        let r = iso.release("c2", &p(json!({"fencing_token": 5})), 1010);
        assert_eq!(r.0, OK);
        assert_eq!((js(&r)["was_active"].as_bool(), js(&r)["table_present"].as_bool()), (Some(true), Some(false)));
        assert!(!present(&d));
        assert_eq!((iso.load().active, iso.load().highest_token), (false, 5));
        let again = iso.release("c3", &p(json!({"fencing_token": 5})), 1020);
        assert_eq!((again.0, js(&again)["was_active"].as_bool()), (OK, Some(false)));
    }

    #[test]
    fn watchdog_expires_an_old_isolation_and_reapplies_a_lost_one() {
        let (d, iso) = rig(&["https://127.0.0.1:9444"]);
        assert_eq!(iso.tick(1000), None); // nothing active
        iso.isolate("c1", &p(json!({"fencing_token": 1, "max_seconds": 120})), 1000);
        assert_eq!(iso.tick(1050), None); // live and present
        std::fs::remove_file(d.path().join("present")).unwrap(); // reboot / flush
        assert_eq!(iso.tick(1060).as_deref(), Some("isolation_reapplied"));
        assert!(present(&d));
        assert_eq!(iso.tick(1121).as_deref(), Some("isolation_expired_and_released"));
        assert!(!present(&d) && !iso.load().active);
        assert_eq!(iso.load().highest_token, 1); // the fencing floor is kept
    }

    #[test]
    fn status_reports_live_evidence() {
        let (_d, iso) = rig(&["https://127.0.0.1:9444"]);
        assert_eq!(iso.status()["active"], false);
        iso.isolate("c1", &p(json!({"fencing_token": 2})), 1000);
        let s = iso.status();
        assert_eq!((s["active"].as_bool(), s["table_present"].as_bool()), (Some(true), Some(true)));
        assert_eq!(s["live_rule_hash"], s["applied_rule_hash"]);
    }

    #[test]
    fn a_corrupt_state_file_is_set_aside_not_fatal() {
        let (_d, iso) = rig(&["https://127.0.0.1:9444"]);
        std::fs::create_dir_all(&iso.dir).unwrap();
        std::fs::write(iso.dir.join("isolation.json"), "{not json").unwrap();
        assert_eq!(iso.isolate("c1", &p(json!({"fencing_token": 1})), 1000).0, OK);
        assert!(iso.dir.join("isolation.corrupt").exists());
    }

    #[test]
    fn windows_isolate_installs_six_block_rules_that_exclude_the_manager() {
        let (d, iso) = rig_win(&["https://192.168.154.130:9444"]);
        let r = iso.isolate("w1", &p(json!({"fencing_token": 2, "max_seconds": 120})), 1000);
        assert_eq!(r.0, OK, "{}", r.1);
        assert_eq!(win_rules(&d), 6);
        let out_v4 = std::fs::read_to_string(d.path().join("rules/GhostIT-Isolation-out-v4")).unwrap();
        assert!(out_v4.contains("action=block") && out_v4.contains("dir=out") && out_v4.contains("remoteip="));
        assert!(!out_v4.contains("192.168.154.130-") && !out_v4.contains("-192.168.154.130"), "{out_v4}");
        assert!(out_v4.contains("192.168.154.129") && out_v4.contains("192.168.154.131"), "{out_v4}");
        assert_eq!(js(&r)["rule_hash"].as_str().unwrap().len(), 64);
        let st = iso.load();
        assert_eq!((st.active, st.highest_token), (true, 2));
    }

    #[test]
    fn windows_release_removes_every_rule_and_is_repeatable() {
        let (d, iso) = rig_win(&["https://192.168.154.130:9444"]);
        assert_eq!(iso.isolate("w1", &p(json!({"fencing_token": 2})), 1000).0, OK);
        let r = iso.release("w2", &p(json!({"fencing_token": 3})), 1010);
        assert_eq!(r.0, OK, "{}", r.1);
        assert_eq!(win_rules(&d), 0);
        assert_eq!(iso.release("w3", &p(json!({"fencing_token": 3})), 1020).0, OK); // releasing twice is harmless
        assert!(!iso.load().active);
    }

    #[test]
    fn windows_failure_halfway_leaves_no_rules_and_no_state() {
        let (d, iso) = rig_win(&["https://192.168.154.130:9444"]);
        std::fs::create_dir_all(d.path().join("rules")).unwrap();
        std::fs::write(d.path().join("failadd"), "GhostIT-Isolation-out-v4").unwrap(); // fourth rule fails to add
        let r = iso.isolate("w1", &p(json!({"fencing_token": 2})), 1000);
        assert_eq!((r.0, js(&r)["reason"].as_str()), (FAIL, Some("firewall_apply_failed")));
        assert_eq!(win_rules(&d), 0);
        assert!(!iso.load().active);
    }

    #[test]
    fn windows_stale_token_cannot_release() {
        let (d, iso) = rig_win(&["https://192.168.154.130:9444"]);
        assert_eq!(iso.isolate("w1", &p(json!({"fencing_token": 5})), 1000).0, OK);
        let r = iso.release("w2", &p(json!({"fencing_token": 4})), 1001);
        assert_eq!((r.0, js(&r)["reason"].as_str()), (REJ, Some("stale_fencing_token")));
        assert_eq!(win_rules(&d), 6);
    }

    #[test]
    fn windows_watchdog_repairs_a_missing_rule_and_enforces_the_deadline() {
        let (d, iso) = rig_win(&["https://192.168.154.130:9444"]);
        assert_eq!(iso.isolate("w1", &p(json!({"fencing_token": 2, "max_seconds": 120})), 1000).0, OK);
        assert_eq!(iso.tick(1010), None);
        std::fs::remove_file(d.path().join("rules/GhostIT-Isolation-in-v6udp")).unwrap(); // somebody deleted one rule
        assert_eq!(iso.tick(1020).as_deref(), Some("isolation_reapplied"));
        assert_eq!(win_rules(&d), 6);
        assert_eq!(iso.tick(1120).as_deref(), Some("isolation_expired_and_released"));
        assert_eq!(win_rules(&d), 0);
        assert!(!iso.load().active);
    }

    #[test]
    fn windows_status_shows_what_the_firewall_holds() {
        let (d, iso) = rig_win(&["https://192.168.154.130:9444"]);
        assert_eq!(iso.status()["active"], json!(false));
        assert_eq!(iso.isolate("w1", &p(json!({"fencing_token": 2})), 1000).0, OK);
        let s = iso.status();
        assert_eq!((s["active"].as_bool(), s["table_present"].as_bool()), (Some(true), Some(true)));
        assert_eq!(s["live_rule_hash"], s["applied_rule_hash"]);
        std::fs::remove_file(d.path().join("rules/GhostIT-Isolation-out-v4")).unwrap();
        assert_eq!(iso.status()["table_present"].as_bool(), Some(false));
    }

    #[test]
    fn windows_refuses_when_the_management_path_is_unresolvable() {
        let (d, iso) = rig_win(&["https://no-such-host.invalid:9444"]);
        let r = iso.isolate("w1", &p(json!({"fencing_token": 1})), 1000);
        assert_eq!((r.0, js(&r)["reason"].as_str()), (FAIL, Some("management_path_unsafe")));
        assert_eq!(win_rules(&d), 0);
    }
}
