//! Host automation list: the few root-owned scripts and programs of the platform itself that legitimately start shells.
//!
//! The detection engine raises C10 ("a root-owned process started a shell") for every such start. Container health checks are
//! handled by the cgroup marker; this list covers the host's own timers and the agent. An exec event is marked
//! `host_automation=<entry id>` only when ALL of these hold:
//!   * the list file is a regular file owned by root and not writable by group or others (same rule as the cgroup list);
//!   * the entry is complete (id, owner, reason, expiry, what it may run) and not expired, and its expiry is at most
//!     MAX_DAYS ahead, so nothing is exempt "forever";
//!   * the caller's executable and/or script path (read from /proc at the moment of the exec, before it happens) equal the entry;
//!     an entry for a fixed inline command (no script file) may instead pin the caller's exact full argv with `cmdline`, which
//!     always requires `caller_exe` too. Accepted residual risk: a root attacker can run that same command line;
//!   * a script named by the entry is a regular file owned by root, not writable by group or others, in a directory with the same
//!     properties: a root process running a user-writable script is a privilege-escalation path and is never exempted;
//!   * the program being started is one the entry lists.
//! Anything unreadable or unmatched leaves the event unmarked, so the rule alerts as before. The event itself is always reported.
use serde::Deserialize;
use std::os::unix::fs::MetadataExt;
use std::path::Path;

pub const MAX_DAYS: i64 = 400;

#[derive(Debug, Clone, Deserialize)]
pub struct Entry {
    pub id: String,
    pub owner: String,
    pub reason: String,
    /// "YYYY-MM-DD", last day the entry applies.
    pub expires: String,
    #[serde(default)]
    pub caller_exe: Vec<String>,
    #[serde(default)]
    pub script: Option<String>,
    /// The caller's complete argv (argv[0] included), compared exactly. For a fixed inline command that has no script file, such as a
    /// systemd `ExecCondition=sh -c '...'`. Only allowed together with `caller_exe`, so the executable is always pinned too.
    #[serde(default)]
    pub cmdline: Option<Vec<String>>,
    /// Basenames of the programs the caller may start (python3.x is read as python3).
    pub runs: Vec<String>,
}

#[derive(Debug, Clone, Default)]
pub struct Policy {
    pub entries: Vec<Entry>,
}

#[derive(Deserialize)]
struct File {
    version: u32,
    entries: Vec<Entry>,
}

/// Days since 1970-01-01 for a civil date.
fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146097 + doe - 719468
}

pub fn parse_date(s: &str) -> Option<i64> {
    let mut it = s.split('-');
    let (y, m, d) = (it.next()?.parse::<i64>().ok()?, it.next()?.parse::<i64>().ok()?, it.next()?.parse::<i64>().ok()?);
    if it.next().is_some() || !(1..=12).contains(&m) || !(1..=31).contains(&d) || !(2000..=2100).contains(&y) {
        return None;
    }
    Some(days_from_civil(y, m, d))
}

pub fn today_days() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| (d.as_secs() / 86400) as i64)
        .unwrap_or(0)
}

fn norm_program(name: &str) -> String {
    let n = name.rsplit('/').next().unwrap_or(name).to_ascii_lowercase();
    if n.starts_with("python") && n[6..].chars().all(|c| c.is_ascii_digit() || c == '.') { "python3".to_string() } else { n }
}

impl Entry {
    fn valid(&self, today: i64) -> bool {
        if self.id.is_empty() || self.owner.is_empty() || self.reason.is_empty() || self.runs.is_empty() {
            return false;
        }
        if self.caller_exe.is_empty() && self.script.is_none() {
            return false; // would match any caller
        }
        if self.cmdline.as_ref().map_or(false, |c| c.is_empty() || self.caller_exe.is_empty()) {
            return false; // an exact command line must come with the executable it belongs to
        }
        if self.caller_exe.iter().any(|p| !p.starts_with('/')) || self.script.as_deref().map_or(false, |p| !p.starts_with('/')) {
            return false;
        }
        match parse_date(&self.expires) {
            Some(exp) => exp >= today && exp - today <= MAX_DAYS,
            None => false,
        }
    }
}

impl Policy {
    /// Parse a policy text; invalid or expired entries are dropped (never partially applied).
    pub fn parse(text: &str, today: i64) -> Result<Policy, String> {
        let f: File = serde_json::from_str(text).map_err(|e| format!("automation policy: {}", e))?;
        if f.version != 1 {
            return Err(format!("automation policy: unsupported version {}", f.version));
        }
        Ok(Policy { entries: f.entries.into_iter().filter(|e| e.valid(today)).collect() })
    }

    /// True when `exe` is a listed caller of some entry whose `runs` include `target`. Used only to decide whether a failed match is
    /// worth re-reading the caller for: a process in the middle of execve shows an empty or cut-off command line for a moment.
    pub fn could_match(&self, exe: &str, target: &str) -> bool {
        let prog = norm_program(target);
        self.entries.iter().any(|e| e.runs.iter().any(|r| norm_program(r) == prog) && e.caller_exe.iter().any(|p| p == exe))
    }

    /// The entry id that covers this exec, if any. `cmdline` is the caller's argv; `script_ok` says whether a script path is
    /// trustworthy on disk (see module docs). `target` is the path of the program about to start.
    pub fn matching(&self, exe: &str, cmdline: &[String], target: &str, script_ok: &dyn Fn(&str) -> bool) -> Option<&str> {
        let prog = norm_program(target);
        self.entries.iter().find_map(|e| {
            if !e.runs.iter().any(|r| norm_program(r) == prog) {
                return None;
            }
            if !e.caller_exe.is_empty() && !e.caller_exe.iter().any(|p| p == exe) {
                return None;
            }
            if let Some(c) = &e.cmdline {
                if cmdline != c.as_slice() {
                    return None;
                }
            }
            if let Some(s) = &e.script {
                // the interpreter line puts the script right after the interpreter: argv[1], or argv[2] after a flag
                if !cmdline.iter().skip(1).take(2).any(|a| a == s) || !script_ok(s) {
                    return None;
                }
            }
            Some(e.id.as_str())
        })
    }
}

fn safe_meta(md: &std::fs::Metadata) -> bool {
    md.uid() == 0 && md.mode() & 0o022 == 0
}

/// True when `path` is a regular file owned by root, not writable by group or others, in a directory with the same properties.
pub fn script_trusted(path: &str) -> bool {
    let p = Path::new(path);
    let (Ok(md), Some(dir)) = (std::fs::symlink_metadata(p), p.parent()) else { return false };
    if !md.is_file() || !safe_meta(&md) {
        return false;
    }
    std::fs::metadata(dir).map(|d| d.is_dir() && safe_meta(&d)).unwrap_or(false)
}

/// Load the policy from `file`; the file itself must be a regular file owned by root and not writable by group or others.
pub fn load(file: &Path, today: i64) -> Result<Policy, String> {
    let md = std::fs::metadata(file).map_err(|e| format!("{}: {}", file.display(), e))?;
    if !md.is_file() || !safe_meta(&md) {
        return Err(format!("{}: must be a regular file owned by root and not writable by group or others", file.display()));
    }
    let text = std::fs::read_to_string(file).map_err(|e| format!("{}: {}", file.display(), e))?;
    Policy::parse(&text, today)
}

#[cfg(test)]
mod tests {
    use super::*;

    const TODAY: i64 = 20_443; // an arbitrary day; every date in these tests is built relative to it

    fn text(expires: &str) -> String {
        format!(
            r#"{{"version":1,"entries":[
              {{"id":"agent-drops","owner":"ops","reason":"metrics timer","expires":"{e}",
                "caller_exe":["/usr/bin/bash"],"script":"/opt/ghostit/scripts/agent_drop_metrics.sh","runs":["bash","python3"]}},
              {{"id":"agent-self","owner":"ops","reason":"agent helper","expires":"{e}",
                "caller_exe":["/opt/ghostit/ghost-agent"],"runs":["python3"]}}]}}"#,
            e = expires
        )
    }

    fn argv(v: &[&str]) -> Vec<String> {
        v.iter().map(|s| s.to_string()).collect()
    }

    fn future(days: i64) -> String {
        // civil date `days` after TODAY (inverse of days_from_civil, test helper only)
        let z = TODAY + days + 719468;
        let era = z.div_euclid(146097);
        let doe = z - era * 146097;
        let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
        let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
        let mp = (5 * doy + 2) / 153;
        let d = doy - (153 * mp + 2) / 5 + 1;
        let m = if mp < 10 { mp + 3 } else { mp - 9 };
        let y = yoe + era * 400 + if m <= 2 { 1 } else { 0 };
        format!("{}-{:02}-{:02}", y, m, d)
    }

    #[test]
    fn dates() {
        assert_eq!(parse_date("2000-03-01").map(|d| d - parse_date("2000-02-28").unwrap()), Some(2)); // 2000 is a leap year
        assert_eq!(parse_date(&future(0)), Some(TODAY));
        assert_eq!(parse_date("2026-12-21").map(|d| d - parse_date("2026-12-20").unwrap()), Some(1));
        assert_eq!(parse_date("2026-13-01"), None);
        assert_eq!(parse_date("nope"), None);
    }

    #[test]
    fn matches_script_and_exe_exactly() {
        let p = Policy::parse(&text(&future(100)), TODAY).unwrap();
        assert_eq!(p.entries.len(), 2);
        let ok = |_: &str| true;
        let cmd = argv(&["/usr/bin/bash", "/opt/ghostit/scripts/agent_drop_metrics.sh"]);
        assert_eq!(p.matching("/usr/bin/bash", &cmd, "/usr/bin/python3.11", &ok), Some("agent-drops"));
        // different script, different interpreter, or a program the entry does not list: no match
        assert_eq!(p.matching("/usr/bin/bash", &argv(&["/usr/bin/bash", "/tmp/evil.sh"]), "/bin/bash", &ok), None);
        assert_eq!(p.matching("/usr/bin/python3", &cmd, "/bin/bash", &ok), None);
        assert_eq!(p.matching("/usr/bin/bash", &cmd, "/usr/bin/nc", &ok), None);
        assert_eq!(p.matching("/opt/ghostit/ghost-agent", &[], "/usr/bin/python3", &ok), Some("agent-self"));
        assert_eq!(p.matching("/opt/ghostit/ghost-agent", &[], "/bin/sh", &ok), None);
    }

    #[test]
    fn untrusted_script_is_never_exempt() {
        let p = Policy::parse(&text(&future(100)), TODAY).unwrap();
        let cmd = argv(&["/usr/bin/bash", "/opt/ghostit/scripts/agent_drop_metrics.sh"]);
        assert_eq!(p.matching("/usr/bin/bash", &cmd, "/bin/bash", &|_| false), None);
    }

    #[test]
    fn expired_or_endless_or_incomplete_entries_are_dropped() {
        assert_eq!(Policy::parse(&text(&future(-1)), TODAY).unwrap().entries.len(), 0);
        assert_eq!(Policy::parse(&text(&future(MAX_DAYS + 30)), TODAY).unwrap().entries.len(), 0);
        let any_caller = r#"{"version":1,"entries":[{"id":"x","owner":"o","reason":"r","expires":"2099-01-01","runs":["bash"]}]}"#;
        assert_eq!(Policy::parse(any_caller, TODAY).unwrap().entries.len(), 0);
        assert!(Policy::parse("{\"version\":2,\"entries\":[]}", TODAY).is_err());
        assert!(Policy::parse("not json", TODAY).is_err());
    }

    #[test]
    fn script_trust_checks_owner_and_mode() {
        let dir = std::env::temp_dir().join(format!("ghost-auto-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let f = dir.join("s.sh");
        std::fs::write(&f, "#!/bin/sh\n").unwrap();
        // the test user is normally not root, so this file must be rejected whatever its mode
        if unsafe { libc::geteuid() } != 0 {
            assert!(!script_trusted(f.to_str().unwrap()));
        }
        assert!(!script_trusted("/definitely/not/here"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn load_rejects_a_policy_file_that_is_not_root_owned() {
        let dir = std::env::temp_dir().join(format!("ghost-pol-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let f = dir.join("p.json");
        std::fs::write(&f, text("2099-01-01")).unwrap();
        if unsafe { libc::geteuid() } != 0 {
            assert!(load(&f, TODAY).is_err());
        }
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[cfg(test)]
mod could_match_tests {
    use super::*;
    #[test]
    fn only_listed_callers_of_listed_programs_are_worth_a_retry() {
        let p = Policy::parse(r#"{"version":1,"entries":[{"id":"t","owner":"o","reason":"r","expires":"2027-06-01",
            "caller_exe":["/usr/bin/bash"],"script":"/opt/ghostit/scripts/a.sh","runs":["bash","python3"]}]}"#, parse_date("2026-12-21").unwrap()).unwrap();
        assert!(p.could_match("/usr/bin/bash", "/usr/sbin/bash"));
        assert!(p.could_match("/usr/bin/bash", "/usr/bin/python3"));
        assert!(!p.could_match("/usr/bin/bash", "/usr/bin/sleep"));
        assert!(!p.could_match("/usr/bin/dash", "/usr/bin/bash"));
    }
}

#[cfg(test)]
mod cmdline_tests {
    use super::*;
    fn pol(extra: &str) -> Result<Policy, String> {
        Policy::parse(&format!(r#"{{"version":1,"entries":[{{"id":"c","owner":"o","reason":"r","expires":"2027-06-01",
            "caller_exe":["/usr/bin/dash"],"runs":["sh"]{}}}]}}"#, extra), parse_date("2026-12-21").unwrap())
    }
    fn v(a: &[&str]) -> Vec<String> { a.iter().map(|x| x.to_string()).collect() }
    fn ok(_: &str) -> bool { true }

    #[test]
    fn exact_command_line_matches_and_any_difference_does_not() {
        let p = pol(r#","cmdline":["sh","-c","test x"]"#).unwrap();
        assert_eq!(p.matching("/usr/bin/dash", &v(&["sh", "-c", "test x"]), "/usr/bin/sh", &ok), Some("c"));
        assert_eq!(p.matching("/usr/bin/dash", &v(&["sh", "-c", "test y"]), "/usr/bin/sh", &ok), None);
        assert_eq!(p.matching("/usr/bin/dash", &v(&["sh", "-c", "test x", "extra"]), "/usr/bin/sh", &ok), None);
        assert_eq!(p.matching("/usr/bin/dash", &v(&[]), "/usr/bin/sh", &ok), None);
        assert_eq!(p.matching("/usr/bin/bash", &v(&["sh", "-c", "test x"]), "/usr/bin/sh", &ok), None);
    }

    #[test]
    fn a_command_line_without_a_pinned_executable_is_rejected() {
        let p = Policy::parse(r#"{"version":1,"entries":[{"id":"c","owner":"o","reason":"r","expires":"2027-06-01",
            "script":"/opt/x.sh","cmdline":["sh"],"runs":["sh"]}]}"#, parse_date("2026-12-21").unwrap()).unwrap();
        assert!(p.entries.is_empty());
        assert!(pol(r#","cmdline":[]"#).unwrap().entries.is_empty());
    }
}
