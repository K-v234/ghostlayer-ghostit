//! Revocation list for agent certificates (item 9c).
//!
//! The gateway verifies a client certificate against the CA, but a CA-signed certificate stays valid until it expires. This list lets an
//! operator cut off one endpoint, one tenant or one certificate at once, without re-issuing the CA. The file (GHOST_GW_REVOKED_FILE) holds
//! one entry per line; `#` starts a comment:
//!     tenant/endpoint                       one endpoint (every certificate it has)
//!     tenant/*                              a whole tenant
//!     spiffe://ghostit.local/tenant/T/endpoint/E   the identity URI itself
//!     serial:0a1b2c                         one certificate by serial number (hex)
//! The file is re-read when it changes (checked at most every 2 s). If a re-read fails, the previous list stays in force: a revocation is
//! never silently dropped because a file was briefly unreadable or deleted. To lift a revocation, remove its line.

use std::collections::HashSet;
use std::path::PathBuf;
use std::sync::Mutex;
use std::time::{Duration, Instant, SystemTime};

const RECHECK: Duration = Duration::from_secs(2);

struct State {
    entries: HashSet<String>,
    stamp: Option<(SystemTime, u64)>,
    checked: Option<Instant>,
}

pub struct Revocations {
    path: Option<PathBuf>,
    recheck: Duration,
    state: Mutex<State>,
}

pub fn parse(text: &str) -> HashSet<String> {
    let mut out = HashSet::new();
    for line in text.lines() {
        let l = line.split('#').next().unwrap_or("").trim();
        if l.is_empty() {
            continue;
        }
        out.insert(match l.strip_prefix("serial:") {
            Some(h) => format!("serial:{}", norm_hex(h)),
            None => l.to_string(),
        });
    }
    out
}

fn norm_hex(h: &str) -> String {
    let t: String = h.trim().chars().filter(|c| *c != ':').flat_map(|c| c.to_lowercase()).collect();
    let t = t.trim_start_matches('0');
    if t.is_empty() { "0".to_string() } else { t.to_string() }
}

pub fn serial_hex(raw: &[u8]) -> String {
    let h: String = raw.iter().map(|b| format!("{b:02x}")).collect();
    norm_hex(&h)
}

impl Revocations {
    pub fn none() -> Self {
        Self { path: None, recheck: RECHECK, state: Mutex::new(State { entries: HashSet::new(), stamp: None, checked: None }) }
    }

    pub fn from_file(path: impl Into<PathBuf>) -> Self {
        Self::from_file_every(path, RECHECK)
    }

    pub fn from_file_every(path: impl Into<PathBuf>, recheck: Duration) -> Self {
        let r = Self { path: Some(path.into()), recheck, state: Mutex::new(State { entries: HashSet::new(), stamp: None, checked: None }) };
        {
            let mut st = r.state.lock().unwrap();
            r.refresh(&mut st);
        }
        r
    }

    pub fn from_env() -> Self {
        match std::env::var("GHOST_GW_REVOKED_FILE") {
            Ok(p) if !p.trim().is_empty() => Self::from_file(p),
            _ => Self::none(),
        }
    }

    fn refresh(&self, st: &mut State) {
        let Some(path) = &self.path else { return };
        st.checked = Some(Instant::now());
        let meta = match std::fs::metadata(path) {
            Ok(m) => m,
            Err(e) => {
                if st.stamp.is_none() {
                    crate::log(&format!("revocation list {} not readable yet ({e}): no revocations in force", path.display()));
                }
                return; // keep what we had
            }
        };
        let stamp = (meta.modified().unwrap_or(SystemTime::UNIX_EPOCH), meta.len());
        if st.stamp == Some(stamp) {
            return;
        }
        match std::fs::read_to_string(path) {
            Ok(t) => {
                let entries = parse(&t);
                crate::log(&format!("revocation list loaded: {} entries", entries.len()));
                st.entries = entries;
                st.stamp = Some(stamp);
            }
            Err(e) => crate::log(&format!("revocation list re-read failed ({e}): keeping the previous list")),
        }
    }

    pub fn is_revoked(&self, uri: &str, tenant: &str, endpoint: &str, serial: &str) -> bool {
        if self.path.is_none() {
            return false;
        }
        let mut st = self.state.lock().unwrap();
        if st.checked.map_or(true, |t| t.elapsed() >= self.recheck) {
            self.refresh(&mut st);
        }
        let e = &st.entries;
        e.contains(uri)
            || e.contains(&format!("{tenant}/{endpoint}"))
            || e.contains(&format!("{tenant}/*"))
            || (!serial.is_empty() && e.contains(&format!("serial:{}", norm_hex(serial))))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};
    static N: AtomicU64 = AtomicU64::new(0);

    fn tmp() -> PathBuf {
        std::env::temp_dir().join(format!("gwrev-{}-{}.txt", std::process::id(), N.fetch_add(1, Ordering::Relaxed)))
    }

    const URI: &str = "spiffe://ghostit.local/tenant/acme/endpoint/pc-1";

    #[test]
    fn parses_comments_blank_lines_and_serials() {
        let e = parse("# header\n\nacme/pc-1   # why\nacme/*\nserial:00AB:cd\nserial:0\n");
        assert!(e.contains("acme/pc-1") && e.contains("acme/*") && e.contains("serial:abcd") && e.contains("serial:0"));
        assert_eq!(e.len(), 4);
    }

    #[test]
    fn serial_formatting_is_canonical() {
        assert_eq!(serial_hex(&[0x00, 0x0a, 0xBC]), "abc");
        assert_eq!(serial_hex(&[0, 0]), "0");
    }

    #[test]
    fn no_file_configured_revokes_nothing() {
        assert!(!Revocations::none().is_revoked(URI, "acme", "pc-1", "ab"));
    }

    #[test]
    fn matches_endpoint_tenant_uri_and_serial_only() {
        let p = tmp();
        std::fs::write(&p, "acme/pc-1\nother/*\nspiffe://ghostit.local/tenant/x/endpoint/y\nserial:ABCD\n").unwrap();
        let r = Revocations::from_file(&p);
        assert!(r.is_revoked(URI, "acme", "pc-1", "01"));
        assert!(!r.is_revoked("u", "acme", "pc-2", "01"));
        assert!(r.is_revoked("u", "other", "anything", ""));
        assert!(r.is_revoked("spiffe://ghostit.local/tenant/x/endpoint/y", "x", "y", ""));
        assert!(r.is_revoked("u", "acme", "pc-9", "00abcd"));
        assert!(!r.is_revoked("u", "acme", "pc-9", "abce"));
        let _ = std::fs::remove_file(&p);
    }

    #[test]
    fn a_changed_file_is_picked_up_and_a_removed_line_lifts_the_revocation() {
        let p = tmp();
        std::fs::write(&p, "acme/pc-1\n").unwrap();
        let r = Revocations::from_file_every(&p, Duration::from_millis(0));
        assert!(r.is_revoked(URI, "acme", "pc-1", ""));
        std::fs::write(&p, "acme/pc-2 # longer so the size differs\n").unwrap();
        assert!(!r.is_revoked(URI, "acme", "pc-1", ""));
        assert!(r.is_revoked("u", "acme", "pc-2", ""));
        let _ = std::fs::remove_file(&p);
    }

    #[test]
    fn a_deleted_or_unreadable_file_keeps_the_previous_list() {
        let p = tmp();
        std::fs::write(&p, "acme/pc-1\n").unwrap();
        let r = Revocations::from_file_every(&p, Duration::from_millis(0));
        assert!(r.is_revoked(URI, "acme", "pc-1", ""));
        std::fs::remove_file(&p).unwrap();
        assert!(r.is_revoked(URI, "acme", "pc-1", ""));
    }

    #[test]
    fn a_missing_file_at_start_means_none_until_it_appears() {
        let p = tmp();
        let r = Revocations::from_file_every(&p, Duration::from_millis(0));
        assert!(!r.is_revoked(URI, "acme", "pc-1", ""));
        std::fs::write(&p, "acme/pc-1\n").unwrap();
        assert!(r.is_revoked(URI, "acme", "pc-1", ""));
        let _ = std::fs::remove_file(&p);
    }
}
