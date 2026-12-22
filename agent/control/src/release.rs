//! Signed releases: an endpoint installs a new binary only if a manifest of file hashes carries a valid hybrid signature
//! (Ed25519 + ML-DSA-65, the format trust/pqtrust.py writes and `envelope::verify_trust_file` checks) from the release anchor,
//! the manifest is not expired, its serial is not lower than the one already installed, and every file to install has exactly the listed SHA-256.
//! Written by scripts/release/sign_release.py. Used through `ghostit-pki verify-release` (scripts/windows/update_agent.ps1).
use crate::envelope::{verify_trust_file, Anchor};
use chrono::{DateTime, Utc};
use serde_json::Value;

pub const SCHEMA: &str = "ghostit-release-v1";

#[derive(Debug, PartialEq)]
pub struct Release {
    pub serial: u64,
    pub version: String,
    pub files: usize,
}

fn is_hex64(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// `files`: (name, sha256 hex of the file as it is on this machine) for each file about to be installed. At least one is required.
pub fn verify_release(manifest: &[u8], bundle_json: &str, anchor: &Anchor, now: DateTime<Utc>, min_serial: u64, files: &[(String, String)]) -> Result<Release, String> {
    verify_trust_file(manifest, bundle_json, anchor).map_err(|e| format!("release signature refused: {e}"))?;
    let m: Value = serde_json::from_slice(manifest).map_err(|e| format!("manifest is not JSON: {e}"))?;
    if m.get("schema").and_then(Value::as_str) != Some(SCHEMA) {
        return Err("manifest has the wrong schema".into());
    }
    let serial = m.get("serial").and_then(Value::as_u64).filter(|s| *s >= 1).ok_or("manifest has no valid serial")?;
    if serial < min_serial {
        return Err(format!("release serial {serial} is older than the installed serial {min_serial}: refusing a rollback"));
    }
    let version = m.get("version").and_then(Value::as_str).ok_or("manifest has no version")?.to_string();
    if let Some(t) = m.get("not_after") {
        let t = t.as_str().and_then(|s| DateTime::parse_from_rfc3339(s).ok()).ok_or("manifest not_after cannot be read")?;
        if now > t.with_timezone(&Utc) {
            return Err("release manifest has expired".into());
        }
    }
    let listed = m.get("files").and_then(Value::as_object).ok_or("manifest lists no files")?;
    if files.is_empty() {
        return Err("no file given to check".into());
    }
    for (name, got) in files {
        let want = listed.get(name).and_then(Value::as_str).ok_or_else(|| format!("{name} is not in the signed manifest"))?;
        if !is_hex64(want) || !is_hex64(got) {
            return Err(format!("{name}: hash is not a SHA-256"));
        }
        if want != got {
            return Err(format!("{name}: the file does not match the signed manifest"));
        }
    }
    Ok(Release { serial, version, files: files.len() })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::envelope::parse_anchor;

    // Signed by scripts/release/sign_release.py (public data only: the anchor, the manifest, the signature, the file hashes).
    fn vector() -> Value {
        serde_json::from_str(include_str!("../testdata/release_vector.json")).unwrap()
    }
    fn parts() -> (Vec<u8>, String, Anchor, Vec<(String, String)>) {
        let v = vector();
        let manifest = v["manifest"].as_str().unwrap().as_bytes().to_vec();
        let files = v["files"].as_object().unwrap().iter().map(|(k, h)| (k.clone(), h.as_str().unwrap().to_string())).collect();
        (manifest, v["bundle"].to_string(), parse_anchor(&v["anchor"].to_string()).unwrap(), files)
    }
    fn now() -> DateTime<Utc> {
        Utc::now()
    }

    #[test]
    fn a_signed_release_with_matching_files_is_accepted() {
        let (m, b, a, f) = parts();
        let r = verify_release(&m, &b, &a, now(), 7, &f).unwrap();
        assert_eq!((r.serial, r.version.as_str(), r.files), (7, "0.9.3", 2));
        assert!(verify_release(&m, &b, &a, now(), 1, &f[..1]).is_ok());          // one of the files alone is fine
    }

    #[test]
    fn a_changed_file_or_an_unlisted_file_is_refused() {
        let (m, b, a, mut f) = parts();
        f[0].1 = "0".repeat(64);
        assert!(verify_release(&m, &b, &a, now(), 1, &f).unwrap_err().contains("does not match"));
        let other = vec![("evil.exe".to_string(), "a".repeat(64))];
        assert!(verify_release(&m, &b, &a, now(), 1, &other).unwrap_err().contains("not in the signed manifest"));
        assert!(verify_release(&m, &b, &a, now(), 1, &[]).is_err());
    }

    #[test]
    fn an_older_release_is_a_rollback_and_is_refused() {
        let (m, b, a, f) = parts();
        assert!(verify_release(&m, &b, &a, now(), 8, &f).unwrap_err().contains("rollback"));
        assert!(verify_release(&m, &b, &a, now(), 7, &f).is_ok());               // the same serial may be reinstalled
    }

    #[test]
    fn an_edited_manifest_or_a_different_signer_is_refused() {
        let (m, b, a, f) = parts();
        let edited = String::from_utf8(m.clone()).unwrap().replace("\"serial\": 7", "\"serial\": 99").into_bytes();
        assert_ne!(edited, m);
        assert!(verify_release(&edited, &b, &a, now(), 1, &f).unwrap_err().contains("signature refused"));
        let mut bad: Value = serde_json::from_str(&b).unwrap();
        bad["key_id"] = Value::String("0000000000000000".into());
        assert!(verify_release(&m, &bad.to_string(), &a, now(), 1, &f).is_err());
        let mut down: Value = serde_json::from_str(&b).unwrap();
        down["alg"] = Value::String("Ed25519".into());                          // no downgrade to a single algorithm
        down.as_object_mut().unwrap().remove("mldsa65");
        assert!(verify_release(&m, &down.to_string(), &a, now(), 1, &f).is_err());
    }

    #[test]
    fn an_expired_manifest_is_refused_even_with_a_valid_signature() {
        let v = vector();
        let e = &v["expired"];                                                    // signed in 2020 with a one-day life
        let files: Vec<(String, String)> = e["files"].as_object().unwrap().iter().map(|(k, h)| (k.clone(), h.as_str().unwrap().to_string())).collect();
        let anchor = parse_anchor(&e["anchor"].to_string()).unwrap();
        let r = verify_release(e["manifest"].as_str().unwrap().as_bytes(), &e["bundle"].to_string(), &anchor, now(), 1, &files);
        assert!(r.unwrap_err().contains("expired"));
        let then: DateTime<Utc> = "2020-01-01T12:00:00Z".parse().unwrap();
        assert!(verify_release(e["manifest"].as_str().unwrap().as_bytes(), &e["bundle"].to_string(), &anchor, then, 1, &files).is_ok());
    }
}
