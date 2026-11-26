//! Signed command envelopes: verify the exact signed bytes first, parse second, then apply the agent-side checks.
//! Mirrors control/signing.py (`verify`, `check`).
use chrono::{DateTime, Utc};
use ed25519_dalek::{Signature, VerifyingKey};
use pqcrypto_mldsa::mldsa65;
use pqcrypto_traits::sign::{DetachedSignature, PublicKey as PqPublicKey};

const MLDSA_ALG: &str = "ml-dsa-65";
const ED_SIG_LEN: usize = 64;
use serde::Deserialize;
use serde_json::{Map, Value};
use std::collections::HashMap;

#[derive(Debug, Clone, Deserialize)]
pub struct Envelope {
    pub v: u32,
    pub command_id: String,
    pub tenant_id: String,
    pub endpoint_id: String,
    pub action_class: String,
    pub parameters: Map<String, Value>,
    pub created_at: String,
    pub not_before: String,
    pub expires_at: String,
    pub policy_version: i64,
    pub actor: String,
    pub idempotency_key: String,
    pub verification: Vec<String>,
    pub signer: String,
}

/// signer id -> {"ed25519": public key hex, optional "not_before" / "not_after" (RFC 3339), "revoked": "true"}
pub type Trust = HashMap<String, HashMap<String, String>>;

pub fn parse_trust(json: &str) -> Result<Trust, String> {
    serde_json::from_str(json).map_err(|e| format!("bad trust file: {e}"))
}

/// The parsed envelope only if the signature is valid for a trusted signer named inside it. Never panics.
pub fn verify(envelope: &[u8], signature: &[u8], trust: &Trust) -> Option<Envelope> {
    let env: Envelope = serde_json::from_slice(envelope).ok()?;
    if env.v != 1 {
        return None;
    }
    let keys = trust.get(&env.signer)?;
    if keys.keys().any(|k| k != "ed25519" && k != MLDSA_ALG && !META.contains(&k.as_str())) {
        return None; // a policy asking for any algorithm we cannot check fails closed (key metadata is not an algorithm)
    }
    let pk: [u8; 32] = hex::decode(keys.get("ed25519")?).ok()?.try_into().ok()?;
    // A signer with an ml-dsa-65 key is a hybrid signer: signature = Ed25519 (64) || ML-DSA-65, BOTH must verify.
    // An Ed25519-only signature for such a signer is a downgrade and is refused; other signers stay exactly 64 bytes.
    let (ed_part, pq): (&[u8], Option<(&String, &[u8])>) = match keys.get(MLDSA_ALG) {
        None => (signature, None),
        Some(pq_hex) => {
            if signature.len() <= ED_SIG_LEN {
                return None;
            }
            let (a, b) = signature.split_at(ED_SIG_LEN);
            (a, Some((pq_hex, b)))
        }
    };
    let sig: [u8; 64] = ed_part.try_into().ok()?;
    VerifyingKey::from_bytes(&pk).ok()?.verify_strict(envelope, &Signature::from_bytes(&sig)).ok()?;
    if let Some((pq_hex, pq_sig)) = pq {
        let pq_pk = mldsa65::PublicKey::from_bytes(&hex::decode(pq_hex).ok()?).ok()?;
        let s = mldsa65::DetachedSignature::from_bytes(pq_sig).ok()?;
        mldsa65::verify_detached_signature(&s, envelope, &pq_pk).ok()?;
    }
    Some(env)
}

const META: [&str; 3] = ["not_after", "not_before", "revoked"];

/// None if the signer's key may be used at `now`; otherwise the reason it must not be. Entries without metadata are unchanged.
/// Revocation is immediate; a window that cannot be parsed fails closed.
pub fn signer_status(trust: &Trust, signer: &str, now: DateTime<Utc>) -> Option<&'static str> {
    let keys = match trust.get(signer) {
        Some(k) => k,
        None => return Some("unknown_signer"),
    };
    if keys.get("revoked").map(|v| v.eq_ignore_ascii_case("true")).unwrap_or(false) {
        return Some("signer_revoked");
    }
    if let Some(t) = keys.get("not_before") {
        match parse_time(t) {
            Some(x) if now < x => return Some("signer_not_yet_valid"),
            None => return Some("signer_bad_window"),
            _ => {}
        }
    }
    if let Some(t) = keys.get("not_after") {
        match parse_time(t) {
            Some(x) if now > x => return Some("signer_expired"),
            None => return Some("signer_bad_window"),
            _ => {}
        }
    }
    None
}

fn parse_time(s: &str) -> Option<DateTime<Utc>> {
    DateTime::parse_from_rfc3339(s).ok().map(|t| t.with_timezone(&Utc))
}

/// None if the command may run, otherwise the reason it must be rejected.
pub fn check(
    env: &Envelope,
    tenant: &str,
    endpoint: &str,
    now: DateTime<Utc>,
    executed: &dyn Fn(&str) -> bool,
    supported: &[&str],
    skew_s: i64,
) -> Option<&'static str> {
    if env.tenant_id != tenant || env.endpoint_id != endpoint {
        return Some("wrong_target");
    }
    if executed(&env.command_id) {
        return Some("replayed");
    }
    let (nb, exp) = match (parse_time(&env.not_before), parse_time(&env.expires_at)) {
        (Some(a), Some(b)) => (a.timestamp(), b.timestamp()),
        _ => return Some("bad_time"),
    };
    let ts = now.timestamp();
    if ts + skew_s < nb {
        return Some("not_yet_valid");
    }
    if ts - skew_s >= exp {
        return Some("expired");
    }
    if !supported.contains(&env.action_class.as_str()) {
        return Some("unsupported_action");
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};

    // Produced by the Python control service code (control/signing.py): the two implementations must agree byte for byte.
    const PUB: &str = "79b5562e8fe654f94078b112e8a98ba7901f853ae695bed7e0e3910bad049664";
    const ENV: &str = r#"{"action_class":"ping","actor":"keerthi","command_id":"11111111-2222-3333-4444-555555555555","created_at":"2026-01-01T00:00:00Z","endpoint_id":"laptop-7","expires_at":"2026-01-01T00:15:00Z","idempotency_key":"idem-1","not_before":"2026-01-01T00:00:00Z","parameters":{"echo":"héllo \"q\" ☃","n":7,"ok":true},"policy_version":3,"signer":"vec-key","tenant_id":"acme","v":1,"verification":["ack"]}"#;
    const SIG: &str = "ba45a60dcc368099e89e45e21ada27034ef796f32a5aca91fe80bc8763b20442465ebfd0a58002936b82c2664846544b91d85f5ea7e63f39d9ff2a9f3b58f601";

    fn trust() -> Trust {
        parse_trust(&format!(r#"{{"vec-key":{{"ed25519":"{PUB}"}}}}"#)).unwrap()
    }
    fn at(s: &str) -> DateTime<Utc> {
        parse_time(s).unwrap()
    }
    fn chk(env: &Envelope, now: &str, seen: bool, supported: &[&str]) -> Option<&'static str> {
        check(env, "acme", "laptop-7", at(now), &|_| seen, supported, 60)
    }

    #[test]
    fn accepts_an_envelope_signed_by_the_python_implementation() {
        let env = verify(ENV.as_bytes(), &hex::decode(SIG).unwrap(), &trust()).expect("python-signed envelope must verify");
        assert_eq!(env.command_id, "11111111-2222-3333-4444-555555555555");
        assert_eq!(env.parameters["echo"], "héllo \"q\" ☃");
        assert_eq!(env.policy_version, 3);
    }

    #[test]
    fn rejects_every_kind_of_tampering_and_misconfiguration() {
        let sig = hex::decode(SIG).unwrap();
        assert!(verify(ENV.replace("ping", "isolate_network").as_bytes(), &sig, &trust()).is_none());
        assert!(verify(ENV.replace("\"acme\"", "\"evil\"").as_bytes(), &sig, &trust()).is_none());
        let mut bad = sig.clone();
        bad[10] ^= 1;
        assert!(verify(ENV.as_bytes(), &bad, &trust()).is_none());
        assert!(verify(ENV.as_bytes(), &sig[..63], &trust()).is_none());
        assert!(verify(ENV.as_bytes(), &sig, &Trust::new()).is_none());
        let two_algs = parse_trust(&format!(r#"{{"vec-key":{{"ed25519":"{PUB}","ml-dsa-65":"00"}}}}"#)).unwrap();
        assert!(verify(ENV.as_bytes(), &sig, &two_algs).is_none());
        let other = parse_trust(r#"{"vec-key":{"ed25519":"0000000000000000000000000000000000000000000000000000000000000000"}}"#).unwrap();
        assert!(verify(ENV.as_bytes(), &sig, &other).is_none());
        for junk in [&b""[..], b"{", b"\xff\xfe", b"[]", b"{\"v\":1}"] {
            assert!(verify(junk, &sig, &trust()).is_none());
        }
        // a validly signed envelope from a signer that is not trusted
        let sk = SigningKey::from_bytes(&[7u8; 32]);
        let signed = sk.sign(ENV.as_bytes()).to_bytes();
        assert!(verify(ENV.as_bytes(), &signed, &trust()).is_none());
    }

    #[test]
    fn agent_side_checks_match_the_python_reference() {
        let env = verify(ENV.as_bytes(), &hex::decode(SIG).unwrap(), &trust()).unwrap();
        let ok = ["ping"];
        assert_eq!(chk(&env, "2026-01-01T00:05:00Z", false, &ok), None);
        assert_eq!(check(&env, "other", "laptop-7", at("2026-01-01T00:05:00Z"), &|_| false, &ok, 60), Some("wrong_target"));
        assert_eq!(check(&env, "acme", "other", at("2026-01-01T00:05:00Z"), &|_| false, &ok, 60), Some("wrong_target"));
        assert_eq!(chk(&env, "2026-01-01T00:05:00Z", true, &ok), Some("replayed"));
        assert_eq!(chk(&env, "2026-01-01T00:20:00Z", false, &ok), Some("expired"));
        assert_eq!(chk(&env, "2025-12-31T23:00:00Z", false, &ok), Some("not_yet_valid"));
        assert_eq!(chk(&env, "2025-12-31T23:59:30Z", false, &ok), None); // inside the 60 s skew
        assert_eq!(chk(&env, "2026-01-01T00:05:00Z", false, &["report_status"]), Some("unsupported_action"));
    }

    fn trust_with(meta: &str) -> Trust {
        parse_trust(&format!(r#"{{"vec-key":{{"ed25519":"{PUB}"{meta}}}}}"#)).unwrap()
    }

    #[test]
    fn key_metadata_is_allowed_and_enforced() {
        let sig = hex::decode(SIG).unwrap();
        let t = trust_with(r#","not_after":"2026-06-01T00:00:00Z""#);
        assert!(verify(ENV.as_bytes(), &sig, &t).is_some()); // metadata does not stop verification
        assert_eq!(signer_status(&t, "vec-key", at("2026-05-31T23:59:59Z")), None);
        assert_eq!(signer_status(&t, "vec-key", at("2026-06-01T00:00:01Z")), Some("signer_expired"));
        let t = trust_with(r#","not_before":"2026-06-01T00:00:00Z""#);
        assert_eq!(signer_status(&t, "vec-key", at("2026-05-31T00:00:00Z")), Some("signer_not_yet_valid"));
        let t = trust_with(r#","revoked":"true""#);
        assert_eq!(signer_status(&t, "vec-key", at("2026-01-01T00:00:00Z")), Some("signer_revoked"));
        let t = trust_with(r#","revoked":"false""#);
        assert_eq!(signer_status(&t, "vec-key", at("2026-01-01T00:00:00Z")), None);
        let t = trust_with(r#","not_after":"soon""#);
        assert_eq!(signer_status(&t, "vec-key", at("2026-01-01T00:00:00Z")), Some("signer_bad_window"));
        assert_eq!(signer_status(&trust(), "vec-key", at("2030-01-01T00:00:00Z")), None); // no metadata: unchanged
        assert_eq!(signer_status(&trust(), "nobody", at("2026-01-01T00:00:00Z")), Some("unknown_signer"));
        // an unknown ALGORITHM is still refused (only the metadata names are allowed beside ed25519)
        let two = parse_trust(&format!(r#"{{"vec-key":{{"ed25519":"{PUB}","ml-dsa-65":"00","revoked":"false"}}}}"#)).unwrap();
        assert!(verify(ENV.as_bytes(), &sig, &two).is_none());
    }

}

#[cfg(test)]
mod hybrid_tests {
    use super::*;
    // Produced by control/signing.py (Python dilithium_py ML-DSA-65 + cryptography Ed25519): interoperability vector.
    const VEC: &str = include_str!("../testdata/hybrid_vector.json");
    struct V { env: String, sig: Vec<u8>, trust: Trust, ed_only: Trust }
    fn load() -> V {
        let j: serde_json::Value = serde_json::from_str(VEC).unwrap();
        let s = |k: &str| j[k].as_str().unwrap().to_string();
        let trust = parse_trust(&format!(r#"{{"{}":{{"ed25519":"{}","ml-dsa-65":"{}"}}}}"#, s("signer"), s("ed25519"), s("mldsa65"))).unwrap();
        let ed_only = parse_trust(&format!(r#"{{"{}":{{"ed25519":"{}"}}}}"#, s("signer"), s("ed25519"))).unwrap();
        V { env: s("envelope"), sig: hex::decode(s("signature_hex")).unwrap(), trust, ed_only }
    }
    #[test]
    fn python_hybrid_signature_verifies_in_rust() {
        let v = load();
        assert_eq!(v.sig.len(), 64 + 3309);
        assert!(verify(v.env.as_bytes(), &v.sig, &v.trust).is_some(), "Python-signed hybrid envelope must verify");
    }
    #[test]
    fn any_flipped_byte_is_refused() {
        let v = load();
        for idx in [0usize, 63, 64, 1000, 3372] {
            let mut s = v.sig.clone();
            s[idx] ^= 1;
            assert!(verify(v.env.as_bytes(), &s, &v.trust).is_none(), "flip at byte {idx} must be refused");
        }
        let mut e = v.env.clone().into_bytes();
        let n = e.len() / 2;
        e[n] ^= 1;
        assert!(verify(&e, &v.sig, &v.trust).is_none());
    }
    #[test]
    fn downgrade_and_mismatch_are_refused() {
        let v = load();
        assert!(verify(v.env.as_bytes(), &v.sig[..64], &v.trust).is_none(), "ed25519-only for a hybrid signer is a downgrade");
        assert!(verify(v.env.as_bytes(), &v.sig, &v.ed_only).is_none(), "hybrid-length signature for an ed25519-only signer");
        assert!(verify(v.env.as_bytes(), &v.sig[..64], &v.ed_only).is_some(), "plain ed25519 signer still works");
        assert!(verify(v.env.as_bytes(), &v.sig[..3000], &v.trust).is_none(), "truncated ML-DSA part");
    }
}
