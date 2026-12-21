//! Certificate tooling for endpoints that cannot run the VM-side rotation script (Windows).
//!
//! The renewal flow keeps the private key on the endpoint: `generate_csr` creates a fresh P-256 key and a signing request,
//! the operator signs the request on the CA host (scripts/sign_agent_csr.sh, which ignores everything in the request except the
//! public key), and `check_cert` proves the returned certificate is the right one BEFORE anything on the endpoint is replaced:
//! it chains to the CA, belongs to the new key, names exactly the expected identity, is a client-auth leaf and lasts long enough.
use rcgen::{CertificateParams, DistinguishedName, DnType, KeyPair, PKCS_ECDSA_P256_SHA256};
use x509_parser::extensions::{GeneralName, ParsedExtension};
use x509_parser::prelude::*;

/// A new key and the signing request for it, both PEM.
pub fn generate_csr() -> Result<(String, String), String> {
    let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).map_err(|e| format!("key generation: {e}"))?;
    let mut params = CertificateParams::new(Vec::<String>::new()).map_err(|e| format!("request parameters: {e}"))?;
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, "ghostit-renewal"); // only a label: the CA host sets the real subject and identity
    params.distinguished_name = dn;
    let csr = params.serialize_request(&key).map_err(|e| format!("request: {e}"))?;
    Ok((key.serialize_pem(), csr.pem().map_err(|e| format!("request PEM: {e}"))?))
}

#[derive(Debug, PartialEq)]
pub struct CertSummary {
    pub serial_hex: String,
    pub not_after: i64,
    pub days_left: i64,
}

fn pem_cert(bytes: &[u8], what: &str) -> Result<Vec<u8>, String> {
    let (_, pem) = x509_parser::pem::parse_x509_pem(bytes).map_err(|e| format!("{what}: not a PEM certificate ({e})"))?;
    Ok(pem.contents)
}

/// Everything that must hold for `cert_pem` to replace the certificate in use. `now` is Unix seconds.
pub fn check_cert(cert_pem: &[u8], key_pem: &str, ca_pem: &[u8], expected_uri: &str, min_days: i64, now: i64) -> Result<CertSummary, String> {
    let cert_der = pem_cert(cert_pem, "certificate")?;
    let ca_der = pem_cert(ca_pem, "CA certificate")?;
    let (_, cert) = X509Certificate::from_der(&cert_der).map_err(|e| format!("certificate: {e}"))?;
    let (_, ca) = X509Certificate::from_der(&ca_der).map_err(|e| format!("CA certificate: {e}"))?;

    if cert.issuer() != ca.subject() {
        return Err("certificate was not issued by this CA (issuer name differs)".into());
    }
    cert.verify_signature(Some(ca.public_key())).map_err(|_| "certificate signature does not verify against the CA".to_string())?;

    let key = KeyPair::from_pem(key_pem).map_err(|e| format!("private key: {e}"))?;
    if key.public_key_der() != cert.public_key().raw {
        return Err("certificate does not belong to this private key".into());
    }

    let (nb, na) = (cert.validity().not_before.timestamp(), cert.validity().not_after.timestamp());
    if now < nb {
        return Err("certificate is not valid yet (check the clock of this machine)".into());
    }
    let days_left = (na - now).div_euclid(86400);
    if na <= now {
        return Err("certificate has already expired".into());
    }
    if days_left < min_days {
        return Err(format!("certificate lasts only {days_left} more days, at least {min_days} are required"));
    }

    let mut uris: Vec<String> = Vec::new();
    let mut other_names = 0usize;
    let (mut client_auth, mut other_eku, mut is_ca) = (false, false, false);
    for ext in cert.extensions() {
        match ext.parsed_extension() {
            ParsedExtension::SubjectAlternativeName(san) => {
                for n in &san.general_names {
                    match n {
                        GeneralName::URI(u) => uris.push((*u).to_string()),
                        _ => other_names += 1,
                    }
                }
            }
            ParsedExtension::ExtendedKeyUsage(e) => {
                client_auth = e.client_auth;
                other_eku = e.any || e.server_auth || e.code_signing || e.email_protection || e.time_stamping || e.ocsp_signing || !e.other.is_empty();
            }
            ParsedExtension::BasicConstraints(b) => is_ca = b.ca,
            _ => {}
        }
    }
    if uris.len() != 1 || uris[0] != expected_uri || other_names != 0 {
        return Err(format!("identity differs: expected exactly the URI {expected_uri}, found {} URI(s) and {other_names} other name(s)", uris.len()));
    }
    if is_ca {
        return Err("certificate is a CA certificate, not an endpoint certificate".into());
    }
    if !client_auth || other_eku {
        return Err("certificate must be valid for client authentication and nothing else".into());
    }
    Ok(CertSummary { serial_hex: cert.raw_serial().iter().map(|b| format!("{b:02x}")).collect(), not_after: na, days_left })
}

/// Whole days until the certificate expires (negative when it already has).
pub fn days_left(cert_pem: &[u8], now: i64) -> Result<i64, String> {
    let der = pem_cert(cert_pem, "certificate")?;
    let (_, cert) = X509Certificate::from_der(&der).map_err(|e| format!("certificate: {e}"))?;
    Ok((cert.validity().not_after.timestamp() - now).div_euclid(86400))
}

#[cfg(test)]
mod tests {
    use super::*;
    use rcgen::{BasicConstraints, CertificateSigningRequestParams, ExtendedKeyUsagePurpose, IsCa, KeyUsagePurpose, SanType};

    const URI: &str = "spiffe://ghostit.local/tenant/t1/endpoint/win1";
    const NOW: i64 = 1_800_000_000; // far enough from real time that the fixtures stay valid: they are built relative to it

    struct Ca {
        cert: rcgen::Certificate,
        key: KeyPair,
    }

    fn ca(name: &str) -> Ca {
        let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
        let mut p = CertificateParams::new(Vec::<String>::new()).unwrap();
        let mut dn = DistinguishedName::new();
        dn.push(DnType::CommonName, name);
        p.distinguished_name = dn;
        p.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        p.key_usages = vec![KeyUsagePurpose::KeyCertSign];
        p.not_before = ::time::OffsetDateTime::from_unix_timestamp(NOW - 86400 * 365).unwrap();
        p.not_after = ::time::OffsetDateTime::from_unix_timestamp(NOW + 86400 * 3650).unwrap();
        let cert = p.self_signed(&key).unwrap();
        Ca { cert, key }
    }

    /// Sign the request the way the CA host does: only the public key is taken from it.
    fn sign(ca: &Ca, csr_pem: &str, uri: &str, days: i64, eku: Vec<ExtendedKeyUsagePurpose>, leaf_ca: bool) -> String {
        let mut req = CertificateSigningRequestParams::from_pem(csr_pem).unwrap();
        req.params.subject_alt_names = vec![SanType::URI(uri.try_into().unwrap())];
        req.params.extended_key_usages = eku;
        req.params.is_ca = if leaf_ca { IsCa::Ca(BasicConstraints::Unconstrained) } else { IsCa::NoCa };
        req.params.not_before = ::time::OffsetDateTime::from_unix_timestamp(NOW - 3600).unwrap();
        req.params.not_after = ::time::OffsetDateTime::from_unix_timestamp(NOW - 3600 + days * 86400).unwrap();
        let mut dn = DistinguishedName::new();
        dn.push(DnType::CommonName, "win1");
        req.params.distinguished_name = dn;
        req.signed_by(&ca.cert, &ca.key).unwrap().pem()
    }

    fn good(ca: &Ca) -> (String, String) {
        let (key, csr) = generate_csr().unwrap();
        (key, sign(ca, &csr, URI, 30, vec![ExtendedKeyUsagePurpose::ClientAuth], false))
    }

    #[test]
    fn a_correct_renewal_passes_and_reports_the_remaining_days() {
        let c = ca("ca");
        let (key, cert) = good(&c);
        let s = check_cert(cert.as_bytes(), &key, c.cert.pem().as_bytes(), URI, 7, NOW).unwrap();
        assert_eq!(s.days_left, 29);
        assert!(!s.serial_hex.is_empty());
        assert_eq!(days_left(cert.as_bytes(), NOW).unwrap(), 29);
    }

    #[test]
    fn the_request_never_carries_the_identity() {
        let (_, csr) = generate_csr().unwrap();
        assert!(csr.starts_with("-----BEGIN CERTIFICATE REQUEST-----"));
        let (_, p) = x509_parser::pem::parse_x509_pem(csr.as_bytes()).unwrap();
        let (_, req) = X509CertificationRequest::from_der(&p.contents).unwrap();
        assert!(req.requested_extensions().is_none(), "a request with extensions would invite the CA host to copy them");
    }

    #[test]
    fn a_certificate_for_another_identity_is_refused() {
        let c = ca("ca");
        let (key, csr) = generate_csr().unwrap();
        let cert = sign(&c, &csr, "spiffe://ghostit.local/tenant/t1/endpoint/other", 30, vec![ExtendedKeyUsagePurpose::ClientAuth], false);
        let e = check_cert(cert.as_bytes(), &key, c.cert.pem().as_bytes(), URI, 7, NOW).unwrap_err();
        assert!(e.contains("identity differs"), "{e}");
    }

    #[test]
    fn a_certificate_from_another_ca_is_refused() {
        let (c, other) = (ca("ca"), ca("other"));
        let (key, cert) = good(&other);
        let e = check_cert(cert.as_bytes(), &key, c.cert.pem().as_bytes(), URI, 7, NOW).unwrap_err();
        assert!(e.contains("CA") || e.contains("issuer"), "{e}");
        // same subject name, different key: only the signature check can catch it
        let impostor = ca("ca");
        let (key2, cert2) = good(&impostor);
        let e = check_cert(cert2.as_bytes(), &key2, c.cert.pem().as_bytes(), URI, 7, NOW).unwrap_err();
        assert!(e.contains("signature"), "{e}");
    }

    #[test]
    fn a_certificate_for_a_different_private_key_is_refused() {
        let c = ca("ca");
        let (_, cert) = good(&c);
        let (other_key, _) = generate_csr().unwrap();
        let e = check_cert(cert.as_bytes(), &other_key, c.cert.pem().as_bytes(), URI, 7, NOW).unwrap_err();
        assert!(e.contains("private key"), "{e}");
    }

    #[test]
    fn expired_not_yet_valid_and_short_lived_certificates_are_refused() {
        let c = ca("ca");
        let (key, cert) = good(&c);
        let e = check_cert(cert.as_bytes(), &key, c.cert.pem().as_bytes(), URI, 7, NOW + 40 * 86400).unwrap_err();
        assert!(e.contains("expired"), "{e}");
        let e = check_cert(cert.as_bytes(), &key, c.cert.pem().as_bytes(), URI, 7, NOW - 2 * 86400).unwrap_err();
        assert!(e.contains("not valid yet"), "{e}");
        let e = check_cert(cert.as_bytes(), &key, c.cert.pem().as_bytes(), URI, 7, NOW + 25 * 86400).unwrap_err();
        assert!(e.contains("only"), "{e}");
    }

    #[test]
    fn wrong_usage_or_a_ca_leaf_is_refused() {
        let c = ca("ca");
        let (key, csr) = generate_csr().unwrap();
        let server = sign(&c, &csr, URI, 30, vec![ExtendedKeyUsagePurpose::ServerAuth], false);
        assert!(check_cert(server.as_bytes(), &key, c.cert.pem().as_bytes(), URI, 7, NOW).unwrap_err().contains("client authentication"));
        let both = sign(&c, &csr, URI, 30, vec![ExtendedKeyUsagePurpose::ClientAuth, ExtendedKeyUsagePurpose::ServerAuth], false);
        assert!(check_cert(both.as_bytes(), &key, c.cert.pem().as_bytes(), URI, 7, NOW).is_err());
        let ca_leaf = sign(&c, &csr, URI, 30, vec![ExtendedKeyUsagePurpose::ClientAuth], true);
        assert!(check_cert(ca_leaf.as_bytes(), &key, c.cert.pem().as_bytes(), URI, 7, NOW).unwrap_err().contains("CA certificate"));
    }

    #[test]
    fn garbage_input_is_an_error_not_a_panic() {
        let c = ca("ca");
        let (key, cert) = good(&c);
        assert!(check_cert(b"nope", &key, c.cert.pem().as_bytes(), URI, 7, NOW).is_err());
        assert!(check_cert(cert.as_bytes(), "nope", c.cert.pem().as_bytes(), URI, 7, NOW).is_err());
        assert!(check_cert(cert.as_bytes(), &key, b"", URI, 7, NOW).is_err());
        assert!(days_left(b"", NOW).is_err());
    }
}
