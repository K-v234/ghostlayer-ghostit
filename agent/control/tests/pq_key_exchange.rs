//! Pins the post-quantum key exchange: with the features this crate asks for (`aws-lc-rs`, `prefer-post-quantum`), two rustls endpoints that use the default
//! provider agree on the hybrid group X25519MLKEM768 (X25519 + ML-KEM-768), not on a classical group. gateway/ and agent/sender/ ask for the same features.
//! What this proves: the provider chosen by these Cargo features prefers the hybrid group and a full handshake completes with it.
//! What it does not prove: that a given service builds its TLS config from that provider (a captured ClientHello of the agent showed the hybrid group offered).
use std::sync::Arc;

use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use rustls::{ClientConfig, ClientConnection, NamedGroup, RootCertStore, ServerConfig, ServerConnection};

fn handshake(client_groups: Option<Vec<&'static dyn rustls::crypto::SupportedKxGroup>>) -> Option<NamedGroup> {
    let ck = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
    let cert: CertificateDer<'static> = ck.cert.der().clone();
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(ck.key_pair.serialize_der()));
    let server = Arc::new(ServerConfig::builder().with_no_client_auth().with_single_cert(vec![cert.clone()], key).unwrap());
    let mut roots = RootCertStore::empty();
    roots.add(cert).unwrap();
    let client_cfg = match client_groups {
        None => ClientConfig::builder().with_root_certificates(roots).with_no_client_auth(),
        Some(groups) => {
            let mut p = rustls::crypto::aws_lc_rs::default_provider();
            p.kx_groups = groups;
            ClientConfig::builder_with_provider(Arc::new(p)).with_safe_default_protocol_versions().unwrap().with_root_certificates(roots).with_no_client_auth()
        }
    };
    let mut c = ClientConnection::new(Arc::new(client_cfg), ServerName::try_from("localhost").unwrap()).unwrap();
    let mut s = ServerConnection::new(server).unwrap();
    for _ in 0..20 {
        let mut buf = Vec::new();
        while c.wants_write() { c.write_tls(&mut buf).unwrap(); }
        if !buf.is_empty() { s.read_tls(&mut buf.as_slice()).unwrap(); s.process_new_packets().unwrap(); }
        let mut buf = Vec::new();
        while s.wants_write() { s.write_tls(&mut buf).unwrap(); }
        if !buf.is_empty() { c.read_tls(&mut buf.as_slice()).unwrap(); c.process_new_packets().unwrap(); }
        if !c.is_handshaking() && !s.is_handshaking() { break; }
    }
    assert!(!c.is_handshaking() && !s.is_handshaking(), "handshake did not complete");
    assert_eq!(c.negotiated_key_exchange_group().map(|g| g.name()), s.negotiated_key_exchange_group().map(|g| g.name()));
    c.negotiated_key_exchange_group().map(|g| g.name())
}

#[test]
fn default_provider_agrees_on_the_hybrid_group() {
    assert_eq!(handshake(None), Some(NamedGroup::X25519MLKEM768));
}

#[test]
fn a_client_that_offers_only_a_classical_group_still_connects_but_the_test_would_notice_the_downgrade() {
    // A classical-only client works (the server accepts it), and the result is NOT the hybrid group: this is the downgrade the first test guards against.
    let g = handshake(Some(vec![rustls::crypto::aws_lc_rs::kx_group::X25519]));
    assert_eq!(g, Some(NamedGroup::X25519));
    assert_ne!(g, Some(NamedGroup::X25519MLKEM768));
}
