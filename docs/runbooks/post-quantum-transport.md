# Post-quantum key exchange on the endpoint links

**Status (22 Dec 2026): hybrid X25519MLKEM768 is on in the code of the gateway, the sender and the control client; it is now pinned by a test.**
The audit of 22 Dec rated key exchange at level 1 ("classical TLS") from older tracker notes; the code says otherwise:
`gateway/Cargo.toml`, `agent/sender/Cargo.toml` and `agent/control/Cargo.toml` all enable `rustls` with `aws-lc-rs` and `prefer-post-quantum`, which makes the hybrid group (X25519 + ML-KEM-768) the first choice of both sides.

## What is proven
- `agent/control/tests/pq_key_exchange.rs` (run: `cargo test --test pq_key_exchange` in `agent/control`): two rustls endpoints built with this crate's features complete a TLS handshake that agrees on `X25519MLKEM768`; a client that offers only X25519 still connects and the result is X25519, which is exactly the downgrade the first test would catch if the feature were ever removed.
- Earlier: a captured ClientHello of the agent offered the hybrid group (noted in `dashboard/api/provenance.py`).

## What is not proven
- That the **running gateway** negotiates it with a real endpoint today. Check once on the lab VM with a packet capture of an endpoint connecting (the ClientHello `supported_groups` and the ServerHello key share), or with an OpenSSL 3.5 or newer client: `openssl s_client -connect 127.0.0.1:9443 -groups X25519MLKEM768 </dev/null` and read "Negotiated TLS1.3 group". Do not publish the claim for a customer before that has been seen on the real gateway.
- The signing side is hybrid already (Ed25519 + ML-DSA-65 for commands and releases). Certificates on the endpoint links are still classical (ECDSA P-256): that is a separate, later change.
- Redpanda and other internal links are not covered by this note.
