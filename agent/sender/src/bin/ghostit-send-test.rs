// Pushes N synthetic events through the real outbox + sender to a live gateway.
// env: GW_URL GW_DOMAIN GW_CA GW_CERT GW_KEY [N] [OUTBOX_DIR]
use ghostit_sender::{outbox::{linux_boot_id, Outbox}, sender};
use serde_json::json;
use std::{path::Path, time::Duration};

#[tokio::main]
async fn main() {
    let e = |k: &str| std::env::var(k).unwrap_or_else(|_| panic!("missing {k}"));
    let n: u64 = std::env::var("N").ok().and_then(|v| v.parse().ok()).unwrap_or(5);
    let dir = std::env::var("OUTBOX_DIR").unwrap_or_else(|_| "/tmp/ghostit-outbox".into());
    let ob = Outbox::open(Path::new(&dir), &linux_boot_id()).unwrap();
    for i in 0..n {
        let ty = if i % 5 == 4 { "credential_dump" } else { "exec" };
        ob.push(json!({"type": ty, "pid": 4000 + i, "comm": "sender-test", "i": i})).unwrap();
    }
    let cfg = sender::Config {
        endpoint: e("GW_URL"), domain: e("GW_DOMAIN"),
        ca_pem: std::fs::read(e("GW_CA")).unwrap(),
        cert_pem: std::fs::read(e("GW_CERT")).unwrap(),
        key_pem: std::fs::read(e("GW_KEY")).unwrap(),
        platform: "linux".into(), batch_size: 100, max_backoff: Duration::from_secs(5),
        agent_build: String::new(),
    };
    let mut c = sender::connect(&cfg).await.expect("connect");
    let sent = sender::drain(&ob, &mut c, &cfg).await.expect("drain");
    println!("delivered={} outbox_left={}", sent, ob.len());
}
