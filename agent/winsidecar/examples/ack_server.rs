//! Test helper for windows-agent/tests/ack_protocol_harness.cpp: the real connection handler on a loopback port with a plain outbox.
//! usage: ack_server <port> <outbox-dir>
use ghostit_sender::outbox::Outbox;
use std::path::Path;
use std::sync::Arc;
use tokio::net::TcpListener;

#[tokio::main]
async fn main() {
    let a: Vec<String> = std::env::args().collect();
    let port: u16 = a.get(1).and_then(|p| p.parse().ok()).expect("port");
    let dir = a.get(2).expect("dir");
    let ob = Arc::new(Outbox::open(Path::new(dir), "win-test").expect("outbox"));
    let ob2 = ob.clone();
    tokio::spawn(async move {
        loop {
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            let _ = ob2.sync();
        }
    });
    let l = TcpListener::bind(("127.0.0.1", port)).await.expect("bind");
    println!("listening");
    loop {
        let (sock, _) = l.accept().await.expect("accept");
        let ob = ob.clone();
        tokio::spawn(async move {
            winsidecar::handle_conn_duplex(sock, &ob).await;
        });
    }
}
