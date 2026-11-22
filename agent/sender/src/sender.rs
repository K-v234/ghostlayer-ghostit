//! mTLS gRPC delivery with durable-ack semantics and exponential backoff.
use crate::mapper::map_event;
use crate::outbox::Outbox;
use crate::pb::ingest_client::IngestClient;
use crate::pb::EventBatch;
use std::time::Duration;
use tonic::transport::{Certificate, Channel, ClientTlsConfig, Endpoint, Identity};

#[derive(Clone)]
pub struct Config {
    pub endpoint: String, // https://host:9443
    pub domain: String,   // name expected in the gateway certificate
    pub ca_pem: Vec<u8>,
    pub cert_pem: Vec<u8>,
    pub key_pem: Vec<u8>,
    pub platform: String, // "linux" | "windows"
    pub batch_size: usize,
    pub max_backoff: Duration,
}

#[derive(Debug)]
pub enum SendError {
    Transport(String),
    Rpc(tonic::Status),
    NotDurable,
    Io(std::io::Error),
}
impl std::fmt::Display for SendError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{:?}", self)
    }
}
impl std::error::Error for SendError {}

pub async fn connect(cfg: &Config) -> Result<IngestClient<Channel>, SendError> {
    let tls = ClientTlsConfig::new()
        .ca_certificate(Certificate::from_pem(&cfg.ca_pem))
        .identity(Identity::from_pem(&cfg.cert_pem, &cfg.key_pem))
        .domain_name(cfg.domain.clone());
    let ch = Endpoint::from_shared(cfg.endpoint.clone())
        .map_err(|e| SendError::Transport(e.to_string()))?
        .tls_config(tls)
        .map_err(|e| SendError::Transport(e.to_string()))?
        .connect_timeout(Duration::from_secs(5))
        .timeout(Duration::from_secs(15))
        .connect()
        .await
        .map_err(|e| SendError::Transport(e.to_string()))?;
    Ok(IngestClient::new(ch))
}

/// Sends one batch. Records are removed only up to the sequence the gateway
/// confirmed as durable. Returns the number of records removed.
pub async fn send_one_batch(
    outbox: &Outbox,
    client: &mut IngestClient<Channel>,
    cfg: &Config,
) -> Result<usize, SendError> {
    let recs = outbox.peek_batch(cfg.batch_size);
    if recs.is_empty() {
        return Ok(0);
    }
    let boot = recs[0].boot_id.clone();
    let batch = EventBatch { events: recs.iter().map(|r| map_event(r, &cfg.platform)).collect() };
    let ack = client.send_batch(batch).await.map_err(SendError::Rpc)?.into_inner();
    if !ack.durable {
        return Err(SendError::NotDurable);
    }
    // never trust an ack beyond what this batch contained
    let last = recs.last().unwrap().seq;
    let through = ack.accepted_through_sequence.min(last);
    outbox.ack_through(&boot, through).map_err(SendError::Io)
}

/// Drains the outbox completely, or returns the first error (records stay).
pub async fn drain(
    outbox: &Outbox,
    client: &mut IngestClient<Channel>,
    cfg: &Config,
) -> Result<usize, SendError> {
    let mut total = 0;
    loop {
        let n = send_one_batch(outbox, client, cfg).await?;
        if n == 0 {
            return Ok(total);
        }
        total += n;
    }
}

/// Long-running loop: reconnects with exponential backoff, wakes on new events.
/// Run it in a task and abort the task to stop it.
pub async fn run(outbox: std::sync::Arc<Outbox>, cfg: Config) {
    let mut backoff = Duration::from_millis(500);
    let mut client: Option<IngestClient<Channel>> = None;
    loop {
        if client.is_none() {
            match connect(&cfg).await {
                Ok(c) => client = Some(c),
                Err(e) => {
                    eprintln!("ghostit-sender: connect failed: {e}");
                    tokio::time::sleep(backoff).await;
                    backoff = (backoff * 2).min(cfg.max_backoff);
                    continue;
                }
            }
        }
        match drain(&outbox, client.as_mut().unwrap(), &cfg).await {
            Ok(_) => {
                backoff = Duration::from_millis(500);
                tokio::select! {
                    _ = outbox.notify.notified() => {}
                    _ = tokio::time::sleep(Duration::from_secs(5)) => {}
                }
            }
            Err(e) => {
                eprintln!("ghostit-sender: send failed, will retry: {e}");
                client = None;
                tokio::time::sleep(backoff).await;
                backoff = (backoff * 2).min(cfg.max_backoff);
            }
        }
    }
}
