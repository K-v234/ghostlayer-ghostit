//! Event forwarder. Events go to the durable, sequence-indexed outbox (see grpc_transport.rs); a background task delivers
//! them to the gateway over mTLS and deletes them only after a durable acknowledgement. The earlier TCP transport to the
//! legacy pipeline (port 9000, API-key line, JSON batches) was removed: gRPC is the only transport.

use anyhow::{bail, Result};
use serde_json::Value;
use std::sync::Arc;
use tracing::info;

pub struct PipelineForwarder {
    outbox: Arc<ghostit_sender::outbox::Outbox>,
}

impl PipelineForwarder {
    pub async fn new() -> Result<Self> {
        // GHOST_TRANSPORT is kept only so that a stale setting fails loudly instead of silently doing something else
        if let Ok(t) = std::env::var("GHOST_TRANSPORT") {
            if t != "grpc" {
                bail!("GHOST_TRANSPORT={t} is not supported: the TCP transport was removed, only grpc remains");
            }
        }
        let outbox = crate::grpc_transport::start()?;
        info!("Transport: gRPC + mTLS gateway");
        Ok(Self { outbox })
    }

    /// The shared outbox, for other event sources in this process (the auth log tailer).
    pub fn outbox(&self) -> Arc<ghostit_sender::outbox::Outbox> {
        self.outbox.clone()
    }

    pub async fn forward(&mut self, event: Value) -> Result<()> {
        crate::grpc_transport::push(&self.outbox, event);
        Ok(())
    }

    /// Event from the agent's critical ring buffer (exec, privilege, memory).
    pub async fn forward_critical(&mut self, event: Value) -> Result<()> {
        crate::grpc_transport::push_critical(&self.outbox, event);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn a_stale_tcp_setting_is_refused() {
        std::env::set_var("GHOST_TRANSPORT", "tcp");
        let err = PipelineForwarder::new().await.err().expect("must refuse").to_string();
        std::env::remove_var("GHOST_TRANSPORT");
        assert!(err.contains("not supported"), "{err}");
    }
}
