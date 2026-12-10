//! Agent configuration

use anyhow::Result;
use serde::Deserialize;

#[derive(Debug, Deserialize, Clone)]
pub struct AgentConfig {
    /// Pipeline server host
    pub pipeline_host: String,

    /// Minimum UID to monitor (filter out kernel threads)
    pub min_uid: u32,

    /// Heartbeat port (C6 Layer 4)
    pub pipeline_hb_port: u16,
    /// Log level
    pub log_level: String,
    pub customer_id: String,
}

impl AgentConfig {
    pub fn load() -> Result<Self> {
        // Defaults — override via environment variables
        Ok(Self {
            pipeline_host: std::env::var("GHOST_PIPELINE_HOST")
                .unwrap_or_else(|_| "127.0.0.1".to_string()),
            min_uid: std::env::var("GHOST_MIN_UID")
                .ok()
                .and_then(|v| v.parse().ok())
                .unwrap_or(1000),
            pipeline_hb_port: std::env::var("GHOST_HB_PORT")
                .ok()
                .and_then(|v| v.parse().ok())
                .unwrap_or(9001),
            log_level: std::env::var("GHOST_LOG_LEVEL")
                .unwrap_or_else(|_| "info".to_string()),
            customer_id: std::env::var("GHOST_CUSTOMER_ID")
                .unwrap_or_else(|_| "unassigned".to_string()),
        })
    }
}
