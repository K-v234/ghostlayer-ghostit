//! Agent configuration

use anyhow::Result;
use serde::Deserialize;

#[derive(Debug, Deserialize, Clone)]
pub struct AgentConfig {
    /// Minimum UID to monitor (filter out kernel threads)
    pub min_uid: u32,

    /// Log level
    pub log_level: String,
    pub customer_id: String,
}

impl AgentConfig {
    pub fn load() -> Result<Self> {
        // Defaults — override via environment variables
        Ok(Self {
            min_uid: std::env::var("GHOST_MIN_UID")
                .ok()
                .and_then(|v| v.parse().ok())
                .unwrap_or(1000),
            log_level: std::env::var("GHOST_LOG_LEVEL")
                .unwrap_or_else(|_| "info".to_string()),
            customer_id: std::env::var("GHOST_CUSTOMER_ID")
                .unwrap_or_else(|_| "unassigned".to_string()),
        })
    }
}
