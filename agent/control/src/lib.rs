//! Ghost IT agent command channel (blueprint section 05 C): poll the control service over mTLS, verify every
//! command's Ed25519 signature and validity, execute only supported idempotent actions, report the outcome.
pub mod pb {
    tonic::include_proto!("ghostit.control.v1");
}
pub mod client;
pub mod envelope;
pub mod exec;
pub mod fwrules;
pub mod isolation;
#[cfg(feature = "pki")]
pub mod pki;
pub mod release;
pub mod state;
pub mod vitals;

pub use client::{run, spawn_from_env, Config};
pub use vitals::VITALS;
