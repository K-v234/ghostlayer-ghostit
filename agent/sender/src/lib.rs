//! Ghost IT agent sender: durable sequence-indexed outbox + mTLS gRPC delivery.
pub mod mapper;
pub mod outbox;
pub mod sender;

pub mod pb {
    tonic::include_proto!("ghostit.v1");
}
