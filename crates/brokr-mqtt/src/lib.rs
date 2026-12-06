//! MQTT transport for the brokr auditor: a small MQTT 3.1.1 / 5.0 codec, an async client that
//! surfaces every reason code, TCP/TLS transports with a recording certificate verifier, and raw
//! ClientHello probes for legacy TLS.

#![forbid(unsafe_code)]

pub mod client;
pub mod codec;
#[cfg(feature = "fake-broker")]
pub mod fake;
pub mod tlsprobe;
pub mod transport;
pub mod ws;

pub use client::{Client, ConnectOptions, ConnectOutcome, PublishOutcome, SubscribeOutcome};
pub use codec::{Packet, Protocol};

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("I/O: {0}")]
    Io(#[from] std::io::Error),
    #[error("connection closed by peer")]
    Closed,
    #[error("timed out: {0}")]
    Timeout(String),
    #[error("malformed packet: {0}")]
    Malformed(String),
    #[error("incoming packet of {0} bytes exceeds the client limit")]
    TooLarge(usize),
    #[error("TLS: {0}")]
    Tls(String),
    #[error("configuration: {0}")]
    Config(String),
}
