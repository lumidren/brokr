//! TCP and TLS transports with a recording certificate verifier.
//!
//! The verifier runs the normal WebPKI checks but does not abort the handshake when they fail:
