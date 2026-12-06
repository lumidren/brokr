//! All scan checks, in catalogue order.

pub mod tls;

use crate::scan::Check;

/// Every scan check, in catalogue order.
pub fn all() -> Vec<Box<dyn Check>> {
    vec![
        Box::new(tls::PlaintextListener),
        Box::new(tls::LegacyTls),
        Box::new(tls::WeakCiphers),
        Box::new(tls::MtlsOff),
        Box::new(tls::ServerCert),
        Box::new(tls::Alpn),
    ]
}
