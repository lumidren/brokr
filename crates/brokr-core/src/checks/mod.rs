//! All scan checks, in catalogue order.

pub mod acl;
pub mod auth;
pub mod cfg;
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
        Box::new(auth::Anonymous),
        Box::new(auth::ClientIdBinding),
        Box::new(auth::Takeover),
        Box::new(acl::WildcardSubscribe),
        Box::new(acl::SysReadable),
        Box::new(acl::ForeignNamespace),
        Box::new(acl::SharedSubscription),
        Box::new(acl::RetainedWrite),
        Box::new(cfg::MaxPacketSize),
        Box::new(cfg::QosPolicy),
        Box::new(cfg::RetainedSecrets),
        Box::new(cfg::VersionExposed),
    ]
}

#[cfg(test)]
mod tests {
    #[test]
    fn every_scan_check_is_catalogued() {
        let ids: Vec<&str> = super::all().iter().map(|c| c.id()).collect();
        for id in &ids {
            assert!(crate::catalog::get(id).is_some(), "{id}");
        }
        let scan_ids: Vec<&str> = crate::catalog::CATALOG
            .iter()
            .filter(|c| c.category != crate::catalog::Category::Lint)
            .map(|c| c.id)
            .collect();
        assert_eq!(ids, scan_ids);
    }
}
