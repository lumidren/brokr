//! Server certificate analysis: validity window, host name match and self-signed detection on
//! the parsed leaf, independent of whether WebPKI verification succeeded.

use std::net::IpAddr;

use x509_parser::extensions::GeneralName;
use x509_parser::prelude::{FromDer, X509Certificate};

#[derive(Debug, Clone)]
pub struct LeafInfo {
    pub subject: String,
    pub issuer: String,
    pub not_before: i64,
    pub not_after: i64,
    pub dns_names: Vec<String>,
    pub ip_addrs: Vec<IpAddr>,
    pub self_issued: bool,
    pub sha256: String,
}

pub fn parse_leaf(der: &[u8]) -> Option<LeafInfo> {
    let (_, cert) = X509Certificate::from_der(der).ok()?;
    let mut dns_names = Vec::new();
    let mut ip_addrs = Vec::new();
    if let Ok(Some(san)) = cert.subject_alternative_name() {
        for n in &san.value.general_names {
            match n {
                GeneralName::DNSName(d) => dns_names.push(d.to_string()),
                GeneralName::IPAddress(b) => {
                    if let Ok(a) = <[u8; 4]>::try_from(*b) {
                        ip_addrs.push(IpAddr::from(a));
                    } else if let Ok(a) = <[u8; 16]>::try_from(*b) {
                        ip_addrs.push(IpAddr::from(a));
                    }
                }
                _ => {}
            }
        }
    }
    Some(LeafInfo {
        subject: cert.subject().to_string(),
        issuer: cert.issuer().to_string(),
        not_before: cert.validity().not_before.timestamp(),
        not_after: cert.validity().not_after.timestamp(),
        dns_names,
        ip_addrs,
        self_issued: cert.subject().as_raw() == cert.issuer().as_raw(),
        sha256: sha256_hex(der),
    })
}

pub fn sha256_hex(b: &[u8]) -> String {
    ring::digest::digest(&ring::digest::SHA256, b).as_ref().iter().map(|x| format!("{x:02x}")).collect()
}

/// RFC 6125 style match against subjectAltName only (as WebPKI does): exact DNS name, a
/// left-most `*.` wildcard covering exactly one label, or an IP address entry.
pub fn name_matches(info: &LeafInfo, name: &str) -> bool {
    if let Ok(ip) = name.parse::<IpAddr>() {
        return info.ip_addrs.contains(&ip);
    }
    let name = name.trim_end_matches('.').to_ascii_lowercase();
    info.dns_names.iter().any(|d| {
        let d = d.trim_end_matches('.').to_ascii_lowercase();
        if let Some(suffix) = d.strip_prefix("*.") {
            match name.split_once('.') {
                Some((label, rest)) => !label.is_empty() && rest == suffix,
                None => false,
            }
        } else {
            d == name
        }
    })
}

pub fn format_unix(ts: i64) -> String {
    time::OffsetDateTime::from_unix_timestamp(ts)
        .ok()
        .and_then(|t| t.format(&time::format_description::well_known::Rfc3339).ok())
        .unwrap_or_else(|| ts.to_string())
}

const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

pub fn base64(data: &[u8]) -> String {
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for chunk in data.chunks(3) {
        let b = [chunk[0], *chunk.get(1).unwrap_or(&0), *chunk.get(2).unwrap_or(&0)];
        let n = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
        out.push(B64[(n >> 18) as usize & 63] as char);
        out.push(B64[(n >> 12) as usize & 63] as char);
        out.push(if chunk.len() > 1 { B64[(n >> 6) as usize & 63] as char } else { '=' });
        out.push(if chunk.len() > 2 { B64[n as usize & 63] as char } else { '=' });
    }
    out
}

/// PEM-encode a chain of DER certificates.
pub fn chain_pem(chain: &[Vec<u8>]) -> String {
    let mut s = String::new();
    for der in chain {
        s.push_str("-----BEGIN CERTIFICATE-----\n");
        let b = base64(der);
        for line in b.as_bytes().chunks(64) {
            s.push_str(std::str::from_utf8(line).unwrap_or(""));
            s.push('\n');
        }
        s.push_str("-----END CERTIFICATE-----\n");
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    fn info(dns: &[&str], ips: &[&str]) -> LeafInfo {
        LeafInfo {
            subject: String::new(),
            issuer: String::new(),
            not_before: 0,
            not_after: 0,
            dns_names: dns.iter().map(|s| s.to_string()).collect(),
            ip_addrs: ips.iter().map(|s| s.parse().unwrap()).collect(),
            self_issued: false,
            sha256: String::new(),
        }
    }

    #[test]
    fn names() {
        let i = info(&["broker.example.com", "*.iot.example.com"], &["10.0.0.1"]);
        assert!(name_matches(&i, "broker.example.com"));
        assert!(name_matches(&i, "BROKER.example.com."));
        assert!(name_matches(&i, "a.iot.example.com"));
        assert!(!name_matches(&i, "a.b.iot.example.com"));
        assert!(!name_matches(&i, "iot.example.com"));
        assert!(name_matches(&i, "10.0.0.1"));
        assert!(!name_matches(&i, "10.0.0.2"));
        assert!(!name_matches(&i, "evil.com"));
    }

    #[test]
    fn b64() {
        assert_eq!(base64(b""), "");
        assert_eq!(base64(b"f"), "Zg==");
        assert_eq!(base64(b"fo"), "Zm8=");
        assert_eq!(base64(b"foo"), "Zm9v");
        assert_eq!(base64(b"foobar"), "Zm9vYmFy");
    }
}
