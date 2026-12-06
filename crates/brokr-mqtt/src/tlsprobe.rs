//! Raw ClientHello probes.
//!
//! rustls (rightly) cannot speak TLS 1.0/1.1 or offer broken cipher suites, so legacy support is
//! tested the way sslscan and testssl.sh do it: send one hand-built ClientHello that offers only
//! what is being tested, read the ServerHello (or alert), and hang up. No key exchange happens.

use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::{timeout, Instant};

use crate::Error;

pub const TLS10: u16 = 0x0301;
pub const TLS11: u16 = 0x0302;
pub const TLS12: u16 = 0x0303;

/// Cipher suite classes the auditor reports on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SuiteClass {
    Null,
    Export,
    Anonymous,
    Rc4,
    Des,
    TripleDes,
    /// Static RSA key exchange: no forward secrecy.
    StaticRsa,
    /// Anything else (used for the legacy-version probes).
    Modern,
}

impl SuiteClass {
    pub fn label(self) -> &'static str {
        match self {
            SuiteClass::Null => "NULL encryption",
            SuiteClass::Export => "EXPORT-grade",
            SuiteClass::Anonymous => "anonymous key exchange (no server authentication)",
            SuiteClass::Rc4 => "RC4",
            SuiteClass::Des => "single DES",
            SuiteClass::TripleDes => "3DES (SWEET32)",
            SuiteClass::StaticRsa => "static RSA key exchange (no forward secrecy)",
            SuiteClass::Modern => "modern",
        }
    }

    /// Broken classes: practical attacks or no confidentiality at all.
    pub fn broken(self) -> bool {
        !matches!(self, SuiteClass::StaticRsa | SuiteClass::Modern)
    }
}

/// `(IANA id, OpenSSL-style name, class)` of every suite the probes offer.
pub const SUITES: &[(u16, &str, SuiteClass)] = &[
    (0x0001, "TLS_RSA_WITH_NULL_MD5", SuiteClass::Null),
    (0x0002, "TLS_RSA_WITH_NULL_SHA", SuiteClass::Null),
    (0x003B, "TLS_RSA_WITH_NULL_SHA256", SuiteClass::Null),
    (0xC006, "TLS_ECDHE_ECDSA_WITH_NULL_SHA", SuiteClass::Null),
    (0xC010, "TLS_ECDHE_RSA_WITH_NULL_SHA", SuiteClass::Null),
    (0x0003, "TLS_RSA_EXPORT_WITH_RC4_40_MD5", SuiteClass::Export),
    (0x0006, "TLS_RSA_EXPORT_WITH_RC2_CBC_40_MD5", SuiteClass::Export),
    (0x0008, "TLS_RSA_EXPORT_WITH_DES40_CBC_SHA", SuiteClass::Export),
    (0x0014, "TLS_DHE_RSA_EXPORT_WITH_DES40_CBC_SHA", SuiteClass::Export),
    (0x0018, "TLS_DH_anon_WITH_RC4_128_MD5", SuiteClass::Anonymous),
    (0x001B, "TLS_DH_anon_WITH_3DES_EDE_CBC_SHA", SuiteClass::Anonymous),
    (0x0034, "TLS_DH_anon_WITH_AES_128_CBC_SHA", SuiteClass::Anonymous),
    (0x003A, "TLS_DH_anon_WITH_AES_256_CBC_SHA", SuiteClass::Anonymous),
    (0x006C, "TLS_DH_anon_WITH_AES_128_CBC_SHA256", SuiteClass::Anonymous),
    (0x00A6, "TLS_DH_anon_WITH_AES_128_GCM_SHA256", SuiteClass::Anonymous),
    (0xC018, "TLS_ECDH_anon_WITH_AES_128_CBC_SHA", SuiteClass::Anonymous),
    (0xC019, "TLS_ECDH_anon_WITH_AES_256_CBC_SHA", SuiteClass::Anonymous),
    (0x0004, "TLS_RSA_WITH_RC4_128_MD5", SuiteClass::Rc4),
    (0x0005, "TLS_RSA_WITH_RC4_128_SHA", SuiteClass::Rc4),
    (0xC007, "TLS_ECDHE_ECDSA_WITH_RC4_128_SHA", SuiteClass::Rc4),
    (0xC011, "TLS_ECDHE_RSA_WITH_RC4_128_SHA", SuiteClass::Rc4),
    (0x0009, "TLS_RSA_WITH_DES_CBC_SHA", SuiteClass::Des),
    (0x0015, "TLS_DHE_RSA_WITH_DES_CBC_SHA", SuiteClass::Des),
    (0x000A, "TLS_RSA_WITH_3DES_EDE_CBC_SHA", SuiteClass::TripleDes),
    (0x0016, "TLS_DHE_RSA_WITH_3DES_EDE_CBC_SHA", SuiteClass::TripleDes),
    (0xC008, "TLS_ECDHE_ECDSA_WITH_3DES_EDE_CBC_SHA", SuiteClass::TripleDes),
    (0xC012, "TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA", SuiteClass::TripleDes),
    (0x002F, "TLS_RSA_WITH_AES_128_CBC_SHA", SuiteClass::StaticRsa),
    (0x0035, "TLS_RSA_WITH_AES_256_CBC_SHA", SuiteClass::StaticRsa),
    (0x003C, "TLS_RSA_WITH_AES_128_CBC_SHA256", SuiteClass::StaticRsa),
    (0x003D, "TLS_RSA_WITH_AES_256_CBC_SHA256", SuiteClass::StaticRsa),
    (0x009C, "TLS_RSA_WITH_AES_128_GCM_SHA256", SuiteClass::StaticRsa),
    (0x009D, "TLS_RSA_WITH_AES_256_GCM_SHA384", SuiteClass::StaticRsa),
    (0xC009, "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA", SuiteClass::Modern),
    (0xC00A, "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA", SuiteClass::Modern),
    (0xC013, "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA", SuiteClass::Modern),
    (0xC014, "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA", SuiteClass::Modern),
    (0x0033, "TLS_DHE_RSA_WITH_AES_128_CBC_SHA", SuiteClass::Modern),
    (0x0039, "TLS_DHE_RSA_WITH_AES_256_CBC_SHA", SuiteClass::Modern),
];

pub fn suite_info(id: u16) -> Option<(&'static str, SuiteClass)> {
    SUITES.iter().find(|(i, _, _)| *i == id).map(|(_, n, c)| (*n, *c))
}

/// Suites of the given classes.
pub fn suites_of(classes: &[SuiteClass]) -> Vec<u16> {
    SUITES.iter().filter(|(_, _, c)| classes.contains(c)).map(|(i, _, _)| *i).collect()
}

/// Suites a TLS 1.0 / 1.1 server would normally pick: everything CBC-capable we know.
pub fn legacy_version_suites() -> Vec<u16> {
    suites_of(&[SuiteClass::Modern, SuiteClass::StaticRsa, SuiteClass::TripleDes])
}

pub fn version_name(v: u16) -> &'static str {
    match v {
        0x0300 => "SSL 3.0",
        TLS10 => "TLS 1.0",
        TLS11 => "TLS 1.1",
        TLS12 => "TLS 1.2",
        0x0304 => "TLS 1.3",
        _ => "unknown",
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HelloResult {
    /// The server answered with a ServerHello for this version and suite.
    Accepted { version: u16, cipher: u16 },
    /// Alert, close, or a ServerHello for a different version than offered.
    Rejected(String),
}

fn alert_text(desc: u8) -> &'static str {
    match desc {
        0 => "close_notify",
        10 => "unexpected_message",
        40 => "handshake_failure",
        47 => "illegal_parameter",
        50 => "decode_error",
        70 => "protocol_version",
        71 => "insufficient_security",
        80 => "internal_error",
        86 => "inappropriate_fallback",
        112 => "unrecognized_name",
        _ => "other",
    }
}

/// Build a ClientHello offering exactly `suites` at `version`.
pub fn client_hello(version: u16, suites: &[u16], sni: Option<&str>, random: [u8; 32]) -> Vec<u8> {
    let mut hello = Vec::new();
    hello.extend_from_slice(&version.to_be_bytes());
    hello.extend_from_slice(&random);
    hello.push(0); // empty session id
    let mut cs = Vec::new();
    for s in suites {
        cs.extend_from_slice(&s.to_be_bytes());
    }
    cs.extend_from_slice(&0x00FFu16.to_be_bytes()); // TLS_EMPTY_RENEGOTIATION_INFO_SCSV
    hello.extend_from_slice(&(cs.len() as u16).to_be_bytes());
    hello.extend_from_slice(&cs);
    hello.extend_from_slice(&[1, 0]); // compression: null only

    let mut ext = Vec::new();
    if let Some(name) = sni {
        let n = name.as_bytes();
        let mut list = vec![0u8];
        list.extend_from_slice(&(n.len() as u16).to_be_bytes());
        list.extend_from_slice(n);
        let mut body = (list.len() as u16).to_be_bytes().to_vec();
        body.extend_from_slice(&list);
        push_ext(&mut ext, 0x0000, &body);
    }
    // supported_groups: x25519, secp256r1, secp384r1, ffdhe2048
    push_ext(&mut ext, 0x000A, &[0, 8, 0x00, 0x1D, 0x00, 0x17, 0x00, 0x18, 0x01, 0x00]);
    push_ext(&mut ext, 0x000B, &[1, 0]); // ec_point_formats: uncompressed
    if version >= TLS12 {
        // signature_algorithms: rsa_pss_rsae_sha256, rsa_pkcs1_sha256, ecdsa_secp256r1_sha256,
        // rsa_pkcs1_sha384, ecdsa_secp384r1_sha384, rsa_pkcs1_sha1, ecdsa_sha1
        let algs: [u16; 7] = [0x0804, 0x0401, 0x0403, 0x0501, 0x0503, 0x0201, 0x0203];
        let mut body = ((algs.len() * 2) as u16).to_be_bytes().to_vec();
        for a in algs {
            body.extend_from_slice(&a.to_be_bytes());
        }
        push_ext(&mut ext, 0x000D, &body);
    }
    hello.extend_from_slice(&(ext.len() as u16).to_be_bytes());
    hello.extend_from_slice(&ext);

    let mut hs = vec![1u8];
    let l = hello.len() as u32;
    hs.extend_from_slice(&l.to_be_bytes()[1..]);
    hs.extend_from_slice(&hello);

    let mut rec = vec![0x16];
    rec.extend_from_slice(&TLS10.to_be_bytes()); // record version 3.1 for maximum compatibility
    rec.extend_from_slice(&(hs.len() as u16).to_be_bytes());
    rec.extend_from_slice(&hs);
    rec
}

fn push_ext(out: &mut Vec<u8>, ty: u16, body: &[u8]) {
    out.extend_from_slice(&ty.to_be_bytes());
    out.extend_from_slice(&(body.len() as u16).to_be_bytes());
    out.extend_from_slice(body);
}

/// Parse the first server flight. Returns `None` when more bytes are needed.
pub fn parse_server_flight(buf: &[u8], offered: u16) -> Option<HelloResult> {
    if buf.len() < 5 {
        return None;
    }
    let ty = buf[0];
    if ty == 0x15 {
        if buf.len() < 7 {
            return None;
        }
        return Some(HelloResult::Rejected(format!("alert {} ({})", buf[6], alert_text(buf[6]))));
    }
    if ty != 0x16 {
        return Some(HelloResult::Rejected(format!("unexpected record type {ty}")));
    }
    // The ServerHello is the first handshake message; only its first bytes are needed.
    let hs = &buf[5..];
    // handshake header (4) + version (2) + random (32) + session id length (1)
    if hs.len() < 39 {
        return None;
    }
    if hs[0] != 2 {
        return Some(HelloResult::Rejected(format!("first handshake message type {} is not ServerHello", hs[0])));
    }
    let version = u16::from_be_bytes([hs[4], hs[5]]);
    let sid_len = usize::from(hs[38]);
    if hs.len() < 39 + sid_len + 2 {
        return None;
    }
    let cipher = u16::from_be_bytes([hs[39 + sid_len], hs[40 + sid_len]]);
    if version != offered {
        return Some(HelloResult::Rejected(format!(
            "server answered {} to a {} ClientHello",
            version_name(version),
            version_name(offered)
        )));
    }
    Some(HelloResult::Accepted { version, cipher })
}

/// Send one ClientHello on a fresh TCP connection and classify the answer.
pub async fn probe(
    mut tcp: TcpStream,
    version: u16,
    suites: &[u16],
    sni: Option<&str>,
    wait: Duration,
) -> Result<HelloResult, Error> {
    let mut random = [0u8; 32];
    random.iter_mut().enumerate().for_each(|(i, b)| *b = (i as u8).wrapping_mul(37) ^ 0x5A);
    let hello = client_hello(version, suites, sni, random);
    tcp.write_all(&hello).await.map_err(Error::Io)?;
    let deadline = Instant::now() + wait;
    let mut buf = Vec::new();
    loop {
        if let Some(r) = parse_server_flight(&buf, version) {
            let _ = tcp.shutdown().await;
            return Ok(r);
        }
        let now = Instant::now();
        if now >= deadline {
            return Ok(HelloResult::Rejected("no answer before timeout".into()));
        }
        let mut chunk = [0u8; 4096];
        match timeout(deadline - now, tcp.read(&mut chunk)).await {
            Err(_) => return Ok(HelloResult::Rejected("no answer before timeout".into())),
            Ok(Ok(0)) => return Ok(HelloResult::Rejected("connection closed".into())),
            Ok(Ok(n)) => {
                buf.extend_from_slice(&chunk[..n]);
                if buf.len() > 64 * 1024 {
                    return Ok(HelloResult::Rejected("oversized server flight".into()));
                }
            }
            Ok(Err(e)) => return Ok(HelloResult::Rejected(format!("connection error: {e}"))),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hello_layout() {
        let h = client_hello(TLS11, &[0xC013], Some("broker.local"), [0; 32]);
        assert_eq!(h[0], 0x16);
        let rec_len = usize::from(u16::from_be_bytes([h[3], h[4]]));
        assert_eq!(rec_len, h.len() - 5);
        assert_eq!(h[5], 1); // ClientHello
        assert_eq!(u16::from_be_bytes([h[9], h[10]]), TLS11);
    }

    fn server_hello(version: u16, cipher: u16) -> Vec<u8> {
        let mut body = version.to_be_bytes().to_vec();
        body.extend_from_slice(&[0; 32]);
        body.push(0);
        body.extend_from_slice(&cipher.to_be_bytes());
        body.push(0);
        let mut hs = vec![2, 0, 0, body.len() as u8];
        hs.extend_from_slice(&body);
        let mut rec = vec![0x16, 0x03, 0x03];
        rec.extend_from_slice(&(hs.len() as u16).to_be_bytes());
        rec.extend_from_slice(&hs);
        rec
    }

    #[test]
    fn parses_server_hello_and_alert() {
        let sh = server_hello(TLS11, 0xC013);
        assert_eq!(parse_server_flight(&sh, TLS11), Some(HelloResult::Accepted { version: TLS11, cipher: 0xC013 }));
        assert!(matches!(parse_server_flight(&sh, TLS10), Some(HelloResult::Rejected(_))));
        assert!(parse_server_flight(&sh[..20], TLS11).is_none());
        let alert = [0x15, 0x03, 0x03, 0, 2, 2, 70];
        assert_eq!(
            parse_server_flight(&alert, TLS10),
            Some(HelloResult::Rejected("alert 70 (protocol_version)".into()))
        );
    }

    #[test]
    fn classes() {
        assert_eq!(suite_info(0x000A).unwrap().1, SuiteClass::TripleDes);
        assert!(SuiteClass::Rc4.broken());
        assert!(!SuiteClass::StaticRsa.broken());
    }
}
