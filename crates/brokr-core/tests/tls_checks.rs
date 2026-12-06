//! BRK-TLS-* against the in-process fake broker.

mod common;

use brokr_core::Severity;
use brokr_mqtt::fake::{FakeBroker, FakeConfig, TestPki};
use brokr_mqtt::tlsprobe;
use common::*;

fn with_tls(leaf: brokr_mqtt::fake::Leaf) -> FakeConfig {
    FakeConfig { tls: Some(brokr_mqtt::fake::FakeTls::new(leaf)), ..FakeConfig::default() }
}

#[tokio::test]
async fn plaintext_target_is_tls_001_and_skips_the_rest() {
    let b = FakeBroker::start(FakeConfig::default()).await;
    let r = scan(config(b.port(), false), &["BRK-TLS-*"]).await;
    assert_eq!(ids(&r), vec!["BRK-TLS-001"]);
    for id in ["BRK-TLS-002", "BRK-TLS-003", "BRK-TLS-005", "BRK-TLS-006"] {
        assert!(skipped(&r, id), "{id} should be skipped");
    }
}

#[tokio::test]
async fn plaintext_listener_next_to_tls() {
    let plain = FakeBroker::start(FakeConfig::default()).await;
    let (b, pki) = tls_broker(FakeConfig::default(), |_, _| {}).await;
    let mut c = config(b.port(), true);
    c.ca = vec![pki.ca_der.clone()];
    c.plain_mqtt_ports = vec![plain.port()];
    let r = scan(c, &["BRK-TLS-001"]).await;
    let f = finding(&r, "BRK-TLS-001");
    assert!(f.evidence[0].contains("speaks plaintext MQTT"), "{:?}", f.evidence);
}

#[tokio::test]
async fn hardened_tls_has_no_findings() {
    let (b, pki) = tls_broker(FakeConfig::default(), |t, pki| {
        t.alpn = vec![b"mqtt".to_vec()];
        t.client_ca = Some(vec![pki.ca_der.clone()]);
    })
    .await;
    let mut c = config(b.port(), true);
    c.ca = vec![pki.ca_der.clone()];
    c.expect_mtls = true;
    let r = scan(c, &["BRK-TLS-*"]).await;
    assert!(r.findings.is_empty(), "{:#?}", r.findings);
    for id in ["BRK-TLS-001", "BRK-TLS-002", "BRK-TLS-003", "BRK-TLS-004"] {
        assert!(r.passed.contains(&id.to_string()), "{id} not passed: {:?} {:?}", r.passed, r.skipped);
    }
}

#[tokio::test]
async fn legacy_versions_and_weak_suites() {
    let (b, pki) = tls_broker(FakeConfig::default(), |t, _| {
        t.legacy_versions = vec![tlsprobe::TLS11];
        t.legacy_suites = vec![0xC013, 0x000A, 0x002F];
    })
    .await;
    let mut c = config(b.port(), true);
    c.ca = vec![pki.ca_der.clone()];
    let r = scan(c, &["BRK-TLS-002", "BRK-TLS-003"]).await;
    let f = finding(&r, "BRK-TLS-002");
    assert_eq!(f.evidence.len(), 1);
    assert!(f.evidence[0].contains("TLS 1.1"));
    let w = finding(&r, "BRK-TLS-003");
    assert_eq!(w.severity, Severity::High);
    assert!(w.evidence.iter().any(|e| e.contains("3DES")));
    assert!(w.evidence.iter().any(|e| e.contains("no forward secrecy")));
}

#[tokio::test]
async fn static_rsa_only_is_medium() {
    let (b, pki) = tls_broker(FakeConfig::default(), |t, _| t.legacy_suites = vec![0x009C]).await;
    let mut c = config(b.port(), true);
    c.ca = vec![pki.ca_der.clone()];
    let r = scan(c, &["BRK-TLS-003"]).await;
    assert_eq!(finding(&r, "BRK-TLS-003").severity, Severity::Medium);
}

#[tokio::test]
async fn mtls_not_enforced() {
    let (b, pki) = tls_broker(FakeConfig::default(), |_, _| {}).await;
    let mut c = config(b.port(), true);
    c.ca = vec![pki.ca_der.clone()];
    c.expect_mtls = true;
    let r = scan(c.clone(), &["BRK-TLS-004"]).await;
    let f = finding(&r, "BRK-TLS-004");
    assert!(f.evidence.iter().any(|e| e.contains("never sent a CertificateRequest")));
    c.expect_mtls = false;
    let r = scan(c, &["BRK-TLS-004"]).await;
    assert!(skipped(&r, "BRK-TLS-004"));
}

#[tokio::test]
async fn expired_and_wrong_name() {
    let pki = TestPki::new();
    let leaf = pki.leaf(&["other.example"], -400, -5, false);
    let b = FakeBroker::start(with_tls(leaf)).await;
    let mut c = config(b.port(), true);
    c.ca = vec![pki.ca_der.clone()];
    let r = scan(c, &["BRK-TLS-005"]).await;
    let f = finding(&r, "BRK-TLS-005");
    assert_eq!(f.severity, Severity::High);
    assert!(f.evidence.iter().any(|e| e.starts_with("expired on")), "{:?}", f.evidence);
    assert!(f.evidence.iter().any(|e| e.contains("not valid for \"localhost\"")), "{:?}", f.evidence);
}

#[tokio::test]
async fn expiring_soon_is_medium_and_chain_recorded() {
    let pki = TestPki::new();
    let b = FakeBroker::start(with_tls(pki.leaf(&["localhost"], -1, 10, false))).await;
    let mut c = config(b.port(), true);
    c.ca = vec![pki.ca_der.clone()];
    let path = std::env::temp_dir().join(format!("brokr-chain-{}.pem", b.port()));
    c.record_chain = Some(path.clone());
    let r = scan(c, &["BRK-TLS-005"]).await;
    let f = finding(&r, "BRK-TLS-005");
    assert_eq!(f.severity, Severity::Medium);
    assert!(f.evidence[0].starts_with("expires in"));
    let pem = std::fs::read_to_string(&path).unwrap();
    assert_eq!(pem.matches("BEGIN CERTIFICATE").count(), 2);
    let _ = std::fs::remove_file(path);
}

#[tokio::test]
async fn self_signed_untrusted() {
    let b = FakeBroker::start(with_tls(TestPki::self_signed(&["localhost"]))).await;
    let r = scan(config(b.port(), true), &["BRK-TLS-005"]).await;
    let f = finding(&r, "BRK-TLS-005");
    assert_eq!(f.severity, Severity::High);
    assert!(f.evidence.iter().any(|e| e.starts_with("self-signed")), "{:?}", f.evidence);
}

#[tokio::test]
async fn alpn_missing_is_info() {
    let (b, pki) = tls_broker(FakeConfig::default(), |_, _| {}).await;
    let mut c = config(b.port(), true);
    c.ca = vec![pki.ca_der.clone()];
    let r = scan(c, &["BRK-TLS-006"]).await;
    assert_eq!(finding(&r, "BRK-TLS-006").severity, Severity::Info);
}

#[tokio::test]
async fn connection_budget_is_a_hard_limit() {
    let (b, pki) = tls_broker(FakeConfig::default(), |_, _| {}).await;
    let mut c = config(b.port(), true);
    c.ca = vec![pki.ca_der.clone()];
    c.max_connections = 2;
    let r = scan(c, &[]).await;
    assert!(r.connections <= 2, "used {}", r.connections);
    assert!(b.connections() <= 2);
    assert!(r.skipped.iter().any(|s| s.reason.contains("budget")), "{:?}", r.skipped);
}

#[tokio::test]
async fn openssl_style_self_signed_ca_is_not_called_trusted() {
    // `openssl req -x509` marks the certificate CA:TRUE; WebPKI rejects it as CaUsedAsEndEntity.
    let b = FakeBroker::start(with_tls(TestPki::self_signed_ca(&["wrong.example"]))).await;
    let r = scan(config(b.port(), true), &["BRK-TLS-005"]).await;
    let f = finding(&r, "BRK-TLS-005");
    assert_eq!(f.severity, Severity::High);
    assert!(f.evidence.iter().any(|e| e.starts_with("self-signed and not trusted")), "{:?}", f.evidence);
    assert!(f.evidence.iter().any(|e| e.contains("CA certificate (basicConstraints CA:TRUE)")), "{:?}", f.evidence);
    assert!(!f.evidence.iter().any(|e| e.contains("pinned")), "{:?}", f.evidence);
}
