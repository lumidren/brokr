//! BRK-AUTH-*, BRK-ACL-* and BRK-CFG-* against the in-process fake broker.

mod common;

use brokr_core::{ScanConfig, Severity};
use brokr_mqtt::fake::{FakeBroker, FakeConfig};
use brokr_mqtt::Protocol;
use common::*;

const SECRET: &[u8] = br#"{"wifi": {"ssid": "plant-3", "password": "Hunter2-Factory!"}}"#;

fn open_broker() -> FakeConfig {
    FakeConfig {
        users: vec![("alice".into(), "pw-a".into()), ("bob".into(), "pw-b".into())],
        sys_version: Some("mosquitto version 2.0.15".into()),
        retained: vec![
            ("config/alice".into(), b"{\"interval\": 30}".to_vec()),
            ("site/3/wifi".into(), SECRET.to_vec()),
        ],
        ..FakeConfig::default()
    }
}

fn active(mut c: ScanConfig) -> ScanConfig {
    c.authorized = true;
    c.namespace_template = Some("devices/{username}/#".into());
    c.read_only_topic = Some("config/alice".into());
    c.policy_max_qos = Some(1);
    c.max_packet_threshold = 64 * 1024;
    c
}

#[tokio::test]
async fn open_broker_trips_every_check() {
    let b = FakeBroker::start(open_broker()).await;
    let mut c = active(config(b.port(), false));
    c.identity = Some(ident("alice", "pw-a", "alice"));
    c.identity2 = Some(ident("bob", "pw-b", "bob"));
    c.insecure = true; // plaintext fake broker
    let r = scan(c, &[]).await;
    let expected = [
        "BRK-ACL-001",
        "BRK-ACL-002",
        "BRK-ACL-003",
        "BRK-ACL-004",
        "BRK-ACL-005",
        "BRK-AUTH-001",
        "BRK-AUTH-002",
        "BRK-AUTH-003",
        "BRK-CFG-001",
        "BRK-CFG-002",
        "BRK-CFG-003",
        "BRK-CFG-004",
        "BRK-TLS-001",
    ];
    assert_eq!(ids(&r), expected, "skipped: {:#?}", r.skipped);
    assert!(r.connections <= 20);

    let secret = finding(&r, "BRK-CFG-003");
    assert_eq!(secret.severity, Severity::High);
    let text = format!("{:?}", secret.evidence);
    assert!(text.contains("Hunt... (16 chars)"), "{text}");
    assert!(!text.contains("Hunter2-Factory"), "secret leaked: {text}");

    let v = finding(&r, "BRK-CFG-004");
    assert!(v.evidence[0].contains("mosquitto 2.0.15"));
    assert!(v.evidence.iter().any(|e| e.contains("CVE-2023-28366")));
    assert!(v.severity >= Severity::High);

    let retained = finding(&r, "BRK-ACL-005");
    assert!(retained.evidence.iter().any(|e| e.contains("original retained value")), "{:?}", retained.evidence);
    // Clean-up restored the original value and left nothing behind under the probe prefix.
    let store = b.retained();
    assert_eq!(store.get("config/alice").map(Vec::as_slice), Some(&b"{\"interval\": 30}"[..]));
    assert!(store.keys().all(|k| !k.starts_with("brokr/")), "{:?}", store.keys());
}

#[tokio::test]
async fn hardened_broker_is_clean() {
    let b = FakeBroker::start(hardened()).await;
    let mut c = active(config(b.port(), false));
    c.identity = Some(ident("alice", "pw-a", "alice"));
    c.identity2 = Some(ident("bob", "pw-b", "bob"));
    c.probe_prefix = "devices/alice/brokr".into();
    c.insecure = true;
    let r = scan(c, &[]).await;
    // Only the plaintext transport of the fake broker remains.
    assert_eq!(ids(&r), vec!["BRK-TLS-001"], "{:#?}", r.findings);
    for id in [
        "BRK-AUTH-001",
        "BRK-AUTH-002",
        "BRK-AUTH-003",
        "BRK-ACL-001",
        "BRK-ACL-002",
        "BRK-ACL-003",
        "BRK-ACL-004",
        "BRK-ACL-005",
        "BRK-CFG-001",
        "BRK-CFG-002",
        "BRK-CFG-003",
        "BRK-CFG-004",
    ] {
        assert!(r.passed.contains(&id.to_string()), "{id} did not pass: skipped {:?}", r.skipped);
    }
    assert_eq!(b.retained().get("config/alice").map(Vec::as_slice), Some(&b"{\"interval\": 30}"[..]));
}

#[tokio::test]
async fn passive_mode_never_writes() {
    let b = FakeBroker::start(open_broker()).await;
    let before = b.retained();
    let mut c = active(config(b.port(), false));
    c.authorized = false;
    let r = scan(c, &[]).await;
    for id in ["BRK-AUTH-003", "BRK-ACL-003", "BRK-ACL-005", "BRK-CFG-001"] {
        let s = r.skipped.iter().find(|s| s.id == id).unwrap_or_else(|| panic!("{id} not skipped"));
        assert!(s.reason.contains("--i-am-authorized"));
    }
    assert_eq!(b.retained(), before);
    // Without an identity the read checks ran as the anonymous client.
    assert!(finding(&r, "BRK-ACL-001").evidence[0].starts_with("anonymous client"));
}

#[tokio::test]
async fn password_never_sent_in_cleartext_without_insecure() {
    let b = FakeBroker::start(open_broker()).await;
    let mut c = config(b.port(), false);
    c.identity = Some(ident("alice", "pw-a", "alice"));
    let r = scan(c, &["BRK-AUTH-002", "BRK-ACL-001"]).await;
    for id in ["BRK-AUTH-002", "BRK-ACL-001"] {
        let s = r.skipped.iter().find(|s| s.id == id).unwrap_or_else(|| panic!("{id} ran: {:?}", r.findings));
        assert!(s.reason.contains("plaintext"), "{}", s.reason);
    }
}

#[tokio::test]
async fn credentials_withheld_when_certificate_does_not_verify() {
    let cfg = FakeConfig {
        users: vec![("alice".into(), "pw-a".into())],
        tls: Some(brokr_mqtt::fake::FakeTls::new(brokr_mqtt::fake::TestPki::self_signed(&["localhost"]))),
        ..FakeConfig::default()
    };
    let b = FakeBroker::start(cfg).await;
    let mut c = config(b.port(), true);
    c.identity = Some(ident("alice", "pw-a", "alice"));
    let r = scan(c, &["BRK-AUTH-002"]).await;
    assert!(r.skipped[0].reason.contains("credentials withheld"), "{:?}", r.skipped);
}

#[tokio::test]
async fn takeover_and_unbound_client_ids() {
    let cfg = FakeConfig {
        allow_anonymous: false,
        users: vec![("alice".into(), "pw-a".into()), ("bob".into(), "pw-b".into())],
        ..FakeConfig::default()
    };
    let b = FakeBroker::start(cfg).await;
    let mut c = config(b.port(), false);
    c.authorized = true;
    c.insecure = true;
    c.identity = Some(ident("alice", "pw-a", "alice"));
    c.identity2 = Some(ident("bob", "pw-b", "bob-sensor-1"));
    let r = scan(c, &["BRK-AUTH-*"]).await;
    assert_eq!(ids(&r), vec!["BRK-AUTH-002", "BRK-AUTH-003"]);
    let t = finding(&r, "BRK-AUTH-003");
    assert!(t.evidence[2].contains("0x8e (session taken over)"), "{:?}", t.evidence);
}

#[tokio::test]
async fn mqtt311_publish_checks_are_inconclusive_not_false_positives() {
    let b = FakeBroker::start(open_broker()).await;
    let mut c = active(config(b.port(), false));
    c.protocol = Protocol::V311;
    c.victim = Some("bob".into());
    let r = scan(c, &["BRK-ACL-003", "BRK-ACL-005"]).await;
    let s = r.skipped.iter().find(|s| s.id == "BRK-ACL-003").expect("ACL-003 skipped");
    assert!(s.reason.contains("inconclusive"));
    // The retained write is verified by reading it back, which works on 3.1.1.
    assert!(finding(&r, "BRK-ACL-005").evidence.iter().any(|e| e.contains("was stored")));
}

#[tokio::test]
async fn secrets_only_from_retained_messages() {
    let cfg = FakeConfig { retained: vec![("a/b".into(), b"temperature=21.5".to_vec())], ..FakeConfig::default() };
    let b = FakeBroker::start(cfg).await;
    let r = scan(config(b.port(), false), &["BRK-CFG-003"]).await;
    assert!(r.passed.contains(&"BRK-CFG-003".to_string()));
}

#[tokio::test]
async fn silently_rewritten_client_ids_count_as_bound() {
    // EMQX with `peer_cert_as_clientid` accepts any requested id and replaces it, without an
    // Assigned Client Identifier in the CONNACK.
    let cfg = FakeConfig {
        allow_anonymous: false,
        users: vec![("alice".into(), "pw-a".into()), ("bob".into(), "pw-b".into())],
        client_id_from_username: true,
        ..FakeConfig::default()
    };
    let b = FakeBroker::start(cfg).await;
    let mut c = config(b.port(), false);
    c.authorized = true;
    c.insecure = true;
    c.identity = Some(ident("alice", "pw-a", "alice"));
    c.identity2 = Some(ident("bob", "pw-b", "bob"));
    let r = scan(c, &["BRK-AUTH-002", "BRK-AUTH-003"]).await;
    assert!(r.findings.is_empty(), "{:#?}", r.findings);
    assert!(r.notes.iter().any(|n| n.contains("rewritten to identity 1's own id")), "{:?}", r.notes);
}

#[tokio::test]
async fn sys_grant_without_messages_is_low() {
    let b = FakeBroker::start(FakeConfig::default()).await;
    let r = scan(config(b.port(), false), &["BRK-ACL-002"]).await;
    let f = finding(&r, "BRK-ACL-002");
    assert_eq!(f.severity, Severity::Low);
    assert!(f.evidence[1].starts_with("no $SYS message arrived"));
}
