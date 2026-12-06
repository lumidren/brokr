#![allow(dead_code)]

use std::time::Duration;

use brokr_core::{run_scan, Identity, Report, ScanConfig, Target};
use brokr_mqtt::fake::{FakeBroker, FakeConfig, FakeTls, TestPki};

pub fn config(port: u16, tls: bool) -> ScanConfig {
    let mut c = ScanConfig::new(Target { tls, host: "127.0.0.1".into(), port });
    // Never touch real ports on the test machine.
    c.plain_mqtt_ports = vec![];
    c.plain_ws_ports = vec![];
    c.timeout = Duration::from_secs(3);
    c.listen = Duration::from_millis(300);
    c.connect_interval = Duration::from_millis(5);
    c.server_name = Some("localhost".into());
    c
}

pub fn ident(user: &str, pass: &str, cid: &str) -> Identity {
    Identity { username: Some(user.into()), password: Some(pass.as_bytes().to_vec()), client_id: Some(cid.into()) }
}

pub async fn scan(cfg: ScanConfig, only: &[&str]) -> Report {
    let mut cfg = cfg;
    cfg.only = only.iter().map(|s| s.to_string()).collect();
    run_scan(cfg, brokr_core::checks::all()).await
}

pub fn ids(r: &Report) -> Vec<String> {
    r.finding_ids()
}

pub fn finding<'a>(r: &'a Report, id: &str) -> &'a brokr_core::Finding {
    r.findings.iter().find(|f| f.id == id).unwrap_or_else(|| panic!("no {id} in {:#?}", r.findings))
}

pub fn skipped(r: &Report, id: &str) -> bool {
    r.skipped.iter().any(|s| s.id == id)
}

/// A TLS fake broker with a valid certificate for `localhost`, plus its PKI.
pub async fn tls_broker(mut base: FakeConfig, tweak: impl FnOnce(&mut FakeTls, &TestPki)) -> (FakeBroker, TestPki) {
    let pki = TestPki::new();
    let mut t = FakeTls::new(pki.leaf(&["localhost"], -1, 365, false));
    tweak(&mut t, &pki);
    base.tls = Some(t);
    (FakeBroker::start(base).await, pki)
}

/// A locked-down broker configuration (users a/b, namespaces devices/%u/#, read-only config/%u).
pub fn hardened() -> FakeConfig {
    use brokr_mqtt::fake::AclRule;
    FakeConfig {
        allow_anonymous: false,
        users: vec![("alice".into(), "pw-a".into()), ("bob".into(), "pw-b".into())],
        bind_client_id: true,
        client_id_from_username: false,
        cross_user_takeover: false,
        acl: vec![AclRule::new(None, "devices/%u/#", true, true), AclRule::new(None, "config/%u", true, false)],
        default_allow: false,
        max_packet_size: Some(64 * 1024),
        max_qos: 1,
        shared_sub_users: Some(vec!["ingest".into()]),
        sys_version: Some("mosquitto version 2.0.22".into()),
        retained: vec![("config/alice".into(), b"{\"interval\": 30}".to_vec())],
        tls: None,
    }
}
