//! In-process fake MQTT broker for unit tests (feature `fake-broker`).
//!
//! It implements just enough MQTT 3.1.1/5 to exercise every brokr check: authentication with an
//! optional client-id binding, ACLs with `%u`/`%c` patterns, takeover rules, retained messages,
//! `$SYS` version, shared subscriptions, a maximum packet size, a maximum QoS, TLS with optional
//! client certificates, and canned answers to legacy ClientHello probes.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::server::WebPkiClientVerifier;
use rustls::{RootCertStore, ServerConfig};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;
use tokio_rustls::TlsAcceptor;

use crate::client::Stream;
use crate::codec::{self, prop, Ack, ConnAck, Disconnect, Packet, PropValue, Properties, Protocol, Publish, SubAck};
use crate::tlsprobe;

/// One ACL rule; the first rule whose user and pattern match decides.
#[derive(Debug, Clone)]
pub struct AclRule {
    /// `None` applies to every client, anonymous included.
    pub user: Option<String>,
    /// Topic filter; `%u` is the user name, `%c` the client id.
    pub pattern: String,
    pub read: bool,
    pub write: bool,
}

impl AclRule {
    pub fn new(user: Option<&str>, pattern: &str, read: bool, write: bool) -> Self {
        Self { user: user.map(str::to_string), pattern: pattern.into(), read, write }
    }
}

/// TLS settings of the fake broker.
#[derive(Clone)]
pub struct FakeTls {
    pub chain: Vec<CertificateDer<'static>>,
    pub key: Arc<PrivateKeyDer<'static>>,
    /// When set, client certificates issued by these CAs are required.
    pub client_ca: Option<Vec<CertificateDer<'static>>>,
    pub alpn: Vec<Vec<u8>>,
    /// Versions answered with a ServerHello by the legacy responder.
    pub legacy_versions: Vec<u16>,
    /// Suites the legacy responder picks from (first offered match wins).
    pub legacy_suites: Vec<u16>,
}

#[derive(Clone)]
pub struct FakeConfig {
    pub allow_anonymous: bool,
    pub users: Vec<(String, String)>,
    /// Client id must equal the user name (anonymous clients are exempt).
    pub bind_client_id: bool,
    /// Replace the requested client id with the user name without telling the client (EMQX
    /// `peer_cert_as_clientid` behaves like this).
    pub client_id_from_username: bool,
    /// A client may take over a session held by a different user.
    pub cross_user_takeover: bool,
    pub acl: Vec<AclRule>,
    /// Decision when no rule matches.
    pub default_allow: bool,
    pub max_packet_size: Option<u32>,
    pub max_qos: u8,
    /// Users allowed to use `$share/...`; `None` means everybody.
    pub shared_sub_users: Option<Vec<String>>,
    pub sys_version: Option<String>,
    pub retained: Vec<(String, Vec<u8>)>,
    pub tls: Option<FakeTls>,
}

impl Default for FakeConfig {
    /// A broker with no protection at all.
    fn default() -> Self {
        Self {
            allow_anonymous: true,
            users: Vec::new(),
            bind_client_id: false,
            client_id_from_username: false,
            cross_user_takeover: true,
            acl: Vec::new(),
            default_allow: true,
            max_packet_size: None,
            max_qos: 2,
            shared_sub_users: None,
            sys_version: None,
            retained: Vec::new(),
            tls: None,
        }
    }
}

struct Session {
    user: Option<String>,
    proto: Protocol,
    tx: mpsc::UnboundedSender<Out>,
    subs: Vec<String>,
    conn_id: usize,
}

enum Out {
    Packet(Packet),
    Close,
}

struct State {
    cfg: FakeConfig,
    sessions: Mutex<HashMap<String, Session>>,
    retained: Mutex<HashMap<String, Vec<u8>>>,
    connections: AtomicUsize,
    next_conn: AtomicUsize,
}

/// A running fake broker. Dropping it stops accepting new connections.
pub struct FakeBroker {
    pub addr: SocketAddr,
    state: Arc<State>,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for FakeBroker {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl FakeBroker {
    pub async fn start(cfg: FakeConfig) -> FakeBroker {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        let mut retained = HashMap::new();
        for (t, p) in &cfg.retained {
            retained.insert(t.clone(), p.clone());
        }
        if let Some(v) = &cfg.sys_version {
            retained.insert("$SYS/broker/version".to_string(), v.clone().into_bytes());
        }
        let acceptor = cfg.tls.as_ref().map(|t| TlsAcceptor::from(Arc::new(server_config(t))));
        let state = Arc::new(State {
            cfg,
            sessions: Mutex::new(HashMap::new()),
            retained: Mutex::new(retained),
            connections: AtomicUsize::new(0),
            next_conn: AtomicUsize::new(1),
        });
        let st = state.clone();
        let task = tokio::spawn(async move {
            loop {
                let Ok((tcp, _)) = listener.accept().await else { return };
                st.connections.fetch_add(1, Ordering::SeqCst);
                let st = st.clone();
                let acceptor = acceptor.clone();
                tokio::spawn(async move {
                    match acceptor {
                        None => serve(st, Box::new(tcp)).await,
                        Some(acc) => serve_tls(st, tcp, acc).await,
                    }
                });
            }
        });
        FakeBroker { addr, state, task }
    }

    pub fn port(&self) -> u16 {
        self.addr.port()
    }

    /// Number of TCP connections accepted so far.
    pub fn connections(&self) -> usize {
        self.state.connections.load(Ordering::SeqCst)
    }

    /// Snapshot of the retained store.
    pub fn retained(&self) -> HashMap<String, Vec<u8>> {
        self.state.retained.lock().unwrap().clone()
    }

    /// Client ids with a live session.
    pub fn sessions(&self) -> Vec<String> {
        self.state.sessions.lock().unwrap().keys().cloned().collect()
    }
}

fn server_config(t: &FakeTls) -> ServerConfig {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let builder = ServerConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
        .expect("versions");
    let builder = match &t.client_ca {
        Some(cas) => {
            let mut roots = RootCertStore::empty();
            for c in cas {
                roots.add(c.clone()).expect("client ca");
            }
            let v = WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider).build().expect("verifier");
            builder.with_client_cert_verifier(v)
        }
        None => builder.with_no_client_auth(),
    };
    let mut cfg = builder.with_single_cert(t.chain.clone(), t.key.as_ref().clone_key()).expect("server cert");
    cfg.alpn_protocols = t.alpn.clone();
    cfg
}

async fn serve_tls(st: Arc<State>, mut tcp: TcpStream, acc: TlsAcceptor) {
    // Peek at the ClientHello: hand-built legacy probes get canned answers, everything else goes
    // to rustls.
    let mut peek = [0u8; 2048];
    let n = match tcp.peek(&mut peek).await {
        Ok(n) => n,
        Err(_) => return,
    };
    if let Some((version, suites)) = parse_client_hello(&peek[..n]) {
        let tls = st.cfg.tls.as_ref().expect("tls");
        let legacy = version < tlsprobe::TLS12 || suites.iter().all(|s| tlsprobe::suite_info(*s).is_some());
        if legacy {
            let chosen = suites.iter().find(|s| tls.legacy_suites.contains(s));
            let reply = match chosen {
                Some(s) if version == tlsprobe::TLS12 || tls.legacy_versions.contains(&version) => {
                    server_hello(version, *s)
                }
                _ => vec![0x15, 0x03, 0x03, 0, 2, 2, if version < tlsprobe::TLS12 { 70 } else { 40 }],
            };
            let _ = tcp.write_all(&reply).await;
            let _ = tcp.shutdown().await;
            return;
        }
    }
    if let Ok(s) = acc.accept(tcp).await {
        serve(st, Box::new(s)).await;
    }
}

fn parse_client_hello(b: &[u8]) -> Option<(u16, Vec<u16>)> {
    if b.len() < 5 + 4 + 2 + 32 + 1 || b[0] != 0x16 || b[5] != 1 {
        return None;
    }
    let hs = &b[9..];
    let version = u16::from_be_bytes([hs[0], hs[1]]);
    let sid = usize::from(hs[34]);
    let cs_at = 35 + sid;
    let cs_len = usize::from(u16::from_be_bytes([*hs.get(cs_at)?, *hs.get(cs_at + 1)?]));
    let list = hs.get(cs_at + 2..cs_at + 2 + cs_len)?;
    let suites = list
        .chunks(2)
        .map(|c| u16::from_be_bytes([c[0], c[1]]))
        .filter(|s| *s != 0x00FF && (*s & 0x0F0F) != 0x0A0A)
        .collect();
    Some((version, suites))
}

fn server_hello(version: u16, cipher: u16) -> Vec<u8> {
    let mut body = version.to_be_bytes().to_vec();
    body.extend_from_slice(&[7u8; 32]);
    body.push(0);
    body.extend_from_slice(&cipher.to_be_bytes());
    body.push(0);
    let mut hs = vec![2, 0, 0, body.len() as u8];
    hs.extend_from_slice(&body);
    let mut rec = vec![0x16];
    rec.extend_from_slice(&version.to_be_bytes());
    rec.extend_from_slice(&(hs.len() as u16).to_be_bytes());
    rec.extend_from_slice(&hs);
    rec
}

/// Topic filter matching (`+`, `#`), with `$` topics excluded from leading wildcards.
pub fn topic_matches(filter: &str, topic: &str) -> bool {
    if topic.starts_with('$') && (filter.starts_with('#') || filter.starts_with('+')) {
        return false;
    }
    let f: Vec<&str> = filter.split('/').collect();
    let t: Vec<&str> = topic.split('/').collect();
    for (i, part) in f.iter().enumerate() {
        match *part {
            "#" => return true,
            "+" => {
                if i >= t.len() {
                    return false;
                }
            }
            lit => {
                if t.get(i) != Some(&lit) {
                    return false;
                }
            }
        }
    }
    f.len() == t.len()
}

/// Does ACL `pattern` cover every topic the subscription `filter` can match?
pub fn filter_covered(pattern: &str, filter: &str) -> bool {
    let p: Vec<&str> = pattern.split('/').collect();
    let f: Vec<&str> = filter.split('/').collect();
    for (i, part) in p.iter().enumerate() {
        match *part {
            "#" => return !(i == 0 && filter.starts_with('$')),
            "+" => match f.get(i) {
                Some(&"#") | None => return false,
                Some(x) if i == 0 && x.starts_with('$') => return false,
                _ => {}
            },
            lit => {
                if f.get(i) != Some(&lit) {
                    return false;
                }
            }
        }
    }
    p.len() == f.len()
}

impl State {
    fn acl(&self, user: Option<&str>, client_id: &str, topic: &str, write: bool, subscribe: bool) -> bool {
        for r in &self.cfg.acl {
            if let Some(u) = &r.user {
                if Some(u.as_str()) != user {
                    continue;
                }
            }
            let pat = r.pattern.replace("%u", user.unwrap_or("")).replace("%c", client_id);
            let hit = if subscribe { filter_covered(&pat, topic) } else { topic_matches(&pat, topic) };
            if hit {
                return if write { r.write } else { r.read };
            }
        }
        self.cfg.default_allow
    }
}

fn send(tx: &mpsc::UnboundedSender<Out>, p: Packet) {
    let _ = tx.send(Out::Packet(p));
}

async fn serve(st: Arc<State>, stream: Box<dyn Stream>) {
    let (mut rd, mut wr) = tokio::io::split(stream);
    let (tx, mut rx) = mpsc::unbounded_channel::<Out>();
    let proto_cell = Arc::new(Mutex::new(Protocol::V311));
    let pc = proto_cell.clone();
    let writer = tokio::spawn(async move {
        while let Some(o) = rx.recv().await {
            match o {
                Out::Packet(p) => {
                    let proto = *pc.lock().unwrap();
                    if wr.write_all(&codec::encode(&p, proto)).await.is_err() {
                        break;
                    }
                }
                Out::Close => break,
            }
        }
        let _ = wr.shutdown().await;
    });

    let conn_id = st.next_conn.fetch_add(1, Ordering::SeqCst);
    let mut buf = Vec::new();
    let mut proto = Protocol::V311;
    let mut client: Option<(String, Option<String>)> = None;
    let limit = st.cfg.max_packet_size.map(|m| m as usize).unwrap_or(16 * 1024 * 1024);
    'conn: loop {
        let mut chunk = [0u8; 16 * 1024];
        let n = match rd.read(&mut chunk).await {
            Ok(0) | Err(_) => break,
            Ok(n) => n,
        };
        buf.extend_from_slice(&chunk[..n]);
        loop {
            let decoded = match codec::decode(&buf, proto, limit) {
                Ok(Some(x)) => x,
                Ok(None) => break,
                Err(crate::Error::TooLarge(_)) => {
                    if proto.is_v5() {
                        send(&tx, Packet::Disconnect(Disconnect { reason: 0x95, properties: Properties::new() }));
                    }
                    break 'conn;
                }
                Err(_) => break 'conn,
            };
            let (packet, used) = decoded;
            buf.drain(..used);
            match packet {
                Packet::Connect(c) => {
                    proto = c.protocol;
                    *proto_cell.lock().unwrap() = proto;
                    let code = authenticate(&st, &c);
                    if code != 0 {
                        send(
                            &tx,
                            Packet::ConnAck(ConnAck { session_present: false, code, properties: Properties::new() }),
                        );
                        break 'conn;
                    }
                    let client_id = match (&c.username, st.cfg.client_id_from_username) {
                        // Like EMQX `peer_cert_as_clientid`: silently replace the requested id.
                        (Some(u), true) => u.clone(),
                        _ if c.client_id.is_empty() => format!("auto-{conn_id}"),
                        _ => c.client_id.clone(),
                    };
                    // Takeover rules.
                    {
                        let mut sessions = st.sessions.lock().unwrap();
                        if let Some(old) = sessions.get(&client_id) {
                            if old.user != c.username && !st.cfg.cross_user_takeover {
                                drop(sessions);
                                let code = if proto.is_v5() { 0x85 } else { 2 };
                                send(
                                    &tx,
                                    Packet::ConnAck(ConnAck {
                                        session_present: false,
                                        code,
                                        properties: Properties::new(),
                                    }),
                                );
                                break 'conn;
                            }
                            if old.proto.is_v5() {
                                let _ = old.tx.send(Out::Packet(Packet::Disconnect(Disconnect {
                                    reason: 0x8E,
                                    properties: Properties::new(),
                                })));
                            }
                            let _ = old.tx.send(Out::Close);
                        }
                        sessions.insert(
                            client_id.clone(),
                            Session { user: c.username.clone(), proto, tx: tx.clone(), subs: Vec::new(), conn_id },
                        );
                    }
                    let mut props = Properties::new();
                    if proto.is_v5() {
                        if let Some(m) = st.cfg.max_packet_size {
                            props = props.with(prop::MAXIMUM_PACKET_SIZE, PropValue::U32(m));
                        }
                        if st.cfg.max_qos < 2 {
                            props = props.with(prop::MAXIMUM_QOS, PropValue::Byte(st.cfg.max_qos));
                        }
                        if c.client_id.is_empty() {
                            props = props.with(prop::ASSIGNED_CLIENT_ID, PropValue::Str(client_id.clone()));
                        }
                    }
                    send(&tx, Packet::ConnAck(ConnAck { session_present: false, code: 0, properties: props }));
                    client = Some((client_id, c.username));
                }
                _ if client.is_none() => break 'conn,
                Packet::Subscribe(s) => {
                    let (cid, user) = client.clone().unwrap();
                    let mut codes = Vec::new();
                    let mut granted = Vec::new();
                    for (filter, opts) in &s.filters {
                        let (effective, shared) = match filter.strip_prefix("$share/") {
                            Some(rest) => (rest.split_once('/').map(|x| x.1).unwrap_or("").to_string(), true),
                            None => (filter.clone(), false),
                        };
                        let shared_ok = !shared
                            || match &st.cfg.shared_sub_users {
                                None => true,
                                Some(list) => user.as_ref().is_some_and(|u| list.contains(u)),
                            };
                        if !shared_ok {
                            codes.push(if proto.is_v5() { 0x9E } else { 0x80 });
                            continue;
                        }
                        if !st.acl(user.as_deref(), &cid, &effective, false, true) {
                            codes.push(if proto.is_v5() { 0x87 } else { 0x80 });
                            continue;
                        }
                        let q = (opts & 3).min(st.cfg.max_qos);
                        codes.push(q);
                        granted.push(effective);
                    }
                    send(&tx, Packet::SubAck(SubAck { packet_id: s.packet_id, properties: Properties::new(), codes }));
                    if let Some(sess) = st.sessions.lock().unwrap().get_mut(&cid) {
                        sess.subs.extend(granted.iter().cloned());
                    }
                    let retained: Vec<(String, Vec<u8>)> = st
                        .retained
                        .lock()
                        .unwrap()
                        .iter()
                        .filter(|(t, _)| granted.iter().any(|f| topic_matches(f, t)))
                        .map(|(t, p)| (t.clone(), p.clone()))
                        .collect();
                    for (t, p) in retained {
                        send(
                            &tx,
                            Packet::Publish(Publish {
                                dup: false,
                                qos: 0,
                                retain: true,
                                topic: t,
                                packet_id: None,
                                properties: Properties::new(),
                                payload: p,
                            }),
                        );
                    }
                }
                Packet::Unsubscribe(u) => {
                    let (cid, _) = client.clone().unwrap();
                    if let Some(sess) = st.sessions.lock().unwrap().get_mut(&cid) {
                        sess.subs.retain(|s| !u.filters.contains(s));
                    }
                    let codes = if proto.is_v5() { vec![0; u.filters.len()] } else { Vec::new() };
                    send(
                        &tx,
                        Packet::UnsubAck(SubAck { packet_id: u.packet_id, properties: Properties::new(), codes }),
                    );
                }
                Packet::Publish(p) => {
                    let (cid, user) = client.clone().unwrap();
                    let allowed = st.acl(user.as_deref(), &cid, &p.topic, true, false) && p.qos <= st.cfg.max_qos;
                    let reason = if !allowed {
                        if p.qos > st.cfg.max_qos {
                            0x9B
                        } else {
                            0x87
                        }
                    } else {
                        0
                    };
                    if allowed {
                        if p.retain {
                            let mut r = st.retained.lock().unwrap();
                            if p.payload.is_empty() {
                                r.remove(&p.topic);
                            } else {
                                r.insert(p.topic.clone(), p.payload.clone());
                            }
                        }
                        let targets: Vec<mpsc::UnboundedSender<Out>> = st
                            .sessions
                            .lock()
                            .unwrap()
                            .values()
                            .filter(|s| s.subs.iter().any(|f| topic_matches(f, &p.topic)))
                            .map(|s| s.tx.clone())
                            .collect();
                        for t in targets {
                            let _ = t.send(Out::Packet(Packet::Publish(Publish {
                                dup: false,
                                qos: 0,
                                retain: false,
                                topic: p.topic.clone(),
                                packet_id: None,
                                properties: Properties::new(),
                                payload: p.payload.clone(),
                            })));
                        }
                    }
                    match (p.qos, p.packet_id) {
                        (1, Some(id)) => send(&tx, Packet::PubAck(Ack::new(id, reason))),
                        (2, Some(id)) => send(&tx, Packet::PubRec(Ack::new(id, reason))),
                        _ => {}
                    }
                }
                Packet::PubRel(a) => send(&tx, Packet::PubComp(Ack::new(a.packet_id, 0))),
                Packet::PingReq => send(&tx, Packet::PingResp),
                Packet::Disconnect(_) => break 'conn,
                _ => {}
            }
        }
    }
    if let Some((cid, _)) = client {
        let mut sessions = st.sessions.lock().unwrap();
        if sessions.get(&cid).is_some_and(|s| s.conn_id == conn_id) {
            sessions.remove(&cid);
        }
    }
    let _ = tx.send(Out::Close);
    let _ = writer.await;
}

fn authenticate(st: &State, c: &codec::Connect) -> u8 {
    let v5 = c.protocol.is_v5();
    let bad_creds = if v5 { 0x86 } else { 4 };
    let not_auth = if v5 { 0x87 } else { 5 };
    let bad_id = if v5 { 0x85 } else { 2 };
    match &c.username {
        None => {
            if !st.cfg.allow_anonymous {
                return not_auth;
            }
        }
        Some(u) => {
            let pw = c.password.as_deref().unwrap_or(b"");
            let ok = st.cfg.users.iter().any(|(name, p)| name == u && p.as_bytes() == pw);
            if !ok {
                return bad_creds;
            }
            if st.cfg.bind_client_id && &c.client_id != u {
                return bad_id;
            }
        }
    }
    0
}

/// Certificates for TLS tests.
pub struct TestPki {
    pub ca_der: CertificateDer<'static>,
    ca_issuer: rcgen::Issuer<'static, rcgen::KeyPair>,
}

/// A leaf certificate and its key.
pub struct Leaf {
    pub chain: Vec<CertificateDer<'static>>,
    pub key: Arc<PrivateKeyDer<'static>>,
}

impl Default for TestPki {
    fn default() -> Self {
        Self::new()
    }
}

impl TestPki {
    pub fn new() -> Self {
        let mut params = rcgen::CertificateParams::new(Vec::<String>::new()).expect("params");
        params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        params.distinguished_name.push(rcgen::DnType::CommonName, "brokr test CA");
        params.key_usages = vec![rcgen::KeyUsagePurpose::KeyCertSign, rcgen::KeyUsagePurpose::CrlSign];
        let key = rcgen::KeyPair::generate().expect("key");
        let cert = params.self_signed(&key).expect("ca");
        TestPki { ca_der: cert.der().clone(), ca_issuer: rcgen::Issuer::new(params, key) }
    }

    /// Leaf for `names` valid from `not_before_days` to `not_after_days` relative to now.
    pub fn leaf(&self, names: &[&str], not_before_days: i64, not_after_days: i64, client: bool) -> Leaf {
        let mut params =
            rcgen::CertificateParams::new(names.iter().map(|s| s.to_string()).collect::<Vec<_>>()).expect("params");
        params.distinguished_name.push(rcgen::DnType::CommonName, names.first().copied().unwrap_or("client"));
        let now = time::OffsetDateTime::now_utc();
        params.not_before = now + time::Duration::days(not_before_days);
        params.not_after = now + time::Duration::days(not_after_days);
        params.extended_key_usages = vec![if client {
            rcgen::ExtendedKeyUsagePurpose::ClientAuth
        } else {
            rcgen::ExtendedKeyUsagePurpose::ServerAuth
        }];
        let key = rcgen::KeyPair::generate().expect("key");
        let cert = params.signed_by(&key, &self.ca_issuer).expect("sign");
        Leaf {
            chain: vec![cert.der().clone(), self.ca_der.clone()],
            key: Arc::new(PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der()))),
        }
    }

    /// Self-signed server certificate for `names`.
    pub fn self_signed(names: &[&str]) -> Leaf {
        Self::self_signed_with(names, false)
    }

    /// Self-signed certificate marked as a CA, as `openssl req -x509` produces by default.
    pub fn self_signed_ca(names: &[&str]) -> Leaf {
        Self::self_signed_with(names, true)
    }

    fn self_signed_with(names: &[&str], ca: bool) -> Leaf {
        let mut params =
            rcgen::CertificateParams::new(names.iter().map(|s| s.to_string()).collect::<Vec<_>>()).expect("params");
        if ca {
            params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        }
        params.distinguished_name.push(rcgen::DnType::CommonName, names.first().copied().unwrap_or("x"));
        let key = rcgen::KeyPair::generate().expect("key");
        let cert = params.self_signed(&key).expect("self-signed");
        Leaf {
            chain: vec![cert.der().clone()],
            key: Arc::new(PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der()))),
        }
    }
}

impl FakeTls {
    pub fn new(leaf: Leaf) -> Self {
        FakeTls {
            chain: leaf.chain,
            key: leaf.key,
            client_ca: None,
            alpn: Vec::new(),
            legacy_versions: Vec::new(),
            legacy_suites: Vec::new(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matching() {
        assert!(topic_matches("#", "a/b"));
        assert!(!topic_matches("#", "$SYS/x"));
        assert!(topic_matches("$SYS/#", "$SYS/broker/version"));
        assert!(topic_matches("a/+/c", "a/b/c"));
        assert!(!topic_matches("a/+", "a/b/c"));
        assert!(filter_covered("devices/u1/#", "devices/u1/x/#"));
        assert!(!filter_covered("devices/u1/#", "#"));
        assert!(!filter_covered("devices/+/state", "devices/#"));
        assert!(filter_covered("#", "a/#"));
        assert!(!filter_covered("#", "$SYS/#"));
    }
}
