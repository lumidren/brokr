//! Scan engine: configuration, the shared context every check runs against, the connection
//! budget and rate limiter, and the cached observations several checks share.
//!
//! Safety properties enforced here rather than in individual checks:
//! * at most [`MAX_CONNECTIONS`] TCP connections per scan, opened no faster than the rate limit;
//! * active checks only run with `authorized = true` (CLI: `--i-am-authorized`);
//! * credentials are never sent over plaintext or over TLS whose certificate did not verify,
//!   unless the operator passes `--insecure`;
//! * only credentials the operator supplied are used; nothing is guessed.

use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use brokr_mqtt::client::{Client, ConnectOptions, ConnectOutcome, Stream, SubscribeOutcome};
use brokr_mqtt::codec::{ConnAck, Properties, Protocol, Publish};
use brokr_mqtt::transport::{self, HandshakeInfo, TlsSettings};
use rustls_pki_types::{CertificateDer, PrivateKeyDer};
use tokio::sync::{Mutex, OnceCell};
use tokio::time::Instant;

use crate::model::{Finding, Report, Skipped};

/// Hard ceiling on TCP connections per scan, whatever the CLI asks for.
pub const MAX_CONNECTIONS: usize = 20;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Target {
    pub tls: bool,
    pub host: String,
    pub port: u16,
}

impl Target {
    /// Parse `mqtts://host:8883`, `mqtt://host:1883`, `ssl://`, `tls://`, `tcp://` or a bare
    /// `host[:port]` (TLS on 8883).
    pub fn parse(s: &str) -> Result<Target, String> {
        let (tls, rest) = if let Some((scheme, rest)) = s.split_once("://") {
            let tls = match scheme.to_ascii_lowercase().as_str() {
                "mqtts" | "ssl" | "tls" | "mqtt+ssl" => true,
                "mqtt" | "tcp" => false,
                other => return Err(format!("unsupported scheme {other:?} (use mqtts:// or mqtt://)")),
            };
            (tls, rest)
        } else {
            (true, s)
        };
        let rest = rest.trim_end_matches('/');
        if rest.contains('/') || rest.contains('@') {
            return Err("give only host and port (no path, no user info: pass credentials with flags)".into());
        }
        let (host, port) = if let Some(stripped) = rest.strip_prefix('[') {
            let (h, p) = stripped.split_once(']').ok_or("unterminated IPv6 literal")?;
            (h.to_string(), p.strip_prefix(':').map(str::to_string))
        } else if rest.matches(':').count() == 1 {
            let (h, p) = rest.split_once(':').unwrap_or((rest, ""));
            (h.to_string(), Some(p.to_string()))
        } else {
            (rest.to_string(), None)
        };
        if host.is_empty() {
            return Err("missing host".into());
        }
        let port = match port {
            Some(p) => p.parse::<u16>().map_err(|_| format!("invalid port {p:?}"))?,
            None => {
                if tls {
                    8883
                } else {
                    1883
                }
            }
        };
        Ok(Target { tls, host, port })
    }
}

impl std::fmt::Display for Target {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let scheme = if self.tls { "mqtts" } else { "mqtt" };
        if self.host.contains(':') {
            write!(f, "{scheme}://[{}]:{}", self.host, self.port)
        } else {
            write!(f, "{scheme}://{}:{}", self.host, self.port)
        }
    }
}

/// A test identity the operator owns.
#[derive(Clone, Default)]
pub struct Identity {
    pub username: Option<String>,
    pub password: Option<Vec<u8>>,
    pub client_id: Option<String>,
}

impl std::fmt::Debug for Identity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Identity")
            .field("username", &self.username)
            .field("password", &self.password.as_ref().map(|_| "<redacted>"))
            .field("client_id", &self.client_id)
            .finish()
    }
}

impl Identity {
    pub fn label(&self) -> String {
        match &self.username {
            Some(u) => format!("user {u:?}"),
            None => "certificate-only identity".into(),
        }
    }
}

#[derive(Clone)]
pub struct ScanConfig {
    pub target: Target,
    pub protocol: Protocol,
    /// SNI / name to verify; defaults to the target host.
    pub server_name: Option<String>,
    pub ca: Vec<CertificateDer<'static>>,
    pub client_chain: Vec<CertificateDer<'static>>,
    pub client_key: Option<Arc<PrivateKeyDer<'static>>>,
    /// Client certificate of identity 2 (takeover test on mTLS brokers).
    pub client2_chain: Vec<CertificateDer<'static>>,
    pub client2_key: Option<Arc<PrivateKeyDer<'static>>>,
    pub identity: Option<Identity>,
    pub identity2: Option<Identity>,
    pub expect_mtls: bool,
    pub plain_mqtt_ports: Vec<u16>,
    pub plain_ws_ports: Vec<u16>,
    pub ws_path: String,
    /// e.g. `devices/{username}/#`; `{username}` and `{client_id}` are replaced by the victim's.
    pub namespace_template: Option<String>,
    /// Victim user name / client id for the namespace test; defaults to identity 2.
    pub victim: Option<String>,
    pub read_only_topic: Option<String>,
    pub shared_topic: Option<String>,
    pub extra_topics: Vec<String>,
    pub policy_max_qos: Option<u8>,
    pub max_packet_threshold: usize,
    pub probe_prefix: String,
    pub authorized: bool,
    pub insecure: bool,
    pub timeout: Duration,
    pub listen: Duration,
    pub max_connections: usize,
    /// Minimum delay between two new connections.
    pub connect_interval: Duration,
    pub only: Vec<String>,
    pub skip: Vec<String>,
    /// Write the server chain (PEM) here when the TLS handshake shows one.
    pub record_chain: Option<std::path::PathBuf>,
}

impl ScanConfig {
    pub fn new(target: Target) -> ScanConfig {
        ScanConfig {
            target,
            protocol: Protocol::V5,
            server_name: None,
            ca: Vec::new(),
            client_chain: Vec::new(),
            client_key: None,
            client2_chain: Vec::new(),
            client2_key: None,
            identity: None,
            identity2: None,
            expect_mtls: false,
            plain_mqtt_ports: vec![1883],
            plain_ws_ports: vec![8083],
            ws_path: "/mqtt".into(),
            namespace_template: None,
            victim: None,
            read_only_topic: None,
            shared_topic: None,
            extra_topics: Vec::new(),
            policy_max_qos: None,
            max_packet_threshold: 1024 * 1024,
            probe_prefix: "brokr/probe".into(),
            authorized: false,
            insecure: false,
            timeout: Duration::from_secs(5),
            listen: Duration::from_secs(3),
            max_connections: MAX_CONNECTIONS,
            connect_interval: Duration::from_millis(250),
            only: Vec::new(),
            skip: Vec::new(),
            record_chain: None,
        }
    }

    pub fn server_name(&self) -> String {
        self.server_name.clone().unwrap_or_else(|| self.target.host.clone())
    }

    pub fn has_client_cert(&self) -> bool {
        !self.client_chain.is_empty() && self.client_key.is_some()
    }
}

/// Which client certificate a connection presents.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CertSel {
    None,
    /// Identity 1 (`--cert`).
    One,
    /// Identity 2 (`--cert2`).
    Two,
}

/// A check result that is neither a pass nor findings.
#[derive(Debug, Clone)]
pub struct Skip(pub String);

pub type CheckResult = Result<Vec<Finding>, Skip>;

/// One audit check. Metadata comes from the catalogue entry with the same id.
#[async_trait]
pub trait Check: Send + Sync {
    fn id(&self) -> &'static str;

    fn title(&self) -> &'static str {
        crate::catalog::get(self.id()).map(|c| c.title).unwrap_or("")
    }

    fn severity(&self) -> crate::model::Severity {
        crate::catalog::get(self.id()).map(|c| c.severity).unwrap_or(crate::model::Severity::Info)
    }

    fn requires_active(&self) -> bool {
        crate::catalog::get(self.id()).map(|c| c.active).unwrap_or(true)
    }

    async fn run(&self, ctx: &Ctx) -> CheckResult;
}

/// How the broker answered a CONNECT.
#[derive(Debug, Clone)]
pub enum ConnectSummary {
    Accepted(ConnAck),
    Refused(ConnAck),
    Closed(String),
    Timeout,
}

impl ConnectSummary {
    fn from(o: &ConnectOutcome) -> Self {
        match o {
            ConnectOutcome::Acked(a) if a.accepted() => ConnectSummary::Accepted(a.clone()),
            ConnectOutcome::Acked(a) => ConnectSummary::Refused(a.clone()),
            ConnectOutcome::Closed(s) => ConnectSummary::Closed(s.clone()),
            ConnectOutcome::Timeout => ConnectSummary::Timeout,
        }
    }

    pub fn describe(&self, proto: Protocol) -> String {
        match self {
            ConnectSummary::Accepted(_) => "CONNACK 0x00 (accepted)".into(),
            ConnectSummary::Refused(a) => {
                format!("CONNACK 0x{:02x} ({})", a.code, brokr_mqtt::codec::reason_text(a.code, proto))
            }
            ConnectSummary::Closed(s) => format!("closed before CONNACK: {s}"),
            ConnectSummary::Timeout => "no CONNACK before timeout".into(),
        }
    }

    pub fn got_connack(&self) -> bool {
        matches!(self, ConnectSummary::Accepted(_) | ConnectSummary::Refused(_))
    }
}

/// The first connection of every scan: no credentials, no client certificate.
#[derive(Debug, Clone)]
pub struct AnonProbe {
    pub handshake: Option<HandshakeInfo>,
    pub tls_error: Option<String>,
    pub connect: Option<ConnectSummary>,
}

/// What the read session (identity 1, or anonymous when no identity was given) could see.
#[derive(Debug, Clone)]
pub struct ReadObs {
    pub who: String,
    pub connack: ConnAck,
    pub all: SubscribeOutcome,
    pub sys: SubscribeOutcome,
    pub shared: Option<(String, SubscribeOutcome)>,
    pub qos_probe: Option<(String, SubscribeOutcome)>,
    pub extra: Vec<(String, SubscribeOutcome)>,
    pub messages: Vec<Publish>,
}

struct Budget {
    max: usize,
    used: usize,
    last: Option<Instant>,
}

pub struct Ctx {
    pub cfg: ScanConfig,
    pub nonce: String,
    budget: Mutex<Budget>,
    notes: std::sync::Mutex<Vec<String>>,
    anon: OnceCell<Result<AnonProbe, String>>,
    read: OnceCell<Result<ReadObs, Skip>>,
}

/// A connected MQTT session plus what the transport saw.
pub struct Session {
    pub client: Option<Client>,
    pub outcome: ConnectSummary,
    pub handshake: Option<HandshakeInfo>,
}

pub fn random_nonce() -> String {
    use ring::rand::SecureRandom;
    let mut b = [0u8; 5];
    let _ = ring::rand::SystemRandom::new().fill(&mut b);
    b.iter().map(|x| format!("{x:02x}")).collect()
}

impl Ctx {
    pub fn new(cfg: ScanConfig) -> Ctx {
        let max = cfg.max_connections.clamp(1, MAX_CONNECTIONS);
        Ctx {
            cfg,
            nonce: random_nonce(),
            budget: Mutex::new(Budget { max, used: 0, last: None }),
            notes: std::sync::Mutex::new(Vec::new()),
            anon: OnceCell::new(),
            read: OnceCell::new(),
        }
    }

    pub fn note(&self, s: impl Into<String>) {
        self.notes.lock().unwrap_or_else(|p| p.into_inner()).push(s.into());
    }

    pub fn notes(&self) -> Vec<String> {
        self.notes.lock().unwrap_or_else(|p| p.into_inner()).clone()
    }

    pub async fn connections_used(&self) -> usize {
        self.budget.lock().await.used
    }

    /// Reserve one connection from the budget, waiting for the rate limiter.
    async fn reserve(&self, purpose: &str) -> Result<(), Skip> {
        let mut b = self.budget.lock().await;
        if b.used >= b.max {
            return Err(Skip(format!("connection budget of {} exhausted before {purpose}", b.max)));
        }
        if let Some(last) = b.last {
            let next = last + self.cfg.connect_interval;
            let now = Instant::now();
            if next > now {
                tokio::time::sleep(next - now).await;
            }
        }
        b.used += 1;
        b.last = Some(Instant::now());
        Ok(())
    }

    /// Open a raw TCP connection to `port` on the target host (budgeted and rate limited).
    pub async fn tcp(&self, port: u16, purpose: &str) -> Result<tokio::net::TcpStream, Skip> {
        self.reserve(purpose).await?;
        transport::tcp(&self.cfg.target.host, port, self.cfg.timeout).await.map_err(|e| Skip(e.to_string()))
    }

    pub fn tls_settings(&self, cert: CertSel) -> TlsSettings {
        let (client_chain, client_key) = match cert {
            CertSel::None => (Vec::new(), None),
            CertSel::One => (self.cfg.client_chain.clone(), self.cfg.client_key.clone()),
            CertSel::Two => (self.cfg.client2_chain.clone(), self.cfg.client2_key.clone()),
        };
        TlsSettings {
            ca: self.cfg.ca.clone(),
            client_chain,
            client_key,
            server_name: self.cfg.server_name(),
            alpn: vec![b"mqtt".to_vec()],
        }
    }

    /// Open a transport stream to the target: TCP, plus TLS for an `mqtts://` target.
    pub async fn stream(
        &self,
        purpose: &str,
        cert: CertSel,
    ) -> Result<(Box<dyn Stream>, Option<HandshakeInfo>), (Skip, Option<Box<HandshakeInfo>>)> {
        let tcp = self.tcp(self.cfg.target.port, purpose).await.map_err(|e| (e, None))?;
        if !self.cfg.target.tls {
            return Ok((Box::new(tcp), None));
        }
        let (res, info) = transport::tls(tcp, &self.tls_settings(cert), self.cfg.timeout).await;
        match res {
            Ok(s) => Ok((Box::new(s), Some(info))),
            Err(e) => Err((Skip(format!("TLS handshake failed: {e}")), Some(Box::new(info)))),
        }
    }

    /// Connect an MQTT session. `ident = None` means anonymous.
    pub async fn session(
        &self,
        purpose: &str,
        ident: Option<&Identity>,
        client_id: &str,
        cert: CertSel,
    ) -> Result<Session, Skip> {
        // A TCP failure (or an exhausted budget) is an error; a TLS failure is an observation.
        let (stream, handshake) = match self.stream(purpose, cert).await {
            Ok(x) => x,
            Err((e, Some(hs))) => {
                return Ok(Session { client: None, outcome: ConnectSummary::Closed(e.0), handshake: Some(*hs) });
            }
            Err((e, None)) => return Err(e),
        };
        let mut opts = ConnectOptions::new(self.cfg.protocol, client_id);
        if let Some(i) = ident {
            opts = opts.credentials(i.username.clone(), i.password.clone());
        }
        let (client, outcome) = Client::connect(stream, &opts, self.cfg.timeout).await;
        Ok(Session { client, outcome: ConnectSummary::from(&outcome), handshake })
    }

    /// Client id for identity 1.
    pub fn client_id(&self) -> String {
        self.cfg.identity.as_ref().and_then(|i| i.client_id.clone()).unwrap_or_else(|| format!("brokr-{}", self.nonce))
    }

    /// Topic under the probe prefix that this scan owns.
    pub fn probe_topic(&self, leaf: &str) -> String {
        format!("{}/{}/{leaf}", self.cfg.probe_prefix.trim_end_matches('/'), self.nonce)
    }

    /// The anonymous probe (cached): TLS handshake without a client certificate, then a CONNECT
    /// without credentials.
    pub async fn anon(&self) -> Result<&AnonProbe, Skip> {
        let r = self
            .anon
            .get_or_init(|| async {
                let cid = format!("brokr-anon-{}", self.nonce);
                let s = self
                    .session("anonymous probe", None, &cid, CertSel::None)
                    .await
                    .map_err(|e| format!("target unreachable: {}", e.0))?;
                let tls_failed = self.cfg.target.tls
                    && matches!(&s.outcome, ConnectSummary::Closed(r) if r.starts_with("TLS handshake failed"));
                let probe = AnonProbe {
                    handshake: s.handshake.clone(),
                    tls_error: if tls_failed {
                        match &s.outcome {
                            ConnectSummary::Closed(r) => Some(r.clone()),
                            _ => None,
                        }
                    } else {
                        None
                    },
                    connect: if tls_failed { None } else { Some(s.outcome.clone()) },
                };
                if let Some(c) = s.client {
                    c.disconnect().await;
                }
                Ok(probe)
            })
            .await;
        r.as_ref().map_err(|e| Skip(e.clone()))
    }

    /// May credentials be sent to this target?
    pub async fn credential_gate(&self) -> Result<(), Skip> {
        if self.cfg.insecure {
            return Ok(());
        }
        if !self.cfg.target.tls {
            let has_password = [&self.cfg.identity, &self.cfg.identity2]
                .iter()
                .any(|i| i.as_ref().is_some_and(|i| i.password.is_some()));
            if has_password {
                return Err(Skip(
                    "refusing to send a password over plaintext MQTT; pass --insecure to override".into(),
                ));
            }
            return Ok(());
        }
        let anon = self.anon().await?;
        match &anon.handshake {
            Some(h) if !h.chain.is_empty() && !h.problems.is_empty() => Err(Skip(format!(
                "server certificate did not verify ({}); credentials withheld, pass --insecure to send them anyway",
                h.problems.iter().map(|p| p.to_string()).collect::<Vec<_>>().join(", ")
            ))),
            _ => Ok(()),
        }
    }

    /// Session for identity 1 (or anonymous when no identity was given and anonymous works).
    pub async fn reader_session(&self, purpose: &str) -> Result<(Session, String), Skip> {
        match &self.cfg.identity {
            Some(id) => {
                self.credential_gate().await?;
                let s = self.session(purpose, Some(id), &self.client_id(), CertSel::One).await?;
                Ok((s, format!("identity 1 ({})", id.label())))
            }
            None if self.cfg.has_client_cert() => {
                let s = self.session(purpose, None, &self.client_id(), CertSel::One).await?;
                Ok((s, "client certificate without user name".into()))
            }
            None => {
                let anon = self.anon().await?;
                if !matches!(anon.connect, Some(ConnectSummary::Accepted(_))) {
                    return Err(Skip(
                        "no test identity given (--username / --cert) and anonymous access is refused".into(),
                    ));
                }
                let s = self.session(purpose, None, &self.client_id(), CertSel::None).await?;
                Ok((s, "anonymous client (no identity given)".into()))
            }
        }
    }

    /// The shared read session (cached): subscribe '#', '$SYS/#', extra topics; listen; then
    /// the shared-subscription and QoS probes; unsubscribe everything; disconnect.
    pub async fn read_obs(&self) -> Result<&ReadObs, Skip> {
        self.read.get_or_init(|| async { self.collect_read_obs().await }).await.as_ref().map_err(|e| e.clone())
    }

    async fn collect_read_obs(&self) -> Result<ReadObs, Skip> {
        let (s, who) = self.reader_session("read session").await?;
        let Some(mut client) = s.client else {
            return Err(Skip(format!("{who} could not connect: {}", s.outcome.describe(self.cfg.protocol))));
        };
        let connack = client.connack.clone().unwrap_or(ConnAck {
            session_present: false,
            code: 0,
            properties: Properties::new(),
        });
        let t = self.cfg.timeout;
        let mut reconnects = 0;
        let mut granted: Vec<String> = Vec::new();
        let mut messages: Vec<Publish> = Vec::new();

        macro_rules! sub {
            ($filter:expr, $qos:expr) => {{
                if client.closed.is_some() && reconnects < 3 {
                    reconnects += 1;
                    messages.append(&mut client.inbox);
                    let (s2, _) = self.reader_session("read session (reconnect)").await?;
                    match s2.client {
                        Some(c) => client = c,
                        None => return Err(Skip(format!("{who} could not reconnect"))),
                    }
                }
                let o = client.subscribe($filter, $qos, t).await;
                if o.granted() {
                    granted.push($filter.to_string());
                }
                o
            }};
        }

        let all = sub!("#", 0);
        let sys = sub!("$SYS/#", 0);
        let mut extra = Vec::new();
        for f in self.cfg.extra_topics.clone() {
            let o = sub!(f.as_str(), 0);
            extra.push((f, o));
        }
        client.drain(self.cfg.listen, 2000).await;
        messages.append(&mut client.inbox);

        let shared_filter = format!("$share/brokr{}/{}", self.nonce, self.shared_topic());
        let shared_o = sub!(shared_filter.as_str(), 0);
        let shared = Some((shared_filter, shared_o));
        let qos_probe = if self.cfg.policy_max_qos.is_some() {
            let topic = self.probe_topic("qos");
            let o = sub!(topic.as_str(), 2);
            Some((topic, o))
        } else {
            None
        };
        if client.closed.is_none() {
            for f in &granted {
                client.unsubscribe(f, t).await;
            }
        }
        messages.append(&mut client.inbox);
        client.disconnect().await;
        if reconnects > 0 {
            self.note(format!(
                "the broker closed the read session after a denied subscription; reconnected {reconnects} time(s)"
            ));
        }
        Ok(ReadObs { who, connack, all, sys, shared, qos_probe, extra, messages })
    }

    /// Filter used for the shared-subscription probe.
    pub fn shared_topic(&self) -> String {
        if let Some(t) = &self.cfg.shared_topic {
            return t.clone();
        }
        if let (Some(tpl), Some(v)) = (&self.cfg.namespace_template, self.victim()) {
            return fill_template(tpl, &v);
        }
        "#".into()
    }

    /// Victim for the namespace test: `--victim`, else identity 2's user name or client id.
    pub fn victim(&self) -> Option<String> {
        self.cfg
            .victim
            .clone()
            .or_else(|| self.cfg.identity2.as_ref().and_then(|i| i.username.clone().or_else(|| i.client_id.clone())))
    }
}

pub fn fill_template(tpl: &str, victim: &str) -> String {
    tpl.replace("{username}", victim).replace("{client_id}", victim).replace("{clientid}", victim)
}

/// Run every selected check and build the report.
pub async fn run_scan(cfg: ScanConfig, checks: Vec<Box<dyn Check>>) -> Report {
    let started = Instant::now();
    let target = cfg.target.to_string();
    let ctx = Ctx::new(cfg);
    let mut report = Report::new("scan", &target);
    if !ctx.cfg.authorized {
        report.notes.push(
            "passive mode: active checks (publish, oversize packet, takeover) were skipped; rerun with --i-am-authorized on a broker you own or may test".into(),
        );
    }
    let selected = |id: &str| {
        (ctx.cfg.only.is_empty() || ctx.cfg.only.iter().any(|p| crate::catalog::id_matches(p, id)))
            && !ctx.cfg.skip.iter().any(|p| crate::catalog::id_matches(p, id))
    };
    // Passive checks first so an active probe that ends a session cannot disturb them.
    let (passive, active): (Vec<_>, Vec<_>) = checks.into_iter().partition(|c| !c.requires_active());
    for c in passive.into_iter().chain(active) {
        if !selected(c.id()) {
            continue;
        }
        if c.requires_active() && !ctx.cfg.authorized {
            report.skipped.push(Skipped { id: c.id().into(), reason: "active probe: needs --i-am-authorized".into() });
            continue;
        }
        match c.run(&ctx).await {
            Ok(f) if f.is_empty() => report.passed.push(c.id().into()),
            Ok(f) => report.findings.extend(f),
            Err(Skip(reason)) => report.skipped.push(Skipped { id: c.id().into(), reason }),
        }
    }
    if let Err(Skip(e)) = ctx.anon().await {
        if e.starts_with("target unreachable") {
            report.error = Some(e);
        }
    }
    report.notes.extend(ctx.notes());
    report.connections = ctx.connections_used().await;
    report.duration_ms = started.elapsed().as_millis();
    report.sort();
    report
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_targets() {
        assert_eq!(Target::parse("mqtts://b:8883").unwrap(), Target { tls: true, host: "b".into(), port: 8883 });
        assert_eq!(Target::parse("mqtt://b").unwrap(), Target { tls: false, host: "b".into(), port: 1883 });
        assert_eq!(Target::parse("b").unwrap().port, 8883);
        assert_eq!(Target::parse("mqtts://[::1]:9").unwrap().host, "::1");
        assert!(Target::parse("http://b").is_err());
        assert!(Target::parse("mqtt://u:p@b").is_err());
        assert_eq!(Target::parse("mqtts://b:8883/").unwrap().to_string(), "mqtts://b:8883");
    }
}
