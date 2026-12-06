//! Transport / TLS checks (BRK-TLS-001 … 006).

use async_trait::async_trait;
use brokr_mqtt::client::{Client, ConnectOptions, ConnectOutcome};
use brokr_mqtt::tlsprobe::{self, HelloResult, SuiteClass};
use brokr_mqtt::transport::CertProblem;
use brokr_mqtt::ws::{self, WsResult};

use crate::cert;
use crate::model::{Finding, Severity};
use crate::scan::{Check, CheckResult, ConnectSummary, Ctx, Skip};

fn need_tls(ctx: &Ctx) -> Result<(), Skip> {
    if ctx.cfg.target.tls {
        Ok(())
    } else {
        Err(Skip("target is plaintext (mqtt://); see BRK-TLS-001".into()))
    }
}

fn sni(ctx: &Ctx) -> Option<String> {
    let n = ctx.cfg.server_name();
    if n.parse::<std::net::IpAddr>().is_ok() {
        None
    } else {
        Some(n)
    }
}

/// BRK-TLS-001: plaintext listener next to the TLS one (or the target itself is plaintext).
pub struct PlaintextListener;

#[async_trait]
impl Check for PlaintextListener {
    fn id(&self) -> &'static str {
        "BRK-TLS-001"
    }

    async fn run(&self, ctx: &Ctx) -> CheckResult {
        let t = &ctx.cfg.target;
        if !t.tls {
            let anon = ctx.anon().await?;
            let mut f = Finding::new(self.id()).evidence(format!(
                "the scanned listener {t} is plaintext MQTT: credentials and payloads cross the network unencrypted"
            ));
            if let Some(c) = &anon.connect {
                f = f.evidence(format!("anonymous CONNECT on it: {}", c.describe(ctx.cfg.protocol)));
            }
            return Ok(vec![f]);
        }
        let mut evidence = Vec::new();
        for &port in &ctx.cfg.plain_mqtt_ports {
            if port == t.port {
                continue;
            }
            let Ok(tcp) = ctx.tcp(port, "plaintext MQTT probe").await else { continue };
            let opts = ConnectOptions::new(ctx.cfg.protocol, format!("brokr-plain-{}", ctx.nonce));
            let (client, outcome) = Client::connect(Box::new(tcp), &opts, ctx.cfg.timeout).await;
            if let Some(c) = client {
                c.disconnect().await;
            }
            if let ConnectOutcome::Acked(a) = outcome {
                let s = if a.accepted() { ConnectSummary::Accepted(a) } else { ConnectSummary::Refused(a) };
                evidence.push(format!(
                    "{}:{port} speaks plaintext MQTT (anonymous CONNECT: {})",
                    t.host,
                    s.describe(ctx.cfg.protocol)
                ));
            }
        }
        for &port in &ctx.cfg.plain_ws_ports {
            if port == t.port {
                continue;
            }
            let Ok(tcp) = ctx.tcp(port, "plaintext WebSocket probe").await else { continue };
            if let Ok(WsResult::Upgraded(status)) = ws::probe(tcp, &t.host, &ctx.cfg.ws_path, ctx.cfg.timeout).await {
                evidence.push(format!(
                    "{}:{port}{} upgrades to MQTT over plaintext WebSocket ({status})",
                    t.host, ctx.cfg.ws_path
                ));
            }
        }
        if evidence.is_empty() {
            return Ok(vec![]);
        }
        let mut f = Finding::new(self.id());
        f.evidence = evidence;
        Ok(vec![f])
    }
}

/// BRK-TLS-002: TLS 1.0 / 1.1 accepted.
pub struct LegacyTls;

#[async_trait]
impl Check for LegacyTls {
    fn id(&self) -> &'static str {
        "BRK-TLS-002"
    }

    async fn run(&self, ctx: &Ctx) -> CheckResult {
        need_tls(ctx)?;
        let mut evidence = Vec::new();
        let sni = sni(ctx);
        for v in [tlsprobe::TLS10, tlsprobe::TLS11] {
            let tcp = ctx.tcp(ctx.cfg.target.port, "legacy TLS probe").await?;
            let r = tlsprobe::probe(tcp, v, &tlsprobe::legacy_version_suites(), sni.as_deref(), ctx.cfg.timeout)
                .await
                .map_err(|e| Skip(e.to_string()))?;
            if let HelloResult::Accepted { version, cipher } = r {
                let name = tlsprobe::suite_info(cipher).map(|x| x.0).unwrap_or("unknown suite");
                evidence
                    .push(format!("ServerHello for {} with {name} (0x{cipher:04x})", tlsprobe::version_name(version)));
            }
        }
        if evidence.is_empty() {
            return Ok(vec![]);
        }
        let mut f = Finding::new(self.id());
        f.evidence = evidence;
        Ok(vec![f])
    }
}

/// BRK-TLS-003: weak cipher suites.
pub struct WeakCiphers;

#[async_trait]
impl Check for WeakCiphers {
    fn id(&self) -> &'static str {
        "BRK-TLS-003"
    }

    async fn run(&self, ctx: &Ctx) -> CheckResult {
        need_tls(ctx)?;
        let sni = sni(ctx);
        let broken = [
            SuiteClass::Null,
            SuiteClass::Export,
            SuiteClass::Anonymous,
            SuiteClass::Rc4,
            SuiteClass::Des,
            SuiteClass::TripleDes,
        ];
        let mut out = Vec::new();
        // One ClientHello per class group; the server picks its preferred suite from what is offered.
        for (classes, sev) in [(&broken[..], Severity::High), (&[SuiteClass::StaticRsa][..], Severity::Medium)] {
            let tcp = ctx.tcp(ctx.cfg.target.port, "weak cipher probe").await?;
            let r =
                tlsprobe::probe(tcp, tlsprobe::TLS12, &tlsprobe::suites_of(classes), sni.as_deref(), ctx.cfg.timeout)
                    .await
                    .map_err(|e| Skip(e.to_string()))?;
            if let HelloResult::Accepted { cipher, .. } = r {
                let (name, class) = tlsprobe::suite_info(cipher).unwrap_or(("unknown suite", SuiteClass::Modern));
                out.push((sev, format!("TLS 1.2 ServerHello picked {name} (0x{cipher:04x}): {}", class.label())));
            }
        }
        if out.is_empty() {
            return Ok(vec![]);
        }
        let sev = out.iter().map(|x| x.0).max().unwrap_or(Severity::Medium);
        let mut f = Finding::new(self.id()).severity(sev);
        f.evidence = out.into_iter().map(|x| x.1).collect();
        Ok(vec![f])
    }
}

/// BRK-TLS-004: client certificate not required although `--expect-mtls`.
pub struct MtlsOff;

#[async_trait]
impl Check for MtlsOff {
    fn id(&self) -> &'static str {
        "BRK-TLS-004"
    }

    async fn run(&self, ctx: &Ctx) -> CheckResult {
        need_tls(ctx)?;
        if !ctx.cfg.expect_mtls {
            return Err(Skip("runs only with --expect-mtls".into()));
        }
        let anon = ctx.anon().await?;
        let Some(conn) = &anon.connect else {
            // The handshake itself failed without a certificate: mTLS is enforced.
            return Ok(vec![]);
        };
        if !conn.got_connack() {
            // TLS 1.3 servers reject a missing certificate after the handshake, on first read.
            return Ok(vec![]);
        }
        let requested = anon.handshake.as_ref().is_some_and(|h| h.client_cert_requested);
        let f = Finding::new(self.id())
            .evidence("TLS session established without a client certificate")
            .evidence(if requested {
                "server sent a CertificateRequest but accepted an empty certificate (optional client auth)"
            } else {
                "server never sent a CertificateRequest"
            })
            .evidence(format!("MQTT CONNECT without certificate: {}", conn.describe(ctx.cfg.protocol)));
        Ok(vec![f])
    }
}

/// BRK-TLS-005: server certificate problems.
pub struct ServerCert;

#[async_trait]
impl Check for ServerCert {
    fn id(&self) -> &'static str {
        "BRK-TLS-005"
    }

    async fn run(&self, ctx: &Ctx) -> CheckResult {
        need_tls(ctx)?;
        let anon = ctx.anon().await?;
        let Some(h) = anon.handshake.as_ref().filter(|h| !h.chain.is_empty()) else {
            return Err(Skip(format!(
                "no server certificate observed ({})",
                anon.tls_error.clone().unwrap_or_else(|| "handshake did not reach the certificate".into())
            )));
        };
        if let Some(path) = &ctx.cfg.record_chain {
            match std::fs::write(path, cert::chain_pem(&h.chain)) {
                Ok(()) => {
                    ctx.note(format!("server chain ({} certificates) written to {}", h.chain.len(), path.display()))
                }
                Err(e) => ctx.note(format!("could not write server chain to {}: {e}", path.display())),
            }
        }
        let Some(leaf) = cert::parse_leaf(&h.chain[0]) else {
            return Ok(vec![Finding::new(self.id()).evidence("leaf certificate could not be parsed as X.509")]);
        };
        let name = ctx.cfg.server_name();
        let now = time::OffsetDateTime::now_utc().unix_timestamp();
        let mut out: Vec<(Severity, String)> = Vec::new();
        if leaf.not_after < now {
            out.push((Severity::High, format!("expired on {}", cert::format_unix(leaf.not_after))));
        } else if leaf.not_after - now < 30 * 86_400 {
            let days = (leaf.not_after - now) / 86_400;
            out.push((Severity::Medium, format!("expires in {days} days ({})", cert::format_unix(leaf.not_after))));
        }
        if leaf.not_before > now {
            out.push((Severity::High, format!("not valid before {}", cert::format_unix(leaf.not_before))));
        }
        if !cert::name_matches(&leaf, &name) {
            let mut names: Vec<String> = leaf.dns_names.clone();
            names.extend(leaf.ip_addrs.iter().map(|i| i.to_string()));
            out.push((
                Severity::High,
                format!(
                    "not valid for {name:?}; subjectAltName: [{}]",
                    if names.is_empty() { "none".to_string() } else { names.join(", ") }
                ),
            ));
        }
        // Anything WebPKI rejected is untrusted; validity and name problems are reported above.
        let verified = h.problems.is_empty();
        let unknown_issuer = h.problems.iter().any(|p| matches!(p, CertProblem::UnknownIssuer));
        if leaf.self_issued && h.chain.len() == 1 {
            if verified {
                out.push((Severity::Medium, "self-signed leaf (trusted only because it is pinned with --ca)".into()));
            } else {
                out.push((Severity::High, "self-signed and not trusted by the given CA / Mozilla roots".into()));
            }
        } else if unknown_issuer {
            out.push((
                Severity::High,
                format!("issuer {:?} is not trusted by the given CA / Mozilla roots", leaf.issuer),
            ));
        }
        for p in &h.problems {
            if let CertProblem::Other(s) = p {
                let text = if s.contains("CaUsedAsEndEntity") {
                    "the server certificate is a CA certificate (basicConstraints CA:TRUE) used as a leaf".to_string()
                } else {
                    format!("verification error: {s}")
                };
                out.push((Severity::High, text));
            }
        }
        if out.is_empty() {
            return Ok(vec![]);
        }
        let sev = out.iter().map(|x| x.0).max().unwrap_or(Severity::High);
        let mut f = Finding::new(self.id()).severity(sev);
        f.evidence = out.into_iter().map(|x| x.1).collect();
        f.evidence.push(format!("leaf subject {:?}, SHA-256 {}", leaf.subject, leaf.sha256));
        Ok(vec![f])
    }
}

/// BRK-TLS-006: ALPN "mqtt" not negotiated.
pub struct Alpn;

#[async_trait]
impl Check for Alpn {
    fn id(&self) -> &'static str {
        "BRK-TLS-006"
    }

    async fn run(&self, ctx: &Ctx) -> CheckResult {
        need_tls(ctx)?;
        let anon = ctx.anon().await?;
        let Some(h) = anon.handshake.as_ref().filter(|h| h.protocol.is_some()) else {
            return Err(Skip("no completed TLS handshake without a client certificate".into()));
        };
        match &h.alpn {
            Some(a) if a == b"mqtt" => Ok(vec![]),
            Some(a) => Ok(vec![Finding::new(self.id())
                .evidence(format!("server selected ALPN {:?} instead of \"mqtt\"", String::from_utf8_lossy(a)))]),
            None => Ok(vec![Finding::new(self.id()).evidence(format!(
                "client offered ALPN \"mqtt\"; server selected none ({}, {})",
                h.protocol.clone().unwrap_or_default(),
                h.cipher.clone().unwrap_or_default()
            ))]),
        }
    }
}
