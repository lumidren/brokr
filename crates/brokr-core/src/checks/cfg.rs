//! Hygiene / DoS-surface checks (BRK-CFG-001 … 004). No flooding: the packet-size probe sends one
//! packet; everything else reads what the shared read session already saw.

use std::collections::BTreeSet;
use std::time::Duration;

use async_trait::async_trait;
use brokr_mqtt::client::{PublishOutcome, SubscribeOutcome};
use brokr_mqtt::codec::{prop, reason_text, Protocol};

use crate::cve;
use crate::model::{Finding, Severity};
use crate::scan::{Check, CheckResult, Ctx, Skip};
use crate::secrets;

/// BRK-CFG-001: one PUBLISH just above the threshold must be rejected.
pub struct MaxPacketSize;

#[async_trait]
impl Check for MaxPacketSize {
    fn id(&self) -> &'static str {
        "BRK-CFG-001"
    }

    async fn run(&self, ctx: &Ctx) -> CheckResult {
        let p = ctx.cfg.protocol;
        let threshold = ctx.cfg.max_packet_threshold;
        let (s, who) = ctx.reader_session("packet size probe").await?;
        let Some(mut c) = s.client else {
            return Err(Skip(format!("{who} could not connect: {}", s.outcome.describe(p))));
        };
        let advertised = c.connack.as_ref().and_then(|a| a.properties.num(prop::MAXIMUM_PACKET_SIZE));
        let payload = vec![b'x'; threshold + 1024];
        let topic = ctx.probe_topic("size");
        let wait = ctx.cfg.timeout.max(Duration::from_secs(5)) * 2;
        let o = c.publish(&topic, payload, 1, false, wait).await;
        let accepted = match &o {
            PublishOutcome::Acked(_) => true,
            PublishOutcome::Disconnected(_) => false,
            PublishOutcome::Timeout | PublishOutcome::Sent => {
                // No PUBACK: if the connection is still alive the broker swallowed the packet.
                c.closed.is_none() && c.ping(ctx.cfg.timeout).await
            }
        };
        c.disconnect().await;
        let adv = match (p, advertised) {
            (Protocol::V5, Some(m)) => format!("CONNACK Maximum Packet Size = {m} bytes"),
            (Protocol::V5, None) => "CONNACK advertised no Maximum Packet Size (unlimited)".into(),
            _ => "MQTT 3.1.1 has no Maximum Packet Size property".into(),
        };
        if !accepted {
            return Ok(vec![]);
        }
        let mut f = Finding::new(self.id())
            .evidence(format!(
                "{who} sent one PUBLISH of {} bytes (threshold {threshold}) to {topic:?}: {}",
                threshold + 1024,
                o.describe(p)
            ))
            .evidence(adv);
        if let PublishOutcome::Acked(code) = o {
            if code >= 0x80 {
                f = f.evidence(format!(
                    "the broker read the whole packet before refusing it ({}), so the size limit is above the threshold",
                    reason_text(code, p)
                ));
            }
        }
        Ok(vec![f])
    }
}

/// BRK-CFG-002: QoS above the operator's policy.
pub struct QosPolicy;

#[async_trait]
impl Check for QosPolicy {
    fn id(&self) -> &'static str {
        "BRK-CFG-002"
    }

    async fn run(&self, ctx: &Ctx) -> CheckResult {
        let Some(policy) = ctx.cfg.policy_max_qos else {
            return Err(Skip("runs only with --policy-max-qos".into()));
        };
        let obs = ctx.read_obs().await?;
        let mut evidence = Vec::new();
        let granted = match &obs.qos_probe {
            Some((topic, SubscribeOutcome::Acked(s))) => {
                s.codes.first().filter(|g| **g < 0x80).map(|g| (topic.clone(), *g))
            }
            _ => None,
        };
        if ctx.cfg.protocol == Protocol::V5 {
            // MQTT 5: CONNACK Maximum QoS is what the broker accepts in client PUBLISH packets,
            // and deliveries never exceed the publish QoS. A SUBACK granting more is harmless then.
            let advertised = obs.connack.properties.num(prop::MAXIMUM_QOS);
            let max = advertised.unwrap_or(2);
            if max > u32::from(policy) {
                evidence.push(format!(
                    "CONNACK Maximum QoS = {max}{} (policy: {policy})",
                    if advertised.is_none() { " (property absent)" } else { "" }
                ));
                if let Some((topic, g)) = &granted {
                    evidence.push(format!("SUBSCRIBE {topic:?} at QoS 2 was granted QoS {g}"));
                }
            } else if let Some((_, g)) = granted.filter(|(_, g)| *g > policy) {
                ctx.note(format!(
                    "BRK-CFG-002: SUBACK granted QoS {g} but CONNACK caps client publishes at QoS {max}, so no delivery exceeds the policy"
                ));
            }
        } else if let Some((topic, g)) = granted.filter(|(_, g)| *g > policy) {
            evidence.push(format!("SUBSCRIBE {topic:?} at QoS 2 was granted QoS {g} (policy: {policy})"));
        }
        if evidence.is_empty() {
            return Ok(vec![]);
        }
        let mut f = Finding::new(self.id());
        f.evidence = evidence;
        Ok(vec![f])
    }
}

/// BRK-CFG-003: secrets in retained payloads read during the scan.
pub struct RetainedSecrets;

#[async_trait]
impl Check for RetainedSecrets {
    fn id(&self) -> &'static str {
        "BRK-CFG-003"
    }

    async fn run(&self, ctx: &Ctx) -> CheckResult {
        let obs = ctx.read_obs().await?;
        let retained: Vec<_> = obs.messages.iter().filter(|m| m.retain).collect();
        let mut seen = BTreeSet::new();
        let mut evidence = Vec::new();
        let mut sev = Severity::Info;
        for m in &retained {
            for h in secrets::scan(&m.payload) {
                if seen.insert((m.topic.clone(), h.kind, h.redacted.clone())) {
                    sev = sev.max(h.severity);
                    evidence.push(format!("retained on {:?}: {} {}", m.topic, h.kind, h.redacted));
                }
            }
        }
        if evidence.is_empty() {
            if retained.is_empty() {
                ctx.note("BRK-CFG-003: no retained message was readable by the test identity");
            }
            return Ok(vec![]);
        }
        let total = evidence.len();
        evidence.truncate(10);
        if total > 10 {
            evidence.push(format!("... and {} more", total - 10));
        }
        evidence.push(format!("{} retained messages examined; values redacted", retained.len()));
        let mut f = Finding::new(self.id()).severity(sev);
        f.evidence = evidence;
        Ok(vec![f])
    }
}

/// BRK-CFG-004: broker version exposed via `$SYS`, with known CVEs.
pub struct VersionExposed;

#[async_trait]
impl Check for VersionExposed {
    fn id(&self) -> &'static str {
        "BRK-CFG-004"
    }

    async fn run(&self, ctx: &Ctx) -> CheckResult {
        let obs = ctx.read_obs().await?;
        let Some((topic, product, version)) =
            obs.messages.iter().find_map(|m| cve::detect(&m.topic, &m.payload).map(|(p, v)| (m.topic.clone(), p, v)))
        else {
            return Ok(vec![]);
        };
        let mut f = Finding::new(self.id()).evidence(format!("{topic} reveals {product} {version}"));
        let mut hits = cve::matching(product, &version);
        hits.sort_by(|a, b| b.0.cvss.partial_cmp(&a.0.cvss).unwrap_or(std::cmp::Ordering::Equal));
        let mut sev = Severity::Low;
        for (c, _) in &hits {
            sev = sev.max(cve::cvss_severity(c.cvss));
        }
        if hits.is_empty() {
            f = f.evidence(format!("no CVE in the bundled NVD extract ({}) matches this version", cve::generated()));
        } else {
            f = f.evidence(format!(
                "{} known CVEs affect {product} {version} (bundled NVD extract of {}):",
                hits.len(),
                cve::generated()
            ));
            for (c, r) in hits.iter().take(8) {
                let score = c.cvss.map(|s| format!("CVSS {s:.1}")).unwrap_or_else(|| "no CVSS".into());
                f = f.evidence(format!("{} ({score}, {}): {}", c.cve, r.describe(), c.source));
            }
            if hits.len() > 8 {
                f = f.evidence(format!("... and {} more", hits.len() - 8));
            }
        }
        Ok(vec![f.severity(sev)])
    }
}
