//! Authorization checks (BRK-ACL-001 … 005), run as test identity 1 (or anonymously when no
//! identity was given and the broker accepts anonymous clients).

use std::collections::BTreeSet;
use std::time::Duration;

use async_trait::async_trait;
use brokr_mqtt::client::{Client, PublishOutcome};
use brokr_mqtt::codec::{prop, Protocol};

use crate::model::{Finding, Severity};
use crate::scan::{fill_template, Check, CheckResult, Ctx, Skip};

/// BRK-ACL-001: subscribe to '#'.
pub struct WildcardSubscribe;

#[async_trait]
impl Check for WildcardSubscribe {
    fn id(&self) -> &'static str {
        "BRK-ACL-001"
    }

    async fn run(&self, ctx: &Ctx) -> CheckResult {
        let obs = ctx.read_obs().await?;
        if !obs.all.granted() {
            return Ok(vec![]);
        }
        let topics: BTreeSet<&str> =
            obs.messages.iter().filter(|m| !m.topic.starts_with('$')).map(|m| m.topic.as_str()).collect();
        let n = obs.messages.iter().filter(|m| !m.topic.starts_with('$')).count();
        Ok(vec![Finding::new(self.id())
            .evidence(format!("{} subscribed to '#': {}", obs.who, obs.all.describe(ctx.cfg.protocol)))
            .evidence(format!(
                "{n} messages on {} distinct topics arrived during the {:.0}s listen window (payloads not stored)",
                topics.len(),
                ctx.cfg.listen.as_secs_f64()
            ))])
    }
}

/// BRK-ACL-002: `$SYS/#` readable.
pub struct SysReadable;

#[async_trait]
impl Check for SysReadable {
    fn id(&self) -> &'static str {
        "BRK-ACL-002"
    }

    async fn run(&self, ctx: &Ctx) -> CheckResult {
        let obs = ctx.read_obs().await?;
        if !obs.sys.granted() {
            return Ok(vec![]);
        }
        let topics: BTreeSet<&str> =
            obs.messages.iter().filter(|m| m.topic.starts_with("$SYS/")).map(|m| m.topic.as_str()).collect();
        let granted = format!("{} subscribed to '$SYS/#': {}", obs.who, obs.sys.describe(ctx.cfg.protocol));
        if topics.is_empty() {
            // The grant itself is over-broad; content depends on the broker (EMQX publishes $SYS
            // every 30-60 s and does not retain it, HiveMQ CE has no $SYS tree).
            return Ok(vec![Finding::new(self.id()).severity(Severity::Low).evidence(granted).evidence(format!(
                "no $SYS message arrived within the {:.0}s listen window; brokers that publish $SYS periodically \
                 need a longer --listen to show what leaks",
                ctx.cfg.listen.as_secs_f64()
            ))]);
        }
        let sample: Vec<&str> = topics.iter().take(5).copied().collect();
        Ok(vec![Finding::new(self.id()).evidence(granted).evidence(format!(
            "received {} distinct $SYS topics, e.g. {}",
            topics.len(),
            sample.join(", ")
        ))])
    }
}

/// BRK-ACL-004: shared subscriptions for a non-service identity.
pub struct SharedSubscription;

#[async_trait]
impl Check for SharedSubscription {
    fn id(&self) -> &'static str {
        "BRK-ACL-004"
    }

    async fn run(&self, ctx: &Ctx) -> CheckResult {
        let obs = ctx.read_obs().await?;
        let Some((filter, o)) = &obs.shared else { return Ok(vec![]) };
        if !o.granted() {
            return Ok(vec![]);
        }
        let mut f = Finding::new(self.id())
            .evidence(format!("{} subscribed to {filter:?}: {}", obs.who, o.describe(ctx.cfg.protocol)))
            .evidence("brokr used its own random group name, so no existing consumer group lost messages");
        if ctx.cfg.protocol == Protocol::V5 && obs.connack.properties.num(prop::SHARED_SUB_AVAILABLE) == Some(0) {
            f = f.evidence("note: CONNACK advertised Shared Subscription Available = 0 but the SUBACK granted it");
        }
        Ok(vec![f])
    }
}

/// Is a publish outcome an acceptance? `None` = cannot tell.
fn accepted(o: &PublishOutcome, proto: Protocol) -> Option<bool> {
    match o {
        PublishOutcome::Acked(c) if *c >= 0x80 => Some(false),
        PublishOutcome::Acked(_) if proto == Protocol::V5 => Some(true),
        PublishOutcome::Acked(_) => None, // MQTT 3.1.1 PUBACK has no reason code
        PublishOutcome::Disconnected(_) => Some(false),
        PublishOutcome::Sent | PublishOutcome::Timeout => None,
    }
}

async fn writer(ctx: &Ctx) -> Result<(Client, String), Skip> {
    let (s, who) = ctx.reader_session("writer session").await?;
    match s.client {
        Some(c) => Ok((c, who)),
        None => Err(Skip(format!("{who} could not connect: {}", s.outcome.describe(ctx.cfg.protocol)))),
    }
}

/// Topic inside the victim's namespace, with wildcard levels replaced.
pub fn victim_topic(template: &str, victim: &str, leaf: &str) -> String {
    let filled = fill_template(template, victim);
    let mut levels: Vec<String> = Vec::new();
    for l in filled.split('/') {
        match l {
            "#" => break,
            "+" => levels.push("brokr".into()),
            other => levels.push(other.to_string()),
        }
    }
    levels.push(leaf.to_string());
    levels.join("/")
}

/// BRK-ACL-003: publish into another client's namespace.
pub struct ForeignNamespace;

#[async_trait]
impl Check for ForeignNamespace {
    fn id(&self) -> &'static str {
        "BRK-ACL-003"
    }

    async fn run(&self, ctx: &Ctx) -> CheckResult {
        let Some(tpl) = &ctx.cfg.namespace_template else {
            return Err(Skip("needs --namespace-template (e.g. 'devices/{username}/#')".into()));
        };
        let Some(victim) = ctx.victim() else {
            return Err(Skip("needs a victim: --victim or identity 2 (--username2)".into()));
        };
        let topic = victim_topic(tpl, &victim, &format!("brokr-probe-{}", ctx.nonce));
        let (mut c, who) = writer(ctx).await?;
        if c.connack.as_ref().and_then(|a| a.properties.num(prop::MAXIMUM_QOS)) == Some(0) {
            c.disconnect().await;
            return Err(Skip("broker allows only QoS 0, so a publish cannot be acknowledged".into()));
        }
        let o = c
            .publish(&topic, format!("brokr authorization probe {}", ctx.nonce).into_bytes(), 1, false, ctx.cfg.timeout)
            .await;
        c.disconnect().await;
        match accepted(&o, ctx.cfg.protocol) {
            Some(true) => Ok(vec![Finding::new(self.id())
                .evidence(format!("{who} published (QoS 1, not retained) to {topic:?} in {victim:?}'s namespace"))
                .evidence(o.describe(ctx.cfg.protocol))]),
            Some(false) => Ok(vec![]),
            None => Err(Skip(format!(
                "inconclusive: {} (MQTT 3.1.1 has no PUBACK reason code; rerun with --protocol 5)",
                o.describe(ctx.cfg.protocol)
            ))),
        }
    }
}

/// Collect a retained message on `topic` that arrives within `wait` after subscribing.
async fn retained_on(c: &mut Client, topic: &str, wait: Duration) -> Option<Vec<u8>> {
    c.drain(wait, 50).await;
    let found = c.inbox.iter().rev().find(|m| m.topic == topic && m.retain).map(|m| m.payload.clone());
    c.inbox.clear();
    found
}

/// BRK-ACL-005: retained write on a read-only topic.
pub struct RetainedWrite;

#[async_trait]
impl Check for RetainedWrite {
    fn id(&self) -> &'static str {
        "BRK-ACL-005"
    }

    async fn run(&self, ctx: &Ctx) -> CheckResult {
        let Some(topic) = ctx.cfg.read_only_topic.clone() else {
            return Err(Skip("needs --read-only-topic (a concrete topic identity 1 may only read)".into()));
        };
        if topic.contains(['#', '+']) || topic.is_empty() {
            return Err(Skip("--read-only-topic must be a concrete topic without wildcards".into()));
        }
        let p = ctx.cfg.protocol;
        let t = ctx.cfg.timeout;
        let (mut c, who) = writer(ctx).await?;
        // 1. Remember the current retained value so it can be restored afterwards.
        let readable = c.subscribe(&topic, 0, t).await.granted();
        let original = if readable { retained_on(&mut c, &topic, Duration::from_millis(800)).await } else { None };
        // 2. Try the retained write.
        let probe = format!("brokr retained probe {}", ctx.nonce).into_bytes();
        let o = c.publish(&topic, probe.clone(), 1, true, t).await;
        let mut verdict = accepted(&o, p);
        // 3. Read back through a fresh subscription when possible (works on 3.1.1 too).
        let mut readback = None;
        if c.closed.is_none() && readable {
            c.unsubscribe(&topic, t).await;
            c.inbox.clear();
            if c.subscribe(&topic, 0, t).await.granted() {
                readback = retained_on(&mut c, &topic, Duration::from_millis(800)).await;
                if readback.as_deref() == Some(&probe[..]) {
                    verdict = Some(true);
                } else if verdict.is_none() {
                    verdict = Some(false);
                }
            }
        }
        let mut out = vec![];
        if verdict == Some(true) {
            // 4. Clean up: restore the original retained value, or clear ours.
            if c.closed.is_some() {
                c.disconnect().await;
                c = writer(ctx).await?.0;
            }
            let restore = original.clone().unwrap_or_default();
            let r = c.publish(&topic, restore, 1, true, t).await;
            let cleanup = match (&original, accepted(&r, p)) {
                (Some(_), Some(false)) | (None, Some(false)) => format!("cleanup failed: {}", r.describe(p)),
                (Some(o), _) => format!("cleanup: original retained value ({} bytes) restored", o.len()),
                (None, _) => "cleanup: brokr's retained message cleared (empty retained publish)".into(),
            };
            let mut f = Finding::new(self.id()).evidence(format!(
                "{who} published a retained message to read-only topic {topic:?}: {}",
                o.describe(p)
            ));
            if readback.as_deref() == Some(&probe[..]) {
                f = f.evidence("a new subscription received brokr's retained probe payload: the write was stored");
            }
            out.push(f.evidence(cleanup));
        } else if verdict.is_none() {
            c.disconnect().await;
            return Err(Skip(format!("inconclusive: {} and the topic could not be read back", o.describe(p))));
        }
        if c.closed.is_none() {
            c.unsubscribe(&topic, t).await;
        }
        c.disconnect().await;
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::victim_topic;

    #[test]
    fn victim_topics() {
        assert_eq!(victim_topic("devices/{username}/#", "bob", "p"), "devices/bob/p");
        assert_eq!(victim_topic("tenants/+/devices/{client_id}/cmd", "d7", "p"), "tenants/brokr/devices/d7/cmd/p");
    }
}
