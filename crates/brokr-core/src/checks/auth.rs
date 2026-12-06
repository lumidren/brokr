//! Authentication checks (BRK-AUTH-001 … 003). Only credentials the operator passed are used.

use std::time::Duration;

use async_trait::async_trait;
use brokr_mqtt::codec::{prop, reason_text};

use crate::model::Finding;
use crate::scan::{CertSel, Check, CheckResult, ConnectSummary, Ctx, Skip};

/// BRK-AUTH-001: anonymous CONNECT accepted.
pub struct Anonymous;

#[async_trait]
impl Check for Anonymous {
    fn id(&self) -> &'static str {
        "BRK-AUTH-001"
    }

    async fn run(&self, ctx: &Ctx) -> CheckResult {
        let anon = ctx.anon().await?;
        match &anon.connect {
            Some(c @ ConnectSummary::Accepted(_)) => Ok(vec![Finding::new(self.id()).evidence(format!(
                "CONNECT with no user name, no password{}: {}",
                if ctx.cfg.target.tls { " and no client certificate" } else { "" },
                c.describe(ctx.cfg.protocol)
            ))]),
            _ => Ok(vec![]),
        }
    }
}

/// BRK-AUTH-002: identity 1 may connect with a client id that is not its own.
pub struct ClientIdBinding;

#[async_trait]
impl Check for ClientIdBinding {
    fn id(&self) -> &'static str {
        "BRK-AUTH-002"
    }

    async fn run(&self, ctx: &Ctx) -> CheckResult {
        let Some(id) = &ctx.cfg.identity else {
            return Err(Skip("needs test identity 1 (--username)".into()));
        };
        if id.username.is_none() && !ctx.cfg.has_client_cert() {
            return Err(Skip("needs test identity 1 with a user name or client certificate".into()));
        }
        ctx.credential_gate().await?;
        let p = ctx.cfg.protocol;
        // Session A on identity 1's own client id. Some brokers (EMQX `peer_cert_as_clientid`)
        // silently replace whatever id a client asks for with the identity's own; then session B
        // below lands on the same id and takes A over, which proves the binding.
        let own = ctx.session("client id binding: own id", Some(id), &ctx.client_id(), CertSel::One).await?;
        let Some(mut a) = own.client else {
            return Err(Skip(format!("identity 1 could not connect: {}", own.outcome.describe(p))));
        };
        // Session B on a random id: it cannot collide with a real client, so it never kicks one.
        let foreign = format!("brokr-foreign-{}", ctx.nonce);
        let s = ctx.session("client id binding: foreign id", Some(id), &foreign, CertSel::One).await;
        let s = match s {
            Ok(s) => s,
            Err(e) => {
                a.disconnect().await;
                return Err(e);
            }
        };
        let mut out = vec![];
        if let ConnectSummary::Accepted(ack) = &s.outcome {
            let assigned = ack.properties.str(prop::ASSIGNED_CLIENT_ID).map(str::to_string);
            match assigned {
                Some(x) if x != foreign => {
                    ctx.note(format!("BRK-AUTH-002: broker replaced the requested client id with {x:?}"));
                }
                _ => match a.wait_closed(Duration::from_secs(2)).await {
                    Some(_) => ctx.note(
                        "BRK-AUTH-002: the foreign client id was rewritten to identity 1's own id (its first session was taken over)",
                    ),
                    None => out.push(
                        Finding::new(self.id())
                            .evidence(format!("identity 1 ({}) connected with the unrelated client id {foreign:?}", id.label()))
                            .evidence(s.outcome.describe(p))
                            .evidence(format!(
                                "its session on {:?} stayed open, so the broker kept the requested id",
                                ctx.client_id()
                            )),
                    ),
                },
            }
        }
        if let Some(c) = s.client {
            c.disconnect().await;
        }
        a.disconnect().await;
        Ok(out)
    }
}

/// BRK-AUTH-003: identity 1 takes over identity 2's live session.
pub struct Takeover;

#[async_trait]
impl Check for Takeover {
    fn id(&self) -> &'static str {
        "BRK-AUTH-003"
    }

    async fn run(&self, ctx: &Ctx) -> CheckResult {
        let (Some(id1), Some(id2)) = (&ctx.cfg.identity, &ctx.cfg.identity2) else {
            return Err(Skip("needs identities 1 and 2 (--username, --username2, --client-id2)".into()));
        };
        let Some(victim_id) = id2.client_id.clone() else {
            return Err(Skip("needs identity 2's client id (--client-id2)".into()));
        };
        ctx.credential_gate().await?;
        let p = ctx.cfg.protocol;
        let victim = ctx.session("takeover: identity 2 session", Some(id2), &victim_id, CertSel::Two).await?;
        let Some(mut a) = victim.client else {
            return Err(Skip(format!("identity 2 could not connect: {}", victim.outcome.describe(p))));
        };
        let attacker =
            ctx.session("takeover: identity 1 with identity 2's client id", Some(id1), &victim_id, CertSel::One).await;
        let attacker = match attacker {
            Ok(s) => s,
            Err(e) => {
                a.disconnect().await;
                return Err(e);
            }
        };
        let mut out = vec![];
        if let ConnectSummary::Accepted(_) = &attacker.outcome {
            match a.wait_closed(Duration::from_secs(3)).await {
                Some(closed) => {
                    let how = match closed {
                        Some(d) => format!("DISCONNECT 0x{:02x} ({})", d.reason, reason_text(d.reason, p)),
                        None => "connection closed by the broker".into(),
                    };
                    out.push(
                        Finding::new(self.id())
                            .evidence(format!("identity 2 ({}) connected as client id {victim_id:?}", id2.label()))
                            .evidence(format!(
                                "identity 1 ({}) connected with the same client id: {}",
                                id1.label(),
                                attacker.outcome.describe(p)
                            ))
                            .evidence(format!("identity 2's session ended: {how}")),
                    );
                }
                None => ctx.note(
                    "BRK-AUTH-003: the broker accepted identity 1 with identity 2's client id but kept identity 2's session open",
                ),
            }
        }
        if let Some(c) = attacker.client {
            c.disconnect().await;
        }
        a.disconnect().await;
        Ok(out)
    }
}
