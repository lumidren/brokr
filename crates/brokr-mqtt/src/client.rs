//! A deliberately small async MQTT client.
//!
//! It exposes every packet the broker sends (reason codes, CONNACK properties, DISCONNECT) because
//! those are the evidence an auditor needs; a general-purpose client library hides most of them.

use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::time::{timeout, Instant};

use crate::codec::{
    self, Ack, ConnAck, Connect, Disconnect, Packet, Properties, Protocol, Publish, SubAck, Subscribe, Unsubscribe,
};
use crate::Error;

/// Any byte stream the client can run on (TCP, TLS, or an in-memory duplex in tests).
pub trait Stream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Stream for T {}

/// Upper bound on an incoming packet. Retained payloads above this are not evidence worth the
/// memory; the client fails the read instead of buffering them.
pub const MAX_INCOMING: usize = 4 * 1024 * 1024;

#[derive(Debug, Clone)]
pub struct ConnectOptions {
    pub protocol: Protocol,
    pub client_id: String,
    pub username: Option<String>,
    pub password: Option<Vec<u8>>,
    pub keep_alive: u16,
    pub clean_start: bool,
    pub properties: Properties,
}

impl ConnectOptions {
    pub fn new(protocol: Protocol, client_id: impl Into<String>) -> Self {
        Self {
            protocol,
            client_id: client_id.into(),
            username: None,
            password: None,
            keep_alive: 30,
            clean_start: true,
            properties: Properties::new(),
        }
    }

    pub fn credentials(mut self, username: Option<String>, password: Option<Vec<u8>>) -> Self {
        self.username = username;
        self.password = password;
        self
    }
}

/// Outcome of a CONNECT attempt.
#[derive(Debug)]
pub enum ConnectOutcome {
    /// The broker answered with CONNACK (accepted or refused).
    Acked(ConnAck),
    /// The broker closed the connection (or the TLS layer failed) before any CONNACK.
    Closed(String),
    /// No answer within the timeout.
    Timeout,
}

/// Outcome of a SUBSCRIBE.
#[derive(Debug, Clone)]
pub enum SubscribeOutcome {
    Acked(SubAck),
    Disconnected(Option<Disconnect>),
    Timeout,
}

impl SubscribeOutcome {
    /// True when every filter was granted (return code below 0x80).
    pub fn granted(&self) -> bool {
        matches!(self, SubscribeOutcome::Acked(s) if !s.codes.is_empty() && s.codes.iter().all(|c| *c < 0x80))
    }

    pub fn describe(&self, proto: Protocol) -> String {
        match self {
            SubscribeOutcome::Acked(s) => {
                let codes: Vec<String> =
                    s.codes.iter().map(|c| format!("0x{c:02x} ({})", codes_text(*c, proto))).collect();
                format!("SUBACK {}", codes.join(", "))
            }
            SubscribeOutcome::Disconnected(Some(d)) => {
                format!("DISCONNECT 0x{:02x} ({})", d.reason, codec::reason_text(d.reason, proto))
            }
            SubscribeOutcome::Disconnected(None) => "connection closed by broker".into(),
            SubscribeOutcome::Timeout => "no SUBACK before timeout".into(),
        }
    }
}

fn codes_text(code: u8, proto: Protocol) -> &'static str {
    if !proto.is_v5() {
        return match code {
            0..=2 => "granted",
            0x80 => "failure",
            _ => "unknown",
        };
    }
    codec::reason_text(code, proto)
}

/// Outcome of a PUBLISH.
#[derive(Debug, Clone)]
pub enum PublishOutcome {
    /// QoS 0: written to the socket, nothing to wait for.
    Sent,
    /// QoS 1 / 2: PUBACK or PUBREC with its reason code (0 for MQTT 3.1.1).
    Acked(u8),
    Disconnected(Option<Disconnect>),
    Timeout,
}

impl PublishOutcome {
    pub fn describe(&self, proto: Protocol) -> String {
        match self {
            PublishOutcome::Sent => "sent at QoS 0 (no acknowledgement in the protocol)".into(),
            PublishOutcome::Acked(c) => format!("acknowledged 0x{c:02x} ({})", codec::reason_text(*c, proto)),
            PublishOutcome::Disconnected(Some(d)) => {
                format!("DISCONNECT 0x{:02x} ({})", d.reason, codec::reason_text(d.reason, proto))
            }
            PublishOutcome::Disconnected(None) => "connection closed by broker".into(),
            PublishOutcome::Timeout => "no acknowledgement before timeout".into(),
        }
    }
}

pub struct Client {
    stream: Box<dyn Stream>,
    proto: Protocol,
    buf: Vec<u8>,
    next_id: u16,
    /// PUBLISH packets received while waiting for something else.
    pub inbox: Vec<Publish>,
    /// Set once the broker sent DISCONNECT or closed the socket.
    pub closed: Option<Option<Disconnect>>,
    pub connack: Option<ConnAck>,
    inbox_limit: usize,
}

impl Client {
    pub fn protocol(&self) -> Protocol {
        self.proto
    }

    /// Send CONNECT on `stream` and wait for CONNACK.
    pub async fn connect(
        stream: Box<dyn Stream>,
        opts: &ConnectOptions,
        wait: Duration,
    ) -> (Option<Client>, ConnectOutcome) {
        let mut c = Client {
            stream,
            proto: opts.protocol,
            buf: Vec::with_capacity(4096),
            next_id: 1,
            inbox: Vec::new(),
            closed: None,
            connack: None,
            inbox_limit: 5000,
        };
        let connect = Packet::Connect(Connect {
            protocol: opts.protocol,
            client_id: opts.client_id.clone(),
            clean_start: opts.clean_start,
            keep_alive: opts.keep_alive,
            username: opts.username.clone(),
            password: opts.password.clone(),
            will: None,
            properties: opts.properties.clone(),
        });
        if let Err(e) = c.send(&connect).await {
            return (None, ConnectOutcome::Closed(e.to_string()));
        }
        let deadline = Instant::now() + wait;
        loop {
            match c.recv_until(deadline).await {
                Ok(Some(Packet::ConnAck(ack))) => {
                    c.connack = Some(ack.clone());
                    let ok = ack.accepted();
                    return (if ok { Some(c) } else { None }, ConnectOutcome::Acked(ack));
                }
                Ok(Some(Packet::Disconnect(d))) => {
                    return (
                        None,
                        ConnectOutcome::Closed(format!(
                            "DISCONNECT 0x{:02x} ({})",
                            d.reason,
                            codec::reason_text(d.reason, opts.protocol)
                        )),
                    )
                }
                Ok(Some(_)) => continue,
                Ok(None) => return (None, ConnectOutcome::Timeout),
                Err(e) => return (None, ConnectOutcome::Closed(e.to_string())),
            }
        }
    }

    pub fn set_inbox_limit(&mut self, n: usize) {
        self.inbox_limit = n;
    }

    fn packet_id(&mut self) -> u16 {
        let id = self.next_id;
        self.next_id = self.next_id.wrapping_add(1).max(1);
        id
    }

    pub async fn send(&mut self, p: &Packet) -> Result<(), Error> {
        let bytes = codec::encode(p, self.proto);
        self.send_raw(&bytes).await
    }

    pub async fn send_raw(&mut self, bytes: &[u8]) -> Result<(), Error> {
        self.stream.write_all(bytes).await.map_err(Error::Io)?;
        self.stream.flush().await.map_err(Error::Io)
    }

    /// Read the next packet, or `Ok(None)` at the deadline. Handles QoS acknowledgements and
    /// PINGs transparently so callers only see what matters.
    async fn recv_until(&mut self, deadline: Instant) -> Result<Option<Packet>, Error> {
        loop {
            if let Some((p, used)) = codec::decode(&self.buf, self.proto, MAX_INCOMING)? {
                self.buf.drain(..used);
                match &p {
                    Packet::Publish(pb) if pb.qos == 1 => {
                        if let Some(id) = pb.packet_id {
                            self.send(&Packet::PubAck(Ack::new(id, 0))).await?;
                        }
                    }
                    Packet::Publish(pb) if pb.qos == 2 => {
                        if let Some(id) = pb.packet_id {
                            self.send(&Packet::PubRec(Ack::new(id, 0))).await?;
                        }
                    }
                    Packet::PubRel(a) => {
                        self.send(&Packet::PubComp(Ack::new(a.packet_id, 0))).await?;
                        continue;
                    }
                    Packet::PingReq => {
                        self.send(&Packet::PingResp).await?;
                        continue;
                    }
                    Packet::Disconnect(d) => {
                        self.closed = Some(Some(d.clone()));
                    }
                    _ => {}
                }
                return Ok(Some(p));
            }
            let now = Instant::now();
            if now >= deadline {
                return Ok(None);
            }
            let mut chunk = [0u8; 16 * 1024];
            match timeout(deadline - now, self.stream.read(&mut chunk)).await {
                Err(_) => return Ok(None),
                Ok(Ok(0)) => {
                    if self.closed.is_none() {
                        self.closed = Some(None);
                    }
                    return Err(Error::Closed);
                }
                Ok(Ok(n)) => self.buf.extend_from_slice(&chunk[..n]),
                Ok(Err(e)) => {
                    if self.closed.is_none() {
                        self.closed = Some(None);
                    }
                    return Err(Error::Io(e));
                }
            }
        }
    }

    fn stash(&mut self, p: Publish) {
        if self.inbox.len() < self.inbox_limit {
            self.inbox.push(p);
        }
    }

    pub async fn subscribe(&mut self, filter: &str, qos: u8, wait: Duration) -> SubscribeOutcome {
        let id = self.packet_id();
        let sub = Packet::Subscribe(Subscribe {
            packet_id: id,
            properties: Properties::new(),
            filters: vec![(filter.to_string(), qos & 3)],
        });
        if self.send(&sub).await.is_err() {
            return SubscribeOutcome::Disconnected(self.closed.clone().flatten());
        }
        let deadline = Instant::now() + wait;
        loop {
            match self.recv_until(deadline).await {
                Ok(Some(Packet::SubAck(s))) if s.packet_id == id => return SubscribeOutcome::Acked(s),
                Ok(Some(Packet::Publish(p))) => self.stash(p),
                Ok(Some(Packet::Disconnect(d))) => return SubscribeOutcome::Disconnected(Some(d)),
                Ok(Some(_)) => {}
                Ok(None) => return SubscribeOutcome::Timeout,
                Err(_) => return SubscribeOutcome::Disconnected(self.closed.clone().flatten()),
            }
        }
    }

    pub async fn unsubscribe(&mut self, filter: &str, wait: Duration) -> bool {
        let id = self.packet_id();
        let p = Packet::Unsubscribe(Unsubscribe {
            packet_id: id,
            properties: Properties::new(),
            filters: vec![filter.to_string()],
        });
        if self.send(&p).await.is_err() {
            return false;
        }
        let deadline = Instant::now() + wait;
        loop {
            match self.recv_until(deadline).await {
                Ok(Some(Packet::UnsubAck(s))) if s.packet_id == id => return true,
                Ok(Some(Packet::Publish(p))) => self.stash(p),
                Ok(Some(_)) => {}
                Ok(None) | Err(_) => return false,
            }
        }
    }

    pub async fn publish(
        &mut self,
        topic: &str,
        payload: Vec<u8>,
        qos: u8,
        retain: bool,
        wait: Duration,
    ) -> PublishOutcome {
        let id = if qos > 0 { Some(self.packet_id()) } else { None };
        let p = Packet::Publish(Publish {
            dup: false,
            qos,
            retain,
            topic: topic.to_string(),
            packet_id: id,
            properties: Properties::new(),
            payload,
        });
        if self.send(&p).await.is_err() {
            return PublishOutcome::Disconnected(self.closed.clone().flatten());
        }
        let Some(id) = id else {
            return PublishOutcome::Sent;
        };
        let deadline = Instant::now() + wait;
        loop {
            match self.recv_until(deadline).await {
                Ok(Some(Packet::PubAck(a))) if qos == 1 && a.packet_id == id => return PublishOutcome::Acked(a.reason),
                Ok(Some(Packet::PubRec(a))) if qos == 2 && a.packet_id == id => {
                    let reason = a.reason;
                    if reason < 0x80 {
                        let _ = self.send(&Packet::PubRel(Ack::new(id, 0))).await;
                        // Wait briefly for PUBCOMP so the flow ends cleanly; its absence is not evidence.
                        let until = Instant::now() + wait.min(Duration::from_secs(2));
                        while let Ok(Some(p)) = self.recv_until(until).await {
                            match p {
                                Packet::PubComp(c) if c.packet_id == id => break,
                                Packet::Publish(p) => self.stash(p),
                                _ => {}
                            }
                        }
                    }
                    return PublishOutcome::Acked(reason);
                }
                Ok(Some(Packet::Publish(p))) => self.stash(p),
                Ok(Some(Packet::Disconnect(d))) => return PublishOutcome::Disconnected(Some(d)),
                Ok(Some(_)) => {}
                Ok(None) => return PublishOutcome::Timeout,
                Err(_) => return PublishOutcome::Disconnected(self.closed.clone().flatten()),
            }
        }
    }

    /// Collect PUBLISH packets for `dur`, stopping early once `max` are buffered or the broker
    /// goes away.
    pub async fn drain(&mut self, dur: Duration, max: usize) {
        let deadline = Instant::now() + dur;
        while self.inbox.len() < max.min(self.inbox_limit) {
            match self.recv_until(deadline).await {
                Ok(Some(Packet::Publish(p))) => self.stash(p),
                Ok(Some(_)) => {}
                Ok(None) | Err(_) => return,
            }
        }
    }

    /// Wait up to `dur` for the broker to end this connection. Returns the DISCONNECT if one was
    /// sent, `Some(None)` for a bare close, and `None` if the connection stayed up.
    pub async fn wait_closed(&mut self, dur: Duration) -> Option<Option<Disconnect>> {
        if self.closed.is_some() {
            return self.closed.clone();
        }
        let deadline = Instant::now() + dur;
        loop {
            match self.recv_until(deadline).await {
                Ok(Some(Packet::Disconnect(d))) => return Some(Some(d)),
                Ok(Some(Packet::Publish(p))) => self.stash(p),
                Ok(Some(_)) => {}
                Ok(None) => return None,
                Err(_) => return self.closed.clone().or(Some(None)),
            }
        }
    }

    /// Send a ping and wait for the answer: a cheap liveness check.
    pub async fn ping(&mut self, wait: Duration) -> bool {
        if self.send(&Packet::PingReq).await.is_err() {
            return false;
        }
        let deadline = Instant::now() + wait;
        loop {
            match self.recv_until(deadline).await {
                Ok(Some(Packet::PingResp)) => return true,
                Ok(Some(Packet::Publish(p))) => self.stash(p),
                Ok(Some(Packet::Disconnect(_))) | Ok(None) | Err(_) => return false,
                Ok(Some(_)) => {}
            }
        }
    }

    /// Clean MQTT disconnect followed by a socket shutdown.
    pub async fn disconnect(mut self) {
        if self.closed.is_none() {
            let _ = self.send(&Packet::Disconnect(Disconnect { reason: 0, properties: Properties::new() })).await;
        }
        let _ = timeout(Duration::from_millis(500), self.stream.shutdown()).await;
    }
}
