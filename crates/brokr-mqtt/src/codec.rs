//! A small MQTT 3.1.1 / 5.0 codec.
//!
//! It encodes and decodes every control packet in both directions, so the same code serves the
//! auditing client and the in-process fake broker used by the tests. It is deliberately strict
//! about lengths and lenient about semantics: an auditor has to read whatever a broker sends.

use crate::Error;

/// Protocol level carried in CONNECT.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Protocol {
    /// MQTT 3.1.1 (protocol level 4).
    V311,
    /// MQTT 5.0 (protocol level 5).
    V5,
}

impl Protocol {
    pub fn level(self) -> u8 {
        match self {
            Protocol::V311 => 4,
            Protocol::V5 => 5,
        }
    }

    pub fn is_v5(self) -> bool {
        self == Protocol::V5
    }
}

/// MQTT 5 property identifiers the auditor reads or writes.
pub mod prop {
    pub const PAYLOAD_FORMAT: u8 = 0x01;
    pub const MESSAGE_EXPIRY: u8 = 0x02;
    pub const CONTENT_TYPE: u8 = 0x03;
    pub const RESPONSE_TOPIC: u8 = 0x08;
    pub const CORRELATION_DATA: u8 = 0x09;
    pub const SUBSCRIPTION_ID: u8 = 0x0B;
    pub const SESSION_EXPIRY: u8 = 0x11;
    pub const ASSIGNED_CLIENT_ID: u8 = 0x12;
    pub const SERVER_KEEP_ALIVE: u8 = 0x13;
    pub const AUTH_METHOD: u8 = 0x15;
    pub const AUTH_DATA: u8 = 0x16;
    pub const REQUEST_PROBLEM_INFO: u8 = 0x17;
    pub const WILL_DELAY: u8 = 0x18;
    pub const REQUEST_RESPONSE_INFO: u8 = 0x19;
    pub const RESPONSE_INFO: u8 = 0x1A;
    pub const SERVER_REFERENCE: u8 = 0x1C;
    pub const REASON_STRING: u8 = 0x1F;
    pub const RECEIVE_MAXIMUM: u8 = 0x21;
    pub const TOPIC_ALIAS_MAXIMUM: u8 = 0x22;
    pub const TOPIC_ALIAS: u8 = 0x23;
    pub const MAXIMUM_QOS: u8 = 0x24;
    pub const RETAIN_AVAILABLE: u8 = 0x25;
    pub const USER_PROPERTY: u8 = 0x26;
    pub const MAXIMUM_PACKET_SIZE: u8 = 0x27;
    pub const WILDCARD_SUB_AVAILABLE: u8 = 0x28;
    pub const SUB_ID_AVAILABLE: u8 = 0x29;
    pub const SHARED_SUB_AVAILABLE: u8 = 0x2A;
}

/// One MQTT 5 property value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PropValue {
    Byte(u8),
    U16(u16),
    U32(u32),
    VarInt(u32),
    Str(String),
    Bin(Vec<u8>),
    Pair(String, String),
}

/// An ordered MQTT 5 property list (user properties may repeat).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Properties(pub Vec<(u8, PropValue)>);

impl Properties {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with(mut self, id: u8, v: PropValue) -> Self {
        self.0.push((id, v));
        self
    }

    pub fn get(&self, id: u8) -> Option<&PropValue> {
        self.0.iter().find(|(i, _)| *i == id).map(|(_, v)| v)
    }

    /// Numeric value of a byte / u16 / u32 / varint property.
    pub fn num(&self, id: u8) -> Option<u32> {
        match self.get(id)? {
            PropValue::Byte(b) => Some(u32::from(*b)),
            PropValue::U16(v) => Some(u32::from(*v)),
            PropValue::U32(v) | PropValue::VarInt(v) => Some(*v),
            _ => None,
        }
    }

    pub fn str(&self, id: u8) -> Option<&str> {
        match self.get(id)? {
            PropValue::Str(s) => Some(s),
            _ => None,
        }
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Will {
    pub topic: String,
    pub payload: Vec<u8>,
    pub qos: u8,
    pub retain: bool,
    pub properties: Properties,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Connect {
    pub protocol: Protocol,
    pub client_id: String,
    pub clean_start: bool,
    pub keep_alive: u16,
    pub username: Option<String>,
    pub password: Option<Vec<u8>>,
    pub will: Option<Will>,
    pub properties: Properties,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConnAck {
    pub session_present: bool,
    /// MQTT 3.1.1 return code (0..=5) or MQTT 5 reason code.
    pub code: u8,
    pub properties: Properties,
}

impl ConnAck {
    pub fn accepted(&self) -> bool {
        self.code == 0
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Publish {
    pub dup: bool,
    pub qos: u8,
    pub retain: bool,
    pub topic: String,
    pub packet_id: Option<u16>,
    pub properties: Properties,
    pub payload: Vec<u8>,
}

/// PUBACK, PUBREC, PUBREL and PUBCOMP share one layout.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ack {
    pub packet_id: u16,
    pub reason: u8,
    pub properties: Properties,
}

impl Ack {
    pub fn new(packet_id: u16, reason: u8) -> Self {
        Self { packet_id, reason, properties: Properties::new() }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Subscribe {
    pub packet_id: u16,
    pub properties: Properties,
    /// Topic filter and the subscription options byte (QoS in the low two bits).
    pub filters: Vec<(String, u8)>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SubAck {
    pub packet_id: u16,
    pub properties: Properties,
    pub codes: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Unsubscribe {
    pub packet_id: u16,
    pub properties: Properties,
    pub filters: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Disconnect {
    pub reason: u8,
    pub properties: Properties,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Packet {
    Connect(Connect),
    ConnAck(ConnAck),
    Publish(Publish),
    PubAck(Ack),
    PubRec(Ack),
    PubRel(Ack),
    PubComp(Ack),
    Subscribe(Subscribe),
    SubAck(SubAck),
    Unsubscribe(Unsubscribe),
    UnsubAck(SubAck),
    PingReq,
    PingResp,
    Disconnect(Disconnect),
    Auth(Disconnect),
}

impl Packet {
    pub fn name(&self) -> &'static str {
        match self {
            Packet::Connect(_) => "CONNECT",
            Packet::ConnAck(_) => "CONNACK",
            Packet::Publish(_) => "PUBLISH",
            Packet::PubAck(_) => "PUBACK",
            Packet::PubRec(_) => "PUBREC",
            Packet::PubRel(_) => "PUBREL",
            Packet::PubComp(_) => "PUBCOMP",
            Packet::Subscribe(_) => "SUBSCRIBE",
            Packet::SubAck(_) => "SUBACK",
            Packet::Unsubscribe(_) => "UNSUBSCRIBE",
            Packet::UnsubAck(_) => "UNSUBACK",
            Packet::PingReq => "PINGREQ",
            Packet::PingResp => "PINGRESP",
            Packet::Disconnect(_) => "DISCONNECT",
            Packet::Auth(_) => "AUTH",
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Encoding
// ---------------------------------------------------------------------------------------------

fn put_u16(out: &mut Vec<u8>, v: u16) {
    out.extend_from_slice(&v.to_be_bytes());
}

fn put_u32(out: &mut Vec<u8>, v: u32) {
    out.extend_from_slice(&v.to_be_bytes());
}

fn put_bin(out: &mut Vec<u8>, b: &[u8]) {
    // Callers never pass more than 65535 bytes; truncate defensively instead of wrapping.
    let n = b.len().min(u16::MAX as usize);
    put_u16(out, n as u16);
    out.extend_from_slice(&b[..n]);
}

fn put_str(out: &mut Vec<u8>, s: &str) {
    put_bin(out, s.as_bytes());
}

/// Encode a variable byte integer (max 268_435_455).
pub fn put_varint(out: &mut Vec<u8>, mut v: u32) {
    loop {
        let mut byte = (v % 128) as u8;
        v /= 128;
        if v > 0 {
            byte |= 0x80;
        }
        out.push(byte);
        if v == 0 {
            break;
        }
    }
}

fn encode_props(out: &mut Vec<u8>, props: &Properties) {
    let mut body = Vec::new();
    for (id, v) in &props.0 {
        put_varint(&mut body, u32::from(*id));
        match v {
            PropValue::Byte(b) => body.push(*b),
            PropValue::U16(x) => put_u16(&mut body, *x),
            PropValue::U32(x) => put_u32(&mut body, *x),
            PropValue::VarInt(x) => put_varint(&mut body, *x),
            PropValue::Str(s) => put_str(&mut body, s),
            PropValue::Bin(b) => put_bin(&mut body, b),
            PropValue::Pair(k, val) => {
                put_str(&mut body, k);
                put_str(&mut body, val);
            }
        }
    }
    put_varint(out, body.len() as u32);
    out.extend_from_slice(&body);
}

fn frame(first: u8, body: Vec<u8>) -> Vec<u8> {
    let mut out = Vec::with_capacity(body.len() + 5);
    out.push(first);
    put_varint(&mut out, body.len() as u32);
    out.extend_from_slice(&body);
    out
}

fn encode_ack(first: u8, a: &Ack, proto: Protocol) -> Vec<u8> {
    let mut b = Vec::new();
    put_u16(&mut b, a.packet_id);
    if proto.is_v5() && (a.reason != 0 || !a.properties.is_empty()) {
        b.push(a.reason);
        if !a.properties.is_empty() {
            encode_props(&mut b, &a.properties);
        }
    }
    frame(first, b)
}

/// Encode a packet for the given protocol version.
pub fn encode(p: &Packet, proto: Protocol) -> Vec<u8> {
    match p {
        Packet::Connect(c) => {
            let mut b = Vec::new();
            put_str(&mut b, "MQTT");
            b.push(c.protocol.level());
            let mut flags = 0u8;
            if c.clean_start {
                flags |= 0x02;
            }
            if let Some(w) = &c.will {
                flags |= 0x04 | ((w.qos & 3) << 3);
                if w.retain {
                    flags |= 0x20;
                }
            }
            if c.password.is_some() {
                flags |= 0x40;
            }
            if c.username.is_some() {
                flags |= 0x80;
            }
            b.push(flags);
            put_u16(&mut b, c.keep_alive);
            if c.protocol.is_v5() {
                encode_props(&mut b, &c.properties);
            }
            put_str(&mut b, &c.client_id);
            if let Some(w) = &c.will {
                if c.protocol.is_v5() {
                    encode_props(&mut b, &w.properties);
                }
                put_str(&mut b, &w.topic);
                put_bin(&mut b, &w.payload);
            }
            if let Some(u) = &c.username {
                put_str(&mut b, u);
            }
            if let Some(pw) = &c.password {
                put_bin(&mut b, pw);
            }
            frame(0x10, b)
        }
        Packet::ConnAck(c) => {
            let mut b = vec![u8::from(c.session_present), c.code];
            if proto.is_v5() {
                encode_props(&mut b, &c.properties);
            }
            frame(0x20, b)
        }
        Packet::Publish(p) => {
            let mut first = 0x30 | ((p.qos & 3) << 1);
            if p.dup {
                first |= 0x08;
            }
            if p.retain {
                first |= 0x01;
            }
            let mut b = Vec::with_capacity(p.payload.len() + p.topic.len() + 8);
            put_str(&mut b, &p.topic);
            if p.qos > 0 {
                put_u16(&mut b, p.packet_id.unwrap_or(1));
            }
            if proto.is_v5() {
                encode_props(&mut b, &p.properties);
            }
            b.extend_from_slice(&p.payload);
            frame(first, b)
        }
        Packet::PubAck(a) => encode_ack(0x40, a, proto),
        Packet::PubRec(a) => encode_ack(0x50, a, proto),
        Packet::PubRel(a) => encode_ack(0x62, a, proto),
        Packet::PubComp(a) => encode_ack(0x70, a, proto),
        Packet::Subscribe(s) => {
            let mut b = Vec::new();
            put_u16(&mut b, s.packet_id);
            if proto.is_v5() {
                encode_props(&mut b, &s.properties);
            }
            for (f, opts) in &s.filters {
                put_str(&mut b, f);
                b.push(if proto.is_v5() { *opts } else { *opts & 3 });
            }
            frame(0x82, b)
        }
        Packet::SubAck(s) => {
            let mut b = Vec::new();
            put_u16(&mut b, s.packet_id);
            if proto.is_v5() {
                encode_props(&mut b, &s.properties);
            }
            b.extend_from_slice(&s.codes);
            frame(0x90, b)
        }
        Packet::Unsubscribe(u) => {
            let mut b = Vec::new();
            put_u16(&mut b, u.packet_id);
            if proto.is_v5() {
                encode_props(&mut b, &u.properties);
            }
            for f in &u.filters {
                put_str(&mut b, f);
            }
            frame(0xA2, b)
        }
        Packet::UnsubAck(s) => {
            let mut b = Vec::new();
            put_u16(&mut b, s.packet_id);
            if proto.is_v5() {
                encode_props(&mut b, &s.properties);
                b.extend_from_slice(&s.codes);
            }
            frame(0xB0, b)
        }
        Packet::PingReq => vec![0xC0, 0],
        Packet::PingResp => vec![0xD0, 0],
        Packet::Disconnect(d) => {
            let mut b = Vec::new();
            if proto.is_v5() && (d.reason != 0 || !d.properties.is_empty()) {
                b.push(d.reason);
                encode_props(&mut b, &d.properties);
            }
            frame(0xE0, b)
        }
        Packet::Auth(d) => {
            let mut b = vec![d.reason];
            encode_props(&mut b, &d.properties);
            frame(0xF0, b)
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Decoding
// ---------------------------------------------------------------------------------------------

struct Reader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    fn remaining(&self) -> usize {
        self.buf.len() - self.pos
    }

    fn u8(&mut self) -> Result<u8, Error> {
        let b = *self.buf.get(self.pos).ok_or_else(|| Error::Malformed("truncated byte".into()))?;
        self.pos += 1;
        Ok(b)
    }

    fn u16(&mut self) -> Result<u16, Error> {
        let s = self.take(2)?;
        Ok(u16::from_be_bytes([s[0], s[1]]))
    }

    fn u32(&mut self) -> Result<u32, Error> {
        let s = self.take(4)?;
        Ok(u32::from_be_bytes([s[0], s[1], s[2], s[3]]))
    }

    fn take(&mut self, n: usize) -> Result<&'a [u8], Error> {
        if self.remaining() < n {
            return Err(Error::Malformed(format!("need {n} bytes, have {}", self.remaining())));
        }
        let s = &self.buf[self.pos..self.pos + n];
        self.pos += n;
        Ok(s)
    }

    fn bin(&mut self) -> Result<Vec<u8>, Error> {
        let n = self.u16()? as usize;
        Ok(self.take(n)?.to_vec())
    }

    fn str(&mut self) -> Result<String, Error> {
        let b = self.bin()?;
        // A broker may send invalid UTF-8; keep going with a lossy copy, it is only evidence.
        Ok(String::from_utf8_lossy(&b).into_owned())
    }

    fn varint(&mut self) -> Result<u32, Error> {
        let mut mult = 1u32;
        let mut value = 0u32;
        for _ in 0..4 {
            let b = self.u8()?;
            value += u32::from(b & 0x7F) * mult;
            if b & 0x80 == 0 {
                return Ok(value);
            }
            mult *= 128;
        }
        Err(Error::Malformed("variable byte integer longer than 4 bytes".into()))
    }

    fn rest(&mut self) -> &'a [u8] {
        let s = &self.buf[self.pos..];
        self.pos = self.buf.len();
        s
    }

    fn props(&mut self) -> Result<Properties, Error> {
        let len = self.varint()? as usize;
        let body = self.take(len)?;
        let mut r = Reader::new(body);
        let mut out = Properties::new();
        while r.remaining() > 0 {
            let id = r.varint()?;
            let id = u8::try_from(id).map_err(|_| Error::Malformed(format!("property id {id}")))?;
            let v = match id {
                0x01 | 0x17 | 0x19 | 0x24 | 0x25 | 0x28 | 0x29 | 0x2A => PropValue::Byte(r.u8()?),
                0x13 | 0x21 | 0x22 | 0x23 => PropValue::U16(r.u16()?),
                0x02 | 0x11 | 0x18 | 0x27 => PropValue::U32(r.u32()?),
                0x0B => PropValue::VarInt(r.varint()?),
                0x03 | 0x08 | 0x12 | 0x15 | 0x1A | 0x1C | 0x1F => PropValue::Str(r.str()?),
                0x09 | 0x16 => PropValue::Bin(r.bin()?),
                0x26 => PropValue::Pair(r.str()?, r.str()?),
                other => return Err(Error::Malformed(format!("unknown property 0x{other:02x}"))),
            };
            out.0.push((id, v));
        }
        Ok(out)
    }
}

/// Read the fixed header. Returns `(first_byte, remaining_length, header_len)` or `None` when
/// more bytes are needed.
pub fn peek_header(buf: &[u8]) -> Result<Option<(u8, usize, usize)>, Error> {
    if buf.is_empty() {
        return Ok(None);
    }
    let mut mult = 1usize;
    let mut value = 0usize;
    for i in 0..4 {
        let Some(&b) = buf.get(1 + i) else {
            return Ok(None);
        };
        value += usize::from(b & 0x7F) * mult;
        if b & 0x80 == 0 {
            return Ok(Some((buf[0], value, 2 + i)));
        }
        mult *= 128;
    }
    Err(Error::Malformed("remaining length longer than 4 bytes".into()))
}

fn decode_ack(r: &mut Reader<'_>, proto: Protocol) -> Result<Ack, Error> {
    let packet_id = r.u16()?;
    let mut a = Ack::new(packet_id, 0);
    if proto.is_v5() && r.remaining() > 0 {
        a.reason = r.u8()?;
        if r.remaining() > 0 {
            a.properties = r.props()?;
        }
    }
    Ok(a)
}

fn decode_connect(r: &mut Reader<'_>) -> Result<Connect, Error> {
    let name = r.str()?;
    let level = r.u8()?;
    let protocol = match (name.as_str(), level) {
        ("MQTT", 4) => Protocol::V311,
        ("MQTT", 5) => Protocol::V5,
        _ => return Err(Error::Malformed(format!("unsupported protocol {name} level {level}"))),
    };
    let flags = r.u8()?;
    let keep_alive = r.u16()?;
    let properties = if protocol.is_v5() { r.props()? } else { Properties::new() };
    let client_id = r.str()?;
    let will = if flags & 0x04 != 0 {
        let wprops = if protocol.is_v5() { r.props()? } else { Properties::new() };
        let topic = r.str()?;
        let payload = r.bin()?;
        Some(Will { topic, payload, qos: (flags >> 3) & 3, retain: flags & 0x20 != 0, properties: wprops })
    } else {
        None
    };
    let username = if flags & 0x80 != 0 { Some(r.str()?) } else { None };
    let password = if flags & 0x40 != 0 { Some(r.bin()?) } else { None };
    Ok(Connect {
        protocol,
        client_id,
        clean_start: flags & 0x02 != 0,
        keep_alive,
        username,
        password,
        will,
        properties,
    })
}

/// Decode one packet whose fixed header and body are fully contained in `buf`.
///
/// `proto` selects the MQTT 5 layout for everything but CONNECT, which carries its own level.
pub fn decode_packet(first: u8, body: &[u8], proto: Protocol) -> Result<Packet, Error> {
    let mut r = Reader::new(body);
    let kind = first >> 4;
    let p = match kind {
        1 => Packet::Connect(decode_connect(&mut r)?),
        2 => {
            let session_present = r.u8()? & 1 == 1;
            let code = r.u8()?;
            let properties = if proto.is_v5() && r.remaining() > 0 { r.props()? } else { Properties::new() };
            Packet::ConnAck(ConnAck { session_present, code, properties })
        }
        3 => {
            let qos = (first >> 1) & 3;
            if qos == 3 {
                return Err(Error::Malformed("PUBLISH with QoS 3".into()));
            }
            let topic = r.str()?;
            let packet_id = if qos > 0 { Some(r.u16()?) } else { None };
            let properties = if proto.is_v5() { r.props()? } else { Properties::new() };
            Packet::Publish(Publish {
                dup: first & 0x08 != 0,
                qos,
                retain: first & 1 == 1,
                topic,
                packet_id,
                properties,
                payload: r.rest().to_vec(),
            })
        }
        4 => Packet::PubAck(decode_ack(&mut r, proto)?),
        5 => Packet::PubRec(decode_ack(&mut r, proto)?),
        6 => Packet::PubRel(decode_ack(&mut r, proto)?),
        7 => Packet::PubComp(decode_ack(&mut r, proto)?),
        8 => {
            let packet_id = r.u16()?;
            let properties = if proto.is_v5() { r.props()? } else { Properties::new() };
            let mut filters = Vec::new();
            while r.remaining() > 0 {
                let f = r.str()?;
                let o = r.u8()?;
                filters.push((f, o));
            }
            Packet::Subscribe(Subscribe { packet_id, properties, filters })
        }
        9 | 11 => {
            let packet_id = r.u16()?;
            let properties = if proto.is_v5() { r.props()? } else { Properties::new() };
            let codes = r.rest().to_vec();
            let s = SubAck { packet_id, properties, codes };
            if kind == 9 {
                Packet::SubAck(s)
            } else {
                Packet::UnsubAck(s)
            }
        }
        10 => {
            let packet_id = r.u16()?;
            let properties = if proto.is_v5() { r.props()? } else { Properties::new() };
            let mut filters = Vec::new();
            while r.remaining() > 0 {
                filters.push(r.str()?);
            }
            Packet::Unsubscribe(Unsubscribe { packet_id, properties, filters })
        }
        12 => Packet::PingReq,
        13 => Packet::PingResp,
        14 | 15 => {
            let reason = if r.remaining() > 0 { r.u8()? } else { 0 };
            let properties = if proto.is_v5() && r.remaining() > 0 { r.props()? } else { Properties::new() };
            let d = Disconnect { reason, properties };
            if kind == 14 {
                Packet::Disconnect(d)
            } else {
                Packet::Auth(d)
            }
        }
        other => return Err(Error::Malformed(format!("reserved packet type {other}"))),
    };
    Ok(p)
}

/// Try to decode one packet from the front of `buf`.
///
/// Returns `Ok(None)` when more bytes are needed, or `(packet, consumed)` on success. Packets
/// larger than `max_len` are rejected so a hostile broker cannot make the auditor buffer
/// unbounded data.
pub fn decode(buf: &[u8], proto: Protocol, max_len: usize) -> Result<Option<(Packet, usize)>, Error> {
    let Some((first, len, hdr)) = peek_header(buf)? else {
        return Ok(None);
    };
    if len > max_len {
        return Err(Error::TooLarge(len));
    }
    if buf.len() < hdr + len {
        return Ok(None);
    }
    let p = decode_packet(first, &buf[hdr..hdr + len], proto)?;
    Ok(Some((p, hdr + len)))
}

/// MQTT 3.1.1 CONNACK return codes and MQTT 5 reason codes, for evidence text.
pub fn reason_text(code: u8, proto: Protocol) -> &'static str {
    if !proto.is_v5() {
        return match code {
            0 => "accepted",
            1 => "unacceptable protocol version",
            2 => "identifier rejected",
            3 => "server unavailable",
            4 => "bad user name or password",
            5 => "not authorized",
            _ => "unknown",
        };
    }
    match code {
        0x00 => "success",
        0x01 => "granted QoS 1",
        0x02 => "granted QoS 2",
        0x04 => "disconnect with will message",
        0x10 => "no matching subscribers",
        0x11 => "no subscription existed",
        0x80 => "unspecified error",
        0x81 => "malformed packet",
        0x82 => "protocol error",
        0x83 => "implementation specific error",
        0x84 => "unsupported protocol version",
        0x85 => "client identifier not valid",
        0x86 => "bad user name or password",
        0x87 => "not authorized",
        0x88 => "server unavailable",
        0x89 => "server busy",
        0x8A => "banned",
        0x8B => "server shutting down",
        0x8C => "bad authentication method",
        0x8D => "keep alive timeout",
        0x8E => "session taken over",
        0x8F => "topic filter invalid",
        0x90 => "topic name invalid",
        0x91 => "packet identifier in use",
        0x93 => "receive maximum exceeded",
        0x94 => "topic alias invalid",
        0x95 => "packet too large",
        0x96 => "message rate too high",
        0x97 => "quota exceeded",
        0x98 => "administrative action",
        0x99 => "payload format invalid",
        0x9A => "retain not supported",
        0x9B => "QoS not supported",
        0x9C => "use another server",
        0x9D => "server moved",
        0x9E => "shared subscriptions not supported",
        0x9F => "connection rate exceeded",
        0xA0 => "maximum connect time",
        0xA1 => "subscription identifiers not supported",
        0xA2 => "wildcard subscriptions not supported",
        _ => "unknown",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn roundtrip(p: Packet, proto: Protocol) {
        let bytes = encode(&p, proto);
        let (back, used) = decode(&bytes, proto, 1 << 20).unwrap().unwrap();
        assert_eq!(used, bytes.len());
        assert_eq!(back, p);
    }

    #[test]
    fn varint_boundaries() {
        for v in [0u32, 127, 128, 16_383, 16_384, 2_097_151, 2_097_152, 268_435_455] {
            let mut out = Vec::new();
            put_varint(&mut out, v);
            let mut r = Reader::new(&out);
            assert_eq!(r.varint().unwrap(), v);
        }
    }

    #[test]
    fn connect_roundtrip_both_versions() {
        for proto in [Protocol::V311, Protocol::V5] {
            let props = if proto.is_v5() {
                Properties::new().with(prop::SESSION_EXPIRY, PropValue::U32(0))
            } else {
                Properties::new()
            };
            roundtrip(
                Packet::Connect(Connect {
                    protocol: proto,
                    client_id: "brokr-1".into(),
                    clean_start: true,
                    keep_alive: 30,
                    username: Some("u".into()),
                    password: Some(b"p".to_vec()),
                    will: None,
                    properties: props,
                }),
                proto,
            );
        }
    }

    #[test]
    fn connack_v5_properties() {
        let p = Packet::ConnAck(ConnAck {
            session_present: false,
            code: 0,
            properties: Properties::new()
                .with(prop::MAXIMUM_PACKET_SIZE, PropValue::U32(1024))
                .with(prop::MAXIMUM_QOS, PropValue::Byte(1))
                .with(prop::USER_PROPERTY, PropValue::Pair("a".into(), "b".into())),
        });
        roundtrip(p.clone(), Protocol::V5);
        if let Packet::ConnAck(c) = p {
            assert_eq!(c.properties.num(prop::MAXIMUM_PACKET_SIZE), Some(1024));
        }
    }

    #[test]
    fn publish_subscribe_roundtrip() {
        for proto in [Protocol::V311, Protocol::V5] {
            roundtrip(
                Packet::Publish(Publish {
                    dup: false,
                    qos: 1,
                    retain: true,
                    topic: "a/b".into(),
                    packet_id: Some(7),
                    properties: Properties::new(),
                    payload: b"hello".to_vec(),
                }),
                proto,
            );
            roundtrip(
                Packet::Subscribe(Subscribe {
                    packet_id: 3,
                    properties: Properties::new(),
                    filters: vec![("#".into(), 0), ("$SYS/#".into(), 1)],
                }),
                proto,
            );
            roundtrip(
                Packet::SubAck(SubAck { packet_id: 3, properties: Properties::new(), codes: vec![0, 0x80] }),
                proto,
            );
        }
    }

    #[test]
    fn v5_acks_and_disconnect() {
        roundtrip(Packet::PubAck(Ack::new(9, 0x87)), Protocol::V5);
        roundtrip(Packet::PubAck(Ack::new(9, 0)), Protocol::V311);
        roundtrip(Packet::Disconnect(Disconnect { reason: 0x8E, properties: Properties::new() }), Protocol::V5);
    }

    #[test]
    fn rejects_oversized_and_truncated() {
        let big = encode(
            &Packet::Publish(Publish {
                dup: false,
                qos: 0,
                retain: false,
                topic: "t".into(),
                packet_id: None,
                properties: Properties::new(),
                payload: vec![0; 2048],
            }),
            Protocol::V311,
        );
        assert!(matches!(decode(&big, Protocol::V311, 1024), Err(Error::TooLarge(_))));
        assert!(decode(&big[..10], Protocol::V311, 1 << 20).unwrap().is_none());
        assert!(decode(&[0x30, 0xFF, 0xFF, 0xFF, 0xFF, 0x01], Protocol::V311, 1 << 30).is_err());
    }
}
