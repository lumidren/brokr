//! WebSocket upgrade probe for plaintext MQTT-over-WebSocket listeners (usually port 8083).

use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::timeout;

use crate::Error;

/// Result of an HTTP upgrade request with `Sec-WebSocket-Protocol: mqtt`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WsResult {
    /// `101 Switching Protocols`: the listener speaks MQTT over plaintext WebSocket.
    Upgraded(String),
    /// Some other HTTP answer (status line).
    Http(String),
    /// Not HTTP, or no answer.
    NoAnswer(String),
}

pub async fn probe(mut tcp: TcpStream, host: &str, path: &str, wait: Duration) -> Result<WsResult, Error> {
    // A fixed key is fine: the probe never completes the WebSocket handshake.
    let req = format!(
        "GET {path} HTTP/1.1\r\nHost: {host}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\
         Sec-WebSocket-Key: YnJva3ItcHJvYmUtMDAwMQ==\r\nSec-WebSocket-Version: 13\r\n\
         Sec-WebSocket-Protocol: mqtt\r\nUser-Agent: brokr\r\n\r\n"
    );
    tcp.write_all(req.as_bytes()).await?;
    let mut buf = vec![0u8; 1024];
    let n = match timeout(wait, tcp.read(&mut buf)).await {
        Err(_) => return Ok(WsResult::NoAnswer("no answer before timeout".into())),
        Ok(Err(e)) => return Ok(WsResult::NoAnswer(e.to_string())),
        Ok(Ok(n)) => n,
    };
    let _ = tcp.shutdown().await;
    let text = String::from_utf8_lossy(&buf[..n]);
    let status = text.lines().next().unwrap_or("").trim().to_string();
    if !status.starts_with("HTTP/") {
        return Ok(WsResult::NoAnswer("answer is not HTTP".into()));
    }
    if status.split_whitespace().nth(1) == Some("101") {
        Ok(WsResult::Upgraded(status))
    } else {
        Ok(WsResult::Http(status))
    }
}
