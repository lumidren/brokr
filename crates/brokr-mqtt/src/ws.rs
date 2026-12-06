//! WebSocket upgrade probe for plaintext MQTT-over-WebSocket listeners (usually port 8083).

use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::timeout;

use crate::Error;

