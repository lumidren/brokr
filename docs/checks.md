| ID | Severity | Mode | What it catches | Fix |
|---|---|---|---|---|
| `BRK-TLS-001` | high | passive | An unencrypted MQTT (1883) or MQTT-over-WebSocket (8083) listener answers next to the TLS one, or the scanned listener itself is plaintext. | Disable plaintext listeners, or bind them to loopback for local tooling only; every remote client should use TLS. |
| `BRK-TLS-002` | high | passive | The TLS listener completes a ServerHello for TLS 1.0 or TLS 1.1. | Allow only TLS 1.2 and 1.3 (RFC 8996 deprecates TLS 1.0 and 1.1). |
