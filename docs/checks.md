| ID | Severity | Mode | What it catches | Fix |
|---|---|---|---|---|
| `BRK-TLS-001` | high | passive | An unencrypted MQTT (1883) or MQTT-over-WebSocket (8083) listener answers next to the TLS one, or the scanned listener itself is plaintext. | Disable plaintext listeners, or bind them to loopback for local tooling only; every remote client should use TLS. |
