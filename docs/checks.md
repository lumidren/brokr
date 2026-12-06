| ID | Severity | Mode | What it catches | Fix |
|---|---|---|---|---|
| `BRK-TLS-001` | high | passive | An unencrypted MQTT (1883) or MQTT-over-WebSocket (8083) listener answers next to the TLS one, or the scanned listener itself is plaintext. | Disable plaintext listeners, or bind them to loopback for local tooling only; every remote client should use TLS. |
| `BRK-TLS-002` | high | passive | The TLS listener completes a ServerHello for TLS 1.0 or TLS 1.1. | Allow only TLS 1.2 and 1.3 (RFC 8996 deprecates TLS 1.0 and 1.1). |
| `BRK-TLS-003` | high | passive | The listener picks a NULL, EXPORT, anonymous, RC4, DES or 3DES suite (high), or a static-RSA suite without forward secrecy (medium). | Offer only ECDHE suites with AEAD ciphers (AES-GCM, ChaCha20-Poly1305) for TLS 1.2; TLS 1.3 suites are all fine. |
| `BRK-TLS-004` | high | passive | With `--expect-mtls`: a client without a certificate completes the TLS handshake and gets a CONNACK. | Require and verify client certificates on the device listener. |
| `BRK-TLS-005` | high | passive | The server certificate is expired or not yet valid, expires within 30 days (medium), does not match the host name, or is self-signed / from an untrusted issuer. | Serve a certificate from a CA your clients pin, with the broker's DNS name in subjectAltName, and automate renewal well before expiry. |
