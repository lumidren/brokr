<div align="center">

# brokr

**Point it at an MQTT broker you own. Get back what's misconfigured, the evidence, and the exact fix.**

[![ci](https://github.com/lumidren/brokr/actions/workflows/ci.yml/badge.svg)](https://github.com/lumidren/brokr/actions/workflows/ci.yml)
[![release](https://img.shields.io/github/v/release/lumidren/brokr?sort=semver)](https://github.com/lumidren/brokr/releases)
[![license](https://img.shields.io/github/license/lumidren/brokr)](LICENSE)

<img src="docs/assets/scan.svg" alt="brokr scanning a deliberately misconfigured Mosquitto 2.0.15 in the CI lab (excerpt of real output)" width="100%">

<sub>Excerpt of a real CI lab scan, full output in <a href="docs/assets/scan-full.txt">docs/assets/scan-full.txt</a>.</sub>

</div>

brokr is a single-binary security auditor for **Mosquitto**, **EMQX 5.x** and **HiveMQ CE**. It
runs 18 live checks against a broker (TLS, authentication, authorization, DoS surface) and 10
offline lint rules against its config, then reports each finding with severity, wire-level
evidence, a concrete fix per broker and references. Output goes to your terminal, JSON, Markdown
or SARIF for GitHub code scanning.

```text
brokr scan mqtts://broker.example.com:8883 --ca ca.pem
```

It is built for brokers you own or are authorized to test: passive by default, active probes only
behind `--i-am-authorized`, at most 20 connections per scan, no fuzzing and no credential guessing
([safety rules](#safety-rules)).

---

## Contents

[Why](#why) · [What it checks](#what-it-checks) · [Quickstart](#quickstart) ·
[GitHub Action and SARIF](#github-action-and-sarif) · [Lab results](#lab-results) ·
[How it works](#how-it-works) · [Hardening guides](#hardening-guides) ·
[Safety rules](#safety-rules) · [Threat model of the tool itself](#threat-model-of-the-tool-itself) ·
[Roadmap](#roadmap)

## Why

MQTT brokers sit between thousands of devices and the backend, and their failure modes are quiet: a
broker with anonymous access, a `#` grant or a self-signed certificate keeps working, so nobody
notices. Generic TLS scanners stop at the handshake and generic config checkers don't speak HOCON or
`mosquitto.conf`. brokr asks the broker questions only MQTT can answer: *does this identity get a
SUBACK for `#`? does a retained write on a read-only topic stick? does a second identity kick the
first one off its client id?*

Two of its lint rules come straight from bugs in my
[IronMesh](https://github.com/lumidren/IronMesh-IoT-security-framework) IoT platform, which runs EMQX 5.8:

**The env override that never arrived.** IronMesh passed the auth-hook token to EMQX as
`EMQX_AUTHENTICATION__1__HEADERS__X-IRONMESH-HOOK-TOKEN`. Hyphens aren't valid in environment
variable names, so the variable never reached EMQX. EMQX kept the placeholder from `emqx.conf`
and every hook call came back 401. The fix was to set the whole map in one valid variable
([867606b](https://github.com/lumidren/IronMesh-IoT-security-framework/commit/867606b),
[c2cdd48](https://github.com/lumidren/IronMesh-IoT-security-framework/commit/c2cdd48)). Run
against IronMesh's compose file from before that fix, `brokr lint` finds all three:

```text
 MEDIUM   BRK-LINT-006  EMQX env override name is not a valid environment variable  docker-compose.yml:409
          - EMQX_AUTHENTICATION__1__HEADERS__X-IRONMESH-HOOK-TOKEN is not a valid environment variable name
            ("X-IRONMESH-HOOK-TOKEN" contains characters outside [A-Za-z0-9_]); EMQX never sees it
          fix: Override the whole map in one valid variable:
               EMQX_AUTHENTICATION__1__HEADERS='{"x-ironmesh-hook-token": "..."}' (include every other key of that map too).
 MEDIUM   BRK-LINT-006  ...  docker-compose.yml:410   (EMQX_AUTHORIZATION__SOURCES__1__HEADERS__X-IRONMESH-HOOK-TOKEN)
 MEDIUM   BRK-LINT-006  ...  docker-compose.yml:413   (EMQX_ACTIONS__HTTP__IRONMESH_AUTH_EVENTS__PARAMETERS__HEADERS__X-...)
```

**`${cert_pem}` is not PEM.** EMQX 5.8 renders the `${cert_pem}` placeholder in an HTTP authn
body as base64 of the DER certificate, with no `-----BEGIN` armour. A hook that only parses PEM
blocks denies every client that presents a certificate
([82ef31a](https://github.com/lumidren/IronMesh-IoT-security-framework/commit/82ef31a)). brokr
flags every `${cert_pem}` template (`BRK-LINT-007`) so the hook gets tested against what EMQX
actually sends.

Building brokr's own lab turned up a third one. Mosquitto 2.0 treats `max_qos` as a per-listener
option, so `max_qos 1` placed above the first `listener` line silently configures the *default*
listener: plaintext on `0.0.0.0:1883`. The hardened lab broker died with `Error: Address in use`
because of it. `BRK-LINT-004` now reports listener options above the first listener.

## What it checks

`passive` checks connect, subscribe and read. `active` checks write to the broker and only run
with `--i-am-authorized`. `lint` rules run offline on files. Severity is the default; some checks
raise or lower it per finding (an expiring certificate is medium, an expired one high, and a
version with a CVSS 9.8 CVE is critical).

| ID | Severity | Mode | What it catches | Fix |
|---|---|---|---|---|
| `BRK-TLS-001` | high | passive | An unencrypted MQTT (1883) or MQTT-over-WebSocket (8083) listener answers next to the TLS one, or the scanned listener itself is plaintext. | Disable plaintext listeners, or bind them to loopback for local tooling only. |
| `BRK-TLS-002` | high | passive | The TLS listener completes a ServerHello for TLS 1.0 or TLS 1.1. | Allow only TLS 1.2 and 1.3 (RFC 8996). |
| `BRK-TLS-003` | high | passive | NULL, EXPORT, anonymous, RC4, DES or 3DES suite picked (high), or static RSA without forward secrecy (medium). | ECDHE + AEAD suites only for TLS 1.2. |
| `BRK-TLS-004` | high | passive | With `--expect-mtls`: a client without a certificate gets through TLS and receives a CONNACK. | Require and verify client certificates. |
| `BRK-TLS-005` | high | passive | Server certificate expired / not yet valid, expiring within 30 days (medium), wrong host name, self-signed or untrusted. | A CA-issued certificate for the broker's DNS name, renewed automatically. |
| `BRK-TLS-006` | info | passive | ALPN `mqtt` offered but not selected. | Negotiate ALPN `mqtt` where MQTT shares port 443. |
| `BRK-AUTH-001` | high | passive | CONNECT with no user name, password or client certificate is accepted. | Require authentication on every listener. |
| `BRK-AUTH-002` | medium | passive | The identity may connect with an arbitrary client id and the broker keeps it. | Bind client ids to identities. |
| `BRK-AUTH-003` | high | active | Identity 1 connects with identity 2's client id and kicks identity 2's live session. | Only the owner of a client id may take over its session. |
| `BRK-ACL-001` | high | passive | Subscribe to `#` granted. | Per-identity namespaces, deny `#`. |
| `BRK-ACL-002` | medium | passive | `$SYS/#` readable: medium when content arrives, low when only the grant is visible. | Deny `$SYS/#` except to monitoring. |
| `BRK-ACL-003` | high | active | With `--namespace-template`: publish into another client's namespace accepted. | Scope write ACLs with `%u` / `${username}`. |
| `BRK-ACL-004` | medium | passive | `$share/<group>/...` allowed for a non-service identity. | Shared subscriptions for service identities only. |
| `BRK-ACL-005` | high | active | With `--read-only-topic`: a retained write on a read-only topic is stored. | Separate read and write grants. |
| `BRK-CFG-001` | medium | active | One PUBLISH just over 1 MiB is accepted. | Cap the maximum packet size. |
| `BRK-CFG-002` | info | passive | With `--policy-max-qos`: the broker accepts client publishes above policy (CONNACK Maximum QoS). | Cap the maximum QoS. |
| `BRK-CFG-003` | high | passive | Retained payloads contain credentials, keys or tokens (patterns + entropy, redacted). | Rotate, clear the retained message. |
| `BRK-CFG-004` | low | passive | `$SYS` reveals the broker version; takes the severity of matching CVEs from a bundled NVD extract. | Hide `$SYS`, upgrade. |
| `BRK-LINT-001` | high | lint | Mosquitto `allow_anonymous true`; EMQX with no enabled authenticator or `enable_authn = false`. | Configure an authenticator. |
| `BRK-LINT-002` | medium | lint | TLS listener without `require_certificate true` / `verify_peer` + `fail_if_no_peer_cert`. | Require client certificates. |
| `BRK-LINT-003` | high | lint | ACL grants on `#`, EMQX `{allow, all}.`, or authenticated clients with no ACL. | Deny by default, placeholders per identity. |
| `BRK-LINT-004` | high | lint | Plaintext listener on a non-loopback address, including the implicit default listener. | TLS listeners only. |
| `BRK-LINT-005` | high | lint | `tls_version tlsv1.1`, `versions` with TLS 1.0/1.1, `@SECLEVEL=0`. | TLS 1.2 and 1.3 only. |
| `BRK-LINT-006` | medium | lint | `EMQX_*` override whose name is not a valid environment variable. | Override the whole map in one variable. |
| `BRK-LINT-007` | info | lint | HTTP authn/authz body sends `${cert_pem}` (base64 DER in EMQX 5.8). | Accept PEM and bare base64 DER. |
| `BRK-LINT-008` | low | lint | Mosquitto without `max_packet_size`, EMQX `max_packet_size` above 1MB. | Cap the packet size. |
| `BRK-LINT-009` | medium | lint | EMQX `authorization.no_match = allow` (the default). | `no_match = deny`. |
| `BRK-LINT-010` | high | lint | EMQX `node.cookie = emqxsecretcookie` or `dashboard.default_password = public`. | Secrets from a secret store. |

The full text (with per-broker fixes and references) is in [docs/checks.md](docs/checks.md) and
`brokr checks`. Both are generated from one catalogue in
[`catalog.rs`](crates/brokr-core/src/catalog.rs), and CI fails if they drift apart.

## Quickstart

**Binary.** Download the archive for your platform from
[Releases](https://github.com/lumidren/brokr/releases) (Linux x64/arm64, macOS arm64/x64,
Windows x64) and check it against `SHA256SUMS`:

```sh
curl -sSfLO https://github.com/lumidren/brokr/releases/latest/download/brokr-x86_64-unknown-linux-gnu.tar.gz
curl -sSfLO https://github.com/lumidren/brokr/releases/latest/download/SHA256SUMS
sha256sum --ignore-missing -c SHA256SUMS && tar xzf brokr-x86_64-unknown-linux-gnu.tar.gz
```

**From source** (Rust stable):

```sh
cargo install --locked --git https://github.com/lumidren/brokr brokr-cli
```

**First scan.** Passive mode reads only. It needs the broker URL and, for a private CA, the CA file:

```sh
brokr scan mqtts://broker.example.com:8883 --ca ca.pem
```

**Full audit** with two low-privilege test identities you own, the namespace layout of your
devices and a topic identity 1 may only read:

```sh
export BROKR_PW1=... BROKR_PW2=...
brokr scan mqtts://broker.example.com:8883 --ca ca.pem --expect-mtls \
  --cert alice.pem --key alice.key --username alice --password-env BROKR_PW1 --client-id alice \
  --username2 bob --password2-env BROKR_PW2 --client-id2 bob --cert2 bob.pem --key2 bob.key \
  --namespace-template 'devices/{username}/#' --read-only-topic config/alice --policy-max-qos 1 \
  --i-am-authorized --write sarif=brokr.sarif --write markdown=brokr.md
```

**Lint configs offline:**

```sh
brokr lint mosquitto.conf emqx.conf docker-compose.yml k8s/emqx.yaml   # kinds detected from name and content
brokr lint --env                                                       # EMQX_* variables of this shell
```

Exit codes: `0` nothing at or above `--fail-on` (default `high`), `1` findings at or above it, `2`
tool error (unreachable target, unreadable file). Formats: `--format table|json|sarif|markdown`,
or `--write FORMAT=PATH` (repeatable) to get several from one scan.

## GitHub Action and SARIF

```yaml
permissions:
  contents: read
  security-events: write
steps:
  - uses: actions/checkout@v5
  - uses: lumidren/brokr@v0.1.0
    env:
      BROKR_PASSWORD: ${{ secrets.BROKR_PASSWORD }}
    with:
      target: mqtts://broker.example.com:8883
      args: --ca ci/ca.pem --username ci-probe --password-env BROKR_PASSWORD
      fail-on: high
  # Or lint configs on every pull request:
  - uses: lumidren/brokr@v0.1.0
    with:
      command: lint
      files: deploy/mosquitto.conf deploy/emqx.conf deploy/docker-compose.yml
```

The action downloads the release binary, checks it against `SHA256SUMS`, runs brokr, writes the
Markdown report to the job summary, uploads SARIF to code scanning, and only then fails the job if
needed. `version: source` builds the action's own checkout instead; this repository's CI uses that
to lint the lab's bad configs on every push. Here are those alerts in code scanning: the finding
sits on the exact line, with the fix and rule id.

<img src="docs/assets/sarif-alert.jpg" alt="GitHub code scanning alert raised by brokr: EMQX default node cookie on emqx.conf line 6" width="100%">

Each SARIF rule carries a `security-severity`, so GitHub ranks alerts, plus help text with the fix
for every broker. Live-scan findings have no source line, so they point at the workflow file that
ran the scan (`--sarif-anchor`). `partialFingerprints` ignore digits (timings, counts), so a re-scan
updates an alert instead of opening a duplicate.

## Lab results

The integration lab ([`lab/`](lab)) runs in GitHub Actions on every push, since Docker isn't part of
the development machine. It starts five brokers, provisions users, ACLs and retained messages
(including a Wi-Fi password on `site/3/wifi`), scans each one with the same flags, and fails CI
unless every broker reports exactly the finding ids in [`lab/golden/`](lab/golden) and the hardened
brokers have no high or critical finding.

| Broker | Config | Findings | Critical + high | Medium | Low | Info | Checks passed | Connections | Scan time |
|---|---|---|---|---|---|---|---|---|---|
| Mosquitto 2.0.15 | [bad](lab/mosquitto/bad/mosquitto.conf) | 18 | 12 | 4 | 0 | 2 | 0 | 15 | 10.6 s |
| Mosquitto 2.0.23 | [hardened](lab/mosquitto/hardened/mosquitto.conf) (dynsec, mTLS) | 1 | **0** | 0 | 0 | 1 | 17 | 15 | 8.8 s |
| EMQX 5.8.9 | [bad](lab/emqx/bad/emqx.conf) | 17 | 10 | 5 | 0 | 2 | 1 | 15 | 10.4 s |
| EMQX 5.8.9 | [hardened](lab/emqx/hardened/emqx.conf) (mTLS, CN-bound ids) | 1 | **0** | 0 | 0 | 1 | 17 | 15 | 11.4 s |
| HiveMQ CE 2025.5 | defaults | 12 | 7 | 3 | 1 | 1 | 1 | 9 | 8.9 s |

<sub>From CI run [47690268563](https://github.com/lumidren/brokr/actions/runs/47690268563): every
check enabled, active probes on, a 4 s listen window. The only finding on the hardened brokers is the
informational `BRK-TLS-006` (neither negotiates ALPN). HiveMQ CE skips the five TLS checks because
its default listener is plaintext.</sub>

Things the lab taught the tool, each recorded in the golden files' `notes`:

- **EMQX rewrites client ids silently.** With `peer_cert_as_clientid = cn`, EMQX accepts any
  requested client id, replaces it with the certificate CN, and doesn't send an Assigned Client
  Identifier. A naive "connect with a foreign id" test calls that unbound. brokr now holds a
  session on the identity's own id first: if the foreign-id CONNECT takes that session over, the
  id was rewritten and the binding holds.
- **EMQX grants QoS 2 subscriptions while capping publishes at QoS 1.** On MQTT 5, brokr judges
  the policy by CONNACK Maximum QoS, which is what the broker accepts, and only notes the SUBACK.
- **EMQX publishes `$SYS` every 30 to 60 s and doesn't retain it.** A short listen window often
  sees no version, so `BRK-CFG-004` can't fire there, while the `$SYS/#` grant itself is still
  reported (`BRK-ACL-002`, low or medium). Use `--listen 65` to catch the version too.
- **`openssl req -x509` makes a CA certificate.** WebPKI rejects it as `CaUsedAsEndEntity`
  rather than "unknown issuer". An early build then called the lab's self-signed cert "pinned".
  It is now reported as untrusted, with the reason spelled out.

## How it works

```mermaid
flowchart LR
  CLI["brokr-cli<br/>scan · lint · checks · docs"] --> CORE["brokr-core<br/>catalogue · engine · 18 checks<br/>table · JSON · SARIF · Markdown"]
  CLI --> LINT["brokr-lint<br/>HOCON reader · mosquitto.conf<br/>ACL files · EMQX_* env"]
  LINT --> CORE
  CORE --> MQTT["brokr-mqtt<br/>MQTT 3.1.1/5 codec · client<br/>rustls + recording verifier<br/>raw ClientHello probes"]
  MQTT -- "≤ 20 TCP connections<br/>rate limited" --> B[("broker")]
```

- **Own MQTT codec instead of a client library.** An auditor needs what libraries hide: v5
  reason codes on PUBACK and SUBACK, CONNACK properties (Maximum Packet Size, Maximum QoS, Shared
  Subscription Available, Assigned Client Identifier), and the exact DISCONNECT that ends a
  session (`0x8E session taken over`, `0x95 packet too large`). `brokr-mqtt` encodes and decodes
  every control packet in both directions, so the same code also drives the in-process fake
  broker the unit tests use.
- **TLS twice.** rustls (ring provider) runs the real handshake through a *recording verifier*:
  it runs WebPKI, keeps the chain and the error, and lets the handshake finish so a broken
  certificate becomes evidence instead of an exception. Credentials are never sent on such a
  connection unless you pass `--insecure`. rustls rightly refuses TLS 1.0/1.1 and broken suites,
  so `BRK-TLS-002/003` hand-build one ClientHello per question, read the ServerHello or alert, and
  hang up before any key exchange, the way sslscan does.
- **Shared observations.** Several checks read the same facts, so the engine collects them once:
  one anonymous probe (TLS handshake without a client certificate, then a bare CONNECT) answers
  TLS-004/005/006 and AUTH-001, and one read session (subscribe `#`, `$SYS/#`, a `$share` and a
  QoS-2 probe, listen, unsubscribe) answers ACL-001/002/004 and CFG-002/003/004. That keeps a
  full scan at 15 connections, under the hard ceiling of 20.
- **Checks are small.** Each implements `id()`, `title()`, `severity()`, `requires_active()` and
  `run(ctx) -> Result<Vec<Finding>, Skip>`. Metadata comes from the catalogue, so the README table,
  `docs/`, SARIF rules and hardening guides can't drift.
- **Tested without Docker.** 63 unit and integration tests run against `fake-broker`, an
  in-process MQTT broker with switches for every misconfiguration (anonymous access, ACLs with
  `%u`/`%c`, cross-identity takeover, client-id rewriting, packet limits, `$SYS`, TLS with rcgen
  certificates, canned legacy ServerHellos). They run on Linux, macOS and Windows; the Docker lab
  checks the same behaviour against the real brokers.

## Hardening guides

Generated from the same remediation texts (`brokr docs`):
[Mosquitto](docs/hardening/mosquitto.md) · [EMQX](docs/hardening/emqx.md) ·
[HiveMQ CE](docs/hardening/hivemq.md). The lab's
[hardened Mosquitto](lab/mosquitto/hardened/mosquitto.conf) and
[hardened EMQX](lab/emqx/hardened/emqx.conf) configs are worked examples that pass every check.

## Safety rules

Enforced in code, not just documented:

- **Authorized use only.** The first run prints a one-line notice. Active probes (publish into
  another namespace, retained write, oversize packet, session takeover) need `--i-am-authorized`;
  without it they are listed as skipped.
- **Bounded.** At most 20 TCP connections per scan (`--max-connections` can only lower it),
  opened no faster than `--rate` (default 4/s). One oversize packet, no floods, no fuzzing.
- **No credential guessing, ever.** brokr only uses credentials you pass, reads passwords from
  environment variables (`--password-env`), and withholds them over plaintext or unverified TLS
  unless you pass `--insecure`.
- **Cleans up.** Probe topics carry a random per-scan segment. The retained-write test restores
  the topic's original retained value, or clears its own. Subscriptions are removed and sessions
  closed with DISCONNECT. The shared-subscription probe uses its own random group, so it never
  joins (or steals from) a real consumer group. The client-id probe uses a random id, so it can't
  kick a real device. The takeover test only kicks identity 2's own session.

## Threat model of the tool itself

| Threat | Mitigation | Residual risk |
|---|---|---|
| A fake broker (or MITM) harvests the test credentials | Credentials withheld over plaintext and over TLS whose certificate didn't verify; passwords from env, redacted in debug output | `--insecure` turns this off on purpose |
| A hostile broker attacks the scanner | Incoming packets capped at 4 MiB, TLS server flight at 64 KiB, a timeout on every read, bounded inboxes, payloads not stored, `#![forbid(unsafe_code)]` in every crate | A broker can still waste the scan's time budget |
| The scan disturbs production | Passive by default; active probes opt-in; 20-connection ceiling; rate limit; one oversize packet; retained values restored | Subscribing to `#` on a busy broker pulls up to 2,000 messages during the listen window; a restored retained message loses its MQTT 5 properties |
| Reports leak secrets | Secret matches shown as first 4 characters + length; payloads never printed | Topic names appear in evidence and in uploaded SARIF |
| Supply chain | `Cargo.lock` committed; `cargo audit` + `cargo deny` in CI; release `SHA256SUMS` checked by the action | No signed artifacts yet (see roadmap) |
| Misuse against third parties | Authorization flag, notice, no guessing; client ids start with `brokr-` so operators can spot scans in their logs | A determined attacker could fork the code |

## Roadmap

- Scan targets over WebSocket (`wss://`) and ALPN-multiplexed port 443
- Profiles for VerneMQ, NanoMQ, RabbitMQ MQTT and AWS IoT Core
- HiveMQ `config.xml` lint
- Per-result severity in SARIF (GitHub ranks by rule today)
- `brokr diff` between two scans, for drift alerts
- Signed release artifacts (GitHub artifact attestations)

## License

[Apache-2.0](LICENSE). CVE data in
[`crates/brokr-core/data/cves.json`](crates/brokr-core/data/cves.json) comes from the
[NVD API](https://nvd.nist.gov/developers) (rebuild with `python tools/nvd_sync.py`).
