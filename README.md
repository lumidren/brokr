<div align="center">

<img src="docs/assets/banner.svg" width="100%" alt="brokr: your MQTT broker says it's secure. brokr asks it." />

<p>
  <a href="https://github.com/lumidren/brokr/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/lumidren/brokr/ci.yml?branch=main&style=for-the-badge&label=CI&color=38BDAE" alt="CI" /></a>
  <a href="https://github.com/lumidren/brokr/releases"><img src="https://img.shields.io/github/v/release/lumidren/brokr?style=for-the-badge&color=38BDAE" alt="release" /></a>
  <img src="https://img.shields.io/badge/Rust-unsafe--free-0B0F14?style=for-the-badge&logo=rust&logoColor=white" alt="Rust, no unsafe" />
  <img src="https://img.shields.io/badge/SARIF-code%20scanning-0B0F14?style=for-the-badge&logo=github" alt="SARIF" />
  <a href="LICENSE"><img src="https://img.shields.io/github/license/lumidren/brokr?style=for-the-badge&color=0B0F14" alt="license" /></a>
</p>

<img src="docs/assets/scan.svg" width="100%" alt="brokr tearing through a deliberately misconfigured Mosquitto 2.0.15 in the CI lab (excerpt of real output)" />

<sub>Real output from the CI lab, not a mock-up. Full transcript: <a href="docs/assets/scan-full.txt">scan-full.txt</a>.</sub>

</div>

## 🧨 Your broker is lying to you

A broker with anonymous access, a `#` grant and a self-signed certificate **keeps working**. That's
the problem: nothing breaks, so nobody looks. TLS scanners stop at the handshake. Config linters
don't speak HOCON. Pentest checklists say "check the ACLs" and leave you to work out how.

**brokr asks the broker what only MQTT can answer.** Does this identity get a SUBACK for `#`? Does a
retained write on a read-only topic actually stick? Will a second identity kick the first one off
its client id? Then it hands you the evidence, the severity and the exact fix for **Mosquitto,
EMQX 5 and HiveMQ CE**, in your terminal, as JSON or Markdown, or as SARIF straight into GitHub code
scanning.

One binary. Around ten seconds. No Docker, no Python, no agent.

<img src="docs/assets/receipts.svg" width="100%" alt="The receipts: 18 live checks, 10 lint rules, 5 real brokers in CI, 0 high findings on hardened brokers, 15 of 20 connections per full scan, about 10 seconds per scan, 63 tests, 0 lines of unsafe Rust" />

## 🩸 Born from real bugs

These aren't hypotheticals. Each of these bit [IronMesh](https://github.com/lumidren/IronMesh-IoT-security-framework),
my EMQX-based IoT platform, or brokr's own lab, and each one is now a rule.

| The bug | What actually happened | brokr now says |
|---|---|---|
| 🔑 **The env var that never arrived** | `EMQX_AUTHENTICATION__1__HEADERS__X-IRONMESH-HOOK-TOKEN` has hyphens, so it isn't a valid env var name. The OS dropped it, EMQX kept the placeholder, and every hook call got a 401 ([867606b](https://github.com/lumidren/IronMesh-IoT-security-framework/commit/867606b)). | `BRK-LINT-006` flags all three variables in the pre-fix compose file, lines 409, 410 and 413, and writes the whole-map fix for you |
| 📜 **`${cert_pem}` is not PEM** | EMQX 5.8 renders it as base64 DER with no `-----BEGIN` armour. A PEM-only hook denied every certificate client ([82ef31a](https://github.com/lumidren/IronMesh-IoT-security-framework/commit/82ef31a)). | `BRK-LINT-007` flags every `${cert_pem}` template |
| 👻 **The listener nobody wrote** | `max_qos` is a *per-listener* option in Mosquitto 2.0. Put it above the first `listener` and Mosquitto opens a plaintext default listener on `0.0.0.0:1883`. brokr's hardened lab broker died with `Address in use`. | `BRK-LINT-004` reports listener options above the first listener |

```text
$ brokr lint docker-compose.yml          # IronMesh, before the fix
 MEDIUM   BRK-LINT-006  EMQX env override name is not a valid environment variable  docker-compose.yml:409
          - EMQX_AUTHENTICATION__1__HEADERS__X-IRONMESH-HOOK-TOKEN is not a valid environment variable name
            ("X-IRONMESH-HOOK-TOKEN" contains characters outside [A-Za-z0-9_]); EMQX never sees it
          fix: Override the whole map in one valid variable:
               EMQX_AUTHENTICATION__1__HEADERS='{"x-ironmesh-hook-token": "..."}' (include every other key of that map too).
```

## ⚡ Sixty seconds to your first finding

```sh
# 1. grab the binary (Linux x64 shown; macOS, Windows and arm64 builds are on the release page)
curl -sSfLO https://github.com/lumidren/brokr/releases/latest/download/brokr-x86_64-unknown-linux-gnu.tar.gz
curl -sSfLO https://github.com/lumidren/brokr/releases/latest/download/SHA256SUMS
sha256sum --ignore-missing -c SHA256SUMS && tar xzf brokr-x86_64-unknown-linux-gnu.tar.gz

# 2. passive scan: connects, subscribes, reads. Writes nothing.
./brokr scan mqtts://broker.example.com:8883 --ca ca.pem

# 3. lint configs offline: mosquitto.conf, emqx.conf, ACL files, .env, compose, Kubernetes
./brokr lint mosquitto.conf emqx.conf docker-compose.yml
```

Rust user? `cargo install --locked --git https://github.com/lumidren/brokr brokr-cli`.

<details>
<summary><b>The full audit</b>: two test identities, namespace and takeover tests, every output format</summary>

```sh
export BROKR_PW1=... BROKR_PW2=...
brokr scan mqtts://broker.example.com:8883 --ca ca.pem --expect-mtls \
  --cert alice.pem --key alice.key --username alice --password-env BROKR_PW1 --client-id alice \
  --cert2 bob.pem --key2 bob.key --username2 bob --password2-env BROKR_PW2 --client-id2 bob \
  --namespace-template 'devices/{username}/#' --read-only-topic config/alice --policy-max-qos 1 \
  --i-am-authorized --write sarif=brokr.sarif --write markdown=brokr.md --write json=brokr.json
```

Exit codes: `0` clean, `1` something at or above `--fail-on` (default `high`), `2` tool error.
`brokr checks` lists the catalogue, `brokr lint --env` lints the `EMQX_*` variables of your
current shell, and `brokr docs` regenerates the hardening guides.

</details>

## 🎯 What it hits

<table>
<tr><td width="50%" valign="top">

**🔒 Transport**
- Plaintext MQTT or WebSocket listening next to TLS
- TLS 1.0 / 1.1 still accepted
- NULL, EXPORT, anon, RC4, DES, 3DES or no-PFS suites
- Client certs optional when you expect mTLS
- Expired, expiring, wrong-host, self-signed or CA-as-leaf certificates
- ALPN `mqtt` missing

**🪪 Authentication**
- Anonymous CONNECT accepted
- Client ids not bound to identities
- One identity kicking another off its session

</td><td width="50%" valign="top">

**🚪 Authorization**
- `#` subscribable
- `$SYS` readable (version, topology, client counts)
- Publishing into someone else's namespace
- Shared subscriptions for non-service identities
- Retained writes on read-only topics

**🧯 Hygiene**
- No packet-size limit (one 1 MiB probe, no flooding)
- QoS above your policy
- Passwords, keys and JWTs sitting in retained messages (redacted)
- Broker version exposed, matched against bundled NVD CVEs

</td></tr>
</table>

**🧾 Plus 10 offline lint rules** for `mosquitto.conf`, ACL files, `emqx.conf`, EMQX `acl.conf` and
`EMQX_*` env overrides in `.env`, compose, Kubernetes and Helm files.

<details>
<summary><b>Full catalogue</b>: all 28 ids with severity and mode</summary>

| ID | Severity | Mode | Catches |
|---|---|---|---|
| `BRK-TLS-001` | high | passive | Plaintext MQTT (1883) or WebSocket (8083) next to TLS, or a plaintext target |
| `BRK-TLS-002` | high | passive | ServerHello for TLS 1.0 / 1.1 |
| `BRK-TLS-003` | high | passive | Broken suite picked (high), static RSA without forward secrecy (medium) |
| `BRK-TLS-004` | high | passive | With `--expect-mtls`: no client certificate, still a CONNACK |
| `BRK-TLS-005` | high | passive | Expired, not yet valid, expiring < 30 days (medium), wrong host, self-signed / untrusted |
| `BRK-TLS-006` | info | passive | ALPN `mqtt` offered, not selected |
| `BRK-AUTH-001` | high | passive | CONNECT with no user, password or certificate accepted |
| `BRK-AUTH-002` | medium | passive | Arbitrary client id accepted and kept (silent rewrites to your own id count as bound) |
| `BRK-AUTH-003` | high | active | Identity 1 takes over identity 2's live session |
| `BRK-ACL-001` | high | passive | `#` granted |
| `BRK-ACL-002` | medium | passive | `$SYS/#` readable: medium with content, low for a bare grant |
| `BRK-ACL-003` | high | active | Publish into another client's namespace accepted |
| `BRK-ACL-004` | medium | passive | `$share/...` allowed for a non-service identity |
| `BRK-ACL-005` | high | active | Retained write on a read-only topic stored |
| `BRK-CFG-001` | medium | active | One PUBLISH just over 1 MiB accepted |
| `BRK-CFG-002` | info | passive | Client publishes above `--policy-max-qos` accepted |
| `BRK-CFG-003` | high | passive | Secrets in retained payloads (patterns + entropy, redacted) |
| `BRK-CFG-004` | low → CVE | passive | Version in `$SYS`; takes the severity of matching CVEs |
| `BRK-LINT-001` | high | lint | `allow_anonymous true`, no enabled EMQX authenticator, `enable_authn = false` |
| `BRK-LINT-002` | medium | lint | TLS listener without required client certificates |
| `BRK-LINT-003` | high | lint | ACL grants on `#`, `{allow, all}.`, or no ACL at all |
| `BRK-LINT-004` | high | lint | Plaintext listener on a public address, including the implicit default listener |
| `BRK-LINT-005` | high | lint | TLS 1.0 / 1.1 or `@SECLEVEL=0` |
| `BRK-LINT-006` | medium | lint | `EMQX_*` override with an invalid env var name |
| `BRK-LINT-007` | info | lint | `${cert_pem}` template (base64 DER in EMQX 5.8) |
| `BRK-LINT-008` | low | lint | Packet size unlimited or > 1 MB |
| `BRK-LINT-009` | medium | lint | EMQX `authorization.no_match = allow` |
| `BRK-LINT-010` | high | lint | `node.cookie = emqxsecretcookie`, `dashboard.default_password = public` |

Per-broker fixes and references: [docs/checks.md](docs/checks.md). The table, the docs, the SARIF
rules and the hardening guides all come from one [catalogue](crates/brokr-core/src/catalog.rs),
and CI fails if they drift.

</details>

## 🧪 The lab doesn't lie

Every push spins up **five real brokers** in GitHub Actions: deliberately broken Mosquitto and EMQX,
hardened Mosquitto and EMQX, and HiveMQ CE out of the box. It seeds users, ACLs and a Wi-Fi password
in a retained message, scans all five with the same flags, and **fails the build** unless every
broker reports exactly the finding ids in [`lab/golden/`](lab/golden) and the hardened ones report
zero highs.

<img src="docs/assets/lab-scorecard.svg" width="100%" alt="Same scan, five brokers: bad Mosquitto 18 findings, hardened Mosquitto 0 high, bad EMQX 17 findings, hardened EMQX 0 high, HiveMQ CE defaults 12 findings" />

The hardened configs ([Mosquitto](lab/mosquitto/hardened/mosquitto.conf),
[EMQX](lab/emqx/hardened/emqx.conf)) are copy-paste starting points: each passes all 18 checks, and
the one remaining note is that neither negotiates ALPN.

<details>
<summary><b>What real brokers taught the tool</b></summary>

- **EMQX rewrites client ids behind your back.** With `peer_cert_as_clientid = cn` it accepts any
  id, swaps in the certificate CN and never says so. A naive check calls that "unbound". brokr now
  holds a session on your own id first: if the foreign-id CONNECT kicks it, the id was rewritten
  and the binding holds.
- **EMQX grants QoS 2 subscriptions while capping publishes at QoS 1.** On MQTT 5 brokr judges by
  CONNACK Maximum QoS, which is what the broker actually accepts.
- **EMQX publishes `$SYS` every 30–60 s and doesn't retain it.** A short window can miss the
  version, so the `$SYS/#` grant is still reported and `--listen 65` catches the version too.
- **`openssl req -x509` makes a CA certificate.** WebPKI rejects it as `CaUsedAsEndEntity`, not
  "unknown issuer". brokr now says exactly that, instead of calling the certificate pinned.

Each of these is written into the golden files' `notes`, so the reason sits next to the
expectation.

</details>

## 🛡️ Drop it in CI

```yaml
permissions: { contents: read, security-events: write }
steps:
  - uses: actions/checkout@v5
  - uses: lumidren/brokr@v0.1.0
    env: { BROKR_PASSWORD: "${{ secrets.BROKR_PASSWORD }}" }
    with:
      target: mqtts://broker.example.com:8883
      args: --ca ci/ca.pem --username ci-probe --password-env BROKR_PASSWORD
  - uses: lumidren/brokr@v0.1.0          # or lint configs on every PR
    with: { command: lint, files: deploy/mosquitto.conf deploy/emqx.conf }
```

The action downloads the release binary, **verifies it against `SHA256SUMS`**, runs it, writes a
Markdown report to the job summary and uploads SARIF, and only *then* fails the job if anything hits
`fail-on`. Findings land on the exact line, with the fix:

<img src="docs/assets/sarif-alert.jpg" width="100%" alt="GitHub code scanning alert raised by brokr: EMQX default node cookie on emqx.conf line 6" />

Each SARIF rule carries a `security-severity`, so GitHub ranks the alerts. Live-scan findings anchor
to the workflow that ran the scan. Fingerprints ignore timings and counts, so a re-scan updates an
alert instead of duplicating it. CI tests the action's download path on Linux, macOS and Windows.

## 🔧 Under the hood

```mermaid
flowchart LR
  CLI["brokr-cli<br/>scan · lint · checks · docs"] --> CORE["brokr-core<br/>catalogue · engine · 18 checks<br/>table · JSON · SARIF · Markdown"]
  CLI --> LINT["brokr-lint<br/>HOCON reader · mosquitto.conf<br/>ACL files · EMQX_* env"]
  LINT --> CORE
  CORE --> MQTT["brokr-mqtt<br/>MQTT 3.1.1/5 codec · client<br/>rustls + recording verifier<br/>raw ClientHello probes"]
  MQTT -- "≤ 20 connections, rate limited" --> B[("your broker")]
```

- **Its own MQTT codec, on purpose.** Client libraries hide exactly what an auditor needs: v5
  reason codes, CONNACK properties, and the DISCONNECT that ended a session (`0x8E session taken
  over`, `0x95 packet too large`). `brokr-mqtt` encodes and decodes every packet in both
  directions, so the same code powers the in-process fake broker the tests run against.
- **TLS, twice.** rustls does the real handshake through a *recording verifier*, which runs WebPKI
  but keeps going, so a broken certificate becomes evidence instead of a crash. rustls (rightly)
  refuses TLS 1.0/1.1 and broken suites, so those probes hand-build one ClientHello per question,
  read the ServerHello and hang up before any key exchange.
- **Shared observations.** One anonymous probe answers four checks, and one read session answers
  six. That's how a full 18-check scan fits in 15 connections.
- **63 tests, zero Docker.** A fake broker with a switch for every misconfiguration (ACLs with
  `%u`/`%c`, takeover, client-id rewriting, packet limits, `$SYS`, rcgen certificates, canned
  legacy ServerHellos) runs the suite on Linux, macOS and Windows. The Docker lab then checks the
  same behaviour against the real brokers.

## 🚦 Rules it can't break

The authorized-use rules live in code, not in a disclaimer.

- **Authorized use only.** First run prints a notice. Anything that writes or kicks needs
  `--i-am-authorized`; without it, active checks are skipped and listed.
- **Bounded.** Hard ceiling of 20 connections per scan, 4 new connections per second, exactly one
  oversize packet. No floods, no fuzzing.
- **Never guesses credentials.** It uses only the credentials you pass, reads passwords from env
  vars, and refuses to send them over plaintext or unverified TLS without `--insecure`.
- **Leaves no mess.** Probe topics are unique per scan, the original retained value is restored,
  shared-subscription probes use a random group (so no real consumer loses messages), the
  client-id probe uses a random id (so no real device gets kicked), and the takeover test only
  touches your own second identity.

<details>
<summary><b>Threat model of the tool itself</b></summary>

| Threat | Mitigation | Residual risk |
|---|---|---|
| Fake broker or MITM harvests test credentials | Withheld over plaintext and unverified TLS; env-var passwords; redacted in debug output | `--insecure` turns this off on purpose |
| Hostile broker attacks the scanner | 4 MiB packet cap, 64 KiB TLS flight cap, timeouts on every read, bounded inboxes, payloads never stored, `#![forbid(unsafe_code)]` | A broker can still burn the scan's time |
| The scan disturbs production | Passive by default, opt-in active probes, 20-connection ceiling, rate limit, one oversize packet, retained values restored | Subscribing to `#` on a busy broker pulls up to 2,000 messages during the listen window; a restored retained message loses its MQTT 5 properties |
| Reports leak secrets | Matches shown as first 4 characters + length | Topic names appear in evidence and uploaded SARIF |
| Supply chain | `Cargo.lock`, `cargo audit` + `cargo deny` in CI, checksummed releases verified by the action | Artifacts aren't signed yet |
| Misuse against others | Authorization flag, notice, no guessing; client ids start with `brokr-`, so operators can spot it in their logs | Forks exist |

</details>

## 🗺️ Next up

`wss://` targets and ALPN-multiplexed port 443 · VerneMQ, NanoMQ, RabbitMQ MQTT and AWS IoT Core
profiles · HiveMQ `config.xml` lint · per-result severity in SARIF · `brokr diff` for drift alerts ·
signed releases via GitHub artifact attestations.

Hardening guides, generated from the same catalogue: [Mosquitto](docs/hardening/mosquitto.md) ·
[EMQX](docs/hardening/emqx.md) · [HiveMQ CE](docs/hardening/hivemq.md).

<div align="center">
<sub>Apache-2.0 · CVE data from the <a href="https://nvd.nist.gov/developers">NVD API</a>
(<code>tools/nvd_sync.py</code>) · built by <a href="https://github.com/lumidren">lumidren</a></sub>
</div>
