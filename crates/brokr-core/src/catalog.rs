//! The check catalogue: one entry per check id with its severity, what it catches, the fix, a
//! per-broker hardening note and references. Reports, the README table and the hardening guides
//! are all generated from this table, so it is the single source of truth.

use crate::model::Severity;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Category {
    Transport,
    Authentication,
    Authorization,
    Hygiene,
    Lint,
}

impl Category {
    pub fn label(self) -> &'static str {
        match self {
            Category::Transport => "Transport / TLS",
            Category::Authentication => "Authentication",
            Category::Authorization => "Authorization",
            Category::Hygiene => "Hygiene / DoS surface",
            Category::Lint => "Config lint (offline)",
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub struct CheckInfo {
    pub id: &'static str,
    pub title: &'static str,
    pub severity: Severity,
    pub category: Category,
    /// Writes to the broker or disturbs a session: needs `--i-am-authorized`.
    pub active: bool,
    /// One line: what the check catches.
    pub catches: &'static str,
    /// The fix, broker-neutral.
    pub fix: &'static str,
    pub mosquitto: &'static str,
    pub emqx: &'static str,
    pub hivemq: &'static str,
    pub references: &'static [&'static str],
}

const MOSQ_CONF: &str = "https://mosquitto.org/man/mosquitto-conf-5.html";
const MOSQ_DYNSEC: &str = "https://mosquitto.org/documentation/dynamic-security/";
const EMQX_AUTHN: &str = "https://docs.emqx.com/en/emqx/latest/access-control/authn/authn.html";
const EMQX_AUTHZ: &str = "https://docs.emqx.com/en/emqx/latest/access-control/authz/authz.html";
const EMQX_TLS: &str = "https://docs.emqx.com/en/emqx/latest/network/emqx-mqtt-tls.html";
const EMQX_CONF: &str = "https://docs.emqx.com/en/emqx/latest/configuration/configuration.html";
const HIVEMQ_CE: &str = "https://github.com/hivemq/hivemq-community-edition";
const HIVEMQ_RBAC: &str = "https://github.com/hivemq/hivemq-file-rbac-extension";
const MQTT5: &str = "https://docs.oasis-open.org/mqtt/mqtt/v5.0/os/mqtt-v5.0-os.html";
const RFC8996: &str = "https://www.rfc-editor.org/rfc/rfc8996";
const RFC9325: &str = "https://www.rfc-editor.org/rfc/rfc9325";
const RFC7301: &str = "https://www.rfc-editor.org/rfc/rfc7301";
const SP800_52: &str = "https://csrc.nist.gov/pubs/sp/800/52/r2/final";
const IRONMESH: &str = "https://github.com/lumidren/IronMesh-IoT-security-framework";
const CWE200: &str = "https://cwe.mitre.org/data/definitions/200.html";
const CWE284: &str = "https://cwe.mitre.org/data/definitions/284.html";
const CWE295: &str = "https://cwe.mitre.org/data/definitions/295.html";
const CWE306: &str = "https://cwe.mitre.org/data/definitions/306.html";
const CWE319: &str = "https://cwe.mitre.org/data/definitions/319.html";
const CWE326: &str = "https://cwe.mitre.org/data/definitions/326.html";
const CWE327: &str = "https://cwe.mitre.org/data/definitions/327.html";
const CWE312: &str = "https://cwe.mitre.org/data/definitions/312.html";
const CWE384: &str = "https://cwe.mitre.org/data/definitions/384.html";
const CWE639: &str = "https://cwe.mitre.org/data/definitions/639.html";
const CWE770: &str = "https://cwe.mitre.org/data/definitions/770.html";
const CWE798: &str = "https://cwe.mitre.org/data/definitions/798.html";
const CWE862: &str = "https://cwe.mitre.org/data/definitions/862.html";
const CWE1188: &str = "https://cwe.mitre.org/data/definitions/1188.html";
const CWE1395: &str = "https://cwe.mitre.org/data/definitions/1395.html";

use Category::*;
use Severity::*;

pub static CATALOG: &[CheckInfo] = &[
    CheckInfo {
        id: "BRK-TLS-001",
        title: "Plaintext listener reachable",
        severity: High,
        category: Transport,
        active: false,
        catches: "An unencrypted MQTT (1883) or MQTT-over-WebSocket (8083) listener answers next to the TLS one, or the scanned listener itself is plaintext.",
        fix: "Disable plaintext listeners, or bind them to loopback for local tooling only; every remote client should use TLS.",
        mosquitto: "Remove `listener 1883` / `listener 8083` + `protocol websockets` blocks, or bind them to loopback: `listener 1883 127.0.0.1`.",
        emqx: "`listeners.tcp.default.enable = false` and `listeners.ws.default.enable = false` (env: `EMQX_LISTENERS__TCP__DEFAULT__ENABLE=false`).",
        hivemq: "Replace `<tcp-listener>` / `<websocket-listener>` in `config.xml` with `<tls-tcp-listener>` / `<tls-websocket-listener>`.",
        references: &[CWE319, MOSQ_CONF, EMQX_TLS],
    },
    CheckInfo {
        id: "BRK-TLS-002",
        title: "TLS older than 1.2 accepted",
        severity: High,
        category: Transport,
        active: false,
        catches: "The TLS listener completes a ServerHello for TLS 1.0 or TLS 1.1.",
        fix: "Allow only TLS 1.2 and 1.3 (RFC 8996 deprecates TLS 1.0 and 1.1).",
        mosquitto: "`tls_version tlsv1.2` on every TLS listener (Mosquitto 2.x defaults to 1.2+; remove any `tls_version tlsv1.1`).",
        emqx: "`listeners.ssl.default.ssl_options.versions = [\"tlsv1.3\", \"tlsv1.2\"]`.",
        hivemq: "In `<tls>`: `<protocols><protocol>TLSv1.3</protocol><protocol>TLSv1.2</protocol></protocols>`.",
        references: &[RFC8996, SP800_52, CWE326],
    },
    CheckInfo {
        id: "BRK-TLS-003",
        title: "Weak TLS cipher suites accepted",
        severity: High,
        category: Transport,
        active: false,
        catches: "The listener picks a NULL, EXPORT, anonymous, RC4, DES or 3DES suite (high), or a static-RSA suite without forward secrecy (medium).",
        fix: "Offer only ECDHE suites with AEAD ciphers (AES-GCM, ChaCha20-Poly1305) for TLS 1.2; TLS 1.3 suites are all fine.",
        mosquitto: "`ciphers ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305` and never append `@SECLEVEL=0`.",
        emqx: "`listeners.ssl.default.ssl_options.ciphers = [\"TLS_AES_256_GCM_SHA384\", \"TLS_AES_128_GCM_SHA256\", \"TLS_CHACHA20_POLY1305_SHA256\", \"ECDHE-ECDSA-AES256-GCM-SHA384\", \"ECDHE-RSA-AES256-GCM-SHA384\", \"ECDHE-ECDSA-AES128-GCM-SHA256\", \"ECDHE-RSA-AES128-GCM-SHA256\"]`.",
        hivemq: "List only AEAD ECDHE suites in `<tls><cipher-suites>` (for example `TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256`).",
        references: &[RFC9325, SP800_52, CWE327],
    },
    CheckInfo {
        id: "BRK-TLS-004",
        title: "Client certificate not required (mTLS off)",
        severity: High,
        category: Transport,
        active: false,
        catches: "With `--expect-mtls`: a client without a certificate completes the TLS handshake and gets a CONNACK.",
        fix: "Require and verify client certificates on the device listener.",
        mosquitto: "`cafile /path/ca.pem` + `require_certificate true` (optionally `use_identity_as_username true`).",
        emqx: "`listeners.ssl.default.ssl_options { verify = verify_peer, fail_if_no_peer_cert = true, cacertfile = \"...\" }`.",
        hivemq: "In `<tls>`: `<client-authentication-mode>REQUIRED</client-authentication-mode>` with a `<truststore>`.",
        references: &[CWE295, MOSQ_CONF, EMQX_TLS],
    },
    CheckInfo {
        id: "BRK-TLS-005",
        title: "Server certificate problem",
        severity: High,
        category: Transport,
        active: false,
        catches: "The server certificate is expired or not yet valid, expires within 30 days (medium), does not match the host name, or is self-signed / from an untrusted issuer.",
        fix: "Serve a certificate from a CA your clients pin, with the broker's DNS name in subjectAltName, and automate renewal well before expiry.",
        mosquitto: "Point `certfile` at the full chain for the broker's DNS name and reload Mosquitto (SIGHUP) after renewal.",
        emqx: "Update `listeners.ssl.default.ssl_options.certfile` / `keyfile`; EMQX re-reads the files on listener restart (`emqx ctl listeners restart ssl:default`).",
        hivemq: "Replace the keystore referenced by `<tls><keystore>`; HiveMQ reloads keystores on change.",
        references: &[CWE295, RFC9325],
    },
    CheckInfo {
        id: "BRK-TLS-006",
        title: "ALPN \"mqtt\" not negotiated",
        severity: Info,
        category: Transport,
        active: false,
        catches: "The client offered ALPN `mqtt` and the server did not select it (matters when MQTT shares port 443 with HTTPS behind a load balancer).",
        fix: "If MQTT shares a port or load balancer with other protocols, negotiate ALPN `mqtt` on the TLS terminator; otherwise no change is needed.",
        mosquitto: "Mosquitto does not select ALPN; terminate TLS on a proxy or load balancer that does if you need it.",
        emqx: "Configure ALPN on the TLS terminator in front of EMQX when MQTT shares port 443.",
        hivemq: "Configure ALPN on the TLS terminator in front of HiveMQ when MQTT shares port 443.",
        references: &[RFC7301],
    },
    CheckInfo {
        id: "BRK-AUTH-001",
        title: "Anonymous CONNECT accepted",
        severity: High,
        category: Authentication,
        active: false,
        catches: "A CONNECT with no user name, no password and no client certificate is accepted.",
        fix: "Require authentication on every listener.",
        mosquitto: "`allow_anonymous false` plus `password_file` or the dynamic security plugin (Mosquitto 2.x defaults to false; check for an explicit `true`).",
        emqx: "Configure at least one authenticator (`authentication = [{mechanism = password_based, backend = built_in_database}]`); with none, EMQX lets everyone in.",
        hivemq: "Remove `extensions/hivemq-allow-all-extension` and install an authentication extension such as File RBAC.",
        references: &[CWE306, EMQX_AUTHN, HIVEMQ_CE, HIVEMQ_RBAC],
    },
    CheckInfo {
        id: "BRK-AUTH-002",
        title: "Client id not bound to identity",
        severity: Medium,
        category: Authentication,
        active: false,
        catches: "The test identity may connect with an arbitrary client id and the broker keeps it, so any identity can claim another device's client id. A requested id the broker silently rewrites to the identity's own counts as bound.",
        fix: "Bind client ids to identities: derive them from the certificate CN or enforce clientid == username in the authenticator.",
        mosquitto: "Dynamic security: `mosquitto_ctrl dynsec setClientId <username> <clientid>`; or restrict ids with `clientid_prefixes`.",
        emqx: "`mqtt.peer_cert_as_clientid = cn` with mTLS, or reject mismatches in an HTTP authenticator.",
        hivemq: "Use an authenticator extension that rejects a client id that does not belong to the authenticated user.",
        references: &[CWE639, MOSQ_DYNSEC, EMQX_AUTHN],
    },
    CheckInfo {
        id: "BRK-AUTH-003",
        title: "Session takeover by another identity",
        severity: High,
        category: Authentication,
        active: true,
        catches: "Identity 1 connects with identity 2's client id and the broker kicks identity 2's live session (MQTT takeover across identities).",
        fix: "Only the owner of a client id may take over its session: bind client ids to identities (see BRK-AUTH-002).",
        mosquitto: "Bind each client id to one user with the dynamic security plugin (`setClientId`).",
        emqx: "`mqtt.peer_cert_as_clientid = cn` with mTLS so a client id can only be presented with its own certificate.",
        hivemq: "Reject foreign client ids in an authenticator extension.",
        references: &[CWE384, MQTT5],
    },
    CheckInfo {
        id: "BRK-ACL-001",
        title: "Subscribe to '#' allowed",
        severity: High,
        category: Authorization,
        active: false,
        catches: "The test identity may subscribe to the multi-level wildcard '#' and read every topic.",
        fix: "Grant each identity read access to its own topic namespace only; deny '#' to everything but trusted services.",
        mosquitto: "`acl_file` with `pattern read devices/%u/#` (no `topic read #`), or dynsec roles with narrow `subscribePattern` ACLs.",
        emqx: "Authorization source with `{deny, all, subscribe, [{eq, \"#\"}]}` and `authorization.no_match = deny`.",
        hivemq: "File RBAC permissions scoped to `devices/${{clientid}}/#` instead of `#`.",
        references: &[CWE862, EMQX_AUTHZ, MOSQ_CONF],
    },
    CheckInfo {
        id: "BRK-ACL-002",
        title: "$SYS topics readable",
        severity: Medium,
        category: Authorization,
        active: false,
        catches: "The test identity may subscribe to `$SYS/#`: medium when $SYS messages (version, uptime, client counts, topology) arrive in the listen window, low when the grant is all that can be seen.",
        fix: "Deny `$SYS/#` to device and user identities; allow it only to monitoring accounts.",
        mosquitto: "Do not grant `$SYS/#` in `acl_file` (users get only what is listed); dynsec: no `subscribePattern $SYS/#` in device roles.",
        emqx: "Keep `{deny, all, subscribe, [\"$SYS/#\"]}` in `acl.conf` and allow it only for the monitoring user.",
        hivemq: "HiveMQ CE publishes no `$SYS` tree; nothing to change.",
        references: &[CWE200, EMQX_AUTHZ],
    },
    CheckInfo {
        id: "BRK-ACL-003",
        title: "Publish into another client's namespace",
        severity: High,
        category: Authorization,
        active: true,
        catches: "With `--namespace-template`: the test identity may publish into the topic namespace of another client (for example `devices/<victim>/cmd`).",
        fix: "Scope write ACLs with the identity placeholder (`%u`, `%c`, `${username}`, `${clientid}`) instead of a wildcard.",
        mosquitto: "`pattern write devices/%u/#` (and no `topic write devices/#`).",
        emqx: "`{allow, all, publish, [\"devices/${username}/#\"]}` followed by `{deny, all}`.",
        hivemq: "File RBAC: `<topic>devices/${{clientid}}/#</topic>` with `<activity>PUBLISH</activity>`.",
        references: &[CWE639, CWE862, EMQX_AUTHZ],
    },
    CheckInfo {
        id: "BRK-ACL-004",
        title: "Shared subscriptions allowed for a non-service identity",
        severity: Medium,
        category: Authorization,
        active: false,
        catches: "The test identity may create a `$share/<group>/<filter>` subscription, so it could join a service's consumer group and divert part of its messages.",
        fix: "Allow shared subscriptions only to service identities, or disable them where nothing uses them.",
        mosquitto: "Mosquitto has no per-user switch; keep service topics out of device identities' read ACLs.",
        emqx: "Deny `$share/#` in authorization for device identities, or `mqtt.shared_subscription = false` if unused.",
        hivemq: "`<mqtt><shared-subscriptions><enabled>false</enabled></shared-subscriptions></mqtt>` if unused, else scope with File RBAC.",
        references: &[CWE284, MQTT5],
    },
    CheckInfo {
        id: "BRK-ACL-005",
        title: "Retained write on a read-only topic",
        severity: High,
        category: Authorization,
        active: true,
        catches: "With `--read-only-topic`: the test identity can publish a retained message on a topic it should only read; every future subscriber receives the forged value.",
        fix: "Separate read and write grants; topics carrying configuration or commands are written only by the backend.",
        mosquitto: "Use `topic read config/%u` (not `readwrite`) in `acl_file`; dynsec: no `publishClientSend` on that topic.",
        emqx: "Grant only `subscribe` on the topic: `{allow, all, subscribe, [\"config/${username}\"]}`.",
        hivemq: "File RBAC `<activity>SUBSCRIBE</activity>` for the topic, without PUBLISH.",
        references: &[CWE862, MQTT5],
    },
    CheckInfo {
        id: "BRK-CFG-001",
        title: "Maximum packet size unlimited or above 1 MB",
        severity: Medium,
        category: Hygiene,
        active: true,
        catches: "One PUBLISH just over the limit (default 1 MiB) is accepted instead of rejected; large packets let one client exhaust broker memory.",
        fix: "Set a maximum packet size that fits your largest legitimate message (1 MB or less is typical for telemetry).",
        mosquitto: "`max_packet_size 1048576` (the default is unlimited).",
        emqx: "`mqtt.max_packet_size = 1MB` (EMQX's default; check it was not raised).",
        hivemq: "`<mqtt><packets><max-packet-size>1048576</max-packet-size></packets></mqtt>`.",
        references: &[CWE770, MOSQ_CONF],
    },
    CheckInfo {
        id: "BRK-CFG-002",
        title: "QoS above policy accepted",
        severity: Info,
        category: Hygiene,
        active: false,
        catches: "With `--policy-max-qos`: the broker accepts client publishes above your policy (MQTT 5 CONNACK Maximum QoS; on 3.1.1 the SUBACK grant). QoS 2 costs a four-packet handshake per message.",
        fix: "Cap the maximum QoS at the broker so clients cannot opt into more expensive delivery than planned.",
        mosquitto: "`max_qos 1`.",
        emqx: "`mqtt.max_qos_allowed = 1`.",
        hivemq: "`<mqtt><quality-of-service><max-qos>1</max-qos></quality-of-service></mqtt>`.",
        references: &[MQTT5],
    },
    CheckInfo {
        id: "BRK-CFG-003",
        title: "Secrets in retained messages",
        severity: High,
        category: Hygiene,
        active: false,
        catches: "Retained payloads read during the scan contain credentials, keys or tokens (pattern match or high entropy). Output is redacted.",
        fix: "Never publish secrets over MQTT; rotate what was exposed and clear the retained message (publish an empty retained payload).",
        mosquitto: "Clear with an empty retained publish; restrict who can read the topic in `acl_file`.",
        emqx: "Clear with an empty retained publish or the retainer API (`DELETE /api/v5/mqtt/retainer/message/{topic}`); restrict reads in authorization.",
        hivemq: "Clear with an empty retained publish; restrict reads with File RBAC.",
        references: &[CWE312, CWE798],
    },
    CheckInfo {
        id: "BRK-CFG-004",
        title: "Broker version exposed",
        severity: Low,
        category: Hygiene,
        active: false,
        catches: "`$SYS` reveals the broker product and version; the finding lists CVEs that affect that version (bundled NVD data) and takes their highest severity.",
        fix: "Hide `$SYS` from clients (BRK-ACL-002) and upgrade to a release without known CVEs.",
        mosquitto: "Upgrade to the latest 2.0.x release; deny `$SYS/#` in the ACL.",
        emqx: "Upgrade to the latest 5.x patch release; keep `$SYS/#` denied in `acl.conf`.",
        hivemq: "Upgrade to the latest HiveMQ CE release.",
        references: &[CWE200, CWE1395],
    },
    // ----- config lint -----------------------------------------------------------------------
    CheckInfo {
        id: "BRK-LINT-001",
        title: "Anonymous access enabled in config",
        severity: High,
        category: Lint,
        active: false,
        catches: "Mosquitto `allow_anonymous true`; EMQX with no authenticator configured or `enable_authn = false` on a listener.",
        fix: "Turn anonymous access off and configure an authenticator.",
        mosquitto: "`allow_anonymous false` and a `password_file` or the dynamic security plugin.",
        emqx: "Add an `authentication` entry and keep `enable_authn = true` on every listener.",
        hivemq: "Remove the allow-all extension.",
        references: &[CWE306, CWE1188],
    },
    CheckInfo {
        id: "BRK-LINT-002",
        title: "TLS listener does not require client certificates",
        severity: Medium,
        category: Lint,
        active: false,
        catches: "Mosquitto TLS listener without `require_certificate true`; EMQX SSL listener with `verify = verify_none` or without `fail_if_no_peer_cert = true`.",
        fix: "Require client certificates on device listeners.",
        mosquitto: "`require_certificate true` + `cafile`.",
        emqx: "`ssl_options { verify = verify_peer, fail_if_no_peer_cert = true }`.",
        hivemq: "`<client-authentication-mode>REQUIRED</client-authentication-mode>`.",
        references: &[CWE295],
    },
    CheckInfo {
        id: "BRK-LINT-003",
        title: "ACL grants wildcard access or no ACL at all",
        severity: High,
        category: Lint,
        active: false,
        catches: "ACL lines that grant `#` (Mosquitto `topic readwrite #`, EMQX `{allow, all}` / `{allow, all, all, [\"#\"]}`), or authenticated clients with no ACL at all.",
        fix: "Grant per-identity namespaces with placeholders and deny by default.",
        mosquitto: "`acl_file` with `pattern readwrite devices/%u/#`, no `#` grants.",
        emqx: "File source ending in `{deny, all}.` and `authorization.no_match = deny`.",
        hivemq: "Scope File RBAC permissions to placeholders.",
        references: &[CWE862, EMQX_AUTHZ],
    },
    CheckInfo {
        id: "BRK-LINT-004",
        title: "Plaintext listener in config",
        severity: High,
        category: Lint,
        active: false,
        catches: "A listener without TLS bound to a non-loopback address (Mosquitto `listener 1883`, EMQX `listeners.tcp` / `listeners.ws` enabled).",
        fix: "Disable plaintext listeners or bind them to 127.0.0.1.",
        mosquitto: "`listener 1883 127.0.0.1` or remove the listener.",
        emqx: "`listeners.tcp.default.enable = false`, `listeners.ws.default.enable = false`.",
        hivemq: "Use TLS listeners only.",
        references: &[CWE319],
    },
    CheckInfo {
        id: "BRK-LINT-005",
        title: "TLS older than 1.2 enabled in config",
        severity: High,
        category: Lint,
        active: false,
        catches: "Mosquitto `tls_version tlsv1` / `tlsv1.1`; EMQX `versions` containing `tlsv1` or `tlsv1.1`; `@SECLEVEL=0` in a cipher string.",
        fix: "Allow TLS 1.2 and 1.3 only.",
        mosquitto: "`tls_version tlsv1.2`.",
        emqx: "`versions = [\"tlsv1.3\", \"tlsv1.2\"]`.",
        hivemq: "`<protocols>` with TLSv1.3 and TLSv1.2 only.",
        references: &[RFC8996],
    },
    CheckInfo {
        id: "BRK-LINT-006",
        title: "EMQX env override name is not a valid environment variable",
        severity: Medium,
        category: Lint,
        active: false,
        catches: "An `EMQX_...` override whose name contains characters other than letters, digits and `_` (e.g. `..._HEADERS__X-API-TOKEN`). Shells and container runtimes do not pass it, so EMQX silently keeps the file value.",
        fix: "Override the whole map in one valid variable, e.g. `EMQX_AUTHENTICATION__1__HEADERS='{\"content-type\": \"application/json\", \"x-api-token\": \"...\"}'`.",
        mosquitto: "Not applicable.",
        emqx: "Set the parent map as a HOCON object in a single variable whose name has only `[A-Z0-9_]`.",
        hivemq: "Not applicable.",
        references: &[EMQX_CONF, IRONMESH],
    },
    CheckInfo {
        id: "BRK-LINT-007",
        title: "EMQX ${cert_pem} is base64 DER, not PEM",
        severity: Info,
        category: Lint,
        active: false,
        catches: "An HTTP authn/authz body template sends `${cert_pem}`; EMQX 5.8 renders it as base64 of the DER certificate without PEM armour, so a hook that only parses PEM blocks denies every client.",
        fix: "Make the hook accept both a PEM block and bare base64 DER, and test it against the real broker.",
        mosquitto: "Not applicable.",
        emqx: "Decode `cert_pem` as PEM when it starts with `-----BEGIN`, otherwise as base64 DER.",
        hivemq: "Not applicable.",
        references: &[EMQX_AUTHN, IRONMESH],
    },
    CheckInfo {
        id: "BRK-LINT-008",
        title: "Maximum packet size unlimited or above 1 MB in config",
        severity: Low,
        category: Lint,
        active: false,
        catches: "Mosquitto without `max_packet_size` (unlimited) or above 1 MiB; EMQX `mqtt.max_packet_size` above 1MB.",
        fix: "Cap the packet size.",
        mosquitto: "`max_packet_size 1048576`.",
        emqx: "`mqtt.max_packet_size = 1MB`.",
        hivemq: "`<max-packet-size>1048576</max-packet-size>`.",
        references: &[CWE770],
    },
    CheckInfo {
        id: "BRK-LINT-009",
        title: "EMQX authorization allows unmatched requests",
        severity: Medium,
        category: Lint,
        active: false,
        catches: "`authorization.no_match = allow` (the EMQX default): anything no rule mentions is permitted.",
        fix: "`authorization.no_match = deny` and explicit allow rules.",
        mosquitto: "Not applicable (ACL files deny unlisted topics).",
        emqx: "`authorization { no_match = deny, deny_action = disconnect }`.",
        hivemq: "Not applicable.",
        references: &[EMQX_AUTHZ, CWE1188],
    },
    CheckInfo {
        id: "BRK-LINT-010",
        title: "EMQX default secret in config",
        severity: High,
        category: Lint,
        active: false,
        catches: "`node.cookie = emqxsecretcookie` (Erlang distribution: cluster takeover) or `dashboard.default_password = public`.",
        fix: "Set a long random node cookie and dashboard password, and keep the distribution port off the network.",
        mosquitto: "Not applicable.",
        emqx: "`EMQX_NODE__COOKIE` and `EMQX_DASHBOARD__DEFAULT_PASSWORD` from a secret store.",
        hivemq: "Not applicable.",
        references: &[CWE798, CWE1188],
    },
];

pub fn get(id: &str) -> Option<&'static CheckInfo> {
    CATALOG.iter().find(|c| c.id == id)
}

/// Shell-style glob over check ids (`*` and `?`), case-insensitive.
pub fn id_matches(pattern: &str, id: &str) -> bool {
    fn rec(p: &[u8], s: &[u8]) -> bool {
        match (p.first(), s.first()) {
            (None, None) => true,
            (Some(b'*'), _) => rec(&p[1..], s) || (!s.is_empty() && rec(p, &s[1..])),
            (Some(b'?'), Some(_)) => rec(&p[1..], &s[1..]),
            (Some(a), Some(b)) if a.eq_ignore_ascii_case(b) => rec(&p[1..], &s[1..]),
            _ => false,
        }
    }
    rec(pattern.as_bytes(), id.as_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ids_unique_and_well_formed() {
        let mut ids: Vec<&str> = CATALOG.iter().map(|c| c.id).collect();
        ids.sort();
        let n = ids.len();
        ids.dedup();
        assert_eq!(n, ids.len());
        for c in CATALOG {
            assert!(c.id.starts_with("BRK-"), "{}", c.id);
            assert!(!c.references.is_empty(), "{} has no references", c.id);
            assert!(c.fix.ends_with('.') || c.fix.ends_with('`'), "{} fix", c.id);
        }
    }

    #[test]
    fn globbing() {
        assert!(id_matches("BRK-TLS-*", "BRK-TLS-003"));
        assert!(id_matches("brk-acl-00?", "BRK-ACL-004"));
        assert!(!id_matches("BRK-TLS-*", "BRK-AUTH-001"));
    }
}
