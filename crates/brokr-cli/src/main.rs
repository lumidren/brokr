//! brokr command line.
//!
//! Exit codes: 0 = no finding at or above `--fail-on`, 1 = findings at or above it, 2 = tool error.

#![forbid(unsafe_code)]

mod notice;

use std::io::IsTerminal;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

use brokr_core::report::{self, Format};
use brokr_core::{Identity, Report, ScanConfig, Severity, Target};
use brokr_mqtt::Protocol;
use clap::{Args, Parser, Subcommand};
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, PrivateKeyDer};

#[derive(Parser)]
#[command(
    name = "brokr",
    version,
    about = "Audit MQTT brokers you own or are authorized to test, and lint their configs.",
    long_about = "Audit MQTT brokers you own or are authorized to test, and lint their configs.\n\n\
                  Passive checks run by default. Active checks (publish, oversize packet, session takeover) \
                  need --i-am-authorized. brokr never guesses credentials, opens at most 20 connections per \
                  scan and cleans up what it writes."
)]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Scan a live broker.
    Scan(Box<ScanArgs>),
    /// List the check catalogue.
    Checks(ChecksArgs),
    /// Lint Mosquitto / EMQX config files and EMQX_* environment overrides offline.
    Lint(LintArgs),
    /// Regenerate the check catalogue and per-broker hardening guides (Markdown).
    Docs(DocsArgs),
}

#[derive(Args)]
struct OutputArgs {
    /// Output format: table, json, sarif, markdown.
    #[arg(long, short = 'f', default_value = "table")]
    format: String,
    /// Shorthand for --format json.
    #[arg(long, conflicts_with_all = ["sarif", "markdown"])]
    json: bool,
    /// Shorthand for --format sarif.
    #[arg(long, conflicts_with = "markdown")]
    sarif: bool,
    /// Shorthand for --format markdown.
    #[arg(long)]
    markdown: bool,
    /// Write the report to this file instead of stdout.
    #[arg(long, short = 'o')]
    output: Option<PathBuf>,
    /// Exit 1 when a finding has at least this severity (info, low, medium, high, critical, none).
    #[arg(long, default_value = "high")]
    fail_on: String,
    /// Disable ANSI colours (also honoured: NO_COLOR).
    #[arg(long)]
    no_color: bool,
    /// Also write the report in another format, e.g. --write sarif=brokr.sarif (repeatable).
    #[arg(long, value_name = "FORMAT=PATH")]
    write: Vec<String>,
    /// Repository file that SARIF results without a source line point at (e.g. the workflow file).
    #[arg(long)]
    sarif_anchor: Option<String>,
}

#[derive(Args)]
struct ScanArgs {
    /// Broker URL: mqtts://host:8883 or mqtt://host:1883.
    target: String,

    /// CA certificate(s) to trust for the broker (PEM). Default: Mozilla roots.
    #[arg(long)]
    ca: Option<PathBuf>,
    /// Client certificate chain (PEM) for mTLS.
    #[arg(long)]
    cert: Option<PathBuf>,
    /// Client private key (PEM) for mTLS.
    #[arg(long)]
    key: Option<PathBuf>,
    /// TLS server name (SNI and name check). Default: the target host.
    #[arg(long)]
    server_name: Option<String>,
    /// Report BRK-TLS-004 when the broker does not require a client certificate.
    #[arg(long)]
    expect_mtls: bool,
    /// Write the server certificate chain (PEM) to this file.
    #[arg(long)]
    record_chain: Option<PathBuf>,

    /// MQTT protocol version: 5 or 3.1.1.
    #[arg(long, default_value = "5")]
    protocol: String,
    /// User name of test identity 1 (low privilege).
    #[arg(long, short = 'u')]
    username: Option<String>,
    /// Environment variable holding identity 1's password (preferred over --password).
    #[arg(long, value_name = "VAR")]
    password_env: Option<String>,
    /// Identity 1's password (visible in shell history and process lists; prefer --password-env).
    #[arg(long)]
    password: Option<String>,
    /// Client id of identity 1. Default: brokr-<random>.
    #[arg(long)]
    client_id: Option<String>,
    /// User name of test identity 2 (for takeover and namespace tests).
    #[arg(long)]
    username2: Option<String>,
    /// Environment variable holding identity 2's password.
    #[arg(long, value_name = "VAR")]
    password2_env: Option<String>,
    /// Identity 2's password (prefer --password2-env).
    #[arg(long)]
    password2: Option<String>,
    /// Client id of identity 2 (required for the takeover test).
    #[arg(long)]
    client_id2: Option<String>,
    /// Client certificate chain (PEM) of identity 2.
    #[arg(long)]
    cert2: Option<PathBuf>,
    /// Client private key (PEM) of identity 2.
    #[arg(long)]
    key2: Option<PathBuf>,

    /// Topic namespace template of a client, e.g. 'devices/{username}/#'.
    #[arg(long)]
    namespace_template: Option<String>,
    /// Victim user name / client id for the namespace test (default: identity 2).
    #[arg(long)]
    victim: Option<String>,
    /// A concrete topic identity 1 may read but must not write (retained-write test).
    #[arg(long)]
    read_only_topic: Option<String>,
    /// Topic filter for the shared-subscription probe (default: the victim namespace, else '#').
    #[arg(long)]
    shared_topic: Option<String>,
    /// Extra topic filters to read during the scan (for secret detection), comma separated.
    #[arg(long, value_delimiter = ',')]
    topics: Vec<String>,
    /// Highest QoS your policy allows (enables BRK-CFG-002).
    #[arg(long)]
    policy_max_qos: Option<u8>,
    /// Packet size the oversize probe must exceed, in bytes.
    #[arg(long, default_value_t = 1024 * 1024)]
    max_packet: usize,
    /// Topic prefix the scan may write under (it appends a random per-scan segment).
    #[arg(long, default_value = "brokr/probe")]
    probe_prefix: String,

    /// Plaintext MQTT ports to probe next to a TLS target, comma separated.
    #[arg(long, value_delimiter = ',', default_value = "1883")]
    plain_ports: Vec<u16>,
    /// Plaintext WebSocket ports to probe next to a TLS target, comma separated.
    #[arg(long, value_delimiter = ',', default_value = "8083")]
    ws_ports: Vec<u16>,
    /// WebSocket path for the plaintext WebSocket probe.
    #[arg(long, default_value = "/mqtt")]
    ws_path: String,

    /// Confirm you own the broker or have written permission to test it; enables active checks.
    #[arg(long)]
    i_am_authorized: bool,
    /// Send credentials even when the server certificate does not verify, or over plaintext.
    #[arg(long)]
    insecure: bool,
    /// Per-operation timeout in seconds.
    #[arg(long, default_value_t = 5)]
    timeout: u64,
    /// Seconds to listen for messages on the read session.
    #[arg(long, default_value_t = 3)]
    listen: u64,
    /// Maximum TCP connections for the whole scan (hard limit 20).
    #[arg(long, default_value_t = 20)]
    max_connections: usize,
    /// Maximum new connections per second.
    #[arg(long, default_value_t = 4.0)]
    rate: f64,
    /// Run only these check ids (globs, comma separated), e.g. 'BRK-TLS-*'.
    #[arg(long, value_delimiter = ',')]
    only: Vec<String>,
    /// Skip these check ids (globs, comma separated).
    #[arg(long, value_delimiter = ',')]
    skip: Vec<String>,

    #[command(flatten)]
    out: OutputArgs,
}

#[derive(Args)]
struct LintArgs {
    /// Files: mosquitto.conf, acl files, emqx.conf, acl.conf, .env, compose or Kubernetes YAML.
    files: Vec<PathBuf>,
    /// Force the file kind: mosquitto, mosquitto-acl, emqx, emqx-acl, env.
    #[arg(long)]
    kind: Option<String>,
    /// Also lint the EMQX_* variables of the current environment.
    #[arg(long)]
    env: bool,
    #[command(flatten)]
    out: OutputArgs,
}

#[derive(Args)]
struct DocsArgs {
    /// Output directory.
    #[arg(long, default_value = "docs")]
    out: PathBuf,
    /// Exit 1 if a generated file differs from what is on disk (for CI).
    #[arg(long)]
    check: bool,
}

#[derive(Args)]
struct ChecksArgs {
    /// Print the catalogue as a Markdown table.
    #[arg(long)]
    markdown: bool,
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    notice::show_once();
    let rt = match tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build() {
        Ok(rt) => rt,
        Err(e) => {
            eprintln!("brokr: cannot start runtime: {e}");
            return ExitCode::from(2);
        }
    };
    match cli.cmd {
        Cmd::Scan(a) => rt.block_on(scan(*a)),
        Cmd::Checks(a) => checks(a),
        Cmd::Lint(a) => lint(a),
        Cmd::Docs(a) => docs(a),
    }
}

fn fail(msg: impl std::fmt::Display) -> ExitCode {
    eprintln!("brokr: {msg}");
    ExitCode::from(2)
}

fn read_password(env: &Option<String>, inline: &Option<String>, label: &str) -> Result<Option<Vec<u8>>, String> {
    if let Some(var) = env {
        return std::env::var(var)
            .map(|v| Some(v.into_bytes()))
            .map_err(|_| format!("{label}: environment variable {var} is not set"));
    }
    if inline.is_some() {
        eprintln!("brokr: warning: {label} given on the command line; prefer the --*-env flag");
    }
    Ok(inline.clone().map(String::into_bytes))
}

fn load_certs(path: &PathBuf) -> Result<Vec<CertificateDer<'static>>, String> {
    let certs: Result<Vec<_>, _> =
        CertificateDer::pem_file_iter(path).map_err(|e| format!("{}: {e}", path.display()))?.collect();
    let certs = certs.map_err(|e| format!("{}: {e}", path.display()))?;
    if certs.is_empty() {
        return Err(format!("{}: no PEM certificate found", path.display()));
    }
    Ok(certs)
}

type CertPair = (Vec<CertificateDer<'static>>, Arc<PrivateKeyDer<'static>>);

fn load_pair(cert: &Option<PathBuf>, key: &Option<PathBuf>, what: &str) -> Result<Option<CertPair>, String> {
    match (cert, key) {
        (Some(cert), Some(key)) => {
            let chain = load_certs(cert)?;
            let key = PrivateKeyDer::from_pem_file(key).map_err(|e| format!("{}: {e}", key.display()))?;
            Ok(Some((chain, Arc::new(key))))
        }
        (None, None) => Ok(None),
        _ => Err(format!("{what} go together")),
    }
}

fn build_config(a: &ScanArgs) -> Result<ScanConfig, String> {
    let target = Target::parse(&a.target)?;
    let mut c = ScanConfig::new(target);
    c.protocol = match a.protocol.as_str() {
        "5" | "5.0" | "v5" => Protocol::V5,
        "3.1.1" | "311" | "4" | "v3" => Protocol::V311,
        p => return Err(format!("unsupported --protocol {p:?} (use 5 or 3.1.1)")),
    };
    c.server_name = a.server_name.clone();
    if let Some(p) = &a.ca {
        c.ca = load_certs(p)?;
    }
    if let Some((chain, key)) = load_pair(&a.cert, &a.key, "--cert and --key")? {
        c.client_chain = chain;
        c.client_key = Some(key);
    }
    if let Some((chain, key)) = load_pair(&a.cert2, &a.key2, "--cert2 and --key2")? {
        c.client2_chain = chain;
        c.client2_key = Some(key);
    }
    c.expect_mtls = a.expect_mtls;
    c.record_chain = a.record_chain.clone();
    let pw1 = read_password(&a.password_env, &a.password, "--password")?;
    if a.username.is_some() || pw1.is_some() || a.client_id.is_some() {
        c.identity = Some(Identity { username: a.username.clone(), password: pw1, client_id: a.client_id.clone() });
    }
    let pw2 = read_password(&a.password2_env, &a.password2, "--password2")?;
    if a.username2.is_some() || pw2.is_some() || a.client_id2.is_some() {
        c.identity2 = Some(Identity { username: a.username2.clone(), password: pw2, client_id: a.client_id2.clone() });
    }
    c.namespace_template = a.namespace_template.clone();
    c.victim = a.victim.clone();
    c.read_only_topic = a.read_only_topic.clone();
    c.shared_topic = a.shared_topic.clone();
    c.extra_topics = a.topics.iter().filter(|t| !t.is_empty()).cloned().collect();
    if let Some(q) = a.policy_max_qos {
        if q > 2 {
            return Err("--policy-max-qos must be 0, 1 or 2".into());
        }
        c.policy_max_qos = Some(q);
    }
    c.max_packet_threshold = a.max_packet;
    c.probe_prefix = a.probe_prefix.clone();
    c.plain_mqtt_ports = a.plain_ports.clone();
    c.plain_ws_ports = a.ws_ports.clone();
    c.ws_path = a.ws_path.clone();
    c.authorized = a.i_am_authorized;
    c.insecure = a.insecure;
    c.timeout = Duration::from_secs(a.timeout.max(1));
    c.listen = Duration::from_secs(a.listen);
    if a.max_connections > brokr_core::scan::MAX_CONNECTIONS {
        eprintln!("brokr: --max-connections capped at {}", brokr_core::scan::MAX_CONNECTIONS);
    }
    c.max_connections = a.max_connections.clamp(1, brokr_core::scan::MAX_CONNECTIONS);
    if a.rate.is_nan() || a.rate <= 0.0 {
        return Err("--rate must be positive".into());
    }
    c.connect_interval = Duration::from_secs_f64(1.0 / a.rate.min(20.0));
    c.only = a.only.clone();
    c.skip = a.skip.clone();
    Ok(c)
}

fn output_format(o: &OutputArgs) -> Result<Format, String> {
    if o.json {
        return Ok(Format::Json);
    }
    if o.sarif {
        return Ok(Format::Sarif);
    }
    if o.markdown {
        return Ok(Format::Markdown);
    }
    Format::parse(&o.format).ok_or_else(|| format!("unknown --format {:?}", o.format))
}

fn emit(r: &Report, o: &OutputArgs) -> ExitCode {
    let fmt = match output_format(o) {
        Ok(f) => f,
        Err(e) => return fail(e),
    };
    let threshold = match o.fail_on.to_ascii_lowercase().as_str() {
        "none" | "never" => None,
        s => match Severity::parse(s) {
            Some(s) => Some(s),
            None => return fail(format!("unknown --fail-on {s:?}")),
        },
    };
    let color = fmt == Format::Table
        && o.output.is_none()
        && !o.no_color
        && std::env::var_os("NO_COLOR").is_none()
        && std::io::stdout().is_terminal();
    let anchor = o.sarif_anchor.as_deref();
    for w in &o.write {
        let Some((f, path)) = w.split_once('=') else {
            return fail(format!("--write expects FORMAT=PATH, got {w:?}"));
        };
        let Some(f) = Format::parse(f) else {
            return fail(format!("--write: unknown format {f:?}"));
        };
        if let Err(e) = std::fs::write(path, report::render(r, f, false, anchor)) {
            return fail(format!("cannot write {path}: {e}"));
        }
    }
    let text = report::render(r, fmt, color, anchor);
    match &o.output {
        Some(p) => {
            if let Err(e) = std::fs::write(p, &text) {
                return fail(format!("cannot write {}: {e}", p.display()));
            }
            eprintln!("brokr: report written to {}", p.display());
        }
        None => print!("{text}"),
    }
    if r.error.is_some() {
        return ExitCode::from(2);
    }
    match (threshold, r.max_severity()) {
        (Some(t), Some(m)) if m >= t => ExitCode::from(1),
        _ => ExitCode::SUCCESS,
    }
}

async fn scan(a: ScanArgs) -> ExitCode {
    let cfg = match build_config(&a) {
        Ok(c) => c,
        Err(e) => return fail(e),
    };
    let report = brokr_core::run_scan(cfg, brokr_core::checks::all()).await;
    emit(&report, &a.out)
}

fn checks(a: ChecksArgs) -> ExitCode {
    if a.markdown {
        print!("{}", brokr_core::report::catalog_markdown());
        return ExitCode::SUCCESS;
    }
    for c in brokr_core::catalog::CATALOG {
        println!(
            "{:<13} {:<8} {:<7} {}",
            c.id,
            c.severity.as_str(),
            if c.active { "active" } else { "passive" },
            c.title
        );
    }
    ExitCode::SUCCESS
}

fn lint(a: LintArgs) -> ExitCode {
    if a.files.is_empty() && !a.env {
        return fail("nothing to lint: give files and/or --env");
    }
    let kind = match a.kind.as_deref().map(|k| (k, brokr_lint::Kind::parse(k))) {
        Some((k, None)) => return fail(format!("unknown --kind {k:?}")),
        Some((_, k)) => k,
        None => None,
    };
    let report = brokr_lint::lint(&a.files, kind, a.env);
    emit(&report, &a.out)
}

fn docs(a: DocsArgs) -> ExitCode {
    let mut files = vec![(a.out.join("checks.md"), brokr_core::report::catalog_markdown())];
    for b in ["mosquitto", "emqx", "hivemq"] {
        if let Some(g) = brokr_core::report::hardening_guide(b) {
            files.push((a.out.join("hardening").join(format!("{b}.md")), g));
        }
    }
    let mut stale = Vec::new();
    for (path, text) in files {
        if a.check {
            if std::fs::read_to_string(&path).map(|t| t.replace("\r\n", "\n")).ok().as_deref() != Some(text.as_str()) {
                stale.push(path.display().to_string());
            }
            continue;
        }
        if let Some(dir) = path.parent() {
            if let Err(e) = std::fs::create_dir_all(dir) {
                return fail(format!("{}: {e}", dir.display()));
            }
        }
        if let Err(e) = std::fs::write(&path, text) {
            return fail(format!("{}: {e}", path.display()));
        }
        println!("wrote {}", path.display());
    }
    if !stale.is_empty() {
        eprintln!("brokr: out of date (run `brokr docs`): {}", stale.join(", "));
        return ExitCode::from(1);
    }
    ExitCode::SUCCESS
}
