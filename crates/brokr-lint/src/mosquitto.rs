//! Mosquitto 2.x rules for `mosquitto.conf` and `acl_file`.

use brokr_core::Finding;

#[derive(Debug, Default, Clone)]
pub struct Listener {
    pub port: String,
    pub bind: Option<String>,
    pub line: usize,
    /// Option name -> (value, line), for options that follow this `listener` line.
    pub opts: Vec<(String, String, usize)>,
}

impl Listener {
    fn get(&self, k: &str) -> Option<(&str, usize)> {
        self.opts.iter().rev().find(|(n, _, _)| n == k).map(|(_, v, l)| (v.as_str(), *l))
    }
}

#[derive(Debug, Default)]
pub struct Conf {
    /// Options outside any listener block.
    pub global: Vec<(String, String, usize)>,
    pub listeners: Vec<Listener>,
}

impl Conf {
    pub fn get(&self, k: &str) -> Option<(&str, usize)> {
        let mut all = self.global.iter().chain(self.listeners.iter().flat_map(|l| l.opts.iter()));
        all.rfind(|(n, _, _)| n == k).map(|(_, v, l)| (v.as_str(), *l))
    }

    pub fn all(&self, k: &str) -> Vec<(&str, usize)> {
        let all = self.global.iter().chain(self.listeners.iter().flat_map(|l| l.opts.iter()));
        all.filter(|(n, _, _)| n == k).map(|(_, v, l)| (v.as_str(), *l)).collect()
    }
}

/// Options that always apply to the whole broker, wherever they appear.
const GLOBAL: &[&str] = &[
    "allow_anonymous",
    "password_file",
    "acl_file",
    "plugin",
    "auth_plugin",
    "per_listener_settings",
    "max_packet_size",
    "max_qos",
    "sys_interval",
    "persistence",
];

pub fn parse(text: &str) -> Conf {
    let mut c = Conf::default();
    for (i, raw) in text.lines().enumerate() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let (key, val) = match line.split_once(char::is_whitespace) {
            Some((k, v)) => (k.to_string(), v.trim().to_string()),
            None => (line.to_string(), String::new()),
        };
        if key == "listener" {
            let mut parts = val.split_whitespace();
            c.listeners.push(Listener {
                port: parts.next().unwrap_or("").to_string(),
                bind: parts.next().map(str::to_string),
                line: i + 1,
                opts: Vec::new(),
            });
            continue;
        }
        if key == "port" {
            // Deprecated default listener.
            c.listeners.push(Listener { port: val.clone(), bind: None, line: i + 1, opts: Vec::new() });
            continue;
        }
        match c.listeners.last_mut() {
            Some(l) if !GLOBAL.contains(&key.as_str()) => l.opts.push((key, val, i + 1)),
            _ => c.global.push((key, val, i + 1)),
        }
    }
    c
}

fn loopback(bind: &str) -> bool {
    bind.starts_with("127.")
        || bind == "localhost"
        || bind == "::1"
        || bind.starts_with("unix:")
        || bind.starts_with('/')
}

/// Lint `mosquitto.conf`. `acl` is the content of the referenced `acl_file`, if it was readable.
pub fn lint(text: &str, file: &str, acl: Option<(&str, &str)>) -> Vec<Finding> {
    let c = parse(text);
    let mut out = Vec::new();

    for (v, line) in c.all("allow_anonymous") {
        if v.eq_ignore_ascii_case("true") {
            out.push(Finding::new("BRK-LINT-001").evidence("allow_anonymous true").at(file, line));
        }
    }

    for l in &c.listeners {
        let ws = l.get("protocol").is_some_and(|(p, _)| p == "websockets");
        let tls = l.get("certfile").is_some() || l.get("psk_hint").is_some();
        let bind = l.bind.clone().or_else(|| l.get("bind_address").map(|x| x.0.to_string()));
        let where_ = bind.clone().unwrap_or_else(|| "all interfaces".into());
        if !tls && !bind.as_deref().is_some_and(loopback) {
            out.push(
                Finding::new("BRK-LINT-004")
                    .evidence(format!(
                        "listener {} ({}) on {where_} has no certfile",
                        l.port,
                        if ws { "MQTT over WebSocket" } else { "MQTT" }
                    ))
                    .at(file, l.line),
            );
        }
        if l.get("certfile").is_some() {
            let req = l.get("require_certificate");
            if !req.is_some_and(|(v, _)| v.eq_ignore_ascii_case("true")) {
                out.push(
                    Finding::new("BRK-LINT-002")
                        .evidence(format!("TLS listener {} without require_certificate true", l.port))
                        .at(file, req.map(|x| x.1).unwrap_or(l.line)),
                );
            }
        }
        if let Some((v, line)) = l.get("tls_version") {
            if matches!(v, "tlsv1" | "tlsv1.1") {
                out.push(
                    Finding::new("BRK-LINT-005")
                        .evidence(format!("listener {}: tls_version {v}", l.port))
                        .at(file, line),
                );
            }
        }
        if let Some((v, line)) = l.get("ciphers") {
            if v.contains("@SECLEVEL=0") {
                out.push(
                    Finding::new("BRK-LINT-005")
                        .evidence(format!(
                            "listener {}: ciphers contain @SECLEVEL=0 (re-enables broken suites)",
                            l.port
                        ))
                        .at(file, line),
                );
            }
        }
    }

    match c.get("max_packet_size") {
        None => out.push(
            Finding::new("BRK-LINT-008")
                .evidence("max_packet_size not set: Mosquitto accepts packets up to 256 MB")
                .at(file, 1),
        ),
        Some((v, line)) => {
            if v.parse::<u64>().map(|n| n == 0 || n > 1 << 20).unwrap_or(false) {
                out.push(Finding::new("BRK-LINT-008").evidence(format!("max_packet_size {v}")).at(file, line));
            }
        }
    }

    let plugin = c.all("plugin").into_iter().chain(c.all("auth_plugin")).next();
    match (c.get("acl_file"), acl) {
        (Some(_), Some((acl_text, acl_name))) => out.extend(lint_acl(acl_text, acl_name)),
        (Some((path, line)), None) => {
            out.push(
                Finding::new("BRK-LINT-003")
                    .severity(brokr_core::Severity::Info)
                    .evidence(format!("acl_file {path} could not be read; lint it directly with `brokr lint <file>`"))
                    .at(file, line),
            );
        }
        (None, _) if plugin.is_none() => {
            if let Some((_, line)) = c.get("password_file") {
                out.push(
                    Finding::new("BRK-LINT-003")
                        .evidence("password_file without acl_file or an auth plugin: every authenticated client may read and write every topic")
                        .at(file, line),
                );
            }
        }
        _ => {}
    }
    out
}

/// Lint a Mosquitto `acl_file`.
pub fn lint_acl(text: &str, file: &str) -> Vec<Finding> {
    let mut out = Vec::new();
    let mut user: Option<String> = None;
    for (i, raw) in text.lines().enumerate() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let mut parts = line.splitn(2, char::is_whitespace);
        let kw = parts.next().unwrap_or("");
        let rest = parts.next().unwrap_or("").trim();
        match kw {
            "user" => user = Some(rest.to_string()),
            "topic" | "pattern" => {
                let (access, topic) = match rest.split_once(char::is_whitespace) {
                    Some((a, t)) if matches!(a, "read" | "write" | "readwrite" | "deny" | "subscribe") => (a, t.trim()),
                    _ => ("readwrite", rest),
                };
                if access == "deny" || topic != "#" {
                    continue;
                }
                let who = match (&user, kw) {
                    (_, "pattern") => "every client".to_string(),
                    (Some(u), _) => format!("user {u}"),
                    (None, _) => "anonymous clients".to_string(),
                };
                out.push(
                    Finding::new("BRK-LINT-003")
                        .evidence(format!("`{line}` grants {access} on '#' to {who}"))
                        .at(file, i + 1),
                );
            }
            _ => {}
        }
    }
    out
}

/// Looks like a Mosquitto ACL file rather than a config file.
pub fn is_acl(text: &str) -> bool {
    let mut acl = 0;
    let mut other = 0;
    for l in text.lines().map(str::trim).filter(|l| !l.is_empty() && !l.starts_with('#')) {
        match l.split_whitespace().next() {
            Some("topic" | "user" | "pattern") => acl += 1,
            _ => other += 1,
        }
    }
    acl > 0 && other == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ids(f: &[Finding]) -> Vec<&str> {
        let mut v: Vec<&str> = f.iter().map(|f| f.id.as_str()).collect();
        v.sort();
        v.dedup();
        v
    }

    #[test]
    fn bad_lab_config() {
        let f = lint(include_str!("../../../lab/mosquitto/bad/mosquitto.conf"), "mosquitto.conf", None);
        assert_eq!(
            ids(&f),
            vec!["BRK-LINT-001", "BRK-LINT-002", "BRK-LINT-003", "BRK-LINT-004", "BRK-LINT-005", "BRK-LINT-008"]
        );
        let plain: Vec<_> = f.iter().filter(|x| x.id == "BRK-LINT-004").collect();
        assert_eq!(plain.len(), 2, "1883 and 8083");
        assert_eq!(f.iter().find(|x| x.id == "BRK-LINT-001").unwrap().location.as_ref().unwrap().line, 3);
    }

    #[test]
    fn hardened_lab_config() {
        let f = lint(include_str!("../../../lab/mosquitto/hardened/mosquitto.conf"), "mosquitto.conf", None);
        assert!(f.is_empty(), "{f:#?}");
    }

    #[test]
    fn acl_wildcards() {
        let acl = "# comment\ntopic read $SYS/#\ntopic readwrite #\nuser alice\ntopic devices/alice/#\npattern write #\nuser bob\ntopic deny #\n";
        assert!(is_acl(acl));
        let f = lint_acl(acl, "acl");
        assert_eq!(f.len(), 2);
        assert!(f[0].evidence[0].contains("anonymous clients"));
        assert!(f[1].evidence[0].contains("every client"));
        assert!(!is_acl("listener 1883\ntopic #"));
    }
}
