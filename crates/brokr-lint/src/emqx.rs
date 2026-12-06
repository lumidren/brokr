//! EMQX 5 rules over a flattened HOCON document (from `emqx.conf` or from `EMQX_*` overrides).

use brokr_core::Finding;

use crate::hocon::{segments_match, Doc, Value};

/// Parse an EMQX byte size (`1MB`, `512KB`, `1048576`).
pub fn parse_size(s: &str) -> Option<u64> {
    let t = s.trim().trim_matches('"').to_ascii_uppercase();
    let (num, mult) = if let Some(n) = t.strip_suffix("GB") {
        (n, 1u64 << 30)
    } else if let Some(n) = t.strip_suffix("MB") {
        (n, 1 << 20)
    } else if let Some(n) = t.strip_suffix("KB") {
        (n, 1 << 10)
    } else if let Some(n) = t.strip_suffix('B') {
        (n, 1)
    } else {
        (t.as_str(), 1)
    };
    num.trim().parse::<u64>().ok().map(|n| n * mult)
}

fn is_false(v: &str) -> bool {
    v.trim_matches('"').eq_ignore_ascii_case("false")
}

fn loopback(bind: &str) -> bool {
    let b = bind.trim_matches('"');
    b.starts_with("127.") || b.starts_with("localhost") || b.starts_with("[::1]") || b.starts_with("::1")
}

/// Run the EMQX rules. `partial` is true for env overrides, where absent keys say nothing.
pub fn lint(doc: &Doc, file: &str, partial: bool) -> Vec<Finding> {
    let mut out = Vec::new();
    let at = |f: Finding, line: usize| f.at(file, line);

    // BRK-LINT-001: no authenticator, or authn switched off on a listener.
    if !partial {
        let empty = matches!(doc.get("authentication"), Some((Value::List(l), _)) if l.is_empty());
        let configured = doc
            .objects
            .keys()
            .filter(|k| segments_match("authentication.*", k))
            .any(|k| !doc.str(&format!("{k}.enable")).is_some_and(|(v, _)| is_false(v)));
        if empty || !configured {
            let line = doc
                .get("authentication")
                .map(|x| x.1)
                .or_else(|| doc.objects.get("authentication").copied())
                .unwrap_or(1);
            let any = doc.objects.keys().any(|k| segments_match("authentication.*", k));
            out.push(at(
                Finding::new("BRK-LINT-001").evidence(if any {
                    "every authenticator is disabled (enable = false): EMQX admits every client"
                } else {
                    "no authenticator configured: EMQX admits every client (lint cluster.hocon too if authenticators are managed in the dashboard)"
                }),
                line,
            ));
        }
    }
    for (k, (v, line)) in doc.matching("listeners.*.*.enable_authn") {
        if v.as_str().is_some_and(is_false) {
            out.push(at(Finding::new("BRK-LINT-001").evidence(format!("{k} = false")), *line));
        }
    }

    // BRK-LINT-002: SSL listeners without enforced client certificates.
    for kind in ["ssl", "wss"] {
        let listeners: Vec<(String, usize)> =
            doc.objects_matching(&format!("listeners.{kind}.*")).map(|(k, l)| (k.clone(), l)).collect();
        for (l, line) in listeners {
            if doc.str(&format!("{l}.enable")).is_some_and(|(v, _)| is_false(v)) {
                continue;
            }
            let verify = doc.str(&format!("{l}.ssl_options.verify"));
            let fail = doc.str(&format!("{l}.ssl_options.fail_if_no_peer_cert"));
            let verify_ok = verify.is_some_and(|(v, _)| v.trim_matches('"') == "verify_peer");
            let fail_ok = fail.is_some_and(|(v, _)| v.trim_matches('"') == "true");
            if verify.is_none() && fail.is_none() && partial {
                continue;
            }
            if !verify_ok || !fail_ok {
                let mut f = Finding::new("BRK-LINT-002");
                f = f.evidence(match verify {
                    Some((v, _)) => format!("{l}.ssl_options.verify = {v}"),
                    None => format!("{l}.ssl_options.verify not set (default verify_none)"),
                });
                if !fail_ok {
                    f = f.evidence(format!("{l}.ssl_options.fail_if_no_peer_cert is not true"));
                }
                let line = verify.map(|x| x.1).unwrap_or(line);
                out.push(at(f, line));
            }
        }
    }

    // BRK-LINT-004: plaintext listeners (EMQX enables tcp:default and ws:default unless told not to).
    for kind in ["tcp", "ws"] {
        let mut names: Vec<(String, usize)> =
            doc.objects_matching(&format!("listeners.{kind}.*")).map(|(k, l)| (k.clone(), l)).collect();
        for (k, (_, line)) in doc.matching(&format!("listeners.{kind}.*.*")) {
            let parent = k.rsplit_once('.').map(|x| x.0.to_string()).unwrap_or_default();
            if !names.iter().any(|(n, _)| *n == parent) {
                names.push((parent, *line));
            }
        }
        let default = format!("listeners.{kind}.default");
        if !partial && !names.iter().any(|(n, _)| *n == default) {
            names.push((default, 0));
        }
        for (l, line) in names {
            if doc.str(&format!("{l}.enable")).is_some_and(|(v, _)| is_false(v)) {
                continue;
            }
            let bind = doc.str(&format!("{l}.bind"));
            if bind.is_some_and(|(b, _)| loopback(b)) {
                continue;
            }
            let port = if kind == "tcp" { "1883" } else { "8083" };
            let ev = match (bind, line) {
                (Some((b, _)), _) => format!("{l} enabled on {b}"),
                (None, 0) => format!("{l} is enabled by EMQX's defaults (0.0.0.0:{port}) and not disabled here"),
                (None, _) => format!("{l} enabled on the default bind 0.0.0.0:{port}"),
            };
            out.push(at(Finding::new("BRK-LINT-004").evidence(ev), bind.map(|x| x.1).unwrap_or(line.max(1))));
        }
    }

    // BRK-LINT-005: old TLS versions or @SECLEVEL=0.
    for (k, (v, line)) in doc.matching("listeners.*.*.ssl_options.versions") {
        if let Value::List(vs) = v {
            let old: Vec<&String> = vs.iter().filter(|x| matches!(x.trim_matches('"'), "tlsv1" | "tlsv1.1")).collect();
            if !old.is_empty() {
                out.push(at(
                    Finding::new("BRK-LINT-005").evidence(format!(
                        "{k} includes {}",
                        old.iter().map(|s| s.as_str()).collect::<Vec<_>>().join(", ")
                    )),
                    *line,
                ));
            }
        }
    }
    for (k, (v, line)) in doc.matching("listeners.*.*.ssl_options.ciphers") {
        let text = match v {
            Value::Scalar(s) => s.clone(),
            Value::List(l) => l.join(":"),
        };
        if text.contains("@SECLEVEL=0") {
            out.push(at(Finding::new("BRK-LINT-005").evidence(format!("{k} contains @SECLEVEL=0")), *line));
        }
    }

    // BRK-LINT-008: max packet size above 1 MB.
    let sizes: Vec<(String, String, usize)> = doc
        .matching("mqtt.max_packet_size")
        .chain(doc.matching("zones.*.mqtt.max_packet_size"))
        .filter_map(|(k, (v, l))| v.as_str().map(|s| (k.clone(), s.to_string(), *l)))
        .collect();
    for (k, v, line) in sizes {
        if parse_size(&v).is_some_and(|n| n > 1 << 20) {
            out.push(at(Finding::new("BRK-LINT-008").evidence(format!("{k} = {v} (above 1MB)")), line));
        }
    }

    // BRK-LINT-009: authorization.no_match.
    match doc.str("authorization.no_match") {
        Some((v, line)) if v.trim_matches('"') == "allow" => {
            out.push(at(Finding::new("BRK-LINT-009").evidence("authorization.no_match = allow"), line))
        }
        None if !partial => out.push(at(
            Finding::new("BRK-LINT-009").evidence("authorization.no_match not set: EMQX defaults to allow"),
            doc.objects.get("authorization").copied().unwrap_or(1),
        )),
        _ => {}
    }

    // BRK-LINT-010: well-known default secrets.
    if let Some((v, line)) = doc.str("node.cookie") {
        if v.trim_matches('"') == "emqxsecretcookie" {
            out.push(at(
                Finding::new("BRK-LINT-010")
                    .evidence("node.cookie is the documented default \"emqxsecretcookie\": anyone reaching the Erlang distribution port can join or control the node"),
                line,
            ));
        }
    }
    if let Some((v, line)) = doc.str("dashboard.default_password") {
        if v.trim_matches('"') == "public" {
            out.push(at(Finding::new("BRK-LINT-010").evidence("dashboard.default_password = public"), line));
        }
    }

    // BRK-LINT-007: ${cert_pem} in an HTTP body template.
    for (k, (v, line)) in &doc.entries {
        let hit = match v {
            Value::Scalar(s) => s.contains("${cert_pem}"),
            Value::List(l) => l.iter().any(|s| s.contains("${cert_pem}")),
        };
        if hit {
            out.push(at(
                Finding::new("BRK-LINT-007")
                    .evidence(format!("{k} sends ${{cert_pem}}: EMQX 5.8 renders it as base64 DER without PEM armour")),
                *line,
            ));
        }
    }

    // Inline file-authorization rules.
    for (k, (v, line)) in doc.matching("authorization.sources.*.rules") {
        if let Some(text) = v.as_str() {
            for (f, l) in acl_conf(text, file) {
                out.push(f.at(file, line + l - 1).evidence(format!("in {k}")));
            }
        }
    }
    out
}

/// EMQX `acl.conf` (Erlang terms): rules that grant everything.
pub fn acl_conf(text: &str, file: &str) -> Vec<(Finding, usize)> {
    let mut out = Vec::new();
    for (i, raw) in text.lines().enumerate() {
        let line = raw.split('%').next().unwrap_or("").trim();
        let compact: String = line.chars().filter(|c| !c.is_whitespace()).collect();
        if !compact.starts_with("{allow,") {
            continue;
        }
        let lineno = i + 1;
        if compact.starts_with("{allow,all}") {
            out.push((
                Finding::new("BRK-LINT-003")
                    .evidence(format!("`{line}` allows every client every action on every topic not denied earlier")),
                lineno,
            ));
            continue;
        }
        let wildcard = compact.contains("[\"#\"]") || compact.contains(",\"#\"]") || compact.contains("[\"#\",");
        if compact.starts_with("{allow,all,") && wildcard {
            out.push((Finding::new("BRK-LINT-003").evidence(format!("`{line}` grants '#' to all clients")), lineno));
        }
    }
    let _ = file;
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hocon::parse;

    fn ids(f: &[Finding]) -> Vec<&str> {
        let mut v: Vec<&str> = f.iter().map(|f| f.id.as_str()).collect();
        v.sort();
        v.dedup();
        v
    }

    #[test]
    fn sizes() {
        assert_eq!(parse_size("1MB"), Some(1 << 20));
        assert_eq!(parse_size("\"512KB\""), Some(512 << 10));
        assert_eq!(parse_size("2048"), Some(2048));
        assert_eq!(parse_size("lots"), None);
    }

    #[test]
    fn default_like_config_flags_everything() {
        let d = parse(include_str!("../../../lab/emqx/bad/emqx.conf"));
        let f = lint(&d, "emqx.conf", false);
        assert_eq!(
            ids(&f),
            vec![
                "BRK-LINT-001",
                "BRK-LINT-002",
                "BRK-LINT-004",
                "BRK-LINT-005",
                "BRK-LINT-007",
                "BRK-LINT-008",
                "BRK-LINT-009",
                "BRK-LINT-010"
            ]
        );
        assert!(f.iter().all(|x| x.location.is_some()));
        assert!(f.iter().any(|x| x.severity == brokr_core::Severity::Info && x.id == "BRK-LINT-007"));
    }

    #[test]
    fn hardened_config_is_clean() {
        let d = parse(include_str!("../../../lab/emqx/hardened/emqx.conf"));
        let f = lint(&d, "emqx.conf", false);
        assert!(f.is_empty(), "{f:#?}");
    }
}
