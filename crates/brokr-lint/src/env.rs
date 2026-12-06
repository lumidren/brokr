//! `EMQX_*` environment overrides found in `.env` files, compose files, Kubernetes manifests,
//! Helm templates or the current process environment.
//!
//! EMQX maps `EMQX_A__B__C=value` to the config path `a.b.c`. A variable whose name contains a
//! character outside `[A-Za-z0-9_]` (for example `EMQX_AUTHENTICATION__1__HEADERS__X-API-TOKEN`)
//! is not a valid environment variable name: shells refuse it and most runtimes drop it, so EMQX
//! silently keeps the value from the file. The fix is to override the whole map in one variable.

use std::sync::OnceLock;

use brokr_core::Finding;
use regex::Regex;

use crate::hocon::{Doc, Value};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnvVar {
    pub name: String,
    pub value: Option<String>,
    pub line: usize,
}

fn assign_re() -> &'static Regex {
    static R: OnceLock<Regex> = OnceLock::new();
    // `EMQX_X=v`, `export EMQX_X=v`, `- EMQX_X=v`, `EMQX_X: v`, `"EMQX_X": v`, `- name: EMQX_X`
    R.get_or_init(|| {
        Regex::new(r#"^\s*(?:-\s*)?(?:export\s+)?(?:name:\s*)?["']?(EMQX_[^\s"'=:]+)["']?\s*(?:[:=]\s*(.*))?$"#)
            .expect("regex")
    })
}

fn value_re() -> &'static Regex {
    static R: OnceLock<Regex> = OnceLock::new();
    R.get_or_init(|| Regex::new(r#"^\s*value:\s*(.*)$"#).expect("regex"))
}

fn unquote(v: &str) -> String {
    let v = v.trim();
    let v = v.strip_suffix(',').unwrap_or(v).trim();
    if v.len() >= 2 && ((v.starts_with('"') && v.ends_with('"')) || (v.starts_with('\'') && v.ends_with('\''))) {
        v[1..v.len() - 1].to_string()
    } else {
        v.to_string()
    }
}

/// Collect `EMQX_*` assignments from a text file.
pub fn collect(text: &str) -> Vec<EnvVar> {
    let lines: Vec<&str> = text.lines().collect();
    let mut out = Vec::new();
    for (i, l) in lines.iter().enumerate() {
        if l.trim_start().starts_with('#') {
            continue;
        }
        let Some(c) = assign_re().captures(l) else { continue };
        let name = c[1].to_string();
        let is_k8s_name = l.contains("name:");
        let value = if is_k8s_name {
            lines.get(i + 1).and_then(|n| value_re().captures(n)).map(|v| unquote(&v[1]))
        } else {
            c.get(2).map(|v| unquote(v.as_str())).filter(|v| !v.is_empty())
        };
        out.push(EnvVar { name, value, line: i + 1 });
    }
    out
}

pub fn valid_name(name: &str) -> bool {
    !name.is_empty()
        && !name.starts_with(|c: char| c.is_ascii_digit())
        && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
}

/// `EMQX_A__B__C` -> `a.b.c`.
pub fn to_path(name: &str) -> Option<String> {
    let rest = name.strip_prefix("EMQX_")?;
    Some(rest.split("__").map(|s| s.to_ascii_lowercase()).collect::<Vec<_>>().join("."))
}

/// Run LINT-006 on every variable and the EMQX value rules on the valid ones.
pub fn lint(vars: &[EnvVar], file: &str) -> Vec<Finding> {
    let mut out = Vec::new();
    let mut doc = Doc::default();
    for v in vars {
        if !valid_name(&v.name) {
            let segs: Vec<&str> = v.name.split("__").collect();
            let seg_ok = |s: &&str| !s.is_empty() && s.chars().all(|c| c.is_ascii_alphanumeric() || c == '_');
            let bad = segs.iter().position(|s| !seg_ok(s)).unwrap_or(segs.len() - 1);
            let parent = segs[..bad.max(1)].join("__");
            let key = segs[bad..].join(".").to_ascii_lowercase();
            out.push(
                Finding::new("BRK-LINT-006")
                    .evidence(format!(
                        "{} is not a valid environment variable name ({:?} contains characters outside [A-Za-z0-9_]); EMQX never sees it",
                        v.name, segs[bad]
                    ))
                    .remediation(format!(
                        "Override the whole map in one valid variable: {parent}='{{\"{key}\": \"...\"}}' (include every other key of that map too)."
                    ))
                    .at(file, v.line),
            );
            continue;
        }
        if let (Some(path), Some(val)) = (to_path(&v.name), &v.value) {
            let value = if val.starts_with('[') && val.ends_with(']') {
                Value::List(
                    val[1..val.len() - 1]
                        .split(',')
                        .map(|s| s.trim().trim_matches('"').to_string())
                        .filter(|s| !s.is_empty())
                        .collect(),
                )
            } else {
                Value::Scalar(val.clone())
            };
            doc.set(&path, value, v.line);
        }
    }
    out.extend(crate::emqx::lint(&doc, file, true));
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    const COMPOSE: &str = r#"
services:
  emqx:
    environment:
      EMQX_NODE__COOKIE: emqxsecretcookie
      EMQX_AUTHENTICATION__1__HEADERS__X-IRONMESH-HOOK-TOKEN: ${TOKEN}
      - EMQX_AUTHORIZATION__NO_MATCH=allow
      EMQX_LISTENERS__SSL__DEFAULT__SSL_OPTIONS__VERSIONS: '["tlsv1.2", "tlsv1.1"]'
---
env:
  - name: EMQX_DASHBOARD__DEFAULT_PASSWORD
    value: "public"
  - name: EMQX_AUTHENTICATION__1__HEADERS
    value: '{"x-ironmesh-hook-token": "s3cr3t"}'
"#;

    #[test]
    fn collects_all_forms() {
        let v = collect(COMPOSE);
        let names: Vec<&str> = v.iter().map(|x| x.name.as_str()).collect();
        assert_eq!(names.len(), 6);
        assert!(names.contains(&"EMQX_AUTHENTICATION__1__HEADERS__X-IRONMESH-HOOK-TOKEN"));
        let pw = v.iter().find(|x| x.name == "EMQX_DASHBOARD__DEFAULT_PASSWORD").unwrap();
        assert_eq!(pw.value.as_deref(), Some("public"));
    }

    #[test]
    fn flags_invalid_names_and_bad_values() {
        let f = lint(&collect(COMPOSE), "docker-compose.yml");
        let mut ids: Vec<&str> = f.iter().map(|x| x.id.as_str()).collect();
        ids.sort();
        assert_eq!(ids, vec!["BRK-LINT-005", "BRK-LINT-006", "BRK-LINT-009", "BRK-LINT-010", "BRK-LINT-010"]);
        let bad = f.iter().find(|x| x.id == "BRK-LINT-006").unwrap();
        assert!(bad.remediation.starts_with("Override the whole map in one valid variable: EMQX_AUTHENTICATION__1__HEADERS='{\"x-ironmesh-hook-token\""), "{}", bad.remediation);
        assert_eq!(bad.location.as_ref().unwrap().line, 6);
    }

    #[test]
    fn paths() {
        assert_eq!(to_path("EMQX_LISTENERS__SSL__DEFAULT__BIND").as_deref(), Some("listeners.ssl.default.bind"));
        assert!(valid_name("EMQX_A__B"));
        assert!(!valid_name("EMQX_A__X-Y"));
        assert!(!valid_name("EMQX_A.B"));
    }
}
