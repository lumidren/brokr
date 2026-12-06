//! Offline configuration lint for Mosquitto 2.x (`mosquitto.conf`, `acl_file`) and EMQX 5.x
//! (`emqx.conf`, `acl.conf`, `EMQX_*` environment overrides in `.env`, compose, Kubernetes and
//! Helm files, or the current environment).

#![forbid(unsafe_code)]

pub mod emqx;
pub mod env;
pub mod hocon;
pub mod mosquitto;

use std::path::{Path, PathBuf};
use std::time::Instant;

use brokr_core::catalog::{Category, CATALOG};
use brokr_core::{Finding, Report, Skipped};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Mosquitto,
    MosquittoAcl,
    Emqx,
    EmqxAcl,
    Env,
}

impl Kind {
    pub fn parse(s: &str) -> Option<Kind> {
        match s.to_ascii_lowercase().as_str() {
            "mosquitto" => Some(Kind::Mosquitto),
            "mosquitto-acl" => Some(Kind::MosquittoAcl),
            "emqx" => Some(Kind::Emqx),
            "emqx-acl" => Some(Kind::EmqxAcl),
            "env" => Some(Kind::Env),
            _ => None,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Kind::Mosquitto => "mosquitto",
            Kind::MosquittoAcl => "mosquitto-acl",
            Kind::Emqx => "emqx",
            Kind::EmqxAcl => "emqx-acl",
            Kind::Env => "env",
        }
    }

    /// Lint rules that can fire for this kind of input.
    fn rules(self) -> &'static [&'static str] {
        match self {
            Kind::Mosquitto => {
                &["BRK-LINT-001", "BRK-LINT-002", "BRK-LINT-003", "BRK-LINT-004", "BRK-LINT-005", "BRK-LINT-008"]
            }
            Kind::MosquittoAcl | Kind::EmqxAcl => &["BRK-LINT-003"],
            Kind::Emqx => &[
                "BRK-LINT-001",
                "BRK-LINT-002",
                "BRK-LINT-003",
                "BRK-LINT-004",
                "BRK-LINT-005",
                "BRK-LINT-007",
                "BRK-LINT-008",
                "BRK-LINT-009",
                "BRK-LINT-010",
            ],
            Kind::Env => &[
                "BRK-LINT-001",
                "BRK-LINT-002",
                "BRK-LINT-004",
                "BRK-LINT-005",
                "BRK-LINT-006",
                "BRK-LINT-007",
                "BRK-LINT-008",
                "BRK-LINT-009",
                "BRK-LINT-010",
            ],
        }
    }
}

/// Guess what a file is from its name and content.
pub fn detect(path: &Path, text: &str) -> Option<Kind> {
    let name = path.file_name().map(|n| n.to_string_lossy().to_ascii_lowercase()).unwrap_or_default();
    let ext = path.extension().map(|e| e.to_string_lossy().to_ascii_lowercase()).unwrap_or_default();
    if name.starts_with(".env") || name.ends_with(".env") || matches!(ext.as_str(), "yml" | "yaml" | "tpl" | "json") {
        return Some(Kind::Env);
    }
    if name.contains("emqx") || ext == "hocon" {
        return Some(Kind::Emqx);
    }
    let trimmed: Vec<&str> =
        text.lines().map(str::trim).filter(|l| !l.is_empty() && !l.starts_with('#') && !l.starts_with('%')).collect();
    if !trimmed.is_empty() && trimmed.iter().all(|l| l.starts_with('{')) {
        return Some(Kind::EmqxAcl);
    }
    if mosquitto::is_acl(text) {
        return Some(Kind::MosquittoAcl);
    }
    let mosq_keys =
        ["listener", "allow_anonymous", "password_file", "acl_file", "persistence", "per_listener_settings"];
    if trimmed.iter().any(|l| mosq_keys.iter().any(|k| l.split_whitespace().next() == Some(k))) {
        return Some(Kind::Mosquitto);
    }
    if text.contains('{') && (text.contains('=') || text.contains(':')) {
        return Some(Kind::Emqx);
    }
    if text.lines().any(|l| l.trim_start().starts_with("EMQX_")) {
        return Some(Kind::Env);
    }
    None
}

/// Find a file a config refers to: as written, then next to the config by base name (container
/// paths such as `/opt/emqx/etc/acl.conf` usually point at a file mounted from the same folder).
fn resolve(conf: &Path, referenced: &str) -> Option<PathBuf> {
    let p = PathBuf::from(referenced);
    if p.is_file() {
        return Some(p);
    }
    let dir = conf.parent()?;
    let rel = dir.join(&p);
    if rel.is_file() {
        return Some(rel);
    }
    let base = dir.join(p.file_name()?);
    base.is_file().then_some(base)
}

fn display(p: &Path) -> String {
    p.to_string_lossy().replace('\\', "/")
}

/// Lint one file. Returns the kind used and the findings.
pub fn lint_file(path: &Path, kind: Option<Kind>) -> Result<(Kind, Vec<Finding>), String> {
    let text = std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let kind = kind
        .or_else(|| detect(path, &text))
        .ok_or_else(|| format!("{}: cannot tell what this file is; pass --kind", path.display()))?;
    let name = display(path);
    let findings = match kind {
        Kind::Mosquitto => {
            let conf = mosquitto::parse(&text);
            let acl = conf.get("acl_file").and_then(|(p, _)| resolve(path, p));
            let acl_text = acl.as_ref().and_then(|p| std::fs::read_to_string(p).ok());
            let acl_name = acl.as_ref().map(|p| display(p)).unwrap_or_default();
            mosquitto::lint(&text, &name, acl_text.as_deref().map(|t| (t, acl_name.as_str())))
        }
        Kind::MosquittoAcl => mosquitto::lint_acl(&text, &name),
        Kind::Emqx => {
            let doc = hocon::parse(&text);
            let mut f = emqx::lint(&doc, &name, false);
            let files: Vec<String> = doc
                .matching("authorization.sources.*.path")
                .filter_map(|(k, (v, _))| {
                    let ty = doc.str(&format!("{}.type", k.rsplit_once('.').map(|x| x.0).unwrap_or("")));
                    if ty.is_some_and(|(t, _)| t.trim_matches('"') != "file") {
                        return None;
                    }
                    v.as_str().map(str::to_string)
                })
                .collect();
            for p in files {
                if let Some(acl) = resolve(path, p.trim_matches('"')) {
                    if let Ok(t) = std::fs::read_to_string(&acl) {
                        let n = display(&acl);
                        f.extend(emqx::acl_conf(&t, &n).into_iter().map(|(x, l)| x.at(&n, l)));
                    }
                }
            }
            f
        }
        Kind::EmqxAcl => emqx::acl_conf(&text, &name).into_iter().map(|(x, l)| x.at(&name, l)).collect(),
        Kind::Env => env::lint(&env::collect(&text), &name),
    };
    Ok((kind, findings))
}

/// Lint the `EMQX_*` variables of the current process environment.
pub fn lint_process_env() -> Vec<Finding> {
    let vars: Vec<env::EnvVar> = std::env::vars_os()
        .filter_map(|(k, v)| {
            let k = k.to_string_lossy().into_owned();
            k.starts_with("EMQX_").then(|| env::EnvVar {
                name: k,
                value: Some(v.to_string_lossy().into_owned()),
                line: 0,
            })
        })
        .collect();
    env::lint(&vars, "environment")
        .into_iter()
        .map(|mut f| {
            f.location = None;
            f
        })
        .collect()
}

/// Lint several inputs into one report.
pub fn lint(paths: &[PathBuf], kind: Option<Kind>, process_env: bool) -> Report {
    let started = Instant::now();
    let mut names: Vec<String> = paths.iter().map(|p| display(p)).collect();
    if process_env {
        names.push("environment".into());
    }
    let mut report = Report::new("lint", &names.join(", "));
    let mut applicable: Vec<&str> = Vec::new();
    for p in paths {
        match lint_file(p, kind) {
            Ok((k, f)) => {
                report.notes.push(format!("{}: linted as {}", display(p), k.label()));
                applicable.extend(k.rules());
                report.findings.extend(f);
            }
            Err(e) => {
                report.error = Some(e.clone());
                report.notes.push(e);
            }
        }
    }
    if process_env {
        applicable.extend(Kind::Env.rules());
        report.findings.extend(lint_process_env());
    }
    for c in CATALOG.iter().filter(|c| c.category == Category::Lint) {
        if report.findings.iter().any(|f| f.id == c.id) {
            continue;
        }
        if applicable.contains(&c.id) {
            report.passed.push(c.id.to_string());
        } else {
            report.skipped.push(Skipped { id: c.id.into(), reason: "no input of a kind this rule reads".into() });
        }
    }
    report.duration_ms = started.elapsed().as_millis();
    report.sort();
    report
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lab(p: &str) -> PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../lab").join(p)
    }

    #[test]
    fn detects_kinds() {
        assert_eq!(detect(Path::new("emqx.conf"), "node {}"), Some(Kind::Emqx));
        assert_eq!(detect(Path::new("x.conf"), "listener 1883\nallow_anonymous false"), Some(Kind::Mosquitto));
        assert_eq!(detect(Path::new("acl"), "user a\ntopic read x"), Some(Kind::MosquittoAcl));
        assert_eq!(detect(Path::new("acl.conf"), "%% c\n{allow, all}.\n"), Some(Kind::EmqxAcl));
        assert_eq!(detect(Path::new("docker-compose.yml"), "services: {}"), Some(Kind::Env));
        assert_eq!(detect(Path::new(".env"), "EMQX_A=1"), Some(Kind::Env));
    }

    #[test]
    fn emqx_conf_follows_its_acl_file() {
        let r = lint(&[lab("emqx/bad/emqx.conf")], None, false);
        let acl: Vec<_> = r.findings.iter().filter(|f| f.id == "BRK-LINT-003").collect();
        assert_eq!(acl.len(), 2, "{:#?}", r.findings);
        assert!(acl[0].location.as_ref().unwrap().file.ends_with("acl-lab.conf"));
        assert!(r.error.is_none());
    }

    #[test]
    fn hardened_lab_configs_are_clean() {
        let r = lint(&[lab("emqx/hardened/emqx.conf"), lab("mosquitto/hardened/mosquitto.conf")], None, false);
        assert!(r.findings.is_empty(), "{:#?}", r.findings);
        assert!(r.passed.contains(&"BRK-LINT-001".to_string()));
    }

    #[test]
    fn unknown_file_is_a_tool_error() {
        let r = lint(&[PathBuf::from("does/not/exist.conf")], None, false);
        assert!(r.error.is_some());
    }
}
