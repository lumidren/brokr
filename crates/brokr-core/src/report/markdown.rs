//! Markdown: scan/lint reports (for PR comments and job summaries), the check catalogue table and
//! the per-broker hardening guides, all generated from the catalogue.

use std::fmt::Write;

use crate::catalog::{Category, CATALOG};
use crate::model::{Report, Severity};

fn esc(s: &str) -> String {
    s.replace('|', "\\|").replace('\n', " ")
}

/// The check catalogue as a Markdown table (README).
pub fn catalog_markdown() -> String {
    let mut o = String::from("| ID | Severity | Mode | What it catches | Fix |\n|---|---|---|---|---|\n");
    for c in CATALOG {
        let mode = match (c.category, c.active) {
            (Category::Lint, _) => "lint",
            (_, true) => "active",
            (_, false) => "passive",
        };
        let _ = writeln!(o, "| `{}` | {} | {} | {} | {} |", c.id, c.severity, mode, esc(c.catches), esc(c.fix));
    }
    o
}

/// Hardening guide for one broker, generated from the remediation texts.
pub fn hardening_guide(broker: &str) -> Option<String> {
    let (name, pick): (&str, fn(&crate::catalog::CheckInfo) -> &'static str) = match broker {
        "mosquitto" => ("Eclipse Mosquitto 2.x", |c| c.mosquitto),
        "emqx" => ("EMQX 5.x", |c| c.emqx),
        "hivemq" => ("HiveMQ Community Edition", |c| c.hivemq),
        _ => return None,
    };
    let mut o = format!(
        "# Hardening {name}\n\n\
