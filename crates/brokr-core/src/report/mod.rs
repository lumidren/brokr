//! Report formats: human table, JSON, SARIF 2.1.0 and Markdown.

pub mod markdown;
pub mod sarif;
pub mod table;

pub use markdown::{catalog_markdown, hardening_guide};

use crate::model::Report;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Format {
    Table,
    Json,
    Sarif,
    Markdown,
}

impl Format {
    pub fn parse(s: &str) -> Option<Format> {
        match s.to_ascii_lowercase().as_str() {
            "table" | "human" | "text" => Some(Format::Table),
            "json" => Some(Format::Json),
            "sarif" => Some(Format::Sarif),
            "markdown" | "md" => Some(Format::Markdown),
            _ => None,
        }
    }
}

/// Render `r`; `anchor` is the file SARIF results without a source location point at.
pub fn render(r: &Report, f: Format, color: bool, anchor: Option<&str>) -> String {
    match f {
        Format::Table => table::render(r, color),
        Format::Json => json(r),
        Format::Sarif => sarif::render(r, anchor),
        Format::Markdown => markdown::render(r),
    }
}

pub fn json(r: &Report) -> String {
    let mut s = serde_json::to_string_pretty(r).unwrap_or_else(|e| format!("{{\"error\": \"{e}\"}}"));
    s.push('\n');
    s
}
