//! Finding model shared by scans and config lint.

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

impl Severity {
    pub fn as_str(self) -> &'static str {
        match self {
            Severity::Info => "info",
            Severity::Low => "low",
            Severity::Medium => "medium",
            Severity::High => "high",
            Severity::Critical => "critical",
        }
    }

    pub fn parse(s: &str) -> Option<Severity> {
        match s.to_ascii_lowercase().as_str() {
            "info" | "informational" => Some(Severity::Info),
            "low" => Some(Severity::Low),
            "medium" | "moderate" => Some(Severity::Medium),
            "high" => Some(Severity::High),
            "critical" => Some(Severity::Critical),
            _ => None,
        }
    }
}

impl std::fmt::Display for Severity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Where a lint finding sits in a file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Location {
    pub file: String,
    pub line: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Finding {
    pub id: String,
    pub title: String,
    pub severity: Severity,
    /// Facts observed on the wire or in the file, one per entry. Secrets are redacted.
    pub evidence: Vec<String>,
    pub remediation: String,
    pub references: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub location: Option<Location>,
}

impl Finding {
    /// A finding with the catalogue defaults for `id`.
    pub fn new(id: &str) -> Finding {
        let info = crate::catalog::get(id).unwrap_or_else(|| panic!("check {id} is not in the catalogue"));
        Finding {
            id: info.id.to_string(),
            title: info.title.to_string(),
            severity: info.severity,
            evidence: Vec::new(),
            remediation: info.fix.to_string(),
            references: info.references.iter().map(|s| s.to_string()).collect(),
            location: None,
        }
    }

    pub fn severity(mut self, s: Severity) -> Self {
        self.severity = s;
        self
    }

    pub fn evidence(mut self, e: impl Into<String>) -> Self {
        self.evidence.push(e.into());
        self
    }

    pub fn at(mut self, file: &str, line: usize) -> Self {
        self.location = Some(Location { file: file.to_string(), line });
        self
    }

    pub fn remediation(mut self, r: impl Into<String>) -> Self {
        self.remediation = r.into();
        self
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Skipped {
    pub id: String,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Report {
    pub tool: String,
    pub version: String,
    /// `scan` or `lint`.
    pub kind: String,
    /// Broker URL for a scan, file list for a lint.
    pub target: String,
    pub started: String,
    pub duration_ms: u128,
    pub findings: Vec<Finding>,
    /// Checks that ran and found nothing.
    pub passed: Vec<String>,
    pub skipped: Vec<Skipped>,
    pub notes: Vec<String>,
    /// TCP connections opened (scan only).
    pub connections: usize,
    /// Set when the scan could not run at all (target unreachable, unreadable input).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

impl Report {
    pub fn new(kind: &str, target: &str) -> Report {
        Report {
            tool: "brokr".into(),
            version: env!("CARGO_PKG_VERSION").into(),
            kind: kind.into(),
            target: target.into(),
            started: now_rfc3339(),
            duration_ms: 0,
            findings: Vec::new(),
            passed: Vec::new(),
            skipped: Vec::new(),
            notes: Vec::new(),
            connections: 0,
            error: None,
        }
    }

    pub fn max_severity(&self) -> Option<Severity> {
        self.findings.iter().map(|f| f.severity).max()
    }

    /// Sort findings by severity (highest first), then id, then location.
    pub fn sort(&mut self) {
        self.findings.sort_by(|a, b| {
            b.severity.cmp(&a.severity).then_with(|| a.id.cmp(&b.id)).then_with(|| {
                let la = a.location.as_ref().map(|l| (l.file.clone(), l.line));
                let lb = b.location.as_ref().map(|l| (l.file.clone(), l.line));
                la.cmp(&lb)
            })
        });
    }

    /// Distinct finding ids, sorted: the shape the golden lab tests compare.
    pub fn finding_ids(&self) -> Vec<String> {
        let mut ids: Vec<String> = self.findings.iter().map(|f| f.id.clone()).collect();
        ids.sort();
        ids.dedup();
        ids
    }
}

pub fn now_rfc3339() -> String {
    time::OffsetDateTime::now_utc()
        .format(&time::format_description::well_known::Rfc3339)
        .unwrap_or_else(|_| "unknown".into())
}
