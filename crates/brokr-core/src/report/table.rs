//! Human-readable terminal report.

use std::fmt::Write;

use crate::model::{Report, Severity};

fn paint(s: &str, code: &str, color: bool) -> String {
    if color {
        format!("\x1b[{code}m{s}\x1b[0m")
    } else {
        s.to_string()
    }
}

fn sev_color(s: Severity) -> &'static str {
    match s {
        Severity::Critical => "1;35",
        Severity::High => "1;31",
        Severity::Medium => "1;33",
        Severity::Low => "1;36",
        Severity::Info => "2",
    }
}

pub fn render(r: &Report, color: bool) -> String {
    let mut o = String::new();
    let secs = r.duration_ms as f64 / 1000.0;
    let _ = write!(o, "{} {} {}  {}", paint("brokr", "1", color), r.version, r.kind, r.target);
    if r.kind == "scan" {
        let _ = write!(o, "  ({} connections, {secs:.1}s)", r.connections);
    }
    o.push_str("\n\n");
    if let Some(e) = &r.error {
        let _ = writeln!(o, "{} {e}\n", paint("error:", "1;31", color));
    }
    if r.findings.is_empty() && r.error.is_none() {
        let _ = writeln!(o, "{}\n", paint("No findings.", "1;32", color));
    }
    for f in &r.findings {
        let sev = format!("{:<8}", f.severity.as_str().to_uppercase());
        let loc = f.location.as_ref().map(|l| format!("  {}:{}", l.file, l.line)).unwrap_or_default();
        let _ = writeln!(
            o,
            " {} {}  {}{}",
            paint(&sev, sev_color(f.severity), color),
            paint(&f.id, "1", color),
            f.title,
            loc
        );
        for e in &f.evidence {
            let _ = writeln!(o, "          - {e}");
        }
        let _ = writeln!(o, "          {} {}", paint("fix:", "32", color), f.remediation);
        o.push('\n');
    }
    let count = |s: Severity| r.findings.iter().filter(|f| f.severity == s).count();
    let _ = writeln!(
        o,
        "Summary: {} critical, {} high, {} medium, {} low, {} info | {} passed | {} skipped",
        count(Severity::Critical),
        count(Severity::High),
        count(Severity::Medium),
        count(Severity::Low),
        count(Severity::Info),
        r.passed.len(),
        r.skipped.len()
    );
    if !r.skipped.is_empty() {
        o.push_str("\nSkipped:\n");
        for s in &r.skipped {
            let _ = writeln!(o, "  {:<13} {}", s.id, s.reason);
        }
    }
    if !r.notes.is_empty() {
        o.push_str("\nNotes:\n");
        for n in &r.notes {
            let _ = writeln!(o, "  - {n}");
        }
    }
    o
}
