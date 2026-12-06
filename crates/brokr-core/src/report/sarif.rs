//! SARIF 2.1.0 for GitHub code scanning.
//!
//! * Every catalogue entry becomes a rule with `security-severity`, so GitHub ranks alerts.
//! * Lint findings point at the config file and line. Scan findings have no source line; they
//!   point at an anchor file (`--sarif-anchor`, the GitHub Action passes its workflow file) or at a
//!   synthetic `brokr/<host>-<port>` path.
//! * `partialFingerprints` are stable across runs (rule id + target/location + first evidence line
//!   without volatile parts), so re-scans update alerts instead of duplicating them.

use serde_json::{json, Value};

use crate::catalog::{CheckInfo, CATALOG};
use crate::cert::sha256_hex;
use crate::model::{Finding, Report, Severity};

fn level(s: Severity) -> &'static str {
    match s {
        Severity::Critical | Severity::High => "error",
        Severity::Medium => "warning",
        Severity::Low | Severity::Info => "note",
    }
}

/// GitHub buckets: >= 9 critical, >= 7 high, >= 4 medium, > 0 low.
fn security_severity(s: Severity) -> Option<&'static str> {
    match s {
        Severity::Critical => Some("9.5"),
        Severity::High => Some("8.0"),
        Severity::Medium => Some("5.5"),
        Severity::Low => Some("3.0"),
        Severity::Info => None,
    }
}

fn pascal(title: &str) -> String {
    title
        .split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|w| !w.is_empty())
        .map(|w| {
            let mut c = w.chars();
            c.next().map(|f| f.to_ascii_uppercase().to_string() + c.as_str()).unwrap_or_default()
        })
        .collect()
}

fn rule(c: &CheckInfo) -> Value {
    let mut props = json!({
        "tags": ["security", "mqtt", c.category.label()],
        "precision": "high",
    });
    if let Some(s) = security_severity(c.severity) {
        props["security-severity"] = json!(s);
    }
    let refs: Vec<String> = c.references.iter().map(|r| format!("- <{r}>")).collect();
    let markdown = format!(
        "**{}**\n\n{}\n\n**Fix:** {}\n\n| Broker | How |\n|---|---|\n| Mosquitto | {} |\n| EMQX | {} |\n| HiveMQ CE | {} |\n\n**References**\n\n{}",
        c.title,
        c.catches,
        c.fix,
        c.mosquitto.replace('|', "\\|"),
        c.emqx.replace('|', "\\|"),
        c.hivemq.replace('|', "\\|"),
        refs.join("\n")
    );
    json!({
        "id": c.id,
        "name": pascal(c.title),
        "shortDescription": { "text": c.title },
        "fullDescription": { "text": c.catches },
        "help": { "text": c.fix, "markdown": markdown },
        "helpUri": c.references.first().copied().unwrap_or("https://github.com/lumidren/brokr"),
        "defaultConfiguration": { "level": level(c.severity) },
        "properties": props,
    })
}

/// Strip digits so timings, counts and dates do not change the fingerprint.
fn stable(s: &str) -> String {
    s.chars().filter(|c| !c.is_ascii_digit()).collect()
}

fn result(f: &Finding, r: &Report, anchor: Option<&str>, index: usize) -> Value {
    let (uri, line, where_) = match (&f.location, anchor) {
        (Some(l), _) => (l.file.clone(), l.line.max(1), format!("{}:{}", l.file, l.line)),
        (None, Some(a)) => (a.to_string(), 1, r.target.clone()),
        (None, None) => {
            let synthetic = r.target.split("://").nth(1).unwrap_or(&r.target).replace([':', '/', '[', ']'], "-");
            (format!("brokr/{synthetic}"), 1, r.target.clone())
        }
    };
    let mut text = format!("{} ({})", f.title, where_);
    for e in &f.evidence {
        text.push_str("\n- ");
        text.push_str(e);
    }
    text.push_str("\nFix: ");
    text.push_str(&f.remediation);
    let fp = sha256_hex(
        format!("{}|{}|{}", f.id, where_, f.evidence.first().map(|e| stable(e)).unwrap_or_default()).as_bytes(),
    );
    json!({
        "ruleId": f.id,
        "ruleIndex": index,
        "level": level(f.severity),
        "message": { "text": text },
        "locations": [{
            "physicalLocation": {
                "artifactLocation": { "uri": uri },
                "region": { "startLine": line }
            }
        }],
        "partialFingerprints": { "brokrFinding/v1": &fp[..32] },
        "properties": { "severity": f.severity.as_str(), "target": r.target },
    })
}

/// Render a report as SARIF 2.1.0.
pub fn render(r: &Report, anchor: Option<&str>) -> String {
    let rules: Vec<Value> = CATALOG.iter().map(rule).collect();
    let results: Vec<Value> = r
        .findings
        .iter()
        .map(|f| {
            let index = CATALOG.iter().position(|c| c.id == f.id).unwrap_or(0);
            result(f, r, anchor, index)
        })
        .collect();
    let mut notifications: Vec<Value> = r
        .skipped
        .iter()
        .map(|s| json!({ "level": "note", "message": { "text": format!("{} skipped: {}", s.id, s.reason) } }))
        .collect();
    if let Some(e) = &r.error {
        notifications.push(json!({ "level": "error", "message": { "text": e } }));
    }
    let doc = json!({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "brokr",
                    "version": r.version,
                    "semanticVersion": r.version,
                    "informationUri": "https://github.com/lumidren/brokr",
                    "rules": rules,
                }
            },
            "automationDetails": { "id": format!("brokr/{}/", r.kind) },
            "invocations": [{
                "executionSuccessful": r.error.is_none(),
                "startTimeUtc": r.started,
                "toolExecutionNotifications": notifications,
            }],
            "results": results,
        }]
    });
    let mut s = serde_json::to_string_pretty(&doc).unwrap_or_default();
    s.push('\n');
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    fn report() -> Report {
        let mut r = Report::new("scan", "mqtts://broker.example:8883");
        r.findings.push(Finding::new("BRK-TLS-002").evidence("ServerHello for TLS 1.1 after 123 ms"));
        r.findings.push(Finding::new("BRK-LINT-001").evidence("allow_anonymous true").at("conf/mosquitto.conf", 3));
        r
    }

    #[test]
    fn structure() {
        let v: Value = serde_json::from_str(&render(&report(), None)).unwrap();
        assert_eq!(v["version"], "2.1.0");
        let run = &v["runs"][0];
        assert_eq!(run["tool"]["driver"]["rules"].as_array().unwrap().len(), CATALOG.len());
        let rule = &run["tool"]["driver"]["rules"][1];
        assert_eq!(rule["id"], "BRK-TLS-002");
        assert_eq!(rule["name"], "TLSOlderThan12Accepted");
        assert_eq!(rule["properties"]["security-severity"], "8.0");
        let res = run["results"].as_array().unwrap();
        assert_eq!(res[0]["ruleIndex"], 1);
        assert_eq!(res[0]["level"], "error");
        assert_eq!(res[0]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"], "brokr/broker.example-8883");
        assert_eq!(res[1]["locations"][0]["physicalLocation"]["region"]["startLine"], 3);
    }

    #[test]
    fn anchor_and_stable_fingerprints() {
        let a: Value = serde_json::from_str(&render(&report(), Some(".github/workflows/mqtt.yml"))).unwrap();
        assert_eq!(
            a["runs"][0]["results"][0]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"],
            ".github/workflows/mqtt.yml"
        );
        let mut r2 = report();
        r2.findings[0].evidence[0] = "ServerHello for TLS 1.1 after 456 ms".into();
        let b: Value = serde_json::from_str(&render(&r2, Some(".github/workflows/mqtt.yml"))).unwrap();
        assert_eq!(
            a["runs"][0]["results"][0]["partialFingerprints"],
            b["runs"][0]["results"][0]["partialFingerprints"]
        );
    }
}
