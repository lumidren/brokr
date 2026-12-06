//! Broker version detection from `$SYS` and matching against the bundled NVD extract
//! (`crates/brokr-core/data/cves.json`, rebuilt by `tools/nvd_sync.py`).

use std::cmp::Ordering;
use std::sync::OnceLock;

use serde::Deserialize;

use crate::model::Severity;

static DATA: &str = include_str!("../data/cves.json");

#[derive(Debug, Clone, Deserialize)]
pub struct Range {
    #[serde(rename = "versionStartIncluding")]
    pub start_including: Option<String>,
    #[serde(rename = "versionStartExcluding")]
    pub start_excluding: Option<String>,
    #[serde(rename = "versionEndIncluding")]
    pub end_including: Option<String>,
    #[serde(rename = "versionEndExcluding")]
    pub end_excluding: Option<String>,
    pub exact: Option<String>,
    #[serde(default)]
    pub any: bool,
}

#[derive(Debug, Clone, Deserialize)]
pub struct Cve {
    pub cve: String,
    pub cvss: Option<f64>,
    pub severity: String,
    pub summary: String,
    pub affected: Vec<Range>,
    pub source: String,
}

#[derive(Debug, Deserialize)]
struct Db {
    generated: String,
    products: std::collections::HashMap<String, Vec<Cve>>,
}

fn db() -> &'static Db {
    static D: OnceLock<Db> = OnceLock::new();
    D.get_or_init(|| serde_json::from_str(DATA).expect("bundled cves.json is valid"))
}

pub fn generated() -> &'static str {
    &db().generated
}

/// Compare dotted versions numerically (`2.0.9 < 2.0.16`); a missing part counts as 0 and a
/// non-numeric suffix (`2.0.18a`) only breaks ties.
pub fn cmp_versions(a: &str, b: &str) -> Ordering {
    let parts = |s: &str| -> Vec<(u64, String)> {
        s.split(['.', '-'])
            .map(|p| {
                let digits: String = p.chars().take_while(|c| c.is_ascii_digit()).collect();
                (digits.parse().unwrap_or(0), p[digits.len()..].to_string())
            })
            .collect()
    };
    let (pa, pb) = (parts(a), parts(b));
    for i in 0..pa.len().max(pb.len()) {
        let x = pa.get(i).cloned().unwrap_or((0, String::new()));
        let y = pb.get(i).cloned().unwrap_or((0, String::new()));
        match x.0.cmp(&y.0).then_with(|| x.1.cmp(&y.1)) {
            Ordering::Equal => continue,
            o => return o,
        }
    }
    Ordering::Equal
}

impl Range {
    pub fn contains(&self, v: &str) -> bool {
        if self.any {
            return true;
        }
        if let Some(e) = &self.exact {
            return cmp_versions(v, e) == Ordering::Equal;
        }
        let lo_ok = match (&self.start_including, &self.start_excluding) {
            (Some(s), _) => cmp_versions(v, s) != Ordering::Less,
            (None, Some(s)) => cmp_versions(v, s) == Ordering::Greater,
            _ => true,
        };
        let hi_ok = match (&self.end_including, &self.end_excluding) {
            (Some(e), _) => cmp_versions(v, e) != Ordering::Greater,
            (None, Some(e)) => cmp_versions(v, e) == Ordering::Less,
            _ => true,
        };
        lo_ok && hi_ok
    }

    pub fn describe(&self) -> String {
        if let Some(e) = &self.end_excluding {
            return format!("fixed in {e}");
        }
        if let Some(e) = &self.end_including {
            return format!("affects up to {e}");
        }
        if let Some(e) = &self.exact {
            return format!("affects {e}");
        }
        "all versions".into()
    }
}

/// CVEs affecting `product` (mosquitto, emqx, hivemq) at `version`.
pub fn matching(product: &str, version: &str) -> Vec<(&'static Cve, &'static Range)> {
    let Some(list) = db().products.get(product) else { return vec![] };
    list.iter().filter_map(|c| c.affected.iter().find(|r| r.contains(version)).map(|r| (c, r))).collect()
}

pub fn cvss_severity(score: Option<f64>) -> Severity {
    match score {
        Some(s) if s >= 9.0 => Severity::Critical,
        Some(s) if s >= 7.0 => Severity::High,
        Some(s) if s >= 4.0 => Severity::Medium,
        Some(s) if s > 0.0 => Severity::Low,
        _ => Severity::Info,
    }
}

/// Product and version announced on a `$SYS` topic, if this message carries one.
pub fn detect(topic: &str, payload: &[u8]) -> Option<(&'static str, String)> {
    let text = String::from_utf8_lossy(payload);
    let text = text.trim();
    let version_of = |s: &str| -> Option<String> {
        s.split_whitespace()
            .map(|w| w.trim_start_matches(['v', 'V']))
            .find(|w| w.chars().next().is_some_and(|c| c.is_ascii_digit()) && w.contains('.'))
            .map(str::to_string)
    };
    if topic == "$SYS/broker/version" {
        // "mosquitto version 2.0.18"
        let product = if text.to_ascii_lowercase().contains("mosquitto") { "mosquitto" } else { return None };
        return version_of(text).map(|v| (product, v));
    }
    if topic.starts_with("$SYS/brokers/") && topic.ends_with("/version") {
        // EMQX: "$SYS/brokers/<node>/version" -> "5.8.0"
        return version_of(text).map(|v| ("emqx", v));
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn version_order() {
        assert_eq!(cmp_versions("2.0.9", "2.0.16"), Ordering::Less);
        assert_eq!(cmp_versions("2.0", "2.0.0"), Ordering::Equal);
        assert_eq!(cmp_versions("2.0.18a", "2.0.18"), Ordering::Greater);
        assert_eq!(cmp_versions("2.0.18a", "2.0.19"), Ordering::Less);
        assert_eq!(cmp_versions("5.8.0", "6.2.0"), Ordering::Less);
    }

    #[test]
    fn detects_versions() {
        assert_eq!(detect("$SYS/broker/version", b"mosquitto version 2.0.15"), Some(("mosquitto", "2.0.15".into())));
        assert_eq!(detect("$SYS/brokers/emqx@172.18.0.3/version", b"5.8.0"), Some(("emqx", "5.8.0".into())));
        assert_eq!(detect("$SYS/broker/uptime", b"12 seconds"), None);
    }

    #[test]
    fn bundled_data_matches() {
        let old = matching("mosquitto", "2.0.15");
        assert!(old.iter().any(|(c, _)| c.cve == "CVE-2023-28366"));
        assert!(old.iter().all(|(c, _)| c.source.starts_with("https://nvd.nist.gov/vuln/detail/")));
        let new = matching("mosquitto", "2.0.22");
        assert!(new.iter().all(|(c, _)| c.cve != "CVE-2023-28366"));
        assert!(matching("nonexistent", "1.0").is_empty());
    }
}
