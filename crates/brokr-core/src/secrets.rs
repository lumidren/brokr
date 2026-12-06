//! Secret detection in retained payloads: named patterns plus a Shannon-entropy fallback.
//! Matches are reported redacted: the first four characters and the length, never the value.

use std::sync::OnceLock;

use regex::Regex;

use crate::model::Severity;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SecretHit {
    pub kind: &'static str,
    pub severity: Severity,
    pub redacted: String,
}

struct Pattern {
    kind: &'static str,
    severity: Severity,
    re: Regex,
    /// Capture group holding the secret value (0 = whole match).
    group: usize,
}

fn patterns() -> &'static [Pattern] {
    static P: OnceLock<Vec<Pattern>> = OnceLock::new();
    P.get_or_init(|| {
        let p = |kind, severity, re: &str, group| Pattern { kind, severity, re: Regex::new(re).expect("regex"), group };
        vec![
            p("private key", Severity::High, r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----", 0),
            p("AWS access key id", Severity::High, r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b", 0),
            p("GitHub token", Severity::High, r"\bgh[pousr]_[A-Za-z0-9]{36,}\b", 0),
            p("Slack token", Severity::High, r"\bxox[abprs]-[A-Za-z0-9-]{10,}\b", 0),
            p("JSON web token", Severity::High, r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}", 0),
            p("credentials in URL", Severity::High, r"\b[a-z][a-z0-9+.-]*://[^/\s:@]+:([^@\s/]{3,})@", 1),
            p(
                "password or key field",
                Severity::High,
                r#"(?i)["']?\b(?:pass(?:word|wd)?|pwd|secret|api[_-]?key|access[_-]?key|private[_-]?key|token|auth)\b["']?\s*[:=]\s*["']?([^"'\s,;}{]{6,})"#,
                1,
            ),
        ]
    })
}

fn token_re() -> &'static Regex {
    static R: OnceLock<Regex> = OnceLock::new();
    R.get_or_init(|| Regex::new(r"[A-Za-z0-9+/=_-]{24,}").expect("regex"))
}

/// Shannon entropy in bits per character.
pub fn entropy(s: &str) -> f64 {
    if s.is_empty() {
        return 0.0;
    }
    let mut counts = [0usize; 256];
    for b in s.bytes() {
        counts[b as usize] += 1;
    }
    let n = s.len() as f64;
    counts
        .iter()
        .filter(|c| **c > 0)
        .map(|c| {
            let p = *c as f64 / n;
            -p * p.log2()
        })
        .sum()
}

pub fn redact(s: &str) -> String {
    let prefix: String = s.chars().take(4).collect();
    format!("{prefix}... ({} chars)", s.chars().count())
}

fn looks_benign(v: &str) -> bool {
    let l = v.to_ascii_lowercase();
    matches!(l.as_str(), "true" | "false" | "null" | "none" | "required" | "optional" | "enabled" | "disabled")
        || l.chars().all(|c| c == '*' || c == 'x')
        || l.starts_with("${")
}

/// Scan one payload. Binary payloads are scanned as lossy UTF-8.
pub fn scan(payload: &[u8]) -> Vec<SecretHit> {
    let text = String::from_utf8_lossy(&payload[..payload.len().min(64 * 1024)]);
    let mut hits = Vec::new();
    let mut covered: Vec<(usize, usize)> = Vec::new();
    for p in patterns() {
        for c in p.re.captures_iter(&text) {
            let Some(m) = c.get(p.group).or_else(|| c.get(0)) else { continue };
            if looks_benign(m.as_str()) {
                continue;
            }
            covered.push((m.start(), m.end()));
            hits.push(SecretHit { kind: p.kind, severity: p.severity, redacted: redact(m.as_str()) });
        }
    }
    for m in token_re().find_iter(&text) {
        if covered.iter().any(|(s, e)| m.start() < *e && *s < m.end()) {
            continue;
        }
        let t = m.as_str();
        let classes = [
            t.bytes().any(|b| b.is_ascii_lowercase()),
            t.bytes().any(|b| b.is_ascii_uppercase()),
            t.bytes().any(|b| b.is_ascii_digit()),
        ];
        // Mixed-class strings with high entropy: keys and tokens, not words or hex counters.
        if classes.iter().filter(|x| **x).count() >= 3 && entropy(t) >= 4.3 {
            hits.push(SecretHit { kind: "high-entropy string", severity: Severity::Medium, redacted: redact(t) });
        }
    }
    hits
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_and_redacts() {
        let h = scan(br#"{"wifi":{"ssid":"plant","password":"hunter2-Factory!"}}"#);
        assert_eq!(h.len(), 1);
        assert_eq!(h[0].kind, "password or key field");
        assert_eq!(h[0].redacted, "hunt... (16 chars)");
        assert!(!format!("{h:?}").contains("hunter2-Factory"));
    }

    #[test]
    fn known_formats() {
        assert_eq!(scan(b"AKIAIOSFODNN7EXAMPLE")[0].kind, "AWS access key id");
        assert_eq!(scan(b"-----BEGIN PRIVATE KEY-----\nMIIE")[0].kind, "private key");
        assert_eq!(scan(b"mqtts://svc:S3cretPw@broker:8883")[0].kind, "credentials in URL");
        let jwt = b"eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U";
        assert!(scan(jwt).iter().any(|h| h.kind == "JSON web token"));
    }

    #[test]
    fn entropy_fallback_and_benign() {
        assert!(scan(b"k=Zx9qL2mN8vB4cT7wR1yH6jK3pF0sD5gA").iter().any(|h| h.kind == "high-entropy string"));
        assert!(scan(br#"{"temperature": 21.5, "unit": "C", "status": "ok"}"#).is_empty());
        assert!(scan(br#"{"password": "********"}"#).is_empty());
        assert!(scan(b"sensor/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaa").is_empty());
    }
}
