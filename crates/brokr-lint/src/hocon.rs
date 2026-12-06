//! A lenient HOCON reader for `emqx.conf`, flattened to dotted paths.
//!
//! Supported: `key = v`, `key: v`, `key { ... }`, dotted keys, quoted keys and strings, triple-quoted
//! strings, arrays of scalars or objects (objects flatten with a 1-based index, the same numbering
//! EMQX uses in environment overrides), `#` and `//` comments, and `${...}` substitutions kept as
//! text. Includes are ignored. Later definitions win, as in HOCON.

use std::collections::BTreeMap;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Value {
    Scalar(String),
    List(Vec<String>),
}

impl Value {
    pub fn as_str(&self) -> Option<&str> {
        match self {
            Value::Scalar(s) => Some(s),
            Value::List(_) => None,
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct Doc {
    /// Leaf path -> (value, 1-based line).
    pub entries: BTreeMap<String, (Value, usize)>,
    /// Every object path that was opened, with its line (e.g. `listeners.ssl.default`).
    pub objects: BTreeMap<String, usize>,
}

impl Doc {
    pub fn get(&self, path: &str) -> Option<&(Value, usize)> {
        self.entries.get(path)
    }

    pub fn str(&self, path: &str) -> Option<(&str, usize)> {
        self.entries.get(path).and_then(|(v, l)| v.as_str().map(|s| (s, *l)))
    }

    /// Entries whose path matches a pattern where `*` stands for exactly one path segment.
    pub fn matching<'a>(&'a self, pattern: &'a str) -> impl Iterator<Item = (&'a String, &'a (Value, usize))> + 'a {
        self.entries.iter().filter(move |(k, _)| segments_match(pattern, k))
    }

    pub fn objects_matching<'a>(&'a self, pattern: &'a str) -> impl Iterator<Item = (&'a String, usize)> + 'a {
        self.objects.iter().filter(move |(k, _)| segments_match(pattern, k)).map(|(k, l)| (k, *l))
    }

    pub fn has_prefix(&self, prefix: &str) -> bool {
        let p = format!("{prefix}.");
        self.entries.keys().any(|k| k == prefix || k.starts_with(&p))
    }

    pub fn set(&mut self, path: &str, v: Value, line: usize) {
        let mut acc = String::new();
        let parts: Vec<&str> = path.split('.').collect();
        for p in &parts[..parts.len().saturating_sub(1)] {
            if !acc.is_empty() {
                acc.push('.');
            }
            acc.push_str(p);
            self.objects.entry(acc.clone()).or_insert(line);
        }
        // A new scalar replaces an older object at the same path and vice versa.
        let prefix = format!("{path}.");
        self.entries.retain(|k, _| !k.starts_with(&prefix));
        self.entries.insert(path.to_string(), (v, line));
    }
}

pub fn segments_match(pattern: &str, path: &str) -> bool {
    let p: Vec<&str> = pattern.split('.').collect();
    let k: Vec<&str> = path.split('.').collect();
    p.len() == k.len() && p.iter().zip(&k).all(|(a, b)| *a == "*" || a == b)
}

struct P<'a> {
    s: &'a [u8],
    i: usize,
    line: usize,
}

impl<'a> P<'a> {
    fn peek(&self) -> Option<u8> {
        self.s.get(self.i).copied()
    }

    fn bump(&mut self) -> Option<u8> {
        let c = self.peek()?;
        self.i += 1;
        if c == b'\n' {
            self.line += 1;
        }
        Some(c)
    }

    fn starts(&self, t: &str) -> bool {
        self.s[self.i..].starts_with(t.as_bytes())
    }

    fn skip_comment(&mut self) {
        while let Some(c) = self.peek() {
            if c == b'\n' {
                break;
            }
            self.bump();
        }
    }

    /// Skip spaces, newlines, commas and comments.
    fn skip_ws(&mut self, newlines: bool) {
        loop {
            match self.peek() {
                Some(b' ' | b'\t' | b'\r') => {
                    self.bump();
                }
                Some(b'\n' | b',') if newlines => {
                    self.bump();
                }
                Some(b'#') => self.skip_comment(),
                Some(b'/') if self.starts("//") => self.skip_comment(),
                _ => return,
            }
        }
    }

    fn quoted(&mut self) -> String {
        if self.starts("\"\"\"") {
            self.i += 3;
            let start = self.i;
            while self.i < self.s.len() && !self.starts("\"\"\"") {
                self.bump();
            }
            let out = String::from_utf8_lossy(&self.s[start..self.i]).into_owned();
            self.i = (self.i + 3).min(self.s.len());
            return out;
        }
        self.bump(); // opening quote
        let mut out = Vec::new();
        while let Some(c) = self.bump() {
            match c {
                b'"' => break,
                b'\\' => match self.bump() {
                    Some(b'n') => out.push(b'\n'),
                    Some(b't') => out.push(b'\t'),
                    Some(o) => out.push(o),
                    None => break,
                },
                b'\n' => break,
                o => out.push(o),
            }
        }
        String::from_utf8_lossy(&out).into_owned()
    }

    fn key(&mut self) -> Option<String> {
        let mut parts = Vec::new();
        let mut cur = String::new();
        loop {
            match self.peek()? {
                b'"' => cur.push_str(&self.quoted()),
                b'.' => {
                    self.bump();
                    parts.push(std::mem::take(&mut cur));
                }
                c if c.is_ascii_alphanumeric() || matches!(c, b'_' | b'-' | b'$' | b'@') => {
                    cur.push(c as char);
                    self.bump();
                }
                _ => break,
            }
        }
        if !cur.is_empty() {
            parts.push(cur);
        }
        if parts.is_empty() {
            None
        } else {
            Some(parts.join("."))
        }
    }

    /// Unquoted scalar up to end of line, comma, or closing bracket.
    fn unquoted(&mut self) -> String {
        let start = self.i;
        while let Some(c) = self.peek() {
            if matches!(c, b'\n' | b',' | b'}' | b']') || c == b'#' || self.starts("//") {
                break;
            }
            self.bump();
        }
        String::from_utf8_lossy(&self.s[start..self.i]).trim().to_string()
    }

    fn scalar(&mut self) -> String {
        if self.peek() == Some(b'"') {
            let s = self.quoted();
            // `"a" "b"` concatenation and trailing unquoted text are rare in EMQX configs; keep the first.
            let rest = self.unquoted();
            if rest.is_empty() {
                s
            } else {
                format!("{s}{rest}")
            }
        } else {
            self.unquoted()
        }
    }

    fn object(&mut self, prefix: &str, doc: &mut Doc, depth: usize) {
        if depth > 64 {
            return;
        }
        loop {
            self.skip_ws(true);
            match self.peek() {
                None => return,
                Some(b'}') => {
                    self.bump();
                    return;
                }
                _ => {}
            }
            if self.starts("include") {
                let after = self.s.get(self.i + 7).copied();
                if matches!(after, Some(b' ' | b'\t' | b'"')) {
                    self.skip_comment();
                    continue;
                }
            }
            let line = self.line;
            let Some(k) = self.key() else {
                // Unparseable character: skip it to stay lenient.
                self.bump();
                continue;
            };
            let path = if prefix.is_empty() { k } else { format!("{prefix}.{k}") };
            self.skip_ws(false);
            match self.peek() {
                Some(b'=' | b':') => {
                    self.bump();
                    self.skip_ws(false);
                    self.value(&path, line, doc, depth);
                }
                Some(b'{') => {
                    self.bump();
                    doc.objects.entry(path.clone()).or_insert(line);
                    self.object(&path, doc, depth + 1);
                }
                _ => {
                    // `key` alone on a line: skip to end of line.
                    self.skip_comment();
                }
            }
        }
    }

    fn value(&mut self, path: &str, line: usize, doc: &mut Doc, depth: usize) {
        match self.peek() {
            Some(b'{') => {
                self.bump();
                doc.objects.entry(path.to_string()).or_insert(line);
                self.object(path, doc, depth + 1);
            }
            Some(b'[') => {
                self.bump();
                let mut scalars = Vec::new();
                let mut index = 0;
                loop {
                    self.skip_ws(true);
                    match self.peek() {
                        None => break,
                        Some(b']') => {
                            self.bump();
                            break;
                        }
                        Some(b'{') => {
                            index += 1;
                            let p = format!("{path}.{index}");
                            let l = self.line;
                            self.bump();
                            doc.objects.entry(p.clone()).or_insert(l);
                            self.object(&p, doc, depth + 1);
                        }
                        _ => {
                            let v = self.scalar();
                            if v.is_empty() {
                                self.bump();
                            } else {
                                scalars.push(v);
                            }
                        }
                    }
                }
                if index == 0 {
                    doc.set(path, Value::List(scalars), line);
                } else {
                    doc.objects.entry(path.to_string()).or_insert(line);
                }
            }
            _ => {
                let v = self.scalar();
                doc.set(path, Value::Scalar(v), line);
            }
        }
    }
}

pub fn parse(text: &str) -> Doc {
    let mut doc = Doc::default();
    let mut p = P { s: text.as_bytes(), i: 0, line: 1 };
    p.object("", &mut doc, 0);
    doc
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_emqx_style() {
        let d = parse(
            r#"
node {
  name = "emqx@127.0.0.1"
  cookie = "emqxsecretcookie"   # default!
}
listeners.ssl.default {
  bind = "0.0.0.0:8883"
  ssl_options {
    verify = verify_none
    versions = ["tlsv1.3", "tlsv1.2", tlsv1.1]
  }
}
authentication = [
  { mechanism = password_based, backend = built_in_database },
  { mechanism = jwt
    secret = "x" }
]
authorization { no_match: allow
  sources = [{type = file, path = "etc/acl.conf"}] }
mqtt.max_packet_size = 10MB
// comment
dashboard.default_password = public
body = """{"cert": "${cert_pem}"}"""
"#,
        );
        assert_eq!(d.str("node.cookie"), Some(("emqxsecretcookie", 4)));
        assert_eq!(d.str("listeners.ssl.default.ssl_options.verify").map(|x| x.0), Some("verify_none"));
        assert_eq!(
            d.get("listeners.ssl.default.ssl_options.versions").map(|x| &x.0),
            Some(&Value::List(vec!["tlsv1.3".into(), "tlsv1.2".into(), "tlsv1.1".into()]))
        );
        assert_eq!(d.str("authentication.1.mechanism").map(|x| x.0), Some("password_based"));
        assert_eq!(d.str("authentication.2.secret").map(|x| x.0), Some("x"));
        assert_eq!(d.str("authorization.no_match").map(|x| x.0), Some("allow"));
        assert_eq!(d.str("authorization.sources.1.path").map(|x| x.0), Some("etc/acl.conf"));
        assert_eq!(d.str("mqtt.max_packet_size").map(|x| x.0), Some("10MB"));
        assert_eq!(d.str("dashboard.default_password").map(|x| x.0), Some("public"));
        assert!(d.str("body").unwrap().0.contains("${cert_pem}"));
        assert_eq!(d.matching("listeners.*.*.ssl_options.verify").count(), 1);
        assert!(d.objects.contains_key("listeners.ssl.default"));
    }

    #[test]
    fn empty_array_and_override() {
        let d = parse("authentication = []\na { b = 1 }\na.b = 2\n");
        assert_eq!(d.get("authentication").map(|x| &x.0), Some(&Value::List(vec![])));
        assert_eq!(d.str("a.b"), Some(("2", 3)));
    }
}
