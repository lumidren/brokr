//! A lenient HOCON reader for `emqx.conf`, flattened to dotted paths.
//!
//! Supported: `key = v`, `key: v`, `key { ... }`, dotted keys, quoted keys and strings, triple-quoted
