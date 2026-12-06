//! SARIF 2.1.0 for GitHub code scanning.
//!
//! * Every catalogue entry becomes a rule with `security-severity`, so GitHub ranks alerts.
//! * Lint findings point at the config file and line. Scan findings have no source line; they
