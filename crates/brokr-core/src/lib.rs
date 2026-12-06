//! brokr-core: the checks, the finding model and the report formats of the brokr MQTT broker
//! security auditor.

#![forbid(unsafe_code)]

pub mod catalog;
pub mod cert;
pub mod checks;
pub mod cve;
pub mod model;
pub mod report;
pub mod scan;
pub mod secrets;

pub use model::{Finding, Location, Report, Severity, Skipped};
pub use scan::{run_scan, Check, CheckResult, Ctx, Identity, ScanConfig, Skip, Target};
