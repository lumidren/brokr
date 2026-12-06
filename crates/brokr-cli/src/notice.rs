//! One-line authorized-use notice, printed on the first run only.

use std::path::PathBuf;

const NOTICE: &str =
    "brokr: authorized use only - scan brokers you own or have written permission to test (shown once).";

fn marker() -> Option<PathBuf> {
    let base = std::env::var_os("BROKR_CONFIG_DIR")
        .map(PathBuf::from)
