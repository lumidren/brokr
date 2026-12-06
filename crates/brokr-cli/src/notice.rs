//! One-line authorized-use notice, printed on the first run only.

use std::path::PathBuf;

const NOTICE: &str =
    "brokr: authorized use only - scan brokers you own or have written permission to test (shown once).";

fn marker() -> Option<PathBuf> {
    let base = std::env::var_os("BROKR_CONFIG_DIR")
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("APPDATA").map(|a| PathBuf::from(a).join("brokr")))
        .or_else(|| std::env::var_os("XDG_CONFIG_HOME").map(|x| PathBuf::from(x).join("brokr")))
        .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".config").join("brokr")))?;
    Some(base.join("notice-shown"))
}

pub fn show_once() {
    let Some(m) = marker() else {
        eprintln!("{NOTICE}");
        return;
    };
    if m.exists() {
        return;
    }
    eprintln!("{NOTICE}");
    if let Some(dir) = m.parent() {
        let _ = std::fs::create_dir_all(dir);
    }
    let _ = std::fs::write(&m, "1\n");
}
