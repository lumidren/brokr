#![allow(dead_code)]

use std::time::Duration;

use brokr_core::{run_scan, Identity, Report, ScanConfig, Target};
use brokr_mqtt::fake::{FakeBroker, FakeConfig, FakeTls, TestPki};

pub fn config(port: u16, tls: bool) -> ScanConfig {
