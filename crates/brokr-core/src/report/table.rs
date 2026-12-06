//! Human-readable terminal report.

use std::fmt::Write;

use crate::model::{Report, Severity};

fn paint(s: &str, code: &str, color: bool) -> String {
    if color {
