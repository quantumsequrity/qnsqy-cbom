//! The `qnsqy-cbom` command.

#![forbid(unsafe_code)]

use std::process::ExitCode;

fn main() -> ExitCode {
    ExitCode::from(qnsqy_cbom::cli::run())
}
