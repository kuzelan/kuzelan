#![forbid(unsafe_code)]

#[path = "core.rs"]
mod service;

use std::process::ExitCode;

fn main() -> ExitCode {
    if std::env::args_os().nth(1).is_some() {
        eprintln!("The demo takes no arguments.");
        return ExitCode::FAILURE;
    }

    service::demo::run();
    ExitCode::SUCCESS
}
