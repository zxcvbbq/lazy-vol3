//! The `lazy-vol3` command line tool.
//!
//! Derived from Volatility 3, Copyright Volatility Foundation, licensed under
//! the Volatility Software License 1.0.

use std::process::ExitCode;

use clap::Parser;
use lazy_vol3::app::{Launch, Session};

/// A symbol file is hundreds of thousands of small allocations and a scan is a
/// steady stream of larger ones, which is exactly the workload a general
/// purpose allocator handles least well.
#[global_allocator]
static ALLOCATOR: mimalloc::MiMalloc = mimalloc::MiMalloc;

fn main() -> ExitCode {
    let options = Launch::parse();
    match Session::open(options) {
        Ok(session) => {
            for note in &session.result().notes {
                println!("{note}");
            }
            ExitCode::SUCCESS
        }
        Err(error) => {
            eprintln!("{error}");
            ExitCode::from(2)
        }
    }
}
