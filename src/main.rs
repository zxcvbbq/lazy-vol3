//! The `lazy-vol3` command line tool.
//!
//! Derived from Volatility 3, Copyright Volatility Foundation, licensed under
//! the Volatility Software License 1.0.

use std::process::ExitCode;

/// A symbol file is hundreds of thousands of small allocations and a scan is a
/// steady stream of larger ones, which is exactly the workload a general
/// purpose allocator handles least well.
#[global_allocator]
static ALLOCATOR: mimalloc::MiMalloc = mimalloc::MiMalloc;

fn main() -> ExitCode {
    eprintln!("usage: lazy-vol3 <capture> [--custom <folder>]");
    ExitCode::from(2)
}
