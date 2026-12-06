//! The `lazy-vol3` command line tool.
//!
//! Derived from Volatility 3, Copyright Volatility Foundation, licensed under
//! the Volatility Software License 1.0.

use std::process::ExitCode;

use clap::Parser;
use lazy_vol3::app::Launch;
use lazy_vol3::framework::plugins::PluginRegistry;
use lazy_vol3::ui;

/// A symbol file is hundreds of thousands of small allocations and a scan is a
/// steady stream of larger ones, which is exactly the workload a general
/// purpose allocator handles least well.
#[global_allocator]
static ALLOCATOR: mimalloc::MiMalloc = mimalloc::MiMalloc;

fn main() -> ExitCode {
    let options = Launch::parse();
    // Job failures are shown in the UI. Main-thread panics are printed after
    // the terminal guard has restored the screen.
    std::panic::set_hook(Box::new(|panic| log::error!("{panic}")));
    let outcome = std::panic::catch_unwind(|| ui::launch(options, PluginRegistry::new()));
    match outcome {
        Ok(Ok(())) => ExitCode::SUCCESS,
        Ok(Err(error)) => {
            eprintln!("{error}");
            ExitCode::from(2)
        }
        Err(payload) => {
            let message = payload
                .downcast_ref::<String>()
                .map(String::as_str)
                .or_else(|| payload.downcast_ref::<&str>().copied())
                .unwrap_or("unknown panic");
            eprintln!("Terminal app panicked: {message}");
            ExitCode::from(1)
        }
    }
}
