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

#[derive(Parser)]
#[command(
    name = "lazy-vol3",
    version,
    about = "A terminal workspace for Volatility-compatible memory analysis"
)]
struct Args {
    #[command(flatten)]
    launch: Launch,
    /// Build missing Linux symbols beside the capture and exit
    #[arg(long)]
    symbols: bool,
}

fn main() -> ExitCode {
    let Args { launch, symbols } = Args::parse();
    // Job failures are shown in the UI. Main-thread panics are printed after
    // the terminal guard has restored the screen.
    std::panic::set_hook(Box::new(|panic| log::error!("{panic}")));
    let outcome = std::panic::catch_unwind(|| {
        if symbols {
            lazy_vol3::app::ensure_symbols(launch)
        } else {
            ui::launch(launch, PluginRegistry::new())
        }
    });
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
