//! The arguments the app is launched with.

use std::path::PathBuf;

use clap::Parser;

use crate::error::{Result, VolatilityError};

/// Command line for the terminal app.
#[derive(Debug, Parser)]
#[command(
    name = "lazy-vol3",
    version,
    about = "A terminal workspace for Volatility-compatible memory analysis"
)]
pub struct Launch {
    /// Memory capture to analyse
    pub image: PathBuf,
    /// Symbol folder to search before the default locations
    #[arg(long, value_name = "folder")]
    pub custom: Option<PathBuf>,
    /// Never use the network to fetch missing symbols
    #[arg(long)]
    pub offline: bool,
}

impl Launch {
    /// Check the arguments that name something on disk.
    pub fn validate(&self) -> Result<()> {
        if !self.image.is_file() {
            return Err(VolatilityError::Other(format!(
                "Capture does not exist: {}",
                self.image.display()
            )));
        }
        if let Some(custom) = &self.custom {
            if !custom.is_dir() {
                return Err(VolatilityError::Other(format!(
                    "--custom must be a folder: {}",
                    custom.display()
                )));
            }
        }
        Ok(())
    }
}
