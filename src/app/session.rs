//! One open capture, detected once and analysed as often as the user asks.

use std::sync::Arc;

use crate::cli::{args::build_plugin_config, runner::configure_image};
use crate::error::Result;
use crate::framework::automagic::{self, AutomagicResult};
use crate::framework::context::{Configuration, Context};
use crate::framework::plugins::{OperatingSystem, Plugin, PluginRegistry};
use crate::framework::renderers::TreeGrid;
use crate::framework::symbols::intermed::SymbolFinder;

use super::Launch;

/// A capture that has been stacked and identified.
pub struct Session {
    context: Arc<Context>,
    result: AutomagicResult,
    launch: Launch,
    finder: SymbolFinder,
}

impl Session {
    /// Stack and identify the capture named by `options`.
    pub fn open(options: Launch) -> Result<Self> {
        options.validate()?;
        crate::framework::cache::set_offline(options.offline);

        let context = Arc::new(Context::new());
        let mut finder = SymbolFinder::with_defaults();
        if let Some(custom) = &options.custom {
            finder.add_custom_path(custom.clone());
        }
        context.set_symbol_finder(finder.clone());
        let result = automagic::run(&context, &options.image, &finder)?;
        for note in &result.notes {
            log::info!("{note}");
        }
        Ok(Self {
            context,
            result,
            launch: options,
            finder,
        })
    }

    pub fn context(&self) -> &Arc<Context> {
        &self.context
    }

    pub fn result(&self) -> &AutomagicResult {
        &self.result
    }

    pub fn launch(&self) -> &Launch {
        &self.launch
    }

    pub fn finder(&self) -> &SymbolFinder {
        &self.finder
    }

    /// The plugins that apply to the image's operating system, plus the
    /// general-purpose ones.
    pub fn plugins_for(&self, registry: &PluginRegistry) -> Vec<Arc<dyn Plugin>> {
        registry
            .all()
            .iter()
            .filter(|plugin| {
                plugin.operating_system() == self.result.operating_system
                    || plugin.operating_system() == OperatingSystem::Any
            })
            .cloned()
            .collect()
    }

    /// Run a plugin against the open capture.
    ///
    /// Each run gets its own configuration. The layer built for the kernel
    /// keeps its name: later runs and a symbol retry depend on it.
    pub fn run(&self, plugin: &dyn Plugin, options: &[(String, String)]) -> Result<TreeGrid> {
        let settings = build_plugin_config(plugin, options)?;
        let config = Configuration::new();
        for (name, value) in settings {
            config.set(name, value);
        }
        configure_image(plugin, &self.context, &self.result, &config)?;
        plugin.run(self.context.clone(), &config)
    }
}

/// Prepare a capture for the terminal app.
pub fn open(options: Launch) -> Result<Session> {
    Session::open(options)
}
