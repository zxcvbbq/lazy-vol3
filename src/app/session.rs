//! One open capture, detected once and analysed as often as the user asks.

use std::io::{self, Write};
use std::sync::{Arc, Mutex, PoisonError};

use crate::cli::{args::build_plugin_config, runner::configure_image};
use crate::error::{Result, VolatilityError};
use crate::framework::automagic::{self, AutomagicResult};
use crate::framework::context::{ConfigValue, Configuration, Context};
use crate::framework::plugins::{OperatingSystem, Plugin, PluginRegistry};
use crate::framework::renderers::TreeGrid;
use crate::framework::symbols::intermed::SymbolFinder;

use super::Launch;

/// A capture that has been stacked and identified.
pub struct Session {
    context: Arc<Context>,
    run_lock: Mutex<()>,
    result: AutomagicResult,
    launch: Launch,
    finder: SymbolFinder,
}

impl Session {
    /// Stack and identify the capture named by `options`.
    pub fn open(options: Launch) -> Result<Self> {
        Self::open_with_progress(options, |_| {})
    }

    /// The same, reporting each stage of the initial analysis to the screen.
    pub fn open_with_progress(
        options: Launch,
        mut progress: impl FnMut(automagic::OpenPhase),
    ) -> Result<Self> {
        let finder = options.symbol_finder();
        Self::open_with_finder(options, finder, |phase| {
            progress(phase);
            true
        })
    }

    pub(crate) fn open_with_finder(
        options: Launch,
        finder: SymbolFinder,
        progress: impl FnMut(automagic::OpenPhase) -> bool,
    ) -> Result<Self> {
        options.validate()?;
        let context = Arc::new(Context::new());
        context.config.set("automagic.offline", ConfigValue::Bool(options.offline));
        context.set_symbol_finder(finder.clone());
        let result = automagic::run_with_progress(&context, &options.image, &finder, progress)?;
        for note in &result.notes {
            log::info!("{note}");
        }
        Ok(Self {
            context,
            run_lock: Mutex::new(()),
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
                plugin.operating_system() == OperatingSystem::Any
                    || (self.result.kernel_supported
                        && plugin.operating_system() == self.result.operating_system)
            })
            .cloned()
            .collect()
    }

    /// Run a plugin against the open capture.
    ///
    /// Each run gets its own configuration. The layer built for the kernel
    /// keeps its name: later runs and a symbol retry depend on it. Layers the
    /// run adds, such as a registry hive it opens, are removed when it ends.
    pub fn run(&self, plugin: &dyn Plugin, options: &[(String, String)]) -> Result<TreeGrid> {
        let settings = build_plugin_config(plugin, options)?;
        let config = Configuration::new();
        for (name, value) in settings {
            config.set(name, value);
        }
        // Layer restoration runs before unlocking, even when a plugin panics.
        let _run = self.run_lock.lock().unwrap_or_else(PoisonError::into_inner);
        configure_image(plugin, &self.context, &self.result, &config)?;
        self.context
            .layers
            .with_temporary_layers(|| plugin.run(self.context.clone(), &config))
    }
}

/// Prepare a capture for the terminal app.
pub fn open(options: Launch) -> Result<Session> {
    Session::open(options)
}

/// Build missing Linux symbols beside the capture without opening the app.
pub fn ensure_symbols(options: Launch) -> Result<()> {
    options.validate()?;
    let finder = options.symbol_finder();
    let context = Arc::new(Context::new());
    context
        .config
        .set("automagic.offline", ConfigValue::Bool(options.offline));
    let mut last = None;
    let mut show = |stage: automagic::BuildProgress| {
        if last != Some(stage) {
            last = Some(stage);
            println!("{}", stage.status());
            let _ = io::stdout().flush();
        }
    };
    if let Some(path) =
        automagic::build_missing_linux_symbols(&context, &options.image, &finder, &mut show)?
    {
        println!("{path}");
    }
    Ok(())
}

/// Recheck symbol sources while keeping the capture and its layers open.
pub fn reload_symbols(session: &mut Session) -> Result<()> {
    reload_with_progress(session, |_| true)
}

pub(crate) fn reload_with_progress(
    session: &mut Session,
    mut progress: impl FnMut(automagic::OpenPhase) -> bool,
) -> Result<()> {
    if session.result.kernel_module.is_some() {
        return Ok(());
    }
    automagic::resolve_with_progress(&session.context, &session.finder, &mut session.result, &mut progress);
    if session.result.kernel_module.is_some() {
        return Ok(());
    }
    let searched = session.finder.base_paths().iter()
        .map(|path| path.display().to_string()).collect::<Vec<_>>().join(", ");
    Err(VolatilityError::Other(format!(
        "{}. Searched: {searched}",
        session.result.notes.iter().skip(1).cloned().collect::<Vec<_>>().join(". "),
    )))
}
