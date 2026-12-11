//! Automagic: everything the framework works out for itself so the user does
//! not have to supply it.
//!
//! Given only an image file, this determines the format, builds the layer
//! stack, identifies the operating system, locates the page tables, loads the
//! matching symbols and constructs the kernel module.
//!
//! Derived from Volatility 3, Copyright Volatility Foundation, licensed under
//! the Volatility Software License 1.0.

pub mod image_cache;
pub mod pdbscan;
pub mod remote_isf;
pub mod stacker;
pub mod windows;
pub mod linux;
mod linux_build;
pub mod mac;

pub use linux_build::BuildProgress;
pub mod symbol_finder;

pub use remote_isf::RemoteIndex;

pub const DEFAULT_ISF_INDEX: &str =
    "https://raw.githubusercontent.com/Abyss-W4tcher/volatility3-symbols/master/banners/banners.json";

use std::path::Path;
use std::sync::Arc;

use crate::error::{Result, VolatilityError};
use crate::framework::context::Context;
use crate::framework::plugins::OperatingSystem;
use crate::framework::symbols::intermed::SymbolFinder;

/// How far opening a capture has got.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OpenPhase {
    Stacking,
    Probing(OperatingSystem),
    BuildingLinuxSymbols(BuildProgress),
    Ready,
}

/// What automagic worked out about an image.
pub struct AutomagicResult {
    /// The layer holding physical memory.
    pub physical_layer: String,
    /// The layer holding kernel virtual memory, once paging is understood.
    pub kernel_layer: Option<String>,
    pub operating_system: OperatingSystem,
    /// Name of the module describing the kernel, if symbols were found.
    pub kernel_module: Option<String>,
    /// Whether this kernel is supported by the engine.
    pub kernel_supported: bool,
    /// Human-readable notes about what was tried, for diagnosing failures.
    pub notes: Vec<String>,
}

/// Build the layer stack without identifying the operating system.
///
/// Plugins that read raw memory rather than kernel structures need only this,
/// and OS detection over a large image is expensive enough to be worth
/// avoiding when nothing will use the result.
pub fn stack_only(context: &Arc<Context>, image: &Path) -> Result<AutomagicResult> {
    let started = std::time::Instant::now();
    let stack = stacker::stack_image(&context.layers, image)?;
    log::debug!("Stacking layers took {:?}", started.elapsed());
    Ok(AutomagicResult {
        physical_layer: stack.top_layer.clone(),
        kernel_layer: None,
        operating_system: OperatingSystem::Any,
        kernel_module: None,
        kernel_supported: true,
        notes: vec![format!("Stacked layers: {}", stack.created.join(" -> "))],
    })
}

/// Run the full automagic chain against an image.
///
/// Layer stacking always succeeds for a readable file. OS detection and symbol
/// loading may not, and the result records how far it got rather than failing
/// outright, so plugins that only need physical memory still run.
pub fn run(
    context: &Arc<Context>,
    image: &Path,
    finder: &SymbolFinder,
) -> Result<AutomagicResult> {
    run_with_progress(context, image, finder, |_| true)
}

/// Run the full automagic chain, reporting each stage as it starts.
pub(crate) fn run_with_progress(
    context: &Arc<Context>,
    image: &Path,
    finder: &SymbolFinder,
    mut progress: impl FnMut(OpenPhase) -> bool,
) -> Result<AutomagicResult> {
    progress(OpenPhase::Stacking);
    let mut result = stack_only(context, image)?;
    // Keep the identity with the open layer so retry does not reopen the file.
    if let Some(identity) = image_cache::identity(image) {
        context.config.set(
            "automagic.image_identity",
            crate::framework::context::ConfigValue::Str(identity),
        );
    }
    resolve_with_progress(context, finder, &mut result, &mut progress);
    progress(OpenPhase::Ready);
    Ok(result)
}

/// Resolve the kernel over the layers already registered in the context.
pub(crate) fn resolve_with_progress(
    context: &Arc<Context>,
    finder: &SymbolFinder,
    result: &mut AutomagicResult,
    progress: &mut impl FnMut(OpenPhase) -> bool,
) {
    result.notes.truncate(1);
    let remembered = context.config.get_string("automagic.image_identity")
        .and_then(|identity| image_cache::get(&identity));
    let mut systems = [OperatingSystem::Windows, OperatingSystem::Linux, OperatingSystem::Mac];
    if let Some(index) = systems.iter().position(|os| *os == result.operating_system
        || remembered.as_ref().is_some_and(|facts| os.as_str() == facts.operating_system))
    {
        systems[..=index].rotate_right(1);
    }
    let mut selected: Option<(OperatingSystem, DetectedOs)> = None;
    let mut missing_linux_banner = None;
    for system in systems {
        progress(OpenPhase::Probing(system));
        let physical = &result.physical_layer;
        let detected = match system {
            OperatingSystem::Windows => {
                let existing = result.kernel_layer.as_deref()
                    .filter(|_| result.operating_system == OperatingSystem::Windows);
                windows::detect_with_layer(context, physical, finder, existing)
            }
            OperatingSystem::Linux => linux::detect_with_missing_banner(context, physical, finder, &mut missing_linux_banner),
            OperatingSystem::Mac => mac::detect(context, physical, finder),
            OperatingSystem::Any => unreachable!(),
        };
        match detected {
            Ok(Some(found)) if found.module_name.is_some() => {
                if let Some(layer) = selected.and_then(|(_, tentative)| tentative.layer_name) {
                    context.layers.remove(&layer);
                }
                selected = Some((system, found));
                break;
            }
            Ok(Some(found)) if selected.is_none() => selected = Some((system, found)),
            Ok(Some(found)) => {
                if let Some(layer) = found.layer_name {
                    context.layers.remove(&layer);
                }
            }
            Ok(None) => {},
            Err(error) => result.notes.push(format!("{} detection failed: {error}", system.as_str())),
        }
    }
    let Some((system, mut found)) = selected else {
        result.notes.push("Could not identify the operating system; only generic plugins are available".into());
        return;
    };
    if system == OperatingSystem::Linux && found.module_name.is_none()
        && let (Some(folder), Some(banner)) = (&finder.linux_build_dir, missing_linux_banner)
        && progress(OpenPhase::BuildingLinuxSymbols(BuildProgress::FindingLocal))
    {
        match linux_build::build(context, &result.physical_layer, finder, folder, &banner, &mut |stage| {
            progress(OpenPhase::BuildingLinuxSymbols(stage));
        }) {
            Ok(symbols) => {
                progress(OpenPhase::BuildingLinuxSymbols(BuildProgress::Loading));
                result.notes.push(format!("Built Linux symbols at {}", symbols.0.display()));
                match linux::load_symbols(context, &result.physical_layer, &banner, symbols, linux::remembered_image(context).as_ref()) {
                    Ok(detected) => found = detected,
                    Err(error) => result.notes.push(format!("Could not load generated Linux symbols: {error}")),
                }
            }
            Err(error) => result.notes.push(format!("Linux symbol build failed: {error}")),
        }
    }
    result.operating_system = system;
    result.kernel_layer = found.layer_name;
    result.kernel_module = found.module_name;
    result.kernel_supported = found.supported;
    result.notes.push(format!("Identified a {} image", system.as_str()));
    if let Some(note) = found.note {
        result.notes.push(note);
    }
    if result.kernel_module.is_none() && result.kernel_supported {
        result.notes.push("Kernel symbols are unavailable".into());
    }
}

/// Build a Linux symbol file beside the capture when none matches it.
///
/// Returns the path of a generated file. Symbol lookup uses the normal cache.
pub fn build_missing_linux_symbols(
    context: &Arc<Context>,
    image: &Path,
    finder: &SymbolFinder,
    progress: &mut dyn FnMut(BuildProgress),
) -> Result<Option<String>> {
    let physical = stacker::stack_image(&context.layers, image)?.top_layer;
    let Some(symbol_finder::BannerMatch {
        found,
        symbols: None,
        ..
    }) = symbol_finder::resolve_banner(
        context,
        &physical,
        finder,
        "linux",
        linux::BANNER_PREFIX,
        None,
        |_| true,
    )?
    else {
        return Ok(None);
    };
    let folder = finder
        .linux_build_dir
        .as_deref()
        .ok_or_else(|| VolatilityError::Other("The capture has no containing folder".into()))?;
    let (location, _) = linux_build::build(context, &physical, finder, folder, &found, progress)?;
    Ok(Some(location.display()))
}

/// What an OS detector found.
pub struct DetectedOs {
    /// The virtual layer built for the kernel, if paging was understood.
    pub layer_name: Option<String>,
    /// The module registered for the kernel symbols, if available.
    pub module_name: Option<String>,
    /// Whether the engine can analyse this kernel once symbols are found.
    pub supported: bool,
    pub note: Option<String>,
}

/// Shared helper: confirm a layer looks like it holds a plausible amount of
/// memory before spending time scanning it.
pub fn sanity_check_layer(context: &Arc<Context>, layer_name: &str) -> Result<()> {
    let layer = context.layers.get(layer_name)?;
    if layer.maximum_address() < 0x1000 {
        return Err(VolatilityError::layer(
            layer_name,
            "Layer is too small to contain a memory image",
        ));
    }
    Ok(())
}
