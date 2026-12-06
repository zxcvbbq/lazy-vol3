//! Identifying a Mac image.
//!
//! Mac symbol loader based on uname signature strings: Mac kernels are
//! recognised the same way as Linux ones, by a version banner that also
//! identifies the exact build, but the banner text and the symbol
//! sub-directory differ.
//!
//! Bails out by default unless it can stack properly, and never stacks on top
//! of an intel layer.
//!
//! Derived from Volatility 3, Copyright Volatility Foundation, licensed under
//! the Volatility Software License 1.0.

use std::sync::Arc;

use crate::error::Result;
use crate::framework::automagic::symbol_finder::resolve_banner;
use crate::framework::automagic::DetectedOs;
use crate::framework::context::{Context, Module};
use crate::framework::layers::intel::{IntelLayer, INTEL_32E};
use crate::framework::symbols::intermed::{create_table, SymbolFinder};

/// The banner prefix Darwin kernels write.
const BANNER_PREFIX: &str = "Darwin Kernel Version ";

/// Detect a Mac image and build its kernel layer.
pub fn detect(
    context: &Arc<Context>,
    physical_layer: &str,
    finder: &SymbolFinder,
) -> Result<Option<DetectedOs>> {
    let supported = |banner: &str| banner.starts_with("Darwin Kernel Version 10.");
    let Some(matched) = resolve_banner(context, physical_layer, finder, "mac", BANNER_PREFIX, None, supported)? else {
        return Ok(None);
    };
    let banner = &matched.found.banner;
    let supported = supported(banner);
    let missing = |note: String| Some(DetectedOs {
        layer_name: None,
        module_name: None,
        supported,
        note: Some(format!("{banner}: {note}")),
    });
    if !supported {
        return Ok(missing("Only 64-bit Darwin 10.x captures are supported".into()));
    }
    let Some((location, file)) = matched.symbols else {
        return Ok(missing(matched.note.unwrap_or_else(|| "No matching symbol file".into())));
    };
    // IdlePML4 is already a physical address.
    let Some(dtb) = file.symbols.get("IdlePML4").map(|symbol| symbol.address) else {
        return Ok(missing("Symbol file has no IdlePML4".into()));
    };
    log::info!("Matched banner '{banner}' to symbols at {}", location.display());
    let table_name = context.symbol_space.free_table_name("kernel_symbols");
    let table = create_table(&table_name, file);
    table.set_source(location.url());
    context.add_symbol_table(table);

    let layer_name = context.layers.free_name("layer_name");
    context.layers.add(Arc::new(IntelLayer::new(&layer_name, physical_layer, dtb, INTEL_32E)));
    let module_name = "kernel".to_string();
    context.add_module(Module::new(&module_name, &table_name, &layer_name, 0).with_absolute_addresses(true));
    Ok(Some(DetectedOs {
        layer_name: Some(layer_name),
        module_name: Some(module_name),
        supported,
        note: Some(format!("Kernel symbols: {}", location.display())),
    }))
}
