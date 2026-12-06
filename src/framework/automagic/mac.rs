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
use crate::framework::automagic::DetectedOs;
use crate::framework::automagic::symbol_finder::{FoundBanner, resolve_banner};
use crate::framework::context::{Context, Module};
use crate::framework::layers::DataLayer;
use crate::framework::layers::intel::{INTEL_32E, IntelLayer};
use crate::framework::symbols::intermed::{SymbolFinder, create_table};
use crate::framework::symbols::isf::IsfFile;

/// The banner prefix Darwin kernels write.
const BANNER_PREFIX: &str = "Darwin Kernel Version ";

/// Detect a Mac image and build its kernel layer.
pub fn detect(
    context: &Arc<Context>,
    physical_layer: &str,
    finder: &SymbolFinder,
) -> Result<Option<DetectedOs>> {
    let supported_banner = |banner: &str| {
        banner.starts_with("Darwin Kernel Version 10.")
            && !banner.split(|character: char| !character.is_ascii_alphanumeric())
                .any(|part| part.eq_ignore_ascii_case("i386"))
    };
    let Some(matched) = resolve_banner(
        context, physical_layer, finder, "mac", BANNER_PREFIX, None, supported_banner,
    )? else {
        return Ok(None);
    };
    let banner = &matched.found.banner;
    let missing = |supported, note: String| Some(DetectedOs {
        layer_name: None,
        module_name: None,
        supported,
        note: Some(format!("{banner}: {note}")),
    });
    if !supported_banner(banner) {
        return Ok(missing(false, "Only 64-bit Darwin 10.x captures are supported".into()));
    }
    let Some((location, file)) = matched.symbols else {
        return Ok(missing(true, matched.note.unwrap_or_else(|| "No matching symbol file".into())));
    };
    if file.base_types.get("pointer").is_none_or(|pointer| pointer.size != 8) {
        return Ok(missing(false, "Symbol file does not declare 64-bit pointers".into()));
    }
    let layer_name = context.layers.free_name("layer_name");
    let Some((layer, slide)) = kernel_layer(context, physical_layer, &layer_name, &file, &matched.found) else {
        return Ok(missing(true, "Could not validate the Darwin kernel page tables".into()));
    };

    log::info!("Matched banner '{banner}' to symbols at {}", location.display());
    let table_name = context.symbol_space.free_table_name("kernel_symbols");
    let table = create_table(&table_name, file);
    table.set_source(location.url());
    context.add_symbol_table(table);
    context.layers.add(Arc::new(layer));
    let module_name = "kernel".to_string();
    context.add_module(Module::new(&module_name, &table_name, &layer_name, slide));
    Ok(Some(DetectedOs {
        layer_name: Some(layer_name),
        module_name: Some(module_name),
        supported: true,
        note: Some(format!("Kernel symbols: {}", location.display())),
    }))
}

fn kernel_layer(
    context: &Context,
    physical_name: &str,
    layer_name: &str,
    file: &IsfFile,
    found: &FoundBanner,
) -> Option<(IntelLayer, u64)> {
    const PAGE_SIZE: u64 = 0x1000;
    const KERNEL_BASE: u64 = 0xffff_ff80_0000_0000;
    const TRUNCATED_BASE: u64 = 0xff80_0000_0000;
    let physical = context.layers.get(physical_name).ok()?;
    let address = |name| file.symbols.get(name).map(|symbol| symbol.address);
    let to_physical = |address: u64| {
        address.checked_sub(if address >= KERNEL_BASE { KERNEL_BASE } else { TRUNCATED_BASE })
    };
    let read_u32 = |layer: &dyn DataLayer, offset| {
        let data = layer.read(&context.layers, offset, 4, false).ok()?;
        Some(u32::from_le_bytes(data.try_into().ok()?))
    };
    let valid_root = |offset| {
        offset != 0 && offset % PAGE_SIZE == 0 && physical.is_valid(&context.layers, offset, PAGE_SIZE)
    };

    // The reference stacker checks the banner-derived slide against the
    // kernel's version globals before using BootPML4 to read IdlePML4.
    let version = address("version")?;
    let slide = found.offset.checked_sub(to_physical(version)?)?;
    if slide % PAGE_SIZE != 0 || slide > u64::from(u32::MAX) {
        return None;
    }
    let mut numbers = found.banner.strip_prefix(BANNER_PREFIX)?.split('.');
    for symbol in ["version_major", "version_minor"] {
        let expected = numbers.next()?.parse::<u32>().ok()?;
        let offset = to_physical(address(symbol)?)?.checked_add(slide)?;
        if read_u32(physical.as_ref(), offset)? != expected {
            return None;
        }
    }

    let boot = to_physical(address("BootPML4")?.checked_add(slide)?)?;
    if !valid_root(boot) {
        return None;
    }
    let boot_layer = IntelLayer::new("darwin_boot", physical_name, boot, INTEL_32E);
    let idle_pointer = address("IdlePML4")?.checked_add(slide)?;
    let idle = u64::from(read_u32(&boot_layer, idle_pointer)?);
    if !valid_root(idle) {
        return None;
    }
    let layer = IntelLayer::new(layer_name, physical_name, idle, INTEL_32E);
    let (mapped, base) = layer.translate_single(&context.layers, version.checked_add(slide)?).ok()?;
    (mapped == found.offset && base == physical_name).then_some((layer, slide))
}
