//! Matching an image against the symbol files available on disk.
//!
//! Runs through all symbol tables and caches their identifiers, where an
//! identifier is the string that uniquely identifies a particular symbol
//! table, extracted from a particular operating system's JSON.
//!
//! Linux and Mac kernels embed a version banner in memory. The same banner is
//! recorded in the ISF file built from that kernel, so finding the banner in an
//! image and looking it up identifies the exact kernel build.
//!
//! Derived from Volatility 3, Copyright Volatility Foundation, licensed under
//! the Volatility Software License 1.0.

use std::collections::HashMap;
use std::sync::Arc;

use crate::error::Result;
use crate::framework::context::Context;
use crate::framework::layers::scanners::{scan_layer_until, RegExScanner};
use crate::framework::symbols::intermed::{SymbolFinder, SymbolLocation};
use crate::framework::symbols::isf::IsfFile;

use super::{DEFAULT_ISF_INDEX, RemoteIndex, remote_isf};

/// A banner found in an image, with where it was found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FoundBanner {
    pub banner: String,
    pub offset: u64,
}

/// The pattern a real kernel banner matches.
///
/// Requiring a version number after the prefix is what separates an actual
/// banner from the printk format string (`Linux version %s (%s)`) that also
/// lives in kernel memory and would otherwise be reported as one.
pub const BANNER_PATTERN: &str =
    r"(Linux version|Darwin Kernel Version) [0-9]+\.[0-9]+\.[0-9]+";

/// The characters a banner may contain.
///
/// A candidate holding anything else is binary data that happened to match the
/// pattern, not a banner.
const BANNER_ALPHABET: &[u8] =
    b" #()+,;/-.0123456789:@ABCDEFGHIJKLMNOPQRSTUVWXYZ_abcdefghijklmnopqrstuvwxyz~";

/// How far past a match to read while looking for the terminating NUL.
const BANNER_READ: usize = 0xFFF;

/// Scan a layer for kernel version banners.
///
/// Returns the location of the symbols file that matches each identifier
/// found.
///
/// Each match is extended to the following NUL and then validated against the
/// permitted alphabet, which is what keeps format strings and binary noise out
/// of the results.
pub fn scan_for_banners(
    context: &Arc<Context>,
    layer_name: &str,
) -> Result<Vec<FoundBanner>> {
    let mut banners = Vec::new();
    scan_banners(context, layer_name, |found| {
        banners.push(found);
        true
    })?;
    banners.sort_by_key(|banner: &FoundBanner| banner.offset);
    Ok(banners)
}

/// Scan for banners, handing each to `accept` in address order.
///
/// `accept` returns whether to keep scanning. Identifying an image needs one
/// banner that names symbols we have, so the scan stops as soon as it has one
/// rather than reading the rest of the image for banners nobody will use.
pub fn scan_banners<F>(context: &Arc<Context>, layer_name: &str, mut accept: F) -> Result<()>
where
    F: FnMut(FoundBanner) -> bool,
{
    let layer = context.layers.get(layer_name)?;
    let scanner = RegExScanner::new(BANNER_PATTERN)?;

    let mut error: Option<crate::error::VolatilityError> = None;
    scan_layer_until(layer.as_ref(), &context.layers, &scanner, None, |offset| {
        let Some(found) = decode_banner(context, layer.as_ref(), offset) else {
            return true;
        };
        accept(found)
    })
    .or_else(|failure| {
        error = Some(failure);
        Ok::<(), crate::error::VolatilityError>(())
    })?;
    match error {
        Some(failure) => Err(failure),
        None => Ok(()),
    }
}

/// Read the banner a match at `offset` belongs to, if it is really one.
fn decode_banner(
    context: &Arc<Context>,
    layer: &dyn crate::framework::layers::DataLayer,
    offset: u64,
) -> Option<FoundBanner> {
    {
        let Ok(data) = layer.read(&context.layers, offset, BANNER_READ, true) else {
            return None;
        };

        // The banner runs to the first NUL. Without one this is not a string.
        let Some(end) = data.iter().position(|&byte| byte == 0) else {
            return None;
        };
        if end == 0 {
            return None;
        }

        let candidate = &data[..end];
        let trimmed: &[u8] = {
            let start = candidate
                .iter()
                .position(|byte| !byte.is_ascii_whitespace())
                .unwrap_or(0);
            let stop = candidate
                .iter()
                .rposition(|byte| !byte.is_ascii_whitespace())
                .map(|position| position + 1)
                .unwrap_or(0);
            if stop > start {
                &candidate[start..stop]
            } else {
                &[]
            }
        };
        if trimmed.is_empty() {
            return None;
        }

        if trimmed.iter().any(|byte| !BANNER_ALPHABET.contains(byte)) {
            return None;
        }

        Some(FoundBanner {
            banner: String::from_utf8_lossy(trimmed).to_string(),
            offset,
        })
    }
}

/// Scan for banners belonging to one operating system.
pub fn scan_for_os_banners(
    context: &Arc<Context>,
    layer_name: &str,
    prefix: &str,
) -> Result<Vec<FoundBanner>> {
    Ok(scan_for_banners(context, layer_name)?
        .into_iter()
        .filter(|found| found.banner.starts_with(prefix))
        .collect())
}

/// The first banner in address order that starts with `prefix` and that
/// `known` recognises, or none if the image holds no such banner.
pub fn first_known_banner(
    context: &Arc<Context>,
    layer_name: &str,
    prefix: &str,
    known: impl Fn(&str) -> bool,
) -> Result<Option<FoundBanner>> {
    let mut matched = None;
    scan_banners(context, layer_name, |found| {
        if !found.banner.starts_with(prefix) || !known(&found.banner) {
            return true;
        }
        matched = Some(found);
        false
    })?;
    Ok(matched)
}

pub(super) struct BannerMatch {
    pub found: FoundBanner,
    pub symbols: Option<(SymbolLocation, IsfFile)>,
    pub note: Option<String>,
}

/// Identify a banner, preferring any installed match before loading the provider.
pub(super) fn resolve_banner(
    context: &Arc<Context>,
    physical_layer: &str,
    finder: &SymbolFinder,
    sub_path: &str,
    prefix: &str,
    remembered: Option<FoundBanner>,
    supported: impl Fn(&str) -> bool,
) -> Result<Option<BannerMatch>> {
    let local = BannerIndex::build(finder, sub_path);
    let mut candidates = Vec::new();
    let mut seen = std::collections::HashSet::new();
    let mut matched = None;
    let mut visit = |found: FoundBanner| {
        if !found.banner.starts_with(prefix) || !seen.insert(found.banner.clone()) {
            return true;
        }
        if supported(&found.banner) {
            if let Some(location) = local.lookup(&found.banner) {
                match location.load() {
                    Ok(file) => {
                        matched = Some(BannerMatch { found, symbols: Some((location.clone(), file)), note: None });
                        return false;
                    }
                    Err(error) => log::warn!("Could not read {}: {error}", location.display()),
                }
            }
            if sub_path == "linux"
                && let Some(folder) = &finder.linux_build_dir
                && let Some(symbols) = super::linux_build::installed(folder, &found.banner)
            {
                matched = Some(BannerMatch { found, symbols: Some(symbols), note: None });
                return false;
            }
        }
        candidates.push(found);
        true
    };
    if remembered.is_none_or(&mut visit) {
        scan_banners(context, physical_layer, visit)?;
    }
    if let Some(matched) = matched {
        return Ok(Some(matched));
    }
    let eligible = || candidates.iter().filter(|found| supported(&found.banner));
    let Some(first) = eligible().next().or_else(|| candidates.first()) else {
        return Ok(None);
    };
    for found in eligible() {
        if let Some(symbols) = remote_isf::cached_symbols(&found.banner) {
            return Ok(Some(BannerMatch { found: found.clone(), symbols: Some(symbols), note: None }));
        }
    }

    let mut note = None;
    if eligible().next().is_some() {
        let offline = crate::framework::cache::offline_for(context);
        let url = crate::framework::cache::remote_url().unwrap_or_else(|| DEFAULT_ISF_INDEX.to_string());
        match RemoteIndex::from_url_with_policy(&url, offline) {
            Ok(index) => {
                for found in eligible() {
                    let Some(urls) = index.lookup(&found.banner).or_else(|| index.prefix_lookup(&found.banner)) else {
                        continue;
                    };
                    if offline {
                        note = Some("The matching symbol file is not cached for offline use".into());
                        break;
                    }
                    match remote_isf::fetch_symbols(urls, &found.banner, offline) {
                        Ok(symbols) => return Ok(Some(BannerMatch { found: found.clone(), symbols: Some(symbols), note: None })),
                        Err(error) => note = Some(format!("Could not fetch matching symbols: {error}")),
                    }
                }
            }
            Err(error) if !offline => note = Some(format!("Could not read the symbol index: {error}")),
            Err(_) => {}
        }
    }
    Ok(Some(BannerMatch { found: first.clone(), symbols: None, note }))
}

/// An index from banner text to the symbol file that declares it.
pub struct BannerIndex {
    entries: HashMap<String, SymbolLocation>,
}

impl BannerIndex {
    /// Build an index by reading the banner symbol out of every symbol file
    /// under `sub_path`.
    ///
    /// This reads each file once, which is slow for a large symbol pack, so the
    /// caller is expected to build it only when an OS has already been
    /// tentatively identified.
    pub fn build(finder: &SymbolFinder, sub_path: &str) -> Self {
        let mut entries = HashMap::new();
        for (identifier, location) in finder.list_candidates(sub_path) {
            match location.banner() {
                Some(banner) => {
                    entries.entry(banner).or_insert(location);
                }
                None => log::debug!("No kernel banner in symbol file '{identifier}'"),
            }
        }
        Self { entries }
    }

    /// Find the symbol file matching a banner, trying an exact match first and
    /// then a prefix match, since a banner in memory may be truncated.
    pub fn lookup(&self, banner: &str) -> Option<&SymbolLocation> {
        let trimmed = banner.trim();
        if let Some(location) = self.entries.get(trimmed) {
            return Some(location);
        }
        self.entries
            .iter()
            .find(|(known, _)| known.starts_with(trimmed) || trimmed.starts_with(known.as_str()))
            .map(|(_, location)| location)
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Every known banner, for reporting what is available.
    pub fn banners(&self) -> Vec<&str> {
        let mut banners: Vec<&str> = self.entries.keys().map(String::as_str).collect();
        banners.sort_unstable();
        banners
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::framework::layers::physical::BufferLayer;

    #[test]
    fn finds_and_trims_a_banner_in_memory() {
        let context = Arc::new(Context::new());
        let mut memory = vec![0u8; 0x4000];
        let banner = b"Linux version 5.15.0-generic (gcc 11)";
        memory[0x2000..0x2000 + banner.len()].copy_from_slice(banner);

        context.layers.add(Arc::new(BufferLayer::new("mem", memory)));
        let found = scan_for_banners(&context, "mem").unwrap();

        assert_eq!(found.len(), 1);
        assert_eq!(found[0].banner, "Linux version 5.15.0-generic (gcc 11)");
        assert_eq!(found[0].offset, 0x2000);
    }

    #[test]
    fn format_strings_are_not_reported_as_banners() {
        // The kernel's printk format string matches the prefix but has no
        // version number, so it must not be mistaken for a real banner.
        let context = Arc::new(Context::new());
        let mut memory = vec![0u8; 0x4000];
        let format = b"Linux version %s (%s)";
        memory[0x1000..0x1000 + format.len()].copy_from_slice(format);
        let real = b"Linux version 6.1.0-generic (gcc)";
        memory[0x2000..0x2000 + real.len()].copy_from_slice(real);

        context.layers.add(Arc::new(BufferLayer::new("mem", memory)));
        let found = scan_for_banners(&context, "mem").unwrap();

        assert_eq!(found.len(), 1);
        assert_eq!(found[0].banner, "Linux version 6.1.0-generic (gcc)");
    }

    #[test]
    fn every_occurrence_is_reported_with_its_offset() {
        let context = Arc::new(Context::new());
        let mut memory = vec![0u8; 0x8000];
        let banner = b"Linux version 6.1.0";
        for at in [0x1000usize, 0x3000, 0x5000] {
            memory[at..at + banner.len()].copy_from_slice(banner);
        }
        context.layers.add(Arc::new(BufferLayer::new("mem", memory)));

        // Upstream reports each occurrence rather than deduplicating them.
        let found = scan_for_banners(&context, "mem").unwrap();
        assert_eq!(found.len(), 3);
        assert_eq!(found[0].offset, 0x1000);
    }
}
