//! Identifying a Windows image and building its kernel virtual layer.
//!
//! The page directory base (DTB) is found by exploiting a quirk of how Windows
//! maps its own page tables: one entry of the top-level table points back at the
//! table itself, so that page tables are reachable through virtual memory. A
//! page containing exactly one such self-reference, at a plausible index, is
//! almost certainly the DTB.
//!
//! Derived from Volatility 3, Copyright Volatility Foundation, licensed under
//! the Volatility Software License 1.0.

use rayon::prelude::*;
use std::sync::Arc;

use crate::error::Result;
use crate::framework::automagic::DetectedOs;
use crate::framework::automagic::image_cache;
use crate::framework::automagic::pdbscan;
use crate::framework::context::{Context, Module};
use crate::framework::layers::DataLayer;
use crate::framework::layers::intel::{
    IntelLayer, WINDOWS_INTEL, WINDOWS_INTEL_32E, WINDOWS_INTEL_PAE,
};
use crate::framework::symbols::intermed::{SymbolFinder, create_table};

const PAGE_SIZE: usize = 0x1000;

/// A generic DTB test which looks for a self-referential pointer at *any*
/// index within the page.
struct SelfReferenceTest {
    /// Width of a table entry.
    entry_size: usize,
    /// Bits of an entry that hold the physical address.
    address_mask: u64,
    /// Entry indices at which a self-reference is expected. Windows uses a
    /// fixed index on older versions and a randomised one on newer ones.
    valid_indices: IndexRange,
    /// Bits that must never be set in a present entry. If they are, this page
    /// is not a page table at all.
    reserved_bits: u64,
    /// The kind of layer a match builds.
    label: &'static str,
    /// The highest address that kind of layer admits, which bounds the
    /// pointers a real table may hold.
    maximum_address: u64,
}

/// Windows 10 and later, whose self-reference sits at a randomised index
/// within the upper half of the table.
const TEST_64: SelfReferenceTest = SelfReferenceTest {
    entry_size: 8,
    address_mask: 0x3FFF_FFFF_FFF000,
    // Upstream accepts any index from 0x100 up to but not including 0x1FF.
    valid_indices: IndexRange::Between(0x100, 0x1FF),
    reserved_bits: 0x80,
    label: "WindowsIntel32e",
    maximum_address: 0xFFFF_FFFF_FFFF,
};

/// Older 64-bit Windows, which always used index 0x1ED.
const TEST_64_LEGACY: SelfReferenceTest = SelfReferenceTest {
    entry_size: 8,
    address_mask: 0x3FFF_FFFF_FFF000,
    valid_indices: IndexRange::Only(0x1ED),
    reserved_bits: 0x80,
    label: "WindowsIntel32e",
    maximum_address: 0xFFFF_FFFF_FFFF,
};

/// 32-bit Windows without PAE, whose page directory self-references at 0x300.
const TEST_32: SelfReferenceTest = SelfReferenceTest {
    entry_size: 4,
    address_mask: 0xFFFF_F000,
    valid_indices: IndexRange::Only(0x300),
    reserved_bits: 0,
    label: "WindowsIntel",
    maximum_address: 0xFFFF_FFFF,
};

/// 32-bit Windows with PAE, whose page directory pointer table
/// self-references at index three. A match there is confirmed by the four
/// pages the table above it should map.
const TEST_PAE: SelfReferenceTest = SelfReferenceTest {
    entry_size: 8,
    address_mask: 0x3FFF_FFFF_FFF000,
    valid_indices: IndexRange::Only(0x3),
    reserved_bits: 0,
    label: "WindowsIntelPAE",
    maximum_address: 0xFFFF_FFFF,
};

/// Which indices a self-reference may sit at.
#[derive(Clone, Copy)]
enum IndexRange {
    /// One index and no other.
    Only(usize),
    /// From the first up to but not including the second, which is how
    /// upstream writes the range it accepts.
    Between(usize, usize),
}

impl IndexRange {
    fn accepts(&self, index: usize) -> bool {
        match self {
            IndexRange::Only(only) => index == *only,
            IndexRange::Between(first, last) => (*first..*last).contains(&index),
        }
    }
}

impl SelfReferenceTest {
    /// Test one page. Returns the index of the self-referential entry.
    ///
    /// For both Intel-32e, bit 7 is reserved (more are reserved in PAE), so if
    /// that's ever set we can move on, and the pointer must be valid. The DTB
    /// is extremely unlikely to refer back to itself, so the number of
    /// references should always be exactly 1: a page that points at itself more
    /// than once is data that happens to hold the right bytes.
    fn check(&self, page: &[u8], page_address: u64) -> Option<usize> {
        if page.len() < PAGE_SIZE || page_address == 0 {
            return None;
        }

        let mut found: Option<usize> = None;
        let mut count = 0usize;

        for (index, chunk) in page[..PAGE_SIZE].chunks_exact(self.entry_size).enumerate() {
            let entry = read_entry(chunk);
            let present = entry & 1 != 0;
            if present && self.reserved_bits != 0 && entry & self.reserved_bits != 0 {
                return None;
            }
            if present && (entry & self.address_mask) == page_address {
                count += 1;
                if count > 1 {
                    return None;
                }
                found = Some(index);
            }
        }

        let index = found?;
        self.valid_indices.accepts(index).then_some(index)
    }

    /// Return the highest ordinary present pointer, as upstream does before translating.
    fn max_pointer(&self, page: &[u8]) -> u64 {
        let mut highest = 0;
        for chunk in page.chunks_exact(self.entry_size) {
            let entry = read_entry(chunk);
            // Large pages need separate frame decoding; only ordinary pointers count.
            if entry & 1 == 0 || entry & 0x80 != 0 {
                continue;
            }
            highest = highest.max((entry & !0xFFF) % self.maximum_address);
        }
        highest
    }
}

/// Whether a candidate address space really is a Windows one.
///
/// These addresses are at a fixed location: "The KUSER_SHARED_DATA structure is
/// a single page (4096 bytes) in memory that is mapped at a fixed, hardcoded
/// address in both kernel and user side of VAS." See
/// <https://www.microsoft.com/en-us/msrc/blog/2022/04/randomizing-the-kuser_shared_data-structure-on-windows>
///
/// This constraint verifies that `_KUSER_SHARED_DATA` is shared between user
/// and kernel address spaces. Where the user-side translation fails, which it
/// usually does, the `NtMajorVersion` field is read instead.
fn looks_like_windows(
    context: &Arc<Context>,
    layer: &crate::framework::layers::intel::IntelLayer,
) -> bool {
    /// Mapped at the same place in every Windows release.
    const USER_SPACE: u64 = 0x7FFE_0000;
    /// This field offset did not change across Windows versions. Instead of
    /// storing a complete struct definition only for this check, it is named
    /// here.
    const NT_MAJOR_OFFSET: u64 = 0x26C;
    const NT_MAJOR_VALIDS: [u32; 5] = [3, 4, 5, 6, 10];

    let kernel_space = if layer.config().bits_per_register == 64 {
        0xFFFF_F780_0000_0000u64
    } else {
        0xFFDF_0000
    };

    let kernel_address = layer
        .translate_single(&context.layers, kernel_space)
        .ok()
        .map(|(mapped, _)| mapped);
    // Translation of the user address usually fails, which upstream passes
    // over rather than treating as an answer.
    let user_address = layer
        .translate_single(&context.layers, USER_SPACE)
        .ok()
        .map(|(mapped, _)| mapped);
    if let (Some(kernel), Some(user)) = (kernel_address, user_address) {
        if kernel != 0 && kernel == user {
            return true;
        }
    }

    // Validate by reading the `_KUSER_SHARED_DATA.NtMajorVersion` field.
    if kernel_address.is_some() {
        if let Ok(data) = layer.read(&context.layers, kernel_space + NT_MAJOR_OFFSET, 4, true) {
            if let Ok(raw) = <[u8; 4]>::try_from(&data[..]) {
                if NT_MAJOR_VALIDS.contains(&u32::from_le_bytes(raw)) {
                    return true;
                }
            }
        }
    }

    false
}

/// Read a table entry of up to eight bytes.
fn read_entry(chunk: &[u8]) -> u64 {
    let mut buffer = [0u8; 8];
    let take = chunk.len().min(8);
    buffer[..take].copy_from_slice(&chunk[..take]);
    u64::from_le_bytes(buffer)
}

/// Which paging the page table at `dtb` is built for.
///
/// A page directory base that is already known still has to be matched against
/// the paging it was built for, since a 32-bit table read as a 64-bit one
/// translates nothing.
pub fn paging_at(context: &Arc<Context>, layer_name: &str, dtb: u64) -> Option<&'static str> {
    let layer = context.layers.get(layer_name).ok()?;
    let page = layer.read(&context.layers, dtb, PAGE_SIZE, true).ok()?;
    [&TEST_64, &TEST_64_LEGACY, &TEST_PAE, &TEST_32]
        .into_iter()
        .find_map(|test| test.check(&page, dtb).map(|_| test.label))
}

/// The three passes upstream makes over the image, each with its own tests and
/// its own places to look.
///
/// Where the DTB scan fails, upstream attempts a heuristic of checking for the
/// DTB within a set of physical address ranges. New versions of windows, with
/// randomized self-referential pointers, appear to always load their dtb within
/// observed ranges near the start of physical memory, so instead we scan for
/// all self-referential pointers in those ranges, and ignore any that contain
/// multiple self-references (since the DTB is very unlikely to point to itself
/// more than once).
///
/// The three ranges upstream once kept separate left two gaps, at
/// `0x2a0000`--`0x550000` and `0x6f0000`--`0x900000`. A Windows 11 25H2 image
/// places its System DTB at `0x7b5000`, inside the second gap, which made every
/// plugin fail, so the ranges are now one contiguous span ending at `0xa00000`,
/// where the large-memory range begins. Widening the search is safe because a
/// candidate is validated by translation before it is used, so extra candidates
/// cost scan time and nothing else.
///
/// The tests are grouped by region so we only run over the data once.
const SEARCHES: &[(&[&SelfReferenceTest], &[(u64, u64)])] = &[
    (&[&TEST_64], &[(0x150000, 0x8B0000)]),
    (
        &[&TEST_PAE, &TEST_32, &TEST_64_LEGACY],
        &[(0x30000, 0x100_0000)],
    ),
    (&[&TEST_64], &[(0xA00000, 0x5000000)]),
];

/// Scans through all pages using DTB tests to determine a dtb offset and
/// architecture.
///
/// Returns the DTB and the kind of layer that matched it. Within a pass the
/// matches are considered in the order the tests are declared and then by
/// address, which is the order upstream considers them in.
pub fn find_dtb(context: &Arc<Context>, layer_name: &str) -> Result<Option<(u64, &'static str)>> {
    let layer = context.layers.get(layer_name)?;
    let maximum = layer.maximum_address();

    for (tests, ranges) in SEARCHES {
        // Every match in this pass, tagged with which test found it.
        let mut hits: Vec<(usize, u64)> = Vec::new();

        for (start, length) in *ranges {
            let end = (start + length).min(maximum.saturating_add(1));
            if *start >= end {
                continue;
            }

            // Read a batch of pages at a time. A per-page read would spend
            // all its time in layer dispatch.
            let batch_size = 0x100 * PAGE_SIZE;
            let batches: Vec<u64> = (*start..end).step_by(batch_size).collect();

            let mut found: Vec<(usize, u64)> = batches
                .par_iter()
                .flat_map_iter(|address| {
                    let want = batch_size.min((end - address) as usize);
                    let data = layer
                        .read(&context.layers, *address, want, true)
                        .unwrap_or_default();
                    let mut matched = Vec::new();
                    for (index, page) in data.chunks(PAGE_SIZE).enumerate() {
                        let page_address = address + (index * PAGE_SIZE) as u64;
                        for (which, test) in tests.iter().enumerate() {
                            if test.check(page, page_address).is_some() {
                                matched.push((which, page_address));
                            }
                        }
                    }
                    matched
                })
                .collect();
            hits.append(&mut found);
        }

        hits.sort_unstable();
        for (which, dtb) in hits {
            let test = tests[which];
            // A match on the PAE test names the table four pages below it,
            // confirmed by the four pages that table should map.
            let dtb = match test.label {
                "WindowsIntelPAE" => match pae_top_page(context, layer_name, dtb) {
                    Some(top) => top,
                    None => continue,
                },
                _ => dtb,
            };
            let Ok(page) = layer.read(&context.layers, dtb, PAGE_SIZE, false) else {
                continue;
            };
            let max_pointer = test.max_pointer(&page);
            if max_pointer > maximum {
                log::debug!(
                    "DTB {dtb:#x} has a pointer past the capture: {max_pointer:#x} > {maximum:#x}"
                );
                continue;
            }
            // A page that passes the table tests still has to translate like a
            // Windows address space, which is what upstream builds a throwaway
            // layer to find out.
            let Some(config) = crate::framework::layers::intel::config_by_name(test.label) else {
                continue;
            };
            let probe = crate::framework::layers::intel::IntelLayer::new(
                "IntelHelper",
                layer_name,
                dtb,
                config,
            );
            if !looks_like_windows(context, &probe) {
                log::debug!(
                    "DTB {dtb:x} failed {} _KUSER_SHARED_DATA check, ignoring",
                    test.label
                );
                continue;
            }
            log::debug!("DTB was found at: {dtb:#x}");
            return Ok(Some((dtb, test.label)));
        }
    }
    Ok(None)
}

/// The page directory pointer table above a PAE self-reference.
///
/// Find the top page: it sits four pages below the match. The top page should
/// map to the next four pages after it, so what the page table is expected to
/// be is built and compared, with the page bits of the top level page map
/// masked off.
fn pae_top_page(context: &Arc<Context>, layer_name: &str, dtb: u64) -> Option<u64> {
    let top = dtb.checked_sub(0x4000)?;
    let data = context.layers.read(layer_name, top, 4 * 8, false).ok()?;
    for (index, chunk) in data.chunks_exact(8).enumerate() {
        let entry = read_entry(chunk);
        // Only the address bits are compared, which is what masking off the
        // low twelve and the top four amounts to.
        let expected = top + ((index as u64 + 1) * 0x1000);
        if entry & 0x0000_FFFF_FFFF_F000 != expected & 0x0000_FFFF_FFFF_F000 {
            return None;
        }
    }
    Some(top)
}

/// Detect a Windows image and build its kernel virtual layer.
pub fn detect(
    context: &Arc<Context>,
    physical_layer: &str,
    finder: &SymbolFinder,
) -> Result<Option<DetectedOs>> {
    detect_with_layer(context, physical_layer, finder, None)
}

pub(super) fn detect_with_layer(
    context: &Arc<Context>,
    physical_layer: &str,
    finder: &SymbolFinder,
    existing_layer: Option<&str>,
) -> Result<Option<DetectedOs>> {
    // What a previous run learned about this exact file. Every one of those
    // answers is checked again below rather than believed.
    let remembered = context
        .config
        .get_string("automagic.image_identity")
        .and_then(|identity| image_cache::get(&identity))
        .filter(|facts| facts.operating_system == "windows");

    // Prefer a page directory base the image format stated outright, then one
    // a previous run found. Scanning is the fallback.
    let known = context
        .config
        .get_int("automagic.declared_dtb")
        .or_else(|| existing_layer.and_then(|_| context.config.get_int("automagic.dtb")))
        .filter(|dtb| *dtb > 0)
        .map(|dtb| dtb as u64)
        .or_else(|| {
            remembered
                .as_ref()
                .filter(|facts| facts.dtb > 0)
                .map(|facts| facts.dtb)
        });
    // A known base still has to say which paging it is for, and one that
    // matches none of them is not believed.
    let declared =
        known.and_then(|dtb| paging_at(context, physical_layer, dtb).map(|kind| (dtb, kind)));

    let found = match declared {
        Some(found) => Some(found),
        None => find_dtb(context, physical_layer)?,
    };
    let Some((dtb, layer_kind)) = found else {
        return Ok(None);
    };

    let config = match layer_kind {
        "WindowsIntel" => WINDOWS_INTEL,
        "WindowsIntelPAE" => WINDOWS_INTEL_PAE,
        _ => WINDOWS_INTEL_32E,
    };

    let layer_name = match existing_layer {
        Some(layer) => layer.to_string(),
        None => {
            let name = context.layers.free_name("layer_name");
            context.layers.add(Arc::new(IntelLayer::new(
                &name,
                physical_layer,
                dtb,
                config,
            )));
            name
        }
    };

    context.config.set(
        "automagic.dtb",
        crate::framework::context::ConfigValue::Int(dtb as i64),
    );

    log::info!("Windows kernel layer '{layer_name}' built with DTB {dtb:#x}");

    // The kernel names the symbol file that describes it, so finding the kernel
    // and loading its symbols are one step. A kernel found before is looked for
    // where it was, which either answers at once or falls through to the
    // search that found it the first time.
    let started = std::time::Instant::now();
    let recalled = remembered.as_ref().and_then(|facts| {
        if facts.kernel_offset == 0 || facts.banner_offset == 0 {
            return None;
        }
        let found = pdbscan::kernel_at_known_record(
            context,
            &layer_name,
            facts.kernel_offset,
            facts.banner_offset,
        )?;
        (found.candidate.symbol_file_name() == facts.banner).then_some(found)
    });
    let found = match recalled {
        Some(found) => {
            log::debug!(
                "Kernel base {:#x} confirmed where it was last found",
                found.virtual_offset
            );
            Some(found)
        }
        None => pdbscan::find_kernel(context, &layer_name, physical_layer),
    };
    log::debug!("Finding the kernel took {:?}", started.elapsed());

    let Some(found) = found else {
        return Ok(Some(DetectedOs {
            layer_name: Some(layer_name),
            module_name: None,
            supported: true,
            note: Some("Could not identify the kernel PDB".into()),
        }));
    };

    let identity = found.candidate.symbol_file_name();
    let directory = found.candidate.symbol_directory();
    let cached = cached_isf_path(&found.candidate)
        .ok()
        .filter(|path| path.is_file())
        .map(crate::framework::symbols::intermed::SymbolLocation::File);
    let local = finder
        .candidates(&directory, &identity)
        .chain(cached)
        .find_map(|location| match location.load() {
            Ok(file) => Some((location, file)),
            Err(error) => {
                log::warn!("Could not load {}: {error}", location.display());
                None
            }
        });
    let symbols = match local {
        Some(symbols) => Ok(symbols),
        None => build_symbols(
            &found.candidate,
            crate::framework::cache::offline_for(context),
        ),
    };
    let (location, file) = match symbols {
        Ok(symbols) => symbols,
        Err(error) => {
            return Ok(Some(DetectedOs {
                layer_name: Some(layer_name),
                module_name: None,
                supported: true,
                note: Some(format!("Could not resolve {directory}/{identity}: {error}")),
            }));
        }
    };
    log::info!(
        "Matched kernel {identity} to symbols at {}",
        location.display()
    );

    let started = std::time::Instant::now();
    let table_name = context.symbol_space.free_table_name("symbol_table_name");
    let table = create_table(&table_name, file);
    table.set_source(location.url());
    context.add_symbol_table(table);
    log::debug!("Loading the symbol table took {:?}", started.elapsed());

    // A PDB records each symbol's offset within the image, so the module
    // carries where that image is loaded and every symbol is read from there.
    let module_name = "kernel".to_string();
    context.add_module(Module::new(
        &module_name,
        &table_name,
        &layer_name,
        found.virtual_offset,
    ));
    log::info!("Windows kernel module built at {:#x}", found.virtual_offset);

    // Write down where the kernel was, so the next run over the same file
    // looks there first. A discovery method can report a record at a physical
    // address while the kernel base is virtual, and only a record the virtual
    // layer's image owns can be checked when the image is reopened. A run that
    // only confirmed what was already written has nothing to add.
    // A cached record is only good for a mapped record naming the same PDB
    // basename as well as the same GUID and age, and symbol lookup uses the
    // basename: a fallback record could otherwise cache a directory the next
    // open does not search.
    let mapped = pdbscan::kernel_at(context, &layer_name, found.virtual_offset).filter(|mapped| {
        mapped.candidate.symbol_file_name() == identity
            && mapped.candidate.pdb_name == found.candidate.pdb_name
    });
    let record_offset = mapped
        .as_ref()
        .map(|mapped| mapped.candidate.signature_offset);
    // Only the mapped check can be repeated when the image is reopened, so it is
    // what gets compared and written.
    let already_known = match (remembered.as_ref(), &mapped) {
        (Some(facts), Some(mapped)) => {
            facts.banner_offset == mapped.candidate.signature_offset
                && facts.banner == identity
                && facts.symbols == location.display()
                && facts.kernel_offset == found.virtual_offset
                && facts.dtb == dtb
        }
        _ => false,
    };
    if let Some((image_identity, record_offset)) = context
        .config
        .get_string("automagic.image_identity")
        .zip(record_offset)
        .filter(|_| !already_known)
    {
        image_cache::put(
            &image_identity,
            &image_cache::ImageFacts {
                operating_system: "windows".to_string(),
                // Where the virtual layer confirms the record naming the
                // kernel's database, which is what makes checking it cheap
                // next time.
                banner_offset: record_offset,
                banner: identity.clone(),
                symbols: location.display(),
                task_offset: 0,
                physical_shift: 0,
                virtual_shift: 0,
                kernel_offset: found.virtual_offset,
                dtb,
                // Windows picks its layer class from the candidate itself, so
                // there is nothing to save here.
                layer_class: String::new(),
            },
        );
    }

    Ok(Some(DetectedOs {
        layer_name: Some(layer_name),
        module_name: Some(module_name),
        supported: true,
        note: Some(format!("Kernel symbols: {}", location.display())),
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::framework::layers::physical::BufferLayer;
    use crate::framework::layers::segmented::{Segment, SegmentedLayer};

    fn put_entry(memory: &mut [u8], offset: usize, entry: u64) {
        memory[offset..offset + 8].copy_from_slice(&entry.to_le_bytes());
    }

    fn x64_dtb_image(dtbs: &[u64], nt_major: u32) -> Arc<Context> {
        const TABLES: u64 = 0x1AC000;
        let mut memory = vec![0; (4 + dtbs.len()) * PAGE_SIZE];
        // Four packed pages: PDPT, PD, PT, and the kernel shared data page.
        put_entry(&mut memory, 0, (TABLES + 0x1000) | 1);
        put_entry(&mut memory, 0x1000, (TABLES + 0x2000) | 1);
        put_entry(&mut memory, 0x2000, (TABLES + 0x3000) | 1);
        memory[0x326C..0x3270].copy_from_slice(&nt_major.to_le_bytes());
        let mut segments = vec![Segment::linear(TABLES, 0, 0x4000)];
        for (index, &dtb) in dtbs.iter().enumerate() {
            let offset = (4 + index) * PAGE_SIZE;
            // Each PML4 self-references and maps the same kernel shared data page.
            put_entry(&mut memory, offset + 0x100 * 8, dtb | 1);
            put_entry(&mut memory, offset + 0x1EF * 8, TABLES | 1);
            segments.push(Segment::linear(dtb, offset as u64, PAGE_SIZE as u64));
        }

        let context = Arc::new(Context::new());
        context
            .layers
            .add(Arc::new(BufferLayer::new("packed", memory)));
        let physical =
            SegmentedLayer::new("physical", "packed", segments, Default::default()).unwrap();
        context.layers.add(Arc::new(physical));
        context
    }

    #[test]
    fn finds_high_x64_dtb_on_the_final_complete_page() {
        let dtb = 0xA01000;
        let context = x64_dtb_image(&[dtb], 10);
        assert_eq!(
            find_dtb(&context, "physical").unwrap(),
            Some((dtb, "WindowsIntel32e"))
        );
    }

    #[test]
    fn fast_pass_dtb_wins_over_a_valid_high_dtb() {
        let context = x64_dtb_image(&[0xA01000, 0x1AB000], 10);
        assert_eq!(
            find_dtb(&context, "physical").unwrap(),
            Some((0x1AB000, "WindowsIntel32e"))
        );
    }

    #[test]
    fn finds_fast_pass_dtb_with_fewer_than_ten_present_pointers() {
        let dtb = 0x1AB000;
        let context = x64_dtb_image(&[dtb], 10);
        assert_eq!(
            find_dtb(&context, "physical").unwrap(),
            Some((dtb, "WindowsIntel32e"))
        );
    }

    #[test]
    fn rejects_dtb_with_invalid_kuser_shared_data() {
        let dtb = 0x1AB000;
        let context = x64_dtb_image(&[dtb], 7);
        let probe = IntelLayer::new("probe", "physical", dtb, WINDOWS_INTEL_32E);
        assert_eq!(
            paging_at(&context, "physical", dtb),
            Some("WindowsIntel32e")
        );
        let (shared_page, _) = probe
            .translate_single(&context.layers, 0xFFFF_F780_0000_0000)
            .unwrap();
        assert_eq!(shared_page, 0x1AF000);
        assert!(!looks_like_windows(&context, &probe));
        assert_eq!(find_dtb(&context, "physical").unwrap(), None);
    }

    #[test]
    fn validates_pae_max_pointer_on_the_corrected_top_page() {
        let mut memory = vec![0; 0x37000];
        for index in 0..4 {
            put_entry(
                &mut memory,
                0x30000 + 8 * index,
                (0x31000 + 0x1000 * index as u64) | 1,
            );
        }
        put_entry(&mut memory, 0x34000 + 3 * 8, 0x34001);
        // This directory entry is not part of the top-level max-pointer check.
        put_entry(&mut memory, 0x34000 + 4 * 8, 0x800001);
        put_entry(&mut memory, 0x34000 + 0x1FE * 8, 0x35001);
        put_entry(&mut memory, 0x35000 + 0x1F0 * 8, 0x36001);
        memory[0x3626C..0x36270].copy_from_slice(&10u32.to_le_bytes());
        let context = Arc::new(Context::new());
        context
            .layers
            .add(Arc::new(BufferLayer::new("physical", memory)));
        assert_eq!(
            find_dtb(&context, "physical").unwrap(),
            Some((0x30000, "WindowsIntelPAE"))
        );
    }

    /// A page whose entry at `index` points back at the page itself.
    fn self_referential_page(page_address: u64, index: usize, entry_size: usize) -> Vec<u8> {
        let mut page = vec![0u8; PAGE_SIZE];
        let entry = page_address | 1;
        let at = index * entry_size;
        page[at..at + entry_size].copy_from_slice(&entry.to_le_bytes()[..entry_size]);
        page
    }

    #[test]
    fn recognises_a_single_self_reference() {
        let address = 0x1AB000u64;
        let page = self_referential_page(address, 0x1ED, 8);
        assert_eq!(TEST_64.check(&page, address), Some(0x1ED));
        assert_eq!(TEST_64_LEGACY.check(&page, address), Some(0x1ED));
    }

    #[test]
    fn rejects_pages_that_self_reference_more_than_once() {
        let address = 0x1AB000u64;
        let mut page = self_referential_page(address, 0x1ED, 8);
        // A second self-reference means this is data, not a page directory.
        let entry = (address | 1).to_le_bytes();
        page[0x100 * 8..0x100 * 8 + 8].copy_from_slice(&entry);
        assert_eq!(TEST_64.check(&page, address), None);
    }

    #[test]
    fn legacy_test_rejects_a_randomised_index() {
        let address = 0x1AB000u64;
        let page = self_referential_page(address, 0x100, 8);
        // The generic 64-bit test accepts any index. The legacy one does not.
        assert_eq!(TEST_64.check(&page, address), Some(0x100));
        assert_eq!(TEST_64_LEGACY.check(&page, address), None);
    }

    #[test]
    fn reserved_bits_disqualify_a_page() {
        let address = 0x1AB000u64;
        let mut page = self_referential_page(address, 0x1ED, 8);
        // Bit 7 is reserved in a PML4 entry. A present entry setting it means
        // this page is not a top-level table.
        page[0..8].copy_from_slice(&(0x81u64).to_le_bytes());
        assert_eq!(TEST_64.check(&page, address), None);
    }

    #[test]
    fn a_zero_address_page_is_never_a_dtb() {
        let page = self_referential_page(0, 0x1ED, 8);
        assert_eq!(TEST_64.check(&page, 0), None);
    }

    /// Run detection twice over one image whose virtual layer maps physical
    /// 0x5000 at 0x8000_5000. `headers` adds a PE image whose debug directory
    /// names the record at RVA 0x1100, and `basename` is what the record at
    /// physical 0x5100 names: the scan reads that one, the mapped page reads
    /// what the directory says.
    fn detect_twice(
        identity: &str,
        headers: bool,
        basename: &str,
    ) -> (
        Vec<(
            String,
            Option<Arc<crate::framework::context::Module>>,
            Option<image_cache::ImageFacts>,
        )>,
        std::path::PathBuf,
    ) {
        use crate::framework::context::ConfigValue;
        use crate::framework::symbols::intermed::SymbolFinder;
        use std::path::PathBuf;

        fn put_u32(memory: &mut [u8], offset: usize, value: u32) {
            memory[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
        }

        fn record(basename: &str) -> Vec<u8> {
            format!("RSDS0123456789abcdef\x01\0\0\0{basename}\0").into_bytes()
        }

        let fallback = record(basename);
        let mapped = record("ntkrnlmp.pdb");
        let mut memory = vec![0; 0x7000];
        // A 32-bit page directory at 0x2000 maps the image's page (0x4000) and
        // the record's mapped page (0x5000).
        put_u32(&mut memory, 0x2000 + 0x200 * 4, 0x3001);
        put_u32(&mut memory, 0x3010, 0x4001);
        put_u32(&mut memory, 0x3014, 0x5001);
        // The self-reference the 32-bit page-directory test looks for. Bit 7
        // is reserved in the 64-bit tests, so this page is unambiguously 32-bit.
        put_u32(&mut memory, 0x2000 + 0x300 * 4, 0x2001);
        put_u32(&mut memory, 0x2000 + 0x100 * 4, 0x81);
        memory[0x4000..0x4002].copy_from_slice(b"MZ");
        memory[0x5100..0x5100 + fallback.len()].copy_from_slice(&fallback);
        if headers {
            // A mapped PE32 image: NT header at 0x80, debug directory at
            // 0x800, and its record at RVA 0x1100, inside a 0x2000 image.
            put_u32(&mut memory, 0x403C, 0x80);
            memory[0x4080..0x4084].copy_from_slice(b"PE\0\0");
            memory[0x4084..0x4086].copy_from_slice(&0x014Cu16.to_le_bytes());
            memory[0x4094..0x4096].copy_from_slice(&0xE0u16.to_le_bytes());
            let optional = 0x4098;
            memory[optional..optional + 2].copy_from_slice(&0x10Bu16.to_le_bytes());
            put_u32(&mut memory, optional + 56, 0x2000);
            put_u32(&mut memory, optional + 60, 0x400);
            put_u32(&mut memory, optional + 92, 16);
            put_u32(&mut memory, optional + 96 + 6 * 8, 0x800);
            put_u32(&mut memory, optional + 96 + 6 * 8 + 4, 28);
            put_u32(&mut memory, 0x4800 + 12, 2);
            put_u32(&mut memory, 0x4800 + 16, mapped.len() as u32);
            put_u32(&mut memory, 0x4800 + 20, 0x1100);
            memory[0x5000..0x5000 + mapped.len()].copy_from_slice(&mapped);
        }

        let scratch = PathBuf::from(std::env::temp_dir()).join(format!("lazy-windows-{identity}"));
        // A run that failed before cleaning up may have left facts behind.
        std::fs::remove_dir_all(&scratch).ok();
        // The first run's fallback record names ntkrnlmp, so that directory is
        // what offline lookup can read.
        let symbols = scratch.join("windows").join("ntkrnlmp.pdb");
        std::fs::create_dir_all(&symbols).unwrap();
        std::fs::write(
            symbols.join("33323130353437363839616263646566-1.json"),
            r#"{"metadata":{"format":"6.2.0"},"base_types":{"pointer":{"size":4,"signed":false,"kind":"int","endian":"little"}},"user_types":{},"enums":{},"symbols":{}}"#,
        )
        .unwrap();

        let finder = SymbolFinder::new(vec![scratch.clone()]);
        let runs = crate::framework::cache::with_test_directory(scratch.join("cache"), || {
            let mut runs = Vec::new();
            for _ in 0..2 {
                let context = Arc::new(Context::new());
                context
                    .layers
                    .add(Arc::new(BufferLayer::new("memory", memory.clone())));
                context
                    .config
                    .set("automagic.declared_dtb", ConfigValue::Int(0x2000));
                // A regressed guard must never reach the symbol server.
                context
                    .config
                    .set("automagic.offline", ConfigValue::Bool(true));
                context.config.set(
                    "automagic.image_identity",
                    ConfigValue::Str(identity.into()),
                );
                let found = detect(&context, "memory", &finder).unwrap().unwrap();
                let module = context.module("kernel").ok();
                runs.push((
                    found.layer_name.unwrap_or_default(),
                    module,
                    image_cache::get(identity),
                ));
            }
            runs
        });
        (runs, scratch)
    }

    /// The record the cache keeps has to be an address the virtual layer can
    /// check, not the physical offset a scan happened to report.
    #[test]
    fn a_record_at_a_physical_offset_is_not_cached_but_the_virtual_one_is() {
        use std::path::PathBuf;

        let (runs, scratch) = detect_twice("physical-record", true, "ntkrnlmp.pdb");
        assert_eq!(runs[0].1.as_ref().unwrap().offset, 0x8000_4000);

        // A scan found the record at physical 0x5100, but the image that owns
        // it sits at virtual 0x8000_4000, where the mapped record is at
        // 0x8000_5100. Only that address can be checked on the next open.
        assert_eq!(
            runs[0].2.as_ref().map(|facts| facts.banner_offset),
            Some(0x8000_5100)
        );
        assert_eq!(
            runs[1].2.as_ref().map(|facts| facts.banner_offset),
            Some(0x8000_5100)
        );

        std::fs::remove_dir_all(PathBuf::from(scratch)).ok();
    }

    /// A fallback record that shares the mapped record's GUID and age but names
    /// another PDB loads its own symbols; the mapped record is not cached, so
    /// the next open searches where those symbols actually are.
    #[test]
    fn a_cache_entry_is_not_written_for_a_mapped_record_naming_another_pdb() {
        use std::path::PathBuf;

        let (runs, scratch) = detect_twice("mismatched-pdb", true, "ntoskrnl.pdb");
        for (_, module, facts) in &runs {
            let module = module.as_ref().expect("the image is still registered");
            assert_eq!(module.offset, 0x8000_4000);
            assert!(
                facts.is_none(),
                "a record naming another PDB is never cached"
            );
        }

        std::fs::remove_dir_all(PathBuf::from(scratch)).ok();
    }

    /// Without PE headers the independent discovery methods still find the
    /// image, and a record that cannot be owned is not cached to fail on reopen.
    #[test]
    fn an_image_without_pe_headers_is_found_and_its_record_is_not_cached() {
        use std::path::PathBuf;

        let (runs, scratch) = detect_twice("unowned-record", false, "ntkrnlmp.pdb");
        for (layer, module, facts) in &runs {
            let module = module.as_ref().expect("the discovery methods find it");
            assert_eq!(module.layer_name, *layer);
            assert_eq!(module.offset, 0x8000_4000);
            assert!(
                facts.is_none(),
                "an unowned physical offset is never cached"
            );
        }
        std::fs::remove_dir_all(PathBuf::from(scratch)).ok();
    }
}

/// Build a symbol file for a kernel nothing yet describes.
///
fn cached_isf_path(candidate: &pdbscan::KernelCandidate) -> Result<std::path::PathBuf> {
    crate::framework::cache::entry("windows-isf")
        .map(|base| {
            base.join(candidate.symbol_directory())
                .join(format!("{}.json", candidate.symbol_file_name()))
        })
        .ok_or_else(|| {
            crate::error::VolatilityError::Other(
                "No cache directory is available for Windows symbols".into(),
            )
        })
}

/// Convert the Microsoft PDB and keep the result in the application cache.
fn build_symbols(
    candidate: &pdbscan::KernelCandidate,
    offline: bool,
) -> Result<(
    crate::framework::symbols::intermed::SymbolLocation,
    crate::framework::symbols::isf::IsfFile,
)> {
    use crate::framework::symbols::intermed::SymbolLocation;
    use crate::framework::symbols::windows::{pdb, pdbconv};

    let path = cached_isf_path(candidate)?;
    let database = candidate.pdb_name.trim_end_matches('\0');
    let raw = pdb::fetch_with_policy(database, &candidate.guid, candidate.age, offline)?;
    let isf = pdbconv::to_isf(&raw, database, &candidate.guid, candidate.age)?;
    let file = crate::framework::symbols::isf::IsfFile::from_value(&isf)?;
    let json = serde_json::to_vec(&isf)?;
    super::remote_isf::write_cache(&path, &json)?;
    Ok((SymbolLocation::File(path), file))
}
