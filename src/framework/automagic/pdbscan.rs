//! Windows symbol loader based on PDB signatures.
//!
//! Looks for all Intel translation layers and scans each of them for a pdb
//! signature. When found, a search for a corresponding Intermediate Format data
//! file is carried out and if found an appropriate symbol space is
//! automatically loaded.
//!
//! Once a specific kernel PDB signature has been found, a virtual address for
//! the loaded kernel is determined by one of two methods. The first method
//! assumes a specific mapping from the kernel's physical address to its virtual
//! address (typically the kernel is loaded at its physical location plus a
//! specific offset). The second method searches for a particular structure that
//! lists the kernel module's virtual address, its size (not checked) and the
//! module's name. This value is then used if one was not found using the
//! previous method.
//!
//! A Windows kernel carries a record naming the PDB file it was built with: the
//! bytes `RSDS`, a GUID, an age, and a file name. Finding that record identifies
//! the exact build, which is what selects a symbol file. The record also has to
//! be turned into the address the kernel is loaded at, and there are several
//! ways to arrive at that. They are tried cheapest first, as the reference
//! implementation does.
//!
//! Derived from Volatility 3, Copyright Volatility Foundation, licensed under
//! the Volatility Software License 1.0.

use std::sync::Arc;

use crate::error::Result;
use crate::framework::context::Context;
use crate::framework::layers::DataLayer;
use crate::framework::layers::intel::IntelLayer;
use crate::framework::layers::scanners::{BytesScanner, RegExScanner, scan_layer};
use crate::framework::symbols::windows::pe;

/// The names a Windows kernel's PDB may go by.
const KERNEL_MODULE_NAMES: &[&str] = &["ntkrnlmp", "ntkrnlpa", "ntkrpamp", "ntoskrnl"];

/// The debug directory entries a candidate image may declare.
const MAX_DEBUG_ENTRIES: usize = 16;
/// The largest CodeView record read from a candidate image.
const MAX_CODEVIEW_SIZE: usize = 0x400;

const IMAGE_DEBUG_TYPE_CODEVIEW: u32 = 2;

/// Pages of unreadable memory to tolerate while walking back to the image header.
const MAXIMUM_INVALID_COUNT: u32 = 100;

const PAGE_SIZE: u64 = 0x1000;

/// The first instructions of the processor start block, which is what makes it
/// recognisable in low physical memory.
const JMP_AND_COMPLETION_SIGNATURE: u64 = 0x0001_0006_00E9;
const PROCESSOR_START_BLOCK_CR3_OFFSET: u64 = 0xA0;
const PROCESSOR_START_BLOCK_LM_TARGET_OFFSET: u64 = 0x70;

/// A kernel's identity, as its PDB record gives it.
#[derive(Debug, Clone)]
pub struct KernelCandidate {
    /// The PDB's GUID, upper-case hex, which names the exact build.
    pub guid: String,
    pub age: u32,
    /// The PDB file name, such as `ntkrnlmp.pdb`.
    pub pdb_name: String,
    /// Where the record was found.
    pub signature_offset: u64,
    /// Where the image containing it starts, if its header could be found.
    pub mz_offset: Option<u64>,
}

impl KernelCandidate {
    /// The name of the symbol file describing this kernel.
    pub fn symbol_file_name(&self) -> String {
        format!("{}-{}", self.guid, self.age)
    }

    /// The directory that file sits in, which is named after the PDB.
    pub fn symbol_directory(&self) -> String {
        format!("windows/{}", self.pdb_name.trim_end_matches('\0'))
    }
}

/// A kernel that was found, and where it is loaded.
#[derive(Debug, Clone)]
pub struct ValidKernel {
    pub virtual_offset: u64,
    pub candidate: KernelCandidate,
}

/// Scan `layer` between `start` and `end` for kernel PDB records.
///
/// Each record found is paired with the start of the image holding it, by
/// walking back a page at a time to the `MZ` header.
pub fn pdbname_scan(
    context: &Arc<Context>,
    layer_name: &str,
    start: u64,
    end: Option<u64>,
) -> Result<Vec<KernelCandidate>> {
    let layer = context.layers.get(layer_name)?;
    let end = end.unwrap_or_else(|| layer.maximum_address());
    if end <= start {
        return Ok(Vec::new());
    }

    // `RSDS`, then the GUID and age, then the name of the PDB itself.
    let names = KERNEL_MODULE_NAMES
        .iter()
        .map(|name| format!("{name}\\.pdb"))
        .collect::<Vec<_>>()
        .join("|");
    let scanner = RegExScanner::new(&format!("(?s-u)RSDS.{{20}}({names})\x00"))?;

    let sections = [(start, end - start)];
    let mut hits: Vec<u64> = Vec::new();
    scan_layer(
        layer.as_ref(),
        &context.layers,
        &scanner,
        Some(&sections),
        |offset| hits.push(offset),
    )?;

    // A search for the image header never goes below the previous record, as
    // the reference implementation does: two kernels cannot share a header.
    let mut lowest_page = 0u64;
    let mut candidates = Vec::new();
    for hit in hits {
        let Ok(data) = layer.read(&context.layers, hit, 64, true) else {
            continue;
        };
        let Some(candidate) = decode_record(&data, hit) else {
            continue;
        };

        let signature_page = hit / PAGE_SIZE;
        let mut mz_offset = None;
        let mut invalid = 0u32;
        let mut page = signature_page;
        while page > lowest_page {
            if invalid > MAXIMUM_INVALID_COUNT {
                break;
            }
            let address = page * PAGE_SIZE;
            if !layer.is_valid(&context.layers, address, 2) {
                invalid += 1;
                page -= 1;
                continue;
            }
            if layer
                .read(&context.layers, address, 2, false)
                .map(|header| header == b"MZ")
                .unwrap_or(false)
            {
                mz_offset = Some(address);
                break;
            }
            page -= 1;
        }
        lowest_page = signature_page;

        candidates.push(KernelCandidate {
            mz_offset,
            ..candidate
        });
    }
    Ok(candidates)
}

/// Read a PDB record out of the bytes at a hit.
///
/// The GUID is stored as a little-endian word, two little-endian halves and
/// eight plain bytes, so it is reassembled rather than printed as it lies.
fn decode_record(data: &[u8], offset: u64) -> Option<KernelCandidate> {
    if data.len() < 24 || &data[..4] != b"RSDS" {
        return None;
    }
    let raw = &data[4..20];
    let order = [3usize, 2, 1, 0, 5, 4, 7, 6, 8, 9, 10, 11, 12, 13, 14, 15];
    let guid: String = order
        .iter()
        .map(|index| format!("{:02X}", raw[*index]))
        .collect();
    let age = u32::from_le_bytes(data[20..24].try_into().ok()?);

    let name_bytes = &data[24..];
    let end = name_bytes.iter().position(|byte| *byte == 0)?;
    let pdb_name = std::str::from_utf8(&name_bytes[..end]).ok()?.to_string();

    Some(KernelCandidate {
        guid,
        age,
        pdb_name,
        signature_offset: offset,
        mz_offset: None,
    })
}

/// Every kernel debug record a layer holds, in address order.
///
/// Unlike [`pdbname_scan`] this does not look for the image each record belongs
/// to: a listing of the records themselves does not need it.
pub fn pdb_records(context: &Arc<Context>, layer_name: &str) -> Result<Vec<KernelCandidate>> {
    let layer = context.layers.get(layer_name)?;
    let names = KERNEL_MODULE_NAMES
        .iter()
        .map(|name| format!("{name}\\.pdb"))
        .collect::<Vec<_>>()
        .join("|");
    let scanner = RegExScanner::new(&format!("(?s-u)RSDS.{{20}}({names})\x00"))?;

    let mut hits: Vec<u64> = Vec::new();
    scan_layer(layer.as_ref(), &context.layers, &scanner, None, |offset| {
        hits.push(offset)
    })?;
    hits.sort_unstable();

    let mut found = Vec::new();
    for hit in hits {
        let Ok(data) = layer.read(&context.layers, hit, 64, true) else {
            continue;
        };
        if let Some(candidate) = decode_record(&data, hit) {
            found.push(candidate);
        }
    }
    Ok(found)
}

/// Find the debug record naming one of `names` inside a range of a layer.
///
/// A module names the database describing it in a record somewhere inside its
/// own image, which is how a module's symbols are found without the module's
/// own headers being readable.
pub fn scan_for_record(
    context: &Arc<Context>,
    layer_name: &str,
    start: u64,
    end: u64,
    names: &[String],
) -> Option<KernelCandidate> {
    if end <= start || names.is_empty() {
        return None;
    }
    let layer = context.layers.get(layer_name).ok()?;
    let pattern = names
        .iter()
        .map(|name| name.replace('.', "\\."))
        .collect::<Vec<_>>()
        .join("|");
    let scanner = RegExScanner::new(&format!("(?s-u)RSDS.{{20}}({pattern})\x00")).ok()?;

    let sections = [(start, end - start)];
    let mut hits: Vec<u64> = Vec::new();
    scan_layer(
        layer.as_ref(),
        &context.layers,
        &scanner,
        Some(&sections),
        |offset| hits.push(offset),
    )
    .ok()?;

    hits.into_iter().find_map(|hit| {
        let data = layer.read(&context.layers, hit, 128, true).ok()?;
        decode_record(&data, hit)
    })
}

/// Find the kernel and where it is loaded.
///
/// Returns the offset where a valid kernel has been found. The methods are
/// tried in the order the reference implementation uses, which runs from the
/// cheapest and most reliable to a full scan of the address space.
pub fn find_kernel(
    context: &Arc<Context>,
    virtual_layer: &str,
    physical_layer: &str,
) -> Option<ValidKernel> {
    let methods: [(&str, fn(&Arc<Context>, &str, &str) -> Option<ValidKernel>); 5] = [
        ("the processor start block", method_low_stub),
        ("the debugger data block", method_kdbg_offset),
        ("the loaded module list", method_module_offset),
        ("a fixed mapping", method_fixed_mapping),
        ("a scan of the address space", method_slow_scan),
    ];

    for (description, method) in methods {
        if let Some(found) = method(context, virtual_layer, physical_layer) {
            log::debug!(
                "Kernel base {:#x} found through {description}",
                found.virtual_offset
            );
            return Some(found);
        }
    }
    log::debug!("No Windows kernel was found by any method");
    None
}

/// Whether a candidate address really holds a kernel, and which one.
pub fn kernel_at(context: &Arc<Context>, virtual_layer: &str, address: u64) -> Option<ValidKernel> {
    check_kernel_offset(context, virtual_layer, address)
}

/// Re-read a kernel that a previous run already located.
///
/// The image at `kernel_offset` is checked afresh, and its own debug directory
/// has to name the record at `record_offset`. A cached pair the image no
/// longer agrees with simply fails, and the search runs as it did the first
/// time.
pub fn kernel_at_known_record(
    context: &Arc<Context>,
    virtual_layer: &str,
    kernel_offset: u64,
    record_offset: u64,
) -> Option<ValidKernel> {
    let layer = context.layers.get(virtual_layer).ok()?;
    let found = at_valid_image(context, layer.as_ref(), kernel_offset)?;
    (found.signature_offset == record_offset).then_some(ValidKernel {
        virtual_offset: kernel_offset,
        candidate: found,
    })
}

/// Whether a candidate address really holds a kernel, and which one.
fn check_kernel_offset(
    context: &Arc<Context>,
    virtual_layer: &str,
    address: u64,
) -> Option<ValidKernel> {
    let layer = context.layers.get(virtual_layer).ok()?;
    at_valid_image(context, layer.as_ref(), address).map(|candidate| ValidKernel {
        virtual_offset: address,
        candidate,
    })
}

/// The kernel whose image is mapped at `address`, if one is.
///
/// The image's own debug directory names the record, so a record belonging to
/// the image above, such as ntoskrnl's reached from hal.dll's header, cannot
/// pass for this image's.
fn at_valid_image(
    context: &Arc<Context>,
    layer: &dyn DataLayer,
    address: u64,
) -> Option<KernelCandidate> {
    if layer
        .read(&context.layers, address, 2, false)
        .ok()
        .as_deref()
        != Some(b"MZ".as_slice())
    {
        return None;
    }

    // The image's headers are read, then only the directory they name, then
    // only the records that directory names, each read at the offset and
    // length the previous one declared.
    let directory = pe::debug_directory(|offset, length| {
        let at = address.checked_add(offset)?;
        layer.read(&context.layers, at, length, false).ok()
    })?;
    let image_end = address.checked_add(directory.size_of_image as u64)?;
    let length = (directory.size as u64).min(MAX_DEBUG_ENTRIES as u64 * 28);
    let directory_offset = address.checked_add(directory.address as u64)?;
    let directory = layer
        .read(&context.layers, directory_offset, length as usize, true)
        .ok()?;

    for entry in pe::debug_entries(&directory, MAX_DEBUG_ENTRIES) {
        if entry.debug_type != IMAGE_DEBUG_TYPE_CODEVIEW
            || entry.size_of_data == 0
            || entry.address_of_raw_data == 0
        {
            continue;
        }
        let Some(record_offset) = address.checked_add(entry.address_of_raw_data as u64) else {
            continue;
        };
        // The whole record the entry declares has to lie inside the image,
        // even though only its head is read: a size that runs past the end
        // says the directory cannot be describing this image.
        if record_offset
            .checked_add(entry.size_of_data as u64)
            .is_none_or(|end| end > image_end)
        {
            continue;
        }
        // The entry's own length is what bounds the name's terminator, so a
        // zero-padded direct read cannot lend one the record does not hold.
        let size = (entry.size_of_data as usize).min(MAX_CODEVIEW_SIZE);
        let Ok(record) = layer.read(&context.layers, record_offset, size, true) else {
            continue;
        };
        if let Some(mut candidate) = decode_record(&record, record_offset) {
            // A neighbouring image's record names a different module, and only
            // a kernel's name can belong to a kernel base.
            let pdb_name = candidate.pdb_name.trim_end_matches('\0');
            if !KERNEL_MODULE_NAMES
                .iter()
                .any(|name| pdb_name.strip_suffix(".pdb") == Some(*name))
            {
                continue;
            }
            candidate.mz_offset = Some(address);
            return Some(candidate);
        }
    }
    None
}

/// The kernel address recorded in the processor start block.
///
/// A 64-bit kernel leaves its own load address in low physical memory, along
/// with the page table base that identifies which block belongs to this image.
fn method_low_stub(
    context: &Arc<Context>,
    virtual_layer: &str,
    physical_layer: &str,
) -> Option<ValidKernel> {
    let intel = context.layers.get(virtual_layer).ok()?;
    let intel = intel.as_any().downcast_ref::<IntelLayer>()?;
    if intel.config().bits_per_register != 64 {
        return None;
    }
    let expected = (intel.page_map_offset() & ((1u64 << 47) - 1)) | 1;

    let physical = context.layers.get(physical_layer).ok()?;
    let read = |offset: u64| -> Option<u64> {
        let data = physical.read(&context.layers, offset, 8, false).ok()?;
        Some(u64::from_le_bytes(data.try_into().ok()?))
    };

    let mut kernel_hint = 0u64;
    let mut kernel_base = 0u64;
    for offset in (0x1000..0x10_0000).step_by(PAGE_SIZE as usize) {
        let Some(instructions) = read(offset) else {
            continue;
        };
        if 0xFFFF_FFFF_FFFF_00FF & instructions != JMP_AND_COMPLETION_SIGNATURE {
            continue;
        }
        // The block states the page table base it was started with. Only the
        // one matching this image's is ours.
        let Some(cr3) = read(offset + PROCESSOR_START_BLOCK_CR3_OFFSET) else {
            continue;
        };
        if cr3.wrapping_add(1) != expected {
            continue;
        }
        let Some(target) = read(offset + PROCESSOR_START_BLOCK_LM_TARGET_OFFSET) else {
            continue;
        };
        if target & 0x3 != 0 {
            continue;
        }
        kernel_hint = target & 0xFFFF_FFFF_FFFF;
        kernel_base = kernel_hint & !0x1F_FFFF & 0xFFFF_FFFF_FFFF;
        break;
    }

    if kernel_base == 0 {
        return None;
    }
    // The hint lands inside the kernel rather than at its start, so the search
    // walks back through the surrounding region a page at a time.
    while kernel_base + 0x200_0000 > kernel_hint {
        for step in (0..0x20_0000).step_by(PAGE_SIZE as usize) {
            if let Some(found) = check_kernel_offset(context, virtual_layer, kernel_base + step) {
                return Some(found);
            }
        }
        kernel_base = kernel_base.checked_sub(0x20_0000)?;
    }
    None
}

/// A kernel address held near a known marker in physical memory.
fn method_offset(
    context: &Arc<Context>,
    virtual_layer: &str,
    physical_layer: &str,
    pattern: &[u8],
    result_offset: i64,
) -> Option<ValidKernel> {
    let layer = context.layers.get(physical_layer).ok()?;
    let scanner = BytesScanner::new(pattern.to_vec());
    let mut hits = Vec::new();
    scan_layer(layer.as_ref(), &context.layers, &scanner, None, |offset| {
        hits.push(offset)
    })
    .ok()?;

    let mask = context.layers.address_mask(virtual_layer);
    let mut seen = std::collections::HashSet::new();
    for hit in hits {
        let Some(at) = hit.checked_add_signed(result_offset) else {
            continue;
        };
        let Ok(data) = layer.read(&context.layers, at, 8, false) else {
            continue;
        };
        let Ok(bytes) = <[u8; 8]>::try_from(data.as_slice()) else {
            continue;
        };
        let address = u64::from_le_bytes(bytes) & mask;
        if !seen.insert(address) {
            continue;
        }
        if let Some(found) = check_kernel_offset(context, virtual_layer, address) {
            return Some(found);
        }
    }
    None
}

/// The kernel address held just after the `KDBG` marker.
fn method_kdbg_offset(
    context: &Arc<Context>,
    virtual_layer: &str,
    physical_layer: &str,
) -> Option<ValidKernel> {
    method_offset(context, virtual_layer, physical_layer, b"KDBG", 8)
}

/// The kernel address held in the structure that lists the kernel module's
/// virtual address, its size and the module's name.
fn method_module_offset(
    context: &Arc<Context>,
    virtual_layer: &str,
    physical_layer: &str,
) -> Option<ValidKernel> {
    // The loaded module list names the kernel's own image, and the entry holds
    // its address a fixed distance before that name.
    method_offset(
        context,
        virtual_layer,
        physical_layer,
        br"\SystemRoot\system32\nt",
        -16 - 8,
    )
}

/// The mapping older kernels are loaded at, which is fixed relative to where
/// they sit in physical memory.
fn method_fixed_mapping(
    context: &Arc<Context>,
    virtual_layer: &str,
    physical_layer: &str,
) -> Option<ValidKernel> {
    let intel = context.layers.get(virtual_layer).ok()?;
    let intel = intel.as_any().downcast_ref::<IntelLayer>()?;

    for candidate in pdbname_scan(context, physical_layer, 0, None).ok()? {
        let Some(mz_offset) = candidate.mz_offset else {
            continue;
        };
        let bits = intel.config().bits_per_register;
        let virtual_offset = if bits == 64 {
            let span = 64 - (intel.maximum_address() + 1).leading_zeros();
            mz_offset + (31u64 << (span - 5))
        } else {
            mz_offset + (1u64 << (bits - 1))
        };

        // Only if that address really does lead back to the image found.
        match intel.translate_single(&context.layers, virtual_offset) {
            Ok((physical, layer)) if physical == mz_offset && layer == physical_layer => {
                return Some(ValidKernel {
                    virtual_offset,
                    candidate,
                });
            }
            _ => log::debug!(
                "A kernel at {mz_offset:#x} does not map to {virtual_offset:#x} as expected"
            ),
        }
    }
    None
}

/// The last resort: look through the address space itself.
fn method_slow_scan(
    context: &Arc<Context>,
    virtual_layer: &str,
    _physical_layer: &str,
) -> Option<ValidKernel> {
    let intel = context.layers.get(virtual_layer).ok()?;
    let architecture = intel
        .as_any()
        .downcast_ref::<IntelLayer>()
        .map(|layer| layer.config().architecture);

    // A 64-bit kernel is always mapped high, so the search starts there before
    // falling back to the whole space.
    let starts: &[u64] = if architecture == Some("Intel64") {
        &[0x1F0 << 39, 0]
    } else {
        &[0]
    };

    for start in starts {
        let Ok(candidates) = pdbname_scan(context, virtual_layer, *start, None) else {
            continue;
        };
        for candidate in candidates {
            if let Some(mz_offset) = candidate.mz_offset {
                return Some(ValidKernel {
                    virtual_offset: mz_offset,
                    candidate,
                });
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_record_gives_the_guid_the_symbol_file_is_named_for() {
        let mut data = b"RSDS".to_vec();
        // The GUID as it lies in memory: a little-endian word, two little-endian
        // halves, then eight bytes in order.
        data.extend_from_slice(&[
            0x0C, 0x4D, 0x28, 0x89, 0xAC, 0xA6, 0x27, 0xC8, 0x4B, 0x9A, 0x44, 0xBD, 0x5A, 0xF9,
            0x29, 0x0B,
        ]);
        data.extend_from_slice(&1u32.to_le_bytes());
        data.extend_from_slice(b"ntkrnlmp.pdb\0");

        let record = decode_record(&data, 0x1000).unwrap();
        assert_eq!(record.guid, "89284D0CA6ACC8274B9A44BD5AF9290B");
        assert_eq!(record.age, 1);
        assert_eq!(record.pdb_name, "ntkrnlmp.pdb");
        assert_eq!(
            record.symbol_file_name(),
            "89284D0CA6ACC8274B9A44BD5AF9290B-1"
        );
        assert_eq!(record.symbol_directory(), "windows/ntkrnlmp.pdb");
    }

    const KERNEL_RECORD: &[u8] = b"RSDS0123456789abcdef\x01\0\0\0ntkrnlmp.pdb\0";
    const HAL_RECORD: &[u8] = b"RSDS0123456789abcdef\x01\0\0\0hal.pdb\0";
    const OPTIONAL_HEADER: usize = 0x98;
    const DEBUG_TABLE: usize = 0x1100;

    fn put_u32(data: &mut [u8], at: usize, value: u32) {
        data[at..at + 4].copy_from_slice(&value.to_le_bytes());
    }

    fn put_u64_or_u32(data: &mut [u8], at: usize, value: u64, wide: bool) {
        if wide {
            data[at..at + 8].copy_from_slice(&value.to_le_bytes());
        } else {
            put_u32(data, at, value as u32);
        }
    }

    fn mapped_pe(image: &mut [u8], pe32_plus: bool, debug_entries: u32) {
        image[..2].copy_from_slice(b"MZ");
        put_u32(image, 0x3C, 0x80);
        image[0x80..0x84].copy_from_slice(b"PE\0\0");
        let (machine, magic, optional_size, directories) = if pe32_plus {
            (0x8664u16, 0x20Bu16, 0xF0u16, 112)
        } else {
            (0x14Cu16, 0x10Bu16, 0xE0u16, 96)
        };
        image[0x84..0x86].copy_from_slice(&machine.to_le_bytes());
        image[0x94..0x96].copy_from_slice(&optional_size.to_le_bytes());
        let optional = &mut image[OPTIONAL_HEADER..];
        optional[..2].copy_from_slice(&magic.to_le_bytes());
        put_u32(optional, 56, 0x3000);
        put_u32(optional, 60, 0x200);
        put_u32(optional, directories - 4, 16);
        // A recognizable image-base tail, so a read at the wrong offset of
        // that member is caught either way.
        put_u32(optional, 92, 0x1F00_0000);
        put_u32(optional, directories + 6 * 8, DEBUG_TABLE as u32);
        put_u32(optional, directories + 6 * 8 + 4, 28 * debug_entries);
    }

    fn codeview(image: &mut [u8], index: usize, rva: usize, record: &[u8]) {
        let entry = DEBUG_TABLE + index * 28;
        put_u32(image, entry + 12, 2);
        put_u32(image, entry + 16, record.len() as u32);
        put_u32(image, entry + 20, rva as u32);
        put_u32(image, entry + 24, 0x500);
        image[rva..rva + record.len()].copy_from_slice(record);
    }

    fn memory(data: Vec<u8>) -> Arc<Context> {
        use crate::framework::layers::physical::BufferLayer;

        let context = Arc::new(Context::new());
        context
            .layers
            .add(Arc::new(BufferLayer::new("memory", data)));
        context
    }

    #[test]
    fn adjacent_hal_owns_a_different_pdb() {
        let mut data = vec![0; 0x7000];
        mapped_pe(&mut data[0x1000..], true, 1);
        codeview(&mut data[0x1000..], 0, 0x2000, HAL_RECORD);
        mapped_pe(&mut data[0x4000..], true, 1);
        codeview(&mut data[0x4000..], 0, 0x2000, KERNEL_RECORD);
        let context = memory(data);

        assert!(kernel_at(&context, "memory", 0x1000).is_none());
        let found = kernel_at(&context, "memory", 0x4000).unwrap();
        assert_eq!(found.candidate.signature_offset, 0x6000);
        assert_eq!(found.candidate.mz_offset, Some(0x4000));
    }

    #[test]
    fn stray_rsds_is_not_owned_by_the_candidate_image() {
        let mut data = vec![0; 0x5000];
        mapped_pe(&mut data[0x1000..], true, 1);
        codeview(&mut data[0x1000..], 0, 0x2000, HAL_RECORD);
        data[0x3200..0x3200 + KERNEL_RECORD.len()].copy_from_slice(KERNEL_RECORD);

        assert!(kernel_at(&memory(data), "memory", 0x1000).is_none());
    }

    #[test]
    fn pe32_and_pe32_plus_read_the_rva_and_confirm_only_owned_cache_offsets() {
        for pe32_plus in [false, true] {
            let mut data = vec![0; 0x5000];
            let image = &mut data[0x1000..];
            mapped_pe(image, pe32_plus, 1);
            codeview(image, 0, 0x2000, KERNEL_RECORD);
            image[0x500..0x500 + KERNEL_RECORD.len()].copy_from_slice(KERNEL_RECORD);
            let context = memory(data);

            assert!(kernel_at_known_record(&context, "memory", 0x1000, 0x1500).is_none());
            let recalled = kernel_at_known_record(&context, "memory", 0x1000, 0x3000).unwrap();
            assert_eq!(
                recalled.candidate.symbol_file_name(),
                "33323130353437363839616263646566-1"
            );
            let found = kernel_at(&context, "memory", 0x1000).unwrap();
            assert_eq!(found.candidate.signature_offset, 0x3000);
        }
    }

    #[test]
    fn rejects_debug_data_outside_declared_headers_or_image() {
        for (offset, value) in [
            (0x3C, u32::MAX),                  // e_lfanew
            (0x80, 0),                         // NT signature
            (0x94, 0x70),                      // SizeOfOptionalHeader
            (OPTIONAL_HEADER, 0x107),          // Optional-header magic
            (OPTIONAL_HEADER + 60, 0x100),     // SizeOfHeaders
            (OPTIONAL_HEADER + 108, 6),        // NumberOfRvaAndSizes
            (OPTIONAL_HEADER + 160, 0x2FFC),   // Debug table crosses SizeOfImage
            (OPTIONAL_HEADER + 164, u32::MAX), // Debug directory size
            (DEBUG_TABLE + 20, 0x3000),        // CodeView RVA outside SizeOfImage
        ] {
            let mut data = vec![0; 0x6000];
            let image = &mut data[0x1000..];
            mapped_pe(image, true, 1);
            codeview(image, 0, 0x2000, KERNEL_RECORD);
            // Both locations are readable even though one is beyond SizeOfImage.
            image[0x3000..0x3000 + KERNEL_RECORD.len()].copy_from_slice(KERNEL_RECORD);
            put_u32(image, offset, value);

            assert!(
                kernel_at(&memory(data), "memory", 0x1000).is_none(),
                "field at {offset:#x}"
            );
        }
    }

    #[test]
    fn rejects_an_oversized_codeview_record_with_a_readable_prefix() {
        let mut data = vec![0; 0x4000];
        let image = &mut data[0x1000..];
        mapped_pe(image, true, 1);
        codeview(image, 0, 0x2B00, KERNEL_RECORD);
        put_u32(image, DEBUG_TABLE + 16, u32::MAX);

        assert!(kernel_at(&memory(data), "memory", 0x1000).is_none());
    }

    #[test]
    fn reads_the_debug_slot_past_the_first_0x200_header_bytes() {
        let mut data = vec![0; 0x4000];
        let image = &mut data[0x1000..];
        mapped_pe(image, true, 1);
        image.copy_within(0x80..0x188, 0x180);
        image[0x80..0x180].fill(0);
        put_u32(image, 0x3C, 0x180);
        put_u32(image, OPTIONAL_HEADER + 0x100 + 60, 0x400);
        codeview(image, 0, 0x2000, KERNEL_RECORD);

        let found = kernel_at(&memory(data), "memory", 0x1000).unwrap();
        assert_eq!(found.candidate.signature_offset, 0x3000);
    }

    #[test]
    fn reads_a_pe32_plus_optional_header_with_exactly_seven_directories() {
        let mut data = vec![0; 0x4000];
        let image = &mut data[0x1000..];
        mapped_pe(image, true, 1);
        image[0x94..0x96].copy_from_slice(&0xA8u16.to_le_bytes());
        put_u32(image, OPTIONAL_HEADER + 108, 7);
        codeview(image, 0, 0x2000, KERNEL_RECORD);

        let found = kernel_at(&memory(data), "memory", 0x1000).unwrap();
        assert_eq!(found.candidate.signature_offset, 0x3000);
    }

    #[test]
    fn rejects_an_optional_header_extending_past_size_of_headers() {
        let mut data = vec![0; 0x4000];
        let image = &mut data[0x1000..];
        mapped_pe(image, true, 1);
        image[0x94..0x96].copy_from_slice(&0x170u16.to_le_bytes());
        codeview(image, 0, 0x2000, KERNEL_RECORD);

        assert!(kernel_at(&memory(data), "memory", 0x1000).is_none());
    }

    #[test]
    fn skips_unusable_debug_entries_before_a_valid_codeview_record() {
        let mut data = vec![0; 0x4000];
        let image = &mut data[0x1000..];
        mapped_pe(image, true, 6);
        put_u32(image, OPTIONAL_HEADER + 56, 0x5000);
        codeview(image, 0, 0x2000, KERNEL_RECORD);
        put_u32(image, DEBUG_TABLE + 12, 1); // A different debug type
        codeview(image, 1, 0x2100, KERNEL_RECORD);
        put_u32(image, DEBUG_TABLE + 28 + 20, 0x4000); // Paged out
        codeview(image, 2, 0x2200, KERNEL_RECORD);
        // A record that would run past the image's declared end.
        put_u32(image, DEBUG_TABLE + 2 * 28 + 16, u32::MAX);
        put_u32(image, DEBUG_TABLE + 2 * 28 + 20, 0x4FF0);
        codeview(image, 3, 0x2300, b"NB10");
        codeview(image, 4, 0x2400, HAL_RECORD);
        codeview(image, 5, 0x2500, KERNEL_RECORD);

        let found = kernel_at(&memory(data), "memory", 0x1000).unwrap();
        assert_eq!(found.candidate.signature_offset, 0x3500);
    }

    #[test]
    fn debug_directory_uses_the_pe32_and_pe32_plus_offsets() {
        for pe32_plus in [false, true] {
            let mut data = vec![0; 0x2000];
            let image = &mut data;
            mapped_pe(image, pe32_plus, 2);
            let tail = if pe32_plus {
                0x1F00_0000u64
            } else {
                0x0100_0000u64
            };
            let image_base = if pe32_plus { 24 } else { 28 };
            put_u64_or_u32(&mut image[OPTIONAL_HEADER..], image_base, tail, pe32_plus);
            let parsed = crate::framework::symbols::windows::pe::parse(image).unwrap();
            assert_eq!(parsed.image_base, tail, "PE32+ = {pe32_plus}");
            assert_eq!(
                crate::framework::symbols::windows::pe::debug_directory(|at, length| {
                    image
                        .get(at as usize..at as usize + length)
                        .map(<[u8]>::to_vec)
                }),
                Some(pe::DebugDirectory {
                    size_of_image: 0x3000,
                    address: DEBUG_TABLE as u32,
                    size: 56,
                })
            );
        }
    }

    #[test]
    fn limits_debug_directory_entries_examined() {
        let mut data = vec![0; 0x4000];
        let image = &mut data[0x1000..];
        mapped_pe(image, true, 17);
        codeview(image, 16, 0x2000, KERNEL_RECORD);

        assert!(kernel_at(&memory(data), "memory", 0x1000).is_none());
    }

    #[test]
    fn fixed_and_slow_scans_can_find_an_image_without_readable_pe_headers() {
        use crate::framework::layers::intel::WINDOWS_INTEL;

        let mut data = vec![0; 0x7000];
        put_u32(&mut data, 0x1800, 0x2001); // Page directory entry for 0x8000_0000
        put_u32(&mut data, 0x2010, 0x4001);
        put_u32(&mut data, 0x2014, 0x5001);
        data[0x4000..0x4002].copy_from_slice(b"MZ");
        data[0x5000..0x5000 + KERNEL_RECORD.len()].copy_from_slice(KERNEL_RECORD);
        let context = memory(data);
        context.layers.add(Arc::new(IntelLayer::new(
            "virtual",
            "memory",
            0x1000,
            WINDOWS_INTEL,
        )));

        let fixed = method_fixed_mapping(&context, "virtual", "memory").unwrap();
        let slow = method_slow_scan(&context, "virtual", "memory").unwrap();
        assert_eq!(fixed.virtual_offset, 0x8000_4000);
        assert_eq!(fixed.candidate.signature_offset, 0x5000);
        assert_eq!(slow.virtual_offset, 0x8000_4000);
        assert_eq!(slow.candidate.signature_offset, 0x8000_5000);
        for found in [fixed, slow] {
            assert!(
                kernel_at_known_record(
                    &context,
                    "virtual",
                    found.virtual_offset,
                    found.candidate.signature_offset,
                )
                .is_none()
            );
        }
    }
}
