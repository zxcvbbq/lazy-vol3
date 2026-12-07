//! Bash keeps its history as `hist_entry` structures, each pairing a command
//! line with the time it ran. The timestamps are stored as a `#` followed by a
//! Unix time, which gives a cheap pattern to scan the heap for. A hit is then
//! validated by reading the structure that would contain it.
//!
//! Derived from Volatility 3, Copyright Volatility Foundation, licensed under
//! the Volatility Software License 1.0.

use std::sync::Arc;

use crate::error::{Result, VolatilityError};
use crate::framework::context::{Configuration, Context};
use crate::framework::layers::scanners::{
    BytesScanner, MultiStringScanner, scan_layer, scan_layer_until,
};
use crate::framework::objects::template::Template;
use crate::framework::objects::utility::pointer_to_string;
use crate::framework::plugins::linux::kernel_module;
use crate::framework::plugins::{pid_filter, pid_matches, OperatingSystem, Plugin, Requirement};
use crate::framework::renderers::conversion::unixtime_value;
use crate::framework::renderers::{Column, TreeGrid, Value};
use crate::framework::symbols::intermed::{SymbolFinder, create_table};
use crate::framework::symbols::join_name;
use crate::framework::symbols::linux::{Task, list_tasks_filtered};

/// Recovers bash command history from memory.
pub struct Bash;

/// Bash writes each history timestamp as `#` followed by the Unix time.
///
/// At this point in time, the epoch integer size will never be less than 10
/// characters, and the stamp is always preceded by a pound/hash character.
const TIMESTAMP_PREFIX: &[u8] = b"#";

/// A command longer than this is not a real history entry.
const MAX_COMMAND: usize = 1024;

impl Plugin for Bash {
    fn name(&self) -> &'static str {
        "linux.bash.Bash"
    }

    fn description(&self) -> &'static str {
        "Recovers bash command history from memory."
    }

    fn requirements(&self) -> Vec<Requirement> {
        vec![Requirement::kernel(), Requirement::pid_filter("Process IDs to include (all other processes are excluded)")]
    }

    fn operating_system(&self) -> OperatingSystem {
        OperatingSystem::Linux
    }

    fn columns(&self) -> Vec<Column> {
        vec![
            Column::int("PID"),
            Column::string("Process"),
            Column::datetime("CommandTime"),
            Column::string("Command"),
        ]
    }

    fn timeline(
        &self,
        context: Arc<Context>,
        config: &Configuration,
    ) -> Option<crate::framework::plugins::Timeline> {
        use crate::framework::plugins::{TimeKind, Timeline};

        let mut timeline = Timeline::new();
        for row in self.run(context, config).ok()?.rows() {
            let [pid, process, when, command] = &row.values[..] else {
                continue;
            };
            timeline.push(
                format!("{pid} ({process}): \"{command}\""),
                TimeKind::Created,
                when.clone(),
            );
        }
        Some(timeline)
    }

    fn run(&self, context: Arc<Context>, config: &Configuration) -> Result<TreeGrid> {
        let kernel = kernel_module(&context, config)?;
        let filter = pid_filter(config);

        let finder = SymbolFinder::with_defaults();
        let kernel_pointer_size = context
            .symbol_space
            .table(&kernel.symbol_table_name)
            .map(|table| table.pointer_size())
            .unwrap_or(8);
        let mut layouts = std::collections::HashMap::new();

        let mut grid = TreeGrid::new(self.columns());
        // Upstream filters on the kernel's own `pid`, which is the thread
        // identifier, and does it while walking the list, so a process that
        // matches brings its threads with it.
        let selected = |task: &Task| match task.tid() {
            Ok(tid) => pid_matches(&filter, tid),
            Err(_) => false,
        };

        for task in list_tasks_filtered(&context, &kernel, false, &selected)? {
            let Ok(pid) = task.pid() else { continue };

            // Only a shell keeps bash history.
            let comm = task.comm().unwrap_or_default();
            if comm != "bash" && comm != "sh" && comm != "dash" {
                continue;
            }

            let Some(layer_name) = task.process_layer()? else {
                continue;
            };
            let pointer_size = task.user_pointer_size(kernel_pointer_size);
            let layout = match layouts.entry(pointer_size) {
                std::collections::hash_map::Entry::Occupied(entry) => entry.into_mut(),
                std::collections::hash_map::Entry::Vacant(entry) => {
                    entry.insert(HistoryLayout::load(&context, &finder, pointer_size)?)
                }
            };
            for entry in recover_history(&context, &task, &layer_name, layout)? {
                grid.push(
                    0,
                    vec![
                        Value::int(pid as i64),
                        Value::string(comm.clone()),
                        unixtime_value(entry.time),
                        Value::string(entry.command),
                    ],
                )?;
            }
        }
        Ok(grid)
    }
}

struct HistoryEntry {
    time: i64,
    command: String,
}

struct HistoryLayout {
    pointer_size: usize,
    template: Arc<Template>,
    timestamp_offset: u64,
}

impl HistoryLayout {
    fn load(context: &Arc<Context>, finder: &SymbolFinder, pointer_size: usize) -> Result<Self> {
        let bash_file = if pointer_size == 4 {
            "bash32"
        } else {
            "bash64"
        };
        let location = finder.find("linux", bash_file).ok_or_else(|| {
            VolatilityError::Other(format!(
                "Could not find the bundled '{bash_file}' symbol file; \
                 bash history cannot be decoded without it"
            ))
        })?;
        let name = context.symbol_space.free_table_name("bash");
        context.add_symbol_table(create_table(&name, location.load()?));
        let template = context
            .symbol_space
            .get_type(&join_name(&name, "hist_entry"))?;
        let (timestamp_offset, _) = context
            .symbol_space
            .find_member(&template, "timestamp")?
            .ok_or_else(|| {
                VolatilityError::Other(format!("{bash_file} hist_entry has no timestamp field"))
            })?;
        Ok(Self {
            pointer_size,
            template,
            timestamp_offset,
        })
    }
}

/// Recover a task's bash history from its heap.
///
/// Done in two passes, as the reference implementation does: first find every
/// `#` on the heap, since a history timestamp is stored as `#<epoch>`. Then
/// search the heap again for pointers to those addresses. Each such pointer is
/// a `hist_entry`'s `timestamp` member, which locates the structure itself.
fn recover_history(
    context: &Arc<Context>,
    task: &Task,
    layer_name: &str,
    layout: &HistoryLayout,
) -> Result<Vec<HistoryEntry>> {
    let layer = context.layers.get(layer_name)?;

    let sections = task.heap_sections()?;
    if sections.is_empty() {
        return Ok(Vec::new());
    }

    // First pass: every '#' on the heap is a candidate timestamp string.
    let mut candidates = Vec::new();
    let mut out_of_range = None;
    scan_layer_until(
        layer.as_ref(),
        &context.layers,
        &BytesScanner::new(TIMESTAMP_PREFIX.to_vec()),
        Some(&sections),
        |offset| {
            let needle = if layout.pointer_size == 4 {
                let Ok(address) = u32::try_from(offset) else {
                    out_of_range = Some(offset);
                    return false;
                };
                address.to_le_bytes().to_vec()
            } else {
                offset.to_le_bytes().to_vec()
            };
            candidates.push(needle);
            true
        },
    )?;
    if let Some(offset) = out_of_range {
        return Err(VolatilityError::Other(format!(
            "Bash timestamp address {offset:#x} does not fit in a 32-bit pointer"
        )));
    }

    if candidates.is_empty() {
        return Ok(Vec::new());
    }

    // Second pass: find pointers to those candidates.
    let mut results = Vec::new();
    let scanner = MultiStringScanner::new(candidates)?;
    let mut hits: Vec<u64> = Vec::new();
    scan_layer(
        layer.as_ref(),
        &context.layers,
        &scanner,
        Some(&sections),
        |offset| hits.push(offset),
    )?;

    for hit in hits {
        let entry = context.object_from_template(
            layout.template.clone(),
            layer_name,
            hit.wrapping_sub(layout.timestamp_offset),
        );
        if let Some(parsed) = validate_entry(&entry) {
            results.push(parsed);
        }
    }

    results.sort_by_key(|entry| entry.time);
    Ok(results)
}

/// Confirm a candidate really is a history entry.
///
/// A genuine entry points at a command string and at a timestamp written as a
/// `#` followed by the epoch seconds, at least ten digits for any plausible
/// date, and nothing but digits.
fn validate_entry(entry: &crate::framework::objects::Object) -> Option<HistoryEntry> {
    let command = pointer_to_string(&entry.member("line").ok()?, MAX_COMMAND).ok()?;
    if command.is_empty() {
        return None;
    }

    let stamp = pointer_to_string(&entry.member("timestamp").ok()?, MAX_COMMAND).ok()?;
    if stamp.len() < 10 || !stamp.starts_with('#') {
        return None;
    }
    let time: i64 = stamp[1..].parse().ok()?;

    Some(HistoryEntry { time, command })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::framework::context::Module;
    use crate::framework::layers::intel::{INTEL_32E, IntelLayer};
    use crate::framework::layers::physical::BufferLayer;
    use crate::framework::symbols::isf::IsfFile;
    use serde_json::json;

    fn image(task_sizes: &[(u64, usize)], task_size_offset: Option<u64>) -> Arc<Context> {
        let base = |name| json!({"kind": "base", "name": name});
        let pointer =
            |name| json!({"kind": "pointer", "subtype": {"kind": "struct", "name": name}});
        let field = |offset, kind| json!({"offset": offset, "type": kind});
        let mut isf = json!({
            "metadata": {"format": "6.2.0"},
            "base_types": {
                "pointer": {"size": 8, "signed": false, "kind": "int", "endian": "little"},
                "unsigned long": {"size": 8, "signed": false, "kind": "int", "endian": "little"},
                "int": {"size": 4, "signed": true, "kind": "int", "endian": "little"},
                "char": {"size": 1, "signed": true, "kind": "char", "endian": "little"}
            },
            "user_types": {
                "list_head": {"kind": "struct", "size": 16, "fields": {
                    "next": field(0, pointer("list_head")), "prev": field(8, pointer("list_head"))
                }},
                "task_struct": {"kind": "struct", "size": 64, "fields": {
                    "tasks": field(0, json!({"kind": "struct", "name": "list_head"})),
                    "pid": field(16, base("int")), "tgid": field(20, base("int")),
                    "comm": field(24, json!({"kind": "array", "count": 16, "subtype": base("char")})),
                    "mm": field(40, pointer("mm_struct")), "active_mm": field(48, pointer("mm_struct"))
                }},
                "mm_struct": {"kind": "struct", "size": 40, "fields": {
                    "pgd": field(0, base("unsigned long")), "mmap": field(8, pointer("vm_area_struct")),
                    "start_brk": field(16, base("unsigned long")), "brk": field(24, base("unsigned long")),
                    "task_size": field(32, base("unsigned long"))
                }},
                "vm_area_struct": {"kind": "struct", "size": 32, "fields": {
                    "vm_start": field(0, base("unsigned long")), "vm_end": field(8, base("unsigned long")),
                    "vm_flags": field(16, base("unsigned long")), "vm_next": field(24, pointer("vm_area_struct"))
                }}
            },
            "enums": {}, "symbols": {"init_task": {"address": 0x5000}}
        });
        let mm_fields = isf["user_types"]["mm_struct"]["fields"]
            .as_object_mut()
            .unwrap();
        if let Some(offset) = task_size_offset {
            mm_fields.get_mut("task_size").unwrap()["offset"] = json!(offset);
        } else {
            mm_fields.remove("task_size");
        }

        let task_address = |index| 0x5000 + index * 64;
        let mut memory = vec![0u8; 0x8000 + task_sizes.len() * 0x1000];
        let store = |memory: &mut [u8], offset, value: usize, width| {
            memory[offset..offset + width].copy_from_slice(&(value as u64).to_le_bytes()[..width]);
        };
        // One identity-mapped large page holds the kernel and the test heaps.
        for (table, entry) in [(0x1000, 0x2001), (0x2000, 0x3001), (0x3000, 0x83)] {
            store(&mut memory, table, entry, 8);
        }
        let count = task_sizes.len() + 1;
        for index in 0..count {
            let task = task_address(index);
            store(&mut memory, task, task_address((index + 1) % count), 8);
            store(
                &mut memory,
                task + 8,
                task_address((index + count - 1) % count),
                8,
            );
        }
        for (index, &(task_size, width)) in task_sizes.iter().enumerate() {
            let task = task_address(index + 1);
            let mm = 0x6000 + index * 64;
            let vma = 0x7000 + index * 32;
            let heap = 0x8000 + index * 0x1000;
            for (offset, value, width) in [
                (task + 16, index + 1, 4),
                (task + 20, index + 1, 4),
                (task + 40, mm, 8),
                (task + 48, mm, 8),
                (mm, 0x1000, 8),
                (mm + 8, vma, 8),
                (mm + 16, heap, 8),
                (mm + 24, heap + 256, 8),
                (vma, heap, 8),
                (vma + 8, heap + 0x1000, 8),
                (vma + 16, 3, 8),
            ] {
                store(&mut memory, offset, value, width);
            }
            memory[mm + 32..mm + 40].copy_from_slice(&task_size.to_le_bytes());
            memory[task + 24..task + 28].copy_from_slice(b"bash");
            let command = if width == 4 {
                b"echo compat"
            } else {
                b"echo native"
            };
            store(&mut memory, heap, heap + 0x100, width);
            store(&mut memory, heap + width, heap + 0x200, width);
            // Nonzero data immediately follows the timestamp pointer.
            memory[heap + 2 * width..heap + 3 * width].fill(0xAB);
            memory[heap + 0x100..heap + 0x100 + command.len()].copy_from_slice(command);
            memory[heap + 0x200..heap + 0x20B].copy_from_slice(b"#1700000000");
        }
        let context = Arc::new(Context::new());
        context
            .layers
            .add(Arc::new(BufferLayer::new("physical", memory)));
        // An identity-mapped page directory keeps the user and kernel halves
        // of the fixture in one buffer.
        context.layers.add(Arc::new(IntelLayer::new(
            "kernel", "physical", 0x1000, INTEL_32E,
        )));
        context.add_symbol_table(create_table(
            "vmlinux",
            IsfFile::from_slice(&serde_json::to_vec(&isf).unwrap()).unwrap(),
        ));
        context.add_module(
            Module::new("kernel", "vmlinux", "kernel", 0).with_absolute_addresses(true),
        );
        context
    }

    fn commands(context: Arc<Context>) -> Vec<String> {
        Bash.run(context, &Configuration::new())
            .unwrap()
            .rows()
            .iter()
            .map(|row| row.values[3].to_string())
            .collect()
    }

    #[test]
    fn recovers_native_and_compat_history_in_one_run() {
        let context = image(
            &[(0x1_0000_0001, 8), (0x3F00_0000, 4), (0x1_0000_0000, 4)],
            Some(32),
        );
        assert_eq!(
            commands(context),
            ["echo native", "echo compat", "echo compat"]
        );
    }

    #[test]
    fn missing_unreadable_or_undersized_task_size_uses_kernel_layout() {
        assert_eq!(commands(image(&[(0, 8)], None)), ["echo native"]);
        assert_eq!(commands(image(&[(0, 8)], Some(0x20_0000))), ["echo native"]);
        assert_eq!(
            commands(image(&[(0x3EFF_FFFF, 8)], Some(32))),
            ["echo native"]
        );
    }
}
