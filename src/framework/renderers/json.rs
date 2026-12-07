//! JSON rendering, both as a nested tree and as a flat list of records.
//!
//! Derived from Volatility 3, Copyright Volatility Foundation, licensed under
//! the Volatility Software License 1.0.

use std::{collections::BTreeMap, io::Write};

use serde_json::{Value as JsonValue, json};

use crate::error::Result;
use crate::framework::renderers::{
    Column, ColumnType, Renderer, Row, TreeGrid, Value, row_parents,
};

/// Convert a cell into JSON, preserving its type rather than stringifying it.
///
/// What an absent cell becomes depends on the column holding it, because
/// upstream writes each column type through a renderer of its own and those
/// renderers disagree about absence: one writes `N/A`, one writes an empty
/// string, and the rest write null.
fn to_json(value: &Value, column: ColumnType) -> JsonValue {
    match value {
        Value::Absent(absent) => match column {
            // Both of these are written by a renderer that names the absence
            // rather than passing it on.
            ColumnType::HexBytes | ColumnType::LayerData => json!("N/A"),
            // `quoted_optional` turns both kinds of absence into nothing at
            // all, which is an empty string rather than a null.
            ColumnType::MultiTypeData | ColumnType::Disassembly => json!(""),
            // A plain byte column keeps the mark the table would show.
            ColumnType::Bytes => json!(absent.to_string()),
            _ => JsonValue::Null,
        },
        Value::Bool(inner) => json!(inner),
        Value::Int(inner, _) => json!(inner),
        Value::UInt(inner, _) => json!(inner),
        Value::Float(inner) => json!(inner),
        Value::Str(inner) => json!(inner),
        // Every byte column is written as space-separated hex pairs, which is
        // what `bytes.hex(" ")` gives upstream.
        Value::Bytes(inner)
        | Value::HexDump(inner)
        | Value::LayerDump { bytes: inner, .. }
        | Value::HexPairs(inner) => {
            let pairs: Vec<String> = inner.iter().map(|byte| format!("{byte:02x}")).collect();
            json!(pairs.join(" "))
        }
        // A text column built from bytes keeps its text, wrapped in a pair of
        // literal quotes by `quoted_optional`.
        Value::WideText(_) | Value::MultiString(_) | Value::MultiTypeHex(_) => {
            json!(format!("\"{value}\""))
        }
        // The one exception is a value that began as a number, which the same
        // wrapper leaves unquoted.
        Value::MultiTypeData(_) => json!(value.to_string()),
        // Python writes a timestamp with six decimal places, or with none at
        // all when it falls on a whole second.
        Value::DateTime(inner) => {
            use chrono::{SecondsFormat, Timelike};
            let precision = if inner.nanosecond() % 1_000_000_000 == 0 {
                SecondsFormat::Secs
            } else {
                SecondsFormat::Micros
            };
            json!(inner.to_rfc3339_opts(precision, false))
        }
        // A timestamp with no zone is written the way Python's isoformat()
        // writes one, which is without an offset.
        Value::NaiveDateTime(inner) => {
            use chrono::Timelike;
            let text = if inner.nanosecond() % 1_000_000_000 == 0 {
                inner.format("%Y-%m-%dT%H:%M:%S").to_string()
            } else {
                inner.format("%Y-%m-%dT%H:%M:%S%.6f").to_string()
            };
            json!(text)
        }
        // Upstream writes the disassembly here as well, but through
        // `quoted_optional`, which wraps it in a pair of literal quotes inside
        // the JSON string.
        Value::Disassembly {
            data,
            offset,
            architecture,
        } => {
            let text = crate::framework::disassembly::text(data, *offset, architecture);
            json!(format!("\"{text}\""))
        }
    }
}

/// Emits the grid as a tree of objects, each with its children inside it.
///
/// The keys of every object are sorted, and a value that is absent is written
/// as null.
#[derive(Default)]
pub struct JsonRenderer {
    /// Whether to write one object per line rather than one indented document.
    pub lines: bool,
    pub options: crate::framework::renderers::filter::RenderOptions,
}

impl Renderer for JsonRenderer {
    fn render(&self, grid: &TreeGrid, output: &mut dyn Write) -> Result<()> {
        use crate::framework::renderers::Truncation;

        writeln!(output)?;
        match grid.truncation() {
            Truncation::None => {}
            Truncation::Abrupt | Truncation::Discarded => return Ok(()),
            Truncation::Reported => {
                write!(output, "\n\n")?;
                return Ok(());
            }
        }

        let ignored = self.options.ignored(grid)?;
        let columns = grid.columns();
        // As with the old object map, the last duplicate column wins and
        // __children is reserved for the tree.
        let fields: BTreeMap<_, _> = columns
            .iter()
            .enumerate()
            .filter(|(index, column)| !ignored.contains(index) && column.name != "__children")
            .map(|(index, column)| (column.name.as_str(), index))
            .collect();
        let fields: Vec<_> = fields.into_iter().collect();
        let (before, after) =
            fields.split_at(fields.partition_point(|(name, _)| *name < "__children"));
        let visible = grid.rows().iter().filter(|row| {
            !self.options.filters_rows() || {
                let cells: Vec<_> = row.values.iter().map(Value::to_string).collect();
                !self.options.filtered(&cells)
            }
        });
        let mut rows = row_parents(visible).enumerate().peekable();
        let mut writer = JsonWriter {
            output,
            columns,
            lines: self.lines,
        };
        let mut open = Vec::new();
        let mut needs_separator = false;
        if !self.lines {
            write!(writer.output, "[")?;
        }
        while let Some((index, (row, parent))) = rows.next() {
            if needs_separator && (!self.lines || parent.is_some()) {
                writer.separator()?;
            }
            // Each ancestor adds an object and its __children array.
            let level = 2 * open.len() + 1;
            writer.indent(level)?;
            write!(writer.output, "{{")?;
            writer.fields(row, before, level + 1, false)?;
            if !before.is_empty() {
                writer.separator()?;
            }
            writer.indent(level + 1)?;
            write!(writer.output, "\"__children\": [")?;

            let next_parent = rows.peek().and_then(|(_, (_, parent))| *parent);
            if next_parent == Some(index) {
                open.push((index, row));
                needs_separator = false;
                continue;
            }

            writer.finish_row(row, after, level)?;
            while let Some(&(index, row)) = open.last() {
                if next_parent == Some(index) {
                    break;
                }
                open.pop();
                let level = 2 * open.len() + 1;
                writer.indent(level + 1)?;
                writer.finish_row(row, after, level)?;
            }
            needs_separator = true;
        }
        if !self.lines {
            if needs_separator {
                writer.indent(0)?;
            }
            writeln!(writer.output, "]")?;
        }
        Ok(())
    }
}

struct JsonWriter<'a> {
    output: &'a mut dyn Write,
    columns: &'a [Column],
    lines: bool,
}

impl JsonWriter<'_> {
    fn indent(&mut self, level: usize) -> Result<()> {
        if !self.lines {
            write!(self.output, "\n{:width$}", "", width = 2 * level)?;
        }
        Ok(())
    }

    fn separator(&mut self) -> Result<()> {
        self.output
            .write_all(if self.lines { b", " } else { b"," })?;
        Ok(())
    }

    fn fields(
        &mut self,
        row: &Row,
        fields: &[(&str, usize)],
        level: usize,
        mut separated: bool,
    ) -> Result<()> {
        for &(name, index) in fields {
            if separated {
                self.separator()?;
            }
            self.indent(level)?;
            let value = to_json(&row.values[index], self.columns[index].column_type);
            write!(self.output, "{}: {}", scalar(&json!(name)), scalar(&value))?;
            separated = true;
        }
        Ok(())
    }

    fn finish_row(&mut self, row: &Row, after: &[(&str, usize)], level: usize) -> Result<()> {
        write!(self.output, "]")?;
        self.fields(row, after, level + 1, true)?;
        self.indent(level)?;
        write!(self.output, "}}")?;
        if self.lines && level == 1 {
            writeln!(self.output)?;
        }
        Ok(())
    }
}

/// A scalar as a JSON document spells it.
///
/// Python escapes every character outside printable ASCII, so a string carries
/// `\uXXXX` rather than the character itself. Nothing but a string can hold
/// such a character, so the whole rendering goes through the same escape.
fn scalar(value: &JsonValue) -> String {
    escape_non_ascii(&value.to_string())
}

/// Replace every character outside printable ASCII with its `\uXXXX` escape,
/// as a surrogate pair where one escape cannot hold it.
fn escape_non_ascii(text: &str) -> String {
    if text.bytes().all(|byte| (0x20..0x7f).contains(&byte)) {
        return text.to_string();
    }
    let mut escaped = String::with_capacity(text.len());
    for character in text.chars() {
        let code = character as u32;
        if code < 0x7f {
            escaped.push(character);
        } else if code <= 0xFFFF {
            escaped.push_str(&format!("\\u{code:04x}"));
        } else {
            // Outside the basic plane a character is written as the two halves
            // of a surrogate pair, which is what Python writes.
            let value = code - 0x1_0000;
            escaped.push_str(&format!("\\u{:04x}", 0xD800 + (value >> 10)));
            escaped.push_str(&format!("\\u{:04x}", 0xDC00 + (value & 0x3FF)));
        }
    }
    escaped
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::framework::renderers::Column;

    #[test]
    fn export_json_keeps_nearest_shallower_visible_parents() {
        let mut grid = TreeGrid::new(vec![Column::string("Name"), Column::string("Hide")]);
        for (depth, name) in [
            (0, "root"),
            (2, "child"),
            (5, "deep"),
            (1, "skip"),
            (2, "sibling"),
            (0, "other"),
        ] {
            grid.push(depth, vec![Value::string(name), Value::string("secret")])
                .unwrap();
        }
        let mut renderer = JsonRenderer {
            lines: true,
            ..Default::default()
        };
        renderer.options.prepare(&grid, &["-Name,skip".into()]);
        renderer.options.hidden = Some(vec!["hide".into()]);
        let mut output = Vec::new();
        renderer.render(&grid, &mut output).unwrap();
        assert_eq!(
            String::from_utf8(output).unwrap(),
            concat!(
                "\n{\"Name\": \"root\", \"__children\": [{\"Name\": \"child\", \"__children\": [{\"Name\": \"deep\", \"__children\": []}]}, ",
                "{\"Name\": \"sibling\", \"__children\": []}]}\n",
                "{\"Name\": \"other\", \"__children\": []}\n",
            )
        );
    }

    #[test]
    fn export_json_preserves_pretty_spacing_and_sorted_keys() {
        let mut grid = TreeGrid::new(vec![
            Column::string("lower"),
            Column::string("Name"),
            Column::string("__children"),
        ]);
        grid.push(
            0,
            vec![
                Value::string("é"),
                Value::string("root"),
                Value::string("ignored"),
            ],
        )
        .unwrap();
        grid.push(
            1,
            vec![
                Value::string("🦀"),
                Value::string("child"),
                Value::string("ignored"),
            ],
        )
        .unwrap();
        let mut output = Vec::new();
        JsonRenderer::default().render(&grid, &mut output).unwrap();
        assert_eq!(
            String::from_utf8(output).unwrap(),
            concat!(
                "\n[\n  {\n    \"Name\": \"root\",\n    \"__children\": [\n      {\n",
                "        \"Name\": \"child\",\n        \"__children\": [],\n        \"lower\": \"\\ud83e\\udd80\"\n",
                "      }\n    ],\n    \"lower\": \"\\u00e9\"\n  }\n]\n",
            )
        );
    }
}
