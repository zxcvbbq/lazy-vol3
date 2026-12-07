//! Typed export of a tree grid.
//!
//! Adapted from `volatility3.framework.plugins.renderers.parquet_renderer`,
//! Copyright Volatility Foundation, licensed under the Volatility Software
//! License 1.0.

use std::{borrow::Cow, io::Write, sync::Arc};

use arrow_array::{
    ArrayRef, BinaryArray, BooleanArray, Float64Array, Int64Array, RecordBatch, RecordBatchOptions,
    StringArray, TimestampMillisecondArray, UInt64Array,
};
use arrow_ipc::writer::StreamWriter;
use arrow_schema::{DataType, Field, Schema, SchemaRef, TimeUnit};
use parquet::{arrow::ArrowWriter, basic::Compression, file::properties::WriterProperties};

use super::{Column, ColumnType as Kind, Row, TreeGrid, Value, row_parents};
use crate::{Result, VolatilityError};

const ID: &str = "_vol_id";
const PARENT_ID: &str = "_vol_parent_id";
const BATCH_ROWS: usize = 4096;

/// Write an Arrow IPC stream with the grid's declared column types.
pub fn write_arrow(grid: &TreeGrid, output: &mut dyn Write) -> Result<()> {
    let (schema, nested) = schema(grid)?;
    let mut writer = StreamWriter::try_new(output, &schema).map_err(render_error)?;
    for batch in batches(grid, schema, nested) {
        writer.write(&batch?).map_err(render_error)?;
    }
    writer.finish().map_err(render_error)
}

/// Write a Snappy-compressed Parquet file using the same schema as Arrow IPC.
pub fn write_parquet<W: Write + Send>(grid: &TreeGrid, output: W) -> Result<()> {
    let (schema, nested) = schema(grid)?;
    let properties = WriterProperties::builder()
        .set_compression(Compression::SNAPPY)
        .set_max_row_group_bytes(Some(32 * 1024 * 1024))
        .build();
    let mut writer =
        ArrowWriter::try_new(output, schema.clone(), Some(properties)).map_err(render_error)?;
    for batch in batches(grid, schema, nested) {
        writer.write(&batch?).map_err(render_error)?;
    }
    writer.close().map_err(render_error)?;
    Ok(())
}

fn render_error(error: impl std::fmt::Display) -> VolatilityError {
    VolatilityError::Render(error.to_string())
}

fn schema(grid: &TreeGrid) -> Result<(SchemaRef, bool)> {
    super::require_complete(grid)?;
    let nested = grid.rows().iter().any(|row| row.depth > 0);
    let mut fields = Vec::new();
    for column in grid.columns() {
        if nested && matches!(column.name.as_str(), ID | PARENT_ID) {
            return Err(render_error(format!(
                "Reserved tree column {:?}",
                column.name
            )));
        }
        let kind = match column.column_type {
            Kind::Int => DataType::Int64,
            Kind::UInt => DataType::UInt64,
            Kind::Float => DataType::Float64,
            Kind::Bool => DataType::Boolean,
            Kind::Str | Kind::Disassembly => DataType::Utf8,
            Kind::Bytes | Kind::HexBytes | Kind::MultiTypeData | Kind::LayerData => {
                DataType::Binary
            }
            Kind::DateTime => DataType::Timestamp(TimeUnit::Millisecond, None),
        };
        fields.push(Field::new(&column.name, kind, true));
    }
    if nested {
        fields.extend([
            Field::new(ID, DataType::UInt64, true),
            Field::new(PARENT_ID, DataType::UInt64, true),
        ]);
    }
    Ok((Arc::new(Schema::new(fields)), nested))
}

fn batches(
    grid: &TreeGrid,
    schema: SchemaRef,
    nested: bool,
) -> impl Iterator<Item = Result<RecordBatch>> + '_ {
    let mut parents = row_parents(grid.rows().iter());
    grid.rows()
        .chunks(BATCH_ROWS)
        .enumerate()
        .map(move |(batch, rows)| {
            let start = batch * BATCH_ROWS;
            let mut arrays = grid
                .columns()
                .iter()
                .enumerate()
                .map(|(index, column)| column_array(rows, start, index, column))
                .collect::<Result<Vec<_>>>()?;
            if nested {
                let ids = (start..start + rows.len()).map(|id| id as u64);
                let parent_ids = parents
                    .by_ref()
                    .take(rows.len())
                    .map(|(_, id)| id.map(|id| id as u64));
                arrays.push(Arc::new(UInt64Array::from_iter_values(ids)));
                arrays.push(Arc::new(UInt64Array::from_iter(parent_ids)));
            }
            let options = RecordBatchOptions::new().with_row_count(Some(rows.len()));
            RecordBatch::try_new_with_options(schema.clone(), arrays, &options)
                .map_err(render_error)
        })
}

fn column_array(rows: &[Row], start: usize, index: usize, column: &Column) -> Result<ArrayRef> {
    let cells = Cells {
        rows,
        start,
        index,
        column,
    };
    let array: ArrayRef =
        match column.column_type {
            Kind::Int => Arc::new(Int64Array::from(cells.collect(|value| match value {
                Value::Int(number, _) => Some(*number),
                Value::UInt(number, _) => i64::try_from(*number).ok(),
                _ => None,
            })?)),
            Kind::UInt => Arc::new(UInt64Array::from(cells.collect(|value| match value {
                Value::UInt(number, _) => Some(*number),
                Value::Int(number, _) => u64::try_from(*number).ok(),
                _ => None,
            })?)),
            Kind::Float => Arc::new(Float64Array::from(cells.collect(|value| match value {
                Value::Float(number) => Some(*number),
                _ => None,
            })?)),
            Kind::Bool => Arc::new(BooleanArray::from(cells.collect(|value| match value {
                Value::Bool(flag) => Some(*flag),
                _ => None,
            })?)),
            Kind::DateTime => Arc::new(TimestampMillisecondArray::from(cells.collect(
                |value| match value {
                    Value::DateTime(when) => Some(when.timestamp_millis()),
                    Value::NaiveDateTime(when) => Some(when.and_utc().timestamp_millis()),
                    _ => None,
                },
            )?)),
            Kind::Str | Kind::Disassembly => {
                let values = cells.collect(|value| match (column.column_type, value) {
                    (Kind::Str, Value::Str(text)) => Some(Cow::Borrowed(text.as_str())),
                    (
                        Kind::Str,
                        Value::WideText(_) | Value::MultiString(_) | Value::MultiTypeHex(_),
                    )
                    | (Kind::Disassembly, Value::Disassembly { .. }) => {
                        Some(Cow::Owned(value.to_string()))
                    }
                    _ => None,
                })?;
                check_offsets(column, values.iter().flatten().map(|value| value.len()))?;
                Arc::new(StringArray::from_iter(values))
            }
            Kind::Bytes | Kind::HexBytes | Kind::MultiTypeData | Kind::LayerData => {
                let values = cells.collect(|value| match value {
                    Value::Bytes(bytes)
                    | Value::HexDump(bytes)
                    | Value::HexPairs(bytes)
                    | Value::LayerDump { bytes, .. }
                    | Value::MultiTypeData(bytes)
                    | Value::MultiTypeHex(bytes)
                    | Value::MultiString(bytes)
                    | Value::WideText(bytes) => Some(bytes.as_slice()),
                    _ => None,
                })?;
                check_offsets(column, values.iter().flatten().map(|value| value.len()))?;
                Arc::new(BinaryArray::from_iter(values))
            }
        };
    Ok(array)
}

struct Cells<'a> {
    rows: &'a [Row],
    start: usize,
    index: usize,
    column: &'a Column,
}

impl<'a> Cells<'a> {
    fn collect<T>(&self, convert: impl Fn(&'a Value) -> Option<T>) -> Result<Vec<Option<T>>> {
        self.rows
            .iter()
            .enumerate()
            .map(|(row, item)| {
                let value = &item.values[self.index];
                if value.is_absent() {
                    return Ok(None);
                }
                convert(value).map(Some).ok_or_else(|| {
                    render_error(format!(
                        "Value in row {} of column {:?} does not fit {:?}",
                        self.start + row + 1,
                        self.column.name,
                        self.column.column_type,
                    ))
                })
            })
            .collect()
    }
}

fn check_offsets(column: &Column, mut lengths: impl Iterator<Item = usize>) -> Result<()> {
    // Arrow Binary and Utf8 arrays use signed 32-bit byte offsets.
    lengths
        .try_fold(0i32, |total, len| {
            total.checked_add(i32::try_from(len).ok()?)
        })
        .map(|_| ())
        .ok_or_else(|| {
            render_error(format!(
                "Column {:?} exceeds Arrow's batch size limit",
                column.name
            ))
        })
}

#[cfg(test)]
mod tests {
    use std::{io::Cursor, sync::Arc};

    use arrow_array::{
        ArrayRef, BinaryArray, BooleanArray, Float64Array, Int64Array, RecordBatch, StringArray,
        TimestampMillisecondArray, UInt64Array,
    };
    use arrow_ipc::reader::StreamReader;
    use arrow_schema::{Field, Schema};
    use parquet::{arrow::arrow_reader::ParquetRecordBatchReaderBuilder, basic::Compression};

    use super::*;
    use crate::framework::renderers::{Column, ColumnType, Value};

    #[test]
    fn export_columnar_round_trips_flat_and_tree_rows() {
        for nested in [false, true] {
            let mut grid = TreeGrid::new(vec![
                Column::string("Name"),
                Column::int("Count"),
                Column::uint("Address"),
                Column::bool("Flag"),
                Column::hex_bytes("Blob"),
                Column::datetime("When"),
                Column::new("Ratio", ColumnType::Float),
            ]);
            let when = chrono::DateTime::from_timestamp(1, 234_567_890).unwrap();
            for (index, depth) in [0, 2, 5, 2, 0].into_iter().enumerate() {
                let mut values = vec![Value::string(["a", "b", "c", "d", "e"][index])];
                values.extend(if index == 0 {
                    vec![
                        Value::int(-1),
                        Value::hex(u64::MAX),
                        Value::Bool(true),
                        Value::HexDump(vec![0, 0xff, 0]),
                        Value::DateTime(when),
                        Value::Float(1.5),
                    ]
                } else {
                    vec![Value::unreadable(); 6]
                });
                grid.push(if nested { depth } else { 0 }, values).unwrap();
            }

            let mut columns: Vec<(&str, ArrayRef)> = vec![
                (
                    "Name",
                    Arc::new(StringArray::from(vec!["a", "b", "c", "d", "e"])),
                ),
                (
                    "Count",
                    Arc::new(Int64Array::from(vec![Some(-1), None, None, None, None])),
                ),
                (
                    "Address",
                    Arc::new(UInt64Array::from(vec![
                        Some(u64::MAX),
                        None,
                        None,
                        None,
                        None,
                    ])),
                ),
                (
                    "Flag",
                    Arc::new(BooleanArray::from(vec![Some(true), None, None, None, None])),
                ),
                (
                    "Blob",
                    Arc::new(BinaryArray::from(vec![
                        Some(&[0, 0xff, 0][..]),
                        None,
                        None,
                        None,
                        None,
                    ])),
                ),
                (
                    "When",
                    Arc::new(TimestampMillisecondArray::from(vec![
                        Some(1234),
                        None,
                        None,
                        None,
                        None,
                    ])),
                ),
                (
                    "Ratio",
                    Arc::new(Float64Array::from(vec![Some(1.5), None, None, None, None])),
                ),
            ];
            if nested {
                columns.extend([
                    (
                        "_vol_id",
                        Arc::new(UInt64Array::from(vec![0, 1, 2, 3, 4])) as ArrayRef,
                    ),
                    (
                        "_vol_parent_id",
                        Arc::new(UInt64Array::from(vec![
                            None,
                            Some(0),
                            Some(1),
                            Some(0),
                            None,
                        ])) as ArrayRef,
                    ),
                ]);
            }
            let schema = Schema::new(
                columns
                    .iter()
                    .map(|(name, array)| Field::new(*name, array.data_type().clone(), true))
                    .collect::<Vec<_>>(),
            );
            let expected = RecordBatch::try_new(
                Arc::new(schema),
                columns.into_iter().map(|(_, array)| array).collect(),
            )
            .unwrap();

            let mut ipc = Vec::new();
            write_arrow(&grid, &mut ipc).unwrap();
            let mut reader = StreamReader::try_new(Cursor::new(ipc), None).unwrap();
            assert_eq!(reader.next().unwrap().unwrap(), expected);
            assert!(reader.next().is_none());

            let mut file = tempfile::tempfile().unwrap();
            write_parquet(&grid, &mut file).unwrap();
            let reader = ParquetRecordBatchReaderBuilder::try_new(file).unwrap();
            assert_eq!(
                reader.metadata().row_group(0).column(0).compression(),
                Compression::SNAPPY
            );
            let mut reader = reader.build().unwrap();
            assert_eq!(reader.next().unwrap().unwrap(), expected);
            assert!(reader.next().is_none());
        }
    }

    #[test]
    fn export_columnar_rejects_unsupported_and_overflowing_values() {
        for (kind, value) in [
            (ColumnType::Int, Value::uint(u64::MAX)),
            (ColumnType::UInt, Value::int(-1)),
            (ColumnType::UInt, Value::string("not a number")),
        ] {
            let mut grid = TreeGrid::new(vec![Column::new("Number", kind)]);
            grid.push(0, vec![value]).unwrap();
            let error = write_arrow(&grid, &mut Vec::new()).unwrap_err();
            assert!(error.to_string().contains("Number"));
        }
    }
}
