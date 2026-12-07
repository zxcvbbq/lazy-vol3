//! Save completed plugin results to a new local file.

use std::{
    fs,
    io::{self, BufWriter, Write},
    path::Path,
};

use super::{Renderer, TreeGrid, csv::CsvRenderer, json::JsonRenderer, mermaid::MermaidRenderer};
use crate::{Result, VolatilityError};

#[derive(Clone, Copy)]
pub(crate) enum ExportFormat {
    Csv,
    Json,
    Jsonl,
    Mermaid,
    #[cfg(feature = "columnar-export")]
    Arrow,
    #[cfg(feature = "columnar-export")]
    Parquet,
}

impl ExportFormat {
    pub const AVAILABLE: &[Self] = &[
        Self::Csv,
        Self::Json,
        Self::Jsonl,
        Self::Mermaid,
        #[cfg(feature = "columnar-export")]
        Self::Arrow,
        #[cfg(feature = "columnar-export")]
        Self::Parquet,
    ];

    pub fn label_and_extension(self) -> (&'static str, &'static str) {
        match self {
            Self::Csv => ("CSV", "csv"),
            Self::Json => ("JSON", "json"),
            Self::Jsonl => ("JSONL", "jsonl"),
            Self::Mermaid => ("Mermaid", "mmd"),
            #[cfg(feature = "columnar-export")]
            Self::Arrow => ("Arrow IPC", "arrow"),
            #[cfg(feature = "columnar-export")]
            Self::Parquet => ("Parquet", "parquet"),
        }
    }

    pub fn save(self, grid: &TreeGrid, path: &Path) -> Result<()> {
        super::require_complete(grid)?;
        let path_error =
            |error: io::Error| VolatilityError::Io(format!("{error} ({})", path.display()));
        let text = path.to_string_lossy();
        let invalid_path = || VolatilityError::Io("Enter a local file path".into());
        // Path components may skip a terminal `.` or separator.
        let last = text.rsplit(std::path::is_separator).next();
        if matches!(last, Some("" | "." | "..")) || text.contains("://") {
            return Err(invalid_path());
        }
        let name = path.file_name().ok_or_else(invalid_path)?;
        #[cfg(windows)]
        if !local_windows_path(path) || name.to_string_lossy().contains(':') {
            return Err(VolatilityError::Io("Enter a local file path".into()));
        }
        let directory = path
            .parent()
            .filter(|dir| !dir.as_os_str().is_empty())
            .unwrap_or(Path::new("."))
            .canonicalize()
            .map_err(path_error)?;
        #[cfg(windows)]
        if !local_windows_path(&directory) {
            return Err(VolatilityError::Io("Enter a local file path".into()));
        }
        let destination = directory.join(name);
        match fs::symlink_metadata(&destination) {
            Ok(_) => return Err(path_error(io::Error::from(io::ErrorKind::AlreadyExists))),
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(path_error(error)),
        }

        // A sibling temp file uses mode 0600 on Unix and inherits the directory's ACL on Windows.
        let mut file = tempfile::NamedTempFile::new_in(directory).map_err(path_error)?;
        {
            let mut output = BufWriter::new(file.as_file_mut());
            match self {
                Self::Csv => CsvRenderer::new().render(grid, &mut output),
                Self::Json | Self::Jsonl => JsonRenderer {
                    lines: matches!(self, Self::Jsonl),
                    ..Default::default()
                }
                .render(grid, &mut output),
                Self::Mermaid => MermaidRenderer.render(grid, &mut output),
                #[cfg(feature = "columnar-export")]
                Self::Arrow => super::columnar::write_arrow(grid, &mut output),
                #[cfg(feature = "columnar-export")]
                Self::Parquet => super::columnar::write_parquet(grid, &mut output),
            }?;
            output.flush().map_err(path_error)?;
        }
        file.as_file().sync_all().map_err(path_error)?;
        // The destination may have appeared since the initial check.
        file.persist_noclobber(destination)
            .map_err(|error| path_error(error.error))?;
        Ok(())
    }
}

#[cfg(windows)]
fn local_windows_path(path: &Path) -> bool {
    use std::path::{Component, Prefix};
    match path.components().next() {
        Some(Component::Prefix(prefix)) => {
            matches!(prefix.kind(), Prefix::Disk(_) | Prefix::VerbatimDisk(_))
        }
        _ => true,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::framework::renderers::{Column, Value};

    #[test]
    fn export_file_rejects_directory_forms_without_side_effects() {
        let dir = tempfile::tempdir().unwrap();
        let grid = TreeGrid::new(vec![Column::string("Name")]);
        let mut suffixes = vec!["new-report/.", "new-report/..", "new-report/", ".", ".."];
        if cfg!(windows) {
            suffixes.extend([r"new-report\.", r"new-report\..", "new-report\\"]);
        }
        for suffix in suffixes {
            let path = dir.path().join(suffix);
            let error = ExportFormat::Json.save(&grid, &path).unwrap_err();
            assert!(
                error.to_string().contains("Enter a local file path"),
                "{suffix}: {error}"
            );
            assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 0);
        }
    }

    #[test]
    fn export_file_rejects_incomplete_grids() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("results.json");
        let mut grid = TreeGrid::new(vec![Column::string("Name")]);
        grid.push(0, vec![Value::string("partial")]).unwrap();
        grid.mark_truncated();
        let error = ExportFormat::Json.save(&grid, &path).unwrap_err();
        assert!(error.to_string().contains("incomplete"));
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 0);
    }

    #[cfg(feature = "columnar-export")]
    #[test]
    fn export_file_removes_partial_output_after_serialization_error() {
        let dir = tempfile::tempdir().unwrap();
        let existing = dir.path().join("keep.txt");
        fs::write(&existing, b"keep").unwrap();
        let mut grid = TreeGrid::new(vec![Column::uint("Address")]);
        grid.push(0, vec![Value::int(-1)]).unwrap();

        for format in [ExportFormat::Arrow, ExportFormat::Parquet] {
            let path = dir.path().join("bad-output");
            assert!(format.save(&grid, &path).is_err());
            assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 1);
            assert_eq!(fs::read(&existing).unwrap(), b"keep");
        }
    }
}
