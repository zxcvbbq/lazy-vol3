//! Writing tar archives, as the reference implementation's `tarfile` writes
//! them.
//!
//! One plugin recovers a filesystem out of the page cache and packs it into a
//! compressed tarball. The entries are written in the extended format Python
//! defaults to: a `pax` record carrying the fractional timestamp, followed by
//! the ordinary header everything else can read.
//!
//! Derived from Volatility 3, Copyright Volatility Foundation, licensed under
//! the Volatility Software License 1.0.

use std::io::{self, Write};

use crate::error::{Result, VolatilityError};

/// Every field in a tar header is fixed width, and the blocks are padded out to
/// this size.
const BLOCK: usize = 512;

/// The longest name an ordinary header can hold.
const NAME_LIMIT: usize = 100;

/// An archive is padded to whole records of twenty blocks.
const RECORD: usize = BLOCK * 20;

/// Writes each tar member straight to its destination.
pub struct Archive<'a> {
    output: &'a mut dyn Write,
    written: u64,
}

/// Open the destination and stream a tar archive through the chosen compressor.
pub fn write_compressed<W: Write, T>(
    format: &str,
    open: impl FnOnce() -> io::Result<W>,
    add_members: impl FnOnce(&mut Archive<'_>) -> Result<T>,
) -> Result<T> {
    write_compressed_with_output(format, open, add_members).map(|(result, _)| result)
}

/// Return the flushed destination so the caller can publish it after completion.
pub(crate) fn write_compressed_with_output<W: Write, T>(
    format: &str,
    open: impl FnOnce() -> io::Result<W>,
    add_members: impl FnOnce(&mut Archive<'_>) -> Result<T>,
) -> Result<(T, W)> {
    let write = |output: &mut dyn Write| {
        let mut archive = Archive::new(output);
        let result = add_members(&mut archive)?;
        archive.finish()?;
        Ok::<T, VolatilityError>(result)
    };
    let (result, mut output) = match format {
        "gz" => {
            let mut encoder = flate2::write::GzEncoder::new(open()?, flate2::Compression::new(9));
            let result = write(&mut encoder)?;
            (result, encoder.finish()?)
        }
        "bz2" => {
            let mut encoder = bzip2::write::BzEncoder::new(open()?, bzip2::Compression::new(9));
            let result = write(&mut encoder)?;
            (result, encoder.finish()?)
        }
        "xz" => {
            let mut encoder = xz2::write::XzEncoder::new(open()?, 6);
            let result = write(&mut encoder)?;
            (result, encoder.finish()?)
        }
        _ => {
            return Err(VolatilityError::Other(format!(
                "Unknown compression format {format}"
            )));
        }
    };
    output.flush()?;
    Ok((result, output))
}

/// What an entry is.
enum Kind<'a> {
    File(&'a [u8]),
    Directory,
    Symlink(&'a str),
}

impl<'a> Archive<'a> {
    fn new(output: &'a mut dyn Write) -> Self {
        Archive { output, written: 0 }
    }

    /// Add a directory.
    pub fn directory(&mut self, path: &str, mode: u32, mtime: f64) -> io::Result<()> {
        self.add(path, mode, mtime, Kind::Directory)
    }

    /// Add a file with its contents.
    pub fn file(&mut self, path: &str, mode: u32, mtime: f64, contents: &[u8]) -> io::Result<()> {
        self.add(path, mode, mtime, Kind::File(contents))
    }

    /// Add a symbolic link pointing at `target`.
    pub fn symlink(&mut self, path: &str, target: &str, mode: u32, mtime: f64) -> io::Result<()> {
        self.add(path, mode, mtime, Kind::Symlink(target))
    }

    /// Close the archive: two empty blocks, then padding to a whole record.
    fn finish(self) -> io::Result<()> {
        let remainder = ((self.written + (BLOCK * 2) as u64) % RECORD as u64) as usize;
        let padding = (RECORD - remainder) % RECORD;
        self.output
            .write_all(&[0; RECORD + BLOCK * 2][..BLOCK * 2 + padding])
    }

    fn add(&mut self, path: &str, mode: u32, mtime: f64, kind: Kind) -> io::Result<()> {
        // A directory's name carries a trailing separator.
        let owned;
        let path = if matches!(kind, Kind::Directory) && !path.ends_with('/') {
            owned = format!("{path}/");
            &owned
        } else {
            path
        };
        // The timestamp has a fractional part and the name may be too long for
        // the ordinary header, so both are carried in an extended record.
        let mut records = String::new();
        records.push_str(&pax_record("mtime", &format_timestamp(mtime)));
        if path.len() > NAME_LIMIT {
            records.push_str(&pax_record("path", path));
        }
        if let Kind::Symlink(target) = kind
            && target.len() > NAME_LIMIT
        {
            records.push_str(&pax_record("linkpath", target));
        }
        if !records.is_empty() {
            self.write_entry(
                "././@PaxHeader",
                0o644,
                mtime.trunc() as u64,
                b'x',
                "",
                records.as_bytes(),
            )?;
        }

        let (flag, target, contents): (u8, &str, &[u8]) = match kind {
            Kind::File(contents) => (b'0', "", contents),
            Kind::Directory => (b'5', "", &[]),
            Kind::Symlink(target) => (b'2', target, &[]),
        };
        self.write_entry(path, mode, mtime.trunc() as u64, flag, target, contents)
    }

    fn write_entry(
        &mut self,
        path: &str,
        mode: u32,
        mtime: u64,
        flag: u8,
        target: &str,
        contents: &[u8],
    ) -> io::Result<()> {
        let mut header = [0u8; BLOCK];
        // A name too long for the field is truncated here and given in full by
        // the extended record that precedes it.
        let name = path.as_bytes();
        let length = name.len().min(NAME_LIMIT);
        header[..length].copy_from_slice(&name[..length]);

        write_octal(&mut header[100..108], mode as u64, 7);
        write_octal(&mut header[108..116], 0, 7);
        write_octal(&mut header[116..124], 0, 7);
        write_octal(&mut header[124..136], contents.len() as u64, 11);
        write_octal(&mut header[136..148], mtime, 11);
        header[156] = flag;
        let link = target.as_bytes();
        let link_length = link.len().min(NAME_LIMIT);
        header[157..157 + link_length].copy_from_slice(&link[..link_length]);
        header[257..263].copy_from_slice(b"ustar\0");
        header[263..265].copy_from_slice(b"00");

        // The checksum is computed with its own field read as spaces.
        header[148..156].copy_from_slice(b"        ");
        let checksum: u64 = header.iter().map(|byte| *byte as u64).sum();
        // Six digits and a terminator, then the space the format ends with.
        write_octal(&mut header[148..155], checksum, 6);
        header[155] = b' ';

        self.output.write_all(&header)?;
        self.output.write_all(contents)?;
        let padding = (BLOCK - contents.len() % BLOCK) % BLOCK;
        self.output.write_all(&[0; BLOCK][..padding])?;
        self.written += contents.len() as u64 + (BLOCK + padding) as u64;
        Ok(())
    }
}

/// One extended record: its own length, then `keyword=value`.
///
/// The length counts itself, so it is worked out by trying successive widths
/// until the answer stops changing.
fn pax_record(keyword: &str, value: &str) -> String {
    let body = format!(" {keyword}={value}\n");
    let mut length = body.len();
    loop {
        let total = body.len() + length.to_string().len();
        if total == length {
            break;
        }
        length = total;
    }
    format!("{length}{body}")
}

/// A timestamp with its fractional part, as Python writes one.
fn format_timestamp(mtime: f64) -> String {
    let text = format!("{mtime:.6}");
    // Trailing zeros are not written, and neither is a bare decimal point.
    let trimmed = text.trim_end_matches('0').trim_end_matches('.');
    trimmed.to_string()
}

/// Write a value as octal digits, right aligned and null terminated.
fn write_octal(field: &mut [u8], value: u64, digits: usize) {
    let text = format!("{value:0>digits$o}", digits = digits);
    let bytes = text.as_bytes();
    let start = field.len().saturating_sub(bytes.len() + 1);
    field[start..start + bytes.len()].copy_from_slice(bytes);
    field[field.len() - 1] = 0;
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;
    use std::io::Read;

    struct Observed<'a>(&'a RefCell<Vec<u8>>);

    impl Write for Observed<'_> {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            self.0.borrow_mut().write(bytes)
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn member_reaches_the_writer_before_the_archive_is_finished() {
        let bytes = RefCell::new(Vec::new());
        let mut output = Observed(&bytes);
        let mut archive = Archive::new(&mut output);
        archive.file("sample", 0o444, 10.25, b"data").unwrap();
        assert_eq!(bytes.borrow().len(), 2048);
        assert_eq!(&bytes.borrow()[1536..1540], b"data");
        archive.finish().unwrap();
        assert_eq!(bytes.borrow().len(), 10240);
        assert!(bytes.borrow()[2048..].iter().all(|&byte| byte == 0));
    }

    #[test]
    fn compressed_archives_round_trip_members_and_metadata() {
        let long_name = "x".repeat(101);
        let write_members = |archive: &mut Archive<'_>| {
            archive.directory("/volume", 0o755, 10.25)?;
            archive.file(&long_name, 0o444, 10.25, b"data")?;
            archive.symlink("link", &long_name, 0o444, 10.25)?;
            Ok(())
        };
        for format in ["gz", "bz2", "xz"] {
            let mut compressed = Vec::new();
            write_compressed(format, || Ok(&mut compressed), write_members).unwrap();
            let mut raw = Vec::new();
            match format {
                "gz" => flate2::read::GzDecoder::new(&compressed[..]).read_to_end(&mut raw),
                "bz2" => bzip2::read::BzDecoder::new(&compressed[..]).read_to_end(&mut raw),
                "xz" => xz2::read::XzDecoder::new(&compressed[..]).read_to_end(&mut raw),
                _ => unreachable!(),
            }
            .unwrap();

            assert_eq!(raw.len(), 10240, "{format}");
            for (offset, flag) in [
                (0, b'x'),
                (1024, b'5'),
                (1536, b'x'),
                (2560, b'0'),
                (3584, b'x'),
                (4608, b'2'),
            ] {
                let header = &raw[offset..offset + 512];
                assert_eq!(header[156], flag, "{format} at {offset}");
                assert_eq!(&header[257..265], b"ustar\x0000");
                let checksum =
                    u32::from_str_radix(std::str::from_utf8(&header[148..154]).unwrap(), 8)
                        .unwrap();
                let sum: u32 = header[..148]
                    .iter()
                    .chain(&header[156..])
                    .map(|&b| u32::from(b))
                    .sum();
                assert_eq!(checksum, sum + 8 * u32::from(b' '));
            }
            assert_eq!(&raw[512..527], b"15 mtime=10.25\n");
            assert_eq!(&raw[1024..1032], b"/volume/");
            assert_eq!(&raw[1124..1132], b"0000755\0");
            assert!(
                raw[2048..2560]
                    .windows(106)
                    .any(|bytes| bytes == format!("path={long_name}").as_bytes())
            );
            assert_eq!(&raw[2660..2668], b"0000444\0");
            assert_eq!(&raw[3072..3076], b"data");
            assert!(
                raw[4096..4608]
                    .windows(110)
                    .any(|bytes| bytes == format!("linkpath={long_name}").as_bytes())
            );
            assert!(raw[5120..].iter().all(|&byte| byte == 0));
        }
    }

    #[test]
    fn archive_write_and_finish_errors_reach_the_caller() {
        struct Reject;
        impl Write for Reject {
            fn write(&mut self, _: &[u8]) -> io::Result<usize> {
                Err(io::Error::other("sink failed"))
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }
        // Gzip emits its header on the first member write; bzip2 holds the
        // small payload until the encoder is finished.
        let member = write_compressed(
            "gz",
            || Ok(Reject),
            |archive| {
                let result = archive.file("sample", 0o444, 10.25, b"data");
                assert!(result.is_err());
                Ok(result?)
            },
        );
        let finish = write_compressed(
            "bz2",
            || Ok(Reject),
            |archive| {
                archive.file("sample", 0o444, 10.25, b"data").unwrap();
                Ok(())
            },
        );
        for result in [member, finish] {
            assert!(matches!(result, Err(crate::error::VolatilityError::Io(_))));
        }
    }
}
