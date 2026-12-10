//! Stream a debug DEB or RPM and extract only its vmlinux to a fixed path.

use std::fs::File;
use std::io::{self, BufRead, BufReader, Read, Seek, SeekFrom, Write};
use std::path::Path;

use super::{MAX_ARTIFACT_BYTES, error, packages::PackageKind};
use crate::Result;

pub(super) fn extract(
    package: &Path,
    kind: PackageKind,
    release: &str,
    output: &Path,
) -> Result<()> {
    let input = File::open(package)?;
    match kind {
        PackageKind::Deb => deb(input, release, output),
        PackageKind::Rpm => rpm(input, release, output),
    }
}

fn deb(mut input: File, release: &str, output: &Path) -> Result<()> {
    let mut magic = [0; 8];
    input.read_exact(&mut magic)?;
    if &magic != b"!<arch>\n" {
        return Err(error("Invalid Debian package header"));
    }
    let length = input.metadata()?.len();
    while input.stream_position()? < length {
        let mut header = [0; 60];
        input.read_exact(&mut header)?;
        if &header[58..] != b"`\n" {
            return Err(error("Invalid Debian archive member"));
        }
        let name = String::from_utf8_lossy(&header[..16]);
        let name = name.trim().trim_end_matches('/');
        let size = number(&header[48..58], 10)?;
        let next = input
            .stream_position()?
            .checked_add(size)
            .and_then(|n| n.checked_add(size % 2))
            .filter(|next| *next <= length)
            .ok_or_else(|| error("Truncated Debian archive member"))?;
        if name == "data.tar" || name.starts_with("data.tar.") {
            let payload = decompress(input.take(size))?;
            let mut archive = tar::Archive::new(payload.take(MAX_ARTIFACT_BYTES * 4));
            for entry in archive.entries()? {
                let mut entry = entry?;
                let path = entry.path_bytes();
                if entry.header().entry_type().is_file() && is_kernel(&path, release) {
                    let size = entry.size();
                    return copy_kernel(&mut entry, output, size);
                }
            }
            break;
        }
        input.seek(SeekFrom::Start(next))?;
    }
    Err(error("Debian package contains no vmlinux for this release"))
}

fn rpm(mut input: File, release: &str, output: &Path) -> Result<()> {
    let mut lead = [0; 96];
    input.read_exact(&mut lead)?;
    if lead[..4] != [0xed, 0xab, 0xee, 0xdb] {
        return Err(error("Invalid RPM package header"));
    }
    skip_rpm_header(&mut input)?;
    let after_signature = input.stream_position()?;
    input.seek(SeekFrom::Current(padding(after_signature, 8) as i64))?;
    skip_rpm_header(&mut input)?;
    let mut payload = decompress(input)?.take(MAX_ARTIFACT_BYTES * 4);
    loop {
        let mut header = [0; 110];
        payload.read_exact(&mut header)?;
        if !matches!(&header[..6], b"070701" | b"070702") {
            return Err(error("Unsupported RPM cpio member"));
        }
        let mode = number(&header[14..22], 16)?;
        let size = number(&header[54..62], 16)?;
        let name_size = number(&header[94..102], 16)?;
        if !(1..=65536).contains(&name_size) {
            return Err(error("Invalid RPM cpio path length"));
        }
        let mut name = vec![0; name_size as usize];
        payload.read_exact(&mut name)?;
        if name.pop() != Some(0) {
            return Err(error("Unterminated RPM cpio path"));
        }
        skip(&mut payload, padding(110 + name_size, 4))?;
        if name == b"TRAILER!!!" {
            break;
        }
        if mode & 0o170000 == 0o100000 && size > 0 && is_kernel(&name, release) {
            return copy_kernel(&mut payload, output, size);
        }
        skip(&mut payload, size + padding(size, 4))?;
    }
    Err(error("RPM package contains no vmlinux for this release"))
}

fn skip_rpm_header(input: &mut File) -> Result<()> {
    let mut header = [0; 16];
    input.read_exact(&mut header)?;
    if header[..4] != [0x8e, 0xad, 0xe8, 1] {
        return Err(error("Invalid RPM metadata header"));
    }
    let entries = u32::from_be_bytes(header[8..12].try_into().unwrap()) as i64;
    let size = u32::from_be_bytes(header[12..].try_into().unwrap()) as i64;
    if input.seek(SeekFrom::Current(entries * 16 + size))? > input.metadata()?.len() {
        return Err(error("Truncated RPM metadata"));
    }
    Ok(())
}

fn decompress(input: impl Read + 'static) -> Result<Box<dyn Read>> {
    let mut input = BufReader::new(input);
    let prefix = input.fill_buf()?;
    if prefix.starts_with(&[0xfd, b'7', b'z', b'X', b'Z', 0]) {
        let stream = xz2::stream::Stream::new_stream_decoder(256 * 1024 * 1024, 0)
            .map_err(|err| error(format!("XZ package: {err}")))?;
        Ok(Box::new(xz2::read::XzDecoder::new_stream(input, stream)))
    } else if prefix.starts_with(&[0x28, 0xb5, 0x2f, 0xfd]) {
        ruzstd::decoding::StreamingDecoder::new(input)
            .map(|reader| Box::new(reader) as Box<dyn Read>)
            .map_err(|err| error(format!("Zstandard package: {err}")))
    } else if prefix.starts_with(&[0x1f, 0x8b]) {
        Ok(Box::new(flate2::read::MultiGzDecoder::new(input)))
    } else if prefix.starts_with(b"BZh") {
        Ok(Box::new(bzip2::read::BzDecoder::new(input)))
    } else {
        Ok(Box::new(input))
    }
}

fn is_kernel(path: &[u8], release: &str) -> bool {
    let name = path.rsplit(|&byte| byte == b'/').next().unwrap_or_default();
    name == b"vmlinux" || name.strip_prefix(b"vmlinux-") == Some(release.as_bytes())
}

fn number(field: &[u8], radix: u32) -> Result<u64> {
    u64::from_str_radix(String::from_utf8_lossy(field).trim(), radix)
        .map_err(|_| error("Invalid number in debug package header"))
}

fn padding(size: u64, alignment: u64) -> u64 {
    (alignment - size % alignment) % alignment
}

fn skip(reader: &mut impl Read, count: u64) -> Result<()> {
    if io::copy(&mut reader.take(count), &mut io::sink())? != count {
        return Err(error("Truncated debug package"));
    }
    Ok(())
}

fn copy_kernel(reader: &mut impl Read, path: &Path, size: u64) -> Result<()> {
    if !(4..=MAX_ARTIFACT_BYTES).contains(&size) {
        return Err(error("Invalid size for vmlinux in the debug package"));
    }
    let mut prefix = [0; 4];
    reader.read_exact(&mut prefix)?;
    if &prefix != b"\x7fELF" {
        return Err(error("The debug package's vmlinux is not an ELF file"));
    }
    let mut file = File::create(path)?;
    file.write_all(&prefix)?;
    if io::copy(&mut reader.take(size - 4), &mut file)? != size - 4 {
        return Err(error("Truncated vmlinux in debug package"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_only_the_requested_deb_member() {
        let root = tempfile::tempdir().unwrap();
        let package = root.path().join("fixture.deb");
        let output = root.path().join("vmlinux");
        let mut tar = tar::Builder::new(Vec::new());
        for (path, data) in [
            ("vmlinux-other", &b"bad"[..]),
            ("usr/lib/debug/vmlinux-test", &b"\x7fELFtest"[..]),
        ] {
            let mut header = tar::Header::new_gnu();
            header.set_size(data.len() as u64);
            tar.append_data(&mut header, path, data).unwrap();
        }
        let mut payload = xz2::write::XzEncoder::new(Vec::new(), 1);
        payload.write_all(&tar.into_inner().unwrap()).unwrap();
        let payload = payload.finish().unwrap();
        let mut file = File::create(&package).unwrap();
        write!(
            file,
            "!<arch>\n{:<16}{:<12}{:<6}{:<6}{:<8}{:<10}`\n",
            "data.tar.xz/",
            0,
            0,
            0,
            100644,
            payload.len()
        )
        .unwrap();
        file.write_all(&payload).unwrap();
        if payload.len() % 2 != 0 {
            file.write_all(b"\n").unwrap();
        }
        drop(file);
        extract(&package, PackageKind::Deb, "test", &output).unwrap();
        assert_eq!(std::fs::read(output).unwrap(), b"\x7fELFtest");
    }

    #[test]
    fn extracts_cpio_from_an_rpm_with_an_aligned_signature() {
        let root = tempfile::tempdir().unwrap();
        let package = root.path().join("fixture.rpm");
        let output = root.path().join("vmlinux");
        let mut bytes = vec![0; 96];
        bytes[..4].copy_from_slice(&[0xed, 0xab, 0xee, 0xdb]);
        for size in [3_u32, 0] {
            bytes.extend_from_slice(&[0x8e, 0xad, 0xe8, 1, 0, 0, 0, 0, 0, 0, 0, 0]);
            bytes.extend_from_slice(&size.to_be_bytes());
            bytes.extend(std::iter::repeat_n(0, size.next_multiple_of(8) as usize));
        }
        let name = b"./usr/lib/debug/lib/modules/test/vmlinux\0";
        let data = b"\x7fELFtest";
        let mut payload = b"070701".to_vec();
        for value in [
            0,
            0o100644,
            0,
            0,
            1,
            0,
            data.len(),
            0,
            0,
            0,
            0,
            name.len(),
            0,
        ] {
            write!(payload, "{value:08x}").unwrap();
        }
        payload.extend_from_slice(name);
        payload.resize(payload.len().next_multiple_of(4), 0);
        payload.extend_from_slice(data);
        bytes.extend(ruzstd::encoding::compress_to_vec(
            payload.as_slice(),
            ruzstd::encoding::CompressionLevel::Uncompressed,
        ));
        std::fs::write(&package, bytes).unwrap();
        extract(&package, PackageKind::Rpm, "test", &output).unwrap();
        assert_eq!(std::fs::read(output).unwrap(), data);
    }
}
