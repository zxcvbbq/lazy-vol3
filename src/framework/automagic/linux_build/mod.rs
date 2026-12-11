//! Build an ISF from kernel DWARF when the installed and remote ISFs miss.

mod archive;
mod packages;

use std::fs::{self, File};
use std::io::{self, BufWriter, Read};
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::time::Duration;

use base64::Engine as _;
use object::{Architecture, Object, ObjectSection, ReadCache};
use sha2::{Digest, Sha256};
use tempfile::{NamedTempFile, TempDir};

use super::symbol_finder::FoundBanner;
use crate::framework::context::Context;
use crate::framework::plugins::linux::vmcoreinfo;
use crate::framework::symbols::intermed::{SymbolFinder, SymbolLocation, banner_of};
use crate::framework::symbols::isf::IsfFile;
use crate::{Result, VolatilityError};

const MAX_INDEX_BYTES: u64 = 16 * 1024 * 1024;
const MAX_ARTIFACT_BYTES: u64 = 4 * 1024 * 1024 * 1024;

/// The converter is built into release executables so no separate install is needed.
static EMBEDDED: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/dwarf2json.bin"));

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BuildProgress {
    FindingLocal,
    CheckingBuildId,
    FindingPackages,
    Downloading,
    Extracting,
    Converting,
    Verifying,
    Saving,
    Loading,
}

impl BuildProgress {
    pub fn status(self) -> &'static str {
        match self {
            Self::FindingLocal => "ISF: checking local kernels…",
            Self::CheckingBuildId => "ISF: checking kernel build ID…",
            Self::FindingPackages => "ISF: finding debug packages…",
            Self::Downloading => "ISF: downloading debug data…",
            Self::Extracting => "ISF: extracting vmlinux…",
            Self::Converting => "ISF: converting DWARF…",
            Self::Verifying => "ISF: verifying kernel banner…",
            Self::Saving => "ISF: saving beside capture…",
            Self::Loading => "ISF: loading kernel symbols…",
        }
    }
}

pub(super) fn installed(folder: &Path, banner: &str) -> Option<(SymbolLocation, IsfFile)> {
    let location = SymbolLocation::File(output_path(folder, banner));
    let file = location.load().ok()?;
    validate(&file, banner).ok()?;
    Some((location, file))
}

fn output_path(folder: &Path, banner: &str) -> PathBuf {
    folder.join(format!(
        "lazy-vol3-linux-{}.json.xz",
        hex::encode(Sha256::digest(banner))
    ))
}

pub(super) fn build(
    context: &Arc<Context>,
    physical_layer: &str,
    finder: &SymbolFinder,
    folder: &Path,
    found: &FoundBanner,
    progress: &mut dyn FnMut(BuildProgress),
) -> Result<(SymbolLocation, IsfFile)> {
    let kernel = packages::Kernel::parse(&found.banner)
        .ok_or_else(|| error("The capture does not contain a usable Linux kernel release"))?;
    let offline = crate::framework::cache::offline_for(context);
    let work = tempfile::tempdir()?;
    let converter = find_converter(work.path())?;
    let mut build = Build {
        converter,
        work,
        found,
        captured_identity: None,
        folder,
        progress,
        last_error: None,
    };
    let local = local_kernels(folder, finder, kernel.release);
    if !local.is_empty() || !offline {
        (build.progress)(BuildProgress::CheckingBuildId);
        build.captured_identity = captured_identity(context, physical_layer, found, kernel.release);
    }
    for path in local {
        let result = build.convert(&path);
        if let Some(symbols) = build.try_candidate(&path.display().to_string(), result) {
            return Ok(symbols);
        }
    }
    if offline {
        let message = "Offline mode could not find a matching local vmlinux with DWARF. Place it next to the capture or in --custom";
        return Err(build.failure(message));
    }
    if let Some((id, _)) = &build.captured_identity {
        let id = id.clone();
        for root in kernel.debuginfod() {
            let url = format!("{root}/buildid/{id}/debuginfo");
            let result = build.fetch(&url, None, kernel.release);
            if let Some(symbols) = build.try_candidate(root, result) {
                return Ok(symbols);
            }
        }
    }
    (build.progress)(BuildProgress::FindingPackages);
    for package in kernel.package_urls(build.progress) {
        let result = build.fetch(&package.url, Some(package.kind), kernel.release);
        if let Some(symbols) = build.try_candidate(&package.url, result) {
            return Ok(symbols);
        }
    }
    Err(build.failure(&format!("Could not build symbols for {}. Place the matching vmlinux with DWARF next to the capture or in --custom", kernel.release)))
}

struct Build<'a> {
    converter: PathBuf,
    work: TempDir,
    found: &'a FoundBanner,
    captured_identity: Option<(String, Vec<u8>)>,
    folder: &'a Path,
    progress: &'a mut dyn FnMut(BuildProgress),
    last_error: Option<VolatilityError>,
}

impl Build<'_> {
    fn failure(&self, message: &str) -> VolatilityError {
        match &self.last_error {
            Some(last) => error(format!("{message}. Last attempt: {last}")),
            None => error(message),
        }
    }

    fn try_candidate(
        &mut self,
        source: &str,
        result: Result<(SymbolLocation, IsfFile)>,
    ) -> Option<(SymbolLocation, IsfFile)> {
        match result {
            Ok(symbols) => Some(symbols),
            Err(error) => {
                log::debug!("Linux symbol build using {source}: {error}");
                self.last_error = Some(error);
                None
            }
        }
    }

    fn fetch(
        &mut self,
        url: &str,
        kind: Option<packages::PackageKind>,
        release: &str,
    ) -> Result<(SymbolLocation, IsfFile)> {
        (self.progress)(BuildProgress::Downloading);
        let input = self.work.path().join("download");
        download(url, &input)?;
        if let Some(kind) = kind {
            (self.progress)(BuildProgress::Extracting);
            let kernel = self.work.path().join("vmlinux");
            archive::extract(&input, kind, release, &kernel)?;
            self.convert(&kernel)
        } else {
            self.convert(&input)
        }
    }

    fn convert(&mut self, elf: &Path) -> Result<(SymbolLocation, IsfFile)> {
        let expected = self.captured_identity.as_ref().map(|(id, _)| id.as_str());
        let identity_verified = check_elf(elf, expected)?;
        (self.progress)(BuildProgress::Converting);
        let json = self.work.path().join("symbols.json");
        let stderr = self.work.path().join("converter.log");
        let mut command = Command::new(&self.converter);
        command
            .args(["linux", "--elf"])
            .arg(elf)
            .stdin(Stdio::null())
            .stdout(File::create(&json)?)
            .stderr(File::create(&stderr)?)
            .env("GOMAXPROCS", "1");
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            command.creation_flags(0x08000000); // CREATE_NO_WINDOW
        }
        let status = command.status()?;
        if !status.success() {
            let mut details = Vec::new();
            File::open(stderr)?.take(2048).read_to_end(&mut details)?;
            let text = String::from_utf8_lossy(&details);
            return Err(error(format!(
                "dwarf2json exited with {status}: {}",
                text.lines().next().unwrap_or_default()
            )));
        }
        (self.progress)(BuildProgress::Verifying);
        let raw_banner = self
            .captured_identity
            .as_ref()
            .filter(|_| identity_verified)
            .map(|(_, raw)| raw.as_slice());
        let mut value: serde_json::Value = serde_json::from_slice(&fs::read(json)?)?;
        let file = verify(&mut value, &self.found.banner, raw_banner)?;
        (self.progress)(BuildProgress::Saving);
        publish(self.folder, &self.found.banner, &value, file)
    }
}

fn verify(
    value: &mut serde_json::Value,
    banner: &str,
    raw_banner: Option<&[u8]>,
) -> Result<IsfFile> {
    let mut file = IsfFile::from_value(value)?;
    // A split debug ELF can retain symbol addresses while omitting .rodata.
    // Only an independently matched build ID allows supplying the missing bytes.
    if banner_of(&file).is_none()
        && let Some(raw) = raw_banner
        && let Some(symbol) = value
            .pointer_mut("/symbols/linux_banner")
            .and_then(|value| value.as_object_mut())
    {
        symbol.insert(
            "constant_data".into(),
            base64::engine::general_purpose::STANDARD.encode(raw).into(),
        );
        file = IsfFile::from_value(value)?;
    }
    validate(&file, banner)?;
    Ok(file)
}

fn validate(file: &IsfFile, banner: &str) -> Result<()> {
    if banner_of(file).as_deref() != Some(banner) {
        return Err(error(
            "The vmlinux banner does not match the capture exactly (a split debug file also needs a matching build ID)",
        ));
    }
    if !file.user_types.contains_key("task_struct")
        || !file.symbols.contains_key("init_task")
        || !["init_top_pgt", "init_level4_pgt", "swapper_pg_dir"]
            .iter()
            .any(|name| file.symbols.contains_key(*name))
    {
        return Err(error(
            "The generated ISF is missing kernel types or page-table symbols",
        ));
    }
    Ok(())
}

fn publish(
    folder: &Path,
    banner: &str,
    value: &serde_json::Value,
    file: IsfFile,
) -> Result<(SymbolLocation, IsfFile)> {
    let target = output_path(folder, banner);
    let mut staged = NamedTempFile::new_in(folder)?;
    let mut encoder = xz2::write::XzEncoder::new(BufWriter::new(staged.as_file_mut()), 3);
    serde_json::to_writer(&mut encoder, value)?;
    encoder
        .finish()?
        .into_inner()
        .map_err(|err| err.into_error())?
        .sync_all()?;
    match staged.persist_noclobber(&target) {
        Ok(_) => Ok((SymbolLocation::File(target), file)),
        Err(err) if err.error.kind() == io::ErrorKind::AlreadyExists => installed(folder, banner)
            .ok_or_else(|| {
                error(format!(
                    "{} already exists and is not a valid matching ISF",
                    target.display()
                ))
            }),
        Err(err) => Err(err.error.into()),
    }
}

fn local_kernels(folder: &Path, finder: &SymbolFinder, release: &str) -> Vec<PathBuf> {
    let mut paths = Vec::new();
    for dir in std::iter::once(folder).chain(finder.base_paths().iter().map(PathBuf::as_path)) {
        for path in [
            dir.join(format!("vmlinux-{release}")),
            dir.join("vmlinux"),
            dir.join(release).join("vmlinux"),
        ] {
            if !paths.contains(&path) && path.is_file() {
                paths.push(path);
            }
        }
    }
    #[cfg(unix)]
    for path in [
        PathBuf::from(format!("/usr/lib/debug/boot/vmlinux-{release}")),
        PathBuf::from(format!("/usr/lib/debug/lib/modules/{release}/vmlinux")),
        PathBuf::from(format!("/lib/modules/{release}/vmlinux")),
        PathBuf::from(format!("/boot/vmlinux-{release}")),
    ] {
        if !paths.contains(&path) && path.is_file() {
            paths.push(path);
        }
    }
    paths
}

fn find_converter(work: &Path) -> Result<PathBuf> {
    let name = if cfg!(windows) {
        "dwarf2json.exe"
    } else {
        "dwarf2json"
    };
    if let Some(path) = std::env::var_os("LAZY_VOL3_DWARF2JSON") {
        return fs::canonicalize(&path).map_err(|err| {
            error(format!(
                "LAZY_VOL3_DWARF2JSON {}: {err}",
                Path::new(&path).display()
            ))
        });
    }
    if !EMBEDDED.is_empty() {
        let path = work.join(name);
        unpack_converter(&path, EMBEDDED)?;
        return Ok(path);
    }
    let beside_app = std::env::current_exe()
        .ok()
        .map(|exe| exe.with_file_name(name));
    let path = std::env::var_os("PATH").unwrap_or_default();
    let on_path = std::env::split_paths(&path)
        .filter(|dir| dir.is_absolute())
        .map(|dir| dir.join(name));
    beside_app.into_iter().chain(on_path).find(|path| path.is_file()).ok_or_else(|| {
        error(format!("{name} is required to build Linux symbols. Use the release executable or install dwarf2json on PATH"))
    })
}

fn unpack_converter(path: &Path, bytes: &[u8]) -> io::Result<()> {
    fs::write(path, bytes)?;
    #[cfg(unix)]
    fs::set_permissions(path, fs::Permissions::from_mode(0o700))?;
    Ok(())
}

fn captured_identity(
    context: &Arc<Context>,
    layer: &str,
    found: &FoundBanner,
    release: &str,
) -> Option<(String, Vec<u8>)> {
    let mut id = None;
    vmcoreinfo::first_note_matching(context, layer, |(_, entries)| {
        if !entries
            .iter()
            .any(|(key, value)| key == "OSRELEASE" && value == release)
        {
            return false;
        }
        id = entries
            .iter()
            .find(|(key, value)| {
                key == "BUILD-ID"
                    && value.len() == 40
                    && value.bytes().any(|b| b != b'0')
                    && value.bytes().all(|b| b.is_ascii_hexdigit())
            })
            .map(|(_, value)| value.to_ascii_lowercase());
        id.is_some()
    })
    .ok()?;
    let mut raw = context.layers.read(layer, found.offset, 0xfff, true).ok()?;
    raw.truncate(raw.iter().position(|byte| *byte == 0)? + 1);
    Some((id?, raw))
}

fn check_elf(path: &Path, expected: Option<&str>) -> Result<bool> {
    let file = File::open(path)?;
    if file.metadata()?.len() > MAX_ARTIFACT_BYTES {
        return Err(error("The vmlinux file exceeds the size limit"));
    }
    let data = ReadCache::new(file);
    let elf = object::File::parse(&data)
        .map_err(|err| error(format!("Could not read vmlinux ELF: {err}")))?;
    if elf.format() != object::BinaryFormat::Elf
        || !matches!(
            elf.architecture(),
            Architecture::I386 | Architecture::X86_64
        )
    {
        return Err(error("The debug kernel is not an x86 Linux ELF"));
    }
    if ![".debug_info", ".zdebug_info"].iter().any(|name| {
        elf.section_by_name(name)
            .is_some_and(|section| section.file_range().is_some())
    }) {
        return Err(error("The vmlinux file has no DWARF debug information"));
    }
    if let (Some(expected), Ok(Some(actual))) = (expected, elf.build_id()) {
        if !expected.eq_ignore_ascii_case(&hex::encode(actual)) {
            return Err(error("The vmlinux build ID differs from the capture"));
        }
        Ok(true)
    } else {
        Ok(false)
    }
}

fn http(url: &str, large: bool) -> Result<ureq::http::Response<ureq::Body>> {
    let config = ureq::Agent::config_builder()
        .https_only(true)
        .timeout_connect(Some(Duration::from_secs(8)))
        .timeout_global(Some(Duration::from_secs(if large { 900 } else { 20 })))
        .build();
    let agent: ureq::Agent = config.into();
    agent
        .get(url)
        .call()
        .map_err(|err| error(format!("{url}: {err}")))
}

fn download(url: &str, path: &Path) -> Result<()> {
    let response = http(url, true)?;
    let length = response
        .headers()
        .get("content-length")
        .and_then(|header| header.to_str().ok())
        .and_then(|text| text.parse::<u64>().ok());
    if length.is_some_and(|n| n > MAX_ARTIFACT_BYTES) {
        return Err(error("Debug download exceeds the size limit"));
    }
    let mut input = response
        .into_body()
        .into_reader()
        .take(MAX_ARTIFACT_BYTES + 1);
    let count = io::copy(&mut input, &mut File::create(path)?)?;
    if count > MAX_ARTIFACT_BYTES || length.is_some_and(|n| n != count) {
        return Err(error("Incomplete or oversized debug download"));
    }
    Ok(())
}

fn error(message: impl Into<String>) -> VolatilityError {
    VolatilityError::Other(message.into())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn publishes_only_verified_isf_beside_capture_and_reuses_it() {
        let banner = "Linux version 6.7.50-example #1 SMP";
        let root = tempfile::tempdir().unwrap();
        let mut value = json!({"base_types": {}, "user_types": {"task_struct": {"kind": "struct", "size": 1, "fields": {}}},
            "symbols": {"linux_banner": {"address": 4}, "init_task": {"address": 8}, "init_top_pgt": {"address": 12}}});
        assert!(verify(&mut value, banner, None).is_err());
        let file = verify(
            &mut value,
            banner,
            Some(b"Linux version 6.7.50-example #1 SMP\n\0"),
        )
        .unwrap();
        assert!(
            verify(
                &mut value,
                "Linux version 6.7.50-example",
                Some(b"Linux version 6.7.50-example\n\0")
            )
            .is_err()
        );
        let (path, _) = publish(root.path(), banner, &value, file).unwrap();
        let mut contents = fs::read_dir(root.path()).unwrap();
        assert_eq!(
            path,
            SymbolLocation::File(contents.next().unwrap().unwrap().path())
        );
        assert!(contents.next().is_none());
        assert!(installed(root.path(), banner).is_some());
    }

    #[test]
    fn unpacks_the_embedded_converter_into_the_work_directory() {
        let work = tempfile::tempdir().unwrap();
        let path = work.path().join("converter");
        unpack_converter(&path, b"converter").unwrap();
        assert_eq!(fs::read(&path).unwrap(), b"converter");
        #[cfg(unix)]
        assert_eq!(
            fs::metadata(&path).unwrap().permissions().mode() & 0o700,
            0o700
        );
    }
}
