use std::io::Write;
use std::path::{Path, PathBuf};
#[cfg(windows)]
use std::process::Command;
use std::sync::Arc;
use std::time::{Duration, SystemTime};
use std::{fs, process};

use base64::{Engine, engine::general_purpose::STANDARD};
use flate2::{Compression, write::GzEncoder};
use lazy_vol3::app::{Launch, Session, reload_symbols};
use lazy_vol3::framework::automagic::{DEFAULT_ISF_INDEX, RemoteIndex};
use lazy_vol3::framework::cache;
use lazy_vol3::framework::layers::intel::IntelLayer;
use lazy_vol3::framework::plugins::{OperatingSystem, PluginRegistry};
use lazy_vol3::framework::symbols::intermed::file_url;

const LINUX: &str = "Linux version 6.4.7-lazy-provider";
const DARWIN: &str = "Darwin Kernel Version 10.8.0: Tue Jun 7 20:40:09 PDT 2011; lazy";
const DARWIN_I386: &str = "Darwin Kernel Version 10.8.0: Tue Jun 7 20:40:09 PDT 2011; RELEASE_I386";
const DARWIN_BASE: u64 = 0xffff_ff80_0000_0000;
const DARWIN_SLIDE: u64 = 0x2000;
const DARWIN_VERSION: u64 = DARWIN_BASE + 0x101000;
const DARWIN_DTB: u64 = 0x5000;
const UNREACHABLE: &str = "http://127.0.0.1:1/banners.json";

struct Scratch(PathBuf);

impl Scratch {
    fn new() -> Self {
        let stamp = SystemTime::now().duration_since(SystemTime::UNIX_EPOCH).unwrap();
        let path = std::env::temp_dir().join(format!("lazy-provider-{}-{}", process::id(), stamp.as_nanos()));
        fs::create_dir(&path).unwrap();
        Self(path)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn write_isf(path: &Path, banner: &str) {
    write_isf_with_pointer_size(path, banner, 8);
}

fn write_isf_with_pointer_size(path: &Path, banner: &str, pointer_size: u64) {
    let mut isf = serde_json::json!({
        "metadata": {"format": "6.2.0"},
        "base_types": {
            "pointer": {"size": pointer_size, "signed": false, "kind": "int", "endian": "little"},
            "int": {"size": 4, "signed": true, "kind": "int", "endian": "little"}
        },
        "user_types": {
            "task_struct": {"kind": "struct", "size": 32, "fields": {
                "pid": {"offset": 0, "type": {"kind": "base", "name": "int"}},
                "comm": {"offset": 8, "type": {"kind": "base", "name": "int"}}
            }}
        },
        "enums": {},
        "symbols": {
            "BootPML4": {"address": DARWIN_BASE + 0x4000},
            "IdlePML4": {"address": DARWIN_BASE + 0x100000},
            "version": {"address": DARWIN_VERSION},
            "version_major": {"address": DARWIN_VERSION + 0x100},
            "version_minor": {"address": DARWIN_VERSION + 0x104},
            "init_task": {"address": 0xffff_ffff_8000_3000u64},
            "init_top_pgt": {"address": 0xffff_ffff_8000_4000u64},
            "linux_banner": {"address": 0}
        }
    });
    let banner_symbol = if banner.starts_with("Linux version ") { "linux_banner" } else { "version" };
    isf["symbols"][banner_symbol]["constant_data"] = STANDARD.encode(banner).into();
    let mut gzip = GzEncoder::new(fs::File::create(path).unwrap(), Compression::default());
    gzip.write_all(isf.to_string().as_bytes()).unwrap();
    gzip.finish().unwrap();
}

fn capture(path: &Path, banner: &str) {
    let mut memory = vec![0u8; 0x6000];
    memory[0x2000..0x2000 + banner.len()].copy_from_slice(banner.as_bytes());
    memory[0x3008..0x3011].copy_from_slice(b"swapper/0");
    fs::write(path, memory).unwrap();
}

fn darwin_capture(path: &Path, banner: &str, idle_dtb: u32, mixed: bool) {
    let version = (DARWIN_VERSION - DARWIN_BASE + DARWIN_SLIDE) as usize;
    let idle = version - 0x1000;
    let mut memory = vec![0u8; version + 0x2000];
    memory[version..version + banner.len()].copy_from_slice(banner.as_bytes());
    memory[version + 0x100..version + 0x104].copy_from_slice(&10u32.to_le_bytes());
    memory[version + 0x104..version + 0x108].copy_from_slice(&8u32.to_le_bytes());
    memory[idle..idle + 4].copy_from_slice(&idle_dtb.to_le_bytes());
    if mixed {
        let tentative = b"Linux version 6.4.7-unmatched";
        memory[0x2000..0x2000 + tentative.len()].copy_from_slice(tentative);
    }
    let mut entry = |at, value: u64| memory[at..at + 8].copy_from_slice(&value.to_le_bytes());
    // Both roots map the first 2 MiB at the Darwin kernel base.
    entry(0x6000 + 0x1ff * 8, 0x7003);
    entry(DARWIN_DTB as usize + 0x1ff * 8, 0x7003);
    entry(0x7000, 0x8003);
    entry(0x8000, 0x83);
    fs::write(path, memory).unwrap();
}

fn open(image: &Path, custom: &Path, offline: bool) -> Session {
    Session::open(Launch { image: image.into(), custom: Some(custom.into()), offline }).unwrap()
}

fn symbol_source(session: &Session) -> String {
    let context = session.context();
    let module = context.module(session.result().kernel_module.as_deref().unwrap()).unwrap();
    assert_eq!(Some(module.layer_name.as_str()), session.result().kernel_layer.as_deref());
    context.layers.get(&module.layer_name).unwrap();
    context.symbol_space.table(&module.symbol_table_name).unwrap().source().unwrap()
}

// Use one test for the framework's process-wide cache and index overrides.
#[test]
fn symbols_resolve_locally_then_from_cache_or_provider() {
    let root = Scratch::new();
    cache::set(root.0.join("cache"));
    let served = root.0.join("served");
    let custom = root.0.join("custom");
    fs::create_dir(&served).unwrap();
    fs::create_dir(&custom).unwrap();
    let index = served.join("banners.json");
    let linux_remote = served.join("linux.json.gz");
    let darwin_remote = served.join("darwin.json.gz");
    let corrupt = served.join("corrupt.json.gz");
    write_isf(&linux_remote, LINUX);
    write_isf(&darwin_remote, DARWIN);
    // Well-formed compressed content for the wrong kernel must not be cached
    // under the Linux banner. The next mirror supplies the right file.
    write_isf(&corrupt, DARWIN);
    fs::write(&index, serde_json::json!({
        "version": 1,
        "linux": { (STANDARD.encode(LINUX)): [file_url(&corrupt), file_url(&linux_remote)] },
        "mac": { (STANDARD.encode(DARWIN)): [file_url(&darwin_remote)] }
    }).to_string()).unwrap();
    cache::set_remote_url(file_url(&index));

    let linux_image = root.0.join("linux.raw");
    let darwin_image = root.0.join("darwin.raw");
    capture(&linux_image, LINUX);
    darwin_capture(&darwin_image, DARWIN, DARWIN_DTB as u32, false);
    let linux_local = custom.join("local.json.gz");
    write_isf(&linux_local, LINUX);
    {
        let local = open(&linux_image, &custom, false);
        assert_eq!(local.result().operating_system, OperatingSystem::Linux);
        assert_eq!(symbol_source(&local), file_url(&linux_local));
        assert!(!cache::entry("index").unwrap().exists());
    }
    fs::remove_file(&linux_local).unwrap();

    cache::set_remote_url(UNREACHABLE.into());
    let mut retry = open(&darwin_image, &custom, false);
    assert_eq!(retry.result().operating_system, OperatingSystem::Mac);
    assert!(retry.result().kernel_module.is_none());
    let registry = PluginRegistry::new();
    assert!(retry.plugins_for(&registry).iter().any(|plugin| plugin.operating_system() == OperatingSystem::Mac));
    assert!(retry.run(registry.get("mac.pslist.PsList").unwrap().as_ref(), &[]).is_err());
    assert_eq!(retry.run(registry.get("banners.Banners").unwrap().as_ref(), &[]).unwrap().len(), 1);
    let physical_name = retry.result().physical_layer.clone();
    let physical = retry.context().layers.get(&physical_name).unwrap();
    let layer_count = retry.context().layers.names().len();
    assert!(reload_symbols(&mut retry).is_err());
    assert_eq!(retry.context().layers.names().len(), layer_count);
    cache::set_remote_url(file_url(&index));
    let darwin_local = custom.join("local-mac.json.gz");
    write_isf(&darwin_local, DARWIN);
    reload_symbols(&mut retry).unwrap();
    assert_eq!(symbol_source(&retry), file_url(&darwin_local));
    let kernel = retry.context().module("kernel").unwrap();
    let layer = retry.context().layers.get(&kernel.layer_name).unwrap();
    assert_eq!(layer.as_any().downcast_ref::<IntelLayer>().unwrap().page_map_offset(), DARWIN_DTB);
    assert_eq!(retry.context().symbol_offset(&kernel, "version").unwrap(), DARWIN_VERSION + DARWIN_SLIDE);
    assert!(Arc::ptr_eq(&physical, &retry.context().layers.get(&physical_name).unwrap()));
    assert_eq!(retry.context().layers.names().len(), layer_count + 1);
    assert!(!cache::entry("index").unwrap().exists());
    fs::remove_file(darwin_local).unwrap();

    let online_linux = open(&linux_image, &custom, false);
    let online_mac = open(&darwin_image, &custom, false);
    let linux_source = symbol_source(&online_linux);
    let mac_source = symbol_source(&online_mac);
    assert_ne!(linux_source, file_url(&linux_remote));
    assert_ne!(mac_source, file_url(&darwin_remote));
    assert_eq!(fs::read_dir(cache::entry("remote-isf").unwrap()).unwrap().count(), 2);
    assert_eq!(fs::read_dir(&custom).unwrap().count(), 0);

    // Make the cached index stale and remove both upstream payloads and index.
    let cached_index = fs::read_dir(cache::entry("index").unwrap()).unwrap().next().unwrap().unwrap().path();
    fs::File::options().write(true).open(cached_index).unwrap()
        .set_times(fs::FileTimes::new().set_modified(SystemTime::now() - Duration::from_secs(86400 * 8))).unwrap();
    fs::remove_dir_all(served).unwrap();
    let cached = RemoteIndex::from_url_cached(&file_url(&index)).unwrap();
    assert!(cached.knows(DARWIN) && cached.knows(LINUX));
    cache::set_offline(true);
    assert!(RemoteIndex::from_url_cached(&file_url(&index)).unwrap().knows(LINUX));
    cache::set_offline(false);
    assert_eq!(symbol_source(&open(&linux_image, &custom, true)), linux_source);
    assert_eq!(symbol_source(&open(&darwin_image, &custom, true)), mac_source);
    assert!(DEFAULT_ISF_INDEX.ends_with("/banners/banners.json"));
}

#[test]
fn a_valid_darwin_kernel_wins_over_a_tentative_linux_banner() {
    let root = Scratch::new();
    let image = root.0.join("mixed.raw");
    darwin_capture(&image, DARWIN, DARWIN_DTB as u32, true);
    let isf = root.0.join("darwin.json.gz");
    write_isf(&isf, DARWIN);
    let session = open(&image, &root.0, true);
    assert_eq!(session.result().operating_system, OperatingSystem::Mac);
    assert_eq!(symbol_source(&session), file_url(&isf));
}

#[test]
fn darwin_rejects_invalid_page_tables_and_32_bit_kernels() {
    let root = Scratch::new();
    for (banner, dtb, pointer_size) in [
        (DARWIN, 0x9000, 8), // Aligned and readable, but has no page mappings.
        (DARWIN, 0x5001, 8),
        (DARWIN, 0x20_0000, 8),
        (DARWIN, DARWIN_DTB as u32, 4),
        (DARWIN_I386, DARWIN_DTB as u32, 8),
    ] {
        let case = root.0.join(format!("{dtb:x}-{pointer_size}-{}", banner == DARWIN_I386));
        fs::create_dir(&case).unwrap();
        let image = case.join("darwin.raw");
        darwin_capture(&image, banner, dtb, false);
        write_isf_with_pointer_size(&case.join("darwin.json.gz"), banner, pointer_size);
        let session = open(&image, &case, true);
        assert_eq!(session.result().operating_system, OperatingSystem::Mac);
        assert!(session.result().kernel_layer.is_none(), "{dtb:#x}, {pointer_size}, {banner}");
        assert!(session.result().kernel_module.is_none());
        assert_eq!(session.result().kernel_supported, banner != DARWIN_I386 && pointer_size == 8);
    }
}

#[cfg(windows)]
#[test]
fn windows_cache_falls_back_to_localappdata() {
    if let Some(path) = std::env::var_os("LAZY_CACHE_TEST_ROOT") {
        assert_eq!(cache::directory(), Some(PathBuf::from(path).join("lazy-vol3")));
        return;
    }
    let root = Scratch::new();
    let status = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "windows_cache_falls_back_to_localappdata"])
        .env_remove("XDG_CACHE_HOME")
        .env_remove("HOME")
        .env("LOCALAPPDATA", &root.0)
        .env("LAZY_CACHE_TEST_ROOT", &root.0)
        .status().unwrap();
    assert!(status.success());
}
