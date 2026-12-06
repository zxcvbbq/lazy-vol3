use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use std::time::{Duration, SystemTime};
use std::{fs, process};

use base64::{Engine, engine::general_purpose::STANDARD};
use flate2::{Compression, write::GzEncoder};
use lazy_vol3::app::{Launch, Session, reload_symbols};
use lazy_vol3::framework::automagic::{DEFAULT_ISF_INDEX, RemoteIndex};
use lazy_vol3::framework::cache;
use lazy_vol3::framework::plugins::{OperatingSystem, PluginRegistry};
use lazy_vol3::framework::symbols::intermed::file_url;

const LINUX: &str = "Linux version 6.4.7-lazy-provider";
const DARWIN: &str = "Darwin Kernel Version 10.8.0: Tue Jun 7 20:40:09 PDT 2011; lazy";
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
    let isf = serde_json::json!({
        "metadata": {"format": "6.2.0"},
        "base_types": {
            "pointer": {"size": 8, "signed": false, "kind": "int", "endian": "little"},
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
            "IdlePML4": {"address": 0x4000},
            "init_task": {"address": 0xffff_ffff_8000_3000u64},
            "init_top_pgt": {"address": 0xffff_ffff_8000_4000u64},
            "linux_banner": {"address": 0, "constant_data": STANDARD.encode(banner)}
        }
    });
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
    capture(&darwin_image, DARWIN);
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
