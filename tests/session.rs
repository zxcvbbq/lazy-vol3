use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::PathBuf;
use std::sync::Arc;
use std::{fs, process, time::SystemTime};

use base64::{Engine, engine::general_purpose::STANDARD};
use clap::Parser;
use lazy_vol3::app::{Launch, open};
use lazy_vol3::error::{Result, VolatilityError};
use lazy_vol3::framework::automagic::{symbol_finder::BannerIndex, windows};
use lazy_vol3::framework::context::{ConfigValue, Configuration, Context};
use lazy_vol3::framework::layers::physical::BufferLayer;
use lazy_vol3::framework::plugins::{OperatingSystem, Plugin, PluginRegistry, Requirement};
use lazy_vol3::framework::renderers::{Column, TreeGrid};
use lazy_vol3::framework::symbols::intermed::{file_url, SymbolFinder, SymbolLocation};

struct Scratch(PathBuf);

impl Scratch {
    fn new() -> Self {
        let stamp = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .unwrap();
        let path = std::env::temp_dir().join(format!(
            "lazy-session-{}-{}",
            process::id(),
            stamp.as_nanos()
        ));
        fs::create_dir(&path).unwrap();
        Self(path)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn windows_paths_and_flags_parse() {
    let image = r"E:\Memory Cases\evidence.raw";
    let custom = r"C:\Symbol Packs\Windows";
    let launch =
        Launch::try_parse_from(["lazy-vol3", image, "--custom", custom, "--offline"]).unwrap();
    assert_eq!(launch.image, PathBuf::from(image));
    assert_eq!(launch.custom, Some(PathBuf::from(custom)));
    assert!(launch.offline);
    let help = Launch::try_parse_from(["lazy-vol3", "--help"])
        .unwrap_err()
        .to_string();
    assert!(help.contains("--custom") && help.contains("--offline"));
}

#[test]
fn unknown_capture_reuses_its_physical_layer_and_exposes_generic_plugins() {
    let root = Scratch::new();
    let image = root.0.join("unknown capture.raw");
    fs::write(&image, [0; 8192]).unwrap();
    let session = open(Launch {
        image,
        custom: None,
        offline: true,
    })
    .unwrap();
    let registry = PluginRegistry::new();
    assert_eq!(session.result().operating_system, OperatingSystem::Any);
    let plugins = session.plugins_for(&registry);
    assert!(
        plugins
            .iter()
            .all(|plugin| plugin.operating_system() == OperatingSystem::Any)
    );
    let banners = plugins
        .iter()
        .find(|plugin| plugin.name() == "banners.Banners")
        .unwrap();
    let layers = &session.context().layers;
    let physical_name = &session.result().physical_layer;
    let physical = layers.get(physical_name).unwrap();
    let count = layers.names().len();
    for _ in 0..2 {
        assert!(session.run(banners.as_ref(), &[]).unwrap().is_empty());
        assert_eq!(layers.names().len(), count);
        assert!(std::sync::Arc::ptr_eq(
            &physical,
            &layers.get(physical_name).unwrap()
        ));
    }
    let regex = registry.get("regexscan.RegExScan").unwrap();
    assert!(session.run(regex.as_ref(), &[("pattern".into(), "absent".into())]).unwrap().is_empty());
    let windows = registry.get("windows.pslist.PsList").unwrap();
    assert!(session.run(windows.as_ref(), &[]).is_err());
    assert!(
        session
            .run(banners.as_ref(), &[("not_an_option".into(), "1".into())])
            .is_err()
    );
}

enum LeavingLayer {
    Success,
    Error,
    Panic,
}

impl Plugin for LeavingLayer {
    fn name(&self) -> &'static str {
        "tests.leaving"
    }
    fn description(&self) -> &'static str {
        "Registers temporary layers"
    }
    fn requirements(&self) -> Vec<Requirement> {
        Vec::new()
    }
    fn columns(&self) -> Vec<Column> {
        Vec::new()
    }
    fn run(&self, context: Arc<Context>, config: &Configuration) -> Result<TreeGrid> {
        let capture = config.get_string("physical_layer").unwrap();
        context.layers.rename(&capture, "capture_copy");
        context
            .layers
            .add(Arc::new(BufferLayer::new("hive_dead", vec![0; 8])));
        match self {
            Self::Success => Ok(TreeGrid::new(Vec::new())),
            Self::Error => Err(VolatilityError::Other("test plugin error".into())),
            Self::Panic => panic!("test plugin unwind"),
        }
    }
}

#[test]
fn a_run_does_not_leave_its_layers_for_the_next() {
    let root = Scratch::new();
    let image = root.0.join("capture.raw");
    fs::write(&image, [0; 8192]).unwrap();
    let session = open(Launch {
        image,
        custom: None,
        offline: true,
    })
    .unwrap();
    let layers = &session.context().layers;
    let names = layers.names();
    let physical = &session.result().physical_layer;
    let original = layers.get(physical).unwrap();
    let check_layers = || {
        assert_eq!(layers.names(), names);
        assert!(Arc::ptr_eq(&layers.get(physical).unwrap(), &original));
    };

    session.run(&LeavingLayer::Success, &[]).unwrap();
    check_layers();
    assert!(session.run(&LeavingLayer::Error, &[]).is_err());
    check_layers();
    assert!(catch_unwind(AssertUnwindSafe(|| session.run(&LeavingLayer::Panic, &[]))).is_err());
    check_layers();
    session.run(&LeavingLayer::Success, &[]).unwrap();
    check_layers();
}

#[test]
fn reopening_linux_loads_a_generated_isf_beside_the_capture() {
    use lazy_vol3::app::Session;
    use lazy_vol3::framework::automagic::OpenPhase;
    use sha2::{Digest, Sha256};

    let root = Scratch::new();
    let image = root.0.join("capture.raw");
    let banner = "Linux version 6.71.19-lazy-session #1 SMP";
    let mut capture = vec![0; 0x6000];
    capture[0x4000..0x4000 + banner.len()].copy_from_slice(banner.as_bytes());
    capture[0x2004..0x200d].copy_from_slice(b"swapper/0");
    fs::write(&image, capture).unwrap();

    let hash = hex::encode(Sha256::digest(banner));
    let output = root.0.join(format!("lazy-vol3-linux-{hash}.json.xz"));
    let value = serde_json::json!({
        "base_types": {"int": {"kind": "int", "size": 4, "signed": true, "endian": "little"}},
        "user_types": {"task_struct": {"kind": "struct", "size": 20, "fields": {
            "pid": {"offset": 0, "type": {"kind": "base", "name": "int"}},
            "comm": {"offset": 4, "type": {"kind": "base", "name": "int"}}
        }}},
        "symbols": {
            "linux_banner": {"address": 0xffff_ffff_8000_4000_u64, "constant_data": STANDARD.encode(banner)},
            "init_task": {"address": 0xffff_ffff_8000_2000_u64},
            "init_top_pgt": {"address": 0xffff_ffff_8000_3000_u64}
        }
    });
    let mut packed = xz2::write::XzEncoder::new(fs::File::create(&output).unwrap(), 1);
    serde_json::to_writer(&mut packed, &value).unwrap();
    packed.finish().unwrap();

    let session = Session::open_with_progress(Launch { image, custom: None, offline: true }, |phase| {
        assert!(!matches!(phase, OpenPhase::BuildingLinuxSymbols(_)));
    }).unwrap();
    assert_eq!(session.result().operating_system, OperatingSystem::Linux);
    assert!(session.result().kernel_module.is_some(), "{:?}", session.result().notes);
}

#[test]
fn symbols_flag_is_headless_and_reuses_a_matching_file() {
    use sha2::{Digest, Sha256};

    let root = Scratch::new();
    let image = root.0.join("capture.raw");
    let banner = "Linux version 6.71.19-lazy-headless #1 SMP";
    let mut capture = vec![0; 0x6000];
    capture[0x4000..0x4000 + banner.len()].copy_from_slice(banner.as_bytes());
    fs::write(&image, capture).unwrap();
    let run = |name: &str| {
        process::Command::new(env!("CARGO_BIN_EXE_lazy-vol3"))
            .current_dir(&root.0)
            .args([name, "--symbols", "--offline"])
            .output()
            .unwrap()
    };

    let failed = run("capture.raw");
    assert_eq!(failed.status.code(), Some(2), "{failed:?}");
    assert!(!failed.stderr.is_empty());
    assert!(!failed.stdout.contains(&0x1b) && !failed.stderr.contains(&0x1b));
    assert_eq!(fs::read_dir(&root.0).unwrap().count(), 1);

    let hash = hex::encode(Sha256::digest(banner));
    let output = root.0.join(format!("lazy-vol3-linux-{hash}.json.xz"));
    let value = serde_json::json!({
        "base_types": {"int": {"kind": "int", "size": 4, "signed": true, "endian": "little"}},
        "user_types": {"task_struct": {"kind": "struct", "size": 20, "fields": {
            "pid": {"offset": 0, "type": {"kind": "base", "name": "int"}}
        }}},
        "symbols": {
            "linux_banner": {"address": 0xffff_ffff_8000_4000_u64, "constant_data": STANDARD.encode(banner)},
            "init_task": {"address": 0xffff_ffff_8000_2000_u64},
            "init_top_pgt": {"address": 0xffff_ffff_8000_3000_u64}
        }
    });
    let mut packed = xz2::write::XzEncoder::new(fs::File::create(&output).unwrap(), 1);
    serde_json::to_writer(&mut packed, &value).unwrap();
    packed.finish().unwrap();

    fs::write(root.0.join("other.raw"), [0; 0x4000]).unwrap();
    let original_time = fs::metadata(&output).unwrap().modified().unwrap();
    for name in ["capture.raw", "other.raw"] {
        let result = run(name);
        assert!(result.status.success(), "{result:?}");
        assert!(result.stdout.is_empty() && result.stderr.is_empty());
    }
    assert_eq!(
        fs::metadata(&output).unwrap().modified().unwrap(),
        original_time
    );
    assert_eq!(fs::read_dir(&root.0).unwrap().count(), 3);
}

#[test]
fn custom_must_be_an_existing_directory() {
    let root = Scratch::new();
    let image = root.0.join("capture.raw");
    fs::write(&image, [0; 8192]).unwrap();
    for custom in [root.0.join("missing"), image.clone()] {
        let result = open(Launch {
            image: image.clone(),
            custom: Some(custom.clone()),
            offline: true,
        });
        let Err(error) = result else {
            panic!("accepted {}", custom.display())
        };
        assert!(error.to_string().contains("--custom"));
    }
}

#[test]
fn loose_custom_isf_wins_over_a_differently_named_banner_and_named_pdb() {
    let root = Scratch::new();
    let custom = root.0.join("custom");
    let defaults = root.0.join("defaults");
    for folder in [
        &custom,
        &defaults.join("linux"),
        &defaults.join("windows/ntkrnlmp.pdb"),
    ] {
        fs::create_dir_all(folder).unwrap();
    }
    let banner = "Linux version 9.31.46-lazy-session";
    let isf = serde_json::json!({"symbols": {"linux_banner": {
        "address": 0, "constant_data": STANDARD.encode(banner)
    }}})
    .to_string();
    let wanted = custom.join("z-local.json");
    fs::write(&wanted, &isf).unwrap();
    fs::write(defaults.join("linux/a-default.json"), &isf).unwrap();
    let pdb = custom.join("TESTGUID1.json");
    fs::write(&pdb, "{}").unwrap();
    fs::write(defaults.join("windows/ntkrnlmp.pdb/TESTGUID1.json"), "{}").unwrap();
    let mut finder = SymbolFinder::new(vec![defaults.clone()]);
    finder.add_custom_path(custom.clone());
    assert_eq!(
        BannerIndex::build(&finder, "linux").lookup(banner),
        Some(&SymbolLocation::File(wanted.clone()))
    );
    // The PDB-named file resolves from the custom folder, which is also
    // searched as a loose-symbol folder.
    assert_eq!(
        finder.find("windows/ntkrnlmp.pdb", "TESTGUID1"),
        Some(SymbolLocation::File(custom.join("TESTGUID1.json")))
    );
    let listed = finder.list("");
    assert!(
        listed
            .iter()
            .any(|(_, location)| location == &SymbolLocation::File(wanted.clone()))
    );
}

#[test]
fn same_isf_filename_can_describe_different_kernel_banners() {
    let root = Scratch::new();
    let custom = root.0.join("custom");
    let defaults = root.0.join("defaults");
    fs::create_dir(&custom).unwrap();
    fs::create_dir_all(defaults.join("linux")).unwrap();
    let mut finder = SymbolFinder::new(vec![defaults.clone()]);
    finder.add_custom_path(custom.clone());
    let custom_banner = "Linux version 9.31.46-lazy-custom";
    let default_banner = "Linux version 9.31.46-lazy-default";
    let custom_isf = custom.join("vmlinux.json");
    let default_isf = defaults.join("linux/vmlinux.json");
    for (path, banner) in [(&custom_isf, custom_banner), (&default_isf, default_banner)] {
        let isf = serde_json::json!({"symbols": {"linux_banner": {
            "address": 0, "constant_data": STANDARD.encode(banner)
        }}});
        fs::write(path, isf.to_string()).unwrap();
    }
    let index = BannerIndex::build(&finder, "linux");
    assert_eq!(index.lookup(custom_banner), Some(&SymbolLocation::File(custom_isf)));
    assert_eq!(index.lookup(default_banner), Some(&SymbolLocation::File(default_isf)));
}

#[test]
fn windows_uses_default_isf_when_custom_candidate_is_unreadable() {
    let root = Scratch::new();
    let custom = root.0.join("custom");
    let defaults = root.0.join("defaults");
    let directory = defaults.join("windows/ntkrnlmp.pdb");
    fs::create_dir(&custom).unwrap();
    fs::create_dir_all(&directory).unwrap();
    let filename = "00000000000000000000000000000000-1.json";
    fs::write(custom.join(filename), "invalid JSON").unwrap();
    let wanted = directory.join(filename);
    fs::write(&wanted, r#"{"symbols":{"PsActiveProcessHead":{"address":256}}}"#).unwrap();
    let mut finder = SymbolFinder::new(vec![defaults]);
    finder.add_custom_path(custom);

    let context = Arc::new(Context::new());
    let mut memory = vec![0u8; 0x5000];
    // x86 page directory with the expected self-reference and a mapping from
    // the fixed kernel address 0x80003000 to the synthetic PE at 0x3000.
    memory[0x1000..0x1004].copy_from_slice(&0x83u32.to_le_bytes()); // x86 large-page entry
    memory[0x1c00..0x1c04].copy_from_slice(&0x1001u32.to_le_bytes());
    memory[0x1800..0x1804].copy_from_slice(&0x2003u32.to_le_bytes());
    memory[0x200c..0x2010].copy_from_slice(&0x3003u32.to_le_bytes());
    memory[0x3000..0x3002].copy_from_slice(b"MZ");
    memory[0x3100..0x3104].copy_from_slice(b"RSDS");
    memory[0x3114..0x3118].copy_from_slice(&1u32.to_le_bytes());
    memory[0x3118..0x3125].copy_from_slice(b"ntkrnlmp.pdb\0");
    context.layers.add(Arc::new(BufferLayer::new("physical", memory)));
    context.config.set("automagic.declared_dtb", ConfigValue::Int(0x1000));
    context.config.set("automagic.offline", ConfigValue::Bool(true));
    let detected = windows::detect(&context, "physical", &finder).unwrap().unwrap();
    let module_name = detected.module_name.unwrap_or_else(|| panic!("{:?}", detected.note));
    let module = context.module(&module_name).unwrap();
    let table = context.symbol_space.table(&module.symbol_table_name).unwrap();
    assert_eq!(table.source(), Some(file_url(&wanted)));
}
