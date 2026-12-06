use std::path::PathBuf;
use std::{fs, process, time::SystemTime};

use base64::{Engine, engine::general_purpose::STANDARD};
use clap::Parser;
use lazy_vol3::app::{Launch, open};
use lazy_vol3::framework::automagic::symbol_finder::BannerIndex;
use lazy_vol3::framework::plugins::{OperatingSystem, PluginRegistry};
use lazy_vol3::framework::symbols::intermed::{SymbolFinder, SymbolLocation};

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
