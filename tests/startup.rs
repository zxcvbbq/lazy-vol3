use std::{fs, sync::Arc};

use lazy_vol3::app::{Launch, Session, reload_symbols};
use lazy_vol3::framework::automagic::OpenPhase;
use lazy_vol3::framework::plugins::{OperatingSystem, PluginRegistry};

#[test]
fn banner_without_symbols_still_selects_the_os_and_retries_over_the_same_layer() {
    let image = std::env::temp_dir().join(format!("lazy-ui-banner-{}.raw", std::process::id()));
    let banner = b"Linux version 9.123.456-lazy-ui (fixture@invalid) #1 SMP\0";
    let mut bytes = vec![0; 8192];
    bytes[128..128 + banner.len()].copy_from_slice(banner);
    fs::write(&image, bytes).unwrap();
    let mut phases = Vec::new();
    let mut session = Session::open_with_progress(
        Launch {
            image: image.clone(),
            custom: None,
            offline: true,
        },
        |phase| phases.push(phase),
    )
    .unwrap();
    assert_eq!(phases.first(), Some(&OpenPhase::Stacking));
    assert!(phases.contains(&OpenPhase::Probing(OperatingSystem::Linux)));
    assert_eq!(session.result().operating_system, OperatingSystem::Linux);
    assert!(session.result().kernel_module.is_none());
    let plugins = session.plugins_for(&PluginRegistry::new());
    for expected in ["linux.pslist.PsList", "banners.Banners"] {
        assert!(plugins.iter().any(|plugin| plugin.name() == expected));
    }
    let physical = session
        .context()
        .layers
        .get(&session.result().physical_layer)
        .unwrap();
    assert!(reload_symbols(&mut session).is_err());
    assert!(Arc::ptr_eq(
        &physical,
        &session
            .context()
            .layers
            .get(&session.result().physical_layer)
            .unwrap()
    ));
    drop(physical);
    drop(session);
    fs::remove_file(image).unwrap();
}

#[test]
fn unknown_capture_lists_only_any_plugins() {
    let image = std::env::temp_dir().join(format!("lazy-ui-unknown-{}.raw", std::process::id()));
    fs::write(&image, [0; 8192]).unwrap();
    let session = Session::open(Launch {
        image: image.clone(),
        custom: None,
        offline: true,
    })
    .unwrap();
    assert_eq!(session.result().operating_system, OperatingSystem::Any);
    let plugins = session.plugins_for(&PluginRegistry::new());
    assert!(!plugins.is_empty());
    assert!(
        plugins
            .iter()
            .all(|plugin| plugin.operating_system() == OperatingSystem::Any)
    );
    drop(session);
    fs::remove_file(image).unwrap();
}
