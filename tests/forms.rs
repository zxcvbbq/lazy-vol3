use lazy_vol3::cli::args::build_plugin_config;
use lazy_vol3::framework::context::ConfigValue;
use lazy_vol3::framework::plugins::{PluginRegistry, RequirementKind};
use lazy_vol3::ui::form::{fields, values};

#[test]
fn dumpfiles_form_shows_address_filter_and_ignore_case_in_requirement_order() {
    let plugin = PluginRegistry::new()
        .get("windows.dumpfiles.DumpFiles")
        .unwrap();
    let fields = fields(plugin.as_ref());
    let names: Vec<_> = fields.iter().map(|field| field.name.as_str()).collect();
    assert_eq!(
        names,
        ["pid", "virtaddr", "physaddr", "filter", "ignore-case"]
    );
    assert_eq!(fields[4].kind, RequirementKind::Bool);
}

#[test]
fn blank_integer_field_is_omitted_and_lists_use_native_parsing() {
    let registry = PluginRegistry::new();
    let dumpfiles = registry.get("windows.dumpfiles.DumpFiles").unwrap();
    let mut form = fields(dumpfiles.as_ref());
    form.iter_mut()
        .find(|field| field.name == "virtaddr")
        .unwrap()
        .value = "0x4, 8".into();
    let submitted = values(&form);
    assert!(submitted.iter().all(|(name, _)| name != "pid"));
    assert_eq!(submitted[0], ("virtaddr".into(), "0x4, 8".into()));
    let config = build_plugin_config(dumpfiles.as_ref(), &submitted).unwrap();
    assert_eq!(
        config[0].1,
        ConfigValue::List(vec![ConfigValue::Int(4), ConfigValue::Int(8)])
    );
}

#[test]
fn blank_optional_integer_with_a_default_leaves_that_default_to_the_engine() {
    let registry = PluginRegistry::new();
    let plugin = registry.get("layerwriter.LayerWriter").unwrap();
    let form = fields(plugin.as_ref());
    for option in form
        .iter()
        .filter(|field| field.kind == RequirementKind::Int)
    {
        assert!(option.value.is_empty());
    }
    assert!(values(&form).is_empty());
    let config = build_plugin_config(plugin.as_ref(), &values(&form)).unwrap();
    assert!(config.contains(&("block_size".into(), ConfigValue::Int(0x500000))));
}
