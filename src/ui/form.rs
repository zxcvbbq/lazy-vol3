//! One editable field per user-facing plugin option.

use crate::framework::context::ConfigValue;
use crate::framework::plugins::{Plugin, RequirementKind};

#[derive(Debug, Clone)]
pub struct FormField {
    pub name: String,
    pub description: String,
    pub kind: RequirementKind,
    pub optional: bool,
    pub default: Option<ConfigValue>,
    pub value: String,
}

/// The plugin's options a user can fill in, in the order it declares them.
pub fn fields(plugin: &dyn Plugin) -> Vec<FormField> {
    plugin
        .requirements()
        .into_iter()
        .filter(|requirement| {
            !matches!(
                requirement.kind,
                RequirementKind::Kernel | RequirementKind::TranslationLayer
            )
        })
        .map(|requirement| FormField {
            name: requirement.name,
            description: requirement.description,
            kind: requirement.kind,
            optional: requirement.optional,
            default: requirement.default,
            value: String::new(),
        })
        .collect()
}

/// The fields the user filled in, ready for the engine's own parser.
pub fn values(fields: &[FormField]) -> Vec<(String, String)> {
    fields
        .iter()
        .filter(|field| !field.value.is_empty())
        .map(|field| (field.name.clone(), field.value.clone()))
        .collect()
}
