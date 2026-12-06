//! The filtered plugin list keeps selection by name when it can.

use std::sync::Arc;

use crate::framework::plugins::Plugin;

#[derive(Default)]
pub(super) struct PluginList {
    source: Vec<Arc<dyn Plugin>>,
    pub visible: Vec<Arc<dyn Plugin>>,
    pub query: String,
    pub cursor: usize,
    pub offset: usize,
}

impl PluginList {
    pub fn selected(&self) -> Option<&Arc<dyn Plugin>> {
        self.visible.get(self.cursor)
    }

    pub fn replace(&mut self, plugins: Vec<Arc<dyn Plugin>>) -> bool {
        self.source = plugins;
        self.filter()
    }

    pub fn filter(&mut self) -> bool {
        let previous = self.selected().map(|plugin| plugin.name());
        let query = self.query.to_ascii_lowercase();
        self.visible = self
            .source
            .iter()
            .filter(|plugin| plugin.name().to_ascii_lowercase().contains(&query))
            .cloned()
            .collect();
        self.cursor = self
            .visible
            .iter()
            .position(|plugin| Some(plugin.name()) == previous)
            .unwrap_or(0);
        previous != self.selected().map(|plugin| plugin.name())
    }

    pub fn move_by(&mut self, delta: isize) -> bool {
        let next = self
            .cursor
            .saturating_add_signed(delta)
            .min(self.visible.len().saturating_sub(1));
        let changed = self.cursor != next;
        self.cursor = next;
        changed
    }
}
