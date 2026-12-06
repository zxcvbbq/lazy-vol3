//! The terminal workspace: plugin list, options forms and result grid.

pub mod app;
pub mod form;
pub mod layout;
pub mod results;
pub mod worker;

mod plugin_list;
mod startup;
mod view;

pub use app::{launch, run};
