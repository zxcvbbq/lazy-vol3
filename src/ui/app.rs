//! Keyboard input and job lifetimes for the terminal workspace.

use std::io::{self, stdout};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use crossterm::{
    cursor::Show,
    event::{self, Event, KeyCode, KeyEvent, KeyEventKind, KeyModifiers},
    execute,
    terminal::{EnterAlternateScreen, LeaveAlternateScreen, disable_raw_mode, enable_raw_mode},
};
use ratatui::Terminal;
use ratatui_crossterm::CrosstermBackend;

use crate::app::{Launch, Session};
use crate::framework::plugins::{PluginRegistry, RequirementKind};
use crate::{Result, VolatilityError};

use super::{
    form,
    plugin_list::PluginList,
    startup::Startup,
    worker::{RunEvent, RunRequest, Worker},
};

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Focus {
    Plugins,
    Tabs,
    Body,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Tab {
    Options,
    Results,
}

pub(super) struct App {
    registry: PluginRegistry,
    session: Option<Arc<Session>>,
    pub(super) startup: Startup,
    pub(super) plugins: PluginList,
    pub(super) focus: Focus,
    pub(super) tab: Tab,
    pub(super) searching: bool,
    pub(super) details_open: bool,
    pub(super) details_scroll: u16,
    pub(super) fields: Vec<form::FormField>,
    pub(super) output_dir: PathBuf,
    pub(super) option: usize,
    pub(super) option_offset: usize,
    pub(super) draft: Option<String>,
    pub(super) worker: Worker,
    pub(super) result: Option<RunEvent>,
    pub(super) result_row: usize,
    pub(super) result_column: usize,
    pub(super) quit_requested: bool,
}

impl App {
    fn new(startup: Startup, registry: PluginRegistry) -> Result<Self> {
        Ok(Self {
            startup,
            registry,
            session: None,
            plugins: PluginList::default(),
            focus: Focus::Plugins,
            tab: Tab::Options,
            searching: false,
            details_open: false,
            details_scroll: 0,
            fields: Vec::new(),
            output_dir: std::env::current_dir()?,
            option: 0,
            option_offset: 0,
            draft: None,
            worker: Worker::default(),
            result: None,
            result_row: 0,
            result_column: 0,
            quit_requested: false,
        })
    }

    fn use_session(&mut self, session: Session) {
        if self.plugins.replace(session.plugins_for(&self.registry)) {
            self.selection_changed();
        }
        if !self.startup.has_symbols {
            self.details_open = true;
            self.details_scroll = 0;
        } else if matches!(
            &self.result,
            Some(RunEvent::Failed(VolatilityError::Unsatisfied(missing)))
                if missing.iter().any(|requirement| requirement == "kernel")
        ) {
            self.clear_result();
        }
        self.session = Some(Arc::new(session));
    }

    fn selection_changed(&mut self) {
        self.fields = self
            .plugins
            .selected()
            .map(|plugin| form::fields(plugin.as_ref()))
            .unwrap_or_default();
        self.option = 0;
        self.option_offset = 0;
        self.clear_result();
    }

    fn clear_result(&mut self) {
        self.result = None;
        self.result_row = 0;
        self.result_column = 0;
    }

    fn start_run(&mut self) {
        let (Some(plugin), Some(session)) = (self.plugins.selected(), &self.session) else {
            return;
        };
        if self.worker.start(
            session.clone(),
            RunRequest {
                plugin: plugin.clone(),
                values: form::values(&self.fields),
                output_dir: self.output_dir.clone(),
            },
        ) {
            self.clear_result();
            self.tab = Tab::Results;
            self.focus = Focus::Body;
        }
    }

    fn retry(&mut self) {
        if self.worker.is_busy() || self.startup.has_symbols {
            return;
        }
        if let Some(session) = self.session.take() {
            match Arc::try_unwrap(session) {
                Ok(session) => self.startup.retry(session),
                Err(session) => self.session = Some(session),
            }
        }
    }

    fn tick(&mut self) -> Result<bool> {
        let mut redraw = self.startup.update();
        if let Some(opened) = self.startup.poll() {
            self.use_session(opened?);
            redraw = true;
        }
        if let Some(result) = self.worker.poll() {
            self.result = Some(result);
            redraw = true;
        }
        Ok(redraw)
    }

    fn can_exit(&self) -> bool {
        self.quit_requested && !self.worker.is_busy()
    }

    fn key(&mut self, key: KeyEvent) {
        use KeyCode::*;
        let ctrl = key.modifiers.contains(KeyModifiers::CONTROL);
        if (ctrl && matches!(key.code, Char('c' | 'C')))
            || (key.code == Char('q') && !self.searching && self.draft.is_none())
        {
            self.quit_requested = true;
        }
        if self.quit_requested {
            return;
        }
        if let Some(draft) = &mut self.draft {
            match key.code {
                Enter => {
                    let text = self.draft.take().unwrap();
                    if let Some(field) = self.fields.get_mut(self.option) {
                        field.value = text;
                    } else if text != self.output_dir.to_string_lossy() {
                        self.output_dir = text.into();
                    }
                }
                Esc => self.draft = None,
                _ => edit(draft, key),
            }
            return;
        }
        if self.searching {
            match key.code {
                Enter | Esc | Tab => self.searching = false,
                Down | Up => self.navigate(key.code),
                _ => {
                    edit(&mut self.plugins.query, key);
                    if self.plugins.filter() {
                        self.selection_changed();
                    }
                }
            }
            return;
        }
        match key.code {
            Char('i') | Esc if self.details_open => self.details_open = false,
            Char('i') => {
                self.details_open = true;
                self.details_scroll = 0;
            }
            Char('r') => self.retry(),
            _ if self.details_open => match key.code {
                Down | Char('j') => self.details_scroll = self.details_scroll.saturating_add(1),
                Up | Char('k') => self.details_scroll = self.details_scroll.saturating_sub(1),
                Home => self.details_scroll = 0,
                _ => {}
            },
            Char('/') if !self.worker.is_busy() && !self.opening() => {
                self.focus = Focus::Plugins;
                self.searching = true;
            }
            Tab | BackTab => {
                self.focus = match (self.focus, key.code) {
                    (Focus::Plugins, Tab) | (Focus::Body, BackTab) => Focus::Tabs,
                    (Focus::Tabs, Tab) | (Focus::Plugins, BackTab) => Focus::Body,
                    _ => Focus::Plugins,
                };
            }
            F(5) | Char('x') => self.start_run(),
            Enter if self.focus != Focus::Body => {
                if self.focus == Focus::Plugins {
                    self.tab = self::Tab::Options;
                }
                self.focus = Focus::Body;
            }
            Enter | Char(' ')
                if self.tab == self::Tab::Options
                    && self.focus == Focus::Body
                    && self.plugins.selected().is_some() =>
            {
                self.edit_option()
            }
            _ => self.navigate(key.code),
        }
    }

    fn navigate(&mut self, key: KeyCode) {
        use KeyCode::*;
        let vertical = match key {
            Up | Char('k') => -1,
            Down | Char('j') => 1,
            PageUp => -10,
            PageDown => 10,
            _ => 0,
        };
        match self.focus {
            Focus::Plugins if !self.worker.is_busy() && vertical != 0 => {
                if self.plugins.move_by(vertical) {
                    self.selection_changed();
                }
            }
            Focus::Tabs => match key {
                Left | Up | Char('h' | 'k') => self.tab = self::Tab::Options,
                Right | Down | Char('l' | 'j') => self.tab = self::Tab::Results,
                _ => {}
            },
            Focus::Body if self.tab == self::Tab::Options => {
                self.option = self
                    .option
                    .saturating_add_signed(vertical)
                    .min(self.fields.len());
            }
            Focus::Body => {
                if let Some(RunEvent::Done(grid)) = &self.result {
                    self.result_row = self
                        .result_row
                        .saturating_add_signed(vertical)
                        .min(grid.len().saturating_sub(1));
                    match key {
                        Left | Char('h') => {
                            self.result_column = self.result_column.saturating_sub(1)
                        }
                        Right | Char('l') => {
                            self.result_column =
                                (self.result_column + 1).min(grid.columns().len().saturating_sub(1))
                        }
                        Home => {
                            self.result_row = 0;
                            self.result_column = 0;
                        }
                        _ => {}
                    }
                }
            }
            _ => {}
        }
    }

    fn edit_option(&mut self) {
        let Some(field) = self.fields.get_mut(self.option) else {
            self.draft = Some(self.output_dir.to_string_lossy().into_owned());
            return;
        };
        match &field.kind {
            RequirementKind::Bool => {
                let current = if field.value.is_empty() {
                    field
                        .default
                        .as_ref()
                        .and_then(|value| value.as_bool())
                        .unwrap_or(false)
                } else {
                    field.value == "true"
                };
                field.value = (!current).to_string();
            }
            RequirementKind::Choice(choices) if !choices.is_empty() => {
                let current = if field.value.is_empty() {
                    field.default.as_ref().and_then(|value| value.as_str())
                } else {
                    Some(field.value.as_str())
                };
                let next = choices
                    .iter()
                    .position(|choice| Some(choice.as_str()) == current)
                    .map_or(0, |index| (index + 1) % choices.len());
                field.value.clone_from(&choices[next]);
            }
            _ => self.draft = Some(field.value.clone()),
        }
    }

    pub(super) fn opening(&self) -> bool {
        self.startup.is_opening()
    }
}

fn edit(text: &mut String, key: KeyEvent) {
    let ctrl = key.modifiers.contains(KeyModifiers::CONTROL);
    match key.code {
        KeyCode::Char('u') if ctrl => text.clear(),
        KeyCode::Char(character) if !ctrl && !character.is_control() => text.push(character),
        KeyCode::Backspace => {
            text.pop();
        }
        _ => {}
    }
}

/// Browse a session that has already been opened.
pub fn run(session: Session, registry: PluginRegistry) -> Result<()> {
    let mut app = App::new(Startup::ready(&session), registry)?;
    app.use_session(session);
    event_loop(app)
}

/// Open the capture and resolve symbols in the background.
pub fn launch(options: Launch, registry: PluginRegistry) -> Result<()> {
    event_loop(App::new(Startup::open(options), registry)?)
}

fn event_loop(mut app: App) -> Result<()> {
    let _mode = TerminalMode::enter()?;
    let mut terminal = Terminal::new(CrosstermBackend::new(stdout()))?;
    let mut redraw = true;
    while !app.can_exit() {
        if redraw {
            terminal.draw(|frame| app.draw(frame))?;
        }
        redraw = false;
        if event::poll(Duration::from_millis(40))? {
            match event::read()? {
                Event::Key(key) if key.kind != KeyEventKind::Release => {
                    app.key(key);
                    redraw = true;
                }
                Event::Resize(..) => redraw = true,
                _ => {}
            }
        }
        // Quit during open/retry before interpreting any just-completed job.
        if !app.can_exit() {
            redraw |= app.tick()?;
        }
    }
    Ok(())
}

struct TerminalMode;

impl TerminalMode {
    fn enter() -> io::Result<Self> {
        enable_raw_mode()?;
        let mode = Self;
        execute!(stdout(), EnterAlternateScreen)?;
        Ok(mode)
    }
}

impl Drop for TerminalMode {
    fn drop(&mut self) {
        let _ = execute!(stdout(), LeaveAlternateScreen);
        let _ = execute!(stdout(), Show);
        let _ = disable_raw_mode();
    }
}

#[cfg(test)]
mod tests;
