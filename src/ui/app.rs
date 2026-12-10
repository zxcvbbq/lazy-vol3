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
use crate::framework::renderers::export::ExportFormat;
use crate::{Result, VolatilityError};

use super::{
    form,
    plugin_list::PluginList,
    results::Results,
    startup::Startup,
    view::GridView,
    worker::{Job, RunEvent, RunRequest, Worker},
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

pub(super) enum ExportPrompt {
    Format(usize),
    Path(ExportFormat, String),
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
    pub(super) results: Results,
    pub(super) result_error: Option<VolatilityError>,
    pub(super) export_prompt: Option<ExportPrompt>,
    pub(super) export_job: Option<Job<Result<PathBuf>>>,
    pub(super) export_status: Option<Result<PathBuf>>,
    pub(super) grid_view: GridView,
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
            results: Results::default(),
            result_error: None,
            export_prompt: None,
            export_job: None,
            export_status: None,
            grid_view: GridView::default(),
            quit_requested: false,
        })
    }

    fn use_session(&mut self, session: Session) {
        if self.plugins.replace(session.plugins_for(&self.registry)) {
            self.selection_changed();
        }
        if !self.startup.has_symbols {
            if !self.editing_text() {
                self.details_open = true;
                self.details_scroll = 0;
            }
        } else if matches!(
            &self.result_error,
            Some(VolatilityError::Unsatisfied(missing))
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
        self.draft = None;
        self.clear_result();
    }

    fn clear_result(&mut self) {
        self.results.clear();
        self.result_error = None;
        self.export_prompt = None;
        self.export_status = None;
        self.grid_view = GridView::default();
    }

    fn editing_text(&self) -> bool {
        self.searching
            || self.draft.is_some()
            || self.grid_view.editing
            || matches!(self.export_prompt, Some(ExportPrompt::Path(..)))
    }

    pub(super) fn busy(&self) -> bool {
        self.worker.is_busy() || self.export_job.is_some()
    }

    fn start_run(&mut self) {
        if self.busy() {
            return;
        }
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

    fn export_key(&mut self, mut prompt: ExportPrompt, key: KeyEvent) {
        use KeyCode::*;
        match key.code {
            Esc => return,
            Enter => {
                match prompt {
                    ExportPrompt::Format(index) => {
                        let format = ExportFormat::AVAILABLE[index];
                        let (_, extension) = format.label_and_extension();
                        self.export_prompt =
                            Some(ExportPrompt::Path(format, format!("results.{extension}")));
                    }
                    ExportPrompt::Path(format, text) => {
                        if let Some(grid) = self.results.shared_grid() {
                            self.export_job = Some(Job::start(move || {
                                let path = PathBuf::from(text);
                                format.save(&grid, &path)?;
                                Ok(path)
                            }));
                        }
                    }
                }
                return;
            }
            _ => {}
        }
        match &mut prompt {
            ExportPrompt::Format(index) => match key.code {
                Down | Right | Char('j' | 'l') => {
                    *index = (*index + 1).min(ExportFormat::AVAILABLE.len() - 1)
                }
                Up | Left | Char('k' | 'h') => *index = index.saturating_sub(1),
                _ => {}
            },
            ExportPrompt::Path(_, text) => edit(text, key),
        }
        self.export_prompt = Some(prompt);
    }

    fn retry(&mut self) {
        if self.busy() || self.startup.has_symbols {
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
            match result {
                RunEvent::Done(grid) => {
                    self.results.replace(grid);
                    self.grid_view = GridView::default();
                }
                RunEvent::Failed(error) => self.result_error = Some(error),
            }
            redraw = true;
        }
        if self.export_job.as_ref().is_some_and(Job::is_finished) {
            self.export_status = self
                .export_job
                .take()
                .map(|job| job.join().and_then(|result| result));
            if self.export_status.as_ref().is_some_and(Result::is_err) {
                self.quit_requested = false;
            }
            redraw = true;
        }
        if self.results.poll() {
            self.grid_view.reset_rows();
            redraw = true;
        }
        Ok(redraw)
    }

    fn can_exit(&self) -> bool {
        self.quit_requested && !self.busy() && !self.startup.is_building_symbols()
    }

    fn key(&mut self, key: KeyEvent) {
        use KeyCode::*;
        let ctrl = key.modifiers.contains(KeyModifiers::CONTROL);
        if (ctrl && matches!(key.code, Char('c' | 'C')))
            || (key.code == Char('q') && !self.editing_text())
        {
            self.quit_requested = true;
        }
        if self.quit_requested {
            return;
        }
        if let Some(prompt) = self.export_prompt.take() {
            self.export_key(prompt, key);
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
        if self.grid_view.editing {
            match key.code {
                Enter | Esc | Tab => self.grid_view.editing = false,
                _ => {
                    let mut query = self.results.query().to_owned();
                    edit(&mut query, key);
                    if query != self.results.query() {
                        self.results.set_query(query);
                        self.grid_view.reset_rows();
                    }
                }
            }
            return;
        }
        let result_focus = self.focus == Focus::Body && self.tab == self::Tab::Results;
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
            _ if self.grid_view.detail.is_some() => self.grid_view.detail_key(key.code),
            Char('/') if result_focus && self.results.grid().is_some() => {
                self.grid_view.editing = true;
            }
            Char('c') if result_focus => {
                if let Some(grid) = self.results.grid() {
                    let next = self.results.scope().map_or(0, |column| column + 1);
                    self.results
                        .set_scope((next < grid.columns().len()).then_some(next));
                    self.grid_view.reset_rows();
                }
            }
            Enter if result_focus => self.grid_view.open_detail(&self.results),
            Char('e')
                if result_focus
                    && !self.busy()
                    && self.session.is_some()
                    && self.results.grid().is_some() =>
            {
                self.export_status = None;
                self.export_prompt = Some(ExportPrompt::Format(0));
            }
            Char('/') if !self.busy() && !self.opening() => {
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
            Focus::Plugins if !self.busy() && vertical != 0 => {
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
            Focus::Body => self.grid_view.navigate(&self.results, key, vertical),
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

impl Drop for App {
    fn drop(&mut self) {
        if let Some(job) = self.export_job.take() {
            let _ = job.join();
        }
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
