//! Render the currently selected options or a viewport over the stored grid.

use ratatui::{
    Frame,
    layout::{Constraint, Margin, Rect},
    style::{Color, Style, Stylize},
    text::{Line, Span},
    widgets::{Block, Borders, Paragraph, Row, Table, Wrap},
};

use crate::framework::context::ConfigValue;
use crate::framework::plugins::{OperatingSystem, RequirementKind};
use crate::framework::renderers::{TreeGrid, Truncation};

use super::{
    app::{App, Focus, Tab},
    form::FormField,
    layout::{self, top},
    worker::RunEvent,
};

const ACCENT: Color = Color::Cyan;

impl App {
    pub(super) fn draw(&mut self, frame: &mut Frame) {
        let areas = layout::split(frame.area());
        let image = self
            .startup
            .image
            .file_name()
            .unwrap_or(self.startup.image.as_os_str())
            .to_string_lossy();
        let status_color = if self.startup.has_symbols {
            Color::Green
        } else {
            Color::Yellow
        };
        frame.render_widget(
            Paragraph::new(vec![
                Line::from(vec!["lazy-vol3  ".bold().fg(ACCENT), Span::raw(image)]),
                Line::from(vec![
                    Span::raw(self.startup.os_label().to_owned()),
                    "  ·  ".into(),
                    self.startup.status().fg(status_color),
                ]),
                Line::raw("Tab focus   F5/x run   i image   r retry symbols   q quit"),
            ]),
            areas.header,
        );

        let borders = if areas.plugins.x < areas.work.x {
            Borders::LEFT
        } else {
            Borders::TOP
        };
        frame.render_widget(
            Block::new()
                .borders(borders)
                .border_style(Style::new().fg(ACCENT)),
            areas.divider,
        );
        self.draw_plugins(frame, areas.plugins.inner(Margin::new(1, 0)));
        let work = areas.work.inner(Margin::new(1, 0));
        if self.details_open || self.opening() {
            let (title, details) = top(work, 1);
            frame.render_widget(Paragraph::new("Image & symbols".bold().fg(ACCENT)), title);
            let text = self.startup.details();
            // Scroll by logical lines so a resize never repositions the selected note.
            self.details_scroll = self
                .details_scroll
                .min(text.lines().count().saturating_sub(1) as u16);
            frame.render_widget(
                Paragraph::new(
                    text.lines()
                        .skip(usize::from(self.details_scroll))
                        .collect::<Vec<_>>()
                        .join("\n"),
                )
                .wrap(Wrap { trim: false }),
                details,
            );
        } else {
            let (tabs, body) = top(work, 1);
            let selected_tab = |tab, title| {
                if self.tab == tab {
                    Span::styled(title, selected(self.focus == Focus::Tabs))
                } else {
                    Span::raw(title)
                }
            };
            frame.render_widget(
                Paragraph::new(Line::from(vec![
                    selected_tab(
                        Tab::Options,
                        if self.tab == Tab::Options {
                            "▌Options"
                        } else {
                            " Options"
                        },
                    ),
                    "   ".into(),
                    selected_tab(
                        Tab::Results,
                        if self.tab == Tab::Results {
                            "▌Results"
                        } else {
                            " Results"
                        },
                    ),
                ])),
                tabs,
            );
            let (name, body) = top(body, 1);
            if let Some(plugin) = self.plugins.selected() {
                frame.render_widget(Paragraph::new(plugin.name().bold()), name);
                match self.tab {
                    Tab::Options => self.draw_options(frame, body),
                    Tab::Results => self.draw_results(frame, body),
                }
            } else {
                frame.render_widget(Paragraph::new("No matching plugin"), body);
            }
        }

        let help = if self.quit_requested {
            "Quit pending · waiting for the plugin to finish writing"
        } else if self.draft.is_some() {
            "Enter save   Esc cancel   Ctrl+U clear   Ctrl+C quit"
        } else if self.searching {
            "Type to filter   ↑/↓ select   Enter finish   Ctrl+U clear"
        } else if self.details_open {
            "↑/↓ scroll   i/Esc back   r retry symbols   q quit"
        } else if self.opening() {
            "q / Ctrl+C quit"
        } else if self.worker.is_busy() {
            "Running plugin · selection locked   q quit after run"
        } else {
            match (self.focus, self.tab) {
                (Focus::Plugins, _) => "/ filter plugins   ↑/↓ or j/k select   Enter options",
                (Focus::Tabs, _) => "←/→ switch tabs   Enter focus pane",
                (Focus::Body, Tab::Options) => {
                    "↑/↓ or j/k select field   Enter edit or cycle   F5/x run"
                }
                (Focus::Body, Tab::Results) => {
                    "↑/↓ rows   ←/→ columns   PgUp/PgDn page   Home reset"
                }
            }
        };
        frame.render_widget(
            Paragraph::new(help).style(Style::new().fg(ACCENT)),
            areas.status,
        );
    }

    fn draw_plugins(&mut self, frame: &mut Frame, area: Rect) {
        let (head, list) = top(area, 2);
        let label = if self.focus == Focus::Plugins {
            "▌ Plugins"
        } else {
            "  Plugins"
        };
        let query = if self.plugins.query.is_empty() && !self.searching {
            "Filter plugins"
        } else {
            &self.plugins.query
        };
        let prompt = if self.searching {
            format!("/ {query}▏")
        } else {
            format!("/ {query}")
        };
        frame.render_widget(
            Paragraph::new(vec![
                Line::styled(label, selected(self.focus == Focus::Plugins)),
                Line::raw(prompt),
            ]),
            head,
        );
        let height = usize::from(list.height);
        follow(
            &mut self.plugins.offset,
            self.plugins.cursor,
            height,
            self.plugins.visible.len(),
        );
        let mut lines: Vec<_> = self
            .plugins
            .visible
            .iter()
            .enumerate()
            .skip(self.plugins.offset)
            .take(height)
            .map(|(index, plugin)| {
                item(
                    index == self.plugins.cursor,
                    self.focus == Focus::Plugins,
                    plugin.name(),
                )
            })
            .collect();
        if lines.is_empty() && !self.opening() {
            lines.push(Line::raw("  No matches"));
        }
        frame.render_widget(Paragraph::new(lines), list);
    }

    fn draw_options(&mut self, frame: &mut Frame, area: Rect) {
        let Some(plugin) = self.plugins.selected() else {
            return;
        };
        let kernel_required = (plugin.operating_system() != OperatingSystem::Any
            && plugin.needs_kernel())
            || plugin
                .requirements()
                .iter()
                .any(|req| req.kind == RequirementKind::Kernel && !req.optional);
        let (plugin_info, mut area) = top(area, 1);
        frame.render_widget(Paragraph::new(plugin.description()), plugin_info);
        if kernel_required && !self.startup.has_symbols {
            let (message, rest) = top(area, 1);
            frame.render_widget(
                Paragraph::new("Kernel symbols required · r retry, i details").yellow(),
                message,
            );
            area = rest;
        }
        if let Some(RunEvent::Failed(error)) = &self.result {
            let (message, rest) = top(area, 1);
            frame.render_widget(Paragraph::new(error.to_string()).yellow(), message);
            area = rest;
        }

        let (list, detail) = top(area, area.height.saturating_sub(2).max(1));
        let height = usize::from(list.height);
        follow(
            &mut self.option_offset,
            self.option,
            height,
            self.fields.len() + 1,
        );
        let lines: Vec<_> = self
            .fields
            .iter()
            .map(field_label)
            .chain(std::iter::once(format!(
                "Output directory  {}",
                self.output_dir.display()
            )))
            .enumerate()
            .skip(self.option_offset)
            .take(height)
            .map(|(index, text)| item(index == self.option, self.focus == Focus::Body, text))
            .collect();
        frame.render_widget(Paragraph::new(lines), list);
        if let Some(draft) = &self.draft {
            let line = Line::raw(format!("> {draft}▏"));
            let scroll = line.width().saturating_sub(usize::from(detail.width));
            frame.render_widget(
                Paragraph::new(line).scroll((0, u16::try_from(scroll).unwrap_or(u16::MAX))),
                detail,
            );
        } else if let Some(field) = self.fields.get(self.option) {
            let hint = match &field.kind {
                RequirementKind::Bool => " · Enter toggles".into(),
                RequirementKind::Choice(values) => {
                    format!(" · Enter cycles {}", values.join(" / "))
                }
                RequirementKind::List(_) => " · comma-separated".into(),
                RequirementKind::Bytes => " · hex bytes".into(),
                RequirementKind::Int => " · decimal or 0x hex".into(),
                _ => String::new(),
            };
            frame.render_widget(
                Paragraph::new(format!("{}{hint}", field.description)).wrap(Wrap { trim: true }),
                detail,
            );
        } else {
            frame.render_widget(
                Paragraph::new("Existing folder for files written by any plugin")
                    .wrap(Wrap { trim: true }),
                detail,
            );
        }
    }

    fn draw_results(&self, frame: &mut Frame, area: Rect) {
        match &self.result {
            Some(RunEvent::Done(grid)) => {
                let state = if let Some(failure) = grid.failure() {
                    format!("Incomplete · {failure}")
                } else if grid.aborted() {
                    "Plugin stopped before completion".to_string()
                } else if grid.truncation() != Truncation::None {
                    "Incomplete results".into()
                } else {
                    format!("{} rows", grid.len())
                };
                let status_rows = if self.worker.diagnostic().is_some() {
                    2
                } else {
                    1
                };
                let (summary, table) = top(area, status_rows);
                let mut lines = vec![Line::raw(state)];
                if let Some(diagnostic) = self.worker.diagnostic() {
                    lines.push(Line::raw(diagnostic).yellow());
                }
                frame.render_widget(Paragraph::new(lines), summary);
                draw_grid(frame, table, grid, self.result_row, self.result_column);
            }
            Some(RunEvent::Failed(error)) => frame.render_widget(
                Paragraph::new(error.to_string())
                    .yellow()
                    .wrap(Wrap { trim: true }),
                area,
            ),
            None if self.worker.is_busy() => {
                frame.render_widget(Paragraph::new("Running plugin…"), area)
            }
            None => frame.render_widget(Paragraph::new("F5 or x to run this plugin"), area),
        }
    }
}

fn selected(focused: bool) -> Style {
    let style = Style::new().fg(ACCENT).bold();
    if focused { style.reversed() } else { style }
}

fn item<'a>(active: bool, focused: bool, text: impl Into<Span<'a>>) -> Line<'a> {
    let marker = if active { "▌ " } else { "  " };
    let style = if active {
        selected(focused)
    } else {
        Style::default()
    };
    Line::from(vec![marker.into(), text.into()]).style(style)
}

fn follow(offset: &mut usize, cursor: usize, height: usize, len: usize) {
    let height = height.max(1);
    *offset = (*offset).clamp(cursor.saturating_add(1).saturating_sub(height), cursor);
    *offset = (*offset).min(len.saturating_sub(height));
}

fn field_label(field: &FormField) -> String {
    let value = if !field.value.is_empty() {
        field.value.clone()
    } else if let Some(default) = &field.default {
        format!("{} (default)", default_text(default))
    } else if field.optional {
        "—".into()
    } else {
        "required".into()
    };
    format!("--{}  {value}", field.name)
}

fn default_text(value: &ConfigValue) -> String {
    match value {
        ConfigValue::Int(value) => value.to_string(),
        ConfigValue::Str(value) => value.clone(),
        ConfigValue::Bool(value) => value.to_string(),
        ConfigValue::Bytes(value) => hex::encode(value),
        ConfigValue::List(values) => values
            .iter()
            .map(default_text)
            .collect::<Vec<_>>()
            .join(", "),
    }
}

fn draw_grid(frame: &mut Frame, area: Rect, grid: &TreeGrid, top_row: usize, left_column: usize) {
    let visible = (usize::from(area.width) / 20).max(1);
    let columns = grid.columns().iter().skip(left_column).take(visible);
    let count = columns.len();
    if count == 0 {
        return;
    }
    let header = Row::new(columns.map(|column| column.name.as_str()))
        .fg(ACCENT)
        .bold();
    let rows = grid
        .rows()
        .iter()
        .skip(top_row)
        .take(usize::from(area.height.saturating_sub(1)))
        .map(|row| {
            Row::new(
                row.values
                    .iter()
                    .enumerate()
                    .skip(left_column)
                    .take(count)
                    .map(|(column, value)| {
                        let text = value.to_string();
                        let mut lines = text.lines();
                        let first = lines.find(|line| !line.is_empty()).unwrap_or_default();
                        let more = if lines.next().is_some() { "…" } else { "" };
                        if column == 0 && row.depth > 0 {
                            format!(
                                "{}↳ {first}{more}",
                                " ".repeat(row.depth.saturating_sub(1).min(8))
                            )
                        } else {
                            format!("{first}{more}")
                        }
                    }),
            )
        });
    frame.render_widget(
        Table::new(rows, vec![Constraint::Fill(1); count]).header(header),
        area,
    );
}
