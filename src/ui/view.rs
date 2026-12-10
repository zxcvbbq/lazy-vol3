//! Render the currently selected options or a viewport over the stored grid.

use std::collections::HashMap;

use crossterm::event::KeyCode;
use ratatui::{
    Frame,
    layout::{Constraint, Margin, Rect},
    style::{Color, Style, Stylize},
    text::{Line, Span},
    widgets::{
        Block, Borders, Cell, Clear, Paragraph, Row, Scrollbar, ScrollbarState, Table, Wrap,
    },
};

use crate::framework::context::ConfigValue;
use crate::framework::plugins::{OperatingSystem, RequirementKind};
use crate::framework::renderers::{Truncation, export::ExportFormat};

use super::{
    app::{App, ExportPrompt, Focus, Tab},
    form::FormField,
    layout::{self, top},
    results::{Results, clean, preview, value_text},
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
        let image = Span::raw(clean(&image));
        let os = Span::raw(self.startup.os_label());
        let status = self.startup.status().fg(status_color);
        let tips = "Tab focus   F5/x run   i image   r retry symbols   q quit";
        let side_by_side = areas.plugins.x < areas.work.x;
        if areas.framed {
            frame.render_widget(
                Block::new()
                    .borders(Borders::ALL)
                    .title(Line::from(" lazy-vol3 ").bold().fg(ACCENT))
                    .border_style(Style::new().fg(ACCENT)),
                frame.area(),
            );
            let capture = Line::from(vec!["Capture  ".bold().fg(ACCENT), image]);
            let separator = " │ ".fg(ACCENT);
            let available = usize::from(areas.header.width);
            let status_room = available.saturating_sub(12 + separator.width());
            let mut status_spans = vec![separator.clone()];
            if os.width() + separator.width() + status.width() <= status_room {
                status_spans.extend([os, separator.clone()]);
            }
            status_spans.push(status);
            let status = Line::from(status_spans);
            let reserved = status.width().min(status_room + separator.width());
            let capture_width = capture.width().min(available - reserved) as u16;
            let capture_area = Rect {
                width: capture_width,
                ..areas.header
            };
            let status_area = Rect {
                x: capture_area.right(),
                width: areas.header.width - capture_width,
                ..areas.header
            };
            frame.render_widget(Paragraph::new(capture), capture_area);
            frame.render_widget(Paragraph::new(status), status_area);
            draw_rule(
                frame,
                areas.header_rule,
                "",
                side_by_side.then_some((areas.divider.x, "┬")),
            );
        } else {
            frame.render_widget(
                Paragraph::new(vec![
                    Line::from(vec!["lazy-vol3  ".bold().fg(ACCENT), image]),
                    Line::from(vec![os, "  ·  ".into(), status]),
                    Line::raw(tips),
                ]),
                areas.header,
            );
        }

        if areas.framed && !side_by_side {
            draw_rule(frame, areas.divider, "", None);
        } else {
            let borders = if side_by_side {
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
        }
        self.draw_plugins(frame, areas.plugins.inner(Margin::new(1, 0)));
        let work = areas.work.inner(Margin::new(1, 0));
        if self.details_open || self.opening() {
            let (title, details) = top(work, 1);
            frame.render_widget(Paragraph::new("Image & symbols".bold().fg(ACCENT)), title);
            let details_text = self.startup.details();
            let text = clean(&details_text);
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
                    Tab::Options => self.draw_options(frame, body, areas.framed),
                    Tab::Results => self.draw_results(frame, body),
                }
            } else {
                frame.render_widget(Paragraph::new("No matching plugin"), body);
            }
        }

        if let Some(prompt) = &self.export_prompt {
            draw_export_prompt(frame, work, prompt);
        }
        let controls = if areas.framed {
            let (rule, controls) = top(areas.status, 1);
            draw_rule(
                frame,
                rule,
                "── Controls ",
                side_by_side.then_some((areas.divider.x, "┴")),
            );
            controls
        } else {
            areas.status
        };
        let (context, shortcuts) = top(controls, 1);
        frame.render_widget(
            Paragraph::new(self.help(areas.framed)).style(Style::new().fg(ACCENT)),
            context,
        );
        if shortcuts.height > 0 {
            frame.render_widget(
                Paragraph::new("Tab focus │ F5/x run │ i image │ q quit │ r retry symbols")
                    .style(Style::new().fg(ACCENT)),
                shortcuts,
            );
        }
    }

    /// The key hints for whatever the user can do next.
    fn help(&self, framed: bool) -> String {
        let notice = self.export_status.as_ref().map(|result| match result {
            Ok(path) => format!("Exported {}", clean(&path.to_string_lossy())),
            Err(error) => format!("Export failed · {}", clean(&error.to_string())),
        });
        let help = if self.quit_requested && self.export_job.is_some() {
            "Quit pending · waiting for the export to finish"
        } else if self.quit_requested && self.worker.is_busy() {
            "Quit pending · waiting for the plugin to finish writing"
        } else if self.quit_requested && self.startup.is_building_symbols() {
            "Quit pending · waiting for the symbol build to finish"
        } else if let Some(prompt) = &self.export_prompt {
            match prompt {
                ExportPrompt::Format(_) => "↑/↓ choose format   Enter next   Esc cancel",
                ExportPrompt::Path(..) => "Enter save   Esc cancel   Ctrl+U clear   Ctrl+C quit",
            }
        } else if self.draft.is_some() {
            "Enter save   Esc cancel   Ctrl+U clear   Ctrl+C quit"
        } else if self.searching {
            "Type to filter   ↑/↓ select   Enter finish   Ctrl+U clear"
        } else if self.grid_view.editing {
            "Type to search   Enter/Esc finish   Ctrl+U clear"
        } else if self.details_open {
            "↑/↓ scroll   i/Esc back   r retry symbols   q quit"
        } else if self.opening() {
            "q / Ctrl+C quit"
        } else if self.export_job.is_some() {
            "Exporting results · q quit after export"
        } else if self.worker.is_busy() {
            "Running plugin · selection locked   q quit after run"
        } else if self.grid_view.detail.is_some() {
            "↑/↓ lines   ←/→ text   PgUp/PgDn page   Esc/Enter back"
        } else {
            match (self.focus, self.tab) {
                (Focus::Plugins, _) => "/ filter plugins   ↑/↓ or j/k select   Enter options",
                (Focus::Tabs, _) => "←/→ switch tabs   Enter focus pane",
                (Focus::Body, Tab::Options) => {
                    "↑/↓ or j/k select field   Enter edit or cycle   F5/x run"
                }
                (Focus::Body, Tab::Results) => {
                    if let Some(notice) = notice {
                        return notice;
                    }
                    if self.results.grid().is_some() && !self.opening() {
                        "e export   / search   c scope   Enter cell   ↑/↓ rows   ←/→ columns"
                    } else {
                        "/ search   c scope   Enter cell   ↑/↓ rows   ←/→ columns"
                    }
                }
            }
        };
        if framed {
            help.replace("   ", " │ ")
        } else {
            help.to_owned()
        }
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

    fn draw_options(&mut self, frame: &mut Frame, area: Rect, framed: bool) {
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
        if let Some(error) = &self.result_error {
            let (message, rest) = top(area, 1);
            frame.render_widget(Paragraph::new(clean(&error.to_string())).yellow(), message);
            area = rest;
        }

        let rows: Vec<(String, String)> = self
            .fields
            .iter()
            .map(field_parts)
            .chain(std::iter::once((
                "Output directory".to_string(),
                self.output_dir.display().to_string(),
            )))
            .collect();
        let label_width = rows
            .iter()
            .map(|(name, _)| Span::raw(name.as_str()).width())
            .max()
            .unwrap_or(0);
        let table = framed && area.height >= 4 && usize::from(area.width) >= label_width + 9;
        let gutter = if table { label_width } else { 0 };
        let (heading, area) = top(area, if table { 2 } else { 0 });
        let (list, detail) = top(area, area.height.saturating_sub(2).max(1));
        let height = usize::from(list.height);
        follow(&mut self.option_offset, self.option, height, rows.len());
        let lines: Vec<_> = rows
            .iter()
            .enumerate()
            .skip(self.option_offset)
            .take(height)
            .map(|(index, (name, value))| {
                option_row(
                    index == self.option,
                    self.focus == Focus::Body,
                    name,
                    value,
                    gutter,
                )
            })
            .collect();
        if table {
            let (header, rule) = top(heading, 1);
            frame.render_widget(
                Paragraph::new(option_row(false, false, "Option", "Value", gutter))
                    .style(Style::new().fg(ACCENT).bold()),
                header,
            );
            let divider = gutter + 3;
            let rule_text = format!(
                "{}┼{}",
                "─".repeat(divider),
                "─".repeat(usize::from(rule.width) - divider - 1)
            );
            frame.render_widget(Paragraph::new(rule_text.fg(ACCENT)), rule);
        }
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

    fn draw_results(&mut self, frame: &mut Frame, mut area: Rect) {
        let Some(grid) = self.results.grid() else {
            if let Some(error) = &self.result_error {
                frame.render_widget(
                    Paragraph::new(clean(&error.to_string()))
                        .yellow()
                        .wrap(Wrap { trim: true }),
                    area,
                );
            } else {
                let message = if self.worker.is_busy() {
                    "Running plugin…"
                } else {
                    "F5 or x to run this plugin"
                };
                frame.render_widget(Paragraph::new(message), area);
            }
            return;
        };
        let state = if let Some(failure) = grid.failure() {
            Some(format!("Incomplete · {failure}"))
        } else if grid.aborted() {
            Some("Plugin stopped before completion".to_string())
        } else if grid.truncation() != Truncation::None {
            Some("Incomplete results".into())
        } else {
            None
        };
        for message in state.as_deref().into_iter().chain(self.worker.diagnostic()) {
            let (note, rest) = top(area, 1);
            frame.render_widget(Paragraph::new(clean(message)).yellow(), note);
            area = rest;
        }
        if let Some(detail) = &self.grid_view.detail {
            detail.draw(frame, area, &grid.columns()[self.grid_view.column].name);
            return;
        }
        let (summary, rest) = top(area, 1);
        let scope = self
            .results
            .scope()
            .map_or("All columns", |index| grid.columns()[index].name.as_str());
        let count = if self.results.is_searching() {
            format!("Searching… / {}", grid.len())
        } else {
            format!("{} / {} matches", self.results.matches(), grid.len())
        };
        frame.render_widget(
            Paragraph::new(format!("{count}  ·  {}", clean(scope))),
            summary,
        );
        let (search, table) = top(rest, 1);
        let line = if self.grid_view.editing {
            Line::raw(format!("/ {}▏", self.results.query()))
        } else if self.results.query().is_empty() {
            Line::raw("/ Search results")
        } else {
            Line::raw(format!("/ {}", self.results.query()))
        };
        let scroll = if self.grid_view.editing {
            line.width().saturating_sub(usize::from(search.width))
        } else {
            0
        };
        frame.render_widget(
            Paragraph::new(line).scroll((0, u16::try_from(scroll).unwrap_or(u16::MAX))),
            search,
        );
        if !self.results.is_searching() {
            self.grid_view
                .draw(frame, table, &self.results, self.focus == Focus::Body);
        }
    }
}

fn draw_export_prompt(frame: &mut Frame, area: Rect, prompt: &ExportPrompt) {
    match prompt {
        ExportPrompt::Format(selected) => {
            let (area, _) = top(area, ExportFormat::AVAILABLE.len() as u16 + 1);
            let (title, list) = top(area, 1);
            let mut offset = 0;
            follow(
                &mut offset,
                *selected,
                usize::from(list.height),
                ExportFormat::AVAILABLE.len(),
            );
            let lines: Vec<_> = ExportFormat::AVAILABLE
                .iter()
                .enumerate()
                .skip(offset)
                .take(usize::from(list.height))
                .map(|(index, format)| {
                    item(index == *selected, true, format.label_and_extension().0)
                })
                .collect();
            frame.render_widget(Clear, area);
            frame.render_widget(Paragraph::new("Export format".bold().fg(ACCENT)), title);
            frame.render_widget(Paragraph::new(lines), list);
        }
        ExportPrompt::Path(format, path) => {
            let (area, _) = top(area, 2);
            let (title, field) = top(area, 1);
            let line = Line::raw(format!("> {}▏", clean(path)));
            let scroll = line.width().saturating_sub(usize::from(field.width));
            frame.render_widget(Clear, area);
            frame.render_widget(
                Paragraph::new(
                    format!("Save {} to", format.label_and_extension().0)
                        .bold()
                        .fg(ACCENT),
                ),
                title,
            );
            frame.render_widget(
                Paragraph::new(line).scroll((0, u16::try_from(scroll).unwrap_or(u16::MAX))),
                field,
            );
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

fn field_parts(field: &FormField) -> (String, String) {
    let value = if !field.value.is_empty() {
        field.value.clone()
    } else if let Some(default) = &field.default {
        format!("{} (default)", default_text(default))
    } else if field.optional {
        "—".into()
    } else {
        "required".into()
    };
    (format!("--{}", field.name), value)
}

fn draw_rule(frame: &mut Frame, row: Rect, title: &str, junction: Option<(u16, &str)>) {
    let outer = frame.area();
    let rule = Block::new()
        .borders(Borders::TOP)
        .border_style(Style::new().fg(ACCENT));
    let rule = if title.is_empty() {
        rule
    } else {
        rule.title(title)
    };
    frame.render_widget(rule, Rect::new(outer.x, row.y, outer.width, 1));
    let buffer = frame.buffer_mut();
    buffer[(outer.x, row.y)].set_symbol("├");
    buffer[(outer.right() - 1, row.y)].set_symbol("┤");
    if let Some((x, symbol)) = junction {
        buffer[(x, row.y)].set_symbol(symbol);
    }
}

fn option_row(
    active: bool,
    focused: bool,
    name: &str,
    value: &str,
    gutter: usize,
) -> Line<'static> {
    let marker = if active { "▌" } else { " " };
    let style = if active {
        selected(focused)
    } else {
        Style::default()
    };
    let row = if gutter == 0 {
        format!("{marker} {name}  {value}")
    } else {
        // Use display width rather than `{:width$}`, which counts bytes for
        // characters outside ASCII.
        format!(
            "{marker} {name}{} │ {value}",
            " ".repeat(gutter.saturating_sub(Span::raw(name).width()))
        )
    };
    Line::raw(row).style(style)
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

#[derive(Default)]
pub(super) struct GridView {
    row: usize,
    column: usize,
    top: usize,
    left: usize,
    previews: HashMap<(usize, usize), String>,
    pub(super) editing: bool,
    pub(super) detail: Option<CellDetail>,
}

impl GridView {
    pub(super) fn reset_rows(&mut self) {
        self.row = 0;
        self.top = 0;
        self.detail = None;
    }

    pub(super) fn navigate(&mut self, results: &Results, key: KeyCode, vertical: isize) {
        let Some(grid) = results.grid() else { return };
        self.row = self
            .row
            .saturating_add_signed(vertical)
            .min(results.visible_len().saturating_sub(1));
        match key {
            KeyCode::Left | KeyCode::Char('h') => self.column = self.column.saturating_sub(1),
            KeyCode::Right | KeyCode::Char('l') => {
                self.column = (self.column + 1).min(grid.columns().len().saturating_sub(1));
            }
            KeyCode::Home => {
                self.reset_rows();
                self.column = 0;
            }
            _ => {}
        }
    }

    pub(super) fn open_detail(&mut self, results: &Results) {
        if self.row >= results.visible_len() || results.is_searching() {
            return;
        }
        let row = &results.grid().unwrap().rows()[results.row_index(self.row)];
        if let Some(value) = row.values.get(self.column) {
            let text = value_text(value);
            let text = match clean(&text) {
                std::borrow::Cow::Owned(cleaned) => cleaned,
                std::borrow::Cow::Borrowed(_) => text.into_owned(),
            };
            self.detail = Some(CellDetail::new(text));
        }
    }

    pub(super) fn detail_key(&mut self, key: KeyCode) {
        use KeyCode::*;
        let detail = self.detail.as_mut().unwrap();
        let vertical = match key {
            Esc | Enter => {
                self.detail = None;
                return;
            }
            Up | Char('k') => -1,
            Down | Char('j') => 1,
            PageUp => -10,
            PageDown => 10,
            Left | Char('h') => {
                detail.left = detail.left.saturating_sub(1);
                0
            }
            Right | Char('l') => {
                detail.left = (detail.left + 1).min(detail.longest.saturating_sub(1));
                0
            }
            Home => {
                detail.top = 0;
                detail.left = 0;
                0
            }
            _ => 0,
        };
        detail.top = detail
            .top
            .saturating_add_signed(vertical)
            .min(detail.starts.len() - 1);
    }

    fn draw(&mut self, frame: &mut Frame, mut area: Rect, results: &Results, focused: bool) {
        let grid = results.grid().unwrap();
        let total = results.visible_len();
        let height = usize::from(area.height.saturating_sub(1));
        let scroll = (total > height && area.width > 1).then(|| {
            area.width -= 1;
            Rect::new(
                area.right(),
                area.y.saturating_add(1),
                1,
                area.height.saturating_sub(1),
            )
        });
        let width = (usize::from(area.width) / 20).max(1);
        follow(&mut self.left, self.column, width, grid.columns().len());
        follow(&mut self.top, self.row, height, total);
        let columns = self.left..(self.left + width).min(grid.columns().len());
        if area.is_empty() {
            return;
        }
        let visible: Vec<_> = results.visible_rows().skip(self.top).take(height).collect();
        self.previews.retain(|&(row, column), _| {
            columns.contains(&column) && visible.binary_search(&row).is_ok()
        });
        for &row in &visible {
            let row_data = &grid.rows()[row];
            for column in columns.clone() {
                self.previews.entry((row, column)).or_insert_with(|| {
                    let text = preview(&row_data.values[column]);
                    if column == 0 && row_data.depth > 0 {
                        format!(
                            "{}↳ {text}",
                            " ".repeat(row_data.depth.saturating_sub(1).min(8))
                        )
                    } else {
                        text
                    }
                });
            }
        }
        let header = Row::new(columns.clone().map(|column| {
            let cell = Cell::new(clean(&grid.columns()[column].name));
            if column == self.column {
                cell.underlined()
            } else {
                cell
            }
        }))
        .fg(ACCENT)
        .bold();
        let rows = visible.iter().enumerate().map(|(offset, &row)| {
            let cells = columns
                .clone()
                .map(|column| self.previews[&(row, column)].as_str());
            let rendered = Row::new(cells);
            if self.top + offset == self.row {
                rendered.style(selected(focused))
            } else {
                rendered
            }
        });
        if !columns.is_empty() {
            frame.render_widget(
                Table::new(rows, vec![Constraint::Fill(1); columns.len()]).header(header),
                area,
            );
        }
        if total == 0 {
            let (_, body) = top(area, 1);
            let message = if grid.is_empty() {
                "No rows"
            } else {
                "No matches"
            };
            frame.render_widget(Paragraph::new(message), body);
        }
        if let Some(bar) = scroll {
            let mut state = ScrollbarState::new(total)
                .position(self.row)
                .viewport_content_length(height);
            frame.render_stateful_widget(Scrollbar::default(), bar, &mut state);
        }
    }
}

pub(super) struct CellDetail {
    text: String,
    starts: Vec<usize>,
    longest: usize,
    top: usize,
    left: usize,
}

impl CellDetail {
    fn new(text: String) -> Self {
        let starts = std::iter::once(0)
            .chain(text.match_indices('\n').map(|(index, _)| index + 1))
            .collect();
        let longest = text
            .split('\n')
            .map(|line| Span::raw(line).styled_graphemes(Style::default()).count())
            .max()
            .unwrap_or(0);
        Self {
            text,
            starts,
            longest,
            top: 0,
            left: 0,
        }
    }

    fn draw(&self, frame: &mut Frame, area: Rect, column: &str) {
        let (header, body) = top(area, 1);
        frame.render_widget(
            Paragraph::new(format!("{} · Cell value", clean(column)))
                .bold()
                .fg(ACCENT),
            header,
        );
        let lines = self
            .starts
            .iter()
            .enumerate()
            .skip(self.top)
            .take(usize::from(body.height))
            .map(|(index, &start)| {
                let end = self
                    .starts
                    .get(index + 1)
                    .map_or(self.text.len(), |next| next - 1);
                let text = &self.text[start..end];
                let span = Span::raw(text);
                let mut graphemes = span.styled_graphemes(Style::default());
                let start = graphemes
                    .by_ref()
                    .take(self.left)
                    .map(|g| g.symbol.len())
                    .sum::<usize>();
                let length = graphemes
                    .take(usize::from(body.width))
                    .map(|g| g.symbol.len())
                    .sum::<usize>();
                Line::raw(&text[start..start + length])
            });
        frame.render_widget(Paragraph::new(lines.collect::<Vec<_>>()), body);
    }
}
