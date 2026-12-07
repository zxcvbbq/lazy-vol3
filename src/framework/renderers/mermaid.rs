//! Render a tree grid as a Mermaid flowchart.
//!
//! Adapted from `volatility3.cli.text_renderer.MermaidRenderer`, Copyright
//! Volatility Foundation, licensed under the Volatility Software License 1.0.

use std::io::Write;

use super::{Renderer, TreeGrid, row_parents};

/// One node per row, with an edge from the nearest shallower row.
#[derive(Debug, Clone, Copy, Default)]
pub struct MermaidRenderer;

impl Renderer for MermaidRenderer {
    fn render(&self, grid: &TreeGrid, output: &mut dyn Write) -> crate::Result<()> {
        super::require_complete(grid)?;
        writeln!(output, "graph TD")?;
        for (index, (row, parent)) in row_parents(grid.rows().iter()).enumerate() {
            write!(output, "\t")?;
            if let Some(parent) = parent {
                write!(output, "n{} --> ", parent + 1)?;
            }
            write!(output, "n{}[\"", index + 1)?;
            for (index, (column, value)) in grid.columns().iter().zip(&row.values).enumerate() {
                if index > 0 {
                    write!(output, "<br>")?;
                }
                write!(
                    output,
                    "{}:{}",
                    escape(&column.name),
                    escape(&value.to_string())
                )?;
            }
            writeln!(output, "\"]")?;
        }
        Ok(())
    }
}

fn escape(text: &str) -> String {
    let mut escaped = String::with_capacity(text.len());
    let mut chars = text.chars().peekable();
    while let Some(ch) = chars.next() {
        escaped.push_str(match ch {
            '&' => "&amp;",
            '"' => "&quot;",
            '\'' => "&apos;",
            '<' => "&lt;",
            '>' => "&gt;",
            '#' => "#35;", // A literal hash cannot introduce a Mermaid entity.
            '%' => "#37;", // Mermaid processes directives before quoted labels.
            '\\' => "#92;",
            '\r' if chars.peek() == Some(&'\n') => continue,
            '\r' | '\n' => "<br>",
            '\t' => "\t",
            ch if ch.is_control() => "\u{fffd}",
            ch => {
                escaped.push(ch);
                continue;
            }
        });
    }
    escaped
}
