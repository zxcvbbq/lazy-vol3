//! Search the original grid on one worker, keeping only the matching row indices.

use std::{
    borrow::Cow,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
};

use regex::RegexBuilder;

use crate::framework::renderers::{TreeGrid, Value, hex_pairs};

use super::worker::Job;

#[derive(Default)]
pub struct Results {
    grid: Option<Arc<TreeGrid>>,
    query: String,
    scope: Option<usize>,
    hits: Option<Hits>,
    pending: bool,
    running: Option<Search>,
}

struct Search {
    job: Job<Option<Hits>>,
    cancelled: Arc<AtomicBool>,
}

#[derive(Default)]
struct Hits {
    rows: Vec<usize>,
    count: usize,
}

impl Results {
    pub fn new(grid: TreeGrid) -> Self {
        let mut results = Self::default();
        results.replace(grid);
        results
    }

    pub fn replace(&mut self, grid: TreeGrid) {
        self.clear();
        self.grid = Some(Arc::new(grid));
    }

    pub fn clear(&mut self) {
        self.grid = None;
        self.query.clear();
        self.scope = None;
        self.invalidate();
    }

    pub fn grid(&self) -> Option<&TreeGrid> {
        self.grid.as_deref()
    }

    pub(super) fn shared_grid(&self) -> Option<Arc<TreeGrid>> {
        self.grid.clone()
    }

    pub fn query(&self) -> &str {
        &self.query
    }

    pub fn scope(&self) -> Option<usize> {
        self.scope
    }

    pub fn set_query(&mut self, query: impl Into<String>) {
        let query = query.into();
        if self.query != query {
            self.query = query;
            self.invalidate();
        }
    }

    pub fn set_scope(&mut self, scope: Option<usize>) {
        let scope = scope.filter(|&column| {
            self.grid()
                .is_some_and(|grid| column < grid.columns().len())
        });
        if self.scope != scope {
            self.scope = scope;
            self.invalidate();
        }
    }

    pub fn visible_rows(&self) -> impl ExactSizeIterator<Item = usize> + '_ {
        (0..self.visible_len()).map(|index| self.row_index(index))
    }

    pub fn matches(&self) -> usize {
        if self.query.is_empty() {
            self.grid().map_or(0, TreeGrid::len)
        } else {
            self.hits.as_ref().map_or(0, |hits| hits.count)
        }
    }

    pub fn is_searching(&self) -> bool {
        self.pending
            || self
                .running
                .as_ref()
                .is_some_and(|search| !search.cancelled.load(Ordering::Relaxed))
    }

    pub(super) fn visible_len(&self) -> usize {
        self.hits.as_ref().map_or_else(
            || self.grid().map_or(0, TreeGrid::len),
            |hits| hits.rows.len(),
        )
    }

    pub(super) fn row_index(&self, visible: usize) -> usize {
        self.hits
            .as_ref()
            .map_or(visible, |hits| hits.rows[visible])
    }

    fn invalidate(&mut self) {
        self.hits = None;
        self.pending = !self.query.is_empty() && self.grid().is_some_and(|grid| !grid.is_empty());
        self.cancel();
    }

    fn cancel(&self) {
        if let Some(search) = &self.running {
            search.cancelled.store(true, Ordering::Relaxed);
        }
    }

    /// Apply a completed view and start at most one scan for the latest input.
    pub fn poll(&mut self) -> bool {
        let mut changed = false;
        if self
            .running
            .as_ref()
            .is_some_and(|search| search.job.is_finished())
        {
            let Search { job, cancelled } = self.running.take().unwrap();
            if !cancelled.load(Ordering::Relaxed) {
                self.hits = Some(job.join().ok().flatten().unwrap_or_default());
                changed = true;
            }
        }
        // Leave the slot occupied until a cancelled scan actually exits.
        if self.pending && self.running.is_none() {
            let grid = Arc::clone(self.grid.as_ref().unwrap());
            let query = self.query.clone();
            let scope = self.scope;
            let cancelled = Arc::new(AtomicBool::new(false));
            let token = Arc::clone(&cancelled);
            let job = Job::start(move || find(&grid, &query, scope, &token));
            self.running = Some(Search { job, cancelled });
            self.pending = false;
        }
        changed
    }
}

impl Drop for Results {
    fn drop(&mut self) {
        self.cancel();
    }
}

fn find(
    grid: &TreeGrid,
    query: &str,
    scope: Option<usize>,
    cancelled: &AtomicBool,
) -> Option<Hits> {
    let pattern = RegexBuilder::new(&regex::escape(query))
        .case_insensitive(true)
        .build()
        .ok();
    let folded = pattern.is_none().then(|| query.to_lowercase());
    let mut hits = Hits::default();
    let mut ancestors: Vec<(usize, usize)> = Vec::new();
    let mut matching_depth = None;
    for (index, row) in grid.rows().iter().enumerate() {
        if cancelled.load(Ordering::Relaxed) {
            return None;
        }
        while ancestors
            .last()
            .is_some_and(|&(_, depth)| depth >= row.depth)
        {
            ancestors.pop();
        }
        if matching_depth.is_some_and(|depth| depth >= row.depth) {
            matching_depth = None;
        }
        let values = scope.map_or(row.values.as_slice(), |column| &row.values[column..=column]);
        let mut matched = false;
        for value in values {
            if cancelled.load(Ordering::Relaxed) {
                return None;
            }
            let text = value_text(value);
            let text = clean(&text);
            matched = if let Some(pattern) = &pattern {
                pattern.is_match(&text)
            } else {
                text.to_lowercase().contains(folded.as_deref().unwrap())
            };
            if matched {
                break;
            }
        }
        if matched {
            hits.count += 1;
            if matching_depth.is_none() {
                matching_depth = Some(row.depth);
                let first = ancestors.partition_point(|&(ancestor, _)| {
                    hits.rows.last().is_some_and(|&last| ancestor <= last)
                });
                hits.rows
                    .extend(ancestors[first..].iter().map(|&(ancestor, _)| ancestor));
            }
        }
        if matching_depth.is_some() {
            hits.rows.push(index);
        }
        ancestors.push((index, row.depth));
    }
    Some(hits)
}

pub(super) fn value_text(value: &Value) -> Cow<'_, str> {
    match value {
        Value::Str(text) => Cow::Borrowed(text),
        _ => Cow::Owned(value.to_string()),
    }
}

pub(super) fn preview(value: &Value) -> String {
    const LIMIT: usize = 96;
    let text = match value {
        Value::Bytes(bytes) | Value::HexPairs(bytes) => {
            // Include enough pairs to tell whether the preview needs an ellipsis.
            let count = bytes.len().min(LIMIT / 3 + 1);
            Cow::Owned(hex_pairs(&bytes[..count]))
        }
        // A dump opens with a line break, so a cell shows only an ellipsis.
        Value::HexDump(_) | Value::MultiTypeHex(_) | Value::LayerDump { .. } => return "…".into(),
        _ => value_text(value),
    };
    let mut chars = clean_chars(&text);
    let mut preview = String::new();
    for character in chars.by_ref().take(LIMIT) {
        if character == '\n' {
            preview.push('…');
            return preview;
        }
        preview.push(character);
    }
    if chars.next().is_some() {
        preview.push('…');
    }
    preview
}

pub(super) fn clean(text: &str) -> Cow<'_, str> {
    if text.chars().any(|c| c.is_control() && c != '\n') {
        Cow::Owned(clean_chars(text).collect())
    } else {
        Cow::Borrowed(text)
    }
}

fn clean_chars(text: &str) -> impl Iterator<Item = char> + '_ {
    let mut chars = text.chars().peekable();
    std::iter::from_fn(move || {
        while let Some(c) = chars.next() {
            let sequence = if c == '\x1b' {
                match chars.peek().copied() {
                    Some('[' | ']' | 'P' | 'X' | '^' | '_') => chars.next().unwrap(),
                    _ => {
                        while chars.next_if(|c| (' '..='/').contains(c)).is_some() {}
                        chars.next_if(|c| ('0'..='~').contains(c));
                        continue;
                    }
                }
            } else {
                match c {
                    '\u{0090}' => 'P',
                    '\u{0098}' => 'X',
                    '\u{009b}' => '[',
                    '\u{009d}' => ']',
                    '\u{009e}' => '^',
                    '\u{009f}' => '_',
                    '\t' => return Some(' '),
                    c if c == '\n' || !c.is_control() => return Some(c),
                    _ => continue,
                }
            };
            if sequence == '[' {
                while chars.next_if(|c| (' '..='?').contains(c)).is_some() {}
                chars.next_if(|c| ('@'..='~').contains(c));
            } else {
                // Recover at the next line if the control string is incomplete.
                while let Some(c) = chars.next_if(|&c| c != '\n') {
                    if matches!(c, '\u{009c}' | '\x18' | '\x1a')
                        || (sequence == ']' && c == '\x07')
                        || (c == '\x1b' && chars.next_if_eq(&'\\').is_some())
                    {
                        break;
                    }
                }
            }
        }
        None
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn byte_previews_keep_the_display_format_and_cut() {
        let bytes = vec![0xab; 256];
        assert_eq!(
            preview(&Value::Bytes(bytes[..32].to_vec())),
            "ab ".repeat(31) + "ab"
        );
        assert_eq!(
            preview(&Value::HexPairs(bytes.clone())),
            "ab ".repeat(32) + "…"
        );
        assert_eq!(preview(&Value::MultiTypeHex(bytes)), "…");
    }
}
