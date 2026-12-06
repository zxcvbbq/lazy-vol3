use std::time::{Duration, Instant};

use lazy_vol3::framework::renderers::{Column, TreeGrid, Value};
use lazy_vol3::ui::results::Results;

fn settle(results: &mut Results) {
    let deadline = Instant::now() + Duration::from_secs(3);
    while results.is_searching() {
        assert!(Instant::now() < deadline, "search did not finish");
        results.poll();
        std::thread::yield_now();
    }
}

fn rows(results: &Results) -> Vec<usize> {
    results.visible_rows().collect()
}

#[test]
fn results_search_is_literal_case_insensitive_and_scoped() {
    let mut grid = TreeGrid::new(vec![Column::string("Name"), Column::string("Data")]);
    grid.push(0, vec![Value::string("Report [A]"), Value::hex(0xdecaf)])
        .unwrap();
    grid.push(0, vec![Value::string("other"), Value::string("REPORT [a]")])
        .unwrap();
    let mut results = Results::new(grid);
    results.set_query("report [A]");
    settle(&mut results);
    assert_eq!(rows(&results), [0, 1]);
    assert_eq!(results.matches(), 2);

    results.set_scope(Some(1));
    settle(&mut results);
    assert_eq!(rows(&results), [1]);
    results.set_query("0xDECAF");
    settle(&mut results);
    assert_eq!(rows(&results), [0]);
    results.set_scope(None);
    results.set_query("[A]0x");
    settle(&mut results);
    assert_eq!(results.matches(), 0);
}

#[test]
fn results_tree_matches_keep_context_without_counting_it() {
    let mut grid = TreeGrid::new(vec![Column::string("Process")]);
    for (depth, label) in [
        (1, "System"),
        (2, "smss"),
        (2, "csrss"),
        (3, "wininit"),
        (1, "other"),
    ] {
        grid.push(depth, vec![Value::string(label)]).unwrap();
    }
    let mut results = Results::new(grid);
    for (query, expected) in [
        ("smss", &[0, 1][..]),
        ("SYSTEM", &[0, 1, 2, 3][..]),
        ("WININIT", &[0, 2, 3][..]),
    ] {
        results.set_query(query);
        settle(&mut results);
        assert_eq!(rows(&results), expected);
        assert_eq!(results.matches(), 1);
    }
    results.set_query("");
    assert_eq!(rows(&results), [0, 1, 2, 3, 4]);
    assert_eq!(results.matches(), 5);
    assert_eq!(results.grid().unwrap().rows()[3].depth, 3);
}

#[test]
fn results_search_covers_multiline_unicode_and_removes_terminal_sequences() {
    let mut grid = TreeGrid::new(vec![Column::string("Data")]);
    grid.push(
        0,
        vec![Value::string(
            "first\r\n\x1b]52;hidden\x07\u{009b}31mCAFÉ\x1b[0m [猫]\x1b]unfinished\nlast",
        )],
    )
    .unwrap();
    let mut results = Results::new(grid);
    results.set_query("café [猫]");
    settle(&mut results);
    assert_eq!(rows(&results), [0]);
    results.set_query("[猫]\nlast");
    settle(&mut results);
    assert_eq!(rows(&results), [0]);
    results.set_query("hidden");
    settle(&mut results);
    assert_eq!(results.matches(), 0);
}

#[test]
fn results_discards_superseded_queries_and_grids() {
    let mut grid = TreeGrid::new(vec![Column::string("Data")]);
    grid.push(0, vec![Value::string("first")]).unwrap();
    grid.push(0, vec![Value::string("latest")]).unwrap();
    let mut results = Results::new(grid);
    results.set_query("first");
    results.poll();
    results.set_query("never searched");
    results.set_query("latest");
    settle(&mut results);
    assert_eq!(rows(&results), [1]);

    results.set_query("first");
    results.poll();
    results.replace(TreeGrid::new(vec![Column::string("Empty")]));
    results.set_query("first");
    settle(&mut results);
    assert_eq!(results.matches(), 0);
    assert!(rows(&results).is_empty());
}
