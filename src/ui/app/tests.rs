use std::{
    fs,
    sync::{Mutex, mpsc},
    time::{Duration, Instant},
};

use crossterm::event::KeyModifiers;
use ratatui::{Terminal, backend::TestBackend};

use super::*;
use crate::framework::context::{ConfigValue, Configuration, Context};
use crate::framework::plugins::{
    Alias, OperatingSystem, Plugin, Requirement, generic::banners::Banners, write_extracted,
};
use crate::framework::renderers::{Column, TreeGrid, Value};
use crate::framework::symbols::intermed::default_symbol_paths;

fn press(app: &mut App, code: KeyCode) {
    app.key(KeyEvent::new(code, KeyModifiers::NONE));
}

struct WritingPlugin {
    entered: mpsc::Sender<()>,
    release: Mutex<mpsc::Receiver<()>>,
}

impl Plugin for WritingPlugin {
    fn name(&self) -> &'static str {
        "tests.first"
    }
    fn description(&self) -> &'static str {
        "Test extraction"
    }
    fn requirements(&self) -> Vec<Requirement> {
        Vec::new()
    }
    fn columns(&self) -> Vec<Column> {
        vec![Column::string("File")]
    }
    fn run(&self, _: Arc<Context>, _: &Configuration) -> Result<TreeGrid> {
        self.entered.send(()).unwrap();
        self.release
            .lock()
            .unwrap()
            .recv_timeout(Duration::from_secs(5))
            .unwrap();
        write_extracted("ui-probe.txt", b"complete")?;
        let mut grid = TreeGrid::new(self.columns());
        grid.push(0, vec![Value::string("completed probe")])?;
        Ok(grid)
    }
}

#[test]
fn results_selection_is_locked_until_the_write_finishes_then_clears_the_grid() {
    let directory = std::env::temp_dir().join(format!("lazy ui state {}", std::process::id()));
    fs::create_dir(&directory).unwrap();
    let image = directory.join("capture.raw");
    fs::write(&image, [0; 8192]).unwrap();
    let (entered, observed) = mpsc::channel();
    let (release, gate) = mpsc::channel();
    let mut registry = PluginRegistry::new();
    registry.add(Arc::new(WritingPlugin {
        entered,
        release: Mutex::new(gate),
    }));
    registry.add(Arc::new(Alias::new(Banners, "tests.second")));
    let session = Session::open(Launch {
        image,
        custom: None,
        offline: true,
    })
    .unwrap();
    let mut app = App::new(Startup::ready(&session), registry).unwrap();
    app.use_session(session);
    press(&mut app, KeyCode::Esc);
    press(&mut app, KeyCode::Char('/'));
    for c in "TESTS.".chars() {
        press(&mut app, KeyCode::Char(c));
    }
    press(&mut app, KeyCode::Enter);
    press(&mut app, KeyCode::Enter);
    press(&mut app, KeyCode::Enter);
    app.key(KeyEvent::new(KeyCode::Char('u'), KeyModifiers::CONTROL));
    for c in directory.to_str().unwrap().chars() {
        press(&mut app, KeyCode::Char(c));
    }
    press(&mut app, KeyCode::Enter);
    assert_eq!(app.output_dir, directory);
    press(&mut app, KeyCode::F(5));
    observed.recv_timeout(Duration::from_secs(5)).unwrap();
    press(&mut app, KeyCode::Tab);
    press(&mut app, KeyCode::Char('/'));
    press(&mut app, KeyCode::Backspace);
    press(&mut app, KeyCode::Down);
    assert!(!app.searching);
    assert_eq!(app.plugins.selected().unwrap().name(), "tests.first");
    assert!(!directory.join("ui-probe.txt").exists());
    release.send(()).unwrap();
    tick_until(&mut app, |app| {
        app.results.grid().is_some() || app.result_error.is_some()
    });
    assert_eq!(
        fs::read(directory.join("ui-probe.txt")).unwrap(),
        b"complete"
    );
    assert_eq!(app.results.grid().unwrap().len(), 1);
    press(&mut app, KeyCode::BackTab);
    press(&mut app, KeyCode::Char('/'));
    press(&mut app, KeyCode::Char('P'));
    press(&mut app, KeyCode::Enter);
    assert_eq!(app.results.query(), "P");
    press(&mut app, KeyCode::Tab);
    press(&mut app, KeyCode::Down);
    assert_eq!(app.plugins.selected().unwrap().name(), "tests.second");
    assert!(app.results.grid().is_none());
    assert!(app.results.query().is_empty());
    assert_eq!(app.output_dir, directory);

    press(&mut app, KeyCode::Up);
    press(&mut app, KeyCode::F(5));
    observed.recv_timeout(Duration::from_secs(5)).unwrap();
    press(&mut app, KeyCode::Char('q'));
    assert!(!app.can_exit());
    release.send(()).unwrap();
    tick_until(&mut app, App::can_exit);
    assert_eq!(
        fs::read(directory.join("ui-probe-1.txt")).unwrap(),
        b"complete"
    );
    drop(app);
    fs::remove_dir_all(directory).unwrap();
}

#[test]
fn results_keys_reach_wide_columns_and_display_the_full_sanitized_cell() {
    let mut registry = PluginRegistry::new();
    registry.add(Arc::new(Banners));
    let mut app = App::new(
        Startup::open(Launch {
            image: PathBuf::from("missing-lazy-grid-fixture.raw"),
            custom: None,
            offline: true,
        }),
        registry,
    )
    .unwrap();
    let deadline = Instant::now() + Duration::from_secs(3);
    while app.opening() {
        assert!(Instant::now() < deadline, "opening did not finish");
        if app.tick().is_err() {
            break;
        }
        std::thread::yield_now();
    }
    app.plugins.replace(vec![Arc::new(Banners)]);
    app.tab = Tab::Results;
    app.focus = Focus::Body;
    let mut grid = TreeGrid::new(
        (0..7)
            .map(|i| Column::string(format!("Column {i}")))
            .collect(),
    );
    let mut values = vec![Value::string("common"); 6];
    values.push(Value::string(format!(
        "First line\x1b]unfinished\n\x1bPsecret\x1b\\Second line\n{}TAIL",
        "x".repeat(142)
    )));
    grid.push(0, values).unwrap();
    app.results.replace(grid);
    let mut terminal = Terminal::new(TestBackend::new(75, 26)).unwrap();
    let mut screen = |app: &mut App| {
        terminal.draw(|frame| app.draw(frame)).unwrap();
        terminal
            .backend()
            .buffer()
            .content()
            .iter()
            .map(|cell| cell.symbol())
            .collect::<String>()
    };
    for _ in 0..6 {
        press(&mut app, KeyCode::Right);
    }
    let table = screen(&mut app);
    assert!(table.contains("Column 6"));
    assert!(table.contains("First line…"));
    assert!(!table.contains("Second line"));
    press(&mut app, KeyCode::Enter);
    let details = screen(&mut app);
    assert!(details.contains("First line"));
    assert!(details.contains("Second line"));
    assert!(!details.contains("secret"));
    for _ in 0..142 {
        press(&mut app, KeyCode::Right);
    }
    assert!(screen(&mut app).contains("TAIL"));
    press(&mut app, KeyCode::Esc);
    assert!(screen(&mut app).contains("Column 6"));
}

#[test]
fn results_export_saves_unfiltered_rows_without_overwriting() {
    let directory = tempfile::tempdir().unwrap();
    let image = directory.path().join("capture.raw");
    fs::write(&image, [0; 8192]).unwrap();
    let session = Session::open(Launch {
        image,
        custom: None,
        offline: true,
    })
    .unwrap();
    let mut registry = PluginRegistry::new();
    registry.add(Arc::new(Banners));
    let mut app = App::new(Startup::ready(&session), registry).unwrap();
    app.use_session(session);
    press(&mut app, KeyCode::Esc);
    app.tab = Tab::Results;
    app.focus = Focus::Body;
    let mut grid = TreeGrid::new(vec![Column::string("Name")]);
    grid.push(0, vec![Value::string("visible")]).unwrap();
    grid.push(0, vec![Value::string("hidden")]).unwrap();
    app.results.replace(grid);
    app.results.set_query("visible");
    tick_until(&mut app, |app| app.results.matches() == 1);

    let mut terminal = Terminal::new(TestBackend::new(110, 25)).unwrap();
    let mut screen = |app: &mut App| -> String {
        terminal.draw(|frame| app.draw(frame)).unwrap();
        terminal
            .backend()
            .buffer()
            .content()
            .iter()
            .map(|cell| cell.symbol())
            .collect()
    };
    assert!(screen(&mut app).contains("e export"));
    press(&mut app, KeyCode::Char('e'));
    let picker = screen(&mut app);
    for format in ["CSV", "JSON", "JSONL", "Mermaid"] {
        assert!(picker.contains(format));
    }
    assert_eq!(
        picker.contains("Arrow IPC"),
        cfg!(feature = "columnar-export")
    );
    assert_eq!(
        picker.contains("Parquet"),
        cfg!(feature = "columnar-export")
    );
    press(&mut app, KeyCode::Down);
    press(&mut app, KeyCode::Down);
    press(&mut app, KeyCode::Enter);
    let edit_path = |app: &mut App, path: &std::path::Path| {
        app.key(KeyEvent::new(KeyCode::Char('u'), KeyModifiers::CONTROL));
        for ch in path.to_str().unwrap().chars() {
            press(app, KeyCode::Char(ch));
        }
        press(app, KeyCode::Enter);
    };
    let path = directory.path().join("result.jsonl");
    edit_path(&mut app, &path);
    press(&mut app, KeyCode::F(5));
    let deadline = Instant::now() + Duration::from_secs(5);
    while !screen(&mut app).contains("Exported") {
        assert!(Instant::now() < deadline, "export did not finish");
        app.tick().unwrap();
        std::thread::yield_now();
    }
    let text = fs::read_to_string(&path).unwrap();
    let names: Vec<_> = text
        .lines()
        .filter(|line| !line.is_empty())
        .map(|line| {
            let row: serde_json::Value = serde_json::from_str(line).unwrap();
            row["Name"].as_str().unwrap().to_owned()
        })
        .collect();
    assert_eq!(names, ["visible", "hidden"]);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }

    press(&mut app, KeyCode::Char('e'));
    press(&mut app, KeyCode::Enter);
    edit_path(&mut app, &path);
    press(&mut app, KeyCode::Char('q'));
    assert!(!app.can_exit());
    tick_until(&mut app, |app| !app.busy());
    assert!(!app.can_exit());
    let result = screen(&mut app);
    assert!(result.contains("already exists"));
    assert!(result.contains("1 / 2 matches"));
    assert_eq!(fs::read_to_string(path).unwrap(), text);
    press(&mut app, KeyCode::Char('q'));
    assert!(app.can_exit());
}

fn tick_until(app: &mut App, done: impl Fn(&App) -> bool) {
    let deadline = Instant::now() + Duration::from_secs(5);
    while !done(app) {
        assert!(Instant::now() < deadline, "background job did not finish");
        app.tick().unwrap();
        std::thread::yield_now();
    }
}

#[test]
fn results_retry_keeps_a_live_option_edit_and_clears_the_missing_kernel_result_on_success() {
    let directory = std::env::temp_dir().join(format!("lazy-ui-retry-{}", std::process::id()));
    fs::create_dir(&directory).unwrap();
    let image = directory.join("capture.raw");
    let mut memory = [0u8; 0x5000];
    // x86 directory and table mapping 0x80003000 to the synthetic kernel.
    for (offset, entry) in [
        (0x1000, 0x83u32),
        (0x1c00, 0x1001),
        (0x1800, 0x2003),
        (0x200c, 0x3003),
    ] {
        memory[offset..offset + 4].copy_from_slice(&entry.to_le_bytes());
    }
    memory[0x3000..0x3002].copy_from_slice(b"MZ");
    // The image's own headers, whose debug directory names the record at RVA
    // 0x100, so a retry can confirm the record it cached.
    memory[0x303c..0x3040].copy_from_slice(&0x40u32.to_le_bytes());
    memory[0x3040..0x3044].copy_from_slice(b"PE\0\0");
    memory[0x3054..0x3056].copy_from_slice(&0xE0u16.to_le_bytes());
    memory[0x3058..0x305A].copy_from_slice(&0x10Bu16.to_le_bytes());
    memory[0x3058 + 56..0x3058 + 60].copy_from_slice(&0x1000u32.to_le_bytes());
    memory[0x3058 + 60..0x3058 + 64].copy_from_slice(&0x200u32.to_le_bytes());
    memory[0x3058 + 92..0x3058 + 96].copy_from_slice(&16u32.to_le_bytes());
    memory[0x3058 + 96 + 48..0x3058 + 96 + 52].copy_from_slice(&0x400u32.to_le_bytes());
    memory[0x3058 + 96 + 52..0x3058 + 96 + 56].copy_from_slice(&28u32.to_le_bytes());
    memory[0x3400 + 12..0x3400 + 16].copy_from_slice(&2u32.to_le_bytes());
    memory[0x3400 + 16..0x3400 + 20].copy_from_slice(&37u32.to_le_bytes());
    memory[0x3400 + 20..0x3400 + 24].copy_from_slice(&0x100u32.to_le_bytes());
    memory[0x3400 + 24..0x3400 + 28].copy_from_slice(&0x100u32.to_le_bytes());
    memory[0x3100..0x3104].copy_from_slice(b"RSDS");
    memory[0x3104..0x3114].fill(0xe9);
    memory[0x3114..0x3118].copy_from_slice(&1u32.to_le_bytes());
    memory[0x3118..0x3125].copy_from_slice(b"ntkrnlmp.pdb\0");
    fs::write(&image, memory).unwrap();
    let session = Session::open(Launch {
        image,
        custom: Some(directory.clone()),
        offline: true,
    })
    .unwrap();
    session
        .context()
        .config
        .set("automagic.declared_dtb", ConfigValue::Int(0x1000));
    let context = session.context().clone();
    let mut app = App::new(Startup::ready(&session), PluginRegistry::new()).unwrap();
    app.plugins.query = "layerwriter".into();
    app.use_session(session);
    app.plugins.query.clear();
    app.plugins.filter();
    assert!(!app.startup.has_symbols);
    let mut terminal = Terminal::new(TestBackend::new(120, 30)).unwrap();
    terminal.draw(|frame| app.draw(frame)).unwrap();
    let screen: String = terminal
        .backend()
        .buffer()
        .content()
        .iter()
        .map(|cell| cell.symbol())
        .collect();
    assert!(screen.contains("Image & symbols"));
    assert!(screen.contains("Symbol search locations"));
    press(&mut app, KeyCode::Esc);
    assert!(!app.details_open);

    press(&mut app, KeyCode::Char('r'));
    assert!(app.session.is_none());
    press(&mut app, KeyCode::Enter);
    press(&mut app, KeyCode::Enter);
    for digit in "40".chars() {
        press(&mut app, KeyCode::Char(digit));
    }
    tick_until(&mut app, |app| app.session.is_some());
    assert!(!app.details_open);
    assert_eq!(app.draft.as_deref(), Some("40"));
    assert!(app.startup.status().contains("retry failed"));
    press(&mut app, KeyCode::Char('9'));
    press(&mut app, KeyCode::Char('6'));
    press(&mut app, KeyCode::Enter);
    assert_eq!(app.fields[0].value, "4096");
    app.output_dir = directory.clone();
    app.result_error = Some(VolatilityError::Unsatisfied(vec!["kernel".into()]));
    fs::write(
        directory.join(format!("{}-1.json", "E9".repeat(16))),
        r#"{"symbols":{"PsActiveProcessHead":{"address":256}}}"#,
    )
    .unwrap();
    press(&mut app, KeyCode::Char('r'));
    assert!(app.session.is_none());
    tick_until(&mut app, |app| app.session.is_some());
    // The retry caches the record's address in the mapped image, which is the
    // one the next open can check, not the physical offset discovery saw.
    let identity =
        crate::framework::automagic::image_cache::identity(&directory.join("capture.raw")).unwrap();
    assert_eq!(
        crate::framework::automagic::image_cache::get(&identity).map(|facts| facts.banner_offset),
        Some(0x8000_3100)
    );
    assert!(app.startup.has_symbols, "{}", app.startup.details());
    assert_eq!(app.startup.os, OperatingSystem::Windows);
    assert!(app.result_error.is_none());
    assert_eq!(
        app.plugins.selected().unwrap().name(),
        "layerwriter.LayerWriter"
    );
    assert_eq!(
        form::values(&app.fields),
        vec![("block_size".to_owned(), "4096".to_owned())]
    );
    assert_eq!(app.output_dir, directory);
    assert!(Arc::ptr_eq(
        &context,
        app.session.as_ref().unwrap().context()
    ));
    assert!(
        app.plugins
            .visible
            .iter()
            .any(|plugin| plugin.name() == "windows.pslist.PsList")
    );
    drop(context);
    drop(app);
    fs::remove_dir_all(directory).unwrap();
}

#[test]
fn table_layout_joins_borders_and_keeps_options_visible_on_resize() {
    let directory = tempfile::tempdir().unwrap();
    let image = directory.path().join("capture.raw");
    fs::write(&image, [0; 8192]).unwrap();
    let session = Session::open(Launch {
        image,
        custom: None,
        offline: true,
    })
    .unwrap();
    let mut app = App::new(Startup::ready(&session), PluginRegistry::new()).unwrap();
    app.plugins.replace(vec![Arc::new(Banners)]);

    for (width, height) in [(120, 30), (60, 20), (32, 16), (31, 15)] {
        let mut terminal = Terminal::new(TestBackend::new(width, height)).unwrap();
        terminal.draw(|frame| app.draw(frame)).unwrap();
        let rows: Vec<String> = terminal
            .backend()
            .buffer()
            .content()
            .chunks(usize::from(width))
            .map(|row| row.iter().map(|cell| cell.symbol()).collect())
            .collect();
        let screen = rows.join("\n");
        assert!(screen.contains("Output directory"), "{screen}");
        if width == 31 {
            assert!(rows[0].starts_with("lazy-vol3  capture.raw"), "{screen}");
            assert!(rows[1].contains("Symbols"), "{screen}");
            assert!(screen.contains("Tab focus"), "{screen}");
            continue;
        }
        assert!(rows[0].starts_with("┌ lazy-vol3 "), "{screen}");
        assert!(rows[1].starts_with("│Capture  cap"), "{screen}");
        assert!(rows[1].contains("│ Symbols "), "{screen}");
        if width >= 60 {
            assert!(rows[1].contains("capture.raw │"), "{screen}");
        }
        assert!(
            rows[2].starts_with('├') && rows[2].ends_with('┤'),
            "{screen}"
        );
        let controls = rows.iter().find(|row| row.contains("Controls")).unwrap();
        assert!(
            controls.starts_with('├') && controls.ends_with('┤'),
            "{screen}"
        );
        if width == 120 {
            let divider = rows[2].chars().position(|ch| ch == '┬').unwrap();
            assert_eq!(controls.chars().nth(divider), Some('┴'), "{screen}");
        }
        if width >= 60 {
            let heading = rows.iter().position(|row| row.contains("Value")).unwrap();
            let value = rows[heading].find("│ Value").unwrap();
            let divider = rows[heading][..value].chars().count();
            assert_eq!(
                rows[heading + 1].chars().nth(divider),
                Some('┼'),
                "{screen}"
            );
            assert_eq!(
                rows[heading + 2].chars().nth(divider),
                Some('│'),
                "{screen}"
            );
        }
    }
}

#[test]
fn review_opening_shows_search_paths_and_can_quit_immediately() {
    let custom = PathBuf::from("custom-symbols");
    let mut startup = Startup::open(Launch {
        image: PathBuf::from("missing-lazy-ui-fixture.raw"),
        custom: Some(custom.clone()),
        offline: true,
    });
    let deadline = Instant::now() + Duration::from_secs(5);
    while !startup.update() {
        assert!(
            Instant::now() < deadline,
            "opening did not report symbol paths"
        );
        std::thread::yield_now();
    }
    assert!(startup.is_opening());
    let details = startup.details();
    let paths = std::iter::once(custom).chain(default_symbol_paths());
    for path in paths {
        assert!(details.contains(&format!("  {}\n", path.display())));
    }
    let mut app = App::new(startup, PluginRegistry::new()).unwrap();
    for (width, height, stripe) in [(120, 30, "│"), (60, 20, "─"), (1, 1, "")] {
        let mut terminal = Terminal::new(TestBackend::new(width, height)).unwrap();
        terminal.draw(|frame| app.draw(frame)).unwrap();
        assert!(
            terminal
                .backend()
                .buffer()
                .content()
                .iter()
                .any(|cell| cell.symbol() == stripe)
                || stripe.is_empty()
        );
    }
    press(&mut app, KeyCode::Char('q'));
    assert!(app.can_exit());
}
