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
fn selection_is_locked_until_the_write_finishes_then_clears_the_grid() {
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
    tick_until(&mut app, |app| app.result.is_some());
    assert_eq!(
        fs::read(directory.join("ui-probe.txt")).unwrap(),
        b"complete"
    );
    assert!(matches!(&app.result, Some(RunEvent::Done(grid)) if grid.len() == 1));

    press(&mut app, KeyCode::Down);
    assert_eq!(app.plugins.selected().unwrap().name(), "tests.second");
    assert!(app.result.is_none());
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

fn tick_until(app: &mut App, done: impl Fn(&App) -> bool) {
    let deadline = Instant::now() + Duration::from_secs(5);
    while !done(app) {
        assert!(Instant::now() < deadline, "background job did not finish");
        app.tick().unwrap();
        std::thread::yield_now();
    }
}

#[test]
fn retry_key_attaches_a_newly_available_isf_to_the_open_session() {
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
    app.use_session(session);
    assert!(!app.startup.has_symbols);

    fs::write(
        directory.join(format!("{}-1.json", "E9".repeat(16))),
        r#"{"symbols":{"PsActiveProcessHead":{"address":256}}}"#,
    )
    .unwrap();
    press(&mut app, KeyCode::Char('r'));
    assert!(app.session.is_none());
    tick_until(&mut app, |app| app.session.is_some());
    assert!(app.startup.has_symbols, "{}", app.startup.details());
    assert_eq!(app.startup.os, OperatingSystem::Windows);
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
fn loading_quit_is_immediate_and_the_stripe_adapts_on_resize() {
    let startup = Startup::open(Launch {
        image: PathBuf::from("missing-lazy-ui-fixture.raw"),
        custom: None,
        offline: true,
    });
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
