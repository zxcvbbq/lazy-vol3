use std::{
    fs,
    path::PathBuf,
    sync::{Arc, Mutex, mpsc},
    time::Duration,
};

use lazy_vol3::Result;
use lazy_vol3::app::{Launch, Session};
use lazy_vol3::framework::context::{Configuration, Context};
use lazy_vol3::framework::plugins::{Plugin, Requirement, report_diagnostic, write_extracted};
use lazy_vol3::framework::renderers::{Column, TreeGrid};
use lazy_vol3::ui::worker::{RunEvent, RunRequest, Worker};

struct Probe {
    entered: mpsc::Sender<()>,
    release: Mutex<mpsc::Receiver<bool>>,
}

impl Plugin for Probe {
    fn name(&self) -> &'static str {
        "worker.Probe"
    }
    fn description(&self) -> &'static str {
        "Worker test fixture"
    }
    fn requirements(&self) -> Vec<Requirement> {
        Vec::new()
    }
    fn columns(&self) -> Vec<Column> {
        Vec::new()
    }
    fn run(&self, _: Arc<Context>, _: &Configuration) -> Result<TreeGrid> {
        self.entered.send(()).unwrap();
        if self
            .release
            .lock()
            .unwrap()
            .recv_timeout(Duration::from_secs(5))
            .unwrap()
        {
            report_diagnostic(format_args!("test plugin warning"));
            write_extracted("test.txt", b"finished")?;
            Ok(TreeGrid::new(self.columns()))
        } else {
            panic!("test plugin panicked");
        }
    }
}

#[test]
fn worker_checks_directory_rejects_overlap_and_recovers_after_a_panic() {
    let directory = std::env::temp_dir().join(format!("lazy-ui-worker-{}", std::process::id()));
    fs::create_dir(&directory).unwrap();
    let image = directory.join("capture.raw");
    fs::write(&image, [0; 8192]).unwrap();
    let session = Arc::new(
        Session::open(Launch {
            image: image.clone(),
            custom: None,
            offline: true,
        })
        .unwrap(),
    );
    let (entered, observed) = mpsc::channel();
    let (release, gate) = mpsc::channel::<bool>();
    let plugin = Arc::new(Probe {
        entered,
        release: Mutex::new(gate),
    });
    let request = |output_dir: PathBuf| RunRequest {
        plugin: plugin.clone(),
        values: Vec::new(),
        output_dir,
    };
    let mut worker = Worker::default();
    for invalid in [image, directory.join("missing")] {
        assert!(worker.start(session.clone(), request(invalid.clone())));
        let Some(RunEvent::Failed(error)) = worker.wait() else {
            panic!("accepted {invalid:?}")
        };
        assert!(error.to_string().contains("existing directory"));
        assert!(observed.try_recv().is_err());
    }

    assert!(worker.start(session.clone(), request(directory.clone())));
    observed.recv_timeout(Duration::from_secs(5)).unwrap();
    assert!(worker.is_busy());
    assert!(worker.poll().is_none());
    assert!(!worker.start(session.clone(), request(directory.clone())));
    release.send(false).unwrap();
    let Some(RunEvent::Failed(error)) = worker.wait() else {
        panic!("missed plugin panic")
    };
    assert!(error.to_string().contains("test plugin panicked"));
    assert!(!worker.is_busy());

    assert!(worker.start(session.clone(), request(directory.clone())));
    observed.recv_timeout(Duration::from_secs(5)).unwrap();
    release.send(true).unwrap();
    assert!(matches!(worker.wait(), Some(RunEvent::Done(_))));
    assert_eq!(worker.diagnostic(), Some("test plugin warning"));
    assert_eq!(fs::read(directory.join("test.txt")).unwrap(), b"finished");
    drop(session);
    fs::remove_dir_all(directory).unwrap();
}
