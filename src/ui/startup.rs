//! Opening and retrying symbols can scan the image or wait for the network.

use std::{
    panic::{AssertUnwindSafe, catch_unwind},
    path::PathBuf,
    sync::mpsc::{self, Receiver},
};

use crate::app::{Launch, Session, reload_symbols};
use crate::framework::{automagic::OpenPhase, cache, plugins::OperatingSystem};
use crate::{Result, VolatilityError};

use super::worker::{Job, panic_error};

pub(super) struct Startup {
    pub image: PathBuf,
    pub os: OperatingSystem,
    pub has_symbols: bool,
    supported: bool,
    offline: bool,
    notes: Vec<String>,
    paths: Vec<PathBuf>,
    phase: Option<OpenPhase>,
    updates: Option<Receiver<OpenUpdate>>,
    retry: bool,
    retry_error: Option<String>,
    job: Option<Job<Result<Opened>>>,
}

enum OpenUpdate {
    Paths(Vec<PathBuf>),
    Phase(OpenPhase),
}

pub(super) struct Opened {
    pub session: Session,
    retry_error: Option<VolatilityError>,
}

impl Startup {
    fn new(options: &Launch) -> Self {
        Self {
            image: options.image.clone(),
            os: OperatingSystem::Any,
            supported: true,
            has_symbols: false,
            offline: options.offline,
            notes: Vec::new(),
            paths: Vec::new(),
            phase: None,
            updates: None,
            retry: false,
            retry_error: None,
            job: None,
        }
    }

    pub(super) fn ready(session: &Session) -> Self {
        let mut startup = Self::new(session.launch());
        startup.observe(session);
        startup
    }

    pub(super) fn open(options: Launch) -> Self {
        let mut startup = Self::new(&options);
        let (sender, updates) = mpsc::channel();
        startup.updates = Some(updates);
        startup.job = Some(Job::start(move || {
            let finder = options.symbol_finder();
            let _ = sender.send(OpenUpdate::Paths(finder.base_paths().to_vec()));
            let session = Session::open_with_finder(options, finder, |phase| {
                let _ = sender.send(OpenUpdate::Phase(phase));
            })?;
            Ok(Opened {
                session,
                retry_error: None,
            })
        }));
        startup
    }

    pub(super) fn retry(&mut self, mut session: Session) {
        self.retry = true;
        self.retry_error = None;
        self.job = Some(Job::start(move || {
            let result = catch_unwind(AssertUnwindSafe(|| reload_symbols(&mut session)))
                .unwrap_or_else(|payload| Err(panic_error(payload.as_ref())));
            Ok(Opened {
                session,
                retry_error: result.err(),
            })
        }));
    }

    pub(super) fn is_opening(&self) -> bool {
        self.job.is_some() && !self.retry
    }

    pub(super) fn update(&mut self) -> bool {
        let Some(updates) = &self.updates else {
            return false;
        };
        let mut changed = false;
        for update in updates.try_iter() {
            match update {
                OpenUpdate::Paths(paths) => self.paths = paths,
                OpenUpdate::Phase(phase) => self.phase = Some(phase),
            }
            changed = true;
        }
        changed
    }

    pub(super) fn poll(&mut self) -> Option<Result<Session>> {
        if !self.job.as_ref().is_some_and(Job::is_finished) {
            return None;
        }
        let opened = self.job.take()?.join().and_then(|result| result);
        self.updates = None;
        self.retry = false;
        Some(opened.map(|opened| {
            self.observe(&opened.session);
            self.retry_error = opened.retry_error.map(|error| error.to_string());
            opened.session
        }))
    }

    fn observe(&mut self, session: &Session) {
        let result = session.result();
        self.phase = Some(OpenPhase::Ready);
        self.os = result.operating_system;
        self.supported = result.kernel_supported;
        self.has_symbols = result.kernel_module.is_some();
        self.notes.clone_from(&result.notes);
        self.paths = session.finder().base_paths().to_vec();
    }

    pub(super) fn os_label(&self) -> &str {
        match self.os {
            OperatingSystem::Any if self.job.is_some() => "Detecting…",
            OperatingSystem::Any => "Unknown OS",
            OperatingSystem::Windows => "Windows",
            OperatingSystem::Linux => "Linux",
            OperatingSystem::Mac => "macOS",
        }
    }

    pub(super) fn status(&self) -> String {
        if self.retry {
            return "Retrying symbols…".into();
        }
        match self.phase {
            Some(OpenPhase::Ready) if self.retry_error.is_some() => {
                "Symbol retry failed · i details".into()
            }
            None => "Opening capture…".into(),
            Some(OpenPhase::Stacking) => "Stacking image layers…".into(),
            Some(OpenPhase::Probing(os)) => {
                format!("Checking {} and looking up symbols…", os.as_str())
            }
            Some(OpenPhase::Ready) if self.job.is_some() => "Finishing capture setup…".into(),
            Some(OpenPhase::Ready) if self.has_symbols => "Symbols loaded".into(),
            Some(OpenPhase::Ready) if !self.supported => "Unsupported kernel".into(),
            Some(OpenPhase::Ready) if self.os == OperatingSystem::Any => {
                "Symbols unavailable".into()
            }
            Some(OpenPhase::Ready) => "Kernel symbols missing".into(),
        }
    }

    pub(super) fn details(&self) -> String {
        let mut details = vec![
            self.image.display().to_string(),
            self.status(),
            String::new(),
        ];
        details.extend(self.notes.iter().cloned());
        if let Some(error) = &self.retry_error {
            details.push(format!("Retry failed: {error}"));
        }
        details.extend([String::new(), "Symbol search locations".into()]);
        details.extend(
            self.paths
                .iter()
                .map(|path| format!("  {}", path.display())),
        );
        details.push("  Bundled symbols".into());
        if let Some(cache) = cache::entry("") {
            details.push(format!("  Cache  {}", cache.display()));
        }
        details.push(if self.offline {
            "  Offline · local files and cache only".into()
        } else {
            "  Online · Microsoft PDB or Linux/macOS symbol index after a local miss".into()
        });
        details.join("\n")
    }
}
