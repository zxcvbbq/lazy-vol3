//! The plugin job owns its options and output settings until it finishes.

use std::{
    any::Any,
    path::PathBuf,
    sync::Arc,
    thread::{self, JoinHandle},
};

use crate::app::Session;
use crate::framework::plugins::{Plugin, with_run_output};
use crate::framework::renderers::TreeGrid;
use crate::{Result, VolatilityError};

pub struct RunRequest {
    pub plugin: Arc<dyn Plugin>,
    pub values: Vec<(String, String)>,
    pub output_dir: PathBuf,
}

pub enum RunEvent {
    Done(TreeGrid),
    Failed(VolatilityError),
}

#[derive(Default)]
pub struct Worker {
    job: Option<Job<(Result<TreeGrid>, Option<String>)>>,
    diagnostic: Option<String>,
}

impl Worker {
    pub fn is_busy(&self) -> bool {
        self.job.is_some()
    }

    /// Returns false if a previous job still needs to be collected.
    pub fn start(&mut self, session: Arc<Session>, request: RunRequest) -> bool {
        if self.is_busy() {
            return false;
        }
        self.diagnostic = None;
        self.job = Some(Job::start(move || {
            if !request.output_dir.is_dir() {
                return (
                    Err(VolatilityError::Other(format!(
                        "Output directory must be an existing directory: {}",
                        request.output_dir.display()
                    ))),
                    None,
                );
            }
            with_run_output(request.output_dir, || {
                session.run(request.plugin.as_ref(), &request.values)
            })
        }));
        true
    }

    pub fn poll(&mut self) -> Option<RunEvent> {
        if self.job.as_ref().is_some_and(Job::is_finished) {
            return self.wait();
        }
        None
    }

    pub fn wait(&mut self) -> Option<RunEvent> {
        let (result, diagnostic) = match self.job.take()?.join() {
            Ok(completed) => completed,
            Err(error) => (Err(error), None),
        };
        self.diagnostic = diagnostic;
        Some(match result {
            Ok(grid) => RunEvent::Done(grid),
            Err(error) => RunEvent::Failed(error),
        })
    }

    pub fn diagnostic(&self) -> Option<&str> {
        self.diagnostic.as_deref()
    }
}

impl Drop for Worker {
    fn drop(&mut self) {
        // On a terminal error or unwind, the extraction still gets to finish.
        let _ = self.wait();
    }
}

pub(crate) struct Job<T>(JoinHandle<T>);

impl<T: Send + 'static> Job<T> {
    pub(crate) fn start(work: impl FnOnce() -> T + Send + 'static) -> Self {
        Self(thread::spawn(work))
    }

    pub(crate) fn is_finished(&self) -> bool {
        self.0.is_finished()
    }

    pub(crate) fn join(self) -> Result<T> {
        self.0
            .join()
            .map_err(|payload| panic_error(payload.as_ref()))
    }
}

pub(crate) fn panic_error(payload: &(dyn Any + Send)) -> VolatilityError {
    let message = payload
        .downcast_ref::<String>()
        .map(String::as_str)
        .or_else(|| payload.downcast_ref::<&str>().copied())
        .unwrap_or("unknown panic");
    VolatilityError::Other(format!("Analysis panicked: {message}"))
}
