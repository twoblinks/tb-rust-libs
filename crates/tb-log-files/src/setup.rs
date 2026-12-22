//! Logging set up for a desktop program (feature `setup`): the `tb-logging`
//! crate's text on stderr and the log files, as the kind of program
//! ([`Program`]) needs them.

use std::ffi::OsString;
use std::fmt;
use std::path::PathBuf;
use std::time::SystemTime;

pub use tb_logging::{BuiltIn, built_in};
use tracing_subscriber::Registry;
use tracing_subscriber::layer::Layered;

use crate::{Log, LogFiles, Program, default_dir};

/// How a desktop program logs: its log files (`<app>.<YYYY-MM-DD>.log` in
/// [`default_dir`], or in `logs` of the directory a variable names) and
/// stderr, as its [`Program`] needs them. [`Setup::init`] sets it up.
///
/// ```rust,ignore
/// let log = tb_log_files::Setup::new("example", Program::Window, tb_log_files::built_in!())
///     .state_dir_env("EXAMPLE_STATE_DIR")
///     .filter("warn,example=info")
///     .init();
/// ```
pub struct Setup {
    app: String,
    program: Program,
    built_in: BuiltIn,
    state_dir_env: Option<String>,
    filter: String,
    layers: Vec<SetupLayer>,
}

/// The subscriber that a layer of [`Setup::layer`] is added to: the
/// filter (`RUST_LOG`, else [`Setup::filter`]) on a registry.
pub type SetupSubscriber = Layered<tb_logging::EnvFilter, Registry>;

type SetupLayer = Box<dyn tracing_subscriber::Layer<SetupSubscriber> + Send + Sync>;

impl fmt::Debug for Setup {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Setup")
            .field("app", &self.app)
            .field("program", &self.program)
            .field("built_in", &self.built_in)
            .field("state_dir_env", &self.state_dir_env)
            .field("filter", &self.filter)
            .field("layers", &self.layers.len())
            .finish()
    }
}

impl Setup {
    /// Logging for `app`, a [`Program`] of that kind, with the filter
    /// `info`. `app` names the files and their directory. `built_in`:
    /// [`built_in!`], written in the binary's crate.
    #[must_use]
    pub fn new(app: impl Into<String>, program: Program, built_in: BuiltIn) -> Self {
        Self {
            app: app.into(),
            program,
            built_in,
            state_dir_env: None,
            filter: "info".to_owned(),
            layers: Vec::new(),
        }
    }

    /// The files go to `$<var>/logs` when the environment variable `var`
    /// is set and not empty: a program whose state directory it names
    /// keeps the logs of each state apart (two instances on one computer).
    #[must_use]
    pub fn state_dir_env(mut self, var: impl Into<String>) -> Self {
        self.state_dir_env = Some(var.into());
        self
    }

    /// The filter without `RUST_LOG` (`EnvFilter`'s directives, such as
    /// `warn,app=info`), instead of `info`.
    #[must_use]
    pub fn filter(mut self, directives: impl Into<String>) -> Self {
        self.filter = directives.into();
        self
    }

    /// Adds a layer after the stderr output and the files, for every
    /// [`Program`] (also a [`Program::Command`], which writes no files):
    /// a collector that sends some records elsewhere. Several calls add
    /// several layers.
    ///
    /// The filter (`RUST_LOG`, else [`Setup::filter`]) applies first: the
    /// layer sees only the records that it lets through, as the files do.
    /// To see fewer, give the layer a filter of its own
    /// (`layer.with_filter(Targets::new()...)`): it applies to that layer
    /// alone, not to stderr, the files or the other layers.
    #[must_use]
    pub fn layer(
        mut self,
        layer: impl tracing_subscriber::Layer<SetupSubscriber> + Send + Sync + 'static,
    ) -> Self {
        self.layers.push(layer.boxed());
        self
    }

    /// The log files: in `$<var>/logs` ([`Setup::state_dir_env`]), else in
    /// [`default_dir`]; `None` without a home directory. Also for a
    /// [`Program::Command`], which does not write them.
    #[must_use]
    pub fn files(&self) -> Option<LogFiles> {
        let state_dir = self.state_dir_env.as_ref().and_then(std::env::var_os);
        files_in(&self.app, state_dir, default_dir(&self.app))
    }

    /// Sets up logging with the `tb-logging` crate: text on stderr (colours
    /// on a terminal) but for a [`Program::Terminal`], the log files but
    /// for a [`Program::Command`], a panic as an error record. No journal
    /// and no JSON lines, also under systemd. `RUST_LOG`, else
    /// [`Setup::filter`], selects the records.
    ///
    /// Returns the files written, from now; `None` for a command, and when
    /// the files cannot be written: a warning says why, on stderr (for a
    /// terminal interface before its screen starts, its only chance) and
    /// as a record.
    ///
    /// # Panics
    ///
    /// When a global tracing subscriber is set already.
    #[must_use = "the log window and its badge follow the files"]
    pub fn init(self) -> Option<Log> {
        let since = SystemTime::now();
        let filter = tb_logging::EnvFilter::try_from_default_env()
            .unwrap_or_else(|_| tb_logging::EnvFilter::new(&self.filter));
        let mut setup = tb_logging::Logging::new(self.built_in)
            .filter(filter)
            .journal(false)
            .json(false);
        if self.program == Program::Terminal {
            setup = setup.writer(tb_logging::Writer::Discard);
        }
        let files = if self.program == Program::Command {
            None
        } else {
            self.files()
        };
        let mut problem = None;
        let mut log = None;
        if let Some(files) = files {
            match files.layer() {
                Ok(layer) => {
                    setup = setup.layer(layer);
                    log = Some(Log { files, since });
                }
                Err(e) => problem = Some((e, files)),
            }
        }
        for layer in self.layers {
            setup = setup.layer(layer);
        }
        setup.init();
        if let Some((e, files)) = problem {
            if self.program == Program::Terminal {
                eprintln!("warning: no log files in {}: {e}", files.dir().display());
            }
            tracing::warn!(error = %e, dir = %files.dir().display(), "no log files");
        }
        log
    }
}

/// The files of `app`: in `state_dir`'s `logs` when it is set and not
/// empty, else in `default`.
fn files_in(app: &str, state_dir: Option<OsString>, default: Option<PathBuf>) -> Option<LogFiles> {
    let dir = match state_dir.filter(|d| !d.is_empty()) {
        Some(state_dir) => PathBuf::from(state_dir).join("logs"),
        None => default?,
    };
    Some(LogFiles::new(dir, app))
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::*;

    #[test]
    fn the_state_dir_keeps_its_own_logs() {
        let default = Some(PathBuf::from("/home/me/.local/state/example/logs"));
        let files = files_in("example", Some("/tmp/two".into()), default.clone()).unwrap();
        assert_eq!(files.dir(), Path::new("/tmp/two/logs"));
        assert_eq!(files.name(), "example");
        let files = files_in("example", None, default.clone()).unwrap();
        assert_eq!(files.dir(), Path::new("/home/me/.local/state/example/logs"));
        let files = files_in("example", Some("".into()), default).unwrap();
        assert_eq!(files.dir(), Path::new("/home/me/.local/state/example/logs"));
        assert!(files_in("example", None, None).is_none());
    }

    #[test]
    fn without_a_variable_the_files_are_in_the_default_dir() {
        let setup = Setup::new("app", Program::Window, built_in!());
        assert_eq!(
            setup.files().map(|f| f.dir().to_owned()),
            default_dir("app")
        );
    }
}
