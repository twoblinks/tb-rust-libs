//! Log files of a desktop program, beside its other output: text without
//! colours in a directory of its own, a file per day (UTC),
//! `<name>.<YYYY-MM-DD>.log`, the newest [`LogFiles::keep`] kept. The
//! program adds [`LogFiles::layer`] to its tracing subscriber (with the
//! `tb-logging` crate: `Logging::layer`); a log viewer finds the current file
//! with [`LogFiles::newest`].
//!
//! With the feature `setup`, [`Setup`] sets up a desktop program's logging
//! with the `tb-logging` crate: stderr and the files, as its [`Program`]
//! needs them, and further layers ([`Setup::layer`]). It returns the
//! [`Log`] that the program's log window follows.

#[cfg(feature = "setup")]
mod setup;

use std::io;
use std::path::{Path, PathBuf};
use std::time::SystemTime;

use tracing_appender::rolling::{RollingFileAppender, Rotation};
use tracing_subscriber::fmt::format::{DefaultFields, Format};
use tracing_subscriber::registry::LookupSpan;

/// The layer of [`LogFiles::layer`].
pub type Layer<S> = tracing_subscriber::fmt::Layer<S, DefaultFields, Format, RollingFileAppender>;

/// How many files [`LogFiles::new`] keeps: a week of days with records.
pub const KEEP: usize = 7;
/// The extension of the log files.
const EXTENSION: &str = "log";

#[cfg(feature = "setup")]
pub use crate::setup::{BuiltIn, Setup, SetupSubscriber, built_in};

/// The kind of desktop program that logs, which decides where to
/// ([`Setup`]).
#[cfg(feature = "setup")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Program {
    /// A window: stderr and the files.
    Window,
    /// A terminal interface: the files only, as stderr would break its
    /// screen.
    Terminal,
    /// A command: stderr only.
    Command,
}

/// The log files a program writes, from when: what a log viewer follows.
#[derive(Debug, Clone)]
pub struct Log {
    /// The files.
    pub files: LogFiles,
    /// When logging began: the errors after it are this run's.
    pub since: SystemTime,
}

/// Where a program's log files are and what they are called.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LogFiles {
    dir: PathBuf,
    name: String,
    keep: usize,
}

impl LogFiles {
    /// The files `<name>.<YYYY-MM-DD>.log` in `dir`, the newest [`KEEP`]
    /// kept. [`LogFiles::layer`] deletes the older ones at its start, by
    /// the dates in their names. The directory must hold nothing else: when
    /// a new day's file begins, tracing-appender deletes the oldest files
    /// (by creation time) whose names start with `name` and end in `log`,
    /// also other files of that form, until `keep` are left. [`default_dir`]
    /// is the platform's place for logs.
    #[must_use]
    pub fn new(dir: impl Into<PathBuf>, name: impl Into<String>) -> Self {
        Self {
            dir: dir.into(),
            name: name.into(),
            keep: KEEP,
        }
    }

    /// Keeps the newest `files` files (at least 1) instead of [`KEEP`],
    /// and the one a new day begins until the next start or day. Today's
    /// file is never deleted, also not when the program restarts or a
    /// second process starts (unless files with later dates are there).
    #[must_use]
    pub fn keep(mut self, files: usize) -> Self {
        self.keep = files.max(1);
        self
    }

    /// The directory of the files.
    #[must_use]
    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// The files' name before the date.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    /// The newest log file: the latest date in a name of these files.
    /// `None` when the directory has none or does not exist.
    ///
    /// # Errors
    ///
    /// The directory cannot be read.
    pub fn newest(&self) -> io::Result<Option<PathBuf>> {
        match self.by_date() {
            Ok(files) => Ok(files.into_iter().next().map(|(_, path)| path)),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e),
        }
    }

    /// These files in the directory with their dates, the newest first.
    fn by_date(&self) -> io::Result<Vec<(String, PathBuf)>> {
        let mut files = Vec::new();
        for entry in std::fs::read_dir(&self.dir)? {
            let entry = entry?;
            // tracing-appender also counts only files.
            if !entry.file_type()?.is_file() {
                continue;
            }
            let Some(file_name) = entry.file_name().to_str().map(str::to_owned) else {
                continue;
            };
            if let Some(date) = self.date_of(&file_name) {
                files.push((date.to_owned(), entry.path()));
            }
        }
        // The dates are YYYY-MM-DD: their order is the text's.
        files.sort_unstable_by(|(a, _), (b, _)| b.cmp(a));
        Ok(files)
    }

    /// Deletes all but the newest `keep` files, by the dates in their
    /// names: today's file, the latest date, stays. Not by creation time,
    /// as tracing-appender does: files created within one tick of the
    /// kernel's clock have the same one, and copied or restored files have
    /// that of the copy.
    fn prune(&self) -> io::Result<()> {
        for (_, path) in self.by_date()?.iter().skip(self.keep) {
            // Another process may have deleted it already. One that cannot
            // be deleted stays, and the program still logs; tracing is not
            // set up yet, so the error goes to stderr, as tracing-appender's.
            match std::fs::remove_file(path) {
                Err(e) if e.kind() != io::ErrorKind::NotFound => {
                    eprintln!("tb-log-files: cannot delete {}: {e}", path.display());
                }
                _ => {}
            }
        }
        Ok(())
    }

    /// The date in `file_name` when it is one of these files'.
    fn date_of<'a>(&self, file_name: &'a str) -> Option<&'a str> {
        let date = Path::new(file_name)
            .file_stem()?
            .to_str()?
            .strip_prefix(self.name.as_str())?
            .strip_prefix('.')?;
        let extension = Path::new(file_name).extension()?;
        (extension == EXTENSION && is_date(date)).then_some(date)
    }

    /// The tracing layer that writes the records to today's file
    /// (appending, so that several processes can share it), and to a new
    /// one each day (UTC), as text with times, without colours. It creates
    /// the directory and its parents, the directory readable by its owner
    /// alone (0700 on Unix): the records may name the person's devices and
    /// accounts. A directory that exists keeps its mode.
    ///
    /// # Errors
    ///
    /// The directory cannot be created or read.
    pub fn layer<S>(&self) -> io::Result<Layer<S>>
    where
        S: tracing::Subscriber + for<'a> LookupSpan<'a>,
    {
        private_dir(&self.dir)?;
        self.prune()?;
        // tracing-appender prunes by creation time to `max_log_files - 1`
        // before it opens a file: at the start, after `prune`, it finds
        // fewer and deletes none (when the directory holds nothing else); when a new day begins, `keep` stay
        // besides the new day's file.
        let appender = RollingFileAppender::builder()
            .rotation(Rotation::DAILY)
            .filename_prefix(self.name.as_str())
            .filename_suffix(EXTENSION)
            .max_log_files(self.keep + 1)
            .build(&self.dir)
            .map_err(io::Error::other)?;
        Ok(tracing_subscriber::fmt::layer()
            .with_ansi(false)
            .with_writer(appender))
    }
}

/// Creates `dir` and its missing parents, closed to other users on Unix.
fn private_dir(dir: &Path) -> io::Result<()> {
    let mut builder = std::fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt as _;
        builder.mode(0o700);
    }
    builder.create(dir)
}

/// Whether `text` is a date as the files' names have it, `YYYY-MM-DD`.
fn is_date(text: &str) -> bool {
    let bytes = text.as_bytes();
    bytes.len() == 10
        && bytes.iter().enumerate().all(|(i, b)| match i {
            4 | 7 => *b == b'-',
            _ => b.is_ascii_digit(),
        })
}

/// The platform's place for the logs of the program `app`:
/// `~/Library/Logs/<app>` on macOS, `$XDG_STATE_HOME/<app>/logs`
/// (`~/.local/state/<app>/logs`) on Linux, `<local app data>\<app>\logs`
/// on Windows. `None` without a home directory.
#[must_use]
pub fn default_dir(app: &str) -> Option<PathBuf> {
    if cfg!(target_os = "macos") {
        Some(dirs::home_dir()?.join("Library").join("Logs").join(app))
    } else {
        let base = dirs::state_dir().or_else(dirs::data_local_dir)?;
        Some(base.join(app).join("logs"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_newest_file_is_the_latest_date() {
        let dir = std::env::temp_dir().join(format!("logging-newest-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let files = LogFiles::new(&dir, "app");
        assert_eq!(files.newest().unwrap(), None, "no directory");
        std::fs::create_dir_all(&dir).unwrap();
        assert_eq!(files.newest().unwrap(), None, "no files");
        for name in [
            "app.2026-11-30.log",
            "app.2026-12-02.log",
            "app.2026-12-01.log",
            // Not one of the files.
            "app.2026-12-09.txt",
            "app-other.2026-12-09.log",
            "app.latest.log",
            "app.2026-12-9.log",
            "other.2026-12-10.log",
        ] {
            std::fs::write(dir.join(name), "").unwrap();
        }
        assert_eq!(
            files.newest().unwrap(),
            Some(dir.join("app.2026-12-02.log"))
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn the_layer_writes_text_to_the_newest_file() {
        use tracing_subscriber::layer::SubscriberExt as _;

        let dir = std::env::temp_dir().join(format!("log-files-layer-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        // Missing parents are created.
        let files = LogFiles::new(dir.join("logs"), "app");
        let subscriber = tracing_subscriber::registry().with(files.layer().unwrap());
        tracing::subscriber::with_default(subscriber, || {
            tracing::warn!(answer = 42, "to the file");
        });
        let newest = files.newest().unwrap().expect("a log file");
        let text = std::fs::read_to_string(&newest).unwrap();
        assert_eq!(text.lines().count(), 1, "{text}");
        assert!(
            text.contains(" WARN tb_log_files::tests: to the file answer=42"),
            "{text}"
        );
        assert!(!text.contains('\x1b'), "no colours: {text:?}");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_layer_needs_its_directory() {
        let path = std::env::temp_dir().join(format!("log-files-no-dir-{}", std::process::id()));
        std::fs::write(&path, "a file, not a directory").unwrap();
        let layer = LogFiles::new(&path, "app").layer::<tracing_subscriber::Registry>();
        std::fs::remove_file(&path).unwrap();
        assert!(layer.is_err());
    }

    #[test]
    fn a_restart_keeps_todays_file_and_the_older_ones() {
        use tracing_subscriber::layer::SubscriberExt as _;

        let dir = std::env::temp_dir().join(format!("log-files-restart-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        // An older day's file, created first: the oldest by creation time.
        std::fs::write(dir.join("app.2000-01-01.log"), "old\n").unwrap();
        let files = LogFiles::new(&dir, "app").keep(1);
        for run in ["first", "second"] {
            // Each start builds the layer anew, as a restart or a second
            // process does.
            let subscriber = tracing_subscriber::registry().with(files.layer().unwrap());
            tracing::subscriber::with_default(subscriber, || tracing::warn!("{run} run"));
        }
        // Both starts write to one file unless the UTC day changes between
        // them, within the same millisecond or so.
        let newest = files.newest().unwrap().expect("today's file");
        let text = std::fs::read_to_string(&newest).unwrap();
        assert!(
            text.contains("first run") && text.contains("second run"),
            "{text}"
        );
        // keep(1): the older day's file went at the second start.
        let names: Vec<_> = std::fs::read_dir(&dir)
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        assert_eq!(names.len(), 1, "{names:?}");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_start_keeps_the_latest_dates_whatever_the_creation_order() {
        let dir = std::env::temp_dir().join(format!("log-files-prune-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        // The later day's file created first: the oldest by creation time.
        for name in [
            "app.2000-01-03.log",
            "app.2000-01-01.log",
            "app.2000-01-02.log",
        ] {
            std::fs::write(dir.join(name), "old\n").unwrap();
        }
        let files = LogFiles::new(&dir, "app").keep(2);
        files.layer::<tracing_subscriber::Registry>().unwrap();
        let today = files.newest().unwrap().expect("today's file");
        let mut names: Vec<_> = std::fs::read_dir(&dir)
            .unwrap()
            .map(|e| e.unwrap().path())
            .collect();
        names.sort();
        // keep(2): the two latest dates, and today's file begun at the start.
        assert_eq!(
            names,
            [
                dir.join("app.2000-01-02.log"),
                dir.join("app.2000-01-03.log"),
                today
            ]
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn the_directory_is_closed_to_others() {
        use std::os::unix::fs::PermissionsExt as _;

        let dir = std::env::temp_dir().join(format!("log-files-mode-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let files = LogFiles::new(dir.join("logs"), "app");
        files.layer::<tracing_subscriber::Registry>().unwrap();
        let mode = std::fs::metadata(files.dir()).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o700);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn dates_are_years_months_days() {
        assert!(is_date("2026-12-04"));
        for not in [
            "",
            "2026-12-4",
            "2026/12/04",
            "20261204xx",
            "2026-12-04x",
            "abcd-ef-gh",
        ] {
            assert!(!is_date(not), "{not:?}");
        }
    }

    #[test]
    fn keep_keeps_at_least_one() {
        assert_eq!(LogFiles::new("d", "a").keep, KEEP);
        assert_eq!(LogFiles::new("d", "a").keep(0).keep, 1);
        assert_eq!(LogFiles::new("d", "a").keep(3).keep, 3);
    }

    #[test]
    fn the_default_dir_ends_in_the_app() {
        let Some(dir) = default_dir("app") else {
            return;
        };
        let end = if cfg!(target_os = "macos") {
            Path::new("Library/Logs/app")
        } else {
            Path::new("app/logs")
        };
        assert!(dir.ends_with(end), "{}", dir.display());
    }
}
