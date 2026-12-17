//! Tracing for a service, set up once in `main`: text on a terminal,
//! the journal under systemd, JSON lines elsewhere (a pod's log), and a
//! panic as one error record.
//!
//! The journal, the JSON lines and the `log` crate's records are the
//! features `journald`, `json` and `log`, all on by default. Without
//! `journald` and `json` the records are text, also under systemd.
//!
//! In the journal and in the JSON lines each record also has its source
//! and the process's attributes, so that a record links to the line of
//! code that wrote it:
//!
//! | Attribute | Journal field | Value |
//! |---|---|---|
//! | `vcs.repository.url.full` | `VCS_REPOSITORY_URL_FULL` | `CRATE_REPOSITORY_URL` when the binary's crate was built |
//! | `code.crate.path` | `CODE_CRATE_PATH` | `CRATE_PATH_IN_REPOSITORY` when the binary's crate was built |
//! | `process.executable.name` | `PROCESS_EXECUTABLE_NAME` | the file name of the running executable, without the " (deleted)" of one replaced on disk |
//! | `vcs.ref.head.revision` | `VCS_REF_HEAD_REVISION` | that pair of `OTEL_RESOURCE_ATTRIBUTES`, read at start |
//! | `code.file.path`, `code.line.number` | `CODE_FILE`, `CODE_LINE` | the record's source (`file!()`, `line!()`) |
//!
//! An attribute without a value is left out. The other pairs of
//! `OTEL_RESOURCE_ATTRIBUTES` are ignored; when it is malformed, none of
//! them count and one warning says why.
//!
//! ```no_run
//! tb_logging::init!();
//! // Or with other settings:
//! tb_logging::Logging::new(tb_logging::built_in!())
//!     .writer(tb_logging::Writer::Stdout)
//!     .init();
//! ```

#[cfg(any(feature = "journald", feature = "json"))]
mod attributes;
#[cfg(feature = "json")]
mod json;

use std::fmt;
use std::io::{self, IsTerminal as _};
#[cfg(any(feature = "journald", feature = "json"))]
use std::path::Path;
use std::sync::OnceLock;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

pub use tracing_subscriber::EnvFilter;
use tracing_subscriber::filter::{LevelFilter, Targets};
#[cfg(feature = "json")]
use tracing_subscriber::fmt::format::JsonFields;
use tracing_subscriber::fmt::writer::BoxMakeWriter;
use tracing_subscriber::layer::{Identity, Layered, SubscriberExt as _};
use tracing_subscriber::util::SubscriberInitExt as _;
use tracing_subscriber::{Layer as _, Registry};

#[cfg(any(feature = "journald", feature = "json"))]
use crate::attributes::{Attribute, Malformed};
#[cfg(feature = "json")]
use crate::json::JsonLine;

/// Values built into the binary: [`built_in!`] reads them where it is
/// written, in the binary's crate. Nix builds set both; `cargo build`
/// neither.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BuiltIn {
    /// The repository's web address, `CRATE_REPOSITORY_URL`
    /// (`https://github.com/example/app`).
    pub repository_url: Option<&'static str>,
    /// The crate's directory in the repository, `CRATE_PATH_IN_REPOSITORY`
    /// (`crates/web`).
    pub crate_path: Option<&'static str>,
}

/// The [`BuiltIn`] values of the crate it is written in: a macro, as
/// `option_env!` reads the environment of the crate being compiled.
#[macro_export]
macro_rules! built_in {
    () => {
        $crate::BuiltIn {
            repository_url: ::core::option_env!("CRATE_REPOSITORY_URL"),
            crate_path: ::core::option_env!("CRATE_PATH_IN_REPOSITORY"),
        }
    };
}

/// Sets up logging with the defaults of [`Logging`]: `RUST_LOG` (else
/// `info`), on stderr. Returns the [`Output`].
///
/// # Panics
///
/// When a global tracing subscriber is set already.
#[macro_export]
macro_rules! init {
    () => {
        $crate::Logging::new($crate::built_in!()).init()
    };
}

/// The stream of the text and the JSON lines, or none. Whether it is a
/// terminal decides between text with colours and the other outputs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Writer {
    /// Standard output.
    Stdout,
    /// Standard error, the default: where stdout is a command's output.
    #[default]
    Stderr,
    /// No stream and no journal: the records go only to the added layers
    /// ([`Logging::layer`]). For a program that owns the terminal, such as
    /// a terminal interface that logs to files. A panic's message still
    /// goes to stderr ([`Logging::init`]).
    Discard,
}

impl Writer {
    fn is_terminal(self) -> bool {
        match self {
            Writer::Stdout => io::stdout().is_terminal(),
            Writer::Stderr => io::stderr().is_terminal(),
            Writer::Discard => false,
        }
    }

    fn make(self) -> BoxMakeWriter {
        match self {
            Writer::Stdout => BoxMakeWriter::new(io::stdout),
            Writer::Stderr => BoxMakeWriter::new(io::stderr),
            Writer::Discard => BoxMakeWriter::new(io::sink),
        }
    }

    /// The device and inode of the stream (`fstat`), which `JOURNAL_STREAM`
    /// names when the stream is the journal's.
    #[cfg(feature = "journald")]
    fn device_inode(self) -> Option<(u64, u64)> {
        use std::os::fd::AsFd as _;
        use std::os::unix::fs::MetadataExt as _;
        let fd = match self {
            Writer::Stdout => io::stdout().as_fd().try_clone_to_owned(),
            Writer::Stderr => io::stderr().as_fd().try_clone_to_owned(),
            Writer::Discard => return None,
        };
        let metadata = std::fs::File::from(fd.ok()?).metadata().ok()?;
        Some((metadata.dev(), metadata.ino()))
    }

    #[cfg(feature = "journald")]
    fn name(self) -> &'static str {
        match self {
            Writer::Stdout => "stdout",
            Writer::Stderr => "stderr",
            Writer::Discard => "nowhere",
        }
    }
}

/// Where the records go, as [`Logging::init`] decided.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Output {
    /// Text with colours (unless `NO_COLOR` is set) on the writer, a
    /// terminal; no attributes.
    Terminal,
    /// The journal (under systemd: `JOURNAL_STREAM` names the writer), with
    /// the attributes as fields. Feature `journald`.
    Journal,
    /// JSON lines on the writer, with the attributes as keys. Feature
    /// `json`.
    Json,
    /// Text without colours on the writer: with `Logging::json` off or
    /// without the feature `json`, or when the journal cannot be reached
    /// (then with a warning).
    Text,
    /// Only the added layers: [`Writer::Discard`].
    Discard,
}

#[cfg(feature = "journald")]
type Journald = Box<dyn FnOnce(tracing_journald::Layer) -> tracing_journald::Layer>;
type BoxedLayer = Box<dyn tracing_subscriber::Layer<Layered<EnvFilter, Registry>> + Send + Sync>;

/// How to log: [`Logging::new`], the settings that differ, then
/// [`Logging::init`].
#[cfg_attr(
    all(feature = "journald", feature = "json"),
    expect(
        clippy::struct_excessive_bools,
        reason = "independent builder settings"
    )
)]
pub struct Logging {
    built_in: BuiltIn,
    filter: Option<EnvFilter>,
    writer: Writer,
    #[cfg(feature = "journald")]
    journal: bool,
    #[cfg(feature = "journald")]
    journal_inherited: bool,
    #[cfg(feature = "journald")]
    journal_always: bool,
    #[cfg(feature = "journald")]
    journald: Option<Journald>,
    #[cfg(feature = "json")]
    json: bool,
    terminal_time: bool,
    layers: Vec<BoxedLayer>,
}

impl fmt::Debug for Logging {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut f = f.debug_struct("Logging");
        f.field("built_in", &self.built_in)
            .field("filter", &self.filter)
            .field("writer", &self.writer);
        #[cfg(feature = "journald")]
        f.field("journal", &self.journal)
            .field("journal_inherited", &self.journal_inherited)
            .field("journal_always", &self.journal_always)
            .field("journald", &self.journald.as_ref().map(|_| "(configured)"));
        #[cfg(feature = "json")]
        f.field("json", &self.json);
        f.field("terminal_time", &self.terminal_time)
            .field("layers", &self.layers.len())
            .finish()
    }
}

impl Logging {
    /// The defaults: `RUST_LOG` (else `info`), stderr, the journal under
    /// systemd, JSON lines elsewhere, times on a terminal (without the
    /// features `journald` and `json`: text). `built_in`:
    /// [`built_in!`], written in the binary's crate.
    #[must_use]
    pub fn new(built_in: BuiltIn) -> Self {
        Self {
            built_in,
            filter: None,
            writer: Writer::default(),
            #[cfg(feature = "journald")]
            journal: true,
            #[cfg(feature = "journald")]
            journal_inherited: false,
            #[cfg(feature = "journald")]
            journal_always: false,
            #[cfg(feature = "journald")]
            journald: None,
            #[cfg(feature = "json")]
            json: true,
            terminal_time: true,
            layers: Vec::new(),
        }
    }

    /// Adds a layer beside the output that [`Logging::init`] chooses, under
    /// the same filter: a desktop program's log files (the `tb-log-files`
    /// crate), whose stderr nobody sees when it is started from the
    /// desktop.
    #[must_use]
    pub fn layer(
        mut self,
        layer: impl tracing_subscriber::Layer<Layered<EnvFilter, Registry>> + Send + Sync + 'static,
    ) -> Self {
        self.layers.push(layer.boxed());
        self
    }

    /// Which records are logged, instead of `RUST_LOG` (else `info`); the
    /// setup warnings and a panic pass any filter ([`Logging::init`]).
    #[must_use]
    pub fn filter(mut self, filter: EnvFilter) -> Self {
        self.filter = Some(filter);
        self
    }

    /// The stream of the text and the JSON lines, instead of stderr.
    #[must_use]
    pub fn writer(mut self, writer: Writer) -> Self {
        self.writer = writer;
        self
    }

    #[cfg(feature = "journald")]
    /// `false`: never the journal; under systemd too the records go to the
    /// writer, as JSON lines (or text), which the journal stores as the
    /// unit's output.
    #[must_use]
    pub fn journal(mut self, journal: bool) -> Self {
        self.journal = journal;
        self
    }

    #[cfg(feature = "journald")]
    /// `true`: the journal whenever `JOURNAL_STREAM` is set, also when it
    /// names another stream than the writer: for a program that a service
    /// runs with the writer redirected (such as rclone's auth proxy, whose
    /// stderr rclone reads). Without it, the journal only when the writer is
    /// the stream `JOURNAL_STREAM` names, as systemd.exec(5) recommends: a
    /// child of a service inherits the variable with other streams.
    #[must_use]
    pub fn journal_inherited(mut self, inherited: bool) -> Self {
        self.journal_inherited = inherited;
        self
    }

    #[cfg(feature = "journald")]
    /// `true`: the journal whenever it can be reached, also without
    /// `JOURNAL_STREAM`, on a terminal and with [`Writer::Discard`]; the
    /// writer only when it cannot be reached. For a program whose output
    /// belongs to someone else, such as a helper that sshd runs for a
    /// client: its records must not reach the client's terminal.
    #[must_use]
    pub fn journal_always(mut self, always: bool) -> Self {
        self.journal_always = always;
        self
    }

    #[cfg(feature = "journald")]
    /// Changes tracing-journald's layer, such as its syslog identifier or
    /// field prefix. The attributes' fields are added after.
    #[must_use]
    pub fn journald(
        mut self,
        configure: impl FnOnce(tracing_journald::Layer) -> tracing_journald::Layer + 'static,
    ) -> Self {
        self.journald = Some(Box::new(configure));
        self
    }

    #[cfg(feature = "json")]
    /// `false`: text without colours instead of JSON lines.
    #[must_use]
    pub fn json(mut self, json: bool) -> Self {
        self.json = json;
        self
    }

    /// `false`: text on a terminal without times, as for a command-line
    /// tool.
    #[must_use]
    pub fn terminal_time(mut self, time: bool) -> Self {
        self.terminal_time = time;
        self
    }

    /// Sets the global tracing subscriber (also for the `log` crate's
    /// records, with the feature `log`) and the panic hook: a panic is one
    /// error record with its location and, when captured
    /// (`RUST_BACKTRACE`), its backtrace; on a terminal also the default
    /// hook's message. Warnings about the setup
    /// (no journal, a malformed `OTEL_RESOURCE_ATTRIBUTES`) are logged
    /// after. The filter always lets the warnings (target `tb_logging::setup`)
    /// and the panic record (`tb_logging::panic`) through, also with
    /// `RUST_LOG=off`: a filter that names only the binary's crate would
    /// drop them, and they say why records lack the journal's fields or the
    /// commit, or why the process ended. Some targets log secrets at trace:
    /// those are logged at debug at most, whatever the filter says (the
    /// `CONNECT` of async-nats, with the connection's token, target
    /// `async_nats::connection`).
    ///
    /// # Panics
    ///
    /// When a global tracing subscriber is set already.
    pub fn init(self) -> Output {
        let filter = self
            .filter
            .unwrap_or_else(|| {
                EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"))
            })
            .add_directive(directive(SETUP, "warn"))
            .add_directive(directive(PANIC, "error"));
        let writer = self.writer;
        let text = || {
            tracing_subscriber::fmt::layer()
                .with_ansi(false)
                .with_writer(writer.make())
                .boxed()
        };
        #[cfg(feature = "journald")]
        let mut no_journal = None;
        #[cfg(any(feature = "journald", feature = "json"))]
        let mut malformed = None;
        let mut chosen: Option<(BoxedLayer, Output)> = None;
        #[cfg(feature = "journald")]
        let mut journald = self.journald;
        #[cfg(feature = "journald")]
        if self.journal && self.journal_always {
            match journal_layer(&self.built_in, journald.take()) {
                Ok((layer, problem)) => {
                    malformed = problem;
                    chosen = Some((layer, Output::Journal));
                }
                Err(e) => no_journal = Some(e),
            }
        }
        if chosen.is_none() && writer == Writer::Discard {
            chosen = Some((Identity::new().boxed(), Output::Discard));
        } else if chosen.is_none() && writer.is_terminal() {
            // The layer's default: colour unless NO_COLOR is set.
            let layer = tracing_subscriber::fmt::layer().with_writer(writer.make());
            let layer = if self.terminal_time {
                layer.boxed()
            } else {
                layer.without_time().boxed()
            };
            chosen = Some((layer, Output::Terminal));
        }
        #[cfg(feature = "journald")]
        if chosen.is_none()
            && self.journal
            && !self.journal_always
            && under_journal(writer, self.journal_inherited)
        {
            chosen = Some(match journal_layer(&self.built_in, journald) {
                Ok((layer, problem)) => {
                    malformed = problem;
                    (layer, Output::Journal)
                }
                Err(e) => {
                    no_journal = Some(e);
                    (text(), Output::Text)
                }
            });
        }
        #[cfg(feature = "json")]
        if chosen.is_none() && self.json {
            let (attributes, problem) = process_attributes(&self.built_in);
            malformed = problem;
            let layer = tracing_subscriber::fmt::layer()
                .with_ansi(false)
                .with_writer(writer.make())
                .fmt_fields(JsonFields::new())
                .event_format(JsonLine::new(&attributes));
            chosen = Some((layer.boxed(), Output::Json));
        }
        let (layer, output) = chosen.unwrap_or_else(|| (text(), Output::Text));
        let mut layers = self.layers;
        layers.insert(0, layer);
        // Each layer on its own: a filter of all layers (beside the
        // EnvFilter) would change the type that `layer` takes.
        let most = filter.max_level_hint().unwrap_or(LevelFilter::TRACE);
        let layers: Vec<BoxedLayer> = layers
            .into_iter()
            .map(|layer| layer.with_filter(capped(most)).boxed())
            .collect();
        tracing_subscriber::registry()
            .with(filter)
            .with(layers)
            .init();
        #[cfg(feature = "journald")]
        if let Some(e) = no_journal {
            tracing::warn!(target: SETUP, error = %e, "no journal, logging to {}", writer.name());
        }
        #[cfg(any(feature = "journald", feature = "json"))]
        if let Some(malformed) = malformed {
            tracing::warn!(target: SETUP, "{malformed}");
        }
        hook_panics(writer == Writer::Discard);
        output
    }
}

/// How long a program lives on after its last record in the journal, with
/// [`settle`].
const SETTLE: Duration = Duration::from_secs(1);
/// When [`Logging::init`] chose the journal: the base of [`LAST_RECORD`].
static JOURNAL_SINCE: OnceLock<Instant> = OnceLock::new();
/// When the last record went to the journal, in nanoseconds after
/// [`JOURNAL_SINCE`], plus one; 0 before the first.
static LAST_RECORD: AtomicU64 = AtomicU64::new(0);

/// Waits, before a short-lived program exits, until a second has passed
/// since its last record in the journal; returns at once when no record
/// went there. journald takes a record's unit (`_SYSTEMD_UNIT`, what
/// `journalctl -u` and the log collector go by) from the sender's
/// `/proc/<pid>/cgroup` when it reads the record, and cannot once the
/// sender has exited, unless it still has the process's unit from an
/// earlier record. A program that exits right after its last record can
/// lose the unit of that record; the wait makes that unlikely, as journald
/// reads its socket without acknowledging. Call it at the end of `main` of
/// a program that a systemd unit runs and that may end soon after it logs
/// (a oneshot unit, a timer's). A panic that unwinds out of `main` does
/// not reach it.
pub fn settle() {
    let since = JOURNAL_SINCE.get().copied();
    // Again after each sleep: other threads may have logged meanwhile.
    loop {
        let last = match LAST_RECORD.load(Ordering::Relaxed) {
            0 => None,
            nanos => Some(Duration::from_nanos(nanos - 1)),
        };
        let Some(wait) = settle_wait(since, last, Instant::now()) else {
            return;
        };
        std::thread::sleep(wait);
    }
}

/// How long [`settle`] waits at `now`: until [`SETTLE`] after the last
/// record, `last` after `since`.
fn settle_wait(since: Option<Instant>, last: Option<Duration>, now: Instant) -> Option<Duration> {
    (since? + last? + SETTLE)
        .checked_duration_since(now)
        .filter(|wait| !wait.is_zero())
}

/// Notes when a record went to the journal, for [`settle`]. After the
/// journal's layer, it sees only the records the filter lets through.
#[cfg(feature = "journald")]
struct Journaled;

#[cfg(feature = "journald")]
impl<S: tracing::Subscriber> tracing_subscriber::Layer<S> for Journaled {
    fn on_event(
        &self,
        _event: &tracing::Event<'_>,
        _ctx: tracing_subscriber::layer::Context<'_, S>,
    ) {
        if let Some(since) = JOURNAL_SINCE.get() {
            let nanos = u64::try_from(since.elapsed().as_nanos()).unwrap_or(u64::MAX - 1);
            LAST_RECORD.fetch_max(nanos + 1, Ordering::Relaxed);
        }
    }
}

/// Targets whose records below a level carry secrets, and that level:
/// they are logged at most at it, whatever the filter says (also
/// `RUST_LOG=trace`, also a directive for the target itself). async-nats
/// logs each `CONNECT`, with the connection's token or password, at trace
/// ("write operation: CONNECT").
const CAPPED: &[(&str, LevelFilter)] = &[("async_nats::connection", LevelFilter::DEBUG)];

/// The filter of each layer: [`CAPPED`], everything else up to `most`,
/// the most the `EnvFilter` lets through. Not more: the subscriber's
/// level (`LevelFilter::current`, against which the `log` crate's records
/// are checked first) is the most its filters let through.
fn capped(most: LevelFilter) -> Targets {
    Targets::new().with_default(most).with_targets(
        CAPPED
            .iter()
            .map(|&(target, level)| (target, level.min(most))),
    )
}

/// The target of the warnings about the setup, which the filter lets through.
const SETUP: &str = "tb_logging::setup";
/// The target of the panic record, which the filter lets through.
const PANIC: &str = "tb_logging::panic";

/// The filter's directive that enables `target` at `level`.
fn directive(target: &str, level: &str) -> tracing_subscriber::filter::Directive {
    format!("{target}={level}")
        .parse()
        .expect("a target and a level are a directive")
}

#[cfg(feature = "journald")]
/// The journal's layer, with the process's attributes as fields, and what
/// was malformed about them.
fn journal_layer(
    built_in: &BuiltIn,
    configure: Option<Journald>,
) -> io::Result<(BoxedLayer, Option<Malformed>)> {
    let layer = tracing_journald::layer()?;
    let (attributes, problem) = process_attributes(built_in);
    let layer = match configure {
        Some(configure) => configure(layer),
        None => layer,
    };
    let layer = layer.with_custom_fields(attributes::journal_fields(&attributes));
    let _ = JOURNAL_SINCE.set(Instant::now());
    Ok((layer.and_then(Journaled).boxed(), problem))
}

#[cfg(feature = "journald")]
/// Whether the records go to the journal: `JOURNAL_STREAM` is set and, unless
/// `inherited`, names the writer.
fn under_journal(writer: Writer, inherited: bool) -> bool {
    match std::env::var_os("JOURNAL_STREAM") {
        None => false,
        Some(_) if inherited => true,
        Some(value) => value.to_str().is_some_and(|value| {
            writer
                .device_inode()
                .is_some_and(|stream| names_stream(value, stream))
        }),
    }
}

#[cfg(feature = "journald")]
/// Whether `JOURNAL_STREAM`'s `value`, `<device>:<inode>` in decimal
/// (systemd.exec(5)), names `stream`.
fn names_stream(value: &str, stream: (u64, u64)) -> bool {
    // Split at the one `:`: the variable's format, not a path or URL.
    let Some((device, inode)) = value.split_once(':') else {
        return false;
    };
    device.parse() == Ok(stream.0) && inode.parse() == Ok(stream.1)
}

#[cfg(any(feature = "journald", feature = "json"))]
/// The file name of the executable at `path`, without the " (deleted)" that
/// Linux appends to `/proc/self/exe` once the file is replaced, as by an
/// upgrade in place.
fn executable_name(path: &Path) -> Option<&str> {
    let name = path.file_name()?.to_str()?;
    // A suffix of the link's target that is not part of the file's name.
    Some(name.strip_suffix(" (deleted)").unwrap_or(name))
}

#[cfg(any(feature = "journald", feature = "json"))]
/// The attributes of every record in this process, and why
/// `OTEL_RESOURCE_ATTRIBUTES` is not used, if it is malformed.
fn process_attributes(built_in: &BuiltIn) -> (Vec<Attribute>, Option<Malformed>) {
    let executable = std::env::current_exe().ok();
    let executable = executable.as_deref().and_then(executable_name);
    let variable = std::env::var(attributes::VARIABLE);
    let variable = match &variable {
        Ok(value) => Ok(Some(value.as_str())),
        Err(std::env::VarError::NotPresent) => Ok(None),
        Err(std::env::VarError::NotUnicode(_)) => Err(Malformed::NotUnicode),
    };
    attributes::resolve(built_in, executable, variable)
}

/// A panic as one error record, not the default hook's lines on stderr (a
/// record each in a pod's log); on a terminal the default's too, and when
/// the record goes nowhere (the thread has a subscriber of its own) or may
/// (`discard`: only the added layers, which may drop it), so that a panic
/// is never silent.
fn hook_panics(discard: bool) {
    let terminal = discard || io::stderr().is_terminal();
    let default = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        let backtrace = std::backtrace::Backtrace::capture();
        let backtrace = (backtrace.status() == std::backtrace::BacktraceStatus::Captured)
            .then(|| backtrace.to_string());
        tracing::error!(
            target: PANIC,
            location = info.location().map(ToString::to_string),
            backtrace,
            "panicked: {}",
            info.payload_as_str().unwrap_or("(not a string)"),
        );
        if terminal || !tracing::enabled!(target: PANIC, tracing::Level::ERROR) {
            default(info);
        }
    }));
}

#[cfg(test)]
mod tests {
    #[cfg(feature = "journald")]
    use std::os::unix::fs::MetadataExt as _;

    use super::*;

    #[test]
    fn discard_is_no_stream() {
        assert!(!Writer::Discard.is_terminal());
        #[cfg(feature = "journald")]
        {
            assert!(Writer::Discard.device_inode().is_none());
            assert!(!under_journal(Writer::Discard, false));
        }
    }

    #[test]
    fn settle_waits_until_a_second_after_the_last_record() {
        let since = Instant::now();
        let at = |ms| Duration::from_millis(ms);
        let now = |ms| since + at(ms);
        assert_eq!(
            settle_wait(Some(since), Some(at(0)), now(300)),
            Some(at(700))
        );
        // The last record 5 s after init, as after a slow restart.
        assert_eq!(
            settle_wait(Some(since), Some(at(5000)), now(5200)),
            Some(at(800))
        );
        assert_eq!(settle_wait(Some(since), Some(at(0)), now(1000)), None);
        assert_eq!(settle_wait(Some(since), Some(at(5000)), now(7000)), None);
        // No record in the journal, or not the journal.
        assert_eq!(settle_wait(Some(since), None, now(300)), None);
        assert_eq!(settle_wait(None, None, now(300)), None);
    }

    #[cfg(feature = "journald")]
    #[test]
    fn journal_stream_names_a_stream_by_device_and_inode() {
        let file = std::fs::File::open(env!("CARGO_MANIFEST_DIR")).unwrap();
        let metadata = file.metadata().unwrap();
        let stream = (metadata.dev(), metadata.ino());
        let (device, inode) = stream;
        assert!(names_stream(&format!("{device}:{inode}"), stream));
        assert!(!names_stream(&format!("{device}:{}", inode + 1), stream));
        assert!(!names_stream(&format!("{}:{inode}", device + 1), stream));
        for malformed in ["", ":", "1", "1:", ":1", "a:1", "1:2:3", " 1:2", "-1:2"] {
            assert!(!names_stream(malformed, (1, 2)), "{malformed:?}");
        }
        assert!(names_stream("1:2", (1, 2)));
    }

    #[cfg(any(feature = "journald", feature = "json"))]
    #[test]
    fn the_executable_name_is_without_deleted() {
        let name = |path: &str| executable_name(Path::new(path)).map(str::to_owned);
        assert_eq!(name("/nix/store/x-web/bin/web"), Some("web".into()));
        assert_eq!(
            name("/nix/store/x-web/bin/web (deleted)"),
            Some("web".into())
        );
        assert_eq!(name("/"), None);
    }
}
