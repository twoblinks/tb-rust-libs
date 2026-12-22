//! `Setup::init` in a process of its own, as a program calls it: each test
//! runs this test binary again with only the test `child`, which sets up
//! logging, logs and checks what reached the files and the added layers.

#![cfg(feature = "setup")]

use std::fmt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Arc, Mutex};

use tb_log_files::{Program, Setup};
use tracing::Level;
use tracing_subscriber::Layer as _;
use tracing_subscriber::filter::Targets;

/// Selects what `child` does; unset in the parent.
const MODE: &str = "LOG_FILES_TEST_CHILD";
/// The state directory of `child`: its files are in `logs` there.
const STATE_DIR: &str = "LOG_FILES_TEST_STATE_DIR";

/// The messages of the records that a layer saw.
#[derive(Clone, Default)]
struct Recorder(Arc<Mutex<Vec<String>>>);

impl Recorder {
    fn messages(&self) -> Vec<String> {
        self.0.lock().unwrap().clone()
    }
}

impl<S: tracing::Subscriber> tracing_subscriber::Layer<S> for Recorder {
    fn on_event(
        &self,
        event: &tracing::Event<'_>,
        _ctx: tracing_subscriber::layer::Context<'_, S>,
    ) {
        struct Message(Option<String>);
        impl tracing::field::Visit for Message {
            fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn fmt::Debug) {
                if field.name() == "message" {
                    self.0 = Some(format!("{value:?}"));
                }
            }
        }
        let mut message = Message(None);
        event.record(&mut message);
        self.0
            .lock()
            .unwrap()
            .extend(message.0.filter(|m| m.starts_with("to ")));
    }
}

/// The records `child` writes in every mode.
fn log_records() {
    tracing::info!(target: "app::other", "to the files only");
    tracing::warn!(target: "app::collected", "to the files and the collector");
    tracing::info!(target: "app::collected", "to the files, below the collector's level");
    tracing::debug!(target: "app::collected", "to nobody: below the filter");
}

/// The lines of the newest log file in `state_dir`.
fn file_text(state_dir: &Path) -> String {
    let files = tb_log_files::LogFiles::new(state_dir.join("logs"), "app");
    let newest = files.newest().unwrap().expect("a log file");
    std::fs::read_to_string(newest).unwrap()
}

/// Not a test of its own: does nothing unless run by `run`.
#[test]
fn child() {
    let Ok(mode) = std::env::var(MODE) else {
        return;
    };
    let state_dir = PathBuf::from(std::env::var_os(STATE_DIR).unwrap());
    let program = if mode == "command" {
        Program::Command
    } else {
        Program::Window
    };
    let collector = Recorder::default();
    let everything = Recorder::default();
    // `rust_log`: RUST_LOG=warn, which replaces the setup's filter.
    let mut setup = Setup::new("app", program, tb_log_files::built_in!())
        .state_dir_env(STATE_DIR)
        .filter("info");
    if mode != "none" {
        setup = setup
            // A filter of its own: our warnings only.
            .layer(
                collector
                    .clone()
                    .with_filter(Targets::new().with_target("app::collected", Level::WARN)),
            )
            // Wider than the setup's filter, which applies first.
            .layer(
                everything
                    .clone()
                    .with_filter(Targets::new().with_default(Level::TRACE)),
            );
    }
    let log = setup.init();
    log_records();
    match mode.as_str() {
        "layers" => {
            assert!(log.is_some());
            assert_eq!(collector.messages(), ["to the files and the collector"]);
            assert_eq!(
                everything.messages(),
                [
                    "to the files only",
                    "to the files and the collector",
                    "to the files, below the collector's level",
                ]
            );
        }
        "command" => {
            assert!(log.is_none());
            assert!(
                !state_dir.join("logs").exists(),
                "a command writes no files"
            );
            assert_eq!(collector.messages(), ["to the files and the collector"]);
            assert_eq!(everything.messages().len(), 3);
            return;
        }
        "rust_log" => {
            assert!(log.is_some());
            assert_eq!(collector.messages(), ["to the files and the collector"]);
            assert_eq!(everything.messages(), ["to the files and the collector"]);
            let text = file_text(&state_dir);
            assert_eq!(text.lines().count(), 1, "{text}");
            return;
        }
        "none" => assert!(log.is_some()),
        other => panic!("unknown mode {other}"),
    }
    // The files are as without a layer: the collector's filter does not
    // narrow them.
    let text = file_text(&state_dir);
    assert_eq!(text.lines().count(), 3, "{text}");
    assert!(
        text.contains(" INFO app::other: to the files only"),
        "{text}"
    );
    assert!(
        text.contains(" WARN app::collected: to the files and the collector"),
        "{text}"
    );
    assert!(
        text.contains(" INFO app::collected: to the files, below the collector's level"),
        "{text}"
    );
}

/// Runs `child` in `mode` with a state directory of its own; fails when
/// it fails.
fn run(mode: &str) {
    let state_dir =
        std::env::temp_dir().join(format!("log-files-setup-{mode}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&state_dir);
    let mut command = Command::new(std::env::current_exe().unwrap());
    command
        .args(["--exact", "child", "--nocapture", "--test-threads=1"])
        .env(MODE, mode)
        .env(STATE_DIR, &state_dir)
        .env_remove("RUST_LOG");
    if mode == "rust_log" {
        command.env("RUST_LOG", "warn");
    }
    let output = command.output().unwrap();
    let _ = std::fs::remove_dir_all(&state_dir);
    assert!(
        output.status.success(),
        "{mode}: {}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    // Not a run without the test `child` (renamed, filtered out).
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("test child ... ok"), "{mode}: {stdout}");
}

#[test]
fn an_added_layer_sees_the_records_of_its_own_filter_beside_the_files() {
    run("layers");
}

#[test]
fn a_command_has_the_added_layers_without_files() {
    run("command");
}

#[test]
fn rust_log_is_the_filter_that_the_added_layers_see_first() {
    run("rust_log");
}

#[test]
fn without_a_layer_the_files_are_as_before() {
    run("none");
}
