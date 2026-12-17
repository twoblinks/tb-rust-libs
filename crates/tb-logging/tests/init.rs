//! `tb_logging::init!` in a process of its own, as a service calls it: each
//! test runs this test binary again with only the test `child`, which sets
//! up logging and logs, with stderr a pipe and without `JOURNAL_STREAM`,
//! so the records are JSON lines on stderr (unless a test says otherwise).

use std::path::Path;
use std::process::{Command, ExitStatus};

use serde_json::{Map, Value, json};

/// The file of the mode `layer`'s added layer.
const LAYER_FILE: &str = "LOGGING_TEST_LAYER_FILE";
/// Selects what `child` does; unset in the parent.
const MODE: &str = "LOGGING_TEST_CHILD";
/// The `Output`s `child` may get, separated by `|`; else `Json`.
const OUTPUT: &str = "LOGGING_TEST_OUTPUT";
const VARIABLE: &str = "OTEL_RESOURCE_ATTRIBUTES";
const COMMIT: &str = "0123456789abcdef0123456789abcdef01234567";

/// Not a test of its own: does nothing unless run by `run`.
#[test]
fn child() {
    let Ok(mode) = std::env::var(MODE) else {
        return;
    };
    let output = if mode == "inherited" {
        tb_logging::Logging::new(tb_logging::built_in!())
            .journal_inherited(true)
            .init()
    } else if mode.starts_with("always") {
        let mut setup = tb_logging::Logging::new(tb_logging::built_in!()).journal_always(true);
        if mode == "always-discard" {
            setup = setup.writer(tb_logging::Writer::Discard);
        }
        setup.init()
    } else if mode == "layer" || mode == "secrets" || mode.starts_with("discard") {
        let file = std::fs::File::create(std::env::var_os(LAYER_FILE).unwrap()).unwrap();
        let mut setup = tb_logging::Logging::new(tb_logging::built_in!()).layer(
            tracing_subscriber::fmt::layer()
                .with_ansi(false)
                .with_writer(std::sync::Mutex::new(file)),
        );
        if mode.starts_with("discard") {
            // Not the journal either, also when it would be inherited.
            setup = setup
                .writer(tb_logging::Writer::Discard)
                .journal_inherited(true);
        }
        setup.init()
    } else {
        tb_logging::init!()
    };
    let expected = std::env::var(OUTPUT).unwrap_or_else(|_| "Json".to_owned());
    let output = format!("{output:?}");
    assert!(
        expected.split('|').any(|e| e == output),
        "{output}, not {expected}"
    );
    match mode.as_str() {
        "tracing" | "always" | "always-discard" => {
            let line = line!() + 1;
            tracing::info!(line, answer = 42, "hello");
        }
        "log" => {
            let line = line!() + 1;
            log::warn!("from log, line {line}");
        }
        "panic" | "discard-panic" => panic!("on purpose"),
        "scoped-panic" => {
            tracing::subscriber::with_default(tracing::subscriber::NoSubscriber::default(), || {
                panic!("on purpose")
            });
        }
        "settle" => {
            tracing::info!("before settle");
            let start = std::time::Instant::now();
            tb_logging::settle();
            // Not the journal: no wait.
            assert!(start.elapsed() < std::time::Duration::from_millis(500));
        }
        "layer" | "discard" => {
            tracing::warn!("to both");
            tracing::debug!("filtered out");
        }
        "secrets" => {
            // The level that `log`'s records and the callsites are checked
            // against first: the filter's, not raised by the cap.
            eprintln!(
                "max level {}",
                tracing::level_filters::LevelFilter::current()
            );
            tracing::trace!(target: "async_nats::connection", "the token");
            tracing::debug!(target: "async_nats::connection", "a debug record");
            tracing::trace!(target: "async_nats::other", "another target");
        }
        "init" | "inherited" => {}
        other => panic!("unknown mode {other}"),
    }
}

/// Runs `child` in `mode`, with `variable` as `OTEL_RESOURCE_ATTRIBUTES`;
/// its JSON lines on stderr and how it exited.
fn run(mode: &str, variable: Option<&str>) -> (Vec<Map<String, Value>>, ExitStatus) {
    let (lines, _, status) = run_with(mode, variable, |_| {});
    (lines, status)
}

/// Like `run`, after `configure` changes the command; also all of stderr.
fn run_with(
    mode: &str,
    variable: Option<&str>,
    configure: impl FnOnce(&mut Command),
) -> (Vec<Map<String, Value>>, String, ExitStatus) {
    let mut command = Command::new(std::env::current_exe().unwrap());
    command
        .args(["--exact", "child", "--nocapture", "--test-threads=1"])
        .env(MODE, mode)
        .env_remove("JOURNAL_STREAM")
        .env_remove("RUST_LOG")
        .env_remove("RUST_BACKTRACE");
    match variable {
        Some(value) => command.env(VARIABLE, value),
        None => command.env_remove(VARIABLE),
    };
    configure(&mut command);
    let output = command.output().unwrap();
    let stderr = String::from_utf8(output.stderr).unwrap();
    let lines = stderr
        .lines()
        .filter(|line| line.starts_with('{'))
        .map(|line| match serde_json::from_str(line) {
            Ok(Value::Object(map)) => map,
            _ => panic!("not a JSON object: {line}"),
        })
        .collect();
    (lines, stderr, output.status)
}

/// The one line with this message.
fn line_with<'a>(lines: &'a [Map<String, Value>], message: &str) -> &'a Map<String, Value> {
    let found: Vec<_> = lines
        .iter()
        .filter(|line| {
            line["message"]
                .as_str()
                .is_some_and(|m| m.starts_with(message))
        })
        .collect();
    assert_eq!(found.len(), 1, "{message:?} in {lines:#?}");
    found[0]
}

/// The attributes every line has: the built-in values as this crate was
/// built (none in a `cargo build`) and the test binary's name.
fn assert_process_attributes(line: &Map<String, Value>) {
    let built_in = [
        (
            "vcs.repository.url.full",
            option_env!("CRATE_REPOSITORY_URL"),
        ),
        ("code.crate.path", option_env!("CRATE_PATH_IN_REPOSITORY")),
    ];
    for (key, value) in built_in {
        assert_eq!(line.get(key), value.map(|v| json!(v)).as_ref(), "{key}");
    }
    let executable = std::env::current_exe().unwrap();
    let name = executable.file_name().unwrap().to_str().unwrap();
    assert_eq!(line["process.executable.name"], json!(name));
}

/// The source path of a record written in this file.
fn assert_this_file(path: &Value) {
    let path = path.as_str().unwrap();
    assert_eq!(path, file!());
    if let Some(crate_path) = option_env!("CRATE_PATH_IN_REPOSITORY") {
        assert!(
            !crate_path.is_empty() && Path::new(crate_path).is_relative(),
            "CRATE_PATH_IN_REPOSITORY is not a relative path: {crate_path:?}"
        );
        // A Nix build (the conventions' `repository`, which also remaps
        // the source paths): relative to the repository's root. A cargo
        // build that sets the variable itself, without the remap, fails here.
        assert_eq!(Path::new(path), Path::new(crate_path).join("tests/init.rs"));
    } else {
        assert!(Path::new(path).ends_with("tests/init.rs"), "{path}");
    }
}

#[test]
fn a_record_has_its_source_and_the_attributes() {
    let variable = format!("service.name=web, vcs.ref.head.revision = {COMMIT} ");
    let (lines, status) = run("tracing", Some(&variable));
    assert!(status.success());
    assert_eq!(lines.len(), 1, "{lines:#?}");
    let line = line_with(&lines, "hello");
    assert_eq!(line["level"], json!("INFO"));
    assert_eq!(line["answer"], json!(42));
    assert_eq!(line["target"], json!("init"));
    assert!(line["timestamp"].is_string());
    assert_this_file(&line["code.file.path"]);
    assert_eq!(line["code.line.number"], line["line"]);
    assert!(line["code.line.number"].is_u64());
    assert_process_attributes(line);
    assert_eq!(line["vcs.ref.head.revision"], json!(COMMIT));
    // The variable's other pairs are not logged.
    assert!(!line.contains_key("service.name"));
}

#[test]
fn without_the_variable_a_record_has_no_commit() {
    let (lines, status) = run("tracing", None);
    assert!(status.success());
    let line = line_with(&lines, "hello");
    assert_process_attributes(line);
    assert!(!line.contains_key("vcs.ref.head.revision"));
}

#[test]
fn a_log_record_has_its_source() {
    let (lines, status) = run("log", Some(&format!("vcs.ref.head.revision={COMMIT}")));
    assert!(status.success());
    let line = line_with(&lines, "from log, line ");
    assert_eq!(line["level"], json!("WARN"));
    assert_eq!(line["target"], json!("init"));
    assert_this_file(&line["code.file.path"]);
    let message = line["message"].as_str().unwrap();
    assert_eq!(
        message.strip_prefix("from log, line "),
        Some(line["code.line.number"].to_string().as_str())
    );
    assert_process_attributes(line);
    assert_eq!(line["vcs.ref.head.revision"], json!(COMMIT));
}

#[test]
fn a_malformed_variable_gives_one_warning_and_no_commit() {
    let (lines, status) = run(
        "tracing",
        Some(&format!("vcs.ref.head.revision={COMMIT},oops")),
    );
    assert!(status.success());
    assert_eq!(lines.len(), 2, "{lines:#?}");
    let warning = line_with(&lines, "OTEL_RESOURCE_ATTRIBUTES is malformed");
    assert_eq!(warning["level"], json!("WARN"));
    assert_eq!(
        warning["message"],
        json!(
            "OTEL_RESOURCE_ATTRIBUTES is malformed: its entry 2 has no `=`; none of its \
             attributes are logged"
        )
    );
    for line in &lines {
        assert_process_attributes(line);
        assert!(!line.contains_key("vcs.ref.head.revision"));
        assert!(!Value::Object(line.clone()).to_string().contains(COMMIT));
    }
}

#[test]
fn a_warning_passes_any_filter() {
    for filter in ["off", "some_service=debug", "tb_logging::setup=off"] {
        let (lines, _, status) = run_with(
            "tracing",
            Some(&format!("vcs.ref.head.revision={COMMIT},oops")),
            |command| {
                command.env("RUST_LOG", filter);
            },
        );
        assert!(status.success());
        assert_eq!(lines.len(), 1, "{filter}: {lines:#?}");
        let warning = line_with(&lines, "OTEL_RESOURCE_ATTRIBUTES is malformed");
        assert_eq!(warning["target"], json!("tb_logging::setup"));
    }
}

#[test]
fn a_panic_is_one_error_record() {
    let (lines, status) = run("panic", Some(&format!("vcs.ref.head.revision={COMMIT}")));
    assert!(!status.success());
    assert_eq!(lines.len(), 1, "{lines:#?}");
    let line = line_with(&lines, "panicked: on purpose");
    assert_eq!(line["level"], json!("ERROR"));
    let location = line["location"].as_str().unwrap();
    assert!(location.starts_with(file!()), "{location}");
    // Without RUST_BACKTRACE, none.
    assert!(!line.contains_key("backtrace"));
    assert_process_attributes(line);
    assert_eq!(line["vcs.ref.head.revision"], json!(COMMIT));
}

#[test]
fn a_panic_passes_any_filter() {
    for filter in ["off", "some_service=debug", "tb_logging::panic=off"] {
        let (lines, stderr, status) = run_with("panic", None, |command| {
            command.env("RUST_LOG", filter);
        });
        assert!(!status.success());
        assert_eq!(lines.len(), 1, "{filter}: {lines:#?}");
        let line = line_with(&lines, "panicked: on purpose");
        assert_eq!(line["target"], json!("tb_logging::panic"));
        // Not also the default hook's lines.
        assert!(!stderr.contains("panicked at"), "{stderr}");
    }
}

#[test]
fn a_panic_under_another_subscriber_shows_the_default_message() {
    let (lines, stderr, status) = run_with("scoped-panic", None, |_| {});
    assert!(!status.success());
    assert!(lines.is_empty(), "{lines:#?}");
    assert!(stderr.contains("panicked at"), "{stderr}");
    assert!(stderr.contains("on purpose"), "{stderr}");
}

#[test]
fn settle_returns_at_once_without_the_journal() {
    let (lines, status) = run("settle", None);
    assert!(status.success());
    line_with(&lines, "before settle");
}

#[test]
fn journal_stream_of_another_stream_is_not_the_journal() {
    // stderr is a pipe, the variable names something else: inherited from
    // a service by a program it runs.
    let (lines, _, status) = run_with("tracing", None, |command| {
        command.env("JOURNAL_STREAM", "1:1");
    });
    assert!(status.success());
    line_with(&lines, "hello");
}

#[test]
fn journal_stream_of_the_writer_is_the_journal() {
    use std::os::unix::fs::MetadataExt as _;
    // Not CARGO_TARGET_TMPDIR: Nix's buildRustCrate does not set it.
    let path = std::env::temp_dir().join(format!("logging-journal-stream-{}", std::process::id()));
    let file = std::fs::File::create(&path).unwrap();
    let metadata = file.metadata().unwrap();
    let stream = format!("{}:{}", metadata.dev(), metadata.ino());
    let (_, _, status) = run_with("init", None, |command| {
        // Text when there is no journal to connect to (a build's sandbox).
        command
            .env("JOURNAL_STREAM", &stream)
            .env(OUTPUT, "Journal|Text")
            .stderr(file);
    });
    let stderr = std::fs::read_to_string(&path).unwrap();
    std::fs::remove_file(&path).unwrap();
    assert!(status.success(), "{stderr}");
}

#[test]
fn journal_inherited_takes_journal_stream_of_another_stream() {
    let (_, stderr, status) = run_with("inherited", None, |command| {
        command
            .env("JOURNAL_STREAM", "1:1")
            .env(OUTPUT, "Journal|Text");
    });
    assert!(status.success(), "{stderr}");
}

#[test]
fn journal_always_falls_back_to_the_writer_without_a_journal() {
    // The journal where there is one; in a build's sandbox there is none,
    // and the records are JSON lines on stderr as without the option.
    let (lines, stderr, status) = run_with("always", None, |command| {
        command.env(OUTPUT, "Journal|Json");
    });
    assert!(status.success(), "{stderr}");
    if !lines.is_empty() {
        line_with(&lines, "hello");
    }
}

#[test]
fn journal_always_with_discard_writes_nothing_to_stderr() {
    let (lines, stderr, status) = run_with("always-discard", None, |command| {
        command.env(OUTPUT, "Journal|Discard");
    });
    assert!(status.success(), "{stderr}");
    assert!(lines.is_empty(), "{lines:#?}");
    assert!(!stderr.contains("hello"), "{stderr}");
}

#[test]
fn an_added_layer_gets_the_records_beside_the_output() {
    let file = std::env::temp_dir().join(format!("logging-layer-{}", std::process::id()));
    let (lines, _, status) = run_with("layer", None, |c| {
        c.env(LAYER_FILE, &file);
    });
    let text = std::fs::read_to_string(&file).unwrap();
    std::fs::remove_file(&file).unwrap();
    assert!(status.success());
    line_with(&lines, "to both");
    assert_eq!(text.lines().count(), 1, "the same filter: {text}");
    assert!(text.contains(" WARN init: to both"), "{text}");
}

#[test]
fn discard_logs_only_to_the_added_layers() {
    let file = std::env::temp_dir().join(format!("logging-discard-{}", std::process::id()));
    let (lines, stderr, status) = run_with("discard", None, |c| {
        c.env(LAYER_FILE, &file)
            .env(OUTPUT, "Discard")
            .env("JOURNAL_STREAM", "1:1");
    });
    let text = std::fs::read_to_string(&file).unwrap();
    std::fs::remove_file(&file).unwrap();
    assert!(status.success(), "{stderr}");
    assert!(lines.is_empty(), "{lines:#?}");
    assert!(!stderr.contains("to both"), "{stderr}");
    assert!(text.contains(" WARN init: to both"), "{text}");
}

#[test]
fn discard_still_shows_a_panic_on_stderr() {
    let file = std::env::temp_dir().join(format!("logging-discard-panic-{}", std::process::id()));
    let (lines, stderr, status) = run_with("discard-panic", None, |c| {
        c.env(LAYER_FILE, &file).env(OUTPUT, "Discard");
    });
    let text = std::fs::read_to_string(&file).unwrap();
    std::fs::remove_file(&file).unwrap();
    assert!(!status.success());
    assert!(lines.is_empty(), "{lines:#?}");
    assert!(stderr.contains("panicked at"), "{stderr}");
    assert!(text.contains("panicked: on purpose"), "{text}");
}

#[test]
fn async_nats_connect_with_its_token_is_never_logged() {
    for filter in [
        "trace",
        "async_nats::connection=trace",
        "info,async_nats=trace",
    ] {
        let file = std::env::temp_dir().join(format!("logging-secrets-{}", std::process::id()));
        let (lines, stderr, status) = run_with("secrets", None, |c| {
            c.env(LAYER_FILE, &file).env("RUST_LOG", filter);
        });
        let text = std::fs::read_to_string(&file).unwrap();
        std::fs::remove_file(&file).unwrap();
        assert!(status.success(), "{stderr}");
        // Not in the output nor in an added layer.
        assert!(!stderr.contains("the token"), "{filter}: {stderr}");
        assert!(!text.contains("the token"), "{filter}: {text}");
        line_with(&lines, "a debug record");
        assert!(text.contains("a debug record"), "{filter}: {text}");
    }
    // The other targets as the filter says.
    let file = std::env::temp_dir().join(format!("logging-secrets-{}", std::process::id()));
    let (lines, _, _) = run_with("secrets", None, |c| {
        c.env(LAYER_FILE, &file).env("RUST_LOG", "trace");
    });
    std::fs::remove_file(&file).unwrap();
    line_with(&lines, "another target");
}

#[test]
fn the_cap_raises_no_level() {
    let file = std::env::temp_dir().join(format!("logging-cap-{}", std::process::id()));
    let (lines, stderr, status) = run_with("secrets", None, |c| {
        c.env(LAYER_FILE, &file);
    });
    std::fs::remove_file(&file).unwrap();
    assert!(status.success(), "{stderr}");
    // `info` by default: the debug record stays out.
    assert!(lines.is_empty(), "{lines:#?}");
    assert!(stderr.contains("max level info"), "{stderr}");
}
