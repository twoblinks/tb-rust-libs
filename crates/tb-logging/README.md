# tb-logging

Tracing for a service, set up once at the start of `main`:

```rust
tb_logging::init!();
```

`RUST_LOG` (else `info`) selects the records, except for targets known
to log secrets at trace: those are logged at debug at most, whatever the
filter says (async-nats' `async_nats::connection`, whose `CONNECT` record
holds the connection's token). Where they go:

| Where | Output | What |
|---|---|---|
| The writer (stderr) is a terminal | `Terminal` | Text, in colour unless `NO_COLOR` is set |
| Under systemd: `JOURNAL_STREAM` names the writer | `Journal` | Journal entries: the event's fields as fields (`F_` prefix), `CODE_FILE`, `CODE_LINE`, and the attributes below |
| Elsewhere (a pod) | `Json` | JSON lines on the writer: tracing-subscriber's (`timestamp`, `level`, `target`, `message`, the event's fields, `spans`), then `code.file.path`, `code.line.number` (a number) and the attributes below |

`JOURNAL_STREAM` (`<device>:<inode>`) counts only when it names the
writer's stream (`fstat`), as systemd.exec(5) recommends: a program that a
service runs inherits the variable, but often with other streams.
`.journal_inherited(true)` takes the journal whenever the variable is set,
for a program whose writer goes elsewhere but whose records belong in the
journal (such as rclone's auth proxy, whose stderr rclone reads).
`.journal_always(true)` takes the journal whenever it can be reached, also
without the variable, on a terminal and with `Writer::Discard`: for a
program whose output belongs to someone else (a program that sshd runs for
a client).

When the journal cannot be reached, it is text without colours on the
writer, after a warning. A panic is one error record with its `location`
and, when captured (`RUST_BACKTRACE`), its `backtrace`; on a terminal, or
when the filter drops the record (`RUST_LOG=off`), also the default hook's
message.

A program that a systemd unit runs and that may end soon after it logs
(a oneshot unit, a timer's) calls `tb_logging::settle()` at the end of
`main`: it waits until a second has passed since the last record in the
journal, and returns at once when none went there. journald takes a record's unit
(`_SYSTEMD_UNIT`, what `journalctl -u` and the log collector go by) from
the sender's `/proc/<pid>/cgroup` when it reads the record, and cannot once
the sender has exited, so a record sent right before the exit can lose its
unit. The wait makes that unlikely; journald reads its socket without
acknowledging, so nothing makes it certain.

In the journal, a record of the `log` crate has no `CODE_FILE` and
`CODE_LINE`: its source is in `F_LOG_FILE` and `F_LOG_LINE` (with the
configured prefix). The JSON lines have its source in `code.file.path`
and `code.line.number`.

## Features

The outputs besides text are features, all on by default:

| Feature | Gives | Adds |
|---|---|---|
| `journald` | the journal under systemd; `.journal`, `.journal_inherited`, `.journal_always`, `.journald` | tracing-journald, percent-encoding |
| `json` | JSON lines where the writer is no terminal; `.json` | serde, serde_json, tracing-serde, percent-encoding |
| `log` | the `log` crate's records, with their source in the JSON lines | tracing-log |

Without `journald` and `json` the records are text without colours where
the writer is no terminal, also under systemd, and have no attributes. A
command-line tool whose messages are text on stderr takes only what it
needs:

```toml
tb-logging = { workspace = true, default-features = false, features = ["log"] }
```

The tests of `tests/init.rs` need all three features. The Nix builds
compile a workspace's crates with the features its members ask for
together, so a combination that no member of a workspace asks for is
checked only by `cargo clippy --no-default-features --features ...`.

## Attributes

With every record in the journal and in the JSON lines, so that a record
links to the line of code that wrote it:

| Attribute | Journal field | Value |
|---|---|---|
| `vcs.repository.url.full` | `VCS_REPOSITORY_URL_FULL` | `CRATE_REPOSITORY_URL` when the binary's crate was built |
| `code.crate.path` | `CODE_CRATE_PATH` | `CRATE_PATH_IN_REPOSITORY` when the binary's crate was built |
| `process.executable.name` | `PROCESS_EXECUTABLE_NAME` | the file name of the running executable (without Linux's ` (deleted)` after an upgrade in place) |
| `vcs.ref.head.revision` | `VCS_REF_HEAD_REVISION` | that pair of `OTEL_RESOURCE_ATTRIBUTES`, read at start |

`code.crate.path` is not one of OpenTelemetry's semantic conventions,
whose namespace `code` it borrows: it names the crate's directory as
`code.file.path` names the file.

The two built-in values are environment variables of the build of the
binary's crate, read by `built_in!()` with `option_env!`:

- `CRATE_REPOSITORY_URL`: the repository's web address, such as
  `https://github.com/<owner>/<repo>`.
- `CRATE_PATH_IN_REPOSITORY`: the crate's directory relative to the
  repository's root, such as `crates/web`.

The conventions' Nix builds set both for every local crate, from the
flake's `repository` (`root` and `url`; their skill `rust-build`). A cargo
build sets them in `[env]` of the repository's `.cargo/config.toml`:

```toml
[env]
CRATE_REPOSITORY_URL = "https://github.com/<owner>/<repo>"
```

`CRATE_PATH_IN_REPOSITORY` differs per crate, so a cargo build leaves it
out or sets it in the crate's `build.rs`
(`cargo:rustc-env=CRATE_PATH_IN_REPOSITORY=crates/web`).

An attribute without a value is left out: a plain `cargo build` has
neither built-in value, a process without the variable no commit. The other pairs
of `OTEL_RESOURCE_ATTRIBUTES` are ignored. When it is malformed (an entry
without `=`, an empty key, bad percent-encoding), none of its pairs count
and one warning names the problem and the entry's position. In a JSON
line, an event field named like one of the added keys is left out: the
record's source and the process's attributes win.

## Other settings

`Logging` sets what differs from `init!()`; `built_in!()` reads the two
built-in values in the binary's crate (`option_env!` expands where it is
written):

```rust
let output = tb_logging::Logging::new(tb_logging::built_in!())
    .filter(tb_logging::EnvFilter::new("info")) // instead of RUST_LOG
    .writer(tb_logging::Writer::Stdout)         // instead of stderr
    .journal(false)                          // the writer under systemd too (feature journald)
    .journal_inherited(true)                 // the journal on JOURNAL_STREAM alone (journald)
    .journald(|layer| layer.with_field_prefix(None)) // (journald)
    .json(false)                             // text without colours, not JSON (feature json)
    .terminal_time(false)                    // no times on a terminal
    .layer(log_files.layer()?)               // also log files (crates/tb-log-files)
    .init();
```

`.layer` adds a layer beside the output, under the same filter: a desktop
program's log files ([tb-log-files](../tb-log-files/)), whose stderr nobody sees
when it starts from the desktop.

`Writer::Discard` is for a program that owns the terminal, such as a
terminal interface: no output and no journal, only the added layers
(`Output::Discard`). A panic's message still goes to stderr, after the
record. Such a program sets its own panic hook after `init`, one that
restores the terminal and then calls the previous hook (ratatui's
`init()` does), or the message is lost on its screen.
