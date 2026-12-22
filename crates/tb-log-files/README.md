# tb-log-files

A desktop program's log files, beside its other output: whoever starts it
from the desktop sees no stderr.

```rust
let files = tb_log_files::LogFiles::new(tb_log_files::default_dir("example").unwrap(), "example");
tb_logging::Logging::new(tb_logging::built_in!())
    .layer(files.layer()?)
    .init();
```

| What | Value |
|---|---|
| Directory | Created readable by its owner alone (0700 on Unix). `default_dir(app)`: `~/Library/Logs/<app>` on macOS, `$XDG_STATE_HOME/<app>/logs` (`~/.local/state/<app>/logs`) on Linux, `<local app data>\<app>\logs` on Windows; or any directory of the files' own |
| Files | `<name>.<YYYY-MM-DD>.log`, a new one each day (UTC) |
| Kept | The newest 7 (`.keep(n)`), and the one a new day begins until the next start or day; today's file is never deleted. Each start deletes all but the newest `n` by the dates in their names; each new day tracing-appender deletes the oldest files (by creation time) whose names start with `<name>` and end in `log`: the directory must hold nothing else |
| Format | tracing-subscriber's text with times, without colours: `2026-12-04T10:00:00.123456Z  WARN example::sync: message key=value` |

Several processes can write to the same files: each appends. No size limit
within a day: the program's filter decides how much goes there.

A log viewer reads the current file: `LogFiles::newest()`.

## Setup

With the feature `setup` (it takes the [tb-logging](../tb-logging/) crate),
`Setup` sets up a desktop program's logging in one go and returns the
`Log` (the files, and when logging began) that a log viewer follows:

```rust
let log = tb_log_files::Setup::new("example", tb_log_files::Program::Window, tb_log_files::built_in!())
    .state_dir_env("EXAMPLE_STATE_DIR") // $EXAMPLE_STATE_DIR/logs when set
    .filter("warn,example=info")        // without RUST_LOG; else `info`
    .init();
```

| Program | stderr | Files |
|---|---|---|
| `Window` | Text, in colour on a terminal | Yes |
| `Terminal` (a terminal interface) | Nothing: it would break the screen | Yes |
| `Command` | Text, in colour on a terminal | No: `init` returns `None` |

No journal and no JSON lines, also under systemd; a panic is an error
record. When the files cannot be written, `init` returns `None` and warns
on stderr (a terminal interface: before its screen starts) and as a
record.

`.layer(…)` adds a tracing layer after stderr and the files, such as a
collector that sends some records elsewhere; also for a `Command`,
which writes no files. The filter
(`RUST_LOG`, else `.filter`) applies first; a filter of the layer's own
(`layer.with_filter(…)`) narrows what that layer sees, not what the
files get:

```rust
let log = tb_log_files::Setup::new("example", tb_log_files::Program::Window, tb_log_files::built_in!())
    .layer(collector.with_filter(Targets::new().with_target("example", Level::WARN)))
    .init();
```
