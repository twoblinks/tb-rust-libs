//! JSON lines: tracing-subscriber's (`json().flatten_event(true)
//! .with_current_span(false)`) with the event's source and the process's
//! attributes added as top-level keys.

use std::fmt;

use serde::de::{Deserialize, Deserializer, MapAccess, Visitor};
use serde_json::value::RawValue;
use tracing::{Event, Subscriber};
#[cfg(feature = "log")]
use tracing_log::NormalizeEvent as _;
use tracing_subscriber::fmt::FmtContext;
use tracing_subscriber::fmt::format::{self, Format, FormatEvent, FormatFields, Json, Writer};
use tracing_subscriber::fmt::time::{FormatTime, SystemTime};
use tracing_subscriber::registry::LookupSpan;

use crate::attributes::Attribute;

pub(crate) const CODE_FILE: &str = "code.file.path";
pub(crate) const CODE_LINE: &str = "code.line.number";

/// The event format of the JSON lines.
pub(crate) struct JsonLine<T = SystemTime> {
    inner: Format<Json, T>,
    /// The keys this format adds; an event field of the same name is left
    /// out.
    keys: Vec<&'static str>,
    /// The attributes as `"key":"value"` entries joined by `,`; empty
    /// without attributes.
    attributes: String,
}

impl JsonLine {
    pub(crate) fn new(attributes: &[Attribute]) -> Self {
        Self::with_format(format::format().json(), attributes)
    }
}

impl<T> JsonLine<T> {
    /// `inner`: the format to add to, with the event's fields flattened and
    /// no current span (as in [`JsonLine::new`]).
    pub(crate) fn with_format(inner: Format<Json, T>, attributes: &[Attribute]) -> Self {
        let mut keys = vec![CODE_FILE, CODE_LINE];
        keys.extend(attributes.iter().map(|(key, _)| *key));
        let attributes = attributes
            .iter()
            .map(|(key, value)| format!("{}:{}", json_string(key), json_string(value)))
            .collect::<Vec<_>>()
            .join(",");
        Self {
            inner: inner.flatten_event(true).with_current_span(false),
            keys,
            attributes,
        }
    }
}

impl<S, N, T> FormatEvent<S, N> for JsonLine<T>
where
    S: Subscriber + for<'lookup> LookupSpan<'lookup>,
    N: for<'writer> FormatFields<'writer> + 'static,
    T: FormatTime,
{
    fn format_event(
        &self,
        ctx: &FmtContext<'_, S, N>,
        mut writer: Writer<'_>,
        event: &Event<'_>,
    ) -> fmt::Result {
        let mut line = String::new();
        self.inner
            .format_event(ctx, Writer::new(&mut line), event)?;
        // A `log` record's own file and line, as the line's `target` is its
        // own (tracing-log).
        #[cfg(feature = "log")]
        let normalized = event.normalized_metadata();
        #[cfg(feature = "log")]
        let metadata = normalized.as_ref().unwrap_or_else(|| event.metadata());
        #[cfg(not(feature = "log"))]
        let metadata = event.metadata();
        let mut added = Vec::new();
        if let Some(file) = metadata.file() {
            added.push(format!("{}:{}", json_string(CODE_FILE), json_string(file)));
        }
        if let Some(number) = metadata.line() {
            added.push(format!("{}:{number}", json_string(CODE_LINE)));
        }
        if !self.attributes.is_empty() {
            added.push(self.attributes.clone());
        }
        writer.write_str(&add(&line, &self.keys, &added))
    }
}

/// `line` (a JSON object and a line break) with its entries of `keys` left
/// out and the `added` entries after the others. On a line that is no JSON
/// object, `line` as it is.
fn add(line: &str, keys: &[&str], added: &[String]) -> String {
    let Ok(Entries(entries)) = serde_json::from_str::<Entries<'_>>(line) else {
        return line.to_owned();
    };
    let mut out = String::with_capacity(line.len() + 256);
    out.push('{');
    let kept = entries
        .iter()
        .filter(|(key, _)| !keys.contains(&key.as_str()))
        .map(|(key, value)| format!("{}:{}", json_string(key), value.get()));
    for (i, entry) in kept.chain(added.iter().cloned()).enumerate() {
        if i > 0 {
            out.push(',');
        }
        out.push_str(&entry);
    }
    out.push_str("}\n");
    out
}

/// A string as JSON.
fn json_string(text: &str) -> String {
    serde_json::Value::from(text).to_string()
}

/// A JSON object's entries in their order, the values as they are written
/// (also an object with a key twice, as a field named like one of the
/// line's keys gives).
struct Entries<'a>(Vec<(String, &'a RawValue)>);

impl<'de> Deserialize<'de> for Entries<'de> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct EntriesVisitor;
        impl<'de> Visitor<'de> for EntriesVisitor {
            type Value = Entries<'de>;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a JSON object")
            }
            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                let mut entries = Vec::new();
                while let Some(entry) = map.next_entry::<String, &'de RawValue>()? {
                    entries.push(entry);
                }
                Ok(Entries(entries))
            }
        }
        deserializer.deserialize_map(EntriesVisitor)
    }
}

#[cfg(test)]
mod tests {
    use std::io;
    use std::sync::{Arc, Mutex};

    use serde_json::{Value, json};
    use tracing_subscriber::fmt::MakeWriter;
    use tracing_subscriber::layer::SubscriberExt as _;

    use super::*;
    use crate::attributes::{CRATE_PATH, EXECUTABLE_NAME, REPOSITORY_URL, REVISION};

    /// What a layer wrote, by line.
    #[derive(Clone, Default)]
    struct Lines(Arc<Mutex<Vec<u8>>>);

    impl Lines {
        fn lines(&self) -> Vec<String> {
            let bytes = self.0.lock().unwrap().clone();
            String::from_utf8(bytes)
                .unwrap()
                .split_inclusive('\n')
                .map(str::to_owned)
                .collect()
        }
    }

    impl io::Write for Lines {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    impl<'a> MakeWriter<'a> for Lines {
        type Writer = Lines;
        fn make_writer(&'a self) -> Self::Writer {
            self.clone()
        }
    }

    const COMMIT: &str = "0123456789abcdef0123456789abcdef01234567";

    fn attributes() -> Vec<Attribute> {
        vec![
            (REPOSITORY_URL, "https://github.com/example/app".into()),
            (CRATE_PATH, "crates/tb-logging".into()),
            (EXECUTABLE_NAME, "logging-test".into()),
            (REVISION, COMMIT.into()),
        ]
    }

    /// Runs `f` with tracing-subscriber's JSON layer and ours side by side
    /// (without times, which differ); their lines.
    fn both(attributes: &[Attribute], f: impl FnOnce()) -> Vec<(String, String)> {
        let plain = Lines::default();
        let ours = Lines::default();
        let subscriber = tracing_subscriber::registry()
            .with(
                tracing_subscriber::fmt::layer()
                    .json()
                    .flatten_event(true)
                    .with_current_span(false)
                    .without_time()
                    .with_writer(plain.clone()),
            )
            .with(
                tracing_subscriber::fmt::layer()
                    .with_ansi(false)
                    .fmt_fields(format::JsonFields::new())
                    .event_format(JsonLine::with_format(
                        format::format().without_time().json(),
                        attributes,
                    ))
                    .with_writer(ours.clone()),
            );
        tracing::subscriber::with_default(subscriber, f);
        let plain = plain.lines();
        let ours = ours.lines();
        assert_eq!(plain.len(), ours.len());
        plain.into_iter().zip(ours).collect()
    }

    fn parse(line: &str) -> serde_json::Map<String, Value> {
        assert!(line.ends_with("}\n"), "{line:?}");
        match serde_json::from_str(line).unwrap() {
            Value::Object(map) => map,
            other => panic!("not an object: {other}"),
        }
    }

    #[test]
    fn adds_source_and_attributes_to_the_line() {
        let line = line!() + 2;
        let lines = both(&attributes(), || {
            tracing::info!(answer = 42, name = "x", "hello");
        });
        let (plain, ours) = &lines[0];
        let file = file!();
        // Today's line, byte for byte, then the added keys.
        let expected = format!(
            "{},\"code.file.path\":{},\"code.line.number\":{line},\
             \"vcs.repository.url.full\":\"https://github.com/example/app\",\
             \"code.crate.path\":\"crates/tb-logging\",\
             \"process.executable.name\":\"logging-test\",\
             \"vcs.ref.head.revision\":\"{COMMIT}\"}}\n",
            plain.strip_suffix("}\n").unwrap(),
            json_string(file),
        );
        assert_eq!(ours, &expected);
        let map = parse(ours);
        assert_eq!(map["level"], json!("INFO"));
        assert_eq!(map["message"], json!("hello"));
        assert_eq!(map["answer"], json!(42));
        assert_eq!(map["target"], json!(module_path!()));
        assert_eq!(map["code.file.path"], json!(file));
        assert!(map["code.line.number"].is_u64());
    }

    #[test]
    fn keeps_spans() {
        let lines = both(&attributes(), || {
            let _outer = tracing::info_span!("request", id = 7).entered();
            let _inner = tracing::info_span!("query").entered();
            tracing::warn!("slow");
        });
        let (plain, ours) = &lines[0];
        assert!(plain.contains("\"spans\":[{\"id\":7,\"name\":\"request\"},{\"name\":\"query\"}]"));
        assert!(ours.starts_with(plain.strip_suffix("}\n").unwrap()));
        assert_eq!(parse(ours)["spans"], parse(plain)["spans"]);
    }

    #[test]
    fn without_attributes_adds_the_source_alone() {
        let lines = both(&[], || tracing::error!("x"));
        let (plain, ours) = &lines[0];
        let map = parse(ours);
        let mut keys: Vec<_> = map.keys().map(String::as_str).collect();
        keys.sort_unstable();
        assert_eq!(
            keys,
            [
                "code.file.path",
                "code.line.number",
                "level",
                "message",
                "target"
            ]
        );
        assert!(ours.starts_with(plain.strip_suffix("}\n").unwrap()));
    }

    #[test]
    fn an_event_field_named_like_an_added_key_is_left_out() {
        let line = line!() + 2;
        let lines = both(&attributes(), || {
            tracing::info!(code.file.path = "elsewhere.rs", vcs.ref.head.revision = "x", kept = 1, "clash");
        });
        let (plain, ours) = &lines[0];
        // Today's line has them (an object with each key once here).
        assert_eq!(parse(plain)["code.file.path"], json!("elsewhere.rs"));
        // Ours has each key once: the event's source and the process's
        // commit win.
        let entries = serde_json::from_str::<Entries<'_>>(ours).unwrap().0;
        let keys: Vec<_> = entries.iter().map(|(k, _)| k.as_str()).collect();
        assert_eq!(
            keys,
            [
                "level",
                "message",
                "kept",
                "target",
                "code.file.path",
                "code.line.number",
                "vcs.repository.url.full",
                "code.crate.path",
                "process.executable.name",
                "vcs.ref.head.revision",
            ]
        );
        let map = parse(ours);
        assert_eq!(map["code.file.path"], json!(file!()));
        assert_eq!(map["code.line.number"], json!(line));
        assert_eq!(map["vcs.ref.head.revision"], json!(COMMIT));
        assert_eq!(map["kept"], json!(1));
    }

    #[cfg(feature = "log")]
    #[test]
    fn a_log_record_has_its_own_file_and_line() {
        let lines = both(&[], || {
            tracing_log::format_trace(
                &log::Record::builder()
                    .level(log::Level::Warn)
                    .target("some_crate::module")
                    .file(Some("some_crate/src/module.rs"))
                    .line(Some(12))
                    .args(format_args!("from log"))
                    .build(),
            )
            .unwrap();
        });
        let (plain, ours) = &lines[0];
        assert!(ours.starts_with(plain.strip_suffix("}\n").unwrap()));
        let map = parse(ours);
        assert_eq!(map["target"], json!("some_crate::module"));
        assert_eq!(map["message"], json!("from log"));
        assert_eq!(map["code.file.path"], json!("some_crate/src/module.rs"));
        assert_eq!(map["code.line.number"], json!(12));
    }

    #[test]
    fn add_keeps_a_line_that_is_no_object() {
        assert_eq!(add("not json\n", &[], &["\"a\":1".into()]), "not json\n");
        assert_eq!(add("{}\n", &[], &["\"a\":1".into()]), "{\"a\":1}\n");
        assert_eq!(add("{\"b\":2}\n", &["b"], &[]), "{}\n");
    }
}
