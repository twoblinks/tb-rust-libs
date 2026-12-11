//! The attributes of every record: the process's own and the commit from
//! `OTEL_RESOURCE_ATTRIBUTES`, and their journal field names.

use std::fmt;

use crate::BuiltIn;

/// The variable with the deployment's attributes (OpenTelemetry's SDK
/// configuration). Of its pairs, only `vcs.ref.head.revision` is logged.
pub(crate) const VARIABLE: &str = "OTEL_RESOURCE_ATTRIBUTES";

pub(crate) const REPOSITORY_URL: &str = "vcs.repository.url.full";
pub(crate) const CRATE_PATH: &str = "code.crate.path";
pub(crate) const EXECUTABLE_NAME: &str = "process.executable.name";
pub(crate) const REVISION: &str = "vcs.ref.head.revision";

#[cfg(feature = "journald")]
/// Each attribute's journal field: the key upper-cased, `.` as `_`. The
/// collectors expect exactly these names.
const JOURNAL_NAMES: [(&str, &str); 4] = [
    (REPOSITORY_URL, "VCS_REPOSITORY_URL_FULL"),
    (CRATE_PATH, "CODE_CRATE_PATH"),
    (EXECUTABLE_NAME, "PROCESS_EXECUTABLE_NAME"),
    (REVISION, "VCS_REF_HEAD_REVISION"),
];

/// An attribute: one of the four keys above and a non-empty value.
pub(crate) type Attribute = (&'static str, String);

/// Why none of the variable's pairs are used.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Malformed {
    /// The variable is not Unicode.
    NotUnicode,
    /// An entry (1-based) has no `=`.
    NoEquals(usize),
    /// An entry (1-based) has an empty key.
    EmptyKey(usize),
    /// An entry's (1-based) value has a `%` without two hex digits, or
    /// decodes to bytes that are not UTF-8.
    BadEncoding(usize),
}

impl fmt::Display for Malformed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (entry, what) = match self {
            Malformed::NotUnicode => {
                return write!(
                    f,
                    "{VARIABLE} is not Unicode; none of its attributes are logged"
                );
            }
            Malformed::NoEquals(entry) => (entry, "has no `=`"),
            Malformed::EmptyKey(entry) => (entry, "has an empty key"),
            Malformed::BadEncoding(entry) => {
                (entry, "has a value that is not percent-encoded UTF-8")
            }
        };
        write!(
            f,
            "{VARIABLE} is malformed: its entry {entry} {what}; none of its attributes are logged"
        )
    }
}

/// The pairs of an `OTEL_RESOURCE_ATTRIBUTES` value: `key1=value1,key2=value2`,
/// values percent-encoded, spaces around keys and values trimmed. A pair
/// without a value is left out; of two pairs with the same key, the later
/// counts. Any malformed entry makes the whole value malformed.
pub(crate) fn parse(text: &str) -> Result<Vec<(String, String)>, Malformed> {
    let mut pairs: Vec<(String, String)> = Vec::new();
    if text.trim().is_empty() {
        return Ok(pairs);
    }
    // The format is defined as entries separated by `,`, each split at its
    // first `=` (OpenTelemetry's SDK environment variables, after W3C
    // Baggage); a literal `,` or `=` in a value is percent-encoded.
    for (index, entry) in text.split(',').enumerate() {
        let number = index + 1;
        let (key, value) = entry.split_once('=').ok_or(Malformed::NoEquals(number))?;
        let key = key.trim();
        if key.is_empty() {
            return Err(Malformed::EmptyKey(number));
        }
        let value = decode(value.trim()).ok_or(Malformed::BadEncoding(number))?;
        pairs.retain(|(k, _)| k != key);
        if !value.is_empty() {
            pairs.push((key.to_owned(), value));
        }
    }
    Ok(pairs)
}

/// A percent-encoded value, decoded; `None` when a `%` is not followed by
/// two hex digits or the bytes are not UTF-8.
fn decode(value: &str) -> Option<String> {
    // percent-encoding's decoder keeps an invalid `%` sequence as it is,
    // so the sequences are checked here first.
    let bytes = value.as_bytes();
    let valid = bytes.iter().enumerate().all(|(i, &b)| {
        b != b'%'
            || (bytes.get(i + 1).is_some_and(u8::is_ascii_hexdigit)
                && bytes.get(i + 2).is_some_and(u8::is_ascii_hexdigit))
    });
    if !valid {
        return None;
    }
    percent_encoding::percent_decode_str(value)
        .decode_utf8()
        .ok()
        .map(std::borrow::Cow::into_owned)
}

/// The attributes of every record, those without a value left out: the
/// repository and the crate built into the binary, the executable's file
/// name, and `vcs.ref.head.revision` of the variable (`variable`: its
/// value, `None` if unset). The variable's other pairs are ignored. Also
/// returns why the variable is not used, if it is malformed.
pub(crate) fn resolve(
    built_in: &BuiltIn,
    executable: Option<&str>,
    variable: Result<Option<&str>, Malformed>,
) -> (Vec<Attribute>, Option<Malformed>) {
    let (revision, malformed) = match variable.and_then(|v| v.map_or(Ok(Vec::new()), parse)) {
        Ok(pairs) => (
            pairs
                .into_iter()
                .find(|(k, _)| k == REVISION)
                .map(|(_, v)| v),
            None,
        ),
        Err(malformed) => (None, Some(malformed)),
    };
    let attributes = [
        (REPOSITORY_URL, built_in.repository_url.map(str::to_owned)),
        (CRATE_PATH, built_in.crate_path.map(str::to_owned)),
        (EXECUTABLE_NAME, executable.map(str::to_owned)),
        (REVISION, revision),
    ]
    .into_iter()
    .filter_map(|(key, value)| value.filter(|v| !v.is_empty()).map(|v| (key, v)))
    .collect();
    (attributes, malformed)
}

#[cfg(feature = "journald")]
/// The journal fields of the attributes, as tracing-journald's custom
/// fields: `VCS_REF_HEAD_REVISION` for `vcs.ref.head.revision`.
pub(crate) fn journal_fields(attributes: &[Attribute]) -> Vec<(&'static str, &str)> {
    attributes
        .iter()
        .filter_map(|(key, value)| {
            JOURNAL_NAMES
                .iter()
                .find(|(k, _)| k == key)
                .map(|(_, name)| (*name, value.as_str()))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pairs(list: &[(&str, &str)]) -> Vec<(String, String)> {
        list.iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect()
    }

    const COMMIT: &str = "0123456789abcdef0123456789abcdef01234567";

    #[test]
    fn parses_pairs() {
        assert_eq!(
            parse(&format!("vcs.ref.head.revision={COMMIT},service.name=web")),
            Ok(pairs(&[(REVISION, COMMIT), ("service.name", "web")]))
        );
    }

    #[test]
    fn empty_is_no_pairs() {
        assert_eq!(parse(""), Ok(vec![]));
        assert_eq!(parse("  \t "), Ok(vec![]));
    }

    #[test]
    fn decodes_percent_encoded_values() {
        assert_eq!(
            parse("a=x%2Cy%3Dz,b=caf%C3%A9%20au%20lait"),
            Ok(pairs(&[("a", "x,y=z"), ("b", "café au lait")]))
        );
    }

    #[test]
    fn splits_at_the_first_equals_sign() {
        assert_eq!(parse("a=b=c"), Ok(pairs(&[("a", "b=c")])));
    }

    #[test]
    fn trims_spaces_around_keys_and_values() {
        assert_eq!(
            parse(" a = 1 ,\tb=two words "),
            Ok(pairs(&[("a", "1"), ("b", "two words")]))
        );
    }

    #[test]
    fn leaves_out_pairs_without_a_value() {
        assert_eq!(parse("a=,b=1,c= "), Ok(pairs(&[("b", "1")])));
    }

    #[test]
    fn the_later_of_duplicate_keys_counts() {
        assert_eq!(parse("a=1,b=2,a=3"), Ok(pairs(&[("b", "2"), ("a", "3")])));
        // Also when the later one has no value.
        assert_eq!(parse("a=1,a="), Ok(vec![]));
    }

    #[test]
    fn an_entry_without_equals_sign_is_malformed() {
        assert_eq!(parse("a=1,b"), Err(Malformed::NoEquals(2)));
        // A trailing comma is an empty entry.
        assert_eq!(parse("a=1,"), Err(Malformed::NoEquals(2)));
        assert_eq!(parse("a=1,,b=2"), Err(Malformed::NoEquals(2)));
    }

    #[test]
    fn an_empty_key_is_malformed() {
        assert_eq!(parse("=1"), Err(Malformed::EmptyKey(1)));
        assert_eq!(parse("a=1, =2"), Err(Malformed::EmptyKey(2)));
    }

    #[test]
    fn bad_percent_encoding_is_malformed() {
        assert_eq!(parse("a=1,b=50%"), Err(Malformed::BadEncoding(2)));
        assert_eq!(parse("a=%4"), Err(Malformed::BadEncoding(1)));
        assert_eq!(parse("a=%zz"), Err(Malformed::BadEncoding(1)));
        // Not UTF-8 once decoded.
        assert_eq!(parse("a=%FF"), Err(Malformed::BadEncoding(1)));
    }

    #[test]
    fn the_warning_does_not_quote_the_variable() {
        assert_eq!(
            Malformed::BadEncoding(2).to_string(),
            "OTEL_RESOURCE_ATTRIBUTES is malformed: its entry 2 has a value that is not \
             percent-encoded UTF-8; none of its attributes are logged"
        );
    }

    const BUILT: BuiltIn = BuiltIn {
        repository_url: Some("https://github.com/example/app"),
        crate_path: Some("crates/web"),
    };

    fn attributes(list: &[(&'static str, &str)]) -> Vec<Attribute> {
        list.iter().map(|(k, v)| (*k, (*v).to_owned())).collect()
    }

    #[test]
    fn resolves_the_four_attributes() {
        let variable = format!("{REVISION}={COMMIT}");
        assert_eq!(
            resolve(&BUILT, Some("example-web"), Ok(Some(&variable))),
            (
                attributes(&[
                    (REPOSITORY_URL, "https://github.com/example/app"),
                    (CRATE_PATH, "crates/web"),
                    (EXECUTABLE_NAME, "example-web"),
                    (REVISION, COMMIT),
                ]),
                None
            )
        );
    }

    #[test]
    fn values_that_are_missing_are_left_out() {
        let none = BuiltIn {
            repository_url: None,
            crate_path: Some(""),
        };
        assert_eq!(resolve(&none, None, Ok(None)), (vec![], None));
        assert_eq!(resolve(&none, None, Ok(Some(""))), (vec![], None));
    }

    #[test]
    fn other_pairs_of_the_variable_are_ignored() {
        let none = BuiltIn {
            repository_url: None,
            crate_path: None,
        };
        let variable = format!(
            "service.name=web,process.executable.name=other,{CRATE_PATH}=x,{REVISION}={COMMIT}"
        );
        assert_eq!(
            resolve(&none, Some("web"), Ok(Some(&variable))),
            (
                attributes(&[(EXECUTABLE_NAME, "web"), (REVISION, COMMIT)]),
                None
            )
        );
    }

    #[test]
    fn a_malformed_variable_gives_no_revision() {
        let variable = format!("{REVISION}={COMMIT},b");
        let (list, malformed) = resolve(&BUILT, Some("web"), Ok(Some(&variable)));
        assert_eq!(
            list.iter().map(|(k, _)| *k).collect::<Vec<_>>(),
            [REPOSITORY_URL, CRATE_PATH, EXECUTABLE_NAME]
        );
        assert_eq!(malformed, Some(Malformed::NoEquals(2)));
        let (list, malformed) = resolve(&BUILT, Some("web"), Err(Malformed::NotUnicode));
        assert_eq!(list.len(), 3);
        assert_eq!(malformed, Some(Malformed::NotUnicode));
    }

    #[cfg(feature = "journald")]
    #[test]
    fn journal_fields_are_upper_case_with_underscores() {
        let list = attributes(&[
            (REPOSITORY_URL, "https://github.com/example/app"),
            (CRATE_PATH, "crates/web"),
            (EXECUTABLE_NAME, "example-web"),
            (REVISION, COMMIT),
        ]);
        assert_eq!(
            journal_fields(&list),
            [
                ("VCS_REPOSITORY_URL_FULL", "https://github.com/example/app"),
                ("CODE_CRATE_PATH", "crates/web"),
                ("PROCESS_EXECUTABLE_NAME", "example-web"),
                ("VCS_REF_HEAD_REVISION", COMMIT),
            ]
        );
        // The rule the names follow.
        for (key, name) in JOURNAL_NAMES {
            assert_eq!(key.to_ascii_uppercase().replace('.', "_"), name);
        }
        assert_eq!(
            journal_fields(&list[2..3]),
            [("PROCESS_EXECUTABLE_NAME", "example-web")]
        );
    }
}
