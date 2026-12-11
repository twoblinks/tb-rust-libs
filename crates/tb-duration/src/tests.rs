use std::time::Duration;

use serde::{Deserialize, Serialize};

use super::{display, parse};

const MIN: u64 = 60;
const HOUR: u64 = 60 * MIN;
const DAY: u64 = 24 * HOUR;

/// What configs hold, read as humantime-serde read it.
#[test]
fn parses_what_humantime_parsed() {
    let cases = [
        ("0", Duration::ZERO),
        ("0s", Duration::ZERO),
        ("30s", Duration::from_secs(30)),
        ("10sec", Duration::from_secs(10)),
        ("5m", Duration::from_secs(5 * MIN)),
        ("15 min", Duration::from_secs(15 * MIN)),
        ("5mins", Duration::from_secs(5 * MIN)),
        ("1h", Duration::from_secs(HOUR)),
        ("12hours", Duration::from_secs(12 * HOUR)),
        ("1h30m", Duration::from_secs(HOUR + 30 * MIN)),
        ("1h 30m", Duration::from_secs(HOUR + 30 * MIN)),
        ("1m30s", Duration::from_secs(90)),
        ("1s500ms", Duration::from_millis(1500)),
        ("100ms", Duration::from_millis(100)),
        ("250msec", Duration::from_millis(250)),
        ("1us", Duration::from_micros(1)),
        ("1ns", Duration::from_nanos(1)),
        ("1d", Duration::from_secs(DAY)),
        ("3d", Duration::from_secs(3 * DAY)),
        ("1 day", Duration::from_secs(DAY)),
        ("2days", Duration::from_secs(2 * DAY)),
        ("30d", Duration::from_secs(30 * DAY)),
        ("1w", Duration::from_secs(7 * DAY)),
        ("2weeks", Duration::from_secs(14 * DAY)),
        ("1d 12h", Duration::from_secs(DAY + 12 * HOUR)),
    ];
    for (s, want) in cases {
        assert_eq!(parse(s).unwrap(), want, "{s:?}");
    }
}

#[test]
fn parses_iso_8601() {
    assert_eq!(parse("PT5M").unwrap(), Duration::from_secs(5 * MIN));
    assert_eq!(parse("P1DT1H").unwrap(), Duration::from_secs(DAY + HOUR));
}

/// Months and years have no fixed length. A number needs a unit, a
/// duration cannot be negative, a unit comes once and in order, commas are
/// refused, days have a limit.
#[test]
fn refuses_months_years_bare_numbers_and_negatives() {
    for s in [
        "",
        "1M",
        "1mo",
        "1month",
        "1y",
        "1year",
        "3600",
        "-5m",
        "5m ago",
        "five",
        "1.5d",
        "30m1h",
        "1h 1h",
        "5,000s",
        "99999999d",
    ] {
        assert!(parse(s).is_err(), "{s:?}");
    }
}

#[test]
fn error_names_the_problem() {
    for s in ["1month", "5,000s"] {
        let e = parse(s).unwrap_err().to_string();
        assert!(e.starts_with("invalid duration: "), "{e}");
    }
}

#[test]
fn displays_with_short_units_up_to_days() {
    let cases = [
        (Duration::ZERO, "0s"),
        (Duration::from_millis(250), "250ms"),
        (Duration::from_millis(1500), "1s 500ms"),
        (Duration::from_secs(30), "30s"),
        (Duration::from_secs(HOUR + 30 * MIN), "1h 30m"),
        (Duration::from_secs(3 * DAY), "3d"),
        (Duration::from_secs(14 * DAY + HOUR), "14d 1h"),
    ];
    for (d, want) in cases {
        assert_eq!(display(d).to_string(), want, "{d:?}");
        assert_eq!(parse(want).unwrap(), d, "{want:?}");
    }
}

#[test]
fn displays_beyond_a_span() {
    assert_eq!(
        display(Duration::from_secs(u64::MAX / 4)).to_string(),
        "1281023894007607h 45m 3s"
    );
}

#[derive(Debug, PartialEq, Deserialize, Serialize)]
struct Config {
    #[serde(with = "crate::serde::required")]
    every: Duration,
    #[serde(default, with = "crate::serde::optional")]
    after: Option<Duration>,
}

#[test]
fn serde_reads_and_writes_toml() {
    let c: Config = toml::from_str("every = \"5m\"\nafter = \"3d\"\n").unwrap();
    assert_eq!(
        c,
        Config {
            every: Duration::from_secs(5 * MIN),
            after: Some(Duration::from_secs(3 * DAY)),
        }
    );
    assert_eq!(
        toml::to_string(&c).unwrap(),
        "every = \"5m\"\nafter = \"3d\"\n"
    );
    let c: Config = toml::from_str("every = \"1h 30m\"\n").unwrap();
    assert_eq!(c.after, None);
}

#[test]
fn serde_reads_json_null_as_none() {
    let c: Config = serde_json::from_str(r#"{"every": "30s", "after": null}"#).unwrap();
    assert_eq!(c.after, None);
}

#[test]
fn serde_error_names_the_value() {
    let e = toml::from_str::<Config>("every = \"1y\"\n")
        .unwrap_err()
        .to_string();
    assert!(e.contains("invalid duration"), "{e}");
    let e = toml::from_str::<Config>("every = 5\n")
        .unwrap_err()
        .to_string();
    assert!(e.contains("a duration such as"), "{e}");
}
