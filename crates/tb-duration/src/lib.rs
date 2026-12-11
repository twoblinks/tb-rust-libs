//! Durations in configuration files, such as `"30s"`, `"5m"`, `"1h 30m"`
//! or `"3d"`, as [`std::time::Duration`].
//!
//! - [`parse`] reads jiff's friendly format (`"1h30m"`, `"2 days"`,
//!   `"1.5h"`) or ISO 8601 (`"PT5M"`). Days are 24 hours and weeks 7 days.
//!   A bare `"0"` is zero. Refused: months and years (their length is not
//!   fixed), fractional days or weeks, a unit twice or out of order
//!   (`"30m1h"`), a comma (`"5,000s"` would be 5 s), negative durations
//!   and more than jiff's limits (about 20,000 years).
//! - [`serde::required`] and [`serde::optional`] are for serde's `with`
//!   attribute on a `Duration` and an `Option<Duration>` field.
//! - [`display`] writes a duration for people: `"1h 30m"`, `"3d"`.

use std::fmt;
use std::time::Duration;

use jiff::fmt::friendly::{Designator, SpanPrinter};
use jiff::{SignedDuration, Span, SpanRelativeTo, SpanRound, Unit};

/// A duration that [`parse`] did not accept.
#[derive(Debug, thiserror::Error)]
pub enum ParseError {
    /// Refused by jiff, or out of range.
    #[error("invalid duration: {0}")]
    Jiff(#[source] jiff::Error),
    /// jiff reads a comma as the decimal separator, `"5,000s"` as 5 s.
    #[error("invalid duration: no commas (`5,000s` would be 5 s)")]
    Comma,
}

/// Parses a duration such as `"30s"`, `"5m"`, `"1h 30m"`, `"3d"` or
/// `"PT5M"`.
///
/// # Errors
///
/// When `s` is not a duration in jiff's friendly format or ISO 8601, has
/// months, years, fractional days or weeks, a unit twice or out of order or
/// a comma, is negative or exceeds jiff's limits.
pub fn parse(s: &str) -> Result<Duration, ParseError> {
    let s = s.trim();
    if s.contains(',') {
        return Err(ParseError::Comma);
    }
    if s == "0" {
        return Ok(Duration::ZERO);
    }
    let span: Span = s.parse().map_err(ParseError::Jiff)?;
    let signed = span
        .to_duration(SpanRelativeTo::days_are_24_hours())
        .map_err(ParseError::Jiff)?;
    Duration::try_from(signed).map_err(ParseError::Jiff)
}

/// Writes `duration` in jiff's friendly format with short unit names and
/// days as the largest unit: `"1h 30m"`, `"3d"`, `"250ms"`, `"0s"`.
/// [`parse`] reads it back up to jiff's limits (about 20,000 years).
#[must_use]
pub fn display(duration: Duration) -> impl fmt::Display {
    Display(duration)
}

struct Display(Duration);

impl fmt::Display for Display {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        static PRINTER: SpanPrinter = SpanPrinter::new().designator(Designator::Compact);
        let span = SignedDuration::try_from(self.0)
            .and_then(Span::try_from)
            .and_then(|span| span.round(SpanRound::new().largest(Unit::Day).days_are_24_hours()));
        match span {
            Ok(span) => f.write_str(&PRINTER.span_to_string(&span)),
            // Beyond what a span holds (about 20,000 years): in hours.
            Err(_) => f.write_str(&PRINTER.unsigned_duration_to_string(&self.0)),
        }
    }
}

/// serde's `with` modules for configuration fields.
pub mod serde {
    use std::fmt;
    use std::time::Duration;

    use serde::de::{self, Deserializer, Visitor};
    use serde::ser::Serializer;

    struct DurationVisitor;

    impl Visitor<'_> for DurationVisitor {
        type Value = Duration;

        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("a duration such as \"30s\", \"5m\" or \"3d\"")
        }

        fn visit_str<E: de::Error>(self, v: &str) -> Result<Duration, E> {
            super::parse(v).map_err(E::custom)
        }
    }

    /// For a `Duration` field: `#[serde(with = "tb_duration::serde::required")]`.
    pub mod required {
        use super::{Deserializer, Duration, DurationVisitor, Serializer};

        /// Writes the duration as [`display`](crate::display) does.
        ///
        /// # Errors
        ///
        /// When the serializer fails.
        pub fn serialize<S: Serializer>(duration: &Duration, se: S) -> Result<S::Ok, S::Error> {
            se.collect_str(&crate::display(*duration))
        }

        /// Reads a duration as [`parse`](crate::parse) does.
        ///
        /// # Errors
        ///
        /// When the value is not a string that [`parse`](crate::parse)
        /// accepts.
        pub fn deserialize<'de, D: Deserializer<'de>>(de: D) -> Result<Duration, D::Error> {
            de.deserialize_str(DurationVisitor)
        }
    }

    /// For an `Option<Duration>` field, usually with `default`:
    /// `#[serde(default, with = "tb_duration::serde::optional")]`.
    pub mod optional {
        use std::fmt;

        use super::{Deserializer, Duration, DurationVisitor, Serializer, Visitor, de};

        /// Writes the duration as [`display`](crate::display) does, or
        /// none.
        ///
        /// # Errors
        ///
        /// When the serializer fails.
        pub fn serialize<S: Serializer>(
            duration: &Option<Duration>,
            se: S,
        ) -> Result<S::Ok, S::Error> {
            match duration {
                Some(duration) => se.serialize_some(&Displayed(*duration)),
                None => se.serialize_none(),
            }
        }

        /// Reads a duration as [`parse`](crate::parse) does, or none.
        ///
        /// # Errors
        ///
        /// When the value is neither none nor a string that
        /// [`parse`](crate::parse) accepts.
        pub fn deserialize<'de, D: Deserializer<'de>>(de: D) -> Result<Option<Duration>, D::Error> {
            de.deserialize_option(OptionVisitor)
        }

        /// Serializes as [`display`](crate::display) writes it.
        struct Displayed(Duration);

        impl serde::Serialize for Displayed {
            fn serialize<S: Serializer>(&self, se: S) -> Result<S::Ok, S::Error> {
                se.collect_str(&crate::display(self.0))
            }
        }

        struct OptionVisitor;

        impl<'de> Visitor<'de> for OptionVisitor {
            type Value = Option<Duration>;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                DurationVisitor.expecting(f)
            }

            fn visit_none<E: de::Error>(self) -> Result<Self::Value, E> {
                Ok(None)
            }

            fn visit_unit<E: de::Error>(self) -> Result<Self::Value, E> {
                Ok(None)
            }

            fn visit_some<D: Deserializer<'de>>(self, de: D) -> Result<Self::Value, D::Error> {
                de.deserialize_str(DurationVisitor).map(Some)
            }
        }
    }
}

#[cfg(test)]
mod tests;
