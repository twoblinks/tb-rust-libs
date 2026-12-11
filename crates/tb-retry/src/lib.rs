//! Retrying with doubling, jittered pauses, for what often fails for a
//! short while:
//! a database or a service that a new pod cannot reach yet in its first
//! seconds. Such failures are logged at INFO; ERROR is for retries that
//! ran out, so that it means something is wrong.
//!
//! - [`retry`] tries until it succeeds or gives up, and returns the last
//!   error, which the caller reports (as an ERROR, or by exiting with it).
//! - [`retry_transient`] retries only failures that are temporary, until a
//!   deadline that several calls can share, such as a server's
//!   [`REQUEST_BUDGET`] within one request; [`retry_transient_from`] asks
//!   for the deadline at the first failure.
//! - [`Retrying`] is for a loop that never gives up, such as one that
//!   keeps a connection: failures are INFO until they have gone on for a
//!   while, ERROR after.
//!
//! Which failures are temporary: [`transient_io`] for an I/O error,
//! [`http`] (feature `http`) for reqwest's errors and HTTP statuses,
//! [`postgres`] (feature `postgres`) for tokio-postgres', [`deadpool`]
//! (feature `deadpool`) for a deadpool pool's.
//!
//! A failure is logged with its whole chain of sources (`error connecting
//! to server: Connection refused (os error 111)`, [`chain`]): the outer
//! message alone rarely says why.

use std::error::Error;
use std::time::Duration;

use tokio::time::Instant;

#[cfg(feature = "deadpool")]
pub mod deadpool;
#[cfg(feature = "http")]
pub mod http;
#[cfg(feature = "postgres")]
pub mod postgres;
#[cfg(all(test, any(feature = "http", feature = "postgres")))]
mod refused;

/// How long a server retries within one request ([`retry_transient`]'s
/// deadline, with [`Backoff::SHORT`]): short, so that a request does not
/// hang and hold the server's resources; a client may retry for longer.
pub const REQUEST_BUDGET: Duration = Duration::from_secs(5);

/// Pauses between attempts: `first`, doubling up to `max`, each one
/// shortened at random to between half and all of it (jitter), so that
/// replicas that fail together do not retry in step.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Backoff {
    pub first: Duration,
    pub max: Duration,
}

impl Backoff {
    /// One second, doubling up to 30.
    pub const DEFAULT: Backoff = Backoff {
        first: Duration::from_secs(1),
        max: Duration::from_secs(30),
    };

    /// 250 ms, doubling up to 2 s: for retrying within one request
    /// ([`REQUEST_BUDGET`]).
    pub const SHORT: Backoff = Backoff {
        first: Duration::from_millis(250),
        max: Duration::from_secs(2),
    };

    /// `first`, with jitter: the pause before trying again after
    /// something that worked has stopped, such as a lost connection.
    #[must_use]
    pub fn first_pause(&self) -> Duration {
        jittered(self.first, jitter())
    }

    /// The pause after `failures` failures in a row (1 the first), with
    /// jitter: `first` doubled with each further one, up to `max`. For a
    /// loop that counts its failures itself.
    #[must_use]
    pub fn pause(&self, failures: u32) -> Duration {
        self.pause_by(failures, jitter())
    }

    /// [`Backoff::pause`], with the jitter by `unit` (0 to 1; outside, the
    /// nearest end; not a number, 1): half the pause at 0, all of it at 1.
    /// [`jitter`] gives a random one; a test passes a fixed one.
    #[must_use]
    pub fn pause_by(&self, failures: u32, unit: f64) -> Duration {
        jittered(self.full(failures), unit)
    }

    /// [`Backoff::pause`] before jitter.
    fn full(&self, failures: u32) -> Duration {
        let doublings = failures.saturating_sub(1);
        let factor = 2u32.checked_pow(doublings).unwrap_or(u32::MAX);
        self.first.saturating_mul(factor).min(self.max)
    }
}

impl Default for Backoff {
    fn default() -> Backoff {
        Backoff::DEFAULT
    }
}

/// Calls `attempt` until it succeeds, pausing after each failure as
/// `backoff` says, and logs each failure at INFO. Gives up with the last
/// error when the next attempt would start `give_up` or more after the
/// first one; that error is not logged here.
///
/// # Errors
///
/// The last attempt's, after `give_up`.
pub async fn retry<T, E, F>(
    what: &str,
    backoff: Backoff,
    give_up: Duration,
    attempt: impl FnMut() -> F,
) -> Result<T, E>
where
    E: Error,
    F: Future<Output = Result<T, E>>,
{
    retry_with(what, backoff, give_up, attempt, jitter).await
}

/// [`retry`], with the jitter's random numbers from `unit` (0 to 1).
async fn retry_with<T, E, F>(
    what: &str,
    backoff: Backoff,
    give_up: Duration,
    mut attempt: impl FnMut() -> F,
    unit: impl FnMut() -> f64,
) -> Result<T, E>
where
    E: Error,
    F: Future<Output = Result<T, E>>,
{
    let now = Instant::now();
    // tokio's own "far future" for a time that does not fit.
    let deadline = now
        .checked_add(give_up)
        .unwrap_or_else(|| now + Duration::from_hours(24 * 365 * 30));
    retry_transient_with(what, backoff, deadline, |_| true, |_| attempt(), unit).await
}

/// What [`retry_transient`] gives each attempt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Attempt {
    /// 0 for the first attempt, 1 for the first retry, ...
    pub number: u32,
    /// The time from the attempt's start to the deadline. Zero only when
    /// the deadline has passed: before the first attempt, which always
    /// runs, or after a pause that the runtime ended late. An HTTP request
    /// caps its timeout to it. [`Duration::MAX`] for the first attempt of
    /// [`retry_transient_from`], whose deadline is not known yet.
    pub left: Duration,
}

/// Calls `attempt` until it succeeds, fails with an error that is not
/// `transient`, or the pause before the next attempt would end at or past
/// `deadline`; pauses as `backoff` says. Logs each failure that it
/// retries at INFO, and a success after failures; the error it returns is
/// not logged here, for the caller to report.
///
/// The deadline only stops new attempts: the total time can exceed it by
/// the length of the last attempt, unless the attempt caps itself to
/// [`Attempt::left`] (such as a request's timeout).
///
/// Only for what is safe to repeat: an idempotent request, a read, a
/// write under a name of its own. One `deadline` for several calls shares
/// the time among them.
///
/// # Errors
///
/// The last attempt's: one that is not `transient`, or the one after
/// which the time ran out.
pub async fn retry_transient<T, E, F>(
    what: &str,
    backoff: Backoff,
    deadline: Instant,
    transient: impl Fn(&E) -> bool,
    attempt: impl FnMut(Attempt) -> F,
) -> Result<T, E>
where
    E: Error,
    F: Future<Output = Result<T, E>>,
{
    retry_transient_with(what, backoff, deadline, transient, attempt, jitter).await
}

/// [`retry_transient`], with the jitter's random numbers from `unit` (0 to
/// 1).
async fn retry_transient_with<T, E, F>(
    what: &str,
    backoff: Backoff,
    deadline: Instant,
    transient: impl Fn(&E) -> bool,
    attempt: impl FnMut(Attempt) -> F,
    unit: impl FnMut() -> f64,
) -> Result<T, E>
where
    E: Error,
    F: Future<Output = Result<T, E>>,
{
    retry_transient_from_with(
        what,
        backoff,
        Some(deadline),
        move || deadline,
        transient,
        attempt,
        unit,
    )
    .await
}

/// [`retry_transient`], with the deadline asked for at the first failure
/// that `transient` accepts, not before: a budget that several calls share
/// can start then (so that their successes, and the waits between them,
/// do not use it up), or give the deadline another call started. A
/// deadline that has passed by then, or that the first pause would reach,
/// ends it with that failure, unlogged, after one attempt. The first
/// attempt's [`Attempt::left`] is [`Duration::MAX`].
///
/// # Errors
///
/// As [`retry_transient`]'s.
pub async fn retry_transient_from<T, E, F>(
    what: &str,
    backoff: Backoff,
    deadline: impl FnOnce() -> Instant,
    transient: impl Fn(&E) -> bool,
    attempt: impl FnMut(Attempt) -> F,
) -> Result<T, E>
where
    E: Error,
    F: Future<Output = Result<T, E>>,
{
    retry_transient_from_with(what, backoff, None, deadline, transient, attempt, jitter).await
}

/// [`retry_transient_from`], the deadline already `known` (else
/// [`Duration::MAX`] left for the first attempt), with the jitter's random
/// numbers from `unit` (0 to 1).
async fn retry_transient_from_with<T, E, F>(
    what: &str,
    backoff: Backoff,
    known: Option<Instant>,
    deadline: impl FnOnce() -> Instant,
    transient: impl Fn(&E) -> bool,
    mut attempt: impl FnMut(Attempt) -> F,
    mut unit: impl FnMut() -> f64,
) -> Result<T, E>
where
    E: Error,
    F: Future<Output = Result<T, E>>,
{
    let mut known = known;
    let mut ask = Some(deadline);
    let mut number: u32 = 0;
    loop {
        let left = known.map_or(Duration::MAX, |d| {
            d.saturating_duration_since(Instant::now())
        });
        let e = match attempt(Attempt { number, left }).await {
            Ok(value) => {
                if number > 0 {
                    tracing::info!(failures = number, "{what} succeeded after retrying");
                }
                return Ok(value);
            }
            Err(e) => e,
        };
        if !transient(&e) {
            return Err(e);
        }
        // Asked for once: `known` is set from then on.
        let deadline =
            *known.get_or_insert_with(|| ask.take().map_or_else(Instant::now, |ask| ask()));
        number = number.saturating_add(1);
        let pause = jittered(backoff.full(number), unit());
        if Instant::now()
            .checked_add(pause)
            .is_none_or(|end| end >= deadline)
        {
            return Err(e);
        }
        tracing::info!(error = chain(&e), retry_in = ?pause, "{what} failed, trying again");
        tokio::time::sleep(pause).await;
    }
}

/// Between half and all of `full`, by `unit` (0 to 1; outside, the
/// nearest end; not a number, all).
fn jittered(full: Duration, unit: f64) -> Duration {
    let unit = if unit.is_nan() {
        1.0
    } else {
        unit.clamp(0.0, 1.0)
    };
    // Through f64: rounding can add a few ns to a very long pause.
    Duration::try_from_secs_f64(full.as_secs_f64() * (0.5 + 0.5 * unit))
        .unwrap_or(full)
        .min(full)
}

/// A random number from 0 to 1, for [`Backoff::pause_by`]; without
/// randomness, 1 (no jitter, but still the backoff).
#[must_use]
pub fn jitter() -> f64 {
    match getrandom::u32() {
        Ok(r) => f64::from(r) / f64::from(u32::MAX),
        Err(e) => {
            static WARNED: std::sync::Once = std::sync::Once::new();
            WARNED.call_once(|| {
                tracing::warn!(error = %e, "no randomness for the backoff's jitter");
            });
            1.0
        }
    }
}

/// The failures of a loop that retries for ever: [`Retrying::failed`] logs
/// one and says how long to pause, [`Retrying::succeeded`] starts over.
#[derive(Debug)]
pub struct Retrying {
    what: String,
    backoff: Backoff,
    quiet: Duration,
    /// The first of the failures since the last success.
    since: Option<Instant>,
    /// The next pause, before jitter.
    full: Duration,
}

impl Retrying {
    /// Failures of `what`, logged at INFO while they have gone on for less
    /// than `quiet`, at ERROR after.
    #[must_use]
    pub fn new(what: impl Into<String>, backoff: Backoff, quiet: Duration) -> Retrying {
        Retrying {
            what: what.into(),
            backoff,
            quiet,
            since: None,
            full: backoff.first,
        }
    }

    /// Logs a failure; returns the pause before the next attempt.
    pub fn failed(&mut self, error: &dyn Error) -> Duration {
        let (level, pause) = self.record(jitter());
        let what = &self.what;
        let error = chain(error);
        if level == tracing::Level::ERROR {
            tracing::error!(error, retry_in = ?pause, "{what} failed, trying again");
        } else {
            tracing::info!(error, retry_in = ?pause, "{what} failed, trying again");
        }
        pause
    }

    /// After a success: the next failure counts as the first.
    pub fn succeeded(&mut self) {
        self.since = None;
        self.full = self.backoff.first;
    }

    /// The level to log a failure at now, and the pause after it, with
    /// jitter by `unit` ([`jittered`]).
    fn record(&mut self, unit: f64) -> (tracing::Level, Duration) {
        let since = *self.since.get_or_insert_with(Instant::now);
        let level = if since.elapsed() < self.quiet {
            tracing::Level::INFO
        } else {
            tracing::Level::ERROR
        };
        let pause = jittered(self.full, unit);
        self.full = self.full.saturating_mul(2).min(self.backoff.max);
        (level, pause)
    }
}

/// Whether an I/O error is temporary by its kind: the peer could not be
/// reached or the connection broke (refused, reset, aborted, a broken
/// pipe, a timeout, an unexpected end, not connected, an unreachable host
/// or network, an address not available). Not invalid input or data
/// (such as a message that could not be encoded or parsed) or any other
/// kind.
#[must_use]
pub fn transient_io(error: &std::io::Error) -> bool {
    use std::io::ErrorKind::{
        AddrNotAvailable, BrokenPipe, ConnectionAborted, ConnectionRefused, ConnectionReset,
        HostUnreachable, NetworkUnreachable, NotConnected, TimedOut, UnexpectedEof,
    };
    matches!(
        error.kind(),
        ConnectionRefused
            | ConnectionReset
            | ConnectionAborted
            | BrokenPipe
            | TimedOut
            | UnexpectedEof
            | NotConnected
            | HostUnreachable
            | NetworkUnreachable
            | AddrNotAvailable
    )
}

/// `error` and its sources, joined with `: `, as this crate logs a
/// failure. A source whose message the text already contains is left out:
/// many errors repeat their source's message in their own.
#[must_use]
pub fn chain(error: &dyn Error) -> String {
    let mut text = error.to_string();
    let mut source = error.source();
    while let Some(e) = source {
        let message = e.to_string();
        let message = message.trim_end();
        if !text.contains(message) {
            text.push_str(": ");
            text.push_str(message);
        }
        source = e.source();
    }
    text
}

#[cfg(test)]
mod tests {
    use std::cell::{Cell, RefCell};
    use std::sync::Once;

    use tracing::Level;
    use tracing::level_filters::LevelFilter;
    use tracing_subscriber::layer::SubscriberExt as _;
    use tracing_subscriber::reload;

    use super::*;

    const SECOND: Duration = Duration::from_secs(1);

    /// A failed attempt, numbered.
    #[derive(Debug, PartialEq)]
    struct Refused(u32);

    impl std::fmt::Display for Refused {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            write!(f, "refused {}", self.0)
        }
    }

    impl Error for Refused {}

    /// An error with a message and a source.
    #[derive(Debug)]
    struct Wrapped(String, Box<dyn Error>);

    impl std::fmt::Display for Wrapped {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str(&self.0)
        }
    }

    impl Error for Wrapped {
        fn source(&self) -> Option<&(dyn Error + 'static)> {
            Some(&*self.1)
        }
    }

    #[tokio::test(start_paused = true)]
    async fn retries_until_it_succeeds() {
        let start = Instant::now();
        let calls = Cell::new(0);
        let got = retry_with(
            "x",
            Backoff::DEFAULT,
            60 * SECOND,
            || async {
                calls.set(calls.get() + 1);
                if calls.get() < 4 {
                    Err(Refused(calls.get()))
                } else {
                    Ok(7)
                }
            },
            || 1.0,
        )
        .await;
        assert_eq!(got, Ok(7));
        assert_eq!(calls.get(), 4);
        // Pauses of 1, 2 and 4 seconds.
        assert_eq!(start.elapsed(), 7 * SECOND);
    }

    #[tokio::test(start_paused = true)]
    async fn gives_up_with_the_last_error() {
        let start = Instant::now();
        let calls = Cell::new(0);
        let backoff = Backoff {
            first: SECOND,
            max: 4 * SECOND,
        };
        let got: Result<(), _> = retry_with(
            "x",
            backoff,
            20 * SECOND,
            || async {
                calls.set(calls.get() + 1);
                Err(Refused(calls.get()))
            },
            || 1.0,
        )
        .await;
        // Attempts at 0, 1, 3, 7, 11, 15 and 19 s; one at 23 s would be late.
        assert_eq!(got, Err(Refused(7)));
        assert_eq!(start.elapsed(), 19 * SECOND);
    }

    #[tokio::test(start_paused = true)]
    async fn tries_once_without_time() {
        let calls = Cell::new(0);
        let got: Result<(), _> = retry("x", Backoff::DEFAULT, Duration::ZERO, || async {
            calls.set(calls.get() + 1);
            Err(Refused(1))
        })
        .await;
        assert_eq!(got, Err(Refused(1)));
        assert_eq!(calls.get(), 1);
    }

    #[tokio::test(start_paused = true)]
    async fn quiet_then_loud_then_quiet_again() {
        let backoff = Backoff {
            first: SECOND,
            max: 4 * SECOND,
        };
        let mut retrying = Retrying::new("x", backoff, 10 * SECOND);
        let mut seen = Vec::new();
        for _ in 0..6 {
            let (level, pause) = retrying.record(1.0);
            seen.push((level, pause.as_secs()));
            tokio::time::sleep(pause).await;
        }
        // Failures at 0, 1, 3, 7, 11 and 15 s.
        assert_eq!(
            seen,
            [
                (Level::INFO, 1),
                (Level::INFO, 2),
                (Level::INFO, 4),
                (Level::INFO, 4),
                (Level::ERROR, 4),
                (Level::ERROR, 4),
            ]
        );
        retrying.succeeded();
        assert_eq!(retrying.record(1.0), (Level::INFO, SECOND));
    }

    #[tokio::test(start_paused = true)]
    async fn pauses_are_jittered() {
        let start = Instant::now();
        let calls = Cell::new(0);
        let got = retry_with(
            "x",
            Backoff::DEFAULT,
            60 * SECOND,
            || async {
                calls.set(calls.get() + 1);
                if calls.get() < 4 {
                    Err(Refused(calls.get()))
                } else {
                    Ok(7)
                }
            },
            || 0.0,
        )
        .await;
        assert_eq!(got, Ok(7));
        // Half of 1, 2 and 4 seconds.
        assert_eq!(start.elapsed(), Duration::from_millis(3500));
        let mut retrying = Retrying::new("x", Backoff::DEFAULT, 10 * SECOND);
        assert_eq!(retrying.record(0.5).1, Duration::from_millis(750));
        assert_eq!(retrying.record(0.0).1, SECOND, "half of the doubled 2 s");
    }

    /// Whether a [`Refused`] is temporary: odd numbers are.
    fn odd(e: &Refused) -> bool {
        e.0 % 2 == 1
    }

    #[tokio::test(start_paused = true)]
    async fn not_transient_returns_at_once() {
        let start = Instant::now();
        let mut numbers = Vec::new();
        let got: Result<(), _> = retry_transient_with(
            "x",
            Backoff::DEFAULT,
            start + 60 * SECOND,
            odd,
            |attempt| {
                numbers.push(attempt.number);
                async move { Err(Refused(attempt.number + 1)) }
            },
            || 1.0,
        )
        .await;
        // Refused 1 is retried, refused 2 is not.
        assert_eq!(got, Err(Refused(2)));
        assert_eq!(numbers, [0, 1]);
        assert_eq!(start.elapsed(), SECOND);
    }

    #[tokio::test(start_paused = true)]
    async fn transient_until_it_succeeds() {
        let start = Instant::now();
        let got = retry_transient_with(
            "x",
            Backoff::SHORT,
            start + REQUEST_BUDGET,
            odd,
            |attempt| async move {
                if attempt.number < 4 {
                    Err(Refused(1))
                } else {
                    Ok(attempt.number)
                }
            },
            || 1.0,
        )
        .await;
        assert_eq!(got, Ok(4));
        // Pauses of 0.25, 0.5, 1 and 2 s.
        assert_eq!(start.elapsed(), Duration::from_millis(3750));
    }

    /// No attempt starts when the pause before it would end past the
    /// deadline; the attempt is given the time left.
    #[tokio::test(start_paused = true)]
    async fn the_deadline_stops_it() {
        let start = Instant::now();
        let mut seen = Vec::new();
        let got: Result<(), _> = retry_transient_with(
            "x",
            Backoff::SHORT,
            start + REQUEST_BUDGET,
            odd,
            |attempt| {
                seen.push((start.elapsed(), attempt));
                async {
                    tokio::time::sleep(Duration::from_millis(100)).await;
                    Err(Refused(1))
                }
            },
            || 1.0,
        )
        .await;
        assert_eq!(got, Err(Refused(1)));
        let ms = Duration::from_millis;
        let attempt = |number, left| Attempt {
            number,
            left: ms(left),
        };
        // Attempts of 0.1 s, pauses of 0.25, 0.5, 1 and 2 s; the next
        // pause, 2 s from 4.25 s, would end past 5 s.
        assert_eq!(
            seen,
            [
                (ms(0), attempt(0, 5000)),
                (ms(350), attempt(1, 4650)),
                (ms(950), attempt(2, 4050)),
                (ms(2050), attempt(3, 2950)),
                (ms(4150), attempt(4, 850)),
            ]
        );
        assert_eq!(start.elapsed(), ms(4250));
    }

    /// Two calls with one deadline: the second gets what the first left.
    #[tokio::test(start_paused = true)]
    async fn a_deadline_is_shared() {
        let start = Instant::now();
        let deadline = start + 9 * SECOND;
        let first = retry_transient_with(
            "first",
            Backoff::DEFAULT,
            deadline,
            odd,
            |_| async move {
                if start.elapsed() < 3 * SECOND {
                    Err(Refused(1))
                } else {
                    Ok(())
                }
            },
            || 1.0,
        )
        .await;
        assert_eq!(first, Ok(()));
        // Pauses of 1 and 2 s.
        assert_eq!(start.elapsed(), 3 * SECOND);
        let mut left = Vec::new();
        let second: Result<(), _> = retry_transient_with(
            "second",
            Backoff::DEFAULT,
            deadline,
            odd,
            |attempt| {
                left.push(attempt.left.as_secs());
                async { Err(Refused(1)) }
            },
            || 1.0,
        )
        .await;
        assert_eq!(second, Err(Refused(1)));
        // Pauses of 1 and 2 s; the next, 4 s, would end past 9 s.
        assert_eq!(left, [6, 5, 3]);
        assert_eq!(start.elapsed(), 6 * SECOND);
    }

    /// The deadline is asked for once, at the first temporary failure:
    /// not when the first attempt succeeds, nor at a failure that is not
    /// temporary.
    #[tokio::test(start_paused = true)]
    async fn the_deadline_is_asked_for_at_the_first_failure() {
        let start = Instant::now();
        let asked = Cell::new(0);
        let ask = || {
            asked.set(asked.get() + 1);
            start + 9 * SECOND
        };
        let got = retry_transient_from_with(
            "x",
            Backoff::DEFAULT,
            None,
            ask,
            odd,
            |_| async { Ok::<_, Refused>(()) },
            || 1.0,
        )
        .await;
        assert_eq!(got, Ok(()));
        assert_eq!(asked.get(), 0);
        let got: Result<(), _> = retry_transient_from_with(
            "x",
            Backoff::DEFAULT,
            None,
            ask,
            odd,
            |_| async { Err(Refused(2)) },
            || 1.0,
        )
        .await;
        assert_eq!(got, Err(Refused(2)));
        assert_eq!(asked.get(), 0);
        let mut seen = Vec::new();
        let got = retry_transient_from_with(
            "x",
            Backoff::DEFAULT,
            None,
            ask,
            odd,
            |attempt| {
                seen.push((asked.get(), attempt));
                async move {
                    if attempt.number < 2 {
                        Err(Refused(1))
                    } else {
                        Ok(())
                    }
                }
            },
            || 1.0,
        )
        .await;
        assert_eq!(got, Ok(()));
        assert_eq!(asked.get(), 1);
        // Pauses of 1 and 2 s: the first attempt has no deadline yet.
        let attempt = |number, left| Attempt { number, left };
        assert_eq!(
            seen,
            [
                (0, attempt(0, Duration::MAX)),
                (1, attempt(1, 8 * SECOND)),
                (1, attempt(2, 6 * SECOND)),
            ]
        );
    }

    /// A deadline that has passed when the first failure asks for it (as
    /// one another call started): that failure, after one attempt.
    #[tokio::test(start_paused = true)]
    async fn a_passed_deadline_gives_the_first_failure() {
        let start = Instant::now();
        tokio::time::sleep(SECOND).await;
        let mut attempts = 0;
        let got: Result<(), _> = retry_transient_from(
            "x",
            Backoff::SHORT,
            || start,
            odd,
            |_| {
                attempts += 1;
                async { Err(Refused(1)) }
            },
        )
        .await;
        assert_eq!(got, Err(Refused(1)));
        assert_eq!(attempts, 1);
        assert_eq!(start.elapsed(), SECOND);
    }

    /// A pause that would end exactly at the deadline starts no attempt:
    /// it would have no time left.
    #[tokio::test(start_paused = true)]
    async fn no_attempt_at_the_deadline() {
        let start = Instant::now();
        let mut seen = Vec::new();
        let got: Result<(), _> = retry_transient_with(
            "x",
            Backoff::DEFAULT,
            start + 3 * SECOND,
            odd,
            |attempt| {
                seen.push(attempt);
                async { Err(Refused(1)) }
            },
            || 1.0,
        )
        .await;
        assert_eq!(got, Err(Refused(1)));
        // Attempts at 0 and 1 s; the pause of 2 s would end at 3 s.
        let attempt = |number, left| Attempt { number, left };
        assert_eq!(seen, [attempt(0, 3 * SECOND), attempt(1, 2 * SECOND)]);
        assert_eq!(start.elapsed(), SECOND);
    }

    #[tokio::test(start_paused = true)]
    async fn a_passed_deadline_still_tries_once() {
        let start = Instant::now();
        let mut seen = Vec::new();
        let got: Result<(), _> = retry_transient("x", Backoff::SHORT, start, odd, |attempt| {
            seen.push(attempt);
            async { Err(Refused(1)) }
        })
        .await;
        assert_eq!(got, Err(Refused(1)));
        assert_eq!(
            seen,
            [Attempt {
                number: 0,
                left: Duration::ZERO
            }]
        );
    }

    #[test]
    fn pauses_double_up_to_the_max() {
        let ms = Duration::from_millis;
        let full: Vec<_> = (0..7).map(|n| Backoff::SHORT.full(n)).collect();
        assert_eq!(
            full,
            [
                ms(250),
                ms(250),
                ms(500),
                ms(1000),
                ms(2000),
                ms(2000),
                ms(2000)
            ]
        );
        assert_eq!(Backoff::SHORT.full(u32::MAX), ms(2000), "no overflow");
        let long = Backoff {
            first: SECOND,
            max: Duration::MAX,
        };
        assert_eq!(long.full(33), SECOND * u32::MAX, "no overflow");
        assert_eq!(Backoff::SHORT.pause_by(3, 1.0), ms(1000));
        assert_eq!(Backoff::SHORT.pause_by(3, 0.0), ms(500));
        assert_eq!(Backoff::SHORT.pause_by(3, 0.5), ms(750));
        assert_eq!(Backoff::SHORT.pause_by(9, 0.0), ms(1000), "half of max");
        for failures in 1..7 {
            let pause = Backoff::SHORT.pause(failures);
            let full = Backoff::SHORT.full(failures);
            assert!((full / 2..=full).contains(&pause), "{pause:?}");
        }
    }

    #[test]
    fn jittered_is_between_half_and_all() {
        let ms = Duration::from_millis;
        assert_eq!(jittered(ms(1000), 1.0), ms(1000));
        assert_eq!(jittered(ms(1000), 0.0), ms(500));
        assert_eq!(jittered(ms(1000), 0.5), ms(750));
        assert_eq!(jittered(ms(1000), 7.0), ms(1000), "past 1 is 1");
        assert_eq!(jittered(ms(1000), -1.0), ms(500), "below 0 is 0");
        assert_eq!(jittered(ms(1000), f64::NAN), ms(1000));
        assert_eq!(jittered(Duration::MAX, 1.0), Duration::MAX, "no overflow");
        let mut seen = std::collections::HashSet::new();
        for _ in 0..100 {
            let pause = jittered(ms(1000), jitter());
            assert!((ms(500)..=ms(1000)).contains(&pause), "{pause:?}");
            seen.insert(pause);
        }
        // Needs the OS's randomness: without it, every pause is the full one.
        assert!(seen.len() > 1, "random");
        let first = Backoff::DEFAULT.first_pause();
        assert!((ms(500)..=ms(1000)).contains(&first), "{first:?}");
    }

    #[test]
    fn io_kinds() {
        use std::io::ErrorKind;
        for kind in [
            ErrorKind::ConnectionRefused,
            ErrorKind::ConnectionReset,
            ErrorKind::ConnectionAborted,
            ErrorKind::BrokenPipe,
            ErrorKind::TimedOut,
            ErrorKind::UnexpectedEof,
            ErrorKind::NotConnected,
            ErrorKind::HostUnreachable,
            ErrorKind::NetworkUnreachable,
            ErrorKind::AddrNotAvailable,
        ] {
            assert!(transient_io(&kind.into()), "{kind:?}");
        }
        for kind in [
            ErrorKind::InvalidInput,
            ErrorKind::InvalidData,
            ErrorKind::PermissionDenied,
            ErrorKind::NotFound,
            ErrorKind::Other,
        ] {
            assert!(!transient_io(&kind.into()), "{kind:?}");
        }
    }

    fn wrapped(message: &str, source: impl Error + 'static) -> Wrapped {
        Wrapped(message.to_owned(), Box::new(source))
    }

    fn refused() -> std::io::Error {
        std::io::Error::new(std::io::ErrorKind::ConnectionRefused, "Connection refused")
    }

    #[test]
    fn chain_has_every_source_once() {
        // A pool's error around tokio-postgres': each message ends with its
        // source's, the cause comes last.
        let pool = wrapped(
            "the database's pool: Error occurred while creating a new object: error connecting to server",
            wrapped(
                "Error occurred while creating a new object: error connecting to server",
                wrapped("error connecting to server", refused()),
            ),
        );
        assert_eq!(
            chain(&pool),
            "the database's pool: Error occurred while creating a new object: error connecting to server: Connection refused"
        );
        // An error that names its source and the cause already.
        let named = wrapped(
            "the database: error connecting to server: Connection refused",
            wrapped("error connecting to server", refused()),
        );
        assert_eq!(
            chain(&named),
            "the database: error connecting to server: Connection refused"
        );
        // A source's message with a trailing newline.
        let newline = wrapped("hook: refused 1", wrapped("refused 1\n", refused()));
        assert_eq!(chain(&newline), "hook: refused 1: Connection refused");
        assert_eq!(chain(&Refused(1)), "refused 1");
    }

    thread_local! {
        /// What [`logged`] captures on this thread, while it runs.
        static CAPTURED: RefCell<Option<Vec<u8>>> = const { RefCell::new(None) };
    }

    /// Writes to this thread's [`CAPTURED`], if [`logged`] runs on it.
    struct ThisThread;

    impl std::io::Write for ThisThread {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            CAPTURED.with_borrow_mut(|captured| {
                if let Some(captured) = captured {
                    captured.extend_from_slice(buf);
                }
            });
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    /// What is logged on this thread while `f` runs, a line per event, as
    /// `LEVEL message` (without its fields). `f` runs on this thread (a
    /// `#[tokio::test]` has one).
    ///
    /// Through one global subscriber, not a scoped one per test: tracing
    /// caches whether a log line is wanted when a thread first gets to it,
    /// until another subscriber is registered, and while a single scoped
    /// subscriber is registered, it asks only the subscriber of that
    /// thread. A test without a
    /// subscriber, running in parallel, would turn the line off here.
    ///
    /// Installed at level OFF, raised to INFO once it is the default:
    /// tracing raises the level when it registers a subscriber, before it
    /// makes it the default, and a thread that gets to a line in between
    /// would turn it off too. At OFF no thread gets to one; raising the
    /// level asks every line again. No other test here may set a
    /// subscriber.
    async fn logged(f: impl Future<Output = ()>) -> Vec<String> {
        static INSTALLED: Once = Once::new();
        INSTALLED.call_once(|| {
            let (level, handle) = reload::Layer::new(LevelFilter::OFF);
            let subscriber = tracing_subscriber::registry().with(level).with(
                tracing_subscriber::fmt::layer()
                    .with_writer(|| ThisThread)
                    .with_ansi(false)
                    .without_time()
                    .with_target(false),
            );
            tracing::subscriber::set_global_default(subscriber).unwrap();
            handle.reload(LevelFilter::INFO).unwrap();
        });
        CAPTURED.set(Some(Vec::new()));
        f.await;
        let bytes = CAPTURED.take().unwrap();
        String::from_utf8(bytes)
            .unwrap()
            .lines()
            .map(|l| {
                l.split_whitespace()
                    .take_while(|word| !word.contains('='))
                    .collect::<Vec<_>>()
                    .join(" ")
            })
            .collect()
    }

    #[tokio::test(start_paused = true)]
    async fn logs_retries_at_info_and_not_the_last_error() {
        let lines = logged(async {
            let got: Result<(), _> = retry_with(
                "connecting",
                Backoff::DEFAULT,
                5 * SECOND,
                || async { Err(Refused(1)) },
                || 1.0,
            )
            .await;
            assert_eq!(got, Err(Refused(1)));
        })
        .await;
        // Attempts at 0, 1 and 3 s; the last is the caller's to report.
        assert_eq!(lines, ["INFO connecting failed, trying again"; 2]);
    }

    #[tokio::test(start_paused = true)]
    async fn logs_transient_retries_at_info_and_not_the_last_error() {
        let lines = logged(async {
            let calls = Cell::new(0);
            let got: Result<(), _> = retry_transient_with(
                "reading",
                Backoff::DEFAULT,
                Instant::now() + 60 * SECOND,
                odd,
                |_| async {
                    calls.set(calls.get() + 1);
                    // 1 and 3 are retried, 4 is not.
                    Err(Refused(if calls.get() == 3 { 4 } else { 1 }))
                },
                || 1.0,
            )
            .await;
            assert_eq!(got, Err(Refused(4)));
        })
        .await;
        assert_eq!(lines, ["INFO reading failed, trying again"; 2]);
    }

    #[tokio::test(start_paused = true)]
    async fn logs_a_success_after_retrying() {
        let lines = logged(async {
            let got = retry_transient_with(
                "reading",
                Backoff::DEFAULT,
                Instant::now() + 60 * SECOND,
                odd,
                |attempt| async move {
                    if attempt.number < 2 {
                        Err(Refused(1))
                    } else {
                        Ok(())
                    }
                },
                || 1.0,
            )
            .await;
            assert_eq!(got, Ok(()));
            // A success at once is not logged.
            let got: Result<(), Refused> = retry_transient_with(
                "writing",
                Backoff::DEFAULT,
                Instant::now() + 60 * SECOND,
                odd,
                |_| async { Ok(()) },
                || 1.0,
            )
            .await;
            assert_eq!(got, Ok(()));
        })
        .await;
        assert_eq!(
            lines,
            [
                "INFO reading failed, trying again",
                "INFO reading failed, trying again",
                "INFO reading succeeded after retrying",
            ]
        );
    }

    #[tokio::test(start_paused = true)]
    async fn logs_at_error_after_the_quiet_time() {
        let lines = logged(async {
            // Jittered pauses of 0.5 to 1 s, then 1 to 2 s: the third
            // failure is always after 1.4 s, the second always before.
            let quiet = Duration::from_millis(1400);
            let mut retrying = Retrying::new("listening", Backoff::DEFAULT, quiet);
            tokio::time::sleep(retrying.failed(&Refused(1))).await;
            tokio::time::sleep(retrying.failed(&Refused(1))).await;
            retrying.failed(&Refused(1));
        })
        .await;
        assert_eq!(
            lines,
            [
                "INFO listening failed, trying again",
                "INFO listening failed, trying again",
                "ERROR listening failed, trying again",
            ]
        );
    }
}
