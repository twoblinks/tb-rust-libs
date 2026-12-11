# tb-retry

Retrying with doubling pauses, for what often fails for a short while,
such as a database a new pod cannot reach in its first seconds. Each pause
is between half and all of the doubled one, at random (jitter), so that
replicas that fail together do not retry in step.

- `retry(what, backoff, give_up, attempt)` tries until it succeeds,
  logging each failure at INFO. When the next attempt would start
  `give_up` or more after the first, it returns the last error, unlogged, for
  the caller to report.
- `retry_transient(what, backoff, deadline, transient, attempt)` retries
  only failures that `transient` accepts, and starts no attempt whose
  pause before it would end at or past `deadline` (a
  `tokio::time::Instant`, which several calls can share). Each attempt
  gets an `Attempt`: its number (0 first) and the time left until the
  deadline, to cap a request's timeout to. The deadline only stops new
  attempts: the total time can exceed it by the last attempt's length,
  unless the attempt caps itself to `Attempt.left`. Logging as `retry`'s,
  and a success after failures at INFO ("succeeded after retrying", with
  the number of failures). Only for what is safe to repeat, such as an
  idempotent request or a read. Errors implement `std::error::Error`, for
  the log's chain of sources.
- `retry_transient_from(what, backoff, deadline, transient, attempt)` is
  the same with `deadline` a function, called once at the first failure
  that `transient` accepts: a budget that several calls share can start
  then, or give the deadline another call started. A deadline that has
  passed by then gives that failure after one attempt. The first
  attempt's `left` is `Duration::MAX`.
- `Retrying` is for a loop that never gives up: `failed(&e)` logs at INFO
  while the failures have gone on for less than its `quiet` time, at ERROR
  after, and returns the pause; `succeeded()` starts over.
- `Backoff::DEFAULT` is 1 s doubling up to 30 s; `Backoff::SHORT` 250 ms
  doubling up to 2 s, with `REQUEST_BUDGET` (5 s) as the deadline for a
  server's retries within one request: short, so that a request does not
  hang; a client may retry for longer.
- `Backoff::first_pause()` is the first pause with jitter, for trying
  again after something that worked has stopped (a lost connection);
  `Backoff::pause(failures)` the pause after that many failures in a row,
  for a loop that counts them itself. `Backoff::pause_by(failures, unit)`
  is the same with the jitter by `unit` (0 for half the pause, 1 for all
  of it), for tests; `jitter()` gives a random one.

Which failures are temporary: `transient_io(&io::Error)` by the error's
kind (refused, reset, aborted, broken pipe, timed out, unexpected end, not
connected, host or network unreachable, address not available), and,
each behind a feature (all on by default, for this crate's own tests; a
workspace turns the default off and names the ones it needs):

- `http`: `http::transient(&reqwest::Error)` (connecting failed, a
  timeout, a request that failed on the way, a body that broke off, or a
  status from `error_for_status` that is) and
  `http::transient_status(StatusCode)` (502, 503, 504). Retry only
  idempotent requests. Connecting also fails on a name that does not
  resolve or an untrusted TLS certificate; retrying those only spends the
  budget. 429 and 408 are not temporary: a server's Retry-After may be
  longer than a request's budget and is not read here.
- `postgres`: `postgres::transient(&tokio_postgres::Error)` (a SQLSTATE
  that `postgres::transient_code` accepts; without one, a closed
  connection, a `transient_io` error, or a standby that does not allow
  writes yet) and `postgres::transient_code(&str)`: 08000, 08001, 08003,
  08004, 08006, 53200, 53300, 57P01, 57P02, 57P03, 58000, 58030, 40001,
  40P01, 55P03, 25006 and 25P03. Not a statement timeout or cancel
  (57014), a protocol violation (08P01), a full disk (53100) or a
  configured limit (53400), nor a host name that does not resolve: give
  a database a stable name (such as a Kubernetes Service), not one that
  goes away while its pod restarts.
- `deadpool`: `deadpool::pool_transient(&PoolError<E>, backend)`: a
  timeout, or a backend error that `backend` accepts (such as
  `postgres::transient` for deadpool-postgres); not a closed pool. A
  pool waits for a free connection without limit unless told: cap the
  wait with the attempt's time left (`pool.timeout_get(&Timeouts { wait:
  Some(attempt.left), ..Timeouts::default() })`).

Failures are logged with their whole chain of sources, leaving out a
source whose message the text already contains
(`error connecting to server: Connection refused (os error 111)`);
`chain(&dyn Error)` gives that text, for a caller's own log.
