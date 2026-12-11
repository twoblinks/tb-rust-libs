//! Which errors of a deadpool pool are temporary, for
//! [`retry_transient`](crate::retry_transient): no connection became free
//! in time, or the backend failed to make one for a reason that is
//! temporary (such as `postgres::transient`, feature `postgres`, for
//! deadpool-postgres).
//!
//! A pool waits for a free connection without limit unless told, so it
//! never answers `Timeout(Wait)`: cap the wait with the attempt's time
//! left, `pool.timeout_get(&Timeouts { wait: Some(attempt.left),
//! ..Timeouts::default() })`.

use ::deadpool::managed::PoolError;

/// Whether `error` is temporary: a timeout (waiting for a slot, creating
/// or recycling a connection), or a backend error that `backend` accepts.
/// Not a closed pool, a pool without a runtime or a failed `post_create`
/// hook.
#[must_use]
pub fn pool_transient<E>(error: &PoolError<E>, backend: impl Fn(&E) -> bool) -> bool {
    match error {
        PoolError::Timeout(_) => true,
        PoolError::Backend(e) => backend(e),
        PoolError::Closed | PoolError::NoRuntimeSpecified | PoolError::PostCreateHook(_) => false,
    }
}

#[cfg(test)]
mod tests {
    use ::deadpool::managed::{HookError, TimeoutType};

    use super::*;

    #[test]
    fn errors() {
        // A backend error: temporary when true.
        let temporary = |e: &bool| *e;
        for timeout in [TimeoutType::Wait, TimeoutType::Create, TimeoutType::Recycle] {
            assert!(pool_transient(&PoolError::Timeout(timeout), temporary));
        }
        assert!(pool_transient(&PoolError::Backend(true), temporary));
        assert!(!pool_transient(&PoolError::Backend(false), temporary));
        for e in [
            PoolError::Closed,
            PoolError::NoRuntimeSpecified,
            PoolError::PostCreateHook(HookError::Backend(true)),
            PoolError::PostCreateHook(HookError::message("no")),
        ] {
            assert!(!pool_transient(&e, temporary), "{e:?}");
        }
    }
}
