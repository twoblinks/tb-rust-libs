//! Which reqwest errors and HTTP statuses are temporary, for
//! [`retry_transient`](crate::retry_transient): the server could not be
//! reached, did not answer in time, or a gateway or the server said it is
//! unavailable for now.
//!
//! The caller retries only idempotent requests (`GET`, `PUT`, `DELETE`,
//! or a `POST` that only reads): a request that failed on the way may
//! have reached the server and taken effect.
//!
//! Not temporary here: 429 Too Many Requests, since the server's
//! Retry-After may be longer than a request's budget
//! ([`REQUEST_BUDGET`](crate::REQUEST_BUDGET)) and is not read here, and
//! 408 Request Timeout likewise.

use reqwest::StatusCode;

/// Whether `error` is temporary: connecting failed, the request or its
/// response timed out, the request failed on the way, reading the body
/// failed (`is_body`, or `is_decode` with a temporary I/O error in its
/// chain: how `Response::bytes` and `chunk` report a connection that
/// broke off), or it carries a [`transient_status`] (from
/// `Response::error_for_status`).
///
/// Connecting also fails when the name does not resolve or the server's
/// TLS certificate is not trusted: retrying those only spends the time
/// left, since reqwest does not tell them apart.
#[must_use]
pub fn transient(error: &reqwest::Error) -> bool {
    error.is_connect()
        || error.is_timeout()
        || error.is_request()
        || error.is_body()
        || (error.is_decode() && io_cause(error).is_some_and(crate::transient_io))
        || error.status().is_some_and(transient_status)
}

/// The first I/O error in `error`'s chain of sources.
fn io_cause(error: &reqwest::Error) -> Option<&std::io::Error> {
    let mut cause = std::error::Error::source(error);
    while let Some(e) = cause {
        if let Some(io) = e.downcast_ref::<std::io::Error>() {
            return Some(io);
        }
        cause = e.source();
    }
    None
}

/// Whether a response's `status` is temporary: 502 Bad Gateway, 503
/// Service Unavailable or 504 Gateway Timeout.
#[must_use]
pub fn transient_status(status: StatusCode) -> bool {
    matches!(
        status,
        StatusCode::BAD_GATEWAY | StatusCode::SERVICE_UNAVAILABLE | StatusCode::GATEWAY_TIMEOUT
    )
}

#[cfg(test)]
mod tests {
    use std::io::{BufRead as _, BufReader, Write as _};
    use std::time::Duration;

    use super::*;

    /// A client for plain HTTP: no roots (the system's are not in Nix's
    /// sandbox), but rustls' provider all the same.
    fn client() -> reqwest::Client {
        // A second install fails, and changes nothing.
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        reqwest::Client::builder()
            .tls_certs_only([])
            .build()
            .unwrap()
    }

    #[test]
    fn statuses() {
        for status in [502, 503, 504] {
            let status = StatusCode::from_u16(status).unwrap();
            assert!(transient_status(status), "{status}");
        }
        for status in [200, 400, 401, 404, 408, 409, 429, 500, 501] {
            let status = StatusCode::from_u16(status).unwrap();
            assert!(!transient_status(status), "{status}");
        }
    }

    #[tokio::test]
    async fn refused_connection_is_transient() {
        let (_reserved, port) = crate::refused::port();
        let e = client()
            .get(format!("http://127.0.0.1:{port}/"))
            .send()
            .await
            .unwrap_err();
        assert!(e.is_connect(), "{e:?}");
        assert!(crate::refused::is_refused(&e), "{e:?}");
        assert!(transient(&e), "{e:?}");
    }

    #[tokio::test]
    async fn timeout_is_transient() {
        // Accepts and never answers.
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let e = client()
            .get(format!("http://127.0.0.1:{port}/"))
            .timeout(Duration::from_millis(100))
            .send()
            .await
            .unwrap_err();
        assert!(e.is_timeout(), "{e:?}");
        assert!(transient(&e), "{e:?}");
        drop(listener);
    }

    /// A server that answers one request with `status` and closes.
    fn answer_once(status: u16) -> u16 {
        respond_once(format!(
            "HTTP/1.1 {status} X\r\ncontent-length: 0\r\nconnection: close\r\n\r\n"
        ))
    }

    /// A server that answers one request with `response` and closes.
    fn respond_once(response: String) -> u16 {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            // The request's head, up to its empty line.
            let mut reader = BufReader::new(&stream);
            let mut line = String::new();
            while reader.read_line(&mut line).unwrap() > 0 && line != "\r\n" {
                line.clear();
            }
            stream.write_all(response.as_bytes()).unwrap();
        });
        port
    }

    #[tokio::test]
    async fn status_errors() {
        for (status, want) in [(503, true), (404, false), (500, false)] {
            let port = answer_once(status);
            let e = client()
                .get(format!("http://127.0.0.1:{port}/"))
                .send()
                .await
                .unwrap()
                .error_for_status()
                .unwrap_err();
            assert_eq!(transient(&e), want, "{status}: {e:?}");
        }
    }

    #[tokio::test]
    async fn cut_body_is_transient() {
        let port = respond_once(
            "HTTP/1.1 200 OK\r\ncontent-length: 100\r\nconnection: close\r\n\r\nshort".into(),
        );
        let e = client()
            .get(format!("http://127.0.0.1:{port}/"))
            .send()
            .await
            .unwrap()
            .bytes()
            .await
            .unwrap_err();
        assert!(e.is_decode(), "{e:?}");
        assert!(transient(&e), "{e:?}");
    }

    #[test]
    fn bad_url_is_not_transient() {
        let e = client().get("http://[::1").build().unwrap_err();
        assert!(!transient(&e), "{e:?}");
    }
}
