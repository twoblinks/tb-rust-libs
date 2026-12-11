//! Which tokio-postgres errors are temporary, for
//! [`retry_transient`](crate::retry_transient): the database cannot be
//! reached, is starting or shutting down, is short of resources, or a
//! transaction lost a conflict that a retry may win.
//!
//! Retry only what is safe to repeat: a read, or a transaction that
//! failed as a whole.

use std::error::Error;
use std::io;

/// Whether `error` is temporary: a SQLSTATE that [`transient_code`]
/// accepts or, without one, a closed connection or an I/O error of a
/// temporary kind (the server could not be reached, or the connection
/// broke), or a standby that does not allow writes yet (with
/// `target_session_attrs=read-write`, during a failover). Not an error
/// encoding a query (such as an embedded NUL), parsing a response or a
/// TLS certificate's, nor a host name that does not resolve: connect to a
/// stable name (such as a Kubernetes Service), not one that goes away
/// while its pod restarts.
#[must_use]
pub fn transient(error: &tokio_postgres::Error) -> bool {
    match error.code() {
        Some(code) => transient_code(code.code()),
        None => {
            error.is_closed()
                || error
                    .source()
                    .and_then(<dyn Error>::downcast_ref::<io::Error>)
                    .is_some_and(transient_io)
        }
    }
}

/// Whether an I/O error that tokio-postgres reports is temporary: by its
/// kind ([`transient_io`](crate::transient_io)), or the standby's refusal
/// (see [`transient`]).
fn transient_io(error: &io::Error) -> bool {
    crate::transient_io(error)
        // By its message: tokio-postgres (0.7, connect.rs) gives the
        // standby's refusal no kind or type of its own, and other
        // PermissionDenied errors (a Unix socket's) are not temporary.
        || (error.kind() == io::ErrorKind::PermissionDenied
            && error.to_string() == "database does not allow writes")
}

/// Whether the SQLSTATE `code` is temporary:
///
/// - the connection failed or broke: 08000, 08001, 08003, 08004, 08006;
/// - the server is short of memory or connections: 53200, 53300;
/// - it is shutting down, crashed or is starting: 57P01, 57P02, 57P03;
/// - a system or I/O error: 58000, 58030;
/// - a transaction lost a conflict that a retry may win: a serialization
///   failure (40001), a deadlock (40P01), a lock that was not available
///   (55P03);
/// - a read-only transaction (25006, a standby before its promotion);
/// - an idle transaction's timeout (25P03; the session ended).
///
/// Not a protocol violation (08P01), a full disk (53100), a configured
/// limit (53400), a statement timeout or a requested cancel (57014: a
/// retry adds load), a dropped database (57P04) or a file error (58P01,
/// 58P02).
#[must_use]
pub fn transient_code(code: &str) -> bool {
    [
        "08000", "08001", "08003", "08004", "08006", "53200", "53300", "57P01", "57P02", "57P03",
        "58000", "58030", "40001", "40P01", "55P03", "25006", "25P03",
    ]
    .contains(&code)
}

#[cfg(test)]
mod tests {
    use std::io::{Read as _, Write as _};

    use tokio_postgres::error::SqlState;

    use super::*;

    #[test]
    fn codes() {
        for code in [
            SqlState::CONNECTION_EXCEPTION,
            SqlState::SQLCLIENT_UNABLE_TO_ESTABLISH_SQLCONNECTION,
            SqlState::CONNECTION_DOES_NOT_EXIST,
            SqlState::SQLSERVER_REJECTED_ESTABLISHMENT_OF_SQLCONNECTION,
            SqlState::CONNECTION_FAILURE,
            SqlState::OUT_OF_MEMORY,
            SqlState::TOO_MANY_CONNECTIONS,
            SqlState::ADMIN_SHUTDOWN,
            SqlState::CRASH_SHUTDOWN,
            SqlState::CANNOT_CONNECT_NOW,
            SqlState::SYSTEM_ERROR,
            SqlState::IO_ERROR,
            SqlState::T_R_SERIALIZATION_FAILURE,
            SqlState::T_R_DEADLOCK_DETECTED,
            SqlState::LOCK_NOT_AVAILABLE,
            SqlState::READ_ONLY_SQL_TRANSACTION,
            SqlState::IDLE_IN_TRANSACTION_SESSION_TIMEOUT,
        ] {
            assert!(transient_code(code.code()), "{}", code.code());
        }
        for code in [
            SqlState::PROTOCOL_VIOLATION,
            SqlState::DISK_FULL,
            SqlState::CONFIGURATION_LIMIT_EXCEEDED,
            SqlState::QUERY_CANCELED,
            SqlState::DATABASE_DROPPED,
            SqlState::UNDEFINED_FILE,
            SqlState::DUPLICATE_FILE,
            SqlState::UNIQUE_VIOLATION,
            SqlState::SYNTAX_ERROR,
            SqlState::UNDEFINED_TABLE,
            SqlState::INVALID_PASSWORD,
            SqlState::T_R_INTEGRITY_CONSTRAINT_VIOLATION,
        ] {
            assert!(!transient_code(code.code()), "{}", code.code());
        }
        assert!(!transient_code("08"), "a class alone");
        assert!(!transient_code(""));
    }

    #[test]
    fn io_errors() {
        use io::ErrorKind;
        assert!(transient_io(&ErrorKind::ConnectionReset.into()));
        assert!(!transient_io(&ErrorKind::InvalidInput.into()));
        assert!(!transient_io(&ErrorKind::PermissionDenied.into()));
        // As tokio-postgres' connect.rs makes them.
        let standby = io::Error::new(
            ErrorKind::PermissionDenied,
            "database does not allow writes",
        );
        assert!(transient_io(&standby));
        let primary = io::Error::new(ErrorKind::PermissionDenied, "database is not read only");
        assert!(!transient_io(&primary));
    }

    #[tokio::test]
    async fn refused_connection_is_transient() {
        let (_reserved, port) = crate::refused::port();
        let config = format!("host=127.0.0.1 port={port} user=x");
        let Err(e) = tokio_postgres::connect(&config, tokio_postgres::NoTls).await else {
            panic!("connected to a closed port");
        };
        assert!(e.code().is_none(), "{e}");
        assert!(crate::refused::is_refused(&e), "{e:?}");
        assert!(transient(&e), "{e}");
    }

    /// A server that accepts one connection without a password, answers
    /// nothing else and keeps it open until the client closes it.
    fn accept_once() -> u16 {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            // The startup message: its length (itself included), the rest.
            let mut length = [0; 4];
            stream.read_exact(&mut length).unwrap();
            let length = usize::try_from(u32::from_be_bytes(length)).unwrap();
            let mut rest = vec![0; length - 4];
            stream.read_exact(&mut rest).unwrap();
            // AuthenticationOk, then ReadyForQuery (idle).
            stream
                .write_all(b"R\0\0\0\x08\0\0\0\0Z\0\0\0\x05I")
                .unwrap();
            let _ = io::copy(&mut stream, &mut io::sink());
        });
        port
    }

    #[tokio::test]
    async fn encode_error_is_not_transient() {
        let config = format!(
            "host=127.0.0.1 port={} user=x sslmode=disable",
            accept_once()
        );
        let (client, connection) = tokio_postgres::connect(&config, tokio_postgres::NoTls)
            .await
            .unwrap();
        let connection = tokio::spawn(connection);
        let Err(e) = client.simple_query("SELECT 1\0").await else {
            panic!("sent a query with a NUL");
        };
        assert!(e.code().is_none(), "{e}");
        assert!(!transient(&e), "{e:?}");
        drop(client);
        connection.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn bad_config_is_not_transient() {
        let Err(e) = "host=127.0.0.1 port=none".parse::<tokio_postgres::Config>() else {
            panic!("parsed a port that is no number");
        };
        assert!(!transient(&e), "{e}");
    }
}
