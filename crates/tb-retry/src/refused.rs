//! A port that refuses connections, for the tests of `http` and `postgres`.

use std::error::Error;
use std::io;

/// A port on 127.0.0.1 that refuses connections, and on Linux the socket
/// that keeps it from other tests while it lives.
///
/// On Linux it stays bound, so that no other test is given it while
/// the socket lives, but not listening: Linux answers a connection to it
/// with a reset. Other systems (macOS) may drop the connection attempt
/// instead, so there the port is freed again, and another test can take it
/// in between.
pub(crate) fn port() -> (Option<tokio::net::TcpSocket>, u16) {
    #[cfg(target_os = "linux")]
    {
        let socket = tokio::net::TcpSocket::new_v4().unwrap();
        socket.bind(([127, 0, 0, 1], 0).into()).unwrap();
        let port = socket.local_addr().unwrap().port();
        (Some(socket), port)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        (None, port)
    }
}

/// Whether the error or one of its sources is a refused connection.
pub(crate) fn is_refused(e: &(dyn Error + 'static)) -> bool {
    let mut source = Some(e);
    while let Some(e) = source {
        if e.downcast_ref::<io::Error>()
            .is_some_and(|e| e.kind() == io::ErrorKind::ConnectionRefused)
        {
            return true;
        }
        source = e.source();
    }
    false
}
