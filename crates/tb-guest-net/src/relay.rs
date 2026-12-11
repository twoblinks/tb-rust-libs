//! What the Wisp relay ([`crate::wisp`]) and the qemu guest's stack
//! ([`crate::qemu`]) share: the [`Relay`] with its [`Policy`] and
//! [`Limits`], the [`Owner`] of a WebSocket, name lookups and connections,
//! the queue to the client and the WebSocket's last log line.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use axum::body::Bytes;
use axum::extract::ws::{Message, WebSocket};
use futures::SinkExt as _;
use tokio::net::TcpStream;
use tokio::sync::{OwnedSemaphorePermit, Semaphore, mpsc};

use crate::policy::Policy;

/// How long a connection may take to open, and a name to resolve.
pub(crate) const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
/// A ping this often keeps proxies from closing an idle WebSocket.
pub(crate) const PING_EVERY: Duration = Duration::from_secs(30);
/// How long a message to the client may wait for the socket.
const SEND_TIMEOUT: Duration = Duration::from_secs(30);

/// Messages queued for the client per WebSocket connection: up to
/// 1 MiB of `DATA`. With [`MAX_SERVER_STREAMS`]' 256 MiB toward the hosts,
/// [`MAX_SOCKETS`] queues of these (64 MiB) and a read buffer of
/// [`MAX_PAYLOAD`](crate::wisp::MAX_PAYLOAD) per stream (16 MiB), at
/// most about 340 MiB. A qemu guest's WebSocket queues as many messages
/// of one frame each (at most about 1 MiB), and its stack's frames for
/// the page, at most about 4 MiB at once ([`crate::qemu`]): qemu connections instead of Wisp
/// streams cost less. A stream to a [`crate::Local`] name holds that
/// name's pipe and buffers instead of a host's connection.
pub(crate) const OUT_QUEUE: usize = 16;

/// WebSocket connections at once per server.
pub const MAX_SOCKETS: usize = 64;
/// WebSocket connections at once per owner.
pub const MAX_SOCKETS_PER_OWNER: usize = 4;
/// Streams at once per server, Wisp's and the qemu guests' TCP
/// connections: a Wisp stream holds at most
/// [`BUFFER`](crate::wisp::BUFFER) packets of
/// [`MAX_PAYLOAD`](crate::wisp::MAX_PAYLOAD) (1 MiB) queued for its host,
/// a qemu connection about 270 KiB ([`crate::qemu`]).
pub const MAX_SERVER_STREAMS: usize = 256;
/// Streams at once per owner: half the server's, so that one owner
/// cannot take them all.
pub const MAX_STREAMS_PER_OWNER: usize = 128;
/// Streams open at once on one WebSocket: Wisp's streams, or the qemu
/// guest's TCP connections.
pub const MAX_STREAMS: usize = 64;
/// Name lookups at once per server.
pub const MAX_LOOKUPS: usize = 16;
/// The qemu guests' name lookups at once per owner, of all their
/// WebSocket connections: half the server's.
pub const MAX_LOOKUPS_PER_OWNER: usize = 8;

/// Why a stream closed (Wisp's close reasons). The qemu guest's stack
/// uses them too, for why a connection did not open.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reason {
    /// The connection ended normally.
    Voluntary,
    /// A read or write failed.
    Network,
    /// The `CONNECT` was malformed, named a taken stream or a UDP stream.
    Invalid,
    /// The name did not resolve.
    Unreachable,
    /// The connection did not open in time.
    Timeout,
    /// The host refused the connection.
    Refused,
    /// [`Policy`] does not allow the host's address or port.
    Blocked,
    /// Too many streams, or more packets than the credit.
    Throttled,
}

impl Reason {
    /// The reason's byte.
    #[must_use]
    pub fn code(self) -> u8 {
        match self {
            Reason::Voluntary => 0x02,
            Reason::Network => 0x03,
            Reason::Invalid => 0x41,
            Reason::Unreachable => 0x42,
            Reason::Timeout => 0x43,
            Reason::Refused => 0x44,
            Reason::Blocked => 0x48,
            Reason::Throttled => 0x49,
        }
    }
}

/// Who a WebSocket is for: the log's name (its field `sub`) and the key of
/// the per-owner limits, and until when it may run.
#[derive(Clone, Debug)]
pub struct Owner {
    /// Such as the `sub` of the login the WebSocket belongs to.
    pub label: String,
    /// The end, Unix seconds by the [`Relay`]'s clock: the relay closes
    /// the WebSocket then (such as when the login's session ends; the page
    /// connects again with the next session). `None`: never.
    pub expires: Option<u64>,
}

impl Owner {
    /// A sleep until [`Owner::expires`] by `now`, or one that does not end.
    pub(crate) fn expiry(&self, now: u64) -> tokio::time::Sleep {
        let remaining = self.expires.map_or(Duration::MAX, |expires| {
            Duration::from_secs(expires.saturating_sub(now))
        });
        // tokio waits "forever" for an instant past its range.
        tokio::time::sleep(remaining)
    }
}

/// The limits of a [`Relay`]: of all its WebSocket connections, per
/// [`Owner`] (by label) and per WebSocket. The per-stream limits are the
/// crate's constants ([`crate::wisp`], [`crate::qemu`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Limits {
    /// WebSocket connections at once.
    pub sockets: usize,
    /// WebSocket connections at once per owner.
    pub sockets_per_owner: usize,
    /// Streams at once (Wisp's and the qemu guests' TCP connections).
    pub streams: usize,
    /// Streams at once per owner, of all their WebSocket connections.
    pub streams_per_owner: usize,
    /// Streams at once per WebSocket.
    pub streams_per_socket: usize,
    /// Name lookups at once: each holds a thread of the blocking pool.
    pub lookups: usize,
    /// The qemu guests' name lookups at once per owner.
    pub lookups_per_owner: usize,
}

impl Default for Limits {
    /// The crate's: [`MAX_SOCKETS`], [`MAX_SOCKETS_PER_OWNER`],
    /// [`MAX_SERVER_STREAMS`], [`MAX_STREAMS_PER_OWNER`], [`MAX_STREAMS`],
    /// [`MAX_LOOKUPS`] and [`MAX_LOOKUPS_PER_OWNER`].
    fn default() -> Self {
        Limits {
            sockets: MAX_SOCKETS,
            sockets_per_owner: MAX_SOCKETS_PER_OWNER,
            streams: MAX_SERVER_STREAMS,
            streams_per_owner: MAX_STREAMS_PER_OWNER,
            streams_per_socket: MAX_STREAMS,
            lookups: MAX_LOOKUPS,
            lookups_per_owner: MAX_LOOKUPS_PER_OWNER,
        }
    }
}

/// The clock of [`Owner::expires`]: Unix seconds.
pub type Clock = fn() -> u64;

/// The relay: its [`Policy`], its clock, and the [`Limits`] all its
/// WebSocket connections share.
#[derive(Debug)]
pub struct Relay<P: Policy> {
    pub policy: P,
    pub(crate) limits: Limits,
    pub(crate) now: Clock,
    /// WebSocket connections at once on this server.
    sockets: Arc<Semaphore>,
    /// Streams at once on this server, of all WebSocket connections (the
    /// qemu guests' TCP connections among them).
    streams: Arc<Semaphore>,
    /// Name lookups at once: each holds a thread of the blocking pool.
    lookups: Arc<Semaphore>,
    /// WebSocket connections per owner.
    sockets_per_owner: Arc<PerOwner>,
    /// Streams per owner, of all their WebSocket connections.
    streams_per_owner: Arc<PerOwner>,
    /// The qemu guests' name lookups per owner.
    lookups_per_owner: Arc<PerOwner>,
}

/// How many of something each owner (by label) has, each at most `max`.
#[derive(Debug)]
struct PerOwner {
    max: usize,
    counts: Mutex<HashMap<String, usize>>,
}

impl PerOwner {
    fn new(max: usize) -> Arc<PerOwner> {
        Arc::new(PerOwner {
            max,
            counts: Mutex::new(HashMap::new()),
        })
    }

    /// One more for `label`, or `None` when they have `max`.
    fn take(self: &Arc<Self>, label: &str) -> Option<Place> {
        let mut counts = self
            .counts
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let count = counts.entry(label.to_owned()).or_insert(0);
        if *count >= self.max {
            return None;
        }
        *count += 1;
        Some(Place {
            of: Arc::clone(self),
            label: label.to_owned(),
        })
    }

    #[cfg(test)]
    fn of(&self, label: &str) -> usize {
        self.counts
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(label)
            .copied()
            .unwrap_or(0)
    }

    #[cfg(test)]
    fn is_empty(&self) -> bool {
        self.counts
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .values()
            .all(|n| *n == 0)
    }
}

/// One of an owner's places in a [`PerOwner`], given back on drop.
#[derive(Debug)]
pub(crate) struct Place {
    of: Arc<PerOwner>,
    label: String,
}

impl Drop for Place {
    fn drop(&mut self) {
        let mut counts = self
            .of
            .counts
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(count) = counts.get_mut(&self.label) {
            *count -= 1;
            if *count == 0 {
                counts.remove(&self.label);
            }
        }
    }
}

/// A WebSocket's place in [`Relay`]'s limits, given back on drop.
#[derive(Debug)]
pub struct Admission {
    _owner: Place,
    _socket: OwnedSemaphorePermit,
}

/// A stream's place in [`Relay`]'s limits (the server's and the
/// owner's), given back on drop.
#[derive(Debug)]
pub(crate) struct StreamPermit {
    _owner: Place,
    _server: OwnedSemaphorePermit,
}

impl<P: Policy> Relay<P> {
    /// A relay that connects where `policy` allows, within `limits`, and
    /// reads [`Owner::expires`] against `now`.
    #[must_use]
    pub fn new(policy: P, limits: Limits, now: Clock) -> Relay<P> {
        Relay {
            policy,
            limits,
            now,
            sockets: Arc::new(Semaphore::new(limits.sockets)),
            streams: Arc::new(Semaphore::new(limits.streams)),
            lookups: Arc::new(Semaphore::new(limits.lookups)),
            sockets_per_owner: PerOwner::new(limits.sockets_per_owner),
            streams_per_owner: PerOwner::new(limits.streams_per_owner),
            lookups_per_owner: PerOwner::new(limits.lookups_per_owner),
        }
    }

    /// A place for one more WebSocket of `label`, or `None` when the
    /// server or the owner has as many as allowed.
    #[must_use]
    pub fn admit(self: &Arc<Self>, label: &str) -> Option<Admission> {
        let owner = self.sockets_per_owner.take(label)?;
        let socket = Arc::clone(&self.sockets).try_acquire_owned().ok()?;
        Some(Admission {
            _owner: owner,
            _socket: socket,
        })
    }

    /// A place for one more stream of `label` (a Wisp stream or a qemu
    /// guest's TCP connection), or `None` when the server or the owner
    /// has as many as allowed.
    pub(crate) fn stream(&self, label: &str) -> Option<StreamPermit> {
        let owner = self.streams_per_owner.take(label)?;
        let server = Arc::clone(&self.streams).try_acquire_owned().ok()?;
        Some(StreamPermit {
            _owner: owner,
            _server: server,
        })
    }

    /// How many streams `label` holds.
    #[cfg(test)]
    pub(crate) fn streams_of(&self, label: &str) -> usize {
        self.streams_per_owner.of(label)
    }

    /// A place for one more of a qemu guest's name lookups for `label`, or
    /// `None` when the owner has as many as allowed.
    pub(crate) fn lookup(&self, label: &str) -> Option<Place> {
        self.lookups_per_owner.take(label)
    }

    /// The addresses of `host`, looked up as an absolute name (no search
    /// domains, so no names that only a search domain completes) within [`CONNECT_TIMEOUT`], at most
    /// [`Limits::lookups`] at once. Not checked against [`Policy`].
    pub(crate) async fn resolve(&self, host: &str, port: u16) -> Result<Vec<SocketAddr>, Reason> {
        let name = absolute(host);
        let lookups = Arc::clone(&self.lookups);
        // The permit goes with the thread, which getaddrinfo holds until it
        // gives up, also after the timeout here.
        tokio::time::timeout(CONNECT_TIMEOUT, async move {
            let permit = lookups.acquire_owned().await;
            tokio::task::spawn_blocking(move || {
                let _permit = permit;
                std::net::ToSocketAddrs::to_socket_addrs(&(name.as_str(), port))
                    .map(Iterator::collect::<Vec<_>>)
            })
            .await
        })
        .await
        .map_err(|_| Reason::Timeout)?
        .map_err(|_| Reason::Network)?
        .map_err(|_| Reason::Unreachable)
    }
}

/// `host` as an absolute name, which getaddrinfo looks up without the
/// search domains.
fn absolute(host: &str) -> String {
    format!("{}.", host.trim_end_matches('.'))
}

/// A TCP connection to `address` (checked against [`Policy`] already),
/// within [`CONNECT_TIMEOUT`].
pub(crate) async fn connect(address: SocketAddr) -> Result<TcpStream, Reason> {
    match tokio::time::timeout(CONNECT_TIMEOUT, TcpStream::connect(address)).await {
        Err(_) => Err(Reason::Timeout),
        Ok(Err(e)) if e.kind() == std::io::ErrorKind::ConnectionRefused => Err(Reason::Refused),
        Ok(Err(_)) => Err(Reason::Unreachable),
        Ok(Ok(connection)) => {
            let _ = connection.set_nodelay(true);
            Ok(connection)
        }
    }
}

/// What a WebSocket's streams (or the qemu guest's connections) did, for
/// the WebSocket's last log line, `disconnected`: how many connected and
/// how many were refused (by the policy, the host or a limit), and the
/// bytes each way. Each stream has its own lines too.
#[derive(Debug, Default)]
pub(crate) struct Tally {
    connected: AtomicU64,
    refused: AtomicU64,
    sent: AtomicU64,
    received: AtomicU64,
}

impl Tally {
    pub(crate) fn connected(&self) {
        self.connected.fetch_add(1, Ordering::Relaxed);
    }

    pub(crate) fn refused(&self) {
        self.refused.fetch_add(1, Ordering::Relaxed);
    }

    /// Bytes a stream passed on, as it passes them.
    pub(crate) fn bytes(&self, sent: u64, received: u64) {
        self.sent.fetch_add(sent, Ordering::Relaxed);
        self.received.fetch_add(received, Ordering::Relaxed);
    }

    /// The WebSocket's last line, `disconnected` (the qemu guest's
    /// relay's with `qemu`): its owner, how long it was open and the
    /// tally.
    pub(crate) fn log(&self, sub: &str, since: Instant, qemu: bool) {
        let secs = since.elapsed().as_secs();
        let connected = self.connected.load(Ordering::Relaxed);
        let refused = self.refused.load(Ordering::Relaxed);
        let sent = self.sent.load(Ordering::Relaxed);
        let received = self.received.load(Ordering::Relaxed);
        if qemu {
            tracing::info!(
                sub,
                secs,
                connected,
                refused,
                sent,
                received,
                "network (qemu): disconnected"
            );
        } else {
            tracing::info!(
                sub,
                secs,
                connected,
                refused,
                sent,
                received,
                "network: disconnected"
            );
        }
    }
}

/// Sends `outgoing` on `sink`, and a ping every [`PING_EVERY`], until the
/// queue ends, a `Close` is sent, or a message waits [`SEND_TIMEOUT`] for
/// the socket.
pub(crate) fn spawn_writer(
    mut sink: futures::stream::SplitSink<WebSocket, Message>,
    mut outgoing: mpsc::Receiver<Message>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut ping = tokio::time::interval(PING_EVERY);
        ping.tick().await;
        loop {
            let message = tokio::select! {
                m = outgoing.recv() => match m {
                    Some(m) => m,
                    None => break,
                },
                _ = ping.tick() => Message::Ping(Bytes::new()),
            };
            let last = matches!(message, Message::Close(_));
            match tokio::time::timeout(SEND_TIMEOUT, sink.send(message)).await {
                Ok(Ok(())) if !last => {}
                _ => break,
            }
        }
    })
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::policy::PublicPolicy;

    /// A clock that says the owners of the tests never expire.
    pub(crate) fn zero() -> u64 {
        0
    }

    /// A relay with `policy` and the default limits.
    pub(crate) fn relay<P: Policy>(policy: P) -> Relay<P> {
        Relay::new(policy, Limits::default(), zero)
    }

    #[test]
    fn admission() {
        let relay = Arc::new(relay(PublicPolicy::default()));
        let mine: Vec<_> = (0..MAX_SOCKETS_PER_OWNER)
            .map(|_| relay.admit("a").unwrap())
            .collect();
        assert!(relay.admit("a").is_none());
        assert!(relay.admit("b").is_some());
        drop(mine);
        assert!(relay.admit("a").is_some());
        assert!(relay.sockets_per_owner.is_empty());
    }

    #[test]
    fn streams_and_lookups_per_owner() {
        let relay = Arc::new(relay(PublicPolicy::default()));
        let mine: Vec<_> = (0..MAX_STREAMS_PER_OWNER)
            .map(|_| relay.stream("a").unwrap())
            .collect();
        assert!(relay.stream("a").is_none());
        let mut theirs: Vec<_> = (MAX_STREAMS_PER_OWNER..MAX_SERVER_STREAMS)
            .map(|_| relay.stream("b").unwrap())
            .collect();
        // The server's limit, for anyone.
        assert!(relay.stream("c").is_none());
        theirs.pop();
        assert!(relay.stream("c").is_some());
        drop(mine);
        assert!(relay.stream("a").is_some());

        let lookups: Vec<_> = (0..MAX_LOOKUPS_PER_OWNER)
            .map(|_| relay.lookup("a").unwrap())
            .collect();
        assert!(relay.lookup("a").is_none());
        assert!(relay.lookup("b").is_some());
        drop(lookups);
        assert!(relay.lookups_per_owner.is_empty());
    }

    /// Other limits than the default.
    #[test]
    fn limits() {
        let limits = Limits {
            sockets: 2,
            sockets_per_owner: 1,
            ..Limits::default()
        };
        let relay = Arc::new(Relay::new(PublicPolicy::default(), limits, zero));
        let a = relay.admit("a").unwrap();
        assert!(relay.admit("a").is_none());
        let _b = relay.admit("b").unwrap();
        assert!(relay.admit("c").is_none());
        drop(a);
        assert!(relay.admit("c").is_some());
    }

    #[test]
    fn absolute_names() {
        assert_eq!(absolute("example.com"), "example.com.");
        assert_eq!(absolute("example.com."), "example.com.");
        assert_eq!(absolute("cache.service"), "cache.service.");
    }

    /// The sleep until an owner's end, by the relay's clock; none for an
    /// owner without one.
    #[tokio::test(start_paused = true)]
    async fn expiry() {
        let at = |expires| Owner {
            label: "someone".into(),
            expires,
        };
        let start = tokio::time::Instant::now();
        let soon = at(Some(110)).expiry(100);
        let past = at(Some(50)).expiry(100);
        let never = at(None).expiry(100);
        assert_eq!(soon.deadline() - start, Duration::from_secs(10));
        assert_eq!(past.deadline(), start);
        assert!(never.deadline() - start > Duration::from_hours(365 * 24));
    }
}
