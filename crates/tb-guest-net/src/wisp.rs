//! The aarch64 guest's network: a
//! [Wisp](https://github.com/MercuryWorkshop/wisp-protocol) v1 relay on a
//! WebSocket ([`serve_wisp`]; such as a service's `/wisp`).
//!
//! unkernel's SDK in the page opens one WebSocket here and carries each TCP
//! connection a guest program opens as a stream on it. The relay connects
//! to the host the stream names, if [`Policy`] allows its address, and
//! passes the bytes on; a name that the WebSocket's [`Local`] serves is
//! served in this process instead. Only TCP: a UDP stream is refused (the
//! SDK opens none).
//!
//! Packets are `type` (1 byte), `stream` (u32 LE) and a payload:
//!
//! | Type | Payload |
//! |---|---|
//! | `CONNECT` 1 | stream type (1 TCP), port (u16 LE), host (UTF-8) |
//! | `DATA` 2 | the bytes |
//! | `CONTINUE` 3 | how many `DATA` packets the client may send (u32 LE) |
//! | `CLOSE` 4 | a reason ([`Reason`]) |
//!
//! A stream's first `CONTINUE` says that its connection is open: the relay
//! sends it as soon as the host accepted the connection, and a `CLOSE`
//! with the reason instead when it did not (refused, unreachable, blocked,
//! timed out). That is Wisp v2's "stream open confirmation", sent without
//! v2's handshake: Wisp v1 lets the server send a `CONTINUE` at any time,
//! and a v1 client that does not wait for it only takes the credit. The
//! page's network stack (the site's README, "Connections that fail")
//! answers the guest's SYN only then, so a guest's `connect` fails as on
//! a real network (a reset: `ECONNREFUSED`) instead of succeeding and
//! being reset on its first read.
//!
//! A name is looked up here: the relay tries the addresses [`Policy`]
//! allows (at most `MAX_ADDRESSES`), in the order the lookup gives
//! them, until one accepts, all within `OPEN_TIMEOUT`. The page
//! resolves a name to one stand-in address, so the guest cannot fall
//! through to the next address itself.
//!
//! Flow control: the relay grants [`BUFFER`] packets per stream (the
//! `CONTINUE` of stream 0 at the start), and grants [`BUFFER`] again each
//! time it has written another [`BUFFER`] to the connection. The client
//! sets its credit to each grant, and has used up the last one by then,
//! so a stream's queue never holds more than [`BUFFER`] packets; a client
//! that sends more has the stream closed (`throttled`). The confirmation
//! is a grant of [`BUFFER`] too, which a client that waited for it holds
//! already; a stream that has `DATA` queued when its connection opens
//! gets none, as a new credit would let its client go over. (Wisp's
//! credit is set, not added, so a confirmation could not be right for a
//! client whose `DATA` is still on its way then; only a client that sends
//! before the confirmation, which the page does not, can be throttled
//! that way.)
//!
//! Limits ([`crate::Limits`]): WebSocket connections per server and per
//! owner, streams per WebSocket, per owner and per server, name lookups at
//! once.

use std::collections::HashMap;
use std::future::Future;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::pin::Pin;
use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::body::Bytes;
use axum::extract::ws::{CloseFrame, Message, WebSocket};
use futures::StreamExt as _;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _, DuplexStream};
use tokio::net::TcpStream;
use tokio::sync::mpsc;
use tokio::task::AbortHandle;

use crate::policy::{Policy, permitted, port_permitted};
use crate::relay::{
    Admission, OUT_QUEUE, Owner, Reason, Relay, StreamPermit, Tally, connect, spawn_writer,
};

/// `DATA` packets a stream may have queued: the client's credit.
pub const BUFFER: u32 = 16;
/// [`BUFFER`] as a channel's capacity.
const BUFFER_LEN: usize = 16;
/// The largest payload of a `DATA` packet either way (the SDK's
/// `MAX_PACKET`).
pub const MAX_PAYLOAD: usize = 64 * 1024;
/// The largest WebSocket message the relay reads: a `DATA` packet.
pub const MAX_MESSAGE: usize = MAX_PAYLOAD + 5;
/// How long a stream's connection may take to open in all: its name's
/// lookup and each address tried. The page waits 30 s for the answer.
pub(crate) const OPEN_TIMEOUT: Duration = Duration::from_secs(20);
/// A name's addresses tried at most for one stream.
const MAX_ADDRESSES: usize = 8;

/// A name the relay serves itself instead of connecting (such as a proxy
/// for the guest at `proxy.internal:8080`): a stream of bytes each way. One
/// per WebSocket ([`serve_wisp`]), so that it can keep what belongs to that
/// WebSocket (such as the login's access token).
pub trait Local: Send + Sync + 'static {
    /// The stream for `host` (lower case, without a trailing dot) and
    /// `port`. `None`: not one of its names, connect as usual.
    /// `Some(Err)`: the name, but refused with that reason (another port,
    /// not configured, too many streams).
    fn open(&self, host: &str, port: u16, owner: &Owner) -> Option<Result<LocalStream, Reason>>;
}

/// A [`Local`] stream: the relay's end of an in-memory pipe, and what
/// serves the other end.
pub struct LocalStream {
    /// The relay's end, relayed as a host's connection is.
    pub pipe: DuplexStream,
    /// Serves the other end. The relay runs it alongside the relaying
    /// once the stream is confirmed, and drops it with the stream. When it
    /// ends first, the relay still passes on what it wrote, then sees the
    /// end.
    pub serve: Pin<Box<dyn Future<Output = ()> + Send>>,
    /// Held until the relay has finished with the stream, its draining
    /// included, then dropped (such as the stream's place in a limit of the
    /// local server's per WebSocket).
    pub guard: Option<Box<dyn Send>>,
}

impl std::fmt::Debug for LocalStream {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LocalStream").finish_non_exhaustive()
    }
}

const CONNECT: u8 = 1;
const DATA: u8 = 2;
const CONTINUE: u8 = 3;
const CLOSE: u8 = 4;
const TCP: u8 = 1;

/// A packet's bytes.
fn packet(kind: u8, stream: u32, payload: &[u8]) -> Message {
    let mut bytes = Vec::with_capacity(5 + payload.len());
    bytes.push(kind);
    bytes.extend_from_slice(&stream.to_le_bytes());
    bytes.extend_from_slice(payload);
    Message::Binary(Bytes::from(bytes))
}

fn close_packet(stream: u32, reason: Reason) -> Message {
    packet(CLOSE, stream, &[reason.code()])
}

fn continue_packet(stream: u32, credit: u32) -> Message {
    packet(CONTINUE, stream, &credit.to_le_bytes())
}

/// A `CONNECT`'s payload: the port and host of a TCP stream.
fn parse_connect(payload: &[u8]) -> Option<(u16, String)> {
    let (&kind, rest) = payload.split_first()?;
    if kind != TCP || rest.len() < 3 {
        return None;
    }
    let port = u16::from_le_bytes([rest[0], rest[1]]);
    let host = std::str::from_utf8(&rest[2..]).ok()?;
    let valid = !host.is_empty()
        && host.len() <= 253
        && host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'));
    valid.then(|| (port, host.to_ascii_lowercase()))
}

/// A stream the relay is relaying.
struct Open {
    /// To the connection's writer; holds up to [`BUFFER`] packets.
    to_host: mpsc::Sender<Bytes>,
    task: AbortHandle,
}

/// One WebSocket's streams.
struct Streams {
    open: HashMap<u32, Open>,
    /// What the streams did, for the WebSocket's last line.
    tally: Arc<Tally>,
    /// The highest stream ID so far: IDs only grow, so an ID is never
    /// taken twice (the SDK counts up from 1).
    highest: u32,
    /// The names this WebSocket serves itself, if any; they go with the
    /// WebSocket.
    local: Option<Arc<dyn Local>>,
}

impl Streams {
    /// None yet, with the names `local` serves.
    fn new(local: Option<Arc<dyn Local>>) -> Streams {
        Streams {
            open: HashMap::new(),
            tally: Arc::default(),
            highest: 0,
            local,
        }
    }
}

/// Serves one WebSocket as a Wisp v1 relay until the client closes it, it
/// fails, or the owner's time ends ([`Owner::expires`]). `local`: the names
/// it serves itself, for this WebSocket. `admission` is given back at the
/// end.
pub async fn serve_wisp<P: Policy>(
    socket: WebSocket,
    relay: Arc<Relay<P>>,
    owner: Owner,
    local: Option<Arc<dyn Local>>,
    admission: Admission,
) {
    let (sink, mut incoming) = socket.split();
    // Everything for the client goes through one queue: the streams'
    // readers wait on it, so a slow client slows the hosts down. A client
    // that reads nothing for SEND_TIMEOUT loses the WebSocket.
    let (out, outgoing) = mpsc::channel::<Message>(OUT_QUEUE);
    let (ended_tx, mut ended) = mpsc::unbounded_channel::<u32>();
    let mut writer = spawn_writer(sink, outgoing);

    let expiry = owner.expiry((relay.now)());
    tokio::pin!(expiry);
    let mut streams = Streams::new(local);
    let since = Instant::now();
    let mut expired = false;
    let mut writer_done = false;
    tracing::info!(sub = owner.label, "network: connected");
    if out.try_send(continue_packet(0, BUFFER)).is_ok() {
        loop {
            tokio::select! {
                () = &mut expiry => {
                    expired = true;
                    break;
                }
                // The client read nothing for SEND_TIMEOUT, or is gone.
                _ = &mut writer => {
                    writer_done = true;
                    break;
                }
                Some(id) = ended.recv() => {
                    streams.open.remove(&id);
                }
                message = incoming.next() => {
                    let Some(Ok(message)) = message else { break };
                    match message {
                        Message::Binary(bytes) => {
                            // Waits only for room in the queue to the
                            // client, and never past the session's end.
                            tokio::select! {
                                go_on = on_packet(&bytes, &mut streams, &relay, &owner, &out, &ended_tx) => {
                                    if !go_on {
                                        break;
                                    }
                                }
                                () = &mut expiry => {
                                    expired = true;
                                    break;
                                }
                                _ = &mut writer => {
                                    writer_done = true;
                                    break;
                                }
                            }
                        }
                        Message::Ping(_) | Message::Pong(_) => {}
                        Message::Close(_) | Message::Text(_) => break,
                    }
                }
            }
        }
    }
    for open in streams.open.values() {
        open.task.abort();
    }
    if expired {
        tracing::info!(sub = owner.label, "network: the session ended");
        let _ = out.try_send(Message::Close(Some(CloseFrame {
            code: 1008,
            reason: "session expired".into(),
        })));
    }
    drop(out);
    if !writer_done
        && tokio::time::timeout(Duration::from_secs(5), &mut writer)
            .await
            .is_err()
    {
        writer.abort();
    }
    drop(admission);
    streams.tally.log(&owner.label, since, false);
}

/// Handles one packet from the client; `false` ends the WebSocket (the
/// client broke the protocol, or the queue to it is gone).
async fn on_packet<P: Policy>(
    bytes: &Bytes,
    streams: &mut Streams,
    relay: &Arc<Relay<P>>,
    owner: &Owner,
    out: &mpsc::Sender<Message>,
    ended: &mpsc::UnboundedSender<u32>,
) -> bool {
    if bytes.len() < 5 {
        return false;
    }
    let kind = bytes[0];
    let id = u32::from_le_bytes([bytes[1], bytes[2], bytes[3], bytes[4]]);
    match kind {
        CONNECT => {
            let tally = Arc::clone(&streams.tally);
            let refuse = |reason| {
                tally.refused();
                out.send(close_packet(id, reason))
            };
            if id <= streams.highest {
                return refuse(Reason::Invalid).await.is_ok();
            }
            streams.highest = id;
            let Some((port, host)) = parse_connect(&bytes[5..]) else {
                return refuse(Reason::Invalid).await.is_ok();
            };
            let permit = if streams.open.len() < relay.limits.streams_per_socket {
                relay.stream(&owner.label)
            } else {
                None
            };
            let Some(permit) = permit else {
                tracing::info!(sub = owner.label, host, port, "network: too many streams");
                return refuse(Reason::Throttled).await.is_ok();
            };
            let (to_host, from_client) = mpsc::channel(BUFFER_LEN);
            let task = tokio::spawn(relay_stream(
                Stream {
                    id,
                    host,
                    port,
                    owner: owner.clone(),
                    local: streams.local.clone(),
                    tally: Arc::clone(&streams.tally),
                },
                Arc::clone(relay),
                permit,
                from_client,
                out.clone(),
                ended.clone(),
            ));
            streams.open.insert(
                id,
                Open {
                    to_host,
                    task: task.abort_handle(),
                },
            );
            true
        }
        DATA => {
            if let Some(open) = streams.open.get(&id)
                && let Err(mpsc::error::TrySendError::Full(_)) =
                    open.to_host.try_send(bytes.slice(5..))
            {
                // More than its credit. (When the writer is gone, the
                // stream's own CLOSE is on its way.)
                open.task.abort();
                streams.open.remove(&id);
                return out.send(close_packet(id, Reason::Throttled)).await.is_ok();
            }
            true
        }
        CLOSE => {
            if let Some(open) = streams.open.remove(&id) {
                open.task.abort();
            }
            true
        }
        // The client never sends CONTINUE; anything else is not Wisp v1.
        CONTINUE => true,
        _ => false,
    }
}

/// What a stream connects to, and for whom.
struct Stream {
    id: u32,
    host: String,
    port: u16,
    owner: Owner,
    local: Option<Arc<dyn Local>>,
    tally: Arc<Tally>,
}

/// Opens one stream's connection and relays it until either side ends.
async fn relay_stream<P: Policy>(
    stream: Stream,
    relay: Arc<Relay<P>>,
    _permit: StreamPermit,
    from_client: mpsc::Receiver<Bytes>,
    out: mpsc::Sender<Message>,
    ended: mpsc::UnboundedSender<u32>,
) {
    let Stream {
        id,
        host,
        port,
        owner,
        local,
        tally,
    } = stream;
    let sub = &owner.label;
    // `parse_connect` has lower-cased the name; an absolute one ends with
    // one dot.
    let name = host.strip_suffix('.').unwrap_or(&host);
    if let Some(opened) = local
        .as_ref()
        .and_then(|local| local.open(name, port, &owner))
    {
        let reason = match opened {
            Ok(stream) => {
                tracing::info!(sub, host, port, "network: connected to the proxy");
                tally.connected();
                if !confirm(id, &from_client, &out).await {
                    let _ = ended.send(id);
                    return;
                }
                let (reason, sent, received) =
                    relay_local(id, stream, from_client, &out, &tally).await;
                tracing::info!(sub, host, port, sent, received, ?reason, "network: closed");
                reason
            }
            Err(reason) => {
                tracing::info!(sub, host, port, ?reason, "network: refused");
                tally.refused();
                reason
            }
        };
        let _ = out.send(close_packet(id, reason)).await;
        let _ = ended.send(id);
        return;
    }
    let reason = match open(&host, port, &relay).await {
        Ok(connection) => {
            let address = connection.peer_addr().ok();
            tracing::info!(sub, host, port, ?address, "network: connected to a host");
            tally.connected();
            if !confirm(id, &from_client, &out).await {
                let _ = ended.send(id);
                return;
            }
            let (reason, sent, received) =
                relay_bytes(id, connection, from_client, &out, false, &tally).await;
            tracing::info!(sub, host, port, sent, received, ?reason, "network: closed");
            reason
        }
        Err(Refusal { reason, tried }) => {
            tally.refused();
            tracing::info!(
                sub,
                host,
                port,
                ?reason,
                tried = tried.len(),
                "network: refused"
            );
            tracing::debug!(sub, host, port, ?tried, "network: the addresses tried");
            reason
        }
    };
    let _ = out.send(close_packet(id, reason)).await;
    let _ = ended.send(id);
}

/// Confirms a stream's connection with a `CONTINUE` of [`BUFFER`], the
/// credit a client that waited for it still holds, so the grant changes
/// nothing for it. A client that sent `DATA` before (Wisp allows it; the
/// page does not) gets no confirmation: it does not wait for one, and a
/// new credit would let it send more than its queue holds. `false` when
/// the queue to the client is gone.
async fn confirm(
    id: u32,
    from_client: &mpsc::Receiver<Bytes>,
    out: &mpsc::Sender<Message>,
) -> bool {
    if !from_client.is_empty() {
        return true;
    }
    out.send(continue_packet(id, BUFFER)).await.is_ok()
}

/// Why a stream's connection did not open, and the addresses tried.
#[derive(Debug)]
struct Refusal {
    reason: Reason,
    tried: Vec<SocketAddr>,
}

impl From<Reason> for Refusal {
    fn from(reason: Reason) -> Refusal {
        Refusal {
            reason,
            tried: Vec::new(),
        }
    }
}

/// The connection to `host` within [`OPEN_TIMEOUT`], the lookup of a name
/// included: for a name, the first of its addresses that [`Policy`]
/// allows to accept one ([`connect_first`]), of the first
/// [`MAX_ADDRESSES`]. A name with no allowed address is `unreachable`, as
/// one that does not resolve, so that the answer does not tell which
/// names the relay's resolver knows.
async fn open<P: Policy>(host: &str, port: u16, relay: &Relay<P>) -> Result<TcpStream, Refusal> {
    let started = tokio::time::Instant::now();
    let addresses = addresses(host, port, relay).await?;
    let left = OPEN_TIMEOUT.saturating_sub(started.elapsed());
    let mut tried = Vec::new();
    let result = tokio::time::timeout(left, connect_first(&addresses, &mut tried))
        .await
        .unwrap_or(Err(Reason::Timeout));
    result.map_err(|reason| Refusal { reason, tried })
}

/// The addresses `host` may be connected to on `port`, in the lookup's
/// order ([`allowed_addresses`]).
async fn addresses<P: Policy>(
    host: &str,
    port: u16,
    relay: &Relay<P>,
) -> Result<Vec<SocketAddr>, Reason> {
    if let Ok(ip) = host.parse::<Ipv4Addr>() {
        let address = SocketAddrV4::new(ip, port);
        if !permitted(&relay.policy, address) {
            return Err(Reason::Blocked);
        }
        return Ok(vec![SocketAddr::V4(address)]);
    }
    if !port_permitted(&relay.policy, port) {
        return Err(Reason::Blocked);
    }
    // The addresses checked are the ones connected to: no second lookup.
    let allowed = allowed_addresses(&relay.policy, relay.resolve(host, port).await?);
    if allowed.is_empty() {
        return Err(Reason::Unreachable);
    }
    Ok(allowed)
}

/// Of a name's `resolved` addresses, those [`Policy`] allows, in their
/// order, each once, at most [`MAX_ADDRESSES`]. IPv6 never.
fn allowed_addresses<P: Policy>(policy: &P, resolved: Vec<SocketAddr>) -> Vec<SocketAddr> {
    let mut allowed: Vec<SocketAddr> = Vec::new();
    for address in resolved {
        if allowed.len() == MAX_ADDRESSES {
            break;
        }
        let SocketAddr::V4(v4) = address else {
            continue;
        };
        if permitted(policy, v4) && !allowed.contains(&address) {
            allowed.push(address);
        }
    }
    allowed
}

/// A connection to the first of `addresses` (checked against [`Policy`]
/// already) that accepts one, tried in order as a client's resolver
/// would: one that refuses, cannot be reached or does not answer in time
/// gives way to the next. The last one's reason when none accepts.
/// `tried` gets each address as its attempt starts, so it holds those
/// attempted also when a timeout ends this early.
async fn connect_first(
    addresses: &[SocketAddr],
    tried: &mut Vec<SocketAddr>,
) -> Result<TcpStream, Reason> {
    let mut reason = Reason::Unreachable;
    for address in addresses {
        tried.push(*address);
        match connect(*address).await {
            Ok(connection) => return Ok(connection),
            Err(failed) => reason = failed,
        }
    }
    Err(reason)
}

/// A [`Local`] stream: its server run alongside, relayed as a host's
/// connection is.
async fn relay_local(
    id: u32,
    stream: LocalStream,
    from_client: mpsc::Receiver<Bytes>,
    out: &mpsc::Sender<Message>,
    tally: &Tally,
) -> (Reason, u64, u64) {
    let LocalStream {
        pipe,
        serve,
        guard: _guard,
    } = stream;
    let relaying = relay_bytes(id, pipe, from_client, out, true, tally);
    tokio::pin!(relaying);
    // When the server closes the connection first, the relay still passes
    // on what it wrote, then sees the end.
    let first = tokio::select! {
        relayed = &mut relaying => Some(relayed),
        () = serve => None,
    };
    match first {
        Some(relayed) => relayed,
        None => relaying.await,
    }
}

/// Relays until the host closes, a side fails, or the client is gone;
/// the reason and the bytes sent to the host and received from it. With
/// `drain`, a write that fails (the host closed) still passes on what the
/// host wrote before, until it ends: a [`Local`] server (such as a
/// proxy) may answer a request it refuses (`431`) and close while the
/// request still arrives.
async fn relay_bytes<C>(
    id: u32,
    connection: C,
    mut from_client: mpsc::Receiver<Bytes>,
    out: &mpsc::Sender<Message>,
    drain: bool,
    tally: &Tally,
) -> (Reason, u64, u64)
where
    C: tokio::io::AsyncRead + tokio::io::AsyncWrite,
{
    let (mut read, mut write) = tokio::io::split(connection);
    let mut sent = 0u64;
    let mut received = 0u64;
    // The reason, and whether a write failed.
    let to_host = async {
        let mut written = 0u32;
        while let Some(bytes) = from_client.recv().await {
            if write.write_all(&bytes).await.is_err() {
                return (Reason::Network, true);
            }
            let n = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
            sent += n;
            tally.bytes(n, 0);
            written += 1;
            if written == BUFFER {
                written = 0;
                if out.send(continue_packet(id, BUFFER)).await.is_err() {
                    return (Reason::Network, false);
                }
            }
        }
        (Reason::Voluntary, false)
    };
    let from_host = async {
        let mut buffer = vec![0u8; MAX_PAYLOAD];
        loop {
            match read.read(&mut buffer).await {
                Ok(0) => return Reason::Voluntary,
                Ok(n) => {
                    let n64 = u64::try_from(n).unwrap_or(u64::MAX);
                    received += n64;
                    tally.bytes(0, n64);
                    if out.send(packet(DATA, id, &buffer[..n])).await.is_err() {
                        return Reason::Network;
                    }
                }
                Err(_) => return Reason::Network,
            }
        }
    };
    let reason = {
        tokio::pin!(from_host);
        // `Err`: the host's end, `Ok`: the client's or a write's.
        let first = tokio::select! {
            ended = to_host => Ok(ended),
            reason = &mut from_host => Err(reason),
        };
        match first {
            Ok((_, true)) if drain => from_host.await,
            Ok((reason, _)) | Err(reason) => reason,
        }
    };
    (reason, sent, received)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy::{Everything, PublicPolicy};
    use crate::relay::tests::relay;

    fn at(ip: &str, port: u16) -> SocketAddr {
        SocketAddr::new(ip.parse().unwrap(), port)
    }

    /// More DATA than the credit closes the stream as `throttled`.
    #[tokio::test]
    async fn throttled() {
        let relay = Arc::new(relay(PublicPolicy::default()));
        let owner = owner();
        let (out, mut outgoing) = mpsc::channel(64);
        let (ended, _ended) = mpsc::unbounded_channel();
        let (to_host, _from_client) = mpsc::channel(BUFFER_LEN);
        let task = tokio::spawn(std::future::pending::<()>());
        let mut streams = Streams {
            open: HashMap::from([(
                7,
                Open {
                    to_host,
                    task: task.abort_handle(),
                },
            )]),
            highest: 7,
            local: None,
            tally: Arc::default(),
        };
        let data = Bytes::from(vec![DATA, 7, 0, 0, 0, b'x']);
        for _ in 0..BUFFER {
            assert!(on_packet(&data, &mut streams, &relay, &owner, &out, &ended).await);
        }
        assert!(outgoing.try_recv().is_err());
        assert!(on_packet(&data, &mut streams, &relay, &owner, &out, &ended).await);
        let Message::Binary(close) = outgoing.try_recv().unwrap() else {
            panic!("not binary");
        };
        assert_eq!(&close[..], &[CLOSE, 7, 0, 0, 0, 0x49]);
        assert!(streams.open.is_empty());
        assert!(task.await.unwrap_err().is_cancelled());
    }

    /// A port nobody listens on, on 127.0.0.1.
    fn closed_port() -> SocketAddr {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        listener.local_addr().unwrap()
    }

    /// A refused address gives way to the next; with none left, the
    /// stream is refused.
    #[tokio::test]
    async fn falls_through() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let listening = listener.local_addr().unwrap();
        let closed = closed_port();
        let mut tried = Vec::new();
        let connection = connect_first(&[closed, listening], &mut tried)
            .await
            .unwrap();
        assert_eq!(tried, [closed, listening]);
        assert_eq!(connection.peer_addr().unwrap(), listening);
        assert_eq!(
            connect_first(&[closed], &mut Vec::new()).await.unwrap_err(),
            Reason::Refused
        );
    }

    fn owner() -> Owner {
        Owner {
            label: "someone".into(),
            expires: None,
        }
    }

    fn connect_packet(stream: u8, host: &str, port: u16) -> Bytes {
        let mut connect = vec![CONNECT, stream, 0, 0, 0, TCP];
        connect.extend_from_slice(&port.to_le_bytes());
        connect.extend_from_slice(host.as_bytes());
        Bytes::from(connect)
    }

    /// The next packet the relay sends, within 5 s.
    async fn next(outgoing: &mut mpsc::Receiver<Message>) -> Vec<u8> {
        match tokio::time::timeout(Duration::from_secs(5), outgoing.recv()).await {
            Ok(Some(Message::Binary(bytes))) => bytes.to_vec(),
            other => panic!("no packet: {other:?}"),
        }
    }

    /// The first packet the relay sends on stream 1 for a `CONNECT` to
    /// `host` and `port`.
    async fn first_packet<P: Policy>(policy: P, host: &str, port: u16) -> Vec<u8> {
        let relay = Arc::new(relay(policy));
        let owner = owner();
        let (out, mut outgoing) = mpsc::channel(64);
        let (ended, _ended) = mpsc::unbounded_channel();
        let mut streams = Streams::new(None);
        let connect = connect_packet(1, host, port);
        assert!(on_packet(&connect, &mut streams, &relay, &owner, &out, &ended).await);
        next(&mut outgoing).await
    }

    fn local() -> PublicPolicy {
        PublicPolicy {
            allowed_cidrs: vec!["127.0.0.0/8".parse().unwrap()],
            ..PublicPolicy::default()
        }
    }

    /// A stream's connection that opens is confirmed with the credit; one
    /// that fails is closed with its reason and never confirmed.
    #[tokio::test]
    async fn confirms_open_streams() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        assert_eq!(
            first_packet(local(), "127.0.0.1", port).await,
            vec![CONTINUE, 1, 0, 0, 0, 16, 0, 0, 0]
        );

        let closed = closed_port().port();
        for (policy, host, port, reason) in [
            (local(), "127.0.0.1", closed, 0x44),
            (local(), "127.0.0.1", 25, 0x48),
            (PublicPolicy::default(), "127.0.0.1", port, 0x48),
        ] {
            assert_eq!(
                first_packet(policy, host, port).await,
                vec![CLOSE, 1, 0, 0, 0, reason],
                "{host}:{port}"
            );
        }
    }

    /// Port 0 and the ports the policy refuses are `blocked`, for an
    /// address and (before a lookup) for a name, also when the policy's
    /// `allows` says yes to everything.
    #[tokio::test]
    async fn ports_whatever_the_policy() {
        for host in ["127.0.0.1", "localhost"] {
            for port in [0, 25] {
                assert_eq!(
                    first_packet(Everything { denied_port: 25 }, host, port).await,
                    vec![CLOSE, 1, 0, 0, 0, 0x48],
                    "{host}:{port}"
                );
            }
        }
    }

    /// A client that sends `DATA` before the confirmation gets none, and
    /// its credit lines up with the relay's: all of it is taken, and the
    /// next grant comes once it is written.
    #[tokio::test(flavor = "current_thread")]
    async fn data_before_the_confirmation() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let echo = tokio::spawn(async move {
            let (mut connection, _) = listener.accept().await.unwrap();
            let mut buffer = vec![0; 4096];
            while let Ok(n @ 1..) = connection.read(&mut buffer).await {
                connection.write_all(&buffer[..n]).await.unwrap();
            }
        });
        let relay = Arc::new(relay(local()));
        let owner = owner();
        let (out, mut outgoing) = mpsc::channel(64);
        let (ended, _ended) = mpsc::unbounded_channel();
        let mut streams = Streams::new(None);
        let data = Bytes::from(vec![DATA, 1, 0, 0, 0, b'x']);
        // The stream's task runs only once this test waits: the DATA is
        // queued before the connection opens.
        let connect = connect_packet(1, "127.0.0.1", port);
        assert!(on_packet(&connect, &mut streams, &relay, &owner, &out, &ended).await);
        assert!(on_packet(&data, &mut streams, &relay, &owner, &out, &ended).await);
        // The rest of the stream 0 credit, as the client counts it.
        for _ in 1..BUFFER {
            assert!(on_packet(&data, &mut streams, &relay, &owner, &out, &ended).await);
        }
        let mut echoed = 0;
        let mut granted = false;
        while echoed < BUFFER_LEN || !granted {
            let packet = next(&mut outgoing).await;
            match packet[0] {
                DATA => echoed += packet.len() - 5,
                CONTINUE => {
                    assert_eq!(&packet[5..], &BUFFER.to_le_bytes(), "{packet:?}");
                    assert!(!granted, "a second grant");
                    granted = true;
                }
                _ => panic!("{packet:?}"),
            }
        }
        // The new credit, all of it.
        for _ in 0..BUFFER {
            assert!(on_packet(&data, &mut streams, &relay, &owner, &out, &ended).await);
        }
        // Echoed, and granted again; never throttled.
        while echoed < 2 * BUFFER_LEN {
            let packet = next(&mut outgoing).await;
            match packet[0] {
                DATA => echoed += packet.len() - 5,
                CONTINUE => {}
                _ => panic!("{packet:?}"),
            }
        }
        echo.abort();
    }

    /// A name's addresses: only those the policy allows, each once, in
    /// their order, at most [`MAX_ADDRESSES`].
    #[test]
    fn the_addresses_of_a_name() {
        let policy = PublicPolicy::default();
        let resolved = vec![
            at("10.0.0.1", 443),
            at("1.1.1.1", 443),
            at("127.0.0.1", 443),
            at("1.0.0.1", 443),
            at("1.1.1.1", 443),
            at("2606:4700:4700::1111", 443),
        ];
        assert_eq!(
            allowed_addresses(&policy, resolved),
            vec![at("1.1.1.1", 443), at("1.0.0.1", 443)]
        );
        let many: Vec<_> = (1..=20).map(|i| at(&format!("1.1.1.{i}"), 443)).collect();
        assert_eq!(
            allowed_addresses(&policy, many.clone()),
            many[..MAX_ADDRESSES]
        );
    }

    /// Echoes on `echo.test:7`; refuses `echo.test`'s other ports. Each
    /// stream's guard is a clone of `held`.
    #[derive(Debug, Default)]
    struct Echo {
        held: Arc<()>,
    }

    impl Local for Echo {
        fn open(
            &self,
            host: &str,
            port: u16,
            owner: &Owner,
        ) -> Option<Result<LocalStream, Reason>> {
            assert_eq!(owner.label, "someone");
            if host != "echo.test" {
                return None;
            }
            if port != 7 {
                return Some(Err(Reason::Refused));
            }
            let (pipe, mut theirs) = tokio::io::duplex(1024);
            let serve = Box::pin(async move {
                let mut buffer = vec![0; 1024];
                while let Ok(n @ 1..) = theirs.read(&mut buffer).await {
                    if theirs.write_all(&buffer[..n]).await.is_err() {
                        break;
                    }
                }
            });
            Some(Ok(LocalStream {
                pipe,
                serve,
                guard: Some(Box::new(Arc::clone(&self.held))),
            }))
        }
    }

    /// A name the [`Local`] serves (also as an absolute name) is served by
    /// it, whatever the policy, and its guard held until the stream ends;
    /// one it refuses is closed with its reason.
    #[tokio::test]
    async fn local_names() {
        let relay = Arc::new(relay(PublicPolicy::default()));
        let owner = owner();
        let (out, mut outgoing) = mpsc::channel(64);
        let (ended, _ended) = mpsc::unbounded_channel();
        let echo = Arc::new(Echo::default());
        let local: Arc<dyn Local> = echo.clone();
        let mut streams = Streams::new(Some(local));
        for (id, host) in [(1u8, "echo.test"), (2, "Echo.Test.")] {
            let connect = connect_packet(id, host, 7);
            assert!(on_packet(&connect, &mut streams, &relay, &owner, &out, &ended).await);
            assert_eq!(
                next(&mut outgoing).await,
                vec![CONTINUE, id, 0, 0, 0, 16, 0, 0, 0]
            );
            let data = Bytes::from(vec![DATA, id, 0, 0, 0, b'h', b'i']);
            assert!(on_packet(&data, &mut streams, &relay, &owner, &out, &ended).await);
            assert_eq!(
                next(&mut outgoing).await,
                vec![DATA, id, 0, 0, 0, b'h', b'i']
            );
        }
        assert_eq!(Arc::strong_count(&echo.held), 3);
        // The client closes stream 1: its guard goes.
        let close = Bytes::from(vec![CLOSE, 1, 0, 0, 0, 0x02]);
        assert!(on_packet(&close, &mut streams, &relay, &owner, &out, &ended).await);
        for _ in 0..100 {
            if Arc::strong_count(&echo.held) == 2 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(Arc::strong_count(&echo.held), 2);
        let connect = connect_packet(3, "echo.test", 8);
        assert!(on_packet(&connect, &mut streams, &relay, &owner, &out, &ended).await);
        assert_eq!(next(&mut outgoing).await, vec![CLOSE, 3, 0, 0, 0, 0x44]);
    }

    #[test]
    fn the_buffer() {
        assert_eq!(usize::try_from(BUFFER).unwrap(), BUFFER_LEN);
    }

    #[test]
    fn connects() {
        let mut payload = vec![TCP];
        payload.extend_from_slice(&443u16.to_le_bytes());
        payload.extend_from_slice(b"Example.COM");
        assert_eq!(parse_connect(&payload), Some((443, "example.com".into())));
        payload[0] = 2;
        assert_eq!(parse_connect(&payload), None, "UDP");
        for host in [&b""[..], b"a b", b"a/b", b"a\0", b"\xff"] {
            let mut payload = vec![TCP, 80, 0];
            payload.extend_from_slice(host);
            assert_eq!(parse_connect(&payload), None, "{host:?}");
        }
        assert_eq!(parse_connect(&[TCP, 80]), None);
    }
}
