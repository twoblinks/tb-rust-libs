//! The `x86_64` guest's network: QEMU's socket netdev over a WebSocket
//! ([`serve_qemu`]; such as a service's `/net/qemu`), and a network stack
//! for it in the relay's process.
//!
//! The qemu engine in the page gives the guest a virtio-net NIC on QEMU's
//! socket netdev, which emscripten carries over one WebSocket here. Binary
//! messages carry the netdev's byte stream: each Ethernet frame is its
//! length (u32, big-endian) and then the frame. The engine sends one frame
//! per message, but a frame may span messages and a message may hold
//! several ([`Reassembler`]); a length of 0 or above [`MAX_FRAME`], or a
//! text message, closes the WebSocket. The relay sends one whole frame per
//! message, so that the page can connect a new WebSocket between two
//! messages without leaving QEMU in the middle of a frame.
//!
//! The page connects again when a WebSocket ends (QEMU does not), and the
//! new one has a new stack: the guest keeps its lease (a DHCP request for
//! [`GUEST`] is acknowledged without a discover) and its connections get
//! resets.
//!
//! Each WebSocket has its own `Stack`: a router at [`ROUTER`] (ARP, ICMP
//! echo), a DHCP server that hands the guest [`GUEST`]/24 with [`ROUTER`]
//! as its gateway and [`DNS`] as its name server, a name server at [`DNS`]
//! that answers `A` queries as the Wisp relay resolves names, and TCP
//! connections to whatever address [`Policy`] allows, proxied to a real
//! connection from the relay (smoltcp's TCP, with `AnyIP`).
//! No other UDP, no IPv6.
//!
//! Limits: the relay's ([`crate::Limits`]): WebSocket connections per
//! server and per owner (shared with the Wisp relay), TCP connections per
//! server and per owner (with Wisp's streams), name lookups at once per
//! server and the qemu guests' per owner, TCP connections per WebSocket;
//! per connection [`IDLE_TIMEOUT`]. A connection costs about
//! 270 KiB: `SOCKET_BUFFER` each way in smoltcp, `CHANNEL` chunks of
//! `CHUNK` queued each way and a read buffer of `CHUNK`. A poll of a
//! stack may make about 4 MiB of frames for the page (every connection's
//! send buffer).

use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4};
use std::sync::Arc;
use std::time::Duration;

use axum::body::Bytes;
use axum::extract::ws::{CloseFrame, Message, WebSocket};
use futures::StreamExt as _;
use smoltcp::iface::{Config as IfaceConfig, Interface, SocketHandle, SocketSet};
use smoltcp::phy::{self, ChecksumCapabilities, Device, DeviceCapabilities, Medium};
use smoltcp::socket::tcp;
use smoltcp::wire::{
    ArpOperation, ArpPacket, ArpRepr, DHCP_CLIENT_PORT, DHCP_SERVER_PORT, DhcpMessageType,
    DhcpPacket, DhcpRepr, DnsFlags, DnsOpcode, DnsPacket, DnsQueryType, DnsQuestion, DnsRcode,
    EthernetAddress, EthernetFrame, EthernetProtocol, EthernetRepr, HardwareAddress, IpAddress,
    IpCidr, IpListenEndpoint, IpProtocol, Ipv4Packet, Ipv4Repr, TcpControl, TcpPacket, TcpRepr,
    UdpPacket, UdpRepr,
};
use thiserror::Error;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::TcpStream;
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};
use tokio::sync::mpsc::error::TryRecvError;
use tokio::sync::{Notify, mpsc, oneshot};
use tokio::task::AbortHandle;

use crate::policy::{Policy, permitted};
use crate::relay::{
    Admission, OUT_QUEUE, Owner, Reason, Relay, StreamPermit, Tally, connect, spawn_writer,
};

/// The router: the guest's gateway and DHCP server.
pub const ROUTER: Ipv4Addr = Ipv4Addr::new(10, 0, 2, 2);
/// The name server.
pub const DNS: Ipv4Addr = Ipv4Addr::new(10, 0, 2, 3);
/// The guest's address, which DHCP hands out.
pub const GUEST: Ipv4Addr = Ipv4Addr::new(10, 0, 2, 15);
/// The network's prefix: `10.0.2.0/24`.
pub const PREFIX: u8 = 24;
/// The router's MAC address, also the name server's (QEMU's user network
/// uses the same).
pub const ROUTER_MAC: EthernetAddress = EthernetAddress([0x52, 0x55, 0x0a, 0x00, 0x02, 0x02]);
/// The largest frame either way: an IP packet's largest, with an Ethernet
/// header and a VLAN tag.
pub const MAX_FRAME: usize = 65535 + 18;
/// The largest WebSocket message the relay reads.
pub const MAX_MESSAGE: usize = 256 * 1024;
/// A TCP connection without a byte either way for this long is reset.
pub const IDLE_TIMEOUT: Duration = Duration::from_mins(10);
/// How long a connection's writer may still take, once the guest's end is
/// gone, to write what is queued and close the destination's side; then it
/// resets it.
pub const DRAIN_TIMEOUT: Duration = Duration::from_secs(60);
/// A TCP connection whose data the guest does not acknowledge for this
/// long is reset.
const ACK_TIMEOUT: Duration = Duration::from_secs(60);
/// The guest's MTU (the default; DHCP names none).
const MTU: usize = 1500;
/// How long DHCP's lease lasts.
const LEASE: u32 = 24 * 60 * 60;
/// The TTL of the name server's answers.
const DNS_TTL: u32 = 60;
/// Addresses per answer.
const MAX_ANSWERS: usize = 8;
/// Each TCP connection's receive and send buffers in the stack.
const SOCKET_BUFFER: usize = 64 * 1024;
/// The bytes passed on at once, each way.
const CHUNK: usize = 16 * 1024;
/// Chunks queued between the stack and a connection, each way.
const CHANNEL: usize = 4;
/// The stack checks its timers at least this often.
const TICK: Duration = Duration::from_secs(1);

/// A stream that is not QEMU's socket netdev.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum FramingError {
    #[error("a frame of {0} bytes")]
    Size(usize),
}

/// Splits QEMU's socket netdev stream into Ethernet frames, whichever way
/// the messages cut it.
#[derive(Debug, Default)]
pub struct Reassembler {
    /// The start of a frame not complete yet: at most its length and
    /// [`MAX_FRAME`] bytes, and a message.
    buffer: Vec<u8>,
}

impl Reassembler {
    /// Takes `bytes`, the next of the stream, and appends the frames now
    /// complete to `frames`.
    ///
    /// # Errors
    ///
    /// A frame's length is 0 or above [`MAX_FRAME`]: the stream is not
    /// QEMU's, and the WebSocket closes.
    pub fn push(&mut self, bytes: &[u8], frames: &mut Vec<Vec<u8>>) -> Result<(), FramingError> {
        self.buffer.extend_from_slice(bytes);
        let mut start = 0;
        while let Some(header) = self.buffer.get(start..start + 4) {
            let length = u32::from_be_bytes([header[0], header[1], header[2], header[3]]);
            let length = usize::try_from(length).unwrap_or(usize::MAX);
            if length == 0 || length > MAX_FRAME {
                return Err(FramingError::Size(length));
            }
            let Some(frame) = self.buffer.get(start + 4..start + 4 + length) else {
                break;
            };
            frames.push(frame.to_vec());
            start += 4 + length;
        }
        self.buffer.drain(..start);
        Ok(())
    }
}

/// Appends `frame` to `stream` as QEMU's socket netdev sends it.
///
/// # Panics
///
/// Never: frames are at most [`MAX_FRAME`] bytes.
pub fn encode(frame: &[u8], stream: &mut Vec<u8>) {
    let length = u32::try_from(frame.len()).expect("a frame's length fits");
    stream.extend_from_slice(&length.to_be_bytes());
    stream.extend_from_slice(frame);
}

/// The stack's side of the wire: frames from the guest that smoltcp is to
/// handle, and every frame to the guest.
#[derive(Debug, Default)]
struct Wire {
    rx: VecDeque<Vec<u8>>,
    tx: Vec<Vec<u8>>,
}

struct RxFrame(Vec<u8>);

struct TxFrame<'a>(&'a mut Vec<Vec<u8>>);

impl phy::RxToken for RxFrame {
    fn consume<R, F>(self, f: F) -> R
    where
        F: FnOnce(&[u8]) -> R,
    {
        f(&self.0)
    }
}

impl phy::TxToken for TxFrame<'_> {
    fn consume<R, F>(self, len: usize, f: F) -> R
    where
        F: FnOnce(&mut [u8]) -> R,
    {
        let mut frame = vec![0; len];
        let result = f(&mut frame);
        self.0.push(frame);
        result
    }
}

impl Device for Wire {
    type RxToken<'a> = RxFrame;
    type TxToken<'a> = TxFrame<'a>;

    fn receive(
        &mut self,
        _timestamp: smoltcp::time::Instant,
    ) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        let frame = self.rx.pop_front()?;
        Some((RxFrame(frame), TxFrame(&mut self.tx)))
    }

    fn transmit(&mut self, _timestamp: smoltcp::time::Instant) -> Option<Self::TxToken<'_>> {
        Some(TxFrame(&mut self.tx))
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.medium = Medium::Ethernet;
        caps.max_transmission_unit = MTU + 14;
        caps
    }
}

/// A TCP connection: the guest's end and the destination.
type Key = (SocketAddrV4, SocketAddrV4);

/// A task that ends with its owner, unless detached.
struct Task(Option<AbortHandle>);

impl Task {
    fn new(handle: AbortHandle) -> Task {
        Task(Some(handle))
    }

    /// Lets the task run on by itself.
    fn detach(mut self) {
        self.0 = None;
    }
}

impl Drop for Task {
    fn drop(&mut self) {
        if let Some(handle) = &self.0 {
            handle.abort();
        }
    }
}

/// A TCP connection of the guest's.
enum Entry {
    /// Connecting to the destination; its SYN waits for the answer.
    Pending {
        syn: Vec<u8>,
        permit: StreamPermit,
        _task: Task,
    },
    Open(Conn),
}

/// A TCP connection proxied to the destination.
struct Conn {
    handle: SocketHandle,
    /// The guest's bytes for the destination; `None` once the guest
    /// closed its side, which shuts down the destination's.
    to_host: Option<mpsc::Sender<Bytes>>,
    from_host: mpsc::Receiver<FromHost>,
    /// What the stack's send buffer had no room for.
    leftover: Option<Bytes>,
    /// The destination closed its side (or failed): the guest gets a FIN.
    host_done: bool,
    /// The guest closed its side (its FIN arrived).
    guest_fin: bool,
    /// A reset went either way: the guest's, or smoltcp's when the guest
    /// did not acknowledge in time. A close after it is no clean close.
    reset_seen: bool,
    /// The connection's place in the limits, also held by its reader and
    /// writer: given back once the entry, the reader and the writer (with
    /// the destination's socket) are all gone.
    _permit: Arc<StreamPermit>,
    sent: u64,
    received: u64,
    last_bytes: tokio::time::Instant,
    /// Why the connection was reset, if it was.
    reset: Option<&'static str>,
    _reader: Task,
    /// Writes what is queued and shuts down the destination's side after
    /// a close both ways; resets the destination after a reset.
    writer: Option<Task>,
    /// Tells the writer to reset the destination.
    reset_host: Option<oneshot::Sender<()>>,
}

/// What [`Conn::pass_to_host`] did.
enum ToHost {
    Unchanged,
    Changed,
    /// The writer is gone: the connection is reset.
    Failed,
}

impl Conn {
    /// Passes the guest's bytes on to the writer, as many as it has room
    /// for: also after the socket closed (TIME-WAIT and CLOSED keep what
    /// it received). Once the guest closed its side and all is passed on,
    /// the writer closes the destination's.
    fn pass_to_host(&mut self, socket: &mut tcp::Socket<'_>, now: tokio::time::Instant) -> ToHost {
        let Some(to_host) = &self.to_host else {
            return ToHost::Unchanged;
        };
        if to_host.is_closed() {
            socket.abort();
            self.reset = Some("the host failed");
            return ToHost::Failed;
        }
        let mut changed = ToHost::Unchanged;
        while socket.can_recv() && to_host.capacity() > 0 {
            let mut chunk = vec![0; CHUNK];
            let n = socket.recv_slice(&mut chunk).unwrap_or(0);
            if n == 0 {
                break;
            }
            chunk.truncate(n);
            self.sent += u64::try_from(n).unwrap_or(u64::MAX);
            self.last_bytes = now;
            changed = ToHost::Changed;
            // Room checked above; this stack is the only sender.
            let _ = to_host.try_send(Bytes::from(chunk));
        }
        if self.guest_fin && socket.recv_queue() == 0 {
            self.to_host = None;
            changed = ToHost::Changed;
        }
        changed
    }
}

/// What the reader passes on from the destination.
enum FromHost {
    Bytes(Bytes),
    /// The connection failed (or the host reset it): the guest gets a reset.
    Failed,
}

/// What the connection and lookup tasks report to the stack.
enum Event {
    Connected {
        key: Key,
        result: Result<TcpStream, Reason>,
    },
    Answer {
        mac: EthernetAddress,
        to: SocketAddrV4,
        payload: Option<Vec<u8>>,
    },
}

/// What a frame from the guest is.
enum Frame {
    /// For smoltcp: ARP and ICMP for the router, TCP to the router, TCP
    /// that is not a new connection, and refusals (smoltcp resets them).
    Stack,
    Dhcp(Vec<u8>),
    Dns {
        from: SocketAddrV4,
        query: Vec<u8>,
    },
    /// A new TCP connection.
    Syn(Key),
}

fn ours(ip: Ipv4Addr) -> bool {
    ip == ROUTER || ip == DNS
}

/// What `frame` is, or `None` to drop it (IPv6, UDP but DHCP and DNS,
/// ICMP but to the router, anything not from [`GUEST`], fragments).
fn classify(frame: &[u8]) -> Option<Frame> {
    let ethernet = EthernetFrame::new_checked(frame).ok()?;
    if !ethernet.src_addr().is_unicast() {
        return None;
    }
    match ethernet.ethertype() {
        EthernetProtocol::Arp => {
            let packet = ArpPacket::new_checked(ethernet.payload()).ok()?;
            match ArpRepr::parse(&packet).ok()? {
                ArpRepr::EthernetIpv4 {
                    target_protocol_addr,
                    ..
                } if ours(target_protocol_addr) => Some(Frame::Stack),
                _ => None,
            }
        }
        EthernetProtocol::Ipv4 => {
            let packet = Ipv4Packet::new_checked(ethernet.payload()).ok()?;
            let caps = ChecksumCapabilities::default();
            let ip = Ipv4Repr::parse(&packet, &caps).ok()?;
            if packet.more_frags() || packet.frag_offset() != 0 {
                return None;
            }
            let payload = packet.payload();
            match ip.next_header {
                IpProtocol::Udp => {
                    let datagram = UdpPacket::new_checked(payload).ok()?;
                    let udp =
                        UdpRepr::parse(&datagram, &ip.src_addr.into(), &ip.dst_addr.into(), &caps)
                            .ok()?;
                    if udp.src_port == DHCP_CLIENT_PORT && udp.dst_port == DHCP_SERVER_PORT {
                        return Some(Frame::Dhcp(datagram.payload().to_vec()));
                    }
                    (ip.src_addr == GUEST && ip.dst_addr == DNS && udp.dst_port == 53).then(|| {
                        Frame::Dns {
                            from: SocketAddrV4::new(GUEST, udp.src_port),
                            query: datagram.payload().to_vec(),
                        }
                    })
                }
                IpProtocol::Icmp => {
                    (ip.src_addr == GUEST && ours(ip.dst_addr)).then_some(Frame::Stack)
                }
                IpProtocol::Tcp if ip.src_addr == GUEST => {
                    // The checksum and a valid combination of flags (not
                    // SYN with FIN), before a SYN connects anywhere.
                    let segment = TcpPacket::new_checked(payload).ok()?;
                    let tcp =
                        TcpRepr::parse(&segment, &ip.src_addr.into(), &ip.dst_addr.into(), &caps)
                            .ok()?;
                    if ours(ip.dst_addr)
                        || tcp.control != TcpControl::Syn
                        || tcp.ack_number.is_some()
                    {
                        // smoltcp resets what is no connection of its own.
                        return Some(Frame::Stack);
                    }
                    Some(Frame::Syn((
                        SocketAddrV4::new(GUEST, tcp.src_port),
                        SocketAddrV4::new(ip.dst_addr, tcp.dst_port),
                    )))
                }
                _ => None,
            }
        }
        _ => None,
    }
}

/// The connection a TCP reset in `frame` is for, from the guest or to it.
fn tcp_reset(frame: &[u8]) -> Option<Key> {
    let ethernet = EthernetFrame::new_checked(frame).ok()?;
    if ethernet.ethertype() != EthernetProtocol::Ipv4 {
        return None;
    }
    let packet = Ipv4Packet::new_checked(ethernet.payload()).ok()?;
    if packet.next_header() != IpProtocol::Tcp {
        return None;
    }
    let segment = TcpPacket::new_checked(packet.payload()).ok()?;
    if !segment.rst() {
        return None;
    }
    if packet.src_addr() == GUEST {
        Some((
            SocketAddrV4::new(GUEST, segment.src_port()),
            SocketAddrV4::new(packet.dst_addr(), segment.dst_port()),
        ))
    } else if packet.dst_addr() == GUEST {
        Some((
            SocketAddrV4::new(GUEST, segment.dst_port()),
            SocketAddrV4::new(packet.src_addr(), segment.src_port()),
        ))
    } else {
        None
    }
}

/// An ARP request from the guest at `mac` for the router.
fn arp_request_from(mac: EthernetAddress) -> Vec<u8> {
    let arp = ArpRepr::EthernetIpv4 {
        operation: ArpOperation::Request,
        source_hardware_addr: mac,
        source_protocol_addr: GUEST,
        target_hardware_addr: EthernetAddress([0; 6]),
        target_protocol_addr: ROUTER,
    };
    let ethernet = EthernetRepr {
        src_addr: mac,
        dst_addr: EthernetAddress::BROADCAST,
        ethertype: EthernetProtocol::Arp,
    };
    let mut bytes = vec![0; ethernet.buffer_len() + arp.buffer_len()];
    let mut frame = EthernetFrame::new_unchecked(&mut bytes[..]);
    ethernet.emit(&mut frame);
    arp.emit(&mut ArpPacket::new_unchecked(frame.payload_mut()));
    bytes
}

/// An Ethernet frame from the router to `mac` with a UDP datagram.
fn udp_frame(
    mac: EthernetAddress,
    from: SocketAddrV4,
    to: SocketAddrV4,
    payload: &[u8],
) -> Vec<u8> {
    let caps = ChecksumCapabilities::default();
    let udp = UdpRepr {
        src_port: from.port(),
        dst_port: to.port(),
    };
    let ip = Ipv4Repr {
        src_addr: *from.ip(),
        dst_addr: *to.ip(),
        next_header: IpProtocol::Udp,
        payload_len: udp.header_len() + payload.len(),
        hop_limit: 64,
    };
    let ethernet = EthernetRepr {
        src_addr: ROUTER_MAC,
        dst_addr: mac,
        ethertype: EthernetProtocol::Ipv4,
    };
    let mut bytes = vec![0; ethernet.buffer_len() + ip.buffer_len() + ip.payload_len];
    let mut frame = EthernetFrame::new_unchecked(&mut bytes[..]);
    ethernet.emit(&mut frame);
    let mut packet = Ipv4Packet::new_unchecked(frame.payload_mut());
    ip.emit(&mut packet, &caps);
    let mut datagram = UdpPacket::new_unchecked(packet.payload_mut());
    udp.emit(
        &mut datagram,
        &IpAddress::Ipv4(*from.ip()),
        &IpAddress::Ipv4(*to.ip()),
        payload.len(),
        |b| b.copy_from_slice(payload),
        &caps,
    );
    bytes
}

/// The DHCP server's answer to `payload`: an offer for a discover, an
/// acknowledgement for a request of [`GUEST`] (a refusal for another
/// address), nothing for a request to another server or anything else.
fn dhcp_answer(payload: &[u8]) -> Option<Vec<u8>> {
    let packet = DhcpPacket::new_checked(payload).ok()?;
    let request = DhcpRepr::parse(&packet).ok()?;
    let kind = match request.message_type {
        DhcpMessageType::Discover => DhcpMessageType::Offer,
        DhcpMessageType::Request => {
            if request.server_identifier.is_some_and(|s| s != ROUTER) {
                return None;
            }
            let asked = request.requested_ip.unwrap_or(request.client_ip);
            if asked == GUEST {
                DhcpMessageType::Ack
            } else {
                DhcpMessageType::Nak
            }
        }
        _ => return None,
    };
    let lease = kind != DhcpMessageType::Nak;
    let answer = DhcpRepr {
        message_type: kind,
        transaction_id: request.transaction_id,
        secs: 0,
        client_hardware_address: request.client_hardware_address,
        // RFC 2131: an acknowledgement has the request's `ciaddr`.
        client_ip: if kind == DhcpMessageType::Ack {
            request.client_ip
        } else {
            Ipv4Addr::UNSPECIFIED
        },
        your_ip: if lease { GUEST } else { Ipv4Addr::UNSPECIFIED },
        server_ip: Ipv4Addr::UNSPECIFIED,
        router: lease.then_some(ROUTER),
        subnet_mask: lease.then_some(Ipv4Addr::new(255, 255, 255, 0)),
        relay_agent_ip: Ipv4Addr::UNSPECIFIED,
        broadcast: request.broadcast,
        requested_ip: None,
        client_identifier: None,
        server_identifier: Some(ROUTER),
        parameter_request_list: None,
        dns_servers: lease.then(|| std::iter::once(DNS).collect()),
        max_size: None,
        lease_duration: lease.then_some(LEASE),
        renew_duration: None,
        rebind_duration: None,
        additional_options: &[],
    };
    let mut bytes = vec![0; answer.buffer_len()];
    answer
        .emit(&mut DhcpPacket::new_unchecked(&mut bytes[..]))
        .ok()?;
    Some(bytes)
}

/// A DNS query's name, if it is one the relay looks up: labels of letters,
/// digits, `-` and `_`, at most 253 bytes, in lower case.
fn query_name(packet: &DnsPacket<&[u8]>, name: &[u8]) -> Option<String> {
    let mut labels = Vec::new();
    for label in packet.parse_name(name) {
        let label = label.ok()?;
        let valid = label
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'));
        if !valid {
            return None;
        }
        labels.push(std::str::from_utf8(label).ok()?.to_ascii_lowercase());
    }
    let name = labels.join(".");
    (!name.is_empty() && name.len() <= 253).then_some(name)
}

/// A DNS response to `query`: its question again, `rcode` and an `A`
/// record of each of `addresses`.
fn dns_response(
    query: &DnsPacket<&[u8]>,
    question: Option<&[u8]>,
    rcode: DnsRcode,
    addresses: &[Ipv4Addr],
) -> Vec<u8> {
    let mut bytes = vec![0; 12];
    {
        let mut header = DnsPacket::new_unchecked(&mut bytes[..]);
        header.set_transaction_id(query.transaction_id());
        header.set_flags(
            DnsFlags::RESPONSE
                | DnsFlags::RECURSION_AVAILABLE
                | (query.flags() & DnsFlags::RECURSION_DESIRED),
        );
        header.set_opcode(query.opcode());
        header.set_question_count(u16::from(question.is_some()));
        header.set_answer_record_count(u16::try_from(addresses.len()).unwrap_or(0));
    }
    // The response code is the flags' low four bits, which smoltcp only
    // reads.
    bytes[3] |= u8::from(rcode) & 0x0f;
    if let Some(question) = question {
        bytes.extend_from_slice(question);
    }
    for address in addresses {
        // The question's name (a pointer to offset 12), A, IN, the TTL and
        // the address.
        bytes.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1]);
        bytes.extend_from_slice(&DNS_TTL.to_be_bytes());
        bytes.extend_from_slice(&4u16.to_be_bytes());
        bytes.extend_from_slice(&address.octets());
    }
    bytes
}

/// What a lookup for an `A` query found: the addresses the policy allows
/// (`NXDOMAIN` without any, as for a name that does not resolve, so that
/// the answer does not tell which names the relay's resolver knows), or
/// `SERVFAIL` when the lookup timed out.
#[derive(Debug, PartialEq, Eq)]
enum Lookup {
    Found(Vec<Ipv4Addr>),
    NotFound,
    Failed,
}

/// The name server's answer to `query`, asking `lookup` for `A` queries:
/// `AAAA` and other types get an empty answer, other opcodes, classes or
/// several questions `REFUSED`, a response or what is no DNS message
/// nothing.
async fn dns_answer<F, L>(query: &[u8], lookup: L) -> Option<Vec<u8>>
where
    L: FnOnce(String) -> F,
    F: Future<Output = Lookup>,
{
    let packet = DnsPacket::new_checked(query).ok()?;
    if packet.flags().contains(DnsFlags::RESPONSE) {
        return None;
    }
    if packet.opcode() != DnsOpcode::Query || packet.question_count() != 1 {
        return Some(dns_response(&packet, None, DnsRcode::Refused, &[]));
    }
    let Ok((_, question)) = DnsQuestion::parse(packet.payload()) else {
        return Some(dns_response(&packet, None, DnsRcode::Refused, &[]));
    };
    let question_bytes = &packet.payload()[..question.buffer_len()];
    let Some(name) = query_name(&packet, question.name) else {
        return Some(dns_response(
            &packet,
            Some(question_bytes),
            DnsRcode::NXDomain,
            &[],
        ));
    };
    let (rcode, addresses) = if question.type_ == DnsQueryType::A {
        match lookup(name).await {
            Lookup::Found(addresses) => (DnsRcode::NoError, addresses),
            Lookup::NotFound => (DnsRcode::NXDomain, Vec::new()),
            Lookup::Failed => (DnsRcode::ServFail, Vec::new()),
        }
    } else {
        (DnsRcode::NoError, Vec::new())
    };
    Some(dns_response(
        &packet,
        Some(question_bytes),
        rcode,
        &addresses,
    ))
}

/// `name`'s IPv4 addresses that the policy allows, as the relay looks it up.
async fn lookup<P: Policy>(relay: &Relay<P>, name: &str) -> Lookup {
    match relay.resolve(name, 0).await {
        Ok(addresses) => {
            let mut allowed = Vec::new();
            for address in addresses {
                if let IpAddr::V4(ip) = address.ip()
                    && relay.policy.allows_ip(ip)
                    && !allowed.contains(&ip)
                    && allowed.len() < MAX_ANSWERS
                {
                    allowed.push(ip);
                }
            }
            if allowed.is_empty() {
                Lookup::NotFound
            } else {
                Lookup::Found(allowed)
            }
        }
        Err(Reason::Timeout) => Lookup::Failed,
        Err(_) => Lookup::NotFound,
    }
}

/// The network stack of one WebSocket.
pub(crate) struct Stack<P: Policy> {
    relay: Arc<Relay<P>>,
    sub: String,
    iface: Interface,
    wire: Wire,
    sockets: SocketSet<'static>,
    entries: HashMap<Key, Entry>,
    /// The guest's MAC address, once smoltcp knows it.
    guest_mac: Option<EthernetAddress>,
    /// The frames for the guest that `note_resets_sent` looked at.
    tx_seen: usize,
    events: mpsc::UnboundedSender<Event>,
    wake: Arc<Notify>,
    /// What the connections did, for the WebSocket's last line.
    tally: Arc<Tally>,
}

fn smoltcp_now() -> smoltcp::time::Instant {
    smoltcp::time::Instant::now()
}

impl<P: Policy> Stack<P> {
    fn new(
        relay: Arc<Relay<P>>,
        sub: String,
        events: mpsc::UnboundedSender<Event>,
        wake: Arc<Notify>,
    ) -> Stack<P> {
        let mut wire = Wire::default();
        let mut config = IfaceConfig::new(HardwareAddress::Ethernet(ROUTER_MAC));
        config.random_seed = rand::random();
        let mut iface = Interface::new(config, &mut wire, smoltcp_now());
        iface.update_ip_addrs(|addresses| {
            for ip in [ROUTER, DNS] {
                addresses
                    .push(IpCidr::new(IpAddress::Ipv4(ip), PREFIX))
                    .expect("room for two addresses");
            }
        });
        // AnyIP: smoltcp takes packets to any address as its own, the TCP
        // connections' destinations. `classify` passes it only what is for
        // the router, and TCP.
        iface.set_any_ip(true);
        Stack {
            relay,
            sub,
            iface,
            wire,
            sockets: SocketSet::new(Vec::new()),
            entries: HashMap::new(),
            guest_mac: None,
            tx_seen: 0,
            events,
            wake,
            tally: Arc::default(),
        }
    }

    /// Takes one frame from the guest.
    fn on_frame(&mut self, frame: Vec<u8>) {
        let Some(kind) = classify(&frame) else {
            return;
        };
        // A frame `classify` took has a full Ethernet header.
        let ethernet = EthernetFrame::new_unchecked(&frame[..]);
        let mac = ethernet.src_addr();
        if ethernet.ethertype() == EthernetProtocol::Arp {
            self.guest_mac = Some(mac);
        } else if matches!(kind, Frame::Stack | Frame::Syn(_)) && self.guest_mac != Some(mac) {
            // A guest that kept its ARP cache across WebSocket connections
            // asks nothing: smoltcp learns its address from a request in
            // its name (and answers it, which does no harm).
            self.guest_mac = Some(mac);
            self.wire.rx.push_back(arp_request_from(mac));
        }
        match kind {
            Frame::Stack => {
                if let Some(key) = tcp_reset(&frame)
                    && let Some(Entry::Open(conn)) = self.entries.get_mut(&key)
                {
                    conn.reset_seen = true;
                }
                self.wire.rx.push_back(frame);
            }
            Frame::Dhcp(payload) => {
                if let Some(answer) = dhcp_answer(&payload) {
                    self.wire.tx.push(udp_frame(
                        EthernetAddress::BROADCAST,
                        SocketAddrV4::new(ROUTER, DHCP_SERVER_PORT),
                        SocketAddrV4::new(Ipv4Addr::BROADCAST, DHCP_CLIENT_PORT),
                        &answer,
                    ));
                }
            }
            Frame::Dns { from, query } => {
                // More than the owner's lookups at once are dropped: the
                // guest asks again.
                let Some(place) = self.relay.lookup(&self.sub) else {
                    return;
                };
                let relay = Arc::clone(&self.relay);
                let events = self.events.clone();
                let sub = self.sub.clone();
                tokio::spawn(async move {
                    let _place = place;
                    let payload = dns_answer(&query, |name| async move {
                        let found = lookup(&relay, &name).await;
                        // The names are what the person browses: debug only.
                        tracing::debug!(sub, name, ?found, "network (qemu): looked up");
                        found
                    })
                    .await;
                    let _ = events.send(Event::Answer {
                        mac,
                        to: from,
                        payload,
                    });
                });
            }
            Frame::Syn(key) => self.on_syn(key, frame),
        }
    }

    /// A new TCP connection: connects to its destination if the policy
    /// and the limits allow it, else smoltcp resets it.
    fn on_syn(&mut self, key: Key, syn: Vec<u8>) {
        match self.entries.get(&key) {
            // A SYN again while connecting.
            Some(Entry::Pending { .. }) => return,
            Some(Entry::Open(conn)) => {
                if self.sockets.get::<tcp::Socket<'_>>(conn.handle).is_open() {
                    self.wire.rx.push_back(syn);
                    return;
                }
                if conn.reset.is_none() && conn.to_host.is_some() {
                    // Closed both ways (TIME-WAIT), the guest's last bytes
                    // still on their way to the destination: the guest
                    // sends its SYN again.
                    return;
                }
                self.remove(key);
            }
            None => {}
        }
        let (host, port) = (*key.1.ip(), key.1.port());
        if !permitted(&self.relay.policy, key.1) {
            tracing::info!(sub = self.sub, %host, port, reason = ?Reason::Blocked, "network (qemu): refused");
            self.tally.refused();
            self.wire.rx.push_back(syn);
            return;
        }
        let permit = if self.entries.len() < self.relay.limits.streams_per_socket {
            self.relay.stream(&self.sub)
        } else {
            None
        };
        let Some(permit) = permit else {
            tracing::info!(sub = self.sub, %host, port, "network (qemu): too many connections");
            self.tally.refused();
            self.wire.rx.push_back(syn);
            return;
        };
        let events = self.events.clone();
        let task = tokio::spawn(async move {
            let result = connect(SocketAddr::V4(key.1)).await;
            let _ = events.send(Event::Connected { key, result });
        });
        self.entries.insert(
            key,
            Entry::Pending {
                syn,
                permit,
                _task: Task::new(task.abort_handle()),
            },
        );
    }

    fn on_event(&mut self, event: Event) {
        match event {
            Event::Answer { mac, to, payload } => {
                if let Some(payload) = payload {
                    self.wire
                        .tx
                        .push(udp_frame(mac, SocketAddrV4::new(DNS, 53), to, &payload));
                }
            }
            Event::Connected { key, result } => {
                let Some(Entry::Pending { syn, permit, .. }) = self.entries.remove(&key) else {
                    return;
                };
                let (host, port) = (*key.1.ip(), key.1.port());
                match result {
                    Err(reason) => {
                        tracing::info!(sub = self.sub, %host, port, ?reason, "network (qemu): refused");
                        self.tally.refused();
                        self.wire.rx.push_back(syn);
                    }
                    Ok(stream) => {
                        let mut socket = tcp::Socket::new(
                            tcp::SocketBuffer::new(vec![0; SOCKET_BUFFER]),
                            tcp::SocketBuffer::new(vec![0; SOCKET_BUFFER]),
                        );
                        socket.set_timeout(Some(smoltcp::time::Duration::from_secs(
                            ACK_TIMEOUT.as_secs(),
                        )));
                        if socket
                            .listen(IpListenEndpoint {
                                addr: Some(IpAddress::Ipv4(host)),
                                port,
                            })
                            .is_err()
                        {
                            self.wire.rx.push_back(syn);
                            return;
                        }
                        let handle = self.sockets.add(socket);
                        self.wire.rx.push_back(syn);
                        tracing::info!(sub = self.sub, %host, port, "network (qemu): connected to a host");
                        self.tally.connected();
                        let (read, write) = stream.into_split();
                        let (to_host, to_host_rx) = mpsc::channel(CHANNEL);
                        let (from_host_tx, from_host) = mpsc::channel(CHANNEL);
                        let (reset_host, reset_rx) = oneshot::channel();
                        let permit = Arc::new(permit);
                        let reader = tokio::spawn(read_host(
                            read,
                            from_host_tx,
                            Arc::clone(&self.wake),
                            Arc::clone(&permit),
                        ));
                        let writer = tokio::spawn(write_host(
                            write,
                            to_host_rx,
                            reset_rx,
                            Arc::clone(&self.wake),
                            Arc::clone(&permit),
                        ));
                        self.entries.insert(
                            key,
                            Entry::Open(Conn {
                                handle,
                                to_host: Some(to_host),
                                from_host,
                                leftover: None,
                                host_done: false,
                                guest_fin: false,
                                reset_seen: false,
                                _permit: permit,
                                sent: 0,
                                received: 0,
                                last_bytes: tokio::time::Instant::now(),
                                reset: None,
                                _reader: Task::new(reader.abort_handle()),
                                writer: Some(Task::new(writer.abort_handle())),
                                reset_host: Some(reset_host),
                            }),
                        );
                    }
                }
            }
        }
    }

    /// Ends a connection and logs it. After a close both ways (the guest's
    /// side drained), the writer finishes on its own; else it resets the
    /// destination.
    fn remove(&mut self, key: Key) {
        if let Some(Entry::Open(mut conn)) = self.entries.remove(&key) {
            self.sockets.remove(conn.handle);
            if conn.reset.is_some() || conn.to_host.is_some() {
                conn.reset.get_or_insert("reset");
                if let Some(reset) = conn.reset_host.take() {
                    let _ = reset.send(());
                }
            }
            if let Some(writer) = conn.writer.take() {
                writer.detach();
            }
            let ended = conn.reset.unwrap_or("closed");
            self.tally.bytes(conn.sent, conn.received);
            tracing::info!(
                sub = self.sub,
                host = %key.1.ip(),
                port = key.1.port(),
                sent = conn.sent,
                received = conn.received,
                ended,
                "network (qemu): closed"
            );
        }
    }

    /// Moves bytes between the stack's TCP sockets and the connections,
    /// closes and resets them; whether anything changed.
    fn service(&mut self) -> bool {
        let now = tokio::time::Instant::now();
        let mut changed = false;
        let mut done = Vec::new();
        for (key, entry) in &mut self.entries {
            let Entry::Open(conn) = entry else { continue };
            let socket = self.sockets.get_mut::<tcp::Socket<'_>>(conn.handle);
            if conn.reset.is_some() {
                if !socket.is_open() {
                    done.push(*key);
                }
                continue;
            }
            if socket.state() == tcp::State::Listen {
                // The SYN did not open it, or the guest reset it before it
                // was open (smoltcp listens again then): not a listener for
                // the next SYN to this destination.
                socket.abort();
                conn.reset = Some("not opened");
                done.push(*key);
                continue;
            }
            // smoltcp passes through these states after the guest's FIN;
            // `step` services the sockets after every poll, so none is
            // missed.
            if matches!(
                socket.state(),
                tcp::State::CloseWait
                    | tcp::State::LastAck
                    | tcp::State::Closing
                    | tcp::State::TimeWait
            ) {
                conn.guest_fin = true;
            }
            match conn.pass_to_host(socket, now) {
                ToHost::Unchanged => {}
                ToHost::Changed => changed = true,
                ToHost::Failed => {
                    changed = true;
                    continue;
                }
            }
            if !socket.is_open() {
                // Closed both ways (TIME-WAIT, or CLOSED after the guest
                // acknowledged the relay's FIN): kept until the guest's bytes
                // are passed on. Else reset by the guest (also after its
                // own FIN, also in LAST-ACK or CLOSING) or not acknowledged
                // in time (smoltcp resets it then): the host is reset, and
                // the guest's bytes still in the stack are dropped.
                let clean = conn.guest_fin
                    && !conn.reset_seen
                    && (socket.state() == tcp::State::TimeWait || conn.host_done);
                if !clean {
                    conn.reset = Some("reset by the guest");
                    done.push(*key);
                } else if conn.to_host.is_none() {
                    done.push(*key);
                }
                continue;
            }
            // The destination's bytes, to the guest.
            while !conn.host_done && socket.can_send() {
                let bytes = match conn.leftover.take() {
                    Some(bytes) => bytes,
                    None => match conn.from_host.try_recv() {
                        Ok(FromHost::Bytes(bytes)) => bytes,
                        Ok(FromHost::Failed) => {
                            socket.abort();
                            conn.reset = Some("the host failed");
                            changed = true;
                            break;
                        }
                        Err(TryRecvError::Empty) => break,
                        Err(TryRecvError::Disconnected) => {
                            conn.host_done = true;
                            socket.close();
                            changed = true;
                            break;
                        }
                    },
                };
                let n = socket.send_slice(&bytes).unwrap_or(0);
                conn.received += u64::try_from(n).unwrap_or(u64::MAX);
                conn.last_bytes = now;
                changed = true;
                if n < bytes.len() {
                    conn.leftover = Some(bytes.slice(n..));
                    break;
                }
            }
            if now.duration_since(conn.last_bytes) > IDLE_TIMEOUT {
                socket.abort();
                conn.reset = Some("idle");
                changed = true;
            }
        }
        for key in done {
            self.remove(key);
        }
        changed
    }

    /// Lets smoltcp handle the frames and its timers, then moves the bytes,
    /// until nothing changes.
    ///
    /// `service` runs only here, after a poll: it sees every state a socket
    /// passes through (a FIN's states) and every reset smoltcp sent.
    fn step(&mut self) {
        for _ in 0..16 {
            self.iface
                .poll(smoltcp_now(), &mut self.wire, &mut self.sockets);
            self.note_resets_sent();
            if !self.service() {
                break;
            }
        }
    }

    /// Marks the connections smoltcp reset (the guest did not acknowledge
    /// in time) since the last look at the frames for the guest.
    fn note_resets_sent(&mut self) {
        // At most the frames there are: the tests take them themselves.
        let start = self.tx_seen.min(self.wire.tx.len());
        for frame in &self.wire.tx[start..] {
            if let Some(key) = tcp_reset(frame)
                && let Some(Entry::Open(conn)) = self.entries.get_mut(&key)
            {
                conn.reset_seen = true;
            }
        }
        self.tx_seen = self.wire.tx.len();
    }

    /// When smoltcp next needs a poll, at most [`TICK`] from now.
    fn delay(&mut self) -> Duration {
        self.iface
            .poll_delay(smoltcp_now(), &self.sockets)
            .map_or(TICK, |d| Duration::from_micros(d.total_micros()).min(TICK))
    }

    /// The frames for the guest, as messages of QEMU's stream: one whole
    /// frame each.
    fn take_messages(&mut self) -> Vec<Message> {
        self.tx_seen = 0;
        self.wire
            .tx
            .drain(..)
            .map(|frame| {
                let mut message = Vec::with_capacity(4 + frame.len());
                encode(&frame, &mut message);
                Message::Binary(Bytes::from(message))
            })
            .collect()
    }
}

impl<P: Policy> Drop for Stack<P> {
    /// The WebSocket ended: every connection's destination gets a reset,
    /// as the guest's end is gone.
    fn drop(&mut self) {
        let keys: Vec<Key> = self.entries.keys().copied().collect();
        for key in keys {
            if let Some(Entry::Open(conn)) = self.entries.get_mut(&key) {
                conn.reset.get_or_insert("the WebSocket ended");
            }
            self.remove(key);
        }
    }
}

/// Passes the destination's bytes to the stack until it closes or fails.
async fn read_host(
    mut read: OwnedReadHalf,
    to_stack: mpsc::Sender<FromHost>,
    wake: Arc<Notify>,
    _permit: Arc<StreamPermit>,
) {
    let mut buffer = vec![0u8; CHUNK];
    loop {
        let message = match read.read(&mut buffer).await {
            Ok(0) => break,
            Ok(n) => FromHost::Bytes(Bytes::copy_from_slice(&buffer[..n])),
            Err(_) => FromHost::Failed,
        };
        let failed = matches!(message, FromHost::Failed);
        if to_stack.send(message).await.is_err() || failed {
            break;
        }
        wake.notify_one();
    }
    drop(to_stack);
    wake.notify_one();
}

/// Writes the guest's bytes to the destination; shuts down its side when
/// the guest closed its own. It resets it when `reset` says so (the reader
/// is gone by then, so the connection closes with a reset), when a write
/// fails or the destination takes nothing for [`IDLE_TIMEOUT`], and when
/// it has not finished [`DRAIN_TIMEOUT`] after the stack let go of the
/// connection (`reset` dropped). `_permit` counts the connection in the
/// relay's limits until then: the destination's socket is open until the
/// writer ends.
async fn write_host(
    mut write: OwnedWriteHalf,
    mut from_stack: mpsc::Receiver<Bytes>,
    reset: oneshot::Receiver<()>,
    wake: Arc<Notify>,
    _permit: Arc<StreamPermit>,
) {
    let reset = async move {
        // Dropped without a word: the connection closed both ways, and
        // the writer has DRAIN_TIMEOUT to finish.
        if reset.await.is_err() {
            tokio::time::sleep(DRAIN_TIMEOUT).await;
        }
    };
    // The reset first: the stack drops the queue to the writer as it
    // sends the reset, and the queue's end alone is a close.
    let reset_now = tokio::select! {
        biased;
        () = reset => true,
        failed = copy_to_host(&mut write, &mut from_stack, &wake) => failed,
    };
    if reset_now {
        let _ = write.as_ref().set_zero_linger();
        // Dropped, the half would send a FIN first.
        write.forget();
    }
}

/// [`write_host`]'s copying; whether it failed (a write failed, or the
/// destination took nothing for [`IDLE_TIMEOUT`]).
async fn copy_to_host(
    write: &mut OwnedWriteHalf,
    from_stack: &mut mpsc::Receiver<Bytes>,
    wake: &Notify,
) -> bool {
    while let Some(bytes) = from_stack.recv().await {
        // Room in the queue: the stack can take more from the guest.
        wake.notify_one();
        if !matches!(
            tokio::time::timeout(IDLE_TIMEOUT, write.write_all(&bytes)).await,
            Ok(Ok(()))
        ) {
            from_stack.close();
            wake.notify_one();
            return true;
        }
    }
    !matches!(
        tokio::time::timeout(IDLE_TIMEOUT, write.shutdown()).await,
        Ok(Ok(()))
    )
}

/// Serves one WebSocket as QEMU's socket netdev until the page closes it,
/// it fails, it breaks QEMU's framing, or the owner's time ends
/// ([`Owner::expires`]). `admission` is given back at the end.
pub async fn serve_qemu<P: Policy>(
    socket: WebSocket,
    relay: Arc<Relay<P>>,
    owner: Owner,
    admission: Admission,
) {
    let (sink, mut incoming) = socket.split();
    let (out, outgoing) = mpsc::channel::<Message>(OUT_QUEUE);
    let mut writer = spawn_writer(sink, outgoing);
    let (events_tx, mut events) = mpsc::unbounded_channel();
    let wake = Arc::new(Notify::new());
    let now = relay.now;
    let mut stack = Stack::new(relay, owner.label.clone(), events_tx, Arc::clone(&wake));
    let mut reassembler = Reassembler::default();
    let mut frames = Vec::new();

    let expiry = owner.expiry(now());
    tokio::pin!(expiry);
    let mut close: Option<CloseFrame> = None;
    let mut writer_done = false;
    let since = std::time::Instant::now();
    tracing::info!(sub = owner.label, "network (qemu): connected");
    'serve: loop {
        let delay = stack.delay();
        tokio::select! {
            () = &mut expiry => {
                tracing::info!(sub = owner.label, "network (qemu): the session ended");
                close = Some(CloseFrame { code: 1008, reason: "session expired".into() });
                break;
            }
            // The page read nothing for the writer's timeout, or is gone.
            _ = &mut writer => {
                writer_done = true;
                break;
            }
            message = incoming.next() => {
                let Some(Ok(message)) = message else { break };
                match message {
                    Message::Binary(bytes) => {
                        if let Err(e) = reassembler.push(&bytes, &mut frames) {
                            tracing::info!(sub = owner.label, error = %e, "network (qemu): not QEMU's stream");
                            close = Some(CloseFrame { code: 1002, reason: "not QEMU's stream".into() });
                            break;
                        }
                        for frame in frames.drain(..) {
                            stack.on_frame(frame);
                        }
                    }
                    Message::Ping(_) | Message::Pong(_) => {}
                    Message::Text(_) => {
                        close = Some(CloseFrame { code: 1003, reason: "binary only".into() });
                        break;
                    }
                    Message::Close(_) => break,
                }
            }
            Some(event) = events.recv() => stack.on_event(event),
            () = wake.notified() => {}
            () = tokio::time::sleep(delay) => {}
        }
        stack.step();
        for message in stack.take_messages() {
            if out.send(message).await.is_err() {
                break 'serve;
            }
        }
    }
    // The connections still open end with the stack, and count.
    let tally = Arc::clone(&stack.tally);
    drop(stack);
    if let Some(frame) = close {
        let _ = out.try_send(Message::Close(Some(frame)));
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
    tally.log(&owner.label, since, true);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy::{Everything, PublicPolicy};
    use crate::relay::tests::relay;

    fn stream(frames: &[&[u8]]) -> Vec<u8> {
        let mut bytes = Vec::new();
        for frame in frames {
            encode(frame, &mut bytes);
        }
        bytes
    }

    #[test]
    fn frames_in_one_message() {
        let mut reassembler = Reassembler::default();
        let mut frames = Vec::new();
        reassembler
            .push(&stream(&[b"one", b"two!", &[7; 1514]]), &mut frames)
            .unwrap();
        assert_eq!(
            frames,
            vec![b"one".to_vec(), b"two!".to_vec(), vec![7; 1514]]
        );
        assert_eq!(reassembler.buffer, Vec::<u8>::new());
    }

    #[test]
    fn frames_across_messages() {
        let bytes = stream(&[b"first frame", &[1; 3000], b"x"]);
        // Every cut: in the length, in a frame, between frames; and a byte
        // at a time.
        for cut in 1..bytes.len() {
            let mut reassembler = Reassembler::default();
            let mut frames = Vec::new();
            reassembler.push(&bytes[..cut], &mut frames).unwrap();
            reassembler.push(&bytes[cut..], &mut frames).unwrap();
            assert_eq!(frames.len(), 3, "{cut}");
            assert_eq!(frames[1], vec![1; 3000]);
            assert_eq!(frames[2], b"x");
        }
        let mut reassembler = Reassembler::default();
        let mut frames = Vec::new();
        for byte in &bytes {
            reassembler
                .push(std::slice::from_ref(byte), &mut frames)
                .unwrap();
        }
        assert_eq!(frames.len(), 3);
        assert_eq!(reassembler.buffer, Vec::<u8>::new());
    }

    #[test]
    fn framing_violations() {
        let mut frames = Vec::new();
        assert_eq!(
            Reassembler::default().push(&[0, 0, 0, 0], &mut frames),
            Err(FramingError::Size(0))
        );
        let too_long = u32::try_from(MAX_FRAME + 1).unwrap().to_be_bytes();
        assert_eq!(
            Reassembler::default().push(&too_long, &mut frames),
            Err(FramingError::Size(MAX_FRAME + 1))
        );
        // The largest frame is fine, in pieces too.
        let mut reassembler = Reassembler::default();
        let largest = stream(&[&vec![0; MAX_FRAME]]);
        for piece in largest.chunks(1000) {
            reassembler.push(piece, &mut frames).unwrap();
        }
        assert_eq!(frames.len(), 1);
        // A violation after good frames.
        let mut bytes = stream(&[b"ok"]);
        bytes.extend_from_slice(&[0xff, 0xff, 0xff, 0xff]);
        assert!(Reassembler::default().push(&bytes, &mut frames).is_err());
    }

    fn query(id: u16, name: &str, kind: u16) -> Vec<u8> {
        let mut bytes = vec![0; 12];
        bytes[0..2].copy_from_slice(&id.to_be_bytes());
        bytes[2] = 0x01; // RD
        bytes[5] = 1; // one question
        for label in name.split('.') {
            bytes.push(u8::try_from(label.len()).unwrap());
            bytes.extend_from_slice(label.as_bytes());
        }
        bytes.push(0);
        bytes.extend_from_slice(&kind.to_be_bytes());
        bytes.extend_from_slice(&1u16.to_be_bytes());
        bytes
    }

    async fn found(name: String) -> Lookup {
        assert_eq!(name, "example.com");
        Lookup::Found(vec![Ipv4Addr::new(93, 184, 215, 14)])
    }

    #[tokio::test]
    async fn dns_answers() {
        let q = query(0x1234, "Example.COM", 1);
        let answer = dns_answer(&q, found).await.unwrap();
        assert_eq!(&answer[0..2], &[0x12, 0x34]);
        // QR, RD, RA; NOERROR; one question, one answer.
        assert_eq!(&answer[2..4], &[0x81, 0x80]);
        assert_eq!(&answer[4..12], &[0, 1, 0, 1, 0, 0, 0, 0]);
        assert_eq!(&answer[12..q.len()], &q[12..]);
        assert_eq!(
            &answer[q.len()..],
            &[0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 93, 184, 215, 14]
        );

        // AAAA: empty, without a lookup.
        let answer = dns_answer(&query(1, "example.com", 28), |_| async {
            panic!("looked up")
        })
        .await
        .unwrap();
        assert_eq!(answer[3] & 0x0f, 0);
        assert_eq!(&answer[6..8], &[0, 0]);

        for (lookup, rcode) in [(Lookup::NotFound, 3), (Lookup::Failed, 2)] {
            let answer = dns_answer(&query(1, "example.com", 1), |_| async { lookup })
                .await
                .unwrap();
            assert_eq!(answer[3] & 0x0f, rcode);
            assert_eq!(&answer[6..8], &[0, 0]);
        }

        // A name the relay does not look up.
        let answer = dns_answer(&query(1, "a b.example", 1), |_| async {
            panic!("looked up")
        })
        .await
        .unwrap();
        assert_eq!(answer[3] & 0x0f, 3);

        // Another class, two questions, another opcode: REFUSED.
        let mut chaos = query(1, "example.com", 1);
        let len = chaos.len();
        chaos[len - 1] = 3;
        let mut two = query(1, "example.com", 1);
        two[5] = 2;
        let mut status = query(1, "example.com", 1);
        status[2] |= 0x10;
        for q in [chaos, two, status] {
            let answer = dns_answer(&q, |_| async { panic!("looked up") })
                .await
                .unwrap();
            assert_eq!(answer[3] & 0x0f, 5);
            assert_eq!(&answer[4..6], &[0, 0]);
        }

        // A response, or no DNS message: nothing.
        let mut response = query(1, "example.com", 1);
        response[2] |= 0x80;
        assert_eq!(dns_answer(&response, |_| async { panic!() }).await, None);
        assert_eq!(dns_answer(&[1, 2, 3], |_| async { panic!() }).await, None);
    }

    fn dhcp(
        kind: DhcpMessageType,
        requested: Option<Ipv4Addr>,
        server: Option<Ipv4Addr>,
    ) -> Vec<u8> {
        let request = DhcpRepr {
            message_type: kind,
            transaction_id: 0xabcd,
            secs: 0,
            client_hardware_address: EthernetAddress([0x52, 0x54, 0, 0x12, 0x34, 0x56]),
            client_ip: Ipv4Addr::UNSPECIFIED,
            your_ip: Ipv4Addr::UNSPECIFIED,
            server_ip: Ipv4Addr::UNSPECIFIED,
            router: None,
            subnet_mask: None,
            relay_agent_ip: Ipv4Addr::UNSPECIFIED,
            broadcast: false,
            requested_ip: requested,
            client_identifier: None,
            server_identifier: server,
            parameter_request_list: None,
            dns_servers: None,
            max_size: None,
            lease_duration: None,
            renew_duration: None,
            rebind_duration: None,
            additional_options: &[],
        };
        let mut bytes = vec![0; request.buffer_len()];
        request
            .emit(&mut DhcpPacket::new_unchecked(&mut bytes[..]))
            .unwrap();
        bytes
    }

    #[test]
    fn dhcp_answers() {
        let offer = dhcp_answer(&dhcp(DhcpMessageType::Discover, None, None)).unwrap();
        let packet = DhcpPacket::new_checked(&offer[..]).unwrap();
        let offer = DhcpRepr::parse(&packet).unwrap();
        assert_eq!(offer.message_type, DhcpMessageType::Offer);
        assert_eq!(offer.transaction_id, 0xabcd);
        assert_eq!(offer.your_ip, GUEST);
        assert_eq!(offer.router, Some(ROUTER));
        assert_eq!(offer.subnet_mask, Some(Ipv4Addr::new(255, 255, 255, 0)));
        assert_eq!(offer.server_identifier, Some(ROUTER));
        assert_eq!(offer.dns_servers.unwrap().as_slice(), &[DNS]);
        assert_eq!(offer.lease_duration, Some(LEASE));

        // Selecting (after an offer), init-reboot (a guest that kept its
        // lease across WebSocket connections, no discover) and renewing
        // (`ciaddr` alone).
        let mut renew = dhcp(DhcpMessageType::Request, None, None);
        DhcpPacket::new_unchecked(&mut renew[..]).set_client_ip(GUEST);
        for request in [
            dhcp(DhcpMessageType::Request, Some(GUEST), Some(ROUTER)),
            dhcp(DhcpMessageType::Request, Some(GUEST), None),
            renew,
        ] {
            let ack = dhcp_answer(&request).unwrap();
            let packet = DhcpPacket::new_checked(&ack[..]).unwrap();
            let ack = DhcpRepr::parse(&packet).unwrap();
            assert_eq!(ack.message_type, DhcpMessageType::Ack);
            assert_eq!(ack.your_ip, GUEST);
        }
        // The renewal's acknowledgement has its `ciaddr`.
        let mut renew = dhcp(DhcpMessageType::Request, None, None);
        DhcpPacket::new_unchecked(&mut renew[..]).set_client_ip(GUEST);
        let ack = dhcp_answer(&renew).unwrap();
        let packet = DhcpPacket::new_checked(&ack[..]).unwrap();
        assert_eq!(DhcpRepr::parse(&packet).unwrap().client_ip, GUEST);

        let other = Ipv4Addr::new(10, 0, 2, 16);
        let nak = dhcp_answer(&dhcp(DhcpMessageType::Request, Some(other), None)).unwrap();
        let packet = DhcpPacket::new_checked(&nak[..]).unwrap();
        let nak = DhcpRepr::parse(&packet).unwrap();
        assert_eq!(nak.message_type, DhcpMessageType::Nak);
        assert_eq!(nak.your_ip, Ipv4Addr::UNSPECIFIED);

        // Another server's offer was taken; a release.
        assert!(dhcp_answer(&dhcp(DhcpMessageType::Request, Some(GUEST), Some(other))).is_none());
        assert!(dhcp_answer(&dhcp(DhcpMessageType::Release, None, None)).is_none());
    }

    const GUEST_MAC: EthernetAddress = EthernetAddress([0x52, 0x54, 0, 0x12, 0x34, 0x56]);

    fn from_guest(ethertype: EthernetProtocol, payload: &[u8]) -> Vec<u8> {
        let ethernet = EthernetRepr {
            src_addr: GUEST_MAC,
            dst_addr: ROUTER_MAC,
            ethertype,
        };
        let mut bytes = vec![0; ethernet.buffer_len() + payload.len()];
        let mut frame = EthernetFrame::new_unchecked(&mut bytes[..]);
        ethernet.emit(&mut frame);
        frame.payload_mut().copy_from_slice(payload);
        bytes
    }

    fn arp_request(target: Ipv4Addr) -> Vec<u8> {
        let arp = ArpRepr::EthernetIpv4 {
            operation: ArpOperation::Request,
            source_hardware_addr: GUEST_MAC,
            source_protocol_addr: GUEST,
            target_hardware_addr: EthernetAddress([0; 6]),
            target_protocol_addr: target,
        };
        let mut bytes = vec![0; arp.buffer_len()];
        arp.emit(&mut ArpPacket::new_unchecked(&mut bytes[..]));
        from_guest(EthernetProtocol::Arp, &bytes)
    }

    fn ping(to: Ipv4Addr) -> Vec<u8> {
        let caps = ChecksumCapabilities::default();
        let icmp = smoltcp::wire::Icmpv4Repr::EchoRequest {
            ident: 1,
            seq_no: 2,
            data: b"ping",
        };
        let ip = Ipv4Repr {
            src_addr: GUEST,
            dst_addr: to,
            next_header: IpProtocol::Icmp,
            payload_len: 8 + 4,
            hop_limit: 64,
        };
        let mut bytes = vec![0; ip.buffer_len() + ip.payload_len];
        let mut packet = Ipv4Packet::new_unchecked(&mut bytes[..]);
        ip.emit(&mut packet, &caps);
        icmp.emit(
            &mut smoltcp::wire::Icmpv4Packet::new_unchecked(packet.payload_mut()),
            &caps,
        );
        from_guest(EthernetProtocol::Ipv4, &bytes)
    }

    /// The router answers ARP and pings for its own addresses only.
    #[tokio::test]
    async fn the_router() {
        let relay = Arc::new(relay(PublicPolicy::default()));
        let (events, _events) = mpsc::unbounded_channel();
        let mut stack = Stack::new(relay, "someone".into(), events, Arc::new(Notify::new()));
        stack.on_frame(arp_request(ROUTER));
        stack.on_frame(arp_request(Ipv4Addr::new(10, 0, 2, 99)));
        stack.on_frame(ping(ROUTER));
        stack.on_frame(ping(Ipv4Addr::new(1, 1, 1, 1)));
        stack.step();
        let frames = std::mem::take(&mut stack.wire.tx);
        assert_eq!(frames.len(), 2, "{frames:?}");

        let reply = EthernetFrame::new_checked(&frames[0][..]).unwrap();
        assert_eq!(reply.dst_addr(), GUEST_MAC);
        let arp = ArpRepr::parse(&ArpPacket::new_checked(reply.payload()).unwrap()).unwrap();
        let ArpRepr::EthernetIpv4 {
            operation,
            source_hardware_addr,
            source_protocol_addr,
            ..
        } = arp
        else {
            panic!("{arp:?}");
        };
        assert_eq!(operation, ArpOperation::Reply);
        assert_eq!(source_hardware_addr, ROUTER_MAC);
        assert_eq!(source_protocol_addr, ROUTER);

        let caps = ChecksumCapabilities::default();
        let reply = EthernetFrame::new_checked(&frames[1][..]).unwrap();
        let packet = Ipv4Packet::new_checked(reply.payload()).unwrap();
        let ip = Ipv4Repr::parse(&packet, &caps).unwrap();
        assert_eq!((ip.src_addr, ip.dst_addr), (ROUTER, GUEST));
        let icmp = smoltcp::wire::Icmpv4Repr::parse(
            &smoltcp::wire::Icmpv4Packet::new_checked(packet.payload()).unwrap(),
            &caps,
        )
        .unwrap();
        assert_eq!(
            icmp,
            smoltcp::wire::Icmpv4Repr::EchoReply {
                ident: 1,
                seq_no: 2,
                data: b"ping",
            }
        );
    }

    #[test]
    fn frames_dropped() {
        let guest = EthernetAddress([0x52, 0x54, 0, 0x12, 0x34, 0x56]);
        let frame = |src: Ipv4Addr, dst: Ipv4Addr, port: u16| {
            let mut frame = udp_frame(
                guest,
                SocketAddrV4::new(src, 4000),
                SocketAddrV4::new(dst, port),
                b"x",
            );
            // From the guest: swap the MAC addresses.
            frame[0..6].copy_from_slice(&ROUTER_MAC.0);
            frame[6..12].copy_from_slice(&guest.0);
            frame
        };
        assert!(matches!(
            classify(&frame(GUEST, DNS, 53)),
            Some(Frame::Dns { .. })
        ));
        // UDP elsewhere, DNS from another source.
        assert!(classify(&frame(GUEST, Ipv4Addr::new(1, 1, 1, 1), 53)).is_none());
        assert!(classify(&frame(GUEST, DNS, 54)).is_none());
        assert!(classify(&frame(Ipv4Addr::new(10, 0, 2, 16), DNS, 53)).is_none());
        // IPv6.
        let mut ipv6 = frame(GUEST, DNS, 53);
        ipv6[12..14].copy_from_slice(&[0x86, 0xdd]);
        assert!(classify(&ipv6).is_none());
        // RARP: QEMU announces the guest after a resume.
        assert!(classify(&from_guest(EthernetProtocol::Unknown(0x8035), &[0; 28])).is_none());
        // Too short for Ethernet.
        assert!(classify(&[0; 10]).is_none());
        // A renewal, unicast to the router.
        let mut renew = udp_frame(
            guest,
            SocketAddrV4::new(GUEST, DHCP_CLIENT_PORT),
            SocketAddrV4::new(ROUTER, DHCP_SERVER_PORT),
            b"x",
        );
        renew[0..6].copy_from_slice(&ROUTER_MAC.0);
        renew[6..12].copy_from_slice(&guest.0);
        assert!(matches!(classify(&renew), Some(Frame::Dhcp(_))));
    }

    /// A TCP segment from the guest's `port` to `to`.
    fn segment(
        port: u16,
        to: SocketAddrV4,
        control: TcpControl,
        seq: u32,
        ack: Option<u32>,
    ) -> Vec<u8> {
        segment_with(port, to, control, seq, ack, &[])
    }

    /// A TCP segment from the guest's `port` to `to` with `payload`.
    fn segment_with(
        port: u16,
        to: SocketAddrV4,
        control: TcpControl,
        seq: u32,
        ack: Option<u32>,
        payload: &[u8],
    ) -> Vec<u8> {
        let caps = ChecksumCapabilities::default();
        let tcp = TcpRepr {
            src_port: port,
            dst_port: to.port(),
            control,
            seq_number: smoltcp::wire::TcpSeqNumber(i32::from_ne_bytes(seq.to_ne_bytes())),
            ack_number: ack
                .map(|a| smoltcp::wire::TcpSeqNumber(i32::from_ne_bytes(a.to_ne_bytes()))),
            window_len: 64240,
            window_scale: None,
            max_seg_size: None,
            sack_permitted: false,
            sack_ranges: [None; 3],
            timestamp: None,
            payload,
        };
        let ip = Ipv4Repr {
            src_addr: GUEST,
            dst_addr: *to.ip(),
            next_header: IpProtocol::Tcp,
            payload_len: tcp.buffer_len(),
            hop_limit: 64,
        };
        let mut bytes = vec![0; ip.buffer_len() + ip.payload_len];
        let mut packet = Ipv4Packet::new_unchecked(&mut bytes[..]);
        ip.emit(&mut packet, &caps);
        tcp.emit(
            &mut TcpPacket::new_unchecked(packet.payload_mut()),
            &IpAddress::Ipv4(GUEST),
            &IpAddress::Ipv4(*to.ip()),
            &caps,
        );
        from_guest(EthernetProtocol::Ipv4, &bytes)
    }

    /// The TCP segments in `frames` to the guest: its port, the flags SYN,
    /// ACK and RST, and the sequence number.
    fn segments_to_guest(frames: &[Vec<u8>]) -> Vec<(u16, bool, bool, bool, u32)> {
        frames
            .iter()
            .filter_map(|frame| {
                let ethernet = EthernetFrame::new_checked(&frame[..]).ok()?;
                let packet = Ipv4Packet::new_checked(ethernet.payload()).ok()?;
                if packet.next_header() != IpProtocol::Tcp || packet.dst_addr() != GUEST {
                    return None;
                }
                let tcp = TcpPacket::new_checked(packet.payload()).ok()?;
                Some((
                    tcp.dst_port(),
                    tcp.syn(),
                    tcp.ack(),
                    tcp.rst(),
                    u32::from_ne_bytes(tcp.seq_number().0.to_ne_bytes()),
                ))
            })
            .collect()
    }

    /// A stack whose policy allows loopback, its events, and a host on
    /// loopback whose accepted connections arrive on the receiver.
    async fn stack_and_host() -> (
        Stack<PublicPolicy>,
        mpsc::UnboundedReceiver<Event>,
        Arc<Notify>,
        SocketAddrV4,
        mpsc::UnboundedReceiver<TcpStream>,
    ) {
        let policy = PublicPolicy {
            allowed_cidrs: vec!["127.0.0.0/8".parse().unwrap()],
            ..PublicPolicy::default()
        };
        let relay = Arc::new(relay(policy));
        let (events, events_rx) = mpsc::unbounded_channel();
        let wake = Arc::new(Notify::new());
        let stack = Stack::new(relay, "someone".into(), events, Arc::clone(&wake));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let SocketAddr::V4(host) = listener.local_addr().unwrap() else {
            panic!("IPv4");
        };
        let (accepted, accepted_rx) = mpsc::unbounded_channel();
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let _ = accepted.send(stream);
            }
        });
        (stack, events_rx, wake, host, accepted_rx)
    }

    /// Sends the guest's SYN from `port` to `host`, lets the relay connect,
    /// and returns the SYN-ACK's sequence number and the host's end.
    async fn open(
        stack: &mut Stack<PublicPolicy>,
        events: &mut mpsc::UnboundedReceiver<Event>,
        accepted: &mut mpsc::UnboundedReceiver<TcpStream>,
        port: u16,
        host: SocketAddrV4,
    ) -> (u32, TcpStream) {
        stack.on_frame(segment(port, host, TcpControl::Syn, 1000, None));
        assert!(matches!(
            stack.entries.get(&(SocketAddrV4::new(GUEST, port), host)),
            Some(Entry::Pending { .. })
        ));
        let event = tokio::time::timeout(Duration::from_secs(10), events.recv())
            .await
            .unwrap()
            .unwrap();
        stack.on_event(event);
        stack.step();
        let segments = segments_to_guest(&std::mem::take(&mut stack.wire.tx));
        let syn_ack = segments
            .iter()
            .find(|s| s.0 == port && s.1 && s.2)
            .unwrap_or_else(|| panic!("no SYN-ACK to {port}: {segments:?}"));
        let stream = tokio::time::timeout(Duration::from_secs(10), accepted.recv())
            .await
            .unwrap()
            .unwrap();
        (syn_ack.4, stream)
    }

    /// The host's end sees a reset.
    async fn reset_seen(mut stream: TcpStream) {
        use tokio::io::AsyncReadExt as _;
        let mut buffer = [0; 16];
        let read = tokio::time::timeout(Duration::from_secs(10), stream.read(&mut buffer))
            .await
            .expect("an answer in time");
        assert_eq!(
            read.map_err(|e| e.kind()),
            Err(std::io::ErrorKind::ConnectionReset)
        );
    }

    /// Steps the stack whenever a connection's task wakes it, until a
    /// reset goes to the guest's `port`.
    async fn reset_to_guest(stack: &mut Stack<PublicPolicy>, wake: &Notify, port: u16) {
        for _ in 0..50 {
            stack.step();
            let segments = segments_to_guest(&std::mem::take(&mut stack.wire.tx));
            if segments.iter().any(|s| s.0 == port && s.3) {
                return;
            }
            let _ = tokio::time::timeout(Duration::from_millis(200), wake.notified()).await;
        }
        panic!("no reset to the guest's {port}");
    }

    /// Port 0 and the ports the policy refuses get no connection, also
    /// when the policy's `allows` says yes to everything.
    #[tokio::test]
    async fn ports_whatever_the_policy() {
        let relay = Arc::new(relay(Everything { denied_port: 25 }));
        let (events, _events) = mpsc::unbounded_channel();
        let mut stack = Stack::new(relay, "someone".into(), events, Arc::new(Notify::new()));
        for port in [0, 25] {
            let host = SocketAddrV4::new(Ipv4Addr::LOCALHOST, port);
            stack.on_frame(segment(1000, host, TcpControl::Syn, 1, None));
            assert!(
                stack.entries.is_empty(),
                "a connection to {host}: {:?}",
                stack.entries.keys().collect::<Vec<_>>()
            );
        }
        // A port the policy allows connects.
        let host = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 80);
        stack.on_frame(segment(1000, host, TcpControl::Syn, 1, None));
        assert_eq!(stack.entries.len(), 1);
    }

    #[tokio::test]
    async fn bad_segments_connect_nowhere() {
        let host = SocketAddrV4::new(Ipv4Addr::new(93, 184, 215, 14), 80);
        let mut syn_fin = segment(1000, host, TcpControl::Syn, 1, None);
        {
            let mut ethernet = EthernetFrame::new_unchecked(&mut syn_fin[..]);
            let mut packet = Ipv4Packet::new_unchecked(ethernet.payload_mut());
            let mut tcp = TcpPacket::new_unchecked(packet.payload_mut());
            tcp.set_fin(true);
            tcp.fill_checksum(&IpAddress::Ipv4(GUEST), &IpAddress::Ipv4(*host.ip()));
        }
        assert!(classify(&syn_fin).is_none());
        let mut bad_checksum = segment(1000, host, TcpControl::Syn, 1, None);
        let last = bad_checksum.len() - 1;
        bad_checksum[last] ^= 0xff;
        assert!(classify(&bad_checksum).is_none());
        assert!(matches!(
            classify(&segment(1000, host, TcpControl::Syn, 1, None)),
            Some(Frame::Syn(_))
        ));
    }

    /// A guest that resets its connection before it is open (smoltcp's
    /// socket listens again then) leaves no listener: the host's end is
    /// reset, and the next SYN to the same destination is a connection of
    /// its own.
    #[tokio::test]
    async fn no_listener_left_behind() {
        let (mut stack, mut events, _wake, host, mut accepted) = stack_and_host().await;
        let (_, stream) = open(&mut stack, &mut events, &mut accepted, 1000, host).await;
        stack.on_frame(segment(1000, host, TcpControl::Rst, 1001, None));
        stack.step();
        assert!(stack.entries.is_empty());
        reset_seen(stream).await;

        let (_, _stream) = open(&mut stack, &mut events, &mut accepted, 1001, host).await;
        assert_eq!(stack.entries.len(), 1);
    }

    /// A reset either way reaches the other side.
    #[tokio::test]
    async fn resets_both_ways() {
        let (mut stack, mut events, wake, host, mut accepted) = stack_and_host().await;

        // The host resets: the guest gets a reset.
        let (seq, stream) = open(&mut stack, &mut events, &mut accepted, 2000, host).await;
        stack.on_frame(segment(2000, host, TcpControl::None, 1001, Some(seq + 1)));
        stack.step();
        stream.set_zero_linger().unwrap();
        drop(stream);
        reset_to_guest(&mut stack, &wake, 2000).await;

        // The guest resets: the host gets a reset.
        let (seq, stream) = open(&mut stack, &mut events, &mut accepted, 2001, host).await;
        stack.on_frame(segment(2001, host, TcpControl::None, 1001, Some(seq + 1)));
        stack.step();
        stack.on_frame(segment(2001, host, TcpControl::Rst, 1001, None));
        stack.step();
        reset_seen(stream).await;
    }

    /// A connection without a byte for [`IDLE_TIMEOUT`] is reset both ways.
    #[tokio::test]
    async fn idle_connections() {
        let (mut stack, mut events, wake, host, mut accepted) = stack_and_host().await;
        let (seq, stream) = open(&mut stack, &mut events, &mut accepted, 3000, host).await;
        stack.on_frame(segment(3000, host, TcpControl::None, 1001, Some(seq + 1)));
        stack.step();
        tokio::time::pause();
        tokio::time::advance(IDLE_TIMEOUT + Duration::from_secs(1)).await;
        tokio::time::resume();
        reset_to_guest(&mut stack, &wake, 3000).await;
        stack.step();
        assert!(stack.entries.is_empty());
        reset_seen(stream).await;
    }

    /// After a new WebSocket, the guest's old connections are strays: a
    /// reset, without connecting anywhere.
    #[test]
    fn stray_segments() {
        let relay = Arc::new(relay(PublicPolicy::default()));
        let (events, _events) = mpsc::unbounded_channel();
        let mut stack = Stack::new(relay, "someone".into(), events, Arc::new(Notify::new()));
        let host = SocketAddrV4::new(Ipv4Addr::new(93, 184, 215, 14), 443);
        stack.on_frame(segment(4000, host, TcpControl::None, 77, Some(99)));
        stack.on_frame(segment(4001, host, TcpControl::Fin, 77, Some(99)));
        stack.step();
        assert!(stack.entries.is_empty());
        let segments = segments_to_guest(&stack.wire.tx);
        for port in [4000, 4001] {
            assert!(
                segments.iter().any(|s| s.0 == port && s.3),
                "{port}: {segments:?}"
            );
        }
    }

    /// One whole frame per message to the page.
    #[test]
    fn a_frame_per_message() {
        let relay = Arc::new(relay(PublicPolicy::default()));
        let (events, _events) = mpsc::unbounded_channel();
        let mut stack = Stack::new(relay, "someone".into(), events, Arc::new(Notify::new()));
        stack.wire.tx = vec![vec![1; 60], vec![2; 1514], vec![3; 70]];
        let messages = stack.take_messages();
        assert_eq!(messages.len(), 3);
        for (message, len) in messages.iter().zip([60u8, 0, 70]) {
            let Message::Binary(bytes) = message else {
                panic!("binary");
            };
            let mut frames = Vec::new();
            let mut reassembler = Reassembler::default();
            reassembler.push(bytes, &mut frames).unwrap();
            assert_eq!(frames.len(), 1);
            assert_eq!(reassembler.buffer, Vec::<u8>::new());
            if len > 0 {
                assert_eq!(frames[0].len(), usize::from(len));
            }
        }
    }

    /// The WebSocket ends: every host gets a reset, not a clean close.
    #[tokio::test]
    async fn a_websocket_ends() {
        let (mut stack, mut events, _wake, host, mut accepted) = stack_and_host().await;
        let (seq, stream) = open(&mut stack, &mut events, &mut accepted, 5000, host).await;
        stack.on_frame(segment(5000, host, TcpControl::None, 1001, Some(seq + 1)));
        stack.step();
        drop(stack);
        reset_seen(stream).await;
    }

    /// A writer that still has bytes for a host that reads nothing holds
    /// the connection's place in the limits until it ends: by the host
    /// taking them, or by a reset [`DRAIN_TIMEOUT`] after the stack let go.
    #[tokio::test]
    async fn the_permit_until_the_writer_ends() {
        let relay = Arc::new(relay(PublicPolicy::default()));
        let host = tokio::net::TcpSocket::new_v4().unwrap();
        host.set_recv_buffer_size(4096).unwrap();
        host.bind("127.0.0.1:0".parse().unwrap()).unwrap();
        let address = host.local_addr().unwrap();
        let listener = host.listen(1).unwrap();
        let client = tokio::net::TcpSocket::new_v4().unwrap();
        client.set_send_buffer_size(4096).unwrap();
        let (stream, accepted) = tokio::join!(client.connect(address), listener.accept());
        let (_read, write) = stream.unwrap().into_split();
        let _host = accepted.unwrap();

        let (to_host, from_stack) = mpsc::channel(CHANNEL);
        let (reset, reset_rx) = oneshot::channel::<()>();
        let permit = Arc::new(relay.stream("someone").unwrap());
        let writer = tokio::spawn(write_host(
            write,
            from_stack,
            reset_rx,
            Arc::new(Notify::new()),
            permit,
        ));
        // More than the sockets' buffers: the writer waits on the host.
        loop {
            let sent = tokio::time::timeout(
                Duration::from_millis(200),
                to_host.send(Bytes::from(vec![0; CHUNK])),
            )
            .await;
            if sent.is_err() {
                break;
            }
        }
        // The stack lets go of the connection, closed both ways.
        drop(to_host);
        drop(reset);
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(relay.streams_of("someone"), 1);
        assert!(!writer.is_finished());

        tokio::time::pause();
        tokio::time::advance(DRAIN_TIMEOUT + Duration::from_secs(1)).await;
        tokio::time::resume();
        tokio::time::timeout(Duration::from_secs(10), writer)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(relay.streams_of("someone"), 0);
    }

    /// The state of the stack's socket for the guest's `port` to `host`.
    fn state(stack: &Stack<PublicPolicy>, port: u16, host: SocketAddrV4) -> Option<tcp::State> {
        match stack.entries.get(&(SocketAddrV4::new(GUEST, port), host)) {
            Some(Entry::Open(conn)) => {
                Some(stack.sockets.get::<tcp::Socket<'_>>(conn.handle).state())
            }
            _ => None,
        }
    }

    /// A guest that closes its side at once keeps the connection's place
    /// while the host's side is open: the writer is done, the reader not.
    #[tokio::test]
    async fn a_half_close_keeps_the_permit() {
        use tokio::io::AsyncReadExt as _;
        let (mut stack, mut events, wake, host, mut accepted) = stack_and_host().await;
        let (seq, mut stream) = open(&mut stack, &mut events, &mut accepted, 6000, host).await;
        stack.on_frame(segment(6000, host, TcpControl::None, 1001, Some(seq + 1)));
        stack.step();
        stack.on_frame(segment(6000, host, TcpControl::Fin, 1001, Some(seq + 1)));
        stack.step();
        let mut buffer = [0; 16];
        let read = tokio::time::timeout(Duration::from_secs(10), stream.read(&mut buffer))
            .await
            .unwrap();
        assert_eq!(read.unwrap(), 0, "the guest's FIN");
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(stack.relay.streams_of("someone"), 1);

        // The host closes too: the relay's FIN, which the guest acknowledges.
        drop(stream);
        for _ in 0..50 {
            stack.step();
            if state(&stack, 6000, host) == Some(tcp::State::LastAck) {
                break;
            }
            let _ = tokio::time::timeout(Duration::from_millis(200), wake.notified()).await;
        }
        assert_eq!(state(&stack, 6000, host), Some(tcp::State::LastAck));
        stack.on_frame(segment(6000, host, TcpControl::None, 1002, Some(seq + 2)));
        stack.step();
        assert!(stack.entries.is_empty());
        for _ in 0..50 {
            if stack.relay.streams_of("someone") == 0 {
                return;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        panic!("the place is still held");
    }

    /// A close both ways while the guest's bytes still wait in smoltcp
    /// (the host is slow) passes them all on before the connection goes.
    #[tokio::test]
    async fn bytes_after_a_close_both_ways() {
        let (mut stack, mut events, _wake, host, mut accepted) = stack_and_host().await;
        let (seq, _stream) = open(&mut stack, &mut events, &mut accepted, 6100, host).await;
        stack.on_frame(segment(6100, host, TcpControl::None, 1001, Some(seq + 1)));
        stack.step();
        // The test takes the writer's and the reader's places: room for
        // one chunk toward the host.
        let (to_host, mut written) = mpsc::channel(1);
        let (from_host, from_host_rx) = mpsc::channel(1);
        let Some(Entry::Open(conn)) = stack
            .entries
            .get_mut(&(SocketAddrV4::new(GUEST, 6100), host))
        else {
            panic!("open");
        };
        conn.to_host = Some(to_host);
        conn.from_host = from_host_rx;

        let data: Vec<u8> = (0..20_000u32)
            .map(|i| u8::try_from(i % 251).unwrap())
            .collect();
        let mut next = 1001u32;
        for chunk in data.chunks(1460) {
            stack.on_frame(segment_with(
                6100,
                host,
                TcpControl::None,
                next,
                Some(seq + 1),
                chunk,
            ));
            next += u32::try_from(chunk.len()).unwrap();
        }
        stack.on_frame(segment(6100, host, TcpControl::Fin, next, Some(seq + 1)));
        stack.step();
        // The host closes its side: the relay's FIN, which the guest
        // acknowledges.
        drop(from_host);
        stack.step();
        assert_eq!(state(&stack, 6100, host), Some(tcp::State::LastAck));
        stack.on_frame(segment(
            6100,
            host,
            TcpControl::None,
            next + 1,
            Some(seq + 2),
        ));
        stack.step();
        assert_eq!(state(&stack, 6100, host), Some(tcp::State::Closed));

        let mut got = Vec::new();
        for _ in 0..10 {
            while let Ok(bytes) = written.try_recv() {
                got.extend_from_slice(&bytes);
            }
            stack.step();
            if stack.entries.is_empty() {
                break;
            }
        }
        while let Ok(bytes) = written.try_recv() {
            got.extend_from_slice(&bytes);
        }
        assert!(stack.entries.is_empty());
        assert_eq!(got.len(), data.len());
        assert!(got == data);
    }

    /// A guest that resets in LAST-ACK (after both FINs, before it
    /// acknowledged the relay's) is no clean close: the connection goes at
    /// once, reset, with the guest's bytes still in the stack dropped.
    #[tokio::test]
    async fn a_reset_in_last_ack() {
        let (mut stack, mut events, _wake, host, mut accepted) = stack_and_host().await;
        let (seq, _stream) = open(&mut stack, &mut events, &mut accepted, 6200, host).await;
        stack.on_frame(segment(6200, host, TcpControl::None, 1001, Some(seq + 1)));
        stack.step();
        let (to_host, mut written) = mpsc::channel(1);
        let (from_host, from_host_rx) = mpsc::channel(1);
        let Some(Entry::Open(conn)) = stack
            .entries
            .get_mut(&(SocketAddrV4::new(GUEST, 6200), host))
        else {
            panic!("open");
        };
        conn.to_host = Some(to_host);
        conn.from_host = from_host_rx;

        let data = vec![7u8; 20_000];
        let mut next = 1001u32;
        for chunk in data.chunks(1460) {
            stack.on_frame(segment_with(
                6200,
                host,
                TcpControl::None,
                next,
                Some(seq + 1),
                chunk,
            ));
            next += u32::try_from(chunk.len()).unwrap();
        }
        stack.on_frame(segment(6200, host, TcpControl::Fin, next, Some(seq + 1)));
        stack.step();
        drop(from_host);
        stack.step();
        assert_eq!(state(&stack, 6200, host), Some(tcp::State::LastAck));
        stack.on_frame(segment(6200, host, TcpControl::Rst, next + 1, None));
        stack.step();
        assert!(stack.entries.is_empty(), "removed at once");
        let mut got = 0;
        while let Ok(bytes) = written.try_recv() {
            got += bytes.len();
        }
        assert!(got < data.len(), "{got} bytes passed on");
    }
}
