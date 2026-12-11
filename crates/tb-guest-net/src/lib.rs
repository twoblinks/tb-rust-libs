//! A guest VM's network relays, for a page that runs the VM in the browser:
//! the guest's TCP connections, carried on a WebSocket, leave from the
//! relay's process.
//!
//! - [`serve_wisp`]: a Wisp v1 relay ([`wisp`]), for the aarch64 guest
//!   (unkernel).
//! - [`serve_qemu`]: QEMU's socket netdev with a network stack (router,
//!   DHCP, DNS, TCP) ([`qemu`]), for the `x86_64` guest.
//!
//! Both connect where a [`Policy`] allows ([`PublicPolicy`]: the public
//! IPv4 internet), within the [`Limits`] of their [`Relay`], for an
//! [`Owner`] that a WebSocket is [admitted](Relay::admit) for. IPv4 and TCP
//! only.

pub mod policy;
pub mod qemu;
mod relay;
pub mod wisp;

pub use policy::{NON_PUBLIC, Policy, PublicPolicy};
pub use qemu::serve_qemu;
pub use relay::{
    Admission, Clock, Limits, MAX_LOOKUPS, MAX_LOOKUPS_PER_OWNER, MAX_SERVER_STREAMS, MAX_SOCKETS,
    MAX_SOCKETS_PER_OWNER, MAX_STREAMS, MAX_STREAMS_PER_OWNER, Owner, Reason, Relay,
};
pub use wisp::{Local, LocalStream, serve_wisp};
