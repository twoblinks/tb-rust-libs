//! Where a relay may connect: the [`Policy`] trait, and [`PublicPolicy`],
//! the public IPv4 internet.

use std::net::{Ipv4Addr, SocketAddrV4};
use std::str::FromStr as _;
use std::sync::LazyLock;

use ipnet::Ipv4Net;

/// Where a relay may connect: the Wisp relay and the qemu guest's stack
/// alike. IPv4 only: the relays never connect to an IPv6 address.
///
/// The relays refuse port 0 and every port [`Policy::allows_port`]
/// refuses themselves, before they ask [`Policy::allows`]: an
/// implementation that overrides `allows` cannot let them through.
pub trait Policy: Send + Sync + 'static {
    /// Whether some port of `ip` may be: the qemu name server's filter of
    /// a lookup's answer, before any port is known.
    fn allows_ip(&self, ip: Ipv4Addr) -> bool;
    /// Whether some address may be connected to on `port`: checked before
    /// a name is looked up, so that a refused port is `blocked` without a
    /// lookup.
    fn allows_port(&self, port: u16) -> bool;
    /// Whether to connect to `addr`: by default, its port and its address
    /// each allowed, port 0 never.
    fn allows(&self, addr: SocketAddrV4) -> bool {
        addr.port() != 0 && self.allows_port(addr.port()) && self.allows_ip(*addr.ip())
    }
}

/// Whether a relay may connect to `addr`: port 0 never, nor a port
/// `policy` refuses, whatever its [`Policy::allows`] says.
pub(crate) fn permitted<P: Policy>(policy: &P, addr: SocketAddrV4) -> bool {
    port_permitted(policy, addr.port()) && policy.allows(addr)
}

/// Whether a relay may connect to some address on `port`: never 0.
pub(crate) fn port_permitted<P: Policy>(policy: &P, port: u16) -> bool {
    port != 0 && policy.allows_port(port)
}

/// IPv4 networks that are not the public internet: this network, private
/// ranges (a cluster's pods and services among them), the shared address
/// space `100.64.0.0/10` (carrier-grade NAT, also used by VPNs), loopback,
/// link-local, the IETF's, documentation and benchmarking ranges,
/// multicast and reserved.
pub const NON_PUBLIC: &[&str] = &[
    "0.0.0.0/8",
    "10.0.0.0/8",
    "100.64.0.0/10",
    "127.0.0.0/8",
    "169.254.0.0/16",
    "172.16.0.0/12",
    "192.0.0.0/24",
    "192.0.2.0/24",
    "192.168.0.0/16",
    "192.88.99.0/24",
    "198.18.0.0/15",
    "198.51.100.0/24",
    "203.0.113.0/24",
    "224.0.0.0/3",
];

static NON_PUBLIC_NETS: LazyLock<Vec<Ipv4Net>> = LazyLock::new(|| {
    NON_PUBLIC
        .iter()
        .map(|net| Ipv4Net::from_str(net).expect("a valid network"))
        .collect()
});

/// Whether `ip` is in one of [`NON_PUBLIC`]'s networks.
#[must_use]
pub fn non_public(ip: Ipv4Addr) -> bool {
    NON_PUBLIC_NETS.iter().any(|net| net.contains(&ip))
}

/// The public IPv4 internet: anything outside [`NON_PUBLIC`] (but
/// `allowed_cidrs`) and `denied_cidrs`, on any port but `denied_ports`.
#[derive(Clone, Debug)]
pub struct PublicPolicy {
    /// Public networks it never connects to, besides [`NON_PUBLIC`]
    /// (such as the addresses of the relay's own hosts).
    pub denied_cidrs: Vec<Ipv4Net>,
    /// Exceptions to [`NON_PUBLIC`] (tests: `127.0.0.0/8`). Not to
    /// `denied_cidrs`.
    pub allowed_cidrs: Vec<Ipv4Net>,
    /// Ports it never connects to ([`default_denied_ports`]: SMTP).
    pub denied_ports: Vec<u16>,
}

/// [`PublicPolicy::denied_ports`]' default: SMTP, 25.
#[must_use]
pub fn default_denied_ports() -> Vec<u16> {
    vec![25]
}

impl Default for PublicPolicy {
    fn default() -> Self {
        PublicPolicy {
            denied_cidrs: Vec::new(),
            allowed_cidrs: Vec::new(),
            denied_ports: default_denied_ports(),
        }
    }
}

impl Policy for PublicPolicy {
    fn allows_ip(&self, ip: Ipv4Addr) -> bool {
        if self.denied_cidrs.iter().any(|net| net.contains(&ip)) {
            return false;
        }
        if self.allowed_cidrs.iter().any(|net| net.contains(&ip)) {
            return true;
        }
        !non_public(ip)
    }

    fn allows_port(&self, port: u16) -> bool {
        !self.denied_ports.contains(&port)
    }
}

/// A policy that allows every address, but refuses `denied_port`: the
/// relays' own port checks in the tests.
#[cfg(test)]
#[derive(Debug)]
pub(crate) struct Everything {
    pub(crate) denied_port: u16,
}

#[cfg(test)]
impl Policy for Everything {
    fn allows_ip(&self, _ip: Ipv4Addr) -> bool {
        true
    }

    fn allows_port(&self, port: u16) -> bool {
        port != self.denied_port
    }

    /// Everything, ports included: the relays still refuse port 0 and
    /// `denied_port`.
    fn allows(&self, _addr: SocketAddrV4) -> bool {
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(ip: &str, port: u16) -> SocketAddrV4 {
        SocketAddrV4::new(ip.parse().unwrap(), port)
    }

    #[test]
    fn the_policy() {
        let policy = PublicPolicy {
            denied_cidrs: vec!["198.51.0.0/16".parse().unwrap()],
            ..PublicPolicy::default()
        };
        assert!(policy.allows(at("1.1.1.1", 443)));
        assert!(policy.allows(at("140.82.112.3", 22)));
        for ip in [
            "10.42.0.7",
            "100.64.0.1",
            "100.127.255.254",
            "127.0.0.1",
            "169.254.169.254",
            "172.20.0.1",
            "192.168.1.1",
            "0.0.0.0",
            "224.0.0.1",
            "255.255.255.255",
            "198.51.3.4",
        ] {
            assert!(!policy.allows(at(ip, 443)), "{ip}");
        }
        assert!(!policy.allows(at("1.1.1.1", 25)));
        assert!(!policy.allows(at("1.1.1.1", 0)));
        assert!(!policy.allows_port(25));
        assert!(policy.allows_port(443));
        assert!(!permitted(&policy, at("1.1.1.1", 0)));
        assert!(!permitted(&policy, at("1.1.1.1", 25)));
        assert!(permitted(&policy, at("1.1.1.1", 443)));

        let tests = PublicPolicy {
            allowed_cidrs: vec!["127.0.0.0/8".parse().unwrap()],
            denied_cidrs: vec!["127.0.0.2/32".parse().unwrap()],
            ..PublicPolicy::default()
        };
        assert!(tests.allows(at("127.0.0.1", 8080)));
        assert!(!tests.allows(at("127.0.0.2", 8080)));
        assert!(!tests.allows(at("10.0.0.1", 8080)));
    }
}
