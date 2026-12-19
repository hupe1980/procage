//! The decision of a [supervised network](super::LinuxNetwork::Supervised):
//! which `connect`, `bind` and `listen` a run may make.
//!
//! The run's supervisor reads a call's socket address once, from the
//! child's memory into its own, parses it here, decides here, and performs
//! the allowed call itself with the bytes it read, so the kernel uses the
//! address this module decided on. The parser therefore reads exactly what
//! the kernel reads: the family in native byte order, port and address in
//! network order, `AF_INET` from 16 bytes, `AF_INET6` from 24 (the kernel's
//! minimum, without the scope id).
//!
//! One canonical reading of an address: an IPv4-mapped IPv6 address
//! (`::ffff:a.b.c.d`) is its IPv4 address, as the kernel connects and
//! binds it; no other IPv6 form of an IPv4 address is (`::127.0.0.1` is not
//! loopback). The unspecified addresses (`0.0.0.0`, `::`) are never
//! allowed, although the kernel connects them to the local host.

use alloc::vec::Vec;
use core::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};

use super::{AF_INET, AF_INET6, SupervisedNet};
use crate::policy::Ports;

/// `AF_UNSPEC`.
pub const AF_UNSPEC: u32 = 0;

/// The most bytes of an address the supervisor reads from the child
/// (`sizeof(struct sockaddr_storage)`); a longer length is cut to this.
pub const MAX_LEN: usize = 128;

/// `sizeof(struct sockaddr_in)`.
const SOCKADDR_IN: usize = 16;

/// The shortest `AF_INET6` address the kernel takes (`SIN6_LEN_RFC2133`).
const SOCKADDR_IN6_MIN: usize = 24;

/// `sizeof(struct sockaddr_in6)`.
const SOCKADDR_IN6: usize = 28;

/// A socket address as a supervised call names it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Addr {
    /// `AF_UNSPEC`: for `connect`, dissolving the association.
    Unspec,
    /// An IPv4 or IPv6 address.
    Ip(SocketAddr),
}

impl Addr {
    /// The address family (`AF_UNSPEC`, `AF_INET` or `AF_INET6`).
    pub fn family(&self) -> u32 {
        match self {
            Addr::Unspec => AF_UNSPEC,
            Addr::Ip(SocketAddr::V4(_)) => AF_INET,
            Addr::Ip(SocketAddr::V6(_)) => AF_INET6,
        }
    }
}

/// Why bytes are not an address the supervisor decides on.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum AddrError {
    /// Shorter than its family needs (the kernel says `EINVAL`).
    Short,
    /// A family other than `AF_UNSPEC`, `AF_INET` and `AF_INET6`.
    Family(u16),
}

/// Parses `bytes`, a socket address as the kernel reads it from the caller
/// (at most [`MAX_LEN`] bytes are looked at).
pub fn parse(bytes: &[u8]) -> Result<Addr, AddrError> {
    let bytes = &bytes[..bytes.len().min(MAX_LEN)];
    let [a, b, ..] = *bytes else {
        return Err(AddrError::Short);
    };
    let family = u16::from_ne_bytes([a, b]);
    let at = |i: usize| -> [u8; 4] { [bytes[i], bytes[i + 1], bytes[i + 2], bytes[i + 3]] };
    match u32::from(family) {
        AF_UNSPEC => Ok(Addr::Unspec),
        AF_INET => {
            if bytes.len() < SOCKADDR_IN {
                return Err(AddrError::Short);
            }
            let port = u16::from_be_bytes([bytes[2], bytes[3]]);
            Ok(Addr::Ip(SocketAddr::V4(SocketAddrV4::new(
                Ipv4Addr::from(at(4)),
                port,
            ))))
        }
        AF_INET6 => {
            if bytes.len() < SOCKADDR_IN6_MIN {
                return Err(AddrError::Short);
            }
            let port = u16::from_be_bytes([bytes[2], bytes[3]]);
            let flowinfo = u32::from_be_bytes(at(4));
            let mut ip = [0u8; 16];
            ip.copy_from_slice(&bytes[8..24]);
            let scope = if bytes.len() >= SOCKADDR_IN6 {
                u32::from_ne_bytes(at(24))
            } else {
                0
            };
            Ok(Addr::Ip(SocketAddr::V6(SocketAddrV6::new(
                Ipv6Addr::from(ip),
                port,
                flowinfo,
                scope,
            ))))
        }
        _ => Err(AddrError::Family(family)),
    }
}

/// The supervised call.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Call {
    /// `connect`, with the address it names.
    Connect,
    /// `bind`, with the address it names.
    Bind,
    /// `listen`, with the socket's own (bound) address.
    Listen,
}

/// What a run's supervised network allows.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct Rule {
    /// The plan's setting.
    pub net: SupervisedNet,
    /// The run's own proxy listeners ([`SupervisedNet::Proxy`]).
    pub listeners: Vec<SocketAddr>,
    /// The first port the child could bind itself
    /// (`net.ipv4.ip_unprivileged_port_start`): the supervisor binds with
    /// the parent's privileges, so lower ports are refused.
    pub unprivileged_from: u16,
}

impl Rule {
    /// The rule of a run's supervised network `net`, its proxy
    /// `listeners`, and the host's first unprivileged port.
    pub fn new(net: SupervisedNet, listeners: Vec<SocketAddr>, unprivileged_from: u16) -> Rule {
        Rule {
            net,
            listeners,
            unprivileged_from,
        }
    }
}

impl Rule {
    /// Whether `call` with `addr` is allowed. For [`Call::Listen`], `addr`
    /// is the socket's own address.
    pub fn allows(&self, call: Call, addr: &Addr) -> bool {
        let addr = match addr {
            // Dissolving a connection reaches nothing; binding `AF_UNSPEC`
            // binds `INADDR_ANY` on an IPv4 socket.
            Addr::Unspec => return call == Call::Connect,
            Addr::Ip(addr) => addr,
        };
        let (ip, port) = (canonical(addr.ip()), addr.port());
        match (&self.net, call) {
            (SupervisedNet::Proxy, Call::Connect) => self
                .listeners
                .iter()
                .any(|l| canonical(l.ip()) == ip && l.port() == port),
            (SupervisedNet::Proxy, _) => false,
            (SupervisedNet::Loopback(ports), Call::Connect) => {
                is_loopback(ip) && port_in(ports, port)
            }
            (SupervisedNet::Loopback(ports), Call::Bind) => {
                is_loopback(ip)
                    && if port == 0 {
                        *ports == Ports::Any
                    } else {
                        port >= self.unprivileged_from && port_in(ports, port)
                    }
            }
            (SupervisedNet::Loopback(ports), Call::Listen) => {
                is_loopback(ip) && port != 0 && port_in(ports, port)
            }
        }
    }
}

/// `ip`, with an IPv4-mapped IPv6 address as its IPv4 address.
pub fn canonical(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(ip, IpAddr::V4),
        v4 => v4,
    }
}

/// `127.0.0.0/8` or `::1` (after [`canonical`]).
fn is_loopback(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.octets()[0] == 127,
        IpAddr::V6(v6) => v6 == Ipv6Addr::LOCALHOST,
    }
}

fn port_in(ports: &Ports, port: u16) -> bool {
    match ports {
        Ports::Any => true,
        Ports::List(list) => list.iter().any(|p| p.get() == port),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::name::Port;
    use alloc::vec;

    fn v4(ip: [u8; 4], port: u16) -> Vec<u8> {
        let mut b = vec![0u8; 16];
        b[..2].copy_from_slice(&(AF_INET as u16).to_ne_bytes());
        b[2..4].copy_from_slice(&port.to_be_bytes());
        b[4..8].copy_from_slice(&ip);
        b
    }

    fn v6(ip: Ipv6Addr, port: u16) -> Vec<u8> {
        let mut b = vec![0u8; 28];
        b[..2].copy_from_slice(&(AF_INET6 as u16).to_ne_bytes());
        b[2..4].copy_from_slice(&port.to_be_bytes());
        b[8..24].copy_from_slice(&ip.octets());
        b
    }

    fn ip(s: &str) -> Addr {
        Addr::Ip(s.parse().unwrap())
    }

    fn loopback(ports: &[u16]) -> Rule {
        let ports = if ports.is_empty() {
            Ports::Any
        } else {
            Ports::List(ports.iter().map(|&p| Port::new(p).unwrap()).collect())
        };
        Rule {
            net: SupervisedNet::Loopback(ports),
            listeners: Vec::new(),
            unprivileged_from: 1024,
        }
    }

    fn proxy() -> Rule {
        Rule {
            net: SupervisedNet::Proxy,
            listeners: vec![
                "127.0.0.1:40001".parse().unwrap(),
                "127.0.0.1:40002".parse().unwrap(),
            ],
            unprivileged_from: 1024,
        }
    }

    #[test]
    fn parses_as_the_kernel_reads() {
        assert_eq!(parse(&v4([127, 0, 0, 1], 80)), Ok(ip("127.0.0.1:80")));
        assert_eq!(parse(&v6(Ipv6Addr::LOCALHOST, 443)), Ok(ip("[::1]:443")));
        // The kernel takes 24 bytes of an IPv6 address (no scope id).
        assert_eq!(
            parse(&v6(Ipv6Addr::LOCALHOST, 443)[..24]),
            Ok(ip("[::1]:443"))
        );
        assert_eq!(
            parse(&v6(Ipv6Addr::LOCALHOST, 443)[..23]),
            Err(AddrError::Short)
        );
        assert_eq!(parse(&v4([127, 0, 0, 1], 80)[..15]), Err(AddrError::Short));
        assert_eq!(parse(&[]), Err(AddrError::Short));
        assert_eq!(parse(&[0]), Err(AddrError::Short));
        assert_eq!(parse(&0u16.to_ne_bytes()), Ok(Addr::Unspec));
        assert_eq!(
            parse(&1u16.to_ne_bytes()),
            Err(AddrError::Family(1)) // AF_UNIX: never parsed here
        );
        // Bytes past the address are ignored, as by the kernel.
        let mut long = v4([10, 0, 0, 1], 22);
        long.resize(4096, 0xff);
        assert_eq!(parse(&long), Ok(ip("10.0.0.1:22")));
        // The scope id and flow label are read.
        let mut scoped = v6("fe80::1".parse().unwrap(), 1);
        scoped[4..8].copy_from_slice(&7u32.to_be_bytes());
        scoped[24..28].copy_from_slice(&3u32.to_ne_bytes());
        let Ok(Addr::Ip(SocketAddr::V6(a))) = parse(&scoped) else {
            panic!("an IPv6 address");
        };
        assert_eq!((a.flowinfo(), a.scope_id()), (7, 3));
    }

    #[test]
    fn proxy_connects_to_its_listeners_only() {
        let r = proxy();
        assert!(r.allows(Call::Connect, &ip("127.0.0.1:40001")));
        assert!(r.allows(Call::Connect, &ip("127.0.0.1:40002")));
        assert!(r.allows(Call::Connect, &ip("[::ffff:127.0.0.1]:40001")));
        for refused in [
            "127.0.0.1:40003",
            "127.0.0.2:40001",
            "[::1]:40001",
            "[::127.0.0.1]:40001",
            "0.0.0.0:40001",
            "[::]:40001",
            "203.0.113.7:443",
            "127.0.0.53:53",
        ] {
            assert!(!r.allows(Call::Connect, &ip(refused)), "{refused}");
        }
        for call in [Call::Bind, Call::Listen] {
            assert!(!r.allows(call, &ip("127.0.0.1:40001")));
            assert!(!r.allows(call, &ip("127.0.0.1:0")));
            assert!(!r.allows(call, &Addr::Unspec));
        }
        assert!(r.allows(Call::Connect, &Addr::Unspec));
    }

    #[test]
    fn loopback_at_the_policy_ports() {
        let r = loopback(&[5432, 8080, 80]);
        assert!(r.allows(Call::Connect, &ip("127.0.0.1:5432")));
        assert!(r.allows(Call::Connect, &ip("127.1.2.3:8080")));
        assert!(r.allows(Call::Connect, &ip("[::1]:8080")));
        assert!(r.allows(Call::Connect, &ip("[::ffff:127.0.0.1]:5432")));
        assert!(r.allows(Call::Connect, &ip("127.0.0.1:80")));
        assert!(!r.allows(Call::Connect, &ip("127.0.0.1:6379")));
        assert!(!r.allows(Call::Connect, &ip("[::127.0.0.1]:5432")));
        assert!(!r.allows(Call::Connect, &ip("0.0.0.0:5432")));
        assert!(!r.allows(Call::Connect, &ip("[::]:5432")));
        assert!(!r.allows(Call::Connect, &ip("192.0.2.1:5432")));
        // Bind: allowed ports at or above the unprivileged start; port 0
        // only with any port.
        assert!(r.allows(Call::Bind, &ip("127.0.0.1:8080")));
        assert!(r.allows(Call::Bind, &ip("[::1]:8080")));
        assert!(!r.allows(Call::Bind, &ip("127.0.0.1:80")));
        assert!(!r.allows(Call::Bind, &ip("127.0.0.1:0")));
        assert!(!r.allows(Call::Bind, &ip("0.0.0.0:8080")));
        assert!(!r.allows(Call::Bind, &ip("[::]:8080")));
        assert!(!r.allows(Call::Bind, &Addr::Unspec));
        // Listen: on a socket bound there.
        assert!(r.allows(Call::Listen, &ip("127.0.0.1:8080")));
        assert!(!r.allows(Call::Listen, &ip("0.0.0.0:0")));
        assert!(!r.allows(Call::Listen, &ip("127.0.0.1:0")));
        assert!(!r.allows(Call::Listen, &ip("127.0.0.1:9999")));
        assert!(!r.allows(Call::Listen, &ip("[::]:8080")));

        let any = loopback(&[]);
        assert!(any.allows(Call::Bind, &ip("127.0.0.1:0")));
        assert!(any.allows(Call::Bind, &ip("[::1]:0")));
        assert!(any.allows(Call::Bind, &ip("127.0.0.1:1024")));
        assert!(!any.allows(Call::Bind, &ip("127.0.0.1:1023")));
        assert!(any.allows(Call::Listen, &ip("127.0.0.1:41234")));
        assert!(any.allows(Call::Connect, &ip("127.0.0.1:1")));
        assert!(!any.allows(Call::Connect, &ip("10.0.0.1:1")));
        let open = Rule {
            unprivileged_from: 0,
            ..loopback(&[80])
        };
        assert!(open.allows(Call::Bind, &ip("127.0.0.1:80")));
    }

    /// A tiny deterministic generator for the property tests.
    fn xorshift(seed: &mut u64) -> u64 {
        *seed ^= *seed << 13;
        *seed ^= *seed >> 7;
        *seed ^= *seed << 17;
        *seed
    }

    /// Any bytes parse to an address or an error; whatever parses is
    /// decided without panicking, and an IPv4-mapped address is decided
    /// as its IPv4 address for every call and rule.
    #[test]
    fn decisions_are_total_and_mapped_addresses_are_ipv4() {
        let rules = [proxy(), loopback(&[]), loopback(&[40001, 80, 5432])];
        let mut seed = 0x2545_f491_4f6c_dd1du64;
        for i in 0..20_000 {
            let len = (xorshift(&mut seed) % 40) as usize;
            let mut bytes: Vec<u8> = (0..len).map(|_| xorshift(&mut seed) as u8).collect();
            if bytes.len() >= 2 {
                let family = [AF_UNSPEC, AF_INET, AF_INET6, 1][i % 4] as u16;
                bytes[..2].copy_from_slice(&family.to_ne_bytes());
            }
            if bytes.len() >= 8 && i % 3 == 0 {
                bytes[4] = 127;
            }
            let Ok(addr) = parse(&bytes) else { continue };
            for rule in &rules {
                for call in [Call::Connect, Call::Bind, Call::Listen] {
                    let decided = rule.allows(call, &addr);
                    if let Addr::Ip(SocketAddr::V4(a)) = addr {
                        let mapped = SocketAddr::V6(SocketAddrV6::new(
                            a.ip().to_ipv6_mapped(),
                            a.port(),
                            0,
                            0,
                        ));
                        assert_eq!(rule.allows(call, &Addr::Ip(mapped)), decided);
                        let compatible = SocketAddr::V6(SocketAddrV6::new(
                            a.ip().to_ipv6_compatible(),
                            a.port(),
                            0,
                            0,
                        ));
                        if a.ip().octets() != [0, 0, 0, 1] {
                            assert!(!rule.allows(call, &Addr::Ip(compatible)));
                        }
                    }
                }
            }
        }
    }
}
