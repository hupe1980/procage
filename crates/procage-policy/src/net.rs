//! Hosts and the egress allowlist of [`Network::Proxy`](crate::Network::Proxy).
//!
//! One parser turns a host into one canonical value ([`Host::parse`]); that
//! value is what an [`Allowlist`] decides on and what procage's proxy
//! connects to. [`is_public`] says which addresses need an allowlisted
//! range. Everything here is `no_std` (`core::net`), so a policy with an
//! allowlist can be built, checked and serialised anywhere.

use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::fmt;
use core::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// Whether `ip` is a public unicast address. Loopback, private, shared,
/// link-local (cloud metadata included), unspecified, multicast,
/// broadcast, documentation and benchmarking addresses are not, nor the
/// IPv4 address inside a mapped or translated IPv6 address that is not.
pub fn is_public(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(a) => public_v4(a),
        IpAddr::V6(a) => public_v6(a),
    }
}

fn public_v4(a: Ipv4Addr) -> bool {
    let [b0, b1, b2, _] = a.octets();
    !(a.is_unspecified()
        || a.is_loopback()
        || a.is_private()
        || a.is_link_local()
        || a.is_multicast()
        || a.is_broadcast()
        || a.is_documentation()
        || b0 == 0
        // Shared address space (carrier-grade NAT).
        || (b0 == 100 && (b1 & 0xc0) == 64)
        // IETF protocol assignments, and the retired 6to4 relays.
        || (b0 == 192 && b1 == 0 && b2 == 0)
        || (b0 == 192 && b1 == 88 && b2 == 99)
        // Benchmarking.
        || (b0 == 198 && (b1 & 0xfe) == 18)
        // Reserved.
        || b0 >= 240)
}

fn public_v6(a: Ipv6Addr) -> bool {
    if let Some(v4) = a.to_ipv4_mapped() {
        return public_v4(v4);
    }
    let s = a.segments();
    // NAT64 (64:ff9b::/96): the IPv4 address it translates to.
    if s[..6] == [0x64, 0xff9b, 0, 0, 0, 0] {
        let [h, l] = [s[6].to_be_bytes(), s[7].to_be_bytes()];
        return public_v4(Ipv4Addr::new(h[0], h[1], l[0], l[1]));
    }
    // Global unicast (2000::/3) is all that is assigned; every special
    // range outside it (loopback, unique and link-local, multicast, local
    // NAT64, discard) is not public.
    (s[0] & 0xe000) == 0x2000
        // IETF protocol assignments (2001::/23), Teredo and ORCHID included.
        && !(s[0] == 0x2001 && s[1] < 0x0200)
        // Documentation (2001:db8::/32, 3fff::/20).
        && !(s[0] == 0x2001 && s[1] == 0x0db8)
        && !(s[0] == 0x3fff && s[1] < 0x1000)
        // 6to4: carries an IPv4 destination.
        && s[0] != 0x2002
}

/// A request's host, in its one canonical form.
///
/// Closed: a host is a name or an address, and nothing else.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Host {
    /// A domain name: lower case, without a trailing dot, ASCII labels of
    /// letters, digits, `-` and `_`.
    Name(String),
    /// An address, from any notation (IPv4-mapped IPv6 becomes IPv4).
    Ip(IpAddr),
}

impl fmt::Display for Host {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Host::Name(n) => f.write_str(n),
            Host::Ip(IpAddr::V6(a)) => write!(f, "[{a}]"),
            Host::Ip(a) => write!(f, "{a}"),
        }
    }
}

/// Why a host was refused before any decision.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum HostError {
    /// Nothing, or only a dot.
    Empty,
    /// More than 253 bytes, or a label of more than 63.
    TooLong,
    /// A byte that no host name has (NUL, a control byte, `%`, `@`, `/`,
    /// a space, …), escaped.
    Byte(String),
    /// A byte outside ASCII: hosts are named by their A-labels (punycode).
    NonAscii,
    /// An empty label, or one that starts or ends with `-`.
    Label,
    /// Looks like an address but is none (`1.2.3.999`, `0x`).
    Number,
}

impl fmt::Display for HostError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            HostError::Empty => f.write_str("empty host"),
            HostError::TooLong => f.write_str("host name too long"),
            HostError::Byte(b) => write!(f, "invalid byte {b} in host"),
            HostError::NonAscii => f.write_str("non-ASCII host (use its A-labels)"),
            HostError::Label => f.write_str("invalid label in host"),
            HostError::Number => f.write_str("numeric host that is no address"),
        }
    }
}

impl core::error::Error for HostError {}

impl Host {
    /// Parses the host a request names (no port, no brackets except around
    /// an IPv6 address).
    pub fn parse(raw: &[u8]) -> Result<Host, HostError> {
        if let Some(inner) = raw.strip_prefix(b"[").and_then(|r| r.strip_suffix(b"]")) {
            let text = core::str::from_utf8(inner).map_err(|_| HostError::NonAscii)?;
            let addr: Ipv6Addr = text.parse().map_err(|_| HostError::Number)?;
            return Ok(Host::Ip(canonical(IpAddr::V6(addr))));
        }
        if let Some(&b) = raw
            .iter()
            .find(|&&b| !(b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_')))
        {
            return Err(if b.is_ascii() {
                HostError::Byte(char::from(b).escape_debug().to_string())
            } else {
                HostError::NonAscii
            });
        }
        // Only ASCII is left.
        let mut name = String::from_utf8_lossy(raw).to_ascii_lowercase();
        if name.ends_with('.') {
            name.pop();
        }
        if name.is_empty() {
            return Err(HostError::Empty);
        }
        if name.len() > 253 {
            return Err(HostError::TooLong);
        }
        let last = name.rsplit('.').next().unwrap_or("");
        if last.starts_with(|c: char| c.is_ascii_digit()) {
            return ipv4(&name)
                .map(|a| Host::Ip(IpAddr::V4(a)))
                .ok_or(HostError::Number);
        }
        for label in name.split('.') {
            if label.is_empty() || label.starts_with('-') || label.ends_with('-') {
                return Err(HostError::Label);
            }
            if label.len() > 63 {
                return Err(HostError::TooLong);
            }
        }
        Ok(Host::Name(name))
    }
}

/// IPv4-mapped IPv6 as IPv4; everything else as it is.
pub fn canonical(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(a) => a.to_ipv4_mapped().map_or(IpAddr::V6(a), IpAddr::V4),
        v4 => v4,
    }
}

/// Every notation `inet_aton` accepts: one to four parts, each decimal,
/// `0x` hexadecimal or leading-zero octal; the last part fills the
/// remaining bytes.
fn ipv4(text: &str) -> Option<Ipv4Addr> {
    let parts: Vec<u32> = text.split('.').map(part).collect::<Option<_>>()?;
    if parts.is_empty() || parts.len() > 4 {
        return None;
    }
    let (head, last) = parts.split_at(parts.len() - 1);
    if head.iter().any(|&p| p > 0xff) {
        return None;
    }
    // At most 3 parts in the head: the shifts stay below 32.
    let head_len = u32::try_from(head.len()).unwrap_or(3);
    let rest_bits = 8 * (4 - head_len);
    if rest_bits < 32 && last[0] >> rest_bits != 0 {
        return None;
    }
    let mut value: u32 = 0;
    for (i, &p) in (0u32..).zip(head) {
        value |= p << (24 - 8 * i);
    }
    Some(Ipv4Addr::from(value | last[0]))
}

fn part(p: &str) -> Option<u32> {
    if let Some(hex) = p.strip_prefix("0x") {
        if hex.is_empty() {
            return None;
        }
        return u32::from_str_radix(hex, 16).ok();
    }
    if p.len() > 1 && p.starts_with('0') {
        return u32::from_str_radix(&p[1..], 8).ok();
    }
    if p.is_empty() || !p.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    p.parse().ok()
}

/// Which hosts a proxied run may reach. With no entry it allows none.
///
/// Entries: `crates.io` (that host), `*.npmjs.org` (every subdomain of a
/// suffix of two or more labels, not the suffix itself), either with
/// `:port`, and address ranges `192.0.2.0/24`, `[2001:db8::]/32` or one
/// address. A name is decided by the name entries before it is resolved;
/// an address, given or resolved, that is not public needs a range. There
/// is no allow-all.
///
/// An allowlist is part of the [`Policy`](crate::Policy): its digest and,
/// with the policy in a receipt, the receipt name every entry. Two
/// allowlists are equal when they have the same entries in the same order
/// (each in its canonical form, [`Allowlist::entries`]).
///
/// ```
/// use procage_policy::{Allowlist, AllowlistError};
///
/// let allow = Allowlist::new(["crates.io", "*.crates.io", "API.example.com:443"])?;
/// assert!(allow.allows_name("index.crates.io", 443));
/// assert_eq!(allow.entries().last().as_deref(), Some("api.example.com:443"));
/// assert!(matches!(Allowlist::new(["*"]), Err(AllowlistError::TooWide(_))));
/// # Ok::<(), AllowlistError>(())
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Allowlist {
    entries: Vec<Entry>,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
enum Entry {
    Name {
        /// The host, or for a wildcard the suffix with its leading dot.
        name: String,
        wildcard: bool,
        port: Option<u16>,
    },
    Range {
        net: IpAddr,
        prefix: u8,
    },
}

impl Entry {
    fn contains(&self, ip: IpAddr) -> bool {
        let Entry::Range { net, prefix } = *self else {
            return false;
        };
        let bits = |a: IpAddr| -> (u128, u8) {
            match a {
                IpAddr::V4(v) => (u128::from(u32::from(v)) << 96, 32),
                IpAddr::V6(v) => (u128::from(v), 128),
            }
        };
        let ((net, width), (addr, other)) = (bits(net), bits(canonical(ip)));
        if width != other {
            return false;
        }
        let prefix = u32::from(prefix);
        let mask = if prefix == 0 {
            0
        } else {
            u128::MAX << (128 - prefix)
        };
        net & mask == addr & mask
    }
}

impl fmt::Display for Entry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Entry::Name {
                name,
                wildcard,
                port,
            } => {
                if *wildcard {
                    f.write_str("*")?;
                }
                f.write_str(name)?;
                match port {
                    Some(port) => write!(f, ":{port}"),
                    None => Ok(()),
                }
            }
            Entry::Range {
                net: IpAddr::V6(a),
                prefix,
            } => write!(f, "[{a}]/{prefix}"),
            Entry::Range { net, prefix } => write!(f, "{net}/{prefix}"),
        }
    }
}

/// Why an allowlist was not built.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum AllowlistError {
    /// `*` or a wildcard over a single label (`*.com`).
    TooWide(String),
    /// An entry that is no host, wildcard or range.
    Invalid {
        /// The entry, escaped.
        entry: String,
        /// What is wrong with it.
        reason: String,
    },
}

impl fmt::Display for AllowlistError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            AllowlistError::TooWide(e) => write!(f, "allowlist entry {e} would allow too much"),
            AllowlistError::Invalid { entry, reason } => {
                write!(f, "invalid allowlist entry {entry}: {reason}")
            }
        }
    }
}

impl core::error::Error for AllowlistError {}

impl Allowlist {
    /// Builds an allowlist from its entries; fails on `*` and on a wildcard
    /// over a single label. No entry is an allowlist that allows nothing:
    /// every flow is refused, or left to the proxy's decider.
    pub fn new<I, S>(entries: I) -> Result<Allowlist, AllowlistError>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let mut list = Allowlist {
            entries: Vec::new(),
        };
        for entry in entries {
            list.add(entry.as_ref())?;
        }
        Ok(list)
    }

    fn add(&mut self, entry: &str) -> Result<(), AllowlistError> {
        let invalid = |reason: String| AllowlistError::Invalid {
            entry: entry.escape_debug().to_string(),
            reason,
        };
        if let Some((net, prefix)) = entry.split_once('/') {
            let ip = match Host::parse(net.as_bytes()).map_err(|e| invalid(e.to_string()))? {
                Host::Ip(ip) => ip,
                Host::Name(_) => return Err(invalid("a range needs an address".into())),
            };
            let max = if ip.is_ipv4() { 32 } else { 128 };
            let prefix: u8 = prefix
                .parse()
                .ok()
                .filter(|&p| p <= max)
                .ok_or_else(|| invalid("invalid prefix length".into()))?;
            if prefix == 0 {
                return Err(AllowlistError::TooWide(entry.escape_debug().to_string()));
            }
            self.entries.push(Entry::Range { net: ip, prefix });
            return Ok(());
        }
        let (host, port) = split_port(entry).map_err(invalid)?;
        let (wildcard, host) = match host.strip_prefix("*.") {
            Some(rest) => (true, rest),
            None if host == "*" => return Err(AllowlistError::TooWide("*".into())),
            None => (false, host),
        };
        match Host::parse(host.as_bytes()).map_err(|e: HostError| invalid(e.to_string()))? {
            Host::Ip(ip) if !wildcard && port.is_none() => {
                let prefix = if ip.is_ipv4() { 32 } else { 128 };
                self.entries.push(Entry::Range { net: ip, prefix });
            }
            Host::Ip(_) => return Err(invalid("an address takes no wildcard or port".into())),
            Host::Name(name) => {
                if wildcard && !name.contains('.') {
                    return Err(AllowlistError::TooWide(entry.escape_debug().to_string()));
                }
                let name = if wildcard { format!(".{name}") } else { name };
                self.entries.push(Entry::Name {
                    name,
                    wildcard,
                    port,
                });
            }
        }
        Ok(())
    }

    /// The entries in their canonical form, in order: names in lower case
    /// without a trailing dot, wildcards as `*.suffix`, ports as `:port`,
    /// addresses as ranges (`10.1.2.3/32`, `[2001:db8::]/32`). Each reads
    /// back through [`Allowlist::new`] to the same entry.
    pub fn entries(&self) -> impl Iterator<Item = String> + '_ {
        self.entries.iter().map(ToString::to_string)
    }

    /// Whether a name entry allows `name` at `port`.
    pub fn allows_name(&self, name: &str, port: u16) -> bool {
        self.names(name).any(|p| p.is_none_or(|p| p == port))
    }

    /// Whether a name entry allows `name` at some port: whether a run's own
    /// DNS answers it (Linux tier T1's transparent egress).
    pub fn allows_host(&self, name: &str) -> bool {
        self.names(name).next().is_some()
    }

    /// The ports (`None`: every port) of the name entries matching `name`.
    fn names<'a>(&'a self, name: &'a str) -> impl Iterator<Item = Option<u16>> + 'a {
        self.entries.iter().filter_map(move |e| match e {
            Entry::Name {
                name: entry,
                wildcard,
                port,
            } => {
                let matched = if *wildcard {
                    name.ends_with(entry.as_str())
                } else {
                    name == entry
                };
                matched.then_some(*port)
            }
            Entry::Range { .. } => None,
        })
    }

    /// Whether a range contains `ip`.
    pub fn in_range(&self, ip: IpAddr) -> bool {
        self.entries.iter().any(|e| e.contains(ip))
    }

    /// Whether the proxy may connect to `ip`, given or resolved: a public
    /// address for a name, or one in a range.
    pub fn address_allowed(&self, ip: IpAddr) -> bool {
        is_public(canonical(ip)) || self.in_range(ip)
    }
}

impl fmt::Display for Allowlist {
    /// The entries, comma-separated; `no host` for none.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.entries.is_empty() {
            return f.write_str("no host");
        }
        for (i, entry) in self.entries.iter().enumerate() {
            if i > 0 {
                f.write_str(", ")?;
            }
            write!(f, "{entry}")?;
        }
        Ok(())
    }
}

/// `host[:port]`, with an IPv6 host in brackets.
pub fn split_port(authority: &str) -> Result<(&str, Option<u16>), String> {
    let port_of = |p: &str| -> Result<u16, String> {
        if p.is_empty() || p.len() > 5 || !p.bytes().all(|b| b.is_ascii_digit()) {
            return Err("invalid port".into());
        }
        p.parse::<u16>()
            .ok()
            .filter(|&p| p != 0)
            .ok_or_else(|| "invalid port".into())
    };
    if authority.starts_with('[') {
        let end = authority.find(']').ok_or("unclosed bracket")?;
        let (host, rest) = authority.split_at(end + 1);
        return match rest.strip_prefix(':') {
            Some(p) => Ok((host, Some(port_of(p)?))),
            None if rest.is_empty() => Ok((host, None)),
            None => Err("text after the address".into()),
        };
    }
    match authority.rsplit_once(':') {
        Some((host, p)) => Ok((host, Some(port_of(p)?))),
        None => Ok((authority, None)),
    }
}

#[cfg(feature = "serde")]
impl serde::Serialize for Allowlist {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_seq(self.entries())
    }
}

#[cfg(feature = "serde")]
impl<'de> serde::Deserialize<'de> for Allowlist {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Entries;
        impl<'de> serde::de::Visitor<'de> for Entries {
            type Value = Allowlist;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a list of allowlist entries")
            }

            fn visit_seq<A: serde::de::SeqAccess<'de>>(
                self,
                mut seq: A,
            ) -> Result<Allowlist, A::Error> {
                let mut entries: Vec<String> = Vec::new();
                while let Some(entry) = seq.next_element::<String>()? {
                    entries.push(entry);
                }
                Allowlist::new(entries).map_err(serde::de::Error::custom)
            }

            // Version 1 wrote proxy ports here; whatever order the
            // document's keys come in, the error names the change.
            fn visit_map<A: serde::de::MapAccess<'de>>(self, _: A) -> Result<Allowlist, A::Error> {
                Err(serde::de::Error::custom(
                    "`net.proxy` is a list of allowlist entries in policy format version 2; \
                     the proxy ports of version 1 are not read (see the policy format reference)",
                ))
            }
        }
        deserializer.deserialize_any(Entries)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    fn ip(s: &str) -> Host {
        Host::Ip(s.parse().unwrap())
    }

    #[test]
    fn names_have_one_form() {
        let want = Host::Name("allowed.com".into());
        for s in ["allowed.com", "ALLOWED.COM.", "Allowed.Com"] {
            assert_eq!(Host::parse(s.as_bytes()), Ok(want.clone()), "{s}");
        }
    }

    #[test]
    fn every_ipv4_notation_is_one_address() {
        for s in [
            "127.0.0.1",
            "2130706433",
            "0x7f000001",
            "017700000001",
            "0x7f.1",
            "127.1",
            "127.0.1",
            "0177.0.0.01",
            "[::ffff:127.0.0.1]",
            "127.0.0.1.",
        ] {
            assert_eq!(Host::parse(s.as_bytes()), Ok(ip("127.0.0.1")), "{s}");
        }
        assert_eq!(Host::parse(b"[2001:db8::1]"), Ok(ip("2001:db8::1")));
    }

    #[test]
    fn what_no_host_is_is_refused() {
        for s in [
            &b"allowed.com\0.evil.com"[..],
            b"allowed.com%2e",
            b"user@allowed.com",
            b"allowed.com/x",
            b"allowed .com",
            b"allowed..com",
            b"-allowed.com",
            b"",
            b".",
            b"1.2.3.999",
            b"1.2.3.4.5",
            b"0x",
            b"256.1",
            b"[fe80::1%25eth0]",
            "bücher.de".as_bytes(),
            b"allowed.com\r\n",
        ] {
            assert!(
                Host::parse(s).is_err(),
                "{}",
                String::from_utf8_lossy(s).escape_debug()
            );
        }
        assert!(Host::parse("a.".repeat(128).as_bytes()).is_err());
        assert!(Host::parse(format!("{}.com", "a".repeat(64)).as_bytes()).is_err());
    }

    #[test]
    fn private_and_metadata_addresses_are_not_public() {
        for s in [
            "127.0.0.1",
            "10.0.0.1",
            "172.16.0.1",
            "192.168.1.1",
            "169.254.169.254",
            "100.64.0.1",
            "0.0.0.0",
            "0.1.2.3",
            "224.0.0.1",
            "255.255.255.255",
            "192.0.2.10",
            "198.18.0.1",
            "::1",
            "::",
            "::ffff:10.0.0.1",
            "::ffff:127.0.0.1",
            "64:ff9b::a00:1",
            "64:ff9b::7f00:1",
            "fd00:ec2::254",
            "fe80::1",
            "ff02::1",
            "2001:db8::1",
            "::127.0.0.1",
            "192.88.99.1",
            "2002:7f00:1::1",
            "2002:a9fe:a9fe::1",
            "64:ff9b:1::7f00:1",
            "2001:0:7f00:1::1",
            "2001:20::1",
            "3fff::1",
            "fec0::1",
            "100::1",
            "5f00::1",
        ] {
            assert!(!is_public(s.parse().unwrap()), "{s}");
        }
        for s in [
            "93.184.215.14",
            "2606:4700::1111",
            "2001:200::1",
            "2001:4860:4860::8888",
            "2a00:1450:4001::1",
            "3fff:1000::1",
            "::ffff:8.8.8.8",
            "64:ff9b::808:808",
        ] {
            assert!(is_public(s.parse().unwrap()), "{s}");
        }
    }

    #[test]
    fn construction_fails_closed() {
        let none = Allowlist::new(Vec::<String>::new()).unwrap();
        assert!(!none.allows_host("crates.io") && !none.in_range([10, 0, 0, 1].into()));
        assert_eq!(none.to_string(), "no host");
        for e in ["*", "*.com", "*.com:443", "0.0.0.0/0", "[::]/0"] {
            assert!(
                matches!(Allowlist::new([e]), Err(AllowlistError::TooWide(_))),
                "{e}"
            );
        }
        for e in [
            "",
            "a b",
            "x.com:0",
            "x.com:99999",
            "*.1.2.3.4",
            "1.2.3.4:80",
            "host/8",
        ] {
            assert!(Allowlist::new([e]).is_err(), "{e}");
        }
    }

    #[test]
    fn names_wildcards_and_ports() {
        let a = Allowlist::new(["crates.io", "*.npmjs.org", "api.example.com:443"]).unwrap();
        assert!(a.allows_name("crates.io", 443));
        assert!(!a.allows_name("static.crates.io", 443));
        assert!(a.allows_name("registry.npmjs.org", 443));
        assert!(!a.allows_name("npmjs.org", 443));
        assert!(!a.allows_name("evilnpmjs.org", 443));
        assert!(a.allows_name("api.example.com", 443));
        assert!(!a.allows_name("api.example.com", 80));
        assert!(a.allows_host("api.example.com") && a.allows_host("registry.npmjs.org"));
        assert!(!a.allows_host("npmjs.org") && !a.allows_host("example.com"));
    }

    #[test]
    fn ranges_and_addresses() {
        let a = Allowlist::new(["192.0.2.0/24", "[2001:db8::]/32", "10.1.2.3"]).unwrap();
        assert!(a.in_range("192.0.2.10".parse().unwrap()));
        assert!(a.in_range("::ffff:192.0.2.10".parse().unwrap()));
        assert!(!a.in_range("192.0.3.1".parse().unwrap()));
        assert!(a.in_range("2001:db8::1".parse().unwrap()));
        assert!(a.in_range("10.1.2.3".parse().unwrap()));
        assert!(!a.in_range("10.1.2.4".parse().unwrap()));
        assert!(a.address_allowed("93.184.215.14".parse().unwrap()));
        assert!(!a.address_allowed("127.0.0.1".parse().unwrap()));
    }

    #[test]
    fn entries_are_canonical_and_read_back_to_themselves() {
        let a = Allowlist::new([
            "Crates.IO.",
            "*.NPMjs.org:443",
            "10.1.2.3",
            "0x7f.1/8",
            "[2001:DB8::]/32",
            "[::ffff:192.0.2.1]",
        ])
        .unwrap();
        let entries: Vec<String> = a.entries().collect();
        assert_eq!(
            entries,
            vec![
                "crates.io",
                "*.npmjs.org:443",
                "10.1.2.3/32",
                "127.0.0.1/8",
                "[2001:db8::]/32",
                "192.0.2.1/32"
            ]
        );
        assert_eq!(Allowlist::new(&entries).unwrap(), a);
        assert_eq!(
            a.to_string(),
            "crates.io, *.npmjs.org:443, 10.1.2.3/32, 127.0.0.1/8, [2001:db8::]/32, 192.0.2.1/32"
        );
    }
}
