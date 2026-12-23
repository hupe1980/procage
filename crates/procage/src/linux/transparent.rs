//! Transparent egress on tier T1 (feature `proxy`): programs that ignore
//! the proxy variables reach the hosts a `Network::Proxy` allowlist names,
//! through the same proxy.
//!
//! The run's network namespace stays the boundary. Inside it:
//!
//! - every address is local (routes the child sequence adds), and the run's
//!   own DNS answerer listens on port 53, so a query to any nameserver
//!   reaches it. It answers an allowed name with a **run address** of its
//!   own, the same for the whole run: `198.18.0.0/15` for `A`, and for
//!   `AAAA` the same address at the end of one in `2001:2::/48`
//!   (benchmarking ranges: no real host uses them, and the proxy refuses
//!   them); any other name does not exist (`NXDOMAIN`; musl takes no other refusal
//!   and waits for its timeout). With a decider every name gets one: the
//!   address grants nothing, and the connect to it is decided, at its port.
//!   No query ever leaves the run;
//! - the run's supervisor routes a TCP `connect` to a run address (its
//!   name) or to an address the proxy may reach ([`Proxy::may_reach`]) to
//!   the proxy's transparent listener, followed by a target record (the
//!   SOCKS5 address form), and the proxy decides it as a `CONNECT`. A
//!   connect to a proxy listener is performed as asked; any other connect
//!   is refused;
//! - run addresses are unreachable to datagrams, so a send to one fails at
//!   once and an HTTP/3 client falls back to TCP; elsewhere a datagram to
//!   another port meets no socket.
//!
//! Without IPv6 in the kernel the run keeps to IPv4 and `AAAA` answers stay
//! empty.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::os::fd::OwnedFd;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use procage_policy::net::{Host, canonical};
use procage_proxy::Proxy;

use super::sys;

/// The port of the proxy's transparent listener in the run's namespace.
pub(crate) const RELAY_PORT: u16 = 3129;

/// The first run address, `198.18.0.0` (`198.18.0.0/15`).
const RANGE: u32 = 0xc612_0000;
/// The size of the range.
const RANGE_SIZE: u32 = 1 << 17;
/// The most names a run's DNS hands out addresses for.
pub(crate) const MAX_NAMES: usize = 16_384;
/// The TTL of an answer, in seconds.
const TTL: u32 = 300;

/// The IPv6 range, `2001:2::/48`: the last 32 bits are the name's IPv4 run
/// address.
const RANGE_V6: u128 = 0x2001_0002 << 96;
const RANGE_V6_LEN: u8 = 48;

/// Whether `ip` is in a range run addresses come from.
pub(crate) fn is_run_address(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => u32::from(ip).wrapping_sub(RANGE) < RANGE_SIZE,
        IpAddr::V6(ip) => (u128::from(ip) ^ RANGE_V6) >> (128 - RANGE_V6_LEN) == 0,
    }
}

/// The IPv6 run address of the name with the run address `ip`.
fn v6_of(ip: Ipv4Addr) -> Ipv6Addr {
    Ipv6Addr::from(RANGE_V6 | u128::from(u32::from(ip)))
}

/// The routes of a run's network namespace.
pub(crate) fn routes() -> sys::Routes {
    let v4_len = RANGE_SIZE.leading_zeros() as u8 + 1;
    sys::Routes::new(
        (Ipv4Addr::from(RANGE), v4_len),
        (Ipv6Addr::from(RANGE_V6), RANGE_V6_LEN),
    )
}

/// A run's names and their run addresses: bounded, never reused within the
/// run, shared by its DNS answerer and its supervisor.
#[derive(Debug, Default)]
pub(crate) struct Names(Mutex<Table>);

#[derive(Debug, Default)]
struct Table {
    by_name: HashMap<String, u32>,
    by_index: Vec<String>,
}

impl Names {
    /// The run address of `name`, handed out now if it has none; `None`
    /// once the run has [`MAX_NAMES`].
    pub(crate) fn address_of(&self, name: &str) -> Option<Ipv4Addr> {
        let mut t = self.0.lock().unwrap_or_else(|e| e.into_inner());
        let index = match t.by_name.get(name) {
            Some(&i) => i,
            None if t.by_index.len() < MAX_NAMES => {
                let i = u32::try_from(t.by_index.len()).ok()?;
                t.by_index.push(name.to_string());
                t.by_name.insert(name.to_string(), i);
                i
            }
            None => return None,
        };
        // `.0` is skipped: the first name gets `198.18.0.1`.
        Some(Ipv4Addr::from(RANGE + 1 + index))
    }

    /// The name the run handed `ip` out for, in either family.
    pub(crate) fn name_of(&self, ip: IpAddr) -> Option<String> {
        let low = match ip {
            IpAddr::V4(ip) => u32::from(ip),
            IpAddr::V6(ip) => u32::try_from(u128::from(ip).checked_sub(RANGE_V6)?).ok()?,
        };
        let index = low.checked_sub(RANGE + 1)?;
        let t = self.0.lock().unwrap_or_else(|e| e.into_inner());
        t.by_index.get(usize::try_from(index).ok()?).cloned()
    }
}

/// What the supervisor needs to route a run's connects.
#[derive(Debug, Clone)]
pub(crate) struct Route {
    pub(crate) names: Arc<Names>,
    pub(crate) proxy: Proxy,
    /// The proxy's listeners in the run's namespace (HTTP, SOCKS5), which
    /// the child reaches as asked.
    pub(crate) proxy_ports: Vec<u16>,
}

/// What becomes of one TCP connect of a routed run.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Routed {
    /// Performed as asked: a proxy listener.
    AsAsked,
    /// Performed as a connect to the transparent listener, then this
    /// target record.
    Relay(Vec<u8>),
    /// Refused (`EPERM`); the target, for the record.
    Refuse(String),
}

impl Route {
    /// Decides a TCP connect to `to`. A loopback address other than the
    /// proxy's is the caller's host's, as in a request to the proxy: the
    /// run's own loopback serves nothing else.
    pub(crate) fn decide(&self, to: SocketAddr) -> Routed {
        let (ip, port) = (canonical(to.ip()), to.port());
        if ip.is_loopback() && self.proxy_ports.contains(&port) {
            return Routed::AsAsked;
        }
        let (host, record) = match ip {
            _ if is_run_address(ip) => match self.names.name_of(ip) {
                Some(name) => {
                    let record = record_name(&name, port);
                    (Host::Name(name), record)
                }
                None => {
                    let to = SocketAddr::new(ip, port);
                    return Routed::Refuse(format!("{to} (no name of this run)"));
                }
            },
            // To the kernel this is loopback, not the address a range holds.
            _ if ip.is_unspecified() => {
                return Routed::Refuse(SocketAddr::new(ip, port).to_string());
            }
            _ => (Host::Ip(ip), record_ip(ip, port)),
        };
        match self.proxy.may_reach(&host, Some(port)) {
            Ok(()) => Routed::Relay(record),
            Err(_) => Routed::Refuse(format!("{host}:{port}")),
        }
    }
}

fn record_name(name: &str, port: u16) -> Vec<u8> {
    // A canonical name is at most 253 bytes.
    let mut r = vec![3, u8::try_from(name.len()).unwrap_or(u8::MAX)];
    r.extend_from_slice(&name.as_bytes()[..name.len().min(255)]);
    r.extend_from_slice(&port.to_be_bytes());
    r
}

fn record_ip(ip: IpAddr, port: u16) -> Vec<u8> {
    let mut r = match ip {
        IpAddr::V4(a) => [&[1u8][..], &a.octets()].concat(),
        IpAddr::V6(a) => [&[4u8][..], &a.octets()].concat(),
    };
    r.extend_from_slice(&port.to_be_bytes());
    r
}

/// The transparent listener's address for a socket of `domain` whose
/// connect asked for `asked`, as the kernel reads it, and one to try where
/// the kernel has no `::1`. An IPv6 socket stays in the family it asked for:
/// one limited to IPv6 reaches no IPv4-mapped address, and one bound to such
/// an address no other.
pub(crate) fn relay_addresses(domain: i32, asked: IpAddr) -> (Vec<u8>, Option<Vec<u8>>) {
    let port = RELAY_PORT.to_be_bytes();
    let v6 = |ip: Ipv6Addr| {
        let mut a = vec![0u8; 28];
        a[..2].copy_from_slice(&(libc::AF_INET6 as u16).to_ne_bytes());
        a[2..4].copy_from_slice(&port);
        a[8..24].copy_from_slice(&ip.octets());
        a
    };
    let mapped = Ipv4Addr::LOCALHOST.to_ipv6_mapped();
    match (domain, canonical(asked)) {
        (libc::AF_INET6, IpAddr::V6(_)) => (v6(Ipv6Addr::LOCALHOST), Some(v6(mapped))),
        (libc::AF_INET6, IpAddr::V4(_)) => (v6(mapped), None),
        _ => {
            let mut a = vec![0u8; 16];
            a[..2].copy_from_slice(&(libc::AF_INET as u16).to_ne_bytes());
            a[2..4].copy_from_slice(&port);
            a[4..8].copy_from_slice(&Ipv4Addr::LOCALHOST.octets());
            (a, None)
        }
    }
}

/// What the run's DNS does with one datagram.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Reply {
    /// Sends this answer.
    Answer(Vec<u8>),
    /// Sends this refusal, and records the name (escaped) and why.
    Refused(Vec<u8>, String, String),
    /// Sends nothing (not a query).
    Nothing,
}

const NOERROR: u16 = 0;
const FORMERR: u16 = 1;
const NXDOMAIN: u16 = 3;
const NOTIMP: u16 = 4;
const REFUSED: u16 = 5;
const TYPE_A: u16 = 1;
const TYPE_AAAA: u16 = 28;
const CLASS_IN: u16 = 1;

/// The resolver settings of the host the run shares: a program's resolver
/// tries the search domains first for a name with fewer dots than `ndots`.
#[derive(Debug, Default)]
pub(crate) struct Search {
    domains: Vec<String>,
    ndots: usize,
}

impl Search {
    /// The settings in `/etc/resolv.conf`; none when it cannot be read.
    pub(crate) fn of_host() -> Search {
        Search::parse(&std::fs::read_to_string("/etc/resolv.conf").unwrap_or_default())
    }

    fn parse(text: &str) -> Search {
        let mut search = Search {
            domains: Vec::new(),
            ndots: 1,
        };
        for line in text.lines() {
            let mut words = line.split_ascii_whitespace();
            match words.next() {
                // The last of either wins.
                Some("search" | "domain") => {
                    search.domains = words
                        .map(|d| d.trim_end_matches('.').to_ascii_lowercase())
                        .filter(|d| !d.is_empty())
                        .collect();
                }
                Some("options") => {
                    if let Some(n) = words.filter_map(|w| w.strip_prefix("ndots:")).next_back() {
                        search.ndots = n.parse().unwrap_or(1);
                    }
                }
                _ => {}
            }
        }
        search
    }

    /// Whether `name` is a name with dots and a search domain that a
    /// resolver put behind it before trying the name itself. To answer it
    /// would send the program to a name it did not ask for. One label and a
    /// search domain (`git.corp.example`) is the name that was meant.
    fn expanded(&self, name: &str) -> bool {
        self.domains.iter().any(|domain| {
            name.strip_suffix(domain.as_str())
                .and_then(|rest| rest.strip_suffix('.'))
                .is_some_and(|rest| (1..self.ndots).contains(&rest.matches('.').count()))
        })
    }
}

/// Whether the run's DNS answers `name`; else why not.
fn answers(proxy: &Proxy, search: &Search, name: &str) -> Result<(), String> {
    if !proxy.allowlist().allows_host(name) && search.expanded(name) {
        return Err("a name with a search domain added".into());
    }
    proxy
        .may_reach(&Host::Name(name.into()), None)
        .map_err(|why| why.to_string())
}

/// The run's answer to the datagram `query`: names `judge` lets pass get
/// their run address for `A` and, with `v6`, for `AAAA`, and an empty
/// answer for every other type;
/// other names get `NXDOMAIN`, with the reason returned. `judge` is called
/// only for a well-formed name. Never panics, whatever the bytes.
pub(crate) fn reply(
    query: &[u8],
    judge: impl FnOnce(&str) -> Result<(), String>,
    names: &Names,
    v6: bool,
) -> Reply {
    let Some(head) = query.get(..12) else {
        return Reply::Nothing;
    };
    let flags = u16::from_be_bytes([head[2], head[3]]);
    if flags & 0x8000 != 0 {
        return Reply::Nothing;
    }
    let id = [head[0], head[1]];
    let rd = flags & 0x0100;
    let header = |rcode: u16, questions: u16, answers: u16| -> Vec<u8> {
        let flags = 0x8000 | rd | 0x0080 | rcode;
        let mut h = Vec::with_capacity(64);
        h.extend_from_slice(&id);
        h.extend_from_slice(&flags.to_be_bytes());
        h.extend_from_slice(&questions.to_be_bytes());
        h.extend_from_slice(&answers.to_be_bytes());
        h.extend_from_slice(&[0, 0, 0, 0]);
        h
    };
    if (flags >> 11) & 0xf != 0 {
        return Reply::Answer(header(NOTIMP, 0, 0));
    }
    if u16::from_be_bytes([head[4], head[5]]) != 1 {
        return Reply::Answer(header(FORMERR, 0, 0));
    }
    // The question: labels up to the root (no compression), type, class.
    let mut at = 12;
    let mut name = Vec::new();
    loop {
        let Some(&len) = query.get(at) else {
            return Reply::Answer(header(FORMERR, 0, 0));
        };
        at += 1;
        if len == 0 {
            break;
        }
        let label = query.get(at..at + usize::from(len));
        let Some(label) = label.filter(|_| len < 64 && at + usize::from(len) - 12 < 255) else {
            return Reply::Answer(header(FORMERR, 0, 0));
        };
        if !name.is_empty() {
            name.push(b'.');
        }
        name.extend_from_slice(label);
        at += usize::from(len);
    }
    let Some(tail) = query.get(at..at + 4) else {
        return Reply::Answer(header(FORMERR, 0, 0));
    };
    let (kind, class) = (
        u16::from_be_bytes([tail[0], tail[1]]),
        u16::from_be_bytes([tail[2], tail[3]]),
    );
    let question = &query[12..at + 4];
    let with_question = |rcode: u16, answer: Option<&[u8]>| -> Vec<u8> {
        let mut r = header(rcode, 1, u16::from(answer.is_some()));
        r.extend_from_slice(question);
        if let Some(address) = answer {
            r.extend_from_slice(&[0xc0, 0x0c]);
            r.extend_from_slice(&kind.to_be_bytes());
            r.extend_from_slice(&CLASS_IN.to_be_bytes());
            r.extend_from_slice(&TTL.to_be_bytes());
            r.extend_from_slice(&(address.len() as u16).to_be_bytes());
            r.extend_from_slice(address);
        }
        r
    };
    let shown = || -> String {
        let text: String = String::from_utf8_lossy(&name).escape_debug().collect();
        text.chars().take(255).collect()
    };
    let host = match Host::parse(&name) {
        Ok(Host::Name(host)) if class == CLASS_IN => host,
        _ if name.is_empty() || class != CLASS_IN => {
            return Reply::Answer(with_question(REFUSED, None));
        }
        _ => {
            return Reply::Refused(
                with_question(NXDOMAIN, None),
                shown(),
                "not a host name".into(),
            );
        }
    };
    if let Err(why) = judge(&host) {
        return Reply::Refused(with_question(NXDOMAIN, None), shown(), why);
    }
    if kind != TYPE_A && !(kind == TYPE_AAAA && v6) {
        return Reply::Answer(with_question(NOERROR, None));
    }
    match names.address_of(&host) {
        Some(ip) if kind == TYPE_AAAA => {
            Reply::Answer(with_question(NOERROR, Some(&v6_of(ip).octets())))
        }
        Some(ip) => Reply::Answer(with_question(NOERROR, Some(&ip.octets()))),
        None => Reply::Refused(
            with_question(NXDOMAIN, None),
            shown(),
            "too many names".into(),
        ),
    }
}

/// The run's DNS answerer: a thread on the run's UDP socket, until dropped.
pub(crate) struct Answerer {
    stop: Arc<AtomicBool>,
    socket: Arc<OwnedFd>,
}

impl Answerer {
    /// Serves `socket` (bound to port 53 in the run's namespace, for IPv6
    /// too unless the kernel has none) with
    /// what `proxy` may reach and the run's `names`; `refused` gets each
    /// refused name and why. Nothing here waits for a decider.
    pub(crate) fn start(
        socket: OwnedFd,
        proxy: Proxy,
        search: Search,
        names: Arc<Names>,
        refused: impl Fn(String, String) + Send + 'static,
    ) -> std::io::Result<Answerer> {
        let socket = std::net::UdpSocket::from(socket);
        let v6 = socket.local_addr()?.is_ipv6();
        let socket = OwnedFd::from(socket);
        sys::prepare_dns(&socket, v6).map_err(std::io::Error::from_raw_os_error)?;
        let socket = Arc::new(socket);
        let stop = Arc::new(AtomicBool::new(false));
        let (serving, halt) = (socket.clone(), stop.clone());
        std::thread::Builder::new()
            .name("procage-dns".into())
            .stack_size(128 * 1024)
            .spawn(move || {
                let mut buf = [0u8; 512];
                while !halt.load(Ordering::Acquire) {
                    // A timeout or an interrupted receive: check the stop.
                    let Ok((len, from)) = sys::receive_query(&serving, &mut buf) else {
                        continue;
                    };
                    let judge = |name: &str| answers(&proxy, &search, name);
                    let answer = match reply(&buf[..len], judge, &names, v6) {
                        Reply::Answer(a) => a,
                        Reply::Refused(a, name, why) => {
                            refused(name, why);
                            a
                        }
                        Reply::Nothing => continue,
                    };
                    let _ = sys::send_answer(&serving, &answer, &from);
                }
            })?;
        Ok(Answerer { stop, socket })
    }
}

impl Drop for Answerer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        // Wakes a receive in progress.
        sys::shut_down(&self.socket);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use procage_policy::Allowlist;
    use procage_proxy::Flow;

    fn query(id: u16, name: &str, kind: u16) -> Vec<u8> {
        let mut q = id.to_be_bytes().to_vec();
        // Recursion desired, one question.
        q.extend_from_slice(&[1, 0, 0, 1, 0, 0, 0, 0, 0, 0]);
        for label in name.split('.').filter(|l| !l.is_empty()) {
            q.push(u8::try_from(label.len()).unwrap());
            q.extend_from_slice(label.as_bytes());
        }
        q.push(0);
        q.extend_from_slice(&kind.to_be_bytes());
        q.extend_from_slice(&CLASS_IN.to_be_bytes());
        q
    }

    /// Whether `allow()` names `n`, as [`reply`]'s judge.
    fn listed(n: &str) -> Result<(), String> {
        answers(&Proxy::new(allow()), &Search::default(), n)
    }

    fn route(proxy: Proxy) -> (Arc<Names>, Route) {
        let names = Arc::new(Names::default());
        let route = Route {
            names: names.clone(),
            proxy,
            proxy_ports: vec![3128, 1080],
        };
        (names, route)
    }

    fn at(ip: &str, port: u16) -> SocketAddr {
        SocketAddr::new(ip.parse().unwrap(), port)
    }

    fn allow() -> Allowlist {
        Allowlist::new([
            "crates.io",
            "*.npmjs.org",
            "api.example.com:443",
            "10.1.0.0/16",
        ])
        .unwrap()
    }

    fn v4(a: u8, b: u8, c: u8, d: u8) -> IpAddr {
        Ipv4Addr::new(a, b, c, d).into()
    }

    fn answer(r: Reply) -> Vec<u8> {
        match r {
            Reply::Answer(a) => a,
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn allowed_names_get_their_own_stable_run_address() {
        let (ok, names) = (listed, Names::default());
        let first = answer(reply(&query(7, "Crates.IO", TYPE_A), ok, &names, true));
        assert_eq!(&first[..2], &7u16.to_be_bytes());
        assert_eq!(first[3] & 0xf, 0, "NOERROR");
        assert_eq!(&first[6..8], &[0, 1], "one answer");
        assert_eq!(&first[first.len() - 4..], &[198, 18, 0, 1]);
        let other = answer(reply(
            &query(8, "registry.npmjs.org", TYPE_A),
            ok,
            &names,
            true,
        ));
        assert_eq!(&other[other.len() - 4..], &[198, 18, 0, 2]);
        let again = answer(reply(&query(9, "crates.io.", TYPE_A), ok, &names, true));
        assert_eq!(&again[again.len() - 4..], &[198, 18, 0, 1]);
        assert_eq!(
            names.name_of(v4(198, 18, 0, 2)).as_deref(),
            Some("registry.npmjs.org")
        );
        assert_eq!(names.name_of(v4(198, 18, 0, 3)), None);
        assert_eq!(names.name_of(v4(198, 18, 0, 0)), None);
        // Every other type of an allowed name: an empty answer.
        for kind in [65, 64, 16] {
            let empty = answer(reply(&query(1, "crates.io", kind), ok, &names, true));
            assert_eq!((empty[3] & 0xf, &empty[6..8]), (0, &[0u8, 0][..]), "{kind}");
        }
    }

    #[test]
    fn other_names_are_refused_and_named() {
        let (ok, names) = (listed, Names::default());
        for name in [
            "evil.test",
            "npmjs.org",
            "crates.io.corp.example",
            "10.1.2.3",
        ] {
            match reply(&query(1, name, TYPE_A), ok, &names, true) {
                Reply::Refused(r, shown, _) => {
                    assert_eq!(r[3] & 0xf, 3, "{name}");
                    assert_eq!(shown, name);
                }
                other => panic!("{name}: {other:?}"),
            }
        }
        assert_eq!(names.name_of(v4(198, 18, 0, 1)), None);
        // A label with a control byte is shown escaped.
        let mut q = query(1, "x", TYPE_A);
        q[13] = 0x1b;
        let Reply::Refused(_, shown, _) = reply(&q, ok, &names, true) else {
            panic!();
        };
        assert_eq!(shown, "\\u{1b}");
    }

    #[test]
    fn malformed_queries_are_answered_without_a_name() {
        let names = Names::default();
        let ok = |_: &str| Ok(());
        assert_eq!(reply(&[0; 5], ok, &names, true), Reply::Nothing);
        let mut response = query(1, "crates.io", TYPE_A);
        response[2] |= 0x80;
        assert_eq!(reply(&response, ok, &names, true), Reply::Nothing);
        let mut two = query(1, "crates.io", TYPE_A);
        two[5] = 2;
        assert_eq!(answer(reply(&two, ok, &names, true))[3] & 0xf, 1);
        let mut pointer = query(1, "crates.io", TYPE_A);
        pointer[12] = 0xc0;
        assert_eq!(answer(reply(&pointer, ok, &names, true))[3] & 0xf, 1);
        let truncated = &query(1, "crates.io", TYPE_A)[..20];
        assert_eq!(answer(reply(truncated, ok, &names, true))[3] & 0xf, 1);
        let mut status = query(1, "crates.io", TYPE_A);
        status[2] |= 2 << 3;
        assert_eq!(answer(reply(&status, ok, &names, true))[3] & 0xf, 4);
        // Any bytes: no panic.
        for n in 0..2000u32 {
            let bytes: Vec<u8> = (0..(n % 70))
                .map(|i| (n.wrapping_mul(31) ^ (i * 7)) as u8)
                .collect();
            let _ = reply(&bytes, ok, &names, true);
        }
    }

    #[test]
    fn the_name_table_is_bounded() {
        let names = Names::default();
        for i in 0..MAX_NAMES {
            assert!(names.address_of(&format!("n{i}.test")).is_some());
        }
        assert_eq!(names.address_of("one-more.test"), None);
        assert!(
            names.address_of("n0.test").is_some(),
            "a known name keeps its address"
        );
        let last = names
            .address_of(&format!("n{}.test", MAX_NAMES - 1))
            .unwrap();
        assert!(is_run_address(last.into()));
        assert!(!is_run_address(v4(198, 20, 0, 0)));
        assert!(!is_run_address(v4(198, 17, 255, 255)));
    }

    #[test]
    fn connects_are_routed_by_name_or_range_only() {
        let (names, route) = route(Proxy::new(allow()));
        let crates = names.address_of("crates.io").unwrap();
        let api = names.address_of("api.example.com").unwrap();
        assert_eq!(
            route.decide(SocketAddr::new(crates.into(), 443)),
            Routed::Relay([&[3u8, 9][..], b"crates.io", &443u16.to_be_bytes()].concat())
        );
        assert_eq!(
            route.decide(SocketAddr::new(api.into(), 80)),
            Routed::Refuse("api.example.com:80".into())
        );
        assert!(matches!(
            route.decide(at("198.18.0.99", 443)),
            Routed::Refuse(_)
        ));
        assert_eq!(
            route.decide(at("10.1.2.3", 22)),
            Routed::Relay(vec![1, 10, 1, 2, 3, 0, 22])
        );
        assert_eq!(
            route.decide(at("::ffff:10.1.2.3", 22)),
            Routed::Relay(vec![1, 10, 1, 2, 3, 0, 22])
        );
        for refused in [
            at("1.1.1.1", 443),
            at("10.2.0.1", 443),
            at("0.0.0.0", 443),
            at("::", 1),
        ] {
            assert!(
                matches!(route.decide(refused), Routed::Refuse(_)),
                "{refused}"
            );
        }
        assert_eq!(route.decide(at("127.0.0.1", 3128)), Routed::AsAsked);
        assert_eq!(route.decide(at("::ffff:127.0.0.1", 1080)), Routed::AsAsked);
        assert!(matches!(
            route.decide(at("127.0.0.1", 8080)),
            Routed::Refuse(_)
        ));
        assert!(matches!(route.decide(at("::1", 22)), Routed::Refuse(_)));
    }

    #[test]
    fn a_refused_name_does_not_exist_and_has_its_reason() {
        let names = Names::default();
        let mut judged = Vec::new();
        let judge = |n: &str| {
            judged.push(n.to_string());
            Err("why".to_string())
        };
        match reply(&query(1, "Other.Test.", TYPE_A), judge, &names, true) {
            Reply::Refused(r, shown, why) => {
                assert_eq!(r[3] & 0xf, 3);
                assert_eq!((shown.as_str(), why.as_str()), ("Other.Test", "why"));
            }
            other => panic!("{other:?}"),
        }
        assert_eq!(judged, ["other.test"], "judged as the canonical name");
        for name in ["10.1.2.3", "a%b"] {
            let r = reply(
                &query(3, name, TYPE_A),
                |_| panic!("judged {name}"),
                &names,
                true,
            );
            assert!(
                !matches!(r, Reply::Answer(ref a) if a[3] & 0xf == 0),
                "{name}"
            );
        }
    }

    #[test]
    fn with_a_decider_every_name_is_answered_and_none_is_asked_about() {
        let proxy = Proxy::new(allow()).with_decider(|f: &Flow| panic!("asked about {f:?}"));
        let search = Search::default();
        for name in ["crates.io", "other.test", "git"] {
            assert_eq!(answers(&proxy, &search, name), Ok(()), "{name}");
        }
        assert_eq!(
            answers(&proxy, &search, "localhost"),
            Err("127.0.0.1 is not public".into())
        );
    }

    #[test]
    fn a_search_expansion_does_not_exist() {
        let cluster = Search::parse(
            "# comment\nnameserver 10.96.0.10\ndomain old.example\n\
             search default.svc.cluster.local svc.cluster.local Corp.Example.\n\
             options timeout:2 ndots:5\n",
        );
        let asks = Proxy::new(Allowlist::new(["db.prod.corp.example"]).unwrap())
            .with_decider(|_: &Flow| true);
        for expansion in [
            "api.example.com.default.svc.cluster.local",
            "api.example.com.svc.cluster.local",
            "api.example.com.corp.example",
        ] {
            assert!(answers(&asks, &cluster, expansion).is_err(), "{expansion}");
        }
        for asked in [
            "api.example.com",
            // One label: the expansion is what was meant.
            "git.corp.example",
            "corp.example",
            "notcorp.example",
            // Listed.
            "db.prod.corp.example",
            // As many dots as `ndots`: tried as it is.
            "a.b.c.d.e.f.corp.example",
        ] {
            assert_eq!(answers(&asks, &cluster, asked), Ok(()), "{asked}");
        }
        // The default, `ndots:1`: names with a dot are tried as they are.
        let desk = Search::parse("search corp.example\n");
        assert_eq!(answers(&asks, &desk, "ci.git.corp.example"), Ok(()));
        for odd in ["", "search", "options ndots:x", "search .\noptions"] {
            assert!(!Search::parse(odd).expanded("a.b.c"), "{odd:?}");
        }
    }

    #[test]
    fn with_local_decisions_loopback_and_private_go_to_the_proxy() {
        let (_, route) = route(
            Proxy::new(allow())
                .with_decider(|_: &Flow| false)
                .with_local_decisions(),
        );
        for asked in [
            at("127.0.0.1", 3000),
            at("::1", 3000),
            at("192.168.1.10", 80),
            at("fd00::1", 443),
        ] {
            assert!(matches!(route.decide(asked), Routed::Relay(_)), "{asked}");
        }
        assert_eq!(route.decide(at("127.0.0.1", 3128)), Routed::AsAsked);
        for refused in [
            at("169.254.169.254", 80),
            at("fd00:ec2::254", 80),
            at("0.0.0.0", 3000),
            at("::", 3000),
            at("198.18.0.99", 443),
        ] {
            assert!(
                matches!(route.decide(refused), Routed::Refuse(_)),
                "{refused}"
            );
        }
    }

    #[test]
    fn with_a_decider_named_and_public_addresses_go_to_the_proxy() {
        let (names, route) = route(Proxy::new(allow()).with_decider(|_: &Flow| false));
        let api = names.address_of("api.example.com").unwrap();
        let other = names.address_of("other.test").unwrap();
        // Any port of a named run address: the proxy decides the name.
        assert_eq!(
            route.decide(SocketAddr::new(api.into(), 80)),
            Routed::Relay([&[3u8, 15][..], b"api.example.com", &80u16.to_be_bytes()].concat())
        );
        assert!(matches!(
            route.decide(SocketAddr::new(other.into(), 443)),
            Routed::Relay(_)
        ));
        // A public address: decided as itself.
        assert_eq!(
            route.decide(at("93.184.215.14", 443)),
            Routed::Relay(vec![1, 93, 184, 215, 14, 1, 187])
        );
        assert!(matches!(
            route.decide(at("2606:4700::1111", 443)),
            Routed::Relay(_)
        ));
        // Never: a run address without a name, an address that is not
        // public, loopback other than the proxy.
        for refused in [
            at("198.18.0.99", 443),
            at("10.2.0.1", 443),
            at("169.254.169.254", 80),
            at("192.168.1.1", 80),
            at("fd00::1", 443),
            at("0.0.0.0", 443),
            at("127.0.0.1", 8080),
            at("::1", 22),
        ] {
            assert!(
                matches!(route.decide(refused), Routed::Refuse(_)),
                "{refused}"
            );
        }
    }

    #[test]
    fn a_name_has_one_address_in_each_family() {
        let names = Names::default();
        let a = answer(reply(&query(1, "crates.io", TYPE_A), listed, &names, true));
        let aaaa = answer(reply(
            &query(1, "crates.io", TYPE_AAAA),
            listed,
            &names,
            true,
        ));
        assert_eq!(&a[a.len() - 4..], &aaaa[aaaa.len() - 4..]);
        // Type AAAA, and 16 bytes of address.
        assert_eq!(&aaaa[aaaa.len() - 26..aaaa.len() - 24], &[0, 28]);
        assert_eq!(&aaaa[aaaa.len() - 18..aaaa.len() - 16], &[0, 16]);
        let v6: [u8; 16] = aaaa[aaaa.len() - 16..].try_into().unwrap();
        let v6 = IpAddr::from(v6);
        assert_eq!(v6.to_string(), "2001:2::c612:1");
        assert_eq!(names.name_of(v6).as_deref(), Some("crates.io"));
        // Without IPv6: empty, like any other type.
        let none = answer(reply(
            &query(1, "crates.io", TYPE_AAAA),
            listed,
            &names,
            false,
        ));
        assert_eq!((none[3] & 0xf, &none[6..8]), (0, &[0u8, 0][..]));
        // A refused name does not exist for AAAA either.
        assert!(matches!(
            reply(&query(1, "evil.test", TYPE_AAAA), listed, &names, true),
            Reply::Refused(..)
        ));
    }

    /// An address of either range is decided as its name, or refused: never
    /// as itself, whatever its other bits.
    #[test]
    fn a_run_address_is_never_an_address() {
        let local = Proxy::new(Allowlist::new(["crates.io", "[2001:2::]/32"]).unwrap())
            .with_decider(|_: &Flow| true)
            .with_local_decisions();
        let (names, route) = route(local);
        let name = names.address_of("crates.io").unwrap();
        assert_eq!(
            route.decide(SocketAddr::new(v6_of(name).into(), 443)),
            route.decide(SocketAddr::new(name.into(), 443))
        );
        for unknown in [
            "2001:2::",
            "2001:2::1",
            "2001:2::c612:0",
            "2001:2::c612:2",
            "2001:2::1:c612:1",
            "2001:2:0:1::c612:1",
            "2001:2::ffff:ffff:ffff:ffff",
        ] {
            let to = at(unknown, 443);
            assert!(is_run_address(to.ip()), "{unknown}");
            assert!(matches!(route.decide(to), Routed::Refuse(_)), "{unknown}");
        }
        assert!(!is_run_address("2001:2:1::c612:1".parse().unwrap()));
        assert!(!is_run_address("2001:3::c612:1".parse().unwrap()));
        assert!(!procage_policy::net::is_public(v6_of(name).into()));
    }

    #[test]
    fn a_relayed_socket_stays_in_its_family() {
        use procage_policy::linux::endpoint::{Addr, parse};
        let read = |bytes: &[u8]| match parse(bytes) {
            Ok(Addr::Ip(a)) => a.to_string(),
            other => panic!("{other:?}"),
        };
        for (domain, asked, first, second) in [
            (libc::AF_INET, "1.1.1.1", "127.0.0.1:3129", None),
            (
                libc::AF_INET6,
                "2606:4700::1111",
                "[::1]:3129",
                Some("[::ffff:127.0.0.1]:3129"),
            ),
            (
                libc::AF_INET6,
                "::ffff:1.1.1.1",
                "[::ffff:127.0.0.1]:3129",
                None,
            ),
        ] {
            let (a, b) = relay_addresses(domain, asked.parse().unwrap());
            assert_eq!(read(&a), first, "{asked}");
            assert_eq!(b.as_deref().map(read).as_deref(), second, "{asked}");
        }
    }
}
