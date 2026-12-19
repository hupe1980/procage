//! Transparent egress on tier T1 (feature `proxy`): programs that ignore
//! the proxy variables reach the hosts a `Network::Proxy` allowlist names,
//! through the same proxy.
//!
//! The run's network namespace stays the boundary. Inside it:
//!
//! - every IPv4 address is local (one route the child sequence adds), and
//!   the run's own DNS answerer listens on `0.0.0.0:53`, so a query to any
//!   nameserver reaches it. It answers an allowed name with a **run
//!   address** of its own from `198.18.0.0/15` (benchmarking: no real host
//!   uses it, and the proxy refuses it), the same for the whole run;
//!   any other name gets `REFUSED`. With a decider, a name the allowlist
//!   does not allow is the decider's (port 0, protocol `dns`), through the
//!   run's own [`Decisions`], so the connect that follows is not asked
//!   again. No query ever leaves the run;
//! - the run's supervisor routes a TCP `connect` to a run address (its
//!   name) or to an address in an allowlisted range (with a decider, any
//!   public address) to the proxy's transparent listener, followed by a target record (the SOCKS5 address
//!   form), and the proxy decides it as a `CONNECT`. A connect to a proxy
//!   listener is performed as asked; any other connect is refused;
//! - a datagram to any other port meets no socket and fails at once, so
//!   HTTP/3 clients fall back to TCP.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::os::fd::OwnedFd;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use procage_policy::Allowlist;
use procage_policy::net::{Host, canonical, is_public};
use procage_proxy::{Decisions, Protocol};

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
/// The most queries a run's DNS waits on a decider for at once; more are
/// dropped (the client sends again).
pub(crate) const MAX_PENDING: usize = 64;

/// Whether `ip` is in the range run addresses come from.
pub(crate) fn is_run_address(ip: Ipv4Addr) -> bool {
    u32::from(ip).wrapping_sub(RANGE) < RANGE_SIZE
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

    /// The name the run handed `ip` out for.
    pub(crate) fn name_of(&self, ip: Ipv4Addr) -> Option<String> {
        let index = u32::from(ip).checked_sub(RANGE + 1)?;
        let t = self.0.lock().unwrap_or_else(|e| e.into_inner());
        t.by_index.get(usize::try_from(index).ok()?).cloned()
    }
}

/// What the supervisor needs to route a run's connects.
#[derive(Debug, Clone)]
pub(crate) struct Route {
    pub(crate) names: Arc<Names>,
    pub(crate) allow: Arc<Allowlist>,
    /// The proxy's listeners in the run's namespace (HTTP, SOCKS5), which
    /// the child reaches as asked.
    pub(crate) proxy_ports: Vec<u16>,
    /// Whether a decider answers what the allowlist does not allow: then a
    /// named run address and a public address go to the proxy, which
    /// decides them.
    pub(crate) decides: bool,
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
    /// Decides a TCP connect to `to`.
    pub(crate) fn decide(&self, to: SocketAddr) -> Routed {
        let (ip, port) = (canonical(to.ip()), to.port());
        if ip.is_loopback() {
            return if self.proxy_ports.contains(&port) {
                Routed::AsAsked
            } else {
                Routed::Refuse(SocketAddr::new(ip, port).to_string())
            };
        }
        match ip {
            IpAddr::V4(v4) if is_run_address(v4) => match self.names.name_of(v4) {
                Some(name) if self.decides || self.allow.allows_name(&name, port) => {
                    Routed::Relay(record_name(&name, port))
                }
                Some(name) => Routed::Refuse(format!("{name}:{port}")),
                None => Routed::Refuse(format!("{v4}:{port} (no name of this run)")),
            },
            _ if !ip.is_unspecified()
                && (self.allow.in_range(ip) || (self.decides && is_public(ip))) =>
            {
                Routed::Relay(record_ip(ip, port))
            }
            _ => Routed::Refuse(SocketAddr::new(ip, port).to_string()),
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

/// The transparent listener's address for a socket of `family`, as the
/// kernel reads it: `127.0.0.1`, or `::ffff:127.0.0.1` for an IPv6 socket.
pub(crate) fn relay_address(family: i32) -> Vec<u8> {
    let port = RELAY_PORT.to_be_bytes();
    if family == libc::AF_INET6 {
        let mut a = vec![0u8; 28];
        a[..2].copy_from_slice(&(libc::AF_INET6 as u16).to_ne_bytes());
        a[2..4].copy_from_slice(&port);
        a[8..24].copy_from_slice(&Ipv4Addr::LOCALHOST.to_ipv6_mapped().octets());
        a
    } else {
        let mut a = vec![0u8; 16];
        a[..2].copy_from_slice(&(libc::AF_INET as u16).to_ne_bytes());
        a[2..4].copy_from_slice(&port);
        a[4..8].copy_from_slice(&Ipv4Addr::LOCALHOST.octets());
        a
    }
}

/// What the run's DNS does with one datagram.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Reply {
    /// Sends this answer.
    Answer(Vec<u8>),
    /// Sends this `REFUSED`, and records the name (escaped) and why.
    Refused(Vec<u8>, String, String),
    /// Sends nothing (not a query).
    Nothing,
}

const NOERROR: u16 = 0;
const FORMERR: u16 = 1;
const NOTIMP: u16 = 4;
const REFUSED: u16 = 5;
const TYPE_A: u16 = 1;
const CLASS_IN: u16 = 1;

/// The run's answer to the datagram `query`: names `decide` allows get
/// their run address for `A` and an empty answer for every other type;
/// other names `REFUSED`, with `decide`'s reason. `decide` is called only
/// for a well-formed name. Never panics, whatever the bytes.
pub(crate) fn reply(
    query: &[u8],
    decide: impl FnOnce(&str) -> Result<(), String>,
    names: &Names,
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
    let with_question = |rcode: u16, answer: Option<Ipv4Addr>| -> Vec<u8> {
        let mut r = header(rcode, 1, u16::from(answer.is_some()));
        r.extend_from_slice(question);
        if let Some(ip) = answer {
            r.extend_from_slice(&[0xc0, 0x0c]);
            r.extend_from_slice(&TYPE_A.to_be_bytes());
            r.extend_from_slice(&CLASS_IN.to_be_bytes());
            r.extend_from_slice(&TTL.to_be_bytes());
            r.extend_from_slice(&[0, 4]);
            r.extend_from_slice(&ip.octets());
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
                with_question(REFUSED, None),
                shown(),
                "not a host name".into(),
            );
        }
    };
    if let Err(why) = decide(&host) {
        return Reply::Refused(with_question(REFUSED, None), shown(), why);
    }
    if kind != TYPE_A {
        return Reply::Answer(with_question(NOERROR, None));
    }
    match names.address_of(&host) {
        Some(ip) => Reply::Answer(with_question(NOERROR, Some(ip))),
        None => Reply::Refused(
            with_question(REFUSED, None),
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
    /// Serves `socket` (bound to `0.0.0.0:53` in the run's namespace) with
    /// the run's `decisions` and `names`; `refused` gets each refused name
    /// and why. With a decider each query is answered on a thread of its
    /// own (at most [`MAX_PENDING`]), so a slow decision holds only its
    /// own name; beyond that bound a query is answered at once from the
    /// allowlist and the run's decisions, and refused if neither knows it.
    pub(crate) fn start(
        socket: OwnedFd,
        decisions: Decisions,
        names: Arc<Names>,
        refused: impl Fn(String, String) + Send + Sync + 'static,
    ) -> std::io::Result<Answerer> {
        sys::prepare_dns(&socket).map_err(std::io::Error::from_raw_os_error)?;
        let socket = Arc::new(socket);
        let stop = Arc::new(AtomicBool::new(false));
        let (s, receive, halt) = (socket.clone(), socket.clone(), stop.clone());
        let threaded = decisions.has_decider();
        let pending = Arc::new(AtomicUsize::new(0));
        // `ask`: whether the decider may be asked; at the bound only the
        // allowlist and the run's remembered decisions answer.
        let answer = move |query: &[u8], from: &sys::QueryFrom, ask: bool| {
            let decide = |name: &str| {
                let host = Host::Name(name.into());
                let settled = if ask {
                    Some(decisions.decide(&host, 0, Protocol::Dns))
                } else {
                    decisions.settled(&host, 0, Protocol::Dns)
                };
                match settled {
                    Some(answer) => answer.map_err(|reason| reason.to_string()),
                    None => Err("no decision: too many pending decisions".into()),
                }
            };
            let answer = match reply(query, decide, &names) {
                Reply::Answer(a) => a,
                Reply::Refused(a, name, why) => {
                    refused(name, why);
                    a
                }
                Reply::Nothing => return,
            };
            let _ = sys::send_answer(&s, &answer, from);
        };
        let answer = Arc::new(answer);
        std::thread::Builder::new()
            .name("procage-dns".into())
            .stack_size(128 * 1024)
            .spawn(move || {
                let mut buf = [0u8; 512];
                while !halt.load(Ordering::Acquire) {
                    // A timeout or an interrupted receive: check the stop.
                    let Ok((len, from)) = sys::receive_query(&receive, &mut buf) else {
                        continue;
                    };
                    if !threaded {
                        answer(&buf[..len], &from, true);
                        continue;
                    }
                    if pending.fetch_add(1, Ordering::AcqRel) >= MAX_PENDING {
                        pending.fetch_sub(1, Ordering::AcqRel);
                        answer(&buf[..len], &from, false);
                        continue;
                    }
                    let query = buf[..len].to_vec();
                    let (answer, done, undo) = (answer.clone(), pending.clone(), pending.clone());
                    let spawned = std::thread::Builder::new()
                        .name("procage-dns-decide".into())
                        .spawn(move || {
                            answer(&query, &from, true);
                            done.fetch_sub(1, Ordering::AcqRel);
                        });
                    if spawned.is_err() {
                        undo.fetch_sub(1, Ordering::AcqRel);
                    }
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

    fn allow() -> Allowlist {
        Allowlist::new([
            "crates.io",
            "*.npmjs.org",
            "api.example.com:443",
            "10.1.0.0/16",
        ])
        .unwrap()
    }

    fn answer(r: Reply) -> Vec<u8> {
        match r {
            Reply::Answer(a) => a,
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn allowed_names_get_their_own_stable_run_address() {
        let (a, names) = (allow(), Names::default());
        let ok = |n: &str| {
            if a.allows_host(n) {
                Ok(())
            } else {
                Err("not on the allowlist".to_string())
            }
        };
        let first = answer(reply(&query(7, "Crates.IO", TYPE_A), ok, &names));
        assert_eq!(&first[..2], &7u16.to_be_bytes());
        assert_eq!(first[3] & 0xf, 0, "NOERROR");
        assert_eq!(&first[6..8], &[0, 1], "one answer");
        assert_eq!(&first[first.len() - 4..], &[198, 18, 0, 1]);
        let other = answer(reply(&query(8, "registry.npmjs.org", TYPE_A), ok, &names));
        assert_eq!(&other[other.len() - 4..], &[198, 18, 0, 2]);
        let again = answer(reply(&query(9, "crates.io.", TYPE_A), ok, &names));
        assert_eq!(&again[again.len() - 4..], &[198, 18, 0, 1]);
        assert_eq!(
            names.name_of(Ipv4Addr::new(198, 18, 0, 2)).as_deref(),
            Some("registry.npmjs.org")
        );
        assert_eq!(names.name_of(Ipv4Addr::new(198, 18, 0, 3)), None);
        assert_eq!(names.name_of(Ipv4Addr::new(198, 18, 0, 0)), None);
        // Every other type of an allowed name: an empty answer.
        for kind in [28, 65, 64, 16] {
            let empty = answer(reply(&query(1, "crates.io", kind), ok, &names));
            assert_eq!((empty[3] & 0xf, &empty[6..8]), (0, &[0u8, 0][..]), "{kind}");
        }
    }

    #[test]
    fn other_names_are_refused_and_named() {
        let (a, names) = (allow(), Names::default());
        let ok = |n: &str| {
            if a.allows_host(n) {
                Ok(())
            } else {
                Err("not on the allowlist".to_string())
            }
        };
        for name in [
            "evil.test",
            "npmjs.org",
            "crates.io.corp.example",
            "10.1.2.3",
        ] {
            match reply(&query(1, name, TYPE_A), ok, &names) {
                Reply::Refused(r, shown, _) => {
                    assert_eq!(r[3] & 0xf, 5, "{name}");
                    assert_eq!(shown, name);
                }
                other => panic!("{name}: {other:?}"),
            }
        }
        assert_eq!(names.name_of(Ipv4Addr::new(198, 18, 0, 1)), None);
        // A label with a control byte is shown escaped.
        let mut q = query(1, "x", TYPE_A);
        q[13] = 0x1b;
        let Reply::Refused(_, shown, _) = reply(&q, ok, &names) else {
            panic!();
        };
        assert_eq!(shown, "\\u{1b}");
    }

    #[test]
    fn malformed_queries_are_answered_without_a_name() {
        let names = Names::default();
        let ok = |_: &str| Ok(());
        assert_eq!(reply(&[0; 5], ok, &names), Reply::Nothing);
        let mut response = query(1, "crates.io", TYPE_A);
        response[2] |= 0x80;
        assert_eq!(reply(&response, ok, &names), Reply::Nothing);
        let mut two = query(1, "crates.io", TYPE_A);
        two[5] = 2;
        assert_eq!(answer(reply(&two, ok, &names))[3] & 0xf, 1);
        let mut pointer = query(1, "crates.io", TYPE_A);
        pointer[12] = 0xc0;
        assert_eq!(answer(reply(&pointer, ok, &names))[3] & 0xf, 1);
        let truncated = &query(1, "crates.io", TYPE_A)[..20];
        assert_eq!(answer(reply(truncated, ok, &names))[3] & 0xf, 1);
        let mut status = query(1, "crates.io", TYPE_A);
        status[2] |= 2 << 3;
        assert_eq!(answer(reply(&status, ok, &names))[3] & 0xf, 4);
        // Any bytes: no panic.
        for n in 0..2000u32 {
            let bytes: Vec<u8> = (0..(n % 70))
                .map(|i| (n.wrapping_mul(31) ^ (i * 7)) as u8)
                .collect();
            let _ = reply(&bytes, ok, &names);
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
        assert!(is_run_address(last));
        assert!(!is_run_address(Ipv4Addr::new(198, 20, 0, 0)));
        assert!(!is_run_address(Ipv4Addr::new(198, 17, 255, 255)));
    }

    #[test]
    fn connects_are_routed_by_name_or_range_only() {
        let names = Arc::new(Names::default());
        let route = Route {
            names: names.clone(),
            allow: Arc::new(allow()),
            proxy_ports: vec![3128, 1080],
            decides: false,
        };
        let crates = names.address_of("crates.io").unwrap();
        let api = names.address_of("api.example.com").unwrap();
        let at = |ip: &str, port: u16| SocketAddr::new(ip.parse().unwrap(), port);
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
    fn a_decided_query_is_answered_or_refused_with_its_reason() {
        let names = Names::default();
        let mut asked = Vec::new();
        let decide = |n: &str| {
            asked.push(n.to_string());
            Err("denied by the caller's decision".to_string())
        };
        match reply(&query(1, "Denied.Test.", TYPE_A), decide, &names) {
            Reply::Refused(r, shown, why) => {
                assert_eq!(r[3] & 0xf, 5);
                assert_eq!(shown, "Denied.Test");
                assert_eq!(why, "denied by the caller's decision");
            }
            other => panic!("{other:?}"),
        }
        assert_eq!(asked, ["denied.test"], "decided as the canonical name");
        let a = answer(reply(&query(2, "yes.test", TYPE_A), |_| Ok(()), &names));
        assert_eq!(&a[a.len() - 4..], &[198, 18, 0, 1]);
        // Malformed or non-name questions never reach the decision.
        for name in ["10.1.2.3", "a%b"] {
            let r = reply(
                &query(3, name, TYPE_A),
                |_| panic!("decided {name}"),
                &names,
            );
            assert!(
                !matches!(r, Reply::Answer(ref a) if a[3] & 0xf == 0),
                "{name}"
            );
        }
    }

    #[test]
    fn pending_decisions_are_bounded_and_listed_names_still_answered() {
        use std::net::{TcpListener, UdpSocket};
        use std::sync::atomic::AtomicUsize;
        use std::sync::{Condvar, Mutex};
        use std::time::{Duration, Instant};
        let calls = Arc::new(AtomicUsize::new(0));
        let gate = Arc::new((Mutex::new(false), Condvar::new()));
        let (c, g) = (calls.clone(), gate.clone());
        let proxy =
            procage_proxy::Proxy::new(allow()).with_decider(move |_: &procage_proxy::Flow| {
                c.fetch_add(1, Ordering::SeqCst);
                let (open, cv) = &*g;
                let _ =
                    cv.wait_timeout_while(open.lock().unwrap(), Duration::from_secs(10), |o| !*o);
                false
            });
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let run = proxy
            .serve(vec![(Protocol::Http, listener)], |_| {})
            .unwrap();
        let server = UdpSocket::bind("127.0.0.1:0").unwrap();
        let at = server.local_addr().unwrap();
        let refused = Arc::new(Mutex::new(Vec::new()));
        let r = refused.clone();
        let _answerer = Answerer::start(
            OwnedFd::from(server),
            run.decisions(),
            Arc::new(Names::default()),
            move |name, why| r.lock().unwrap().push((name, why)),
        )
        .unwrap();
        let client = UdpSocket::bind("127.0.0.1:0").unwrap();
        client
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        for i in 0..80u16 {
            client
                .send_to(&query(i, &format!("n{i}.test"), TYPE_A), at)
                .unwrap();
        }
        let start = Instant::now();
        while calls.load(Ordering::SeqCst) < MAX_PENDING && start.elapsed() < Duration::from_secs(5)
        {
            std::thread::sleep(Duration::from_millis(10));
        }
        // The 16 beyond the bound: refused at once, never asked.
        let mut buf = [0u8; 512];
        for _ in 0..16 {
            let (len, _) = client.recv_from(&mut buf).unwrap();
            assert_eq!(buf[3] & 0xf, 5, "{:?}", &buf[..len]);
        }
        // A listed name is answered at once.
        client
            .send_to(&query(100, "crates.io", TYPE_A), at)
            .unwrap();
        let (len, _) = client.recv_from(&mut buf).unwrap();
        assert_eq!(
            (u16::from_be_bytes([buf[0], buf[1]]), buf[3] & 0xf),
            (100, 0)
        );
        assert_eq!(&buf[len - 4..len - 2], &[198, 18]);
        assert_eq!(calls.load(Ordering::SeqCst), MAX_PENDING);
        assert!(
            refused
                .lock()
                .unwrap()
                .iter()
                .all(|(_, why)| why == "no decision: too many pending decisions")
        );
        let (open, cv) = &*gate;
        *open.lock().unwrap() = true;
        cv.notify_all();
    }

    #[test]
    fn with_a_decider_named_and_public_addresses_go_to_the_proxy() {
        let names = Arc::new(Names::default());
        let route = Route {
            names: names.clone(),
            allow: Arc::new(allow()),
            proxy_ports: vec![3128, 1080],
            decides: true,
        };
        let api = names.address_of("api.example.com").unwrap();
        let other = names.address_of("other.test").unwrap();
        let at = |ip: &str, port: u16| SocketAddr::new(ip.parse().unwrap(), port);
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
    fn the_relay_address_reads_back_as_the_listener() {
        use procage_policy::linux::endpoint::{Addr, parse};
        for family in [libc::AF_INET, libc::AF_INET6] {
            let Ok(Addr::Ip(a)) = parse(&relay_address(family)) else {
                panic!();
            };
            assert_eq!(canonical(a.ip()), IpAddr::from(Ipv4Addr::LOCALHOST));
            assert_eq!(a.port(), RELAY_PORT);
        }
    }
}
