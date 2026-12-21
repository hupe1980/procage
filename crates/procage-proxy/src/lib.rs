//! An egress proxy with a domain allowlist, for sandboxed processes.
//!
//! [`Proxy`] serves HTTP `CONNECT`, plain HTTP in absolute form, SOCKS5
//! (`CONNECT`, no authentication) and routed connections that start with
//! their target ([`Protocol::Transparent`]) on listeners it is given. Each request
//! names one host, which [`Host::parse`] turns into one canonical value: that
//! value is checked against the [`Allowlist`] and is what the proxy
//! connects to. An allowed name is resolved once, after the check, and the
//! proxy connects only to addresses it checked, racing them when there are
//! several: an address that is not public (loopback, private, link-local,
//! cloud metadata, …) needs an allowlisted range. After the reply it relays
//! bytes unchanged; it never terminates TLS and sees no content.
//!
//! ```no_run
//! use std::net::TcpListener;
//! use procage_proxy::{Allowlist, Protocol, Proxy};
//!
//! let allow = Allowlist::new(["crates.io", "*.crates.io", "index.crates.io:443"])?;
//! let proxy = Proxy::new(allow);
//! let listener = TcpListener::bind("127.0.0.1:0")?;
//! let run = proxy.serve(vec![(Protocol::Http, listener)], |refusal| {
//!     eprintln!("proxy: {refusal}");
//! })?;
//! // HTTPS_PROXY=http://{run.addrs()[0].1} for the child; dropping `run`
//! // closes the listener and every connection.
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```
//!
//! The allowlist binds host names, not content: an allowed host that serves
//! other sites (shared hosting, domain fronting through a CDN) is reachable
//! with whatever those sites serve.
//!
//! A [`Decide`] (see [`Proxy::with_decider`]) answers the flows the
//! allowlist does not allow: once per host and port per run, before the
//! name is resolved. It widens the allowlist, never the address checks: a
//! name reaches no address that is not public unless an allowlisted range
//! holds it. [`Proxy::with_local_decisions`] offers it loopback and private
//! addresses too, asked for as themselves.

mod connect;
mod decide;
mod http;
mod resolve;
mod socks;
mod transparent;

use std::collections::HashMap;
use std::fmt;
use std::io::{self, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, Shutdown, SocketAddr, TcpListener, TcpStream};
use std::panic::{RefUnwindSafe, UnwindSafe};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use decide::Decisions;
pub use decide::{Decide, Flow};
pub use procage_policy::net::{Allowlist, AllowlistError, Host, HostError, is_public};
pub use resolve::{Resolve, SystemResolver};

/// The protocol a listener speaks.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Protocol {
    /// HTTP `CONNECT` and plain HTTP with an absolute URI.
    Http,
    /// SOCKS5 `CONNECT` without authentication.
    Socks5,
    /// A connection routed here by a third party that knows where the
    /// client meant to go (procage's supervisor on Linux tier T1): it
    /// starts with one target record in the SOCKS5 address form (kind `1`
    /// IPv4, `3` name, `4` IPv6; the address; the port, big-endian), then
    /// carries the client's bytes. Decided as a `CONNECT` to that target;
    /// nothing is ever sent back but the upstream's bytes, and a refused
    /// target is closed.
    Transparent,
}

impl fmt::Display for Protocol {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Protocol::Http => "http",
            Protocol::Socks5 => "socks5",
            Protocol::Transparent => "transparent",
        })
    }
}

/// A request the proxy refused.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Refusal {
    /// The host as the request named it, escaped (no control bytes).
    pub host: String,
    /// The port it asked for (0 when the request had none).
    pub port: u16,
    /// The listener's protocol.
    pub protocol: Protocol,
    /// Why it was refused.
    pub reason: Reason,
}

/// Why a request was refused.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Reason {
    /// No allowlist entry names the host (and port), or an address is in no
    /// range, and no decider allowed it. A refused name is never resolved.
    NotAllowed,
    /// The caller's decider denied the host at this port.
    Denied,
    /// The caller's decider failed to decide (the reason, escaped): the
    /// flow is refused and the next one asks again.
    Undecided(String),
    /// The address is not public and in no range: given as the request's
    /// address, or the first an allowed name resolved to. A decider is
    /// asked about one only with [`Proxy::with_local_decisions`].
    Address(IpAddr),
    /// The name did not resolve.
    Unresolved,
    /// The host was allowed and none of its addresses accepted: the kind of
    /// the first error.
    Unreachable(io::ErrorKind),
    /// The request was malformed, or its host is no host (the reason).
    Malformed(String),
    /// The run already has as many connections as its limit.
    Busy,
}

impl fmt::Display for Reason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Reason::NotAllowed => f.write_str("not on the allowlist"),
            Reason::Denied => f.write_str("denied by the caller's decision"),
            Reason::Undecided(why) => write!(f, "no decision: {why}"),
            Reason::Address(ip) => write!(f, "{ip} is not public"),
            Reason::Unresolved => f.write_str("does not resolve"),
            Reason::Unreachable(kind) => write!(f, "cannot connect: {kind}"),
            Reason::Malformed(why) => write!(f, "malformed request: {why}"),
            Reason::Busy => f.write_str("too many connections"),
        }
    }
}

impl fmt::Display for Refusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{} {}:{} refused: {}",
            self.protocol, self.host, self.port, self.reason
        )
    }
}

/// The bounds of a run.
#[derive(Debug, Clone, Copy)]
#[non_exhaustive]
pub struct Limits {
    /// Concurrent connections; more are closed at once.
    pub connections: usize,
    /// Time for a request's handshake, and for the connect.
    pub timeout: Duration,
}

impl Default for Limits {
    fn default() -> Self {
        Limits {
            connections: 64,
            timeout: Duration::from_secs(10),
        }
    }
}

/// An allowlist with a resolver and limits; [`Proxy::serve`] runs it on
/// listeners. Cheap to clone.
#[derive(Clone)]
pub struct Proxy {
    allow: Arc<Allowlist>,
    resolver: Arc<dyn Resolve>,
    limits: Limits,
    decider: Option<Arc<dyn Decide>>,
    local: bool,
    run: u32,
}

impl fmt::Debug for Proxy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Proxy")
            .field("allow", &self.allow)
            .field("limits", &self.limits)
            .field("decider", &self.decider.is_some())
            .field("local", &self.local)
            .field("run", &self.run)
            .finish_non_exhaustive()
    }
}

impl Proxy {
    /// A proxy for `allow`, with the system resolver and default limits.
    pub fn new(allow: Allowlist) -> Proxy {
        Proxy {
            allow: Arc::new(allow),
            resolver: Arc::new(SystemResolver),
            limits: Limits::default(),
            decider: None,
            local: false,
            run: 0,
        }
    }

    /// The same proxy with `resolver`.
    pub fn with_resolver(mut self, resolver: impl Resolve) -> Proxy {
        self.resolver = Arc::new(resolver);
        self
    }

    /// The same proxy with `limits`.
    pub fn with_limits(mut self, limits: Limits) -> Proxy {
        self.limits = limits;
        self
    }

    /// The same proxy with `decider` for what the allowlist does not
    /// allow: each run asks it once per host and port, before the name is
    /// resolved, and remembers the answer for the rest of the run. What
    /// [`may_reach`](Proxy::may_reach) refuses is never asked about; an
    /// allowed name still connects only to addresses the proxy checked. A
    /// flow waiting for a decision holds one of the run's connections.
    ///
    /// ```
    /// use procage_proxy::{Allowlist, Flow, Proxy};
    ///
    /// let proxy = Proxy::new(Allowlist::new(["crates.io"])?)
    ///     .with_decider(|flow: &Flow| flow.host == "pypi.org");
    /// # Ok::<(), procage_proxy::AllowlistError>(())
    /// ```
    pub fn with_decider(mut self, decider: impl Decide) -> Proxy {
        self.decider = Some(Arc::new(decider));
        self
    }

    /// The same proxy offering its decider loopback, private (RFC 1918) and
    /// unique local IPv6 addresses too, and `localhost`, instead of refusing
    /// them unasked. Only as the request's own host: any other name still
    /// reaches none of them, whoever answers its DNS. Link-local and known
    /// cloud metadata addresses stay refused. No effect without a decider.
    ///
    /// An allowed loopback port is whatever listens there on this host,
    /// another run's proxy included.
    pub fn with_local_decisions(mut self) -> Proxy {
        self.local = true;
        self
    }

    /// The same proxy naming its runs `run` in each [`Flow`] (procage: the
    /// process id of the run's first process).
    pub fn with_run(mut self, run: u32) -> Proxy {
        self.run = run;
        self
    }

    /// Whether a decider answers what the allowlist does not allow.
    pub fn has_decider(&self) -> bool {
        self.decider.is_some()
    }

    /// The allowlist.
    pub fn allowlist(&self) -> &Allowlist {
        &self.allow
    }

    /// What this proxy knows of `host` before it asks or resolves: `Ok`
    /// when the allowlist names it at `port` (at any port for `None`) or
    /// the decider is asked, else why it is refused.
    ///
    /// It lets a front end (procage's DNS answerer and connect routing on
    /// Linux tier T1) refuse early what the proxy would refuse; it allows
    /// nothing by itself.
    pub fn may_reach(&self, host: &Host, port: Option<u16>) -> Result<(), Reason> {
        match host {
            Host::Ip(ip) => {
                if !self.allow.in_range(*ip)
                    && !is_public(*ip)
                    && !(self.offers_local() && is_local(*ip))
                {
                    return Err(Reason::Address(*ip));
                }
            }
            // Loopback by definition (RFC 6761): no question about a name
            // that would be refused for its address after it.
            Host::Name(name) if is_localhost(name) => {
                let loopback = [Ipv4Addr::LOCALHOST.into(), Ipv6Addr::LOCALHOST.into()];
                if !self.offers_local() && !loopback.iter().any(|&ip| self.allow.in_range(ip)) {
                    return Err(Reason::Address(loopback[0]));
                }
            }
            Host::Name(_) => {}
        }
        if self.decider.is_some() || self.lists(host, port) {
            Ok(())
        } else {
            Err(Reason::NotAllowed)
        }
    }

    /// Whether the allowlist allows `host` at `port` (`None`: at any port).
    fn lists(&self, host: &Host, port: Option<u16>) -> bool {
        match (host, port) {
            (Host::Ip(ip), _) => self.allow.in_range(*ip),
            (Host::Name(name), Some(port)) => self.allow.allows_name(name, port),
            (Host::Name(name), None) => self.allow.allows_host(name),
        }
    }

    fn offers_local(&self) -> bool {
        self.local && self.decider.is_some()
    }

    /// Serves `listeners` until the returned [`Run`] is dropped or closed,
    /// calling `on_refusal` for each refused request.
    ///
    /// Each listener gets a thread that blocks in `accept` (the listeners
    /// are set to blocking mode): an idle run never wakes, and a connection
    /// is taken as soon as it arrives.
    pub fn serve(
        &self,
        listeners: Vec<(Protocol, TcpListener)>,
        on_refusal: impl Fn(Refusal) + Send + Sync + RefUnwindSafe + UnwindSafe + 'static,
    ) -> io::Result<Run> {
        let shared = Arc::new(Shared {
            decisions: Decisions::default(),
            proxy: self.clone(),
            on_refusal: Box::new(on_refusal),
            stop: AtomicBool::new(false),
            active: AtomicUsize::new(0),
            next: AtomicU64::new(0),
            conns: Mutex::new(HashMap::new()),
            loops: Mutex::new(0),
            wakes: AtomicUsize::new(0),
            changed: Condvar::new(),
        });
        let mut run = Run {
            shared,
            addrs: Vec::new(),
            wakes: Vec::new(),
        };
        for (protocol, listener) in listeners {
            listener.set_nonblocking(false)?;
            let addr = listener.local_addr()?;
            let wake = listener.try_clone()?;
            *run.shared.loops() += 1;
            let shared = run.shared.clone();
            let spawned = std::thread::Builder::new()
                .name(format!("procage-proxy-{protocol}"))
                .spawn(move || {
                    accept(&shared, &listener, protocol);
                    *shared.loops() -= 1;
                    shared.changed.notify_all();
                });
            if let Err(e) = spawned {
                *run.shared.loops() -= 1;
                return Err(e);
            }
            run.addrs.push((protocol, addr));
            run.wakes.push(wake);
        }
        Ok(run)
    }

    /// Decides `host:port` and connects: the decision before any query,
    /// one resolution, and only to addresses that were checked.
    fn open(
        &self,
        decisions: &Decisions,
        host: &Host,
        port: u16,
        protocol: Protocol,
    ) -> Result<TcpStream, Reason> {
        self.may_reach(host, Some(port))?;
        if let Some(decider) = &self.decider
            && !self.lists(host, Some(port))
        {
            decisions.decide(&**decider, host, port, protocol, self.run)?;
        }
        let addrs = match host {
            Host::Ip(ip) => vec![*ip],
            Host::Name(name) => {
                let mut addrs = self
                    .resolver
                    .resolve(name)
                    .map_err(|_| Reason::Unresolved)?;
                let first = *addrs.first().ok_or(Reason::Unresolved)?;
                let localhost = self.offers_local() && is_localhost(name);
                addrs.retain(|&ip| {
                    self.allow.address_allowed(ip) || localhost && ip.to_canonical().is_loopback()
                });
                if addrs.is_empty() {
                    return Err(Reason::Address(first));
                }
                addrs
            }
        };
        connect::connect(&addrs, port, self.limits.timeout).map_err(Reason::Unreachable)
    }
}

/// `localhost` and the names below it: loopback by definition (RFC 6761).
fn is_localhost(name: &str) -> bool {
    name == "localhost" || name.ends_with(".localhost")
}

/// Whether [`Proxy::with_local_decisions`] offers `ip`: loopback, RFC 1918
/// and unique local addresses, without the cloud metadata services that
/// have a unique local address (AWS, Google Cloud).
fn is_local(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(a) => a.is_loopback() || a.is_private(),
        IpAddr::V6(a) => {
            const METADATA: [Ipv6Addr; 2] = [
                Ipv6Addr::new(0xfd00, 0xec2, 0, 0, 0, 0, 0, 0x254),
                Ipv6Addr::new(0xfd20, 0xce, 0, 0, 0, 0, 0, 0x254),
            ];
            a.is_loopback() || a.is_unique_local() && !METADATA.contains(&a)
        }
    }
}

/// A proxy serving one run's listeners. Dropping or [closing](Run::close)
/// it stops the accept loops, which close their listeners, and shuts down
/// every connection of the run.
#[derive(Debug)]
pub struct Run {
    shared: Arc<Shared>,
    addrs: Vec<(Protocol, SocketAddr)>,
    /// A copy of each listener, to wake its loop.
    wakes: Vec<TcpListener>,
}

/// How long stopping waits for the accept loops.
const STOP_DEADLINE: Duration = Duration::from_secs(1);

impl Run {
    /// The listeners' addresses.
    pub fn addrs(&self) -> &[(Protocol, SocketAddr)] {
        &self.addrs
    }

    /// The address of the first listener for `protocol`.
    pub fn addr(&self, protocol: Protocol) -> Option<SocketAddr> {
        self.addrs
            .iter()
            .find(|(p, _)| *p == protocol)
            .map(|(_, a)| *a)
    }

    /// Connections open right now.
    pub fn connections(&self) -> usize {
        self.shared.active.load(Ordering::Acquire)
    }

    /// Stops serving: shuts down every connection of the run, wakes the
    /// accept loops and waits until they have ended, at most a second.
    /// `true` when every loop ended. A loop that has not ended yet never
    /// serves again: after each `accept` it sees the stop and closes the
    /// connection unserved. Dropping a `Run` does the same.
    pub fn close(mut self) -> bool {
        self.stop()
    }

    fn stop(&mut self) -> bool {
        {
            let mut conns = self.shared.lock();
            self.shared.stop.store(true, Ordering::Release);
            for stream in conns.values().flatten() {
                let _ = stream.shutdown(Shutdown::Both);
            }
            conns.clear();
        }
        // Wakes a loop parked on the stop (resource exhaustion).
        self.shared.changed.notify_all();
        for listener in self.wakes.drain(..) {
            wake(listener);
        }
        let deadline = Instant::now() + STOP_DEADLINE;
        let mut loops = self.shared.loops();
        while *loops > 0 {
            let Some(left) = deadline.checked_duration_since(Instant::now()) else {
                return false;
            };
            loops = self
                .shared
                .changed
                .wait_timeout(loops, left)
                .unwrap_or_else(|e| e.into_inner())
                .0;
        }
        true
    }
}

impl Drop for Run {
    fn drop(&mut self) {
        self.stop();
    }
}

/// Makes a loop blocked in `accept` on `listener` return. On Linux,
/// shutting a listening socket down does that (`accept` fails with
/// `EINVAL`), wherever the listener lives (procage's are in the child's
/// network namespace, out of the caller's reach by address).
#[cfg(target_os = "linux")]
fn wake(listener: TcpListener) {
    let socket = TcpStream::from(std::os::fd::OwnedFd::from(listener));
    let _ = socket.shutdown(Shutdown::Both);
}

/// Makes a loop blocked in `accept` on `listener` return: elsewhere a
/// shutdown does not wake `accept`, so it gets a connection of its own,
/// which it closes unserved.
#[cfg(not(target_os = "linux"))]
fn wake(listener: TcpListener) {
    let Ok(mut addr) = listener.local_addr() else {
        return;
    };
    if addr.ip().is_unspecified() {
        addr.set_ip(match addr {
            SocketAddr::V4(_) => IpAddr::from([127, 0, 0, 1]),
            SocketAddr::V6(_) => IpAddr::from(std::net::Ipv6Addr::LOCALHOST),
        });
    }
    let _ = TcpStream::connect_timeout(&addr, Duration::from_millis(100));
}

struct Shared {
    proxy: Proxy,
    decisions: Decisions,
    on_refusal: Box<dyn Fn(Refusal) + Send + Sync + RefUnwindSafe + UnwindSafe>,
    stop: AtomicBool,
    active: AtomicUsize,
    next: AtomicU64,
    /// Clones of each connection's sockets, to shut them down at the end.
    conns: Mutex<HashMap<u64, Vec<TcpStream>>>,
    /// Accept loops still running.
    loops: Mutex<usize>,
    /// Returns from `accept`, all loops together.
    wakes: AtomicUsize,
    /// Signalled when a loop ends and when the run stops.
    changed: Condvar,
}

impl fmt::Debug for Shared {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Shared")
            .field("active", &self.active)
            .finish_non_exhaustive()
    }
}

impl Shared {
    fn lock(&self) -> MutexGuard<'_, HashMap<u64, Vec<TcpStream>>> {
        self.conns.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn loops(&self) -> MutexGuard<'_, usize> {
        self.loops.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn stopped(&self) -> bool {
        self.stop.load(Ordering::Acquire)
    }

    /// Waits up to `timeout` unless the run stops meanwhile.
    fn pause(&self, timeout: Duration) {
        let loops = self.loops();
        if !self.stopped() {
            let _ = self.changed.wait_timeout(loops, timeout);
        }
    }

    /// Keeps a clone of `stream` for the end of the run; `false` (and the
    /// stream shut down) when the run already ended.
    fn register(&self, id: u64, stream: &TcpStream) -> bool {
        let mut conns = self.lock();
        if self.stop.load(Ordering::Acquire) {
            let _ = stream.shutdown(Shutdown::Both);
            return false;
        }
        if let Ok(clone) = stream.try_clone() {
            conns.entry(id).or_default().push(clone);
        }
        true
    }

    pub(crate) fn refuse(&self, refusal: Refusal) {
        (self.on_refusal)(refusal);
    }

    /// Decides and opens `host:port` for a request of `protocol`.
    pub(crate) fn open(
        &self,
        host: &Host,
        port: u16,
        protocol: Protocol,
    ) -> Result<TcpStream, Reason> {
        self.proxy.open(&self.decisions, host, port, protocol)
    }
}

/// Accepts until the run stops. It blocks in `accept`; a connection taken
/// after the stop is closed unserved.
fn accept(shared: &Arc<Shared>, listener: &TcpListener, protocol: Protocol) {
    loop {
        let accepted = listener.accept();
        shared.wakes.fetch_add(1, Ordering::Relaxed);
        if shared.stopped() {
            return;
        }
        let stream = match accepted {
            Ok((stream, _)) => stream,
            Err(e) => match e.kind() {
                io::ErrorKind::ConnectionAborted | io::ErrorKind::Interrupted => continue,
                // Out of descriptors or buffers: the connection is still
                // queued, so accepting again at once would spin. Waits a
                // little, or until the run stops.
                _ if matches!(e.raw_os_error(), Some(EMFILE | ENFILE | ENOBUFS | ENOMEM)) => {
                    shared.pause(Duration::from_millis(50));
                    continue;
                }
                _ => return,
            },
        };
        let limit = shared.proxy.limits.connections;
        if shared.active.fetch_add(1, Ordering::AcqRel) >= limit {
            shared.active.fetch_sub(1, Ordering::AcqRel);
            shared.refuse(Refusal {
                host: String::new(),
                port: 0,
                protocol,
                reason: Reason::Busy,
            });
            continue;
        }
        let shared = shared.clone();
        let spawned = std::thread::Builder::new()
            .name("procage-proxy-conn".into())
            .spawn({
                let shared = shared.clone();
                move || {
                    let id = shared.next.fetch_add(1, Ordering::Relaxed);
                    connection(&shared, id, stream, protocol);
                    shared.lock().remove(&id);
                    shared.active.fetch_sub(1, Ordering::AcqRel);
                }
            });
        if spawned.is_err() {
            shared.active.fetch_sub(1, Ordering::AcqRel);
        }
    }
}

fn connection(shared: &Shared, id: u64, mut client: TcpStream, protocol: Protocol) {
    if client.set_nonblocking(false).is_err() || !shared.register(id, &client) {
        return;
    }
    let timeout = Some(shared.proxy.limits.timeout);
    if client.set_read_timeout(timeout).is_err() || client.set_write_timeout(timeout).is_err() {
        return;
    }
    let opened = match protocol {
        Protocol::Http => http::handshake(shared, &mut client),
        Protocol::Socks5 => socks::handshake(shared, &mut client),
        Protocol::Transparent => transparent::handshake(shared, &mut client),
    };
    let Some((mut upstream, pending)) = opened else {
        return;
    };
    if !shared.register(id, &upstream)
        || client.set_read_timeout(None).is_err()
        || client.set_write_timeout(None).is_err()
        || upstream.write_all(&pending).is_err()
    {
        return;
    }
    relay(client, upstream);
}

/// Copies both ways, unchanged, until both directions end.
fn relay(client: TcpStream, upstream: TcpStream) {
    let (Ok(mut client_r), Ok(mut upstream_w)) = (client.try_clone(), upstream.try_clone()) else {
        return;
    };
    let up = std::thread::spawn(move || {
        let _ = io::copy(&mut client_r, &mut upstream_w);
        let _ = upstream_w.shutdown(Shutdown::Write);
    });
    let (mut upstream_r, mut client_w) = (upstream, client);
    let _ = io::copy(&mut upstream_r, &mut client_w);
    let _ = client_w.shutdown(Shutdown::Write);
    let _ = up.join();
}

// The resource-exhaustion errors of `accept` (no libc dependency here):
// the same numbers on Linux and the BSDs, except `ENOBUFS`.
const ENOMEM: i32 = 12;
const ENFILE: i32 = 23;
const EMFILE: i32 = 24;
#[cfg(any(target_os = "linux", target_os = "android"))]
const ENOBUFS: i32 = 105;
#[cfg(not(any(target_os = "linux", target_os = "android")))]
const ENOBUFS: i32 = 55;

/// `bytes` as a host for a refusal: escaped and at most 255 characters.
pub(crate) fn shown(bytes: &[u8]) -> String {
    let text: String = String::from_utf8_lossy(bytes).escape_debug().collect();
    text.chars().take(255).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Read;

    fn serve() -> Run {
        let allow = Allowlist::new(["example.invalid"]).unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        Proxy::new(allow)
            .serve(vec![(Protocol::Http, listener)], |_| {})
            .unwrap()
    }

    #[test]
    fn an_idle_run_does_not_wake_and_stops_at_once() {
        let run = serve();
        std::thread::sleep(Duration::from_millis(300));
        assert_eq!(run.shared.wakes.load(Ordering::Relaxed), 0);
        let shared = run.shared.clone();
        let start = Instant::now();
        assert!(run.close());
        assert!(start.elapsed() < Duration::from_millis(500));
        assert_eq!(*shared.loops(), 0);
    }

    #[test]
    fn a_connection_is_served_without_delay() {
        let run = serve();
        let addr = run.addr(Protocol::Http).unwrap();
        let mut times = Vec::new();
        for _ in 0..20 {
            let start = Instant::now();
            let mut client = TcpStream::connect(addr).unwrap();
            client
                .write_all(b"CONNECT nowhere.invalid:443 HTTP/1.1\r\n\r\n")
                .unwrap();
            let mut reply = [0u8; 12];
            client.read_exact(&mut reply).unwrap();
            times.push(start.elapsed());
            assert!(reply.starts_with(b"HTTP/1.1 403"), "{reply:?}");
        }
        times.sort();
        // The old loop slept 10 ms between polls.
        assert!(times[10] < Duration::from_millis(5), "{times:?}");
        assert!(run.close());
    }

    #[test]
    fn a_connection_after_the_stop_is_not_served() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let keep = listener.try_clone().unwrap();
        let allow = Allowlist::new(["example.invalid"]).unwrap();
        let run = Proxy::new(allow)
            .serve(vec![(Protocol::Http, listener)], |_| {})
            .unwrap();
        assert!(run.close());
        // On Linux the stop shut the listening socket down, so the
        // connection is refused even though `keep` holds it open.
        #[cfg(target_os = "linux")]
        {
            let err = TcpStream::connect(addr).unwrap_err();
            assert_eq!(err.kind(), std::io::ErrorKind::ConnectionRefused);
        }
        // Elsewhere the listener lives on in `keep`; nobody serves it.
        #[cfg(not(target_os = "linux"))]
        {
            let mut client = TcpStream::connect(addr).unwrap();
            client
                .set_read_timeout(Some(Duration::from_millis(200)))
                .unwrap();
            let mut byte = [0u8; 1];
            assert!(client.read(&mut byte).is_err());
        }
        drop(keep);
    }
}

#[cfg(test)]
mod golden;
