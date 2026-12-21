//! The proxy end to end on loopback: a local echo host, a scripted resolver
//! that counts queries, HTTP and SOCKS5 clients.

use std::io::{Read, Write};
use std::net::{IpAddr, Shutdown, TcpListener, TcpStream};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use procage_proxy::{
    Allowlist, Decide, Flow, Host, Limits, Protocol, Proxy, Reason, Refusal, Resolve,
};

/// A name and its addresses.
type Answer = (String, Vec<IpAddr>);

/// Answers from a script and counts every query.
#[derive(Clone, Default)]
struct Script {
    answers: Arc<Mutex<Vec<Answer>>>,
    queries: Arc<AtomicUsize>,
}

impl Script {
    fn with(self, name: &str, addrs: &[&str]) -> Self {
        self.answers.lock().unwrap().push((
            name.into(),
            addrs.iter().map(|a| a.parse().unwrap()).collect(),
        ));
        self
    }
    fn queries(&self) -> usize {
        self.queries.load(Ordering::SeqCst)
    }
}

impl Resolve for Script {
    fn resolve(&self, name: &str) -> std::io::Result<Vec<IpAddr>> {
        self.queries.fetch_add(1, Ordering::SeqCst);
        self.answers
            .lock()
            .unwrap()
            .iter()
            .find(|(n, _)| n == name)
            .map(|(_, a)| a.clone())
            .ok_or_else(|| std::io::Error::other("no such name"))
    }
}

/// An echo host on loopback: returns its port.
fn echo() -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for s in l.incoming().flatten() {
            std::thread::spawn(move || {
                let mut r = s.try_clone().unwrap();
                let mut w = s;
                let _ = std::io::copy(&mut r, &mut w);
            });
        }
    });
    port
}

struct Served {
    run: procage_proxy::Run,
    refusals: Arc<Mutex<Vec<Refusal>>>,
}

fn serve(proxy: &Proxy) -> Served {
    let refusals = Arc::new(Mutex::new(Vec::new()));
    let sink = refusals.clone();
    let listeners = vec![
        (Protocol::Http, TcpListener::bind("127.0.0.1:0").unwrap()),
        (Protocol::Socks5, TcpListener::bind("127.0.0.1:0").unwrap()),
        (
            Protocol::Transparent,
            TcpListener::bind("127.0.0.1:0").unwrap(),
        ),
    ];
    let run = proxy
        .serve(listeners, move |r| sink.lock().unwrap().push(r))
        .unwrap();
    Served { run, refusals }
}

impl Served {
    fn http(&self) -> TcpStream {
        connect(self.run.addr(Protocol::Http).unwrap().port())
    }
    fn socks(&self) -> TcpStream {
        connect(self.run.addr(Protocol::Socks5).unwrap().port())
    }
    fn transparent(&self) -> TcpStream {
        connect(self.run.addr(Protocol::Transparent).unwrap().port())
    }
    fn refusals(&self) -> Vec<Refusal> {
        // A refusal is recorded right after the answer is written.
        std::thread::sleep(Duration::from_millis(50));
        self.refusals.lock().unwrap().clone()
    }
}

fn connect(port: u16) -> TcpStream {
    let s = TcpStream::connect(("127.0.0.1", port)).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    s
}

/// Sends a CONNECT and returns the status line.
fn http_connect(s: &mut TcpStream, authority: &str) -> String {
    write!(
        s,
        "CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n\r\n"
    )
    .unwrap();
    head(s)
}

fn head(s: &mut TcpStream) -> String {
    let mut buf = Vec::new();
    let mut byte = [0u8; 1];
    while !buf.ends_with(b"\r\n\r\n") {
        match s.read(&mut byte) {
            Ok(1) => buf.push(byte[0]),
            _ => break,
        }
    }
    String::from_utf8_lossy(&buf)
        .lines()
        .next()
        .unwrap_or("")
        .to_string()
}

/// A SOCKS5 CONNECT to a domain; the reply code.
fn socks_domain(s: &mut TcpStream, name: &[u8], port: u16) -> u8 {
    s.write_all(&[5, 1, 0]).unwrap();
    let mut greeting = [0u8; 2];
    s.read_exact(&mut greeting).unwrap();
    assert_eq!(greeting, [5, 0]);
    let mut req = vec![5, 1, 0, 3, u8::try_from(name.len()).unwrap()];
    req.extend_from_slice(name);
    req.extend_from_slice(&port.to_be_bytes());
    s.write_all(&req).unwrap();
    let mut reply = [0u8; 10];
    s.read_exact(&mut reply).unwrap();
    reply[1]
}

/// Sends random bytes and checks they come back unchanged.
fn round_trip(s: &mut TcpStream) {
    let data: Vec<u8> = (0..65_536u32)
        .map(|i| (i.wrapping_mul(2_654_435_761) >> 13) as u8)
        .collect();
    let mut w = s.try_clone().unwrap();
    let sent = data.clone();
    let writer = std::thread::spawn(move || w.write_all(&sent).unwrap());
    let mut got = vec![0u8; data.len()];
    s.read_exact(&mut got).unwrap();
    writer.join().unwrap();
    assert!(got == data, "the relay changed the bytes");
}

fn allowed(script: &Script) -> Proxy {
    Proxy::new(Allowlist::new(["allowed.test", "*.allowed.test", "127.0.0.1"]).unwrap())
        .with_resolver(script.clone())
}

#[test]
fn an_allowed_host_is_reached_unchanged_over_both_protocols() {
    let port = echo();
    let script = Script::default()
        .with("allowed.test", &["127.0.0.1"])
        .with("api.allowed.test", &["127.0.0.1"]);
    let served = serve(&allowed(&script));
    let mut s = served.http();
    assert_eq!(
        http_connect(&mut s, &format!("ALLOWED.TEST.:{port}")),
        "HTTP/1.1 200 Connection established"
    );
    round_trip(&mut s);
    let mut s = served.socks();
    assert_eq!(socks_domain(&mut s, b"api.allowed.test", port), 0);
    round_trip(&mut s);
    assert_eq!(script.queries(), 2, "one query per request");
    assert!(served.refusals().is_empty());
}

#[test]
fn a_host_not_on_the_list_is_refused_without_a_query() {
    let script = Script::default().with("evil.test", &["127.0.0.1"]);
    let served = serve(&allowed(&script));
    let mut s = served.http();
    assert_eq!(
        http_connect(&mut s, "evil.test:443"),
        "HTTP/1.1 403 Forbidden"
    );
    let mut s = served.socks();
    assert_eq!(socks_domain(&mut s, b"allowed.test\0.evil.test", 443), 2);
    let mut s = served.socks();
    assert_eq!(socks_domain(&mut s, b"evilallowed.test", 443), 2);
    assert_eq!(script.queries(), 0);
    let refusals = served.refusals();
    assert_eq!(refusals.len(), 3, "{refusals:?}");
    assert_eq!(refusals[0].host, "evil.test");
    assert_eq!(refusals[0].reason, Reason::NotAllowed);
    assert!(
        matches!(refusals[1].reason, Reason::Malformed(_)),
        "{refusals:?}"
    );
    assert_eq!(refusals[1].host, "allowed.test\\0.evil.test");
}

#[test]
fn literals_are_refused_unless_a_range_holds_them() {
    let port = echo();
    let script = Script::default();
    let proxy = Proxy::new(Allowlist::new(["allowed.test"]).unwrap()).with_resolver(script.clone());
    let served = serve(&proxy);
    for literal in [
        "2130706433",
        "0x7f.1",
        "017700000001",
        "[::ffff:127.0.0.1]",
        "127.1",
        "127.0.0.1",
    ] {
        let mut s = served.http();
        assert_eq!(
            http_connect(&mut s, &format!("{literal}:{port}")),
            "HTTP/1.1 403 Forbidden",
            "{literal}"
        );
    }
    let ranged = Proxy::new(Allowlist::new(["127.0.0.0/8"]).unwrap());
    let served = serve(&ranged);
    for literal in ["2130706433", "127.0.0.1"] {
        let mut s = served.http();
        assert_eq!(
            http_connect(&mut s, &format!("{literal}:{port}")),
            "HTTP/1.1 200 Connection established",
            "{literal}"
        );
        round_trip(&mut s);
    }
    assert_eq!(script.queries(), 0);
}

#[test]
fn an_allowed_name_that_resolves_inward_is_refused() {
    let script = Script::default()
        .with("allowed.test", &["127.0.0.1"])
        .with("meta.allowed.test", &["169.254.169.254"])
        .with("mapped.allowed.test", &["::ffff:10.0.0.1"]);
    let proxy = Proxy::new(Allowlist::new(["allowed.test", "*.allowed.test"]).unwrap())
        .with_resolver(script.clone());
    let served = serve(&proxy);
    for name in ["allowed.test", "meta.allowed.test", "mapped.allowed.test"] {
        let mut s = served.http();
        assert_eq!(
            http_connect(&mut s, &format!("{name}:80")),
            "HTTP/1.1 403 Forbidden"
        );
    }
    let reasons: Vec<Reason> = served.refusals().into_iter().map(|r| r.reason).collect();
    assert_eq!(
        reasons,
        [
            Reason::Address("127.0.0.1".parse().unwrap()),
            Reason::Address("169.254.169.254".parse().unwrap()),
            Reason::Address("::ffff:10.0.0.1".parse().unwrap()),
        ]
    );
}

#[test]
fn the_checked_address_is_the_one_connected_to() {
    let port = echo();
    // The first answer is refused, the second checked and used; a later
    // query would get only the refused one.
    let script = Script::default().with("allowed.test", &["10.0.0.1", "127.0.0.1"]);
    let proxy = Proxy::new(Allowlist::new(["allowed.test", "127.0.0.1"]).unwrap())
        .with_resolver(script.clone());
    let served = serve(&proxy);
    let mut s = served.http();
    assert_eq!(
        http_connect(&mut s, &format!("allowed.test:{port}")),
        "HTTP/1.1 200 Connection established"
    );
    round_trip(&mut s);
    assert_eq!(script.queries(), 1);
}

#[test]
fn plain_http_is_forwarded_only_for_the_host_it_names() {
    let port = echo();
    let script = Script::default().with("allowed.test", &["127.0.0.1"]);
    let served = serve(&allowed(&script));
    let mut s = served.http();
    let request =
        format!("GET http://allowed.test:{port}/x HTTP/1.1\r\nHost: allowed.test:{port}\r\n\r\n");
    s.write_all(request.as_bytes()).unwrap();
    // The echo host returns the request unchanged, in absolute form.
    let mut got = vec![0u8; request.len()];
    s.read_exact(&mut got).unwrap();
    assert_eq!(got, request.as_bytes());
    let mut s = served.http();
    write!(
        s,
        "GET http://allowed.test:{port}/ HTTP/1.1\r\nHost: evil.test\r\n\r\n"
    )
    .unwrap();
    assert_eq!(head(&mut s), "HTTP/1.1 400 Bad Request");
}

#[test]
fn a_run_is_bounded_and_ends_its_connections() {
    let port = echo();
    let script = Script::default().with("allowed.test", &["127.0.0.1"]);
    let mut limits = Limits::default();
    limits.connections = 2;
    limits.timeout = Duration::from_millis(300);
    let proxy = allowed(&script).with_limits(limits);
    let served = serve(&proxy);
    let mut open = served.http();
    assert_eq!(
        http_connect(&mut open, &format!("allowed.test:{port}")),
        "HTTP/1.1 200 Connection established"
    );
    // Never finishes its handshake: closed after the timeout.
    let mut stalled = served.http();
    let start = Instant::now();
    let mut byte = [0u8; 1];
    assert!(matches!(stalled.read(&mut byte), Ok(0) | Err(_)));
    assert!(start.elapsed() < Duration::from_secs(3));
    // Beyond the limit: closed at once.
    std::thread::sleep(Duration::from_millis(100));
    let _second = served.http();
    std::thread::sleep(Duration::from_millis(100));
    let mut third = served.http();
    assert!(matches!(third.read(&mut byte), Ok(0) | Err(_)));
    assert!(served.refusals().iter().any(|r| r.reason == Reason::Busy));
    // The run ends: the open relay is closed.
    drop(served);
    let start = Instant::now();
    assert!(matches!(open.read(&mut byte), Ok(0) | Err(_)));
    assert!(start.elapsed() < Duration::from_secs(3));
    let _ = open.shutdown(Shutdown::Both);
}

#[test]
fn a_refused_host_is_recorded_escaped() {
    let served = serve(&allowed(&Script::default()));
    let mut s = served.socks();
    assert_eq!(socks_domain(&mut s, b"a\x1b[31m.test\nx", 443), 2);
    let refusals = served.refusals();
    assert_eq!(refusals.len(), 1);
    assert!(
        refusals[0].host.chars().all(|c| !c.is_control()),
        "{:?}",
        refusals[0].host
    );
}

/// What holds a proxy (a cage, a child handle) stays unwind safe and
/// thread safe.
#[test]
fn a_proxy_and_its_run_are_unwind_and_thread_safe() {
    fn check<T: Send + Sync + std::panic::UnwindSafe + std::panic::RefUnwindSafe>() {}
    check::<Proxy>();
    check::<procage_proxy::Run>();
    check::<Allowlist>();
}

/// A target record in the SOCKS5 address form, as the supervisor writes it.
fn record(kind: u8, address: &[u8], port: u16) -> Vec<u8> {
    let mut r = vec![kind];
    if kind == 3 {
        r.push(u8::try_from(address.len()).unwrap());
    }
    r.extend_from_slice(address);
    r.extend_from_slice(&port.to_be_bytes());
    r
}

/// Whether the proxy closed `s` without sending anything.
fn closed_silently(s: &mut TcpStream) -> bool {
    let mut byte = [0u8; 1];
    matches!(s.read(&mut byte), Ok(0) | Err(_))
}

#[test]
fn a_routed_connection_is_decided_as_a_connect_and_never_answered() {
    let port = echo();
    let script = Script::default()
        .with("allowed.test", &["127.0.0.1"])
        .with("evil.test", &["127.0.0.1"]);
    let served = serve(&allowed(&script));
    // Allowed by name: the client's bytes follow the record, unchanged.
    let mut s = served.transparent();
    s.write_all(&record(3, b"Allowed.Test", port)).unwrap();
    round_trip(&mut s);
    // Allowed by range: the address itself.
    let mut s = served.transparent();
    s.write_all(&record(1, &[127, 0, 0, 1], port)).unwrap();
    round_trip(&mut s);
    assert_eq!(script.queries(), 1);
    // Refused: a name off the list (never resolved), an address in no
    // range, a malformed name, an unknown kind; each closed unanswered.
    for bytes in [
        record(3, b"evil.test", port),
        record(1, &[10, 0, 0, 1], port),
        record(3, b"allowed.test\0.evil.test", port),
        vec![9, 1, 2, 3],
    ] {
        let mut s = served.transparent();
        s.write_all(&bytes).unwrap();
        assert!(closed_silently(&mut s), "{bytes:?}");
    }
    assert_eq!(script.queries(), 1, "a refused name is never resolved");
    let refusals = served.refusals();
    assert_eq!(refusals.len(), 4, "{refusals:?}");
    assert!(refusals.iter().all(|r| r.protocol == Protocol::Transparent));
    assert_eq!(
        (refusals[0].host.as_str(), refusals[0].reason.clone()),
        ("evil.test", Reason::NotAllowed)
    );
    assert_eq!(
        (refusals[1].host.as_str(), refusals[1].reason.clone()),
        ("10.0.0.1", Reason::Address([10, 0, 0, 1].into()))
    );
    assert!(matches!(refusals[2].reason, Reason::Malformed(_)));
    assert!(matches!(refusals[3].reason, Reason::Malformed(_)));
    assert_eq!(Protocol::Transparent.to_string(), "transparent");
}

// ---- Decisions (a decider for what the allowlist does not allow) ----

/// Every flow a decider was asked about.
#[derive(Clone, Default)]
struct Asked(Arc<Mutex<Vec<Flow>>>);

impl Asked {
    fn push(&self, f: &Flow) {
        self.0.lock().unwrap().push(f.clone());
    }
    fn flows(&self) -> Vec<Flow> {
        self.0.lock().unwrap().clone()
    }
    fn hosts(&self) -> Vec<(String, u16, Protocol)> {
        self.flows()
            .into_iter()
            .map(|f| (f.host, f.port, f.protocol))
            .collect()
    }
}

/// A decider that records each flow and answers with `answer`.
fn recording(
    answer: impl Fn(&Flow) -> Result<bool, String> + Send + Sync + 'static,
) -> (impl Decide, Asked) {
    struct Rec<F>(Asked, F);
    impl<F: Fn(&Flow) -> Result<bool, String> + Send + Sync + 'static> Decide for Rec<F> {
        fn decide(&self, flow: &Flow) -> Result<bool, String> {
            self.0.push(flow);
            (self.1)(flow)
        }
    }
    impl<F> std::panic::UnwindSafe for Rec<F> {}
    impl<F> std::panic::RefUnwindSafe for Rec<F> {}
    let asked = Asked::default();
    (Rec(asked.clone(), answer), asked)
}

#[test]
fn a_decider_answers_once_what_the_list_does_not_allow() {
    let port = echo();
    let script = Script::default()
        .with("listed.test", &["127.0.0.1"])
        .with("yes.test", &["127.0.0.1"])
        .with("no.test", &["127.0.0.1"]);
    let (decider, asked) = recording(|f| Ok(f.host == "yes.test"));
    let proxy = Proxy::new(Allowlist::new(["listed.test", "127.0.0.1"]).unwrap())
        .with_resolver(script.clone())
        .with_decider(decider)
        .with_run(42);
    assert!(proxy.has_decider());
    let served = serve(&proxy);
    let mut s = served.http();
    assert_eq!(
        http_connect(&mut s, &format!("listed.test:{port}")),
        "HTTP/1.1 200 Connection established"
    );
    assert!(asked.flows().is_empty(), "a listed host is never asked");
    for _ in 0..3 {
        let mut s = served.http();
        assert_eq!(
            http_connect(&mut s, &format!("yes.test:{port}")),
            "HTTP/1.1 200 Connection established"
        );
        round_trip(&mut s);
        let mut s = served.socks();
        assert_eq!(socks_domain(&mut s, b"Yes.Test", port), 0);
    }
    let mut s = served.http();
    assert_eq!(
        http_connect(&mut s, "no.test:443"),
        "HTTP/1.1 403 Forbidden"
    );
    let mut s = served.socks();
    assert_eq!(socks_domain(&mut s, b"no.test", 443), 2);
    assert_eq!(
        asked.flows(),
        vec![
            Flow::new("yes.test", port, Protocol::Http, 42),
            Flow::new("no.test", 443, Protocol::Http, 42),
        ]
    );
    assert_eq!(script.queries(), 7, "the denied host is never resolved");
    let refusals = served.refusals();
    assert_eq!(refusals.len(), 2, "{refusals:?}");
    assert!(refusals.iter().all(|r| r.reason == Reason::Denied));
    assert_eq!(
        refusals[0].to_string(),
        "http no.test:443 refused: denied by the caller's decision"
    );
}

#[test]
fn every_route_gives_the_decider_one_canonical_host() {
    // A failed decision is not remembered, so each request asks again.
    let (decider, asked) = recording(|_| Err("ask later".into()));
    let proxy = Proxy::new(Allowlist::new(Vec::<String>::new()).unwrap())
        .with_resolver(Script::default())
        .with_decider(decider);
    let served = serve(&proxy);
    let mut s = served.http();
    assert_eq!(
        http_connect(&mut s, "Registry.NPMJS.org.:443"),
        "HTTP/1.1 403 Forbidden"
    );
    let mut s = served.http();
    write!(
        s,
        "GET http://registry.npmjs.org/x HTTP/1.1\r\nHost: REGISTRY.npmjs.org:80\r\n\r\n"
    )
    .unwrap();
    assert_eq!(head(&mut s), "HTTP/1.1 403 Forbidden");
    let mut s = served.socks();
    assert_eq!(socks_domain(&mut s, b"REGISTRY.npmjs.org", 443), 2);
    let mut s = served.transparent();
    s.write_all(&record(3, b"registry.npmjs.org.", 443))
        .unwrap();
    assert!(closed_silently(&mut s));
    for authority in [
        "[::ffff:93.184.215.14]:443",
        "[2606:4700:0:0::1111]:443",
        "xn--80ak6aa92e.com:443",
    ] {
        let mut s = served.http();
        assert_eq!(http_connect(&mut s, authority), "HTTP/1.1 403 Forbidden");
    }
    let npm = |p| ("registry.npmjs.org".to_string(), 443u16, p);
    assert_eq!(
        asked.hosts(),
        vec![
            npm(Protocol::Http),
            ("registry.npmjs.org".into(), 80, Protocol::Http),
            npm(Protocol::Socks5),
            npm(Protocol::Transparent),
            ("93.184.215.14".into(), 443, Protocol::Http),
            ("2606:4700::1111".into(), 443, Protocol::Http),
            ("xn--80ak6aa92e.com".into(), 443, Protocol::Http),
        ]
    );
    let refusals = served.refusals();
    assert!(
        refusals
            .iter()
            .all(|r| r.reason == Reason::Undecided("ask later".into())),
        "{refusals:?}"
    );
    assert_eq!(refusals[0].reason.to_string(), "no decision: ask later");
}

#[test]
fn an_allow_all_decider_never_reaches_an_address_that_is_not_public() {
    let port = echo();
    let script = Script::default().with("inward.test", &["10.0.0.1", "127.0.0.1"]);
    let (decider, asked) = recording(|_| Ok(true));
    let proxy = Proxy::new(Allowlist::new(["allowed.test"]).unwrap())
        .with_resolver(script.clone())
        .with_decider(decider);
    let served = serve(&proxy);
    for authority in [
        "169.254.169.254:80".to_string(),
        format!("127.0.0.1:{port}"),
        "10.0.0.1:443".into(),
        "198.18.0.1:443".into(),
        "[::1]:443".into(),
        "[fd00::1]:443".into(),
        "[::ffff:127.0.0.1]:443".into(),
    ] {
        let mut s = served.http();
        assert_eq!(
            http_connect(&mut s, &authority),
            "HTTP/1.1 403 Forbidden",
            "{authority}"
        );
    }
    let mut s = served.transparent();
    s.write_all(&record(1, &[127, 0, 0, 1], port)).unwrap();
    assert!(closed_silently(&mut s));
    assert!(asked.flows().is_empty(), "{:?}", asked.hosts());
    // A name: decided, then refused for its address.
    let mut s = served.http();
    assert_eq!(
        http_connect(&mut s, &format!("inward.test:{port}")),
        "HTTP/1.1 403 Forbidden"
    );
    assert_eq!(asked.flows().len(), 1);
    let refusals = served.refusals();
    assert_eq!(refusals.len(), 9, "{refusals:?}");
    assert!(
        refusals
            .iter()
            .all(|r| matches!(r.reason, Reason::Address(_))),
        "{refusals:?}"
    );
    assert_eq!(
        refusals[8].reason,
        Reason::Address("10.0.0.1".parse().unwrap())
    );
}

#[test]
fn a_denied_name_is_not_rescued_by_its_address() {
    let script = Script::default().with("d.test", &["93.184.215.14"]);
    let (decider, asked) = recording(|_| Ok(false));
    let proxy = Proxy::new(Allowlist::new(Vec::<String>::new()).unwrap())
        .with_resolver(script.clone())
        .with_decider(decider);
    let served = serve(&proxy);
    let mut s = served.http();
    assert_eq!(http_connect(&mut s, "d.test:443"), "HTTP/1.1 403 Forbidden");
    let mut s = served.http();
    assert_eq!(
        http_connect(&mut s, "93.184.215.14:443"),
        "HTTP/1.1 403 Forbidden"
    );
    // The address is its own key: asked as itself, never as the name.
    assert_eq!(
        asked.hosts(),
        vec![
            ("d.test".into(), 443, Protocol::Http),
            ("93.184.215.14".into(), 443, Protocol::Http),
        ]
    );
    assert_eq!(script.queries(), 0);
}

#[test]
fn malformed_names_never_reach_the_decider() {
    let (decider, asked) = recording(|_| Ok(true));
    let proxy = Proxy::new(Allowlist::new(Vec::<String>::new()).unwrap()).with_decider(decider);
    let served = serve(&proxy);
    for name in [
        &b"a\x1b.test"[..],
        b"caf\xc3\xa9.test",
        b"a..test",
        b"-a.test",
    ] {
        let mut s = served.socks();
        assert_eq!(socks_domain(&mut s, name, 443), 2, "{name:?}");
    }
    assert!(asked.flows().is_empty());
    assert!(
        served
            .refusals()
            .iter()
            .all(|r| matches!(r.reason, Reason::Malformed(_)))
    );
}

#[test]
fn flows_waiting_for_a_decision_hold_the_run_s_connections() {
    let (release, gate) = std::sync::mpsc::channel::<()>();
    let gate = Mutex::new(gate);
    let (decider, asked) = recording(move |_| {
        let _ = gate.lock().unwrap().recv_timeout(Duration::from_secs(5));
        Ok(false)
    });
    let mut limits = Limits::default();
    limits.connections = 2;
    limits.timeout = Duration::from_secs(5);
    let proxy = Proxy::new(Allowlist::new(Vec::<String>::new()).unwrap())
        .with_decider(decider)
        .with_limits(limits);
    let served = serve(&proxy);
    let mut first = served.http();
    write!(first, "CONNECT a.test:443 HTTP/1.1\r\n\r\n").unwrap();
    let mut second = served.http();
    write!(second, "CONNECT b.test:443 HTTP/1.1\r\n\r\n").unwrap();
    std::thread::sleep(Duration::from_millis(200));
    let mut third = served.http();
    assert!(
        closed_silently(&mut third),
        "over the limit: closed at once"
    );
    assert!(served.refusals().iter().any(|r| r.reason == Reason::Busy));
    release.send(()).unwrap();
    release.send(()).unwrap();
    assert_eq!(head(&mut first), "HTTP/1.1 403 Forbidden");
    assert_eq!(head(&mut second), "HTTP/1.1 403 Forbidden");
    assert_eq!(asked.flows().len(), 2);
}

#[test]
fn a_decision_that_comes_after_the_run_ended_opens_nothing() {
    let port = echo();
    let script = Script::default().with("late.test", &["127.0.0.1"]);
    let (release, gate) = std::sync::mpsc::channel::<()>();
    let gate = Mutex::new(gate);
    let (decider, asked) = recording(move |_| {
        let _ = gate.lock().unwrap().recv_timeout(Duration::from_secs(5));
        Ok(true)
    });
    let proxy = Proxy::new(Allowlist::new(["127.0.0.1"]).unwrap())
        .with_resolver(script.clone())
        .with_decider(decider);
    let served = serve(&proxy);
    let mut s = served.http();
    write!(s, "CONNECT late.test:{port} HTTP/1.1\r\n\r\n").unwrap();
    while asked.flows().is_empty() {
        std::thread::sleep(Duration::from_millis(10));
    }
    let start = Instant::now();
    assert!(served.run.close());
    assert!(start.elapsed() < Duration::from_secs(2));
    release.send(()).unwrap();
    assert!(closed_silently(&mut s), "the closed run answers nothing");
}

#[test]
fn an_allowed_port_opens_no_other_port_of_the_host() {
    let (web, dot) = (echo(), echo());
    let script = Script::default().with("dns.test", &["127.0.0.1"]);
    let (decider, asked) = recording(move |f| Ok(f.port != dot));
    let served = serve(
        &Proxy::new(Allowlist::new(["127.0.0.0/8"]).unwrap())
            .with_resolver(script.clone())
            .with_decider(decider),
    );
    let mut s = served.http();
    assert_eq!(
        http_connect(&mut s, &format!("dns.test:{web}")),
        "HTTP/1.1 200 Connection established"
    );
    let mut s = served.http();
    assert_eq!(
        http_connect(&mut s, &format!("dns.test:{dot}")),
        "HTTP/1.1 403 Forbidden"
    );
    let mut s = served.transparent();
    s.write_all(&record(3, b"dns.test", dot)).unwrap();
    assert!(closed_silently(&mut s));
    // The denied port closes no other.
    let mut s = served.transparent();
    s.write_all(&record(3, b"dns.test", web)).unwrap();
    round_trip(&mut s);
    assert_eq!(
        asked.hosts(),
        vec![
            ("dns.test".into(), web, Protocol::Http),
            ("dns.test".into(), dot, Protocol::Http),
        ]
    );
    assert_eq!(script.queries(), 2, "a denied port is never resolved for");
}

#[test]
fn a_host_is_reached_at_the_first_address_that_accepts() {
    let port = echo();
    let script = Script::default()
        .with("dead-first.test", &["::1", "127.0.0.2", "127.0.0.1"])
        .with("inward-first.test", &["10.0.0.1", "127.0.0.1"])
        .with("dead.test", &["::1"]);
    let served = serve(
        &Proxy::new(
            Allowlist::new([
                "dead-first.test",
                "inward-first.test",
                "dead.test",
                "gone.test",
                "127.0.0.0/8",
                "[::1]",
            ])
            .unwrap(),
        )
        .with_resolver(script),
    );
    for name in ["dead-first.test", "inward-first.test"] {
        let start = Instant::now();
        let mut s = served.http();
        assert_eq!(
            http_connect(&mut s, &format!("{name}:{port}")),
            "HTTP/1.1 200 Connection established",
            "{name}"
        );
        round_trip(&mut s);
        assert!(start.elapsed() < Duration::from_secs(2), "{name}");
    }
    // A failure of the network is told from a refusal.
    for (name, reason, code) in [
        (
            "dead.test",
            Reason::Unreachable(std::io::ErrorKind::ConnectionRefused),
            5,
        ),
        ("gone.test", Reason::Unresolved, 4),
    ] {
        let mut s = served.http();
        assert_eq!(
            http_connect(&mut s, &format!("{name}:{port}")),
            "HTTP/1.1 502 Bad Gateway"
        );
        let mut s = served.socks();
        assert_eq!(socks_domain(&mut s, name.as_bytes(), port), code);
        assert_eq!(served.refusals().last().unwrap().reason, reason);
    }
}

#[test]
fn local_addresses_are_offered_only_when_asked_for_as_themselves() {
    let port = echo();
    let script = Script::default()
        .with("localhost", &["::1", "127.0.0.1"])
        .with("inward.test", &["10.0.0.1", "127.0.0.1"]);
    let targets = |local: bool| {
        let (decider, asked) = recording(|f| Ok(f.host != "10.0.0.1"));
        let mut proxy = Proxy::new(Allowlist::new(Vec::<String>::new()).unwrap())
            .with_resolver(script.clone())
            .with_decider(decider);
        if local {
            proxy = proxy.with_local_decisions();
        }
        let served = serve(&proxy);
        let codes: Vec<String> = [
            format!("127.0.0.1:{port}"),
            format!("localhost:{port}"),
            "10.0.0.1:443".into(),
            format!("inward.test:{port}"),
            "169.254.169.254:80".into(),
            "[fd00:ec2::254]:80".into(),
            "0.0.0.0:80".into(),
            "198.18.0.1:80".into(),
        ]
        .iter()
        .map(|t| http_connect(&mut served.http(), t)[9..12].to_string())
        .collect();
        let hosts: Vec<String> = asked.hosts().into_iter().map(|(h, _, _)| h).collect();
        (codes, hosts)
    };
    let (codes, hosts) = targets(false);
    assert!(codes.iter().all(|c| c == "403"), "{codes:?}");
    assert_eq!(hosts, ["inward.test"], "no question it could not honour");
    let (codes, hosts) = targets(true);
    assert_eq!(
        codes,
        ["200", "200", "403", "403", "403", "403", "403", "403"]
    );
    assert_eq!(hosts, ["127.0.0.1", "localhost", "10.0.0.1", "inward.test"]);
}

#[test]
fn may_reach_says_what_is_refused_unasked() {
    let name = |n: &str| Host::Name(n.into());
    let list = || Allowlist::new(["port.test:443", "10.1.0.0/16"]).unwrap();
    let plain = Proxy::new(list()).with_local_decisions();
    assert_eq!(plain.may_reach(&name("port.test"), None), Ok(()));
    assert_eq!(plain.may_reach(&name("port.test"), Some(443)), Ok(()));
    assert_eq!(
        plain.may_reach(&name("port.test"), Some(80)),
        Err(Reason::NotAllowed)
    );
    let ip = |s: &str| Host::Ip(s.parse().unwrap());
    assert_eq!(plain.may_reach(&ip("10.1.2.3"), Some(22)), Ok(()));
    assert_eq!(
        plain.may_reach(&ip("127.0.0.1"), Some(22)),
        Err(Reason::Address("127.0.0.1".parse().unwrap())),
        "without a decider the option offers nothing"
    );
    let asks = Proxy::new(list()).with_decider(|_: &Flow| false);
    assert_eq!(asks.may_reach(&name("port.test"), Some(80)), Ok(()));
    assert_eq!(asks.may_reach(&name("any.test"), None), Ok(()));
    assert!(asks.may_reach(&name("a.localhost"), None).is_err());
}

/// The cost of a decision (SC-002, SC-003): run with
/// `cargo test --release -p procage-proxy --test proxy -- --ignored --nocapture measure`.
#[test]
#[ignore = "a measurement"]
fn measure_decisions() {
    let port = echo();
    let names: Vec<String> = (0..400).map(|i| format!("h{i}.test")).collect();
    let mut script = Script::default().with("listed.test", &["127.0.0.1"]);
    for n in &names {
        script = script.with(n, &["127.0.0.1"]);
    }
    let median = |proxy: Proxy, host: &dyn Fn(usize) -> String| -> Duration {
        let served = serve(&proxy);
        let mut times: Vec<Duration> = (0..400)
            .map(|i| {
                let start = Instant::now();
                let mut s = served.http();
                let line = http_connect(&mut s, &format!("{}:{port}", host(i)));
                let t = start.elapsed();
                assert_eq!(line, "HTTP/1.1 200 Connection established");
                t
            })
            .collect();
        times.sort();
        times[200]
    };
    let base = || {
        Proxy::new(Allowlist::new(["listed.test", "127.0.0.1"]).unwrap())
            .with_resolver(script.clone())
    };
    let listed = |_| "listed.test".to_string();
    let none = median(base(), &listed);
    let with = median(base().with_decider(|_: &Flow| true), &listed);
    let first = median(base().with_decider(|_: &Flow| true), &|i| names[i].clone());
    let again = median(base().with_decider(|_: &Flow| true), &|_| names[0].clone());
    println!(
        "median CONNECT: listed, no decider {none:?}; listed, decider {with:?}; decided first time {first:?}; remembered {again:?}"
    );
}
