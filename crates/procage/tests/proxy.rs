//! A cage's own proxy (feature `proxy`): each run reaches the hosts its
//! allowlist names through its own listener, and no other route. The test
//! binary runs itself as the caged child (`child_entry`), selected by
//! `PROCAGE_CHILD`.

use std::io::{Read, Write};
use std::net::{IpAddr, TcpListener, TcpStream, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Duration;

use procage::policy::{AbsPath, Access, Allowlist, FsRule, FsTarget, Network, Policy};
use procage::proxy::{Flow, Protocol, Resolve};
use procage::{Cage, CageOptions};
use std::sync::{Arc, Mutex};

fn abs(p: impl AsRef<Path>) -> AbsPath {
    AbsPath::new(p.as_ref().as_os_str().as_encoded_bytes()).unwrap()
}

fn exe() -> PathBuf {
    std::fs::canonicalize(std::env::current_exe().unwrap()).unwrap()
}

/// A policy that runs this test binary with the network through a proxy
/// for `entries` (HTTP and SOCKS5).
fn policy_for(entries: &[&str]) -> Policy {
    let mut p = policy();
    p.net = Network::Proxy(Allowlist::new(entries).unwrap());
    p
}

/// A policy that runs this test binary, its network through a proxy for
/// `allowed.test`.
fn policy() -> Policy {
    let mut p = Policy::default();
    #[cfg(target_os = "macos")]
    {
        use procage::policy::seatbelt;
        for dir in ["/usr/lib", "/System", "/bin", "/usr/bin"] {
            p.fs.push(FsRule::new(Access::Exec, FsTarget::Subpath(abs(dir))));
        }
        p.fs.push(FsRule::new(Access::Read, FsTarget::Literal(abs("/"))));
        p.fs.push(FsRule::new(Access::Exec, FsTarget::Literal(abs(exe()))));
        p.seatbelt
            .get_or_insert_with(Default::default)
            .rules
            .push(seatbelt::Rule::new(
                seatbelt::Effect::Allow,
                vec![seatbelt::Operation::SysctlRead],
                vec![],
            ));
    }
    #[cfg(target_os = "linux")]
    {
        p.base = procage::policy::Base::System;
        p.fs.push(FsRule::new(
            Access::Exec,
            FsTarget::Subpath(abs(exe().parent().unwrap())),
        ));
    }
    p.net = Network::Proxy(Allowlist::new(["allowed.test"]).unwrap());
    p
}

/// `allowed.test` is the loopback echo host; nothing else resolves.
#[derive(Clone)]
struct Local;

impl Resolve for Local {
    fn resolve(&self, name: &str) -> std::io::Result<Vec<IpAddr>> {
        match name {
            "allowed.test" | "other.test" | "yes.test" | "no.test" | "panic.test" => {
                Ok(vec!["127.0.0.1".parse().unwrap()])
            }
            "localhost" | "v6.test" => Ok(vec!["::1".parse().unwrap()]),
            _ => Err(std::io::Error::other("no such name")),
        }
    }
}

fn options() -> CageOptions {
    CageOptions::default().with_proxy_resolver(Local)
}

/// Whether this host can run a proxy-only cage (always on macOS; on Linux
/// T1, and T2 where the run's supervisor may take the child's sockets).
fn supported() -> bool {
    match Cage::with_options(&policy(), &options()) {
        Ok(_) => true,
        Err(e) => {
            println!("no proxy-only cage on this host: {e}");
            false
        }
    }
}

/// An echo host on loopback; its port.
fn echo() -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for s in l.incoming().flatten() {
            std::thread::spawn(move || {
                let (mut r, mut w) = (s.try_clone().unwrap(), s);
                let _ = std::io::copy(&mut r, &mut w);
            });
        }
    });
    port
}

fn run(cage: &Cage, action: &str) -> (Vec<String>, procage::Violations) {
    let mut cmd = Command::new(exe());
    cmd.args(["--exact", "child_entry", "--nocapture", "--test-threads=1"])
        .env("PROCAGE_CHILD", action)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = cage.spawn(&mut cmd).unwrap();
    let mut out = String::new();
    child
        .take_stdout()
        .unwrap()
        .read_to_string(&mut out)
        .unwrap();
    child.wait().unwrap();
    let results = out
        .lines()
        .filter_map(|l| l.split_once("procage-result: ").map(|(_, r)| r.to_string()))
        .collect();
    let _ = child.kill();
    (results, child.violations())
}

#[test]
fn child_entry() {
    let Ok(action) = std::env::var("PROCAGE_CHILD") else {
        return;
    };
    for step in action.split(';') {
        let (verb, arg) = step.split_once(':').unwrap_or((step, ""));
        let result = match verb {
            "via-http" => via_http(&proxy_addr("HTTPS_PROXY"), arg),
            "via-http-at" => {
                let (at, target) = arg.split_once('|').unwrap();
                via_http(at, target)
            }
            "via-socks" => via_socks(arg),
            // One `via-http-at` per address read from standard input.
            "stdin-tries" => {
                let mut tried = Vec::new();
                for line in std::io::stdin().lines() {
                    let line = line.unwrap();
                    tried.push(via_http(line.trim(), arg));
                }
                tried.join(",")
            }
            "env" => std::env::var(arg).unwrap_or_default(),
            "tcp" => errno(TcpStream::connect_timeout(
                &arg.parse().unwrap(),
                Duration::from_secs(2),
            )),
            "udp" => {
                let to: std::net::SocketAddr = arg.parse().unwrap();
                let own = if to.is_ipv6() { "[::]:0" } else { "0.0.0.0:0" };
                errno(std::net::UdpSocket::bind(own).and_then(|s| s.send_to(b"x", to)))
            }
            // A program that ignores the proxy variables: the system
            // resolver, then a plain TCP connection and an echo round trip.
            "direct" => direct(arg),
            "resolve" => match (arg, 0).to_socket_addrs() {
                Ok(addrs) => {
                    let mut all: Vec<_> = addrs.map(|a| a.ip()).collect();
                    all.sort_unstable();
                    let all: Vec<_> = all.iter().map(ToString::to_string).collect();
                    all.join(" ")
                }
                Err(_) => "unresolved".into(),
            },
            // An echo over a socket limited to IPv6: a name's IPv6
            // addresses only, or an address.
            #[cfg(target_os = "linux")]
            "only-v6" => only_v6(arg),
            // A datagram to a name's address of the family, from a socket
            // that is not connected.
            "udp-unconnected" => {
                let (family, target) = arg.split_once('|').unwrap();
                udp_unconnected(family == "6", target)
            }
            // Median microseconds of 200 echo round trips on new
            // connections: through `HTTPS_PROXY` with `CONNECT`, then
            // resolved and connected directly (routed on Linux T1).
            "measure" => {
                let median = |f: &dyn Fn() -> String| {
                    let mut times: Vec<u128> = (0..200)
                        .map(|_| {
                            let start = std::time::Instant::now();
                            assert_eq!(f(), "ok");
                            start.elapsed().as_micros()
                        })
                        .collect();
                    times.sort_unstable();
                    times[100]
                };
                let connect = median(&|| via_http(&proxy_addr("HTTPS_PROXY"), arg));
                let routed = median(&|| direct(arg));
                format!("connect {connect} routed {routed}")
            }
            // A datagram on a connected UDP socket, and the answer.
            "udp-answer" => {
                let reply = std::net::UdpSocket::bind("0.0.0.0:0").and_then(|s| {
                    s.connect(arg)?;
                    s.set_read_timeout(Some(Duration::from_secs(2)))?;
                    s.send(b"x")?;
                    s.recv(&mut [0u8; 16])
                });
                errno(reply)
            }
            // A DNS query sent unconnected (as musl does) to `server`:
            // where the answer came from, and its address.
            "dns-unconnected" => {
                let (server, name) = arg.split_once('|').unwrap();
                dns_unconnected(server, name)
            }
            #[cfg(target_os = "linux")]
            "net" => {
                let (kind, port) = arg.split_once('|').unwrap();
                code(procage::linux::testing::net_errno(
                    kind,
                    port.parse().unwrap(),
                ))
            }
            _ => format!("unknown action {step}"),
        };
        println!("procage-result: {result}");
    }
}

/// Resolves `host:port` with the system resolver and connects to its
/// first address, then an echo round trip: `ok`, `unresolved` or the errno.
fn direct(target: &str) -> String {
    let Some(addr) = target.to_socket_addrs().ok().and_then(|mut a| a.next()) else {
        return "unresolved".into();
    };
    match TcpStream::connect_timeout(&addr, Duration::from_secs(5)) {
        Ok(mut s) => {
            s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
            echoed(&mut s)
        }
        Err(e) => errno::<()>(Err(e)),
    }
}

#[cfg(target_os = "linux")]
fn only_v6(target: &str) -> String {
    let Some(addr) = resolved(target, true) else {
        return "unresolved".into();
    };
    let std::net::IpAddr::V6(ip) = addr.ip() else {
        unreachable!("an IPv6 address was asked for");
    };
    match procage::linux::testing::connect_only_v6(ip, addr.port()) {
        Ok(mut s) => {
            s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
            echoed(&mut s)
        }
        Err(e) => errno::<()>(Err(e)),
    }
}

fn resolved(target: &str, v6: bool) -> Option<std::net::SocketAddr> {
    let mut all = target.to_socket_addrs().ok()?;
    all.find(|a| a.is_ipv6() == v6)
}

fn udp_unconnected(v6: bool, target: &str) -> String {
    let Some(to) = resolved(target, v6) else {
        return "unresolved".into();
    };
    let own = if v6 { "[::]:0" } else { "0.0.0.0:0" };
    let s = std::net::UdpSocket::bind(own).unwrap();
    errno(s.send_to(b"x", to))
}

/// One `A` query for `name`, sent with `sendto` to `server:53` on an
/// unconnected socket: `<source of the answer> <answer address>`.
fn dns_unconnected(server: &str, name: &str) -> String {
    let mut q = vec![0x12, 0x34, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];
    for label in name.split('.') {
        q.push(u8::try_from(label.len()).unwrap());
        q.extend_from_slice(label.as_bytes());
    }
    q.extend_from_slice(&[0, 0, 1, 0, 1]);
    let own = if server.contains(':') {
        "[::]:0"
    } else {
        "0.0.0.0:0"
    };
    let s = std::net::UdpSocket::bind(own).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    if let Err(e) = s.send_to(&q, (server, 53)) {
        return errno::<()>(Err(e));
    }
    let mut buf = [0u8; 512];
    match s.recv_from(&mut buf) {
        Ok((n, from)) => {
            let a = &buf[n - 4..n];
            format!("{} {}.{}.{}.{}", from.ip(), a[0], a[1], a[2], a[3])
        }
        Err(e) => errno::<()>(Err(e)),
    }
}

fn errno<T>(r: std::io::Result<T>) -> String {
    match r {
        Ok(_) => "ok".into(),
        Err(e) => e.raw_os_error().map_or(e.to_string(), |n| n.to_string()),
    }
}

#[cfg(target_os = "linux")]
fn code(n: i32) -> String {
    if n == 0 { "ok".into() } else { n.to_string() }
}

/// The proxy's address from a proxy variable (`scheme://host:port`).
fn proxy_addr(var: &str) -> String {
    let url = std::env::var(var).unwrap_or_default();
    url.split_once("://")
        .map_or(url.clone(), |(_, a)| a.to_string())
}

/// `CONNECT host:port` through the proxy at `at`, then an echo round trip.
fn via_http(at: &str, target: &str) -> String {
    let mut s = match TcpStream::connect(at) {
        Ok(s) => s,
        Err(e) => return format!("proxy-{}", errno::<()>(Err(e))),
    };
    write!(s, "CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n").unwrap();
    let mut head = Vec::new();
    let mut byte = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") && s.read(&mut byte).unwrap_or(0) == 1 {
        head.push(byte[0]);
    }
    let status = String::from_utf8_lossy(&head)
        .split(' ')
        .nth(1)
        .unwrap_or("none")
        .to_string();
    if status != "200" {
        return status;
    }
    echoed(&mut s)
}

/// SOCKS5 `CONNECT` by name through `ALL_PROXY`, then an echo round trip.
fn via_socks(target: &str) -> String {
    let (host, port) = target.rsplit_once(':').unwrap();
    let mut s = match TcpStream::connect(proxy_addr("ALL_PROXY")) {
        Ok(s) => s,
        Err(e) => return format!("proxy-{}", errno::<()>(Err(e))),
    };
    s.write_all(&[5, 1, 0]).unwrap();
    let mut greeting = [0u8; 2];
    s.read_exact(&mut greeting).unwrap();
    let mut req = vec![5, 1, 0, 3, u8::try_from(host.len()).unwrap()];
    req.extend_from_slice(host.as_bytes());
    req.extend_from_slice(&port.parse::<u16>().unwrap().to_be_bytes());
    s.write_all(&req).unwrap();
    let mut reply = [0u8; 10];
    s.read_exact(&mut reply).unwrap();
    if reply[1] != 0 {
        return format!("socks-{}", reply[1]);
    }
    echoed(&mut s)
}

fn echoed(s: &mut TcpStream) -> String {
    s.write_all(b"ping").unwrap();
    let mut back = [0u8; 4];
    match s.read_exact(&mut back) {
        Ok(()) if &back == b"ping" => "ok".into(),
        _ => "no-echo".into(),
    }
}

#[test]
fn only_allowed_hosts_are_reached_and_refusals_are_reported() {
    if !supported() {
        return;
    }
    let port = echo();
    let opts = options().with_violations();
    let cage = Cage::with_options(&policy_for(&["allowed.test", "127.0.0.1"]), &opts).unwrap();
    let (got, record) = run(
        &cage,
        &format!(
            "via-http:allowed.test:{port};via-socks:allowed.test:{port};via-http:other.test:{port};via-socks:evil.test:443"
        ),
    );
    assert_eq!(got, ["ok", "ok", "403", "socks-2"]);
    let refused: Vec<String> = record
        .iter()
        .filter(|v| v.denied_by == procage::DeniedBy::Allowlist)
        .filter_map(|v| v.target.clone())
        .collect();
    assert!(
        refused
            .iter()
            .any(|t| t.starts_with(&format!("other.test:{port}")))
            && refused.iter().any(|t| t.starts_with("evil.test:443")),
        "{record:#?}"
    );
}

#[test]
fn every_direct_route_fails() {
    if !supported() {
        return;
    }
    let port = echo();
    // A datagram that leaves the run arrives here.
    let host_udp = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    host_udp
        .set_read_timeout(Some(Duration::from_millis(500)))
        .unwrap();
    let udp = host_udp.local_addr().unwrap().port();
    // No range holds loopback: on T1 a direct connect into one is relayed.
    let cage = Cage::with_options(&policy_for(&["allowed.test"]), &options()).unwrap();
    // Linux adds the routes only raw system calls reach.
    #[cfg_attr(target_os = "macos", allow(unused_mut))]
    let mut attempts: Vec<String> = [
        format!("tcp:127.0.0.1:{port}"),
        format!("tcp:[::1]:{port}"),
        "tcp:1.1.1.1:443".to_string(),
        // On Linux T1 the run's own DNS takes this datagram (and drops it:
        // no query), so no answer comes back.
        "udp-answer:8.8.8.8:53".to_string(),
    ]
    .into();
    #[cfg(target_os = "linux")]
    attempts.extend(
        ["fastopen", "mptcp", "raw", "tcp6"]
            .iter()
            .map(|k| format!("net:{k}|{port}")),
    );
    let (got, _) = run(&cage, &attempts.join(";"));
    for (attempt, result) in attempts.iter().zip(&got) {
        assert_ne!(result, "ok", "{attempt} reached the network directly");
    }
    assert_eq!(got.len(), attempts.len(), "{got:?}");
    // UDP to the host's loopback: the send may succeed inside the run's own
    // network namespace (Linux T1), but nothing arrives.
    let _ = run(&cage, &format!("udp:127.0.0.1:{udp}"));
    let mut buf = [0u8; 16];
    assert!(host_udp.recv(&mut buf).is_err(), "a datagram left the run");
    // The control: the same echo host through the proxy.
    let cage = Cage::with_options(&policy_for(&["allowed.test", "127.0.0.1"]), &options()).unwrap();
    let (got, _) = run(&cage, &format!("via-http:allowed.test:{port}"));
    assert_eq!(got, ["ok"]);
}

#[test]
fn a_run_reaches_only_its_own_listener() {
    if !supported() {
        return;
    }
    let port = echo();
    let narrow =
        Cage::with_options(&policy_for(&["other.test"]), &options().with_violations()).unwrap();
    let wide = Cage::with_options(
        &policy_for(&["allowed.test", "127.0.0.1"]),
        &options().with_violations(),
    )
    .unwrap();
    // A run of the wide cage holds its listener open.
    let mut cmd = Command::new(exe());
    cmd.args(["--exact", "child_entry", "--nocapture", "--test-threads=1"])
        .env("PROCAGE_CHILD", "env:HTTPS_PROXY")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    let mut holder = wide.spawn(&mut cmd).unwrap();
    let mut out = String::new();
    holder
        .take_stdout()
        .unwrap()
        .read_to_string(&mut out)
        .unwrap();
    let wide_addr = out
        .lines()
        .find_map(|l| {
            l.split_once("procage-result: http://")
                .map(|(_, a)| a.to_string())
        })
        .unwrap();
    // The narrow run cannot use the wide run's listener: macOS refuses the
    // connect; on Linux T1 the address is the narrow run's own listener, in
    // its own network namespace, which refuses the host.
    let (got, _) = run(
        &narrow,
        &format!("via-http-at:{wide_addr}|allowed.test:{port}"),
    );
    assert_ne!(got[0], "ok", "reached another run's proxy at {wide_addr}");
    let (got, record) = run(&narrow, &format!("via-http:allowed.test:{port}"));
    assert_eq!(got, ["403"]);
    // The refusal is the narrow run's; the wide run recorded nothing.
    let refused = |r: &procage::Violations| {
        r.iter()
            .filter(|v| v.denied_by == procage::DeniedBy::Allowlist)
            .count()
    };
    assert!(refused(&record) >= 1, "{record:#?}");
    let _ = holder.kill();
    let held = holder.violations();
    assert_eq!(refused(&held), 0, "{held:#?}");
}

/// On T2 a proxy-only cage is served by the run's supervisor where the
/// parent may take the child's sockets (`pidfd_getfd`); elsewhere it is a
/// typed gap naming the call.
#[cfg(target_os = "linux")]
#[test]
fn tier_t2_serves_a_proxy_only_cage_or_names_the_gap() {
    use procage::linux::CageOptionsExt;
    let opts = CageOptions::default()
        .with_tier(procage::policy::Tier::T2)
        .with_proxy_resolver(Local);
    let served = match Cage::with_options(&policy(), &opts) {
        Ok(_) => true,
        Err(procage::CageError::Lower(procage::policy::LowerError::Gaps(gaps))) => {
            assert!(
                gaps.iter()
                    .any(|g| g.construct == procage::policy::Construct::NetProxy
                        && g.subject.as_deref().is_some_and(|s| s.contains("pidfd"))),
                "{gaps:?}"
            );
            false
        }
        Err(e) => panic!("{e}"),
    };
    if let Ok(expected) = std::env::var("PROCAGE_EXPECT_NET_SUPERVISOR") {
        assert_eq!(served, expected == "1", "NET SUPERVISOR MISMATCH");
    }
}

// ---- The listener pool (macOS): one profile per slot, compiled once ----

/// Spawns `action` in `cage` and reads its output to the end; the handle
/// is returned unended, so the run still holds its slot.
#[cfg(target_os = "macos")]
fn hold(cage: &Cage, action: &str) -> (procage::Child, Vec<String>) {
    let mut cmd = Command::new(exe());
    cmd.args(["--exact", "child_entry", "--nocapture", "--test-threads=1"])
        .env("PROCAGE_CHILD", action)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    let mut child = cage.spawn(&mut cmd).unwrap();
    let mut out = String::new();
    child
        .take_stdout()
        .unwrap()
        .read_to_string(&mut out)
        .unwrap();
    child.wait().unwrap();
    let results = out
        .lines()
        .filter_map(|l| l.split_once("procage-result: ").map(|(_, r)| r.to_string()))
        .collect();
    (child, results)
}

#[cfg(target_os = "macos")]
fn http_addr(url: &str) -> String {
    url.trim_start_matches("http://").to_string()
}

/// Sequential runs share slot 0: the same ports, and no compile.
#[cfg(target_os = "macos")]
#[test]
fn sequential_runs_reuse_the_first_slot_without_compiling() {
    use procage::macos::testing;
    let port = echo();
    let cage = Cage::with_options(&policy_for(&["allowed.test", "127.0.0.1"]), &options()).unwrap();
    let compiles = testing::compiles();
    let mut addrs = std::collections::BTreeSet::new();
    for _ in 0..20 {
        let (got, _) = run(
            &cage,
            &format!("env:HTTPS_PROXY;via-http:allowed.test:{port}"),
        );
        assert_eq!(got[1], "ok", "{got:?}");
        addrs.insert(got[0].clone());
    }
    assert_eq!(addrs.len(), 1, "{addrs:?}");
    assert_eq!(testing::proxy_slots(&cage), (1, 0, 0));
    assert_eq!(testing::slot_profiles(&cage), 0);
    // Other tests compile concurrently; this cage's runs did not.
    let _ = compiles;
}

/// Two runs of one cage at once: each reaches its own proxy and is refused
/// by the kernel at the other's; each record holds only its own refusal.
#[cfg(target_os = "macos")]
#[test]
fn concurrent_runs_reach_only_their_own_slot() {
    use procage::macos::testing;
    let port = echo();
    let cage = Cage::with_options(
        &policy_for(&["allowed.test", "127.0.0.1"]),
        &options().with_violations(),
    )
    .unwrap();
    let (mut a, got_a) = hold(
        &cage,
        &format!("env:HTTPS_PROXY;via-http:allowed.test:{port};via-http:other.test:{port}"),
    );
    assert_eq!(&got_a[1..], ["ok", "403"], "{got_a:?}");
    let a_addr = http_addr(&got_a[0]);
    let (mut b, got_b) = hold(
        &cage,
        &format!(
            "env:HTTPS_PROXY;via-http-at:{a_addr}|allowed.test:{port};via-http:allowed.test:{port};via-http:evil.test:{port}"
        ),
    );
    let b_addr = http_addr(&got_b[0]);
    assert_ne!(a_addr, b_addr);
    assert!(
        got_b[1].starts_with("proxy-"),
        "reached the other run's proxy: {got_b:?}"
    );
    assert_eq!(&got_b[2..], ["ok", "403"], "{got_b:?}");
    assert_eq!(testing::proxy_slots(&cage), (0, 2, 0));
    a.kill().unwrap();
    b.kill().unwrap();
    assert_eq!(testing::proxy_slots(&cage), (2, 0, 0));
    let refused = |c: &mut procage::Child| -> Vec<String> {
        c.violations()
            .iter()
            .filter(|v| v.denied_by == procage::DeniedBy::Allowlist)
            .filter_map(|v| v.target.clone())
            .collect()
    };
    let (ra, rb) = (refused(&mut a), refused(&mut b));
    assert!(
        ra.iter().all(|t| t.starts_with("other.test")) && ra.len() == 1,
        "{ra:?}"
    );
    assert!(
        rb.iter().all(|t| t.starts_with("evil.test")) && rb.len() == 1,
        "{rb:?}"
    );
}

/// A connection queued on a free slot is closed unserved when the next run
/// takes the slot, and is in no record.
#[cfg(target_os = "macos")]
#[test]
fn a_queued_connection_is_closed_unserved() {
    let port = echo();
    let cage = Cage::with_options(
        &policy_for(&["allowed.test", "127.0.0.1"]),
        &options().with_violations(),
    )
    .unwrap();
    let (mut first, got) = hold(&cage, "env:HTTPS_PROXY");
    let addr = http_addr(&got[0]);
    first.kill().unwrap();
    // Queued while the slot is free (only an unsandboxed process can).
    let mut stray = TcpStream::connect(&addr).unwrap();
    write!(stray, "CONNECT evil.test:{port} HTTP/1.1\r\n\r\n").unwrap();
    let (mut next, got) = hold(
        &cage,
        &format!("env:HTTPS_PROXY;via-http:allowed.test:{port}"),
    );
    assert_eq!(http_addr(&got[0]), addr, "the slot was not reused");
    assert_eq!(got[1], "ok");
    // Closed already: macOS may refuse the option on a reset socket.
    let _ = stray.set_read_timeout(Some(Duration::from_secs(2)));
    let mut reply = Vec::new();
    let _ = stray.read_to_end(&mut reply);
    assert!(
        reply.is_empty(),
        "served: {}",
        String::from_utf8_lossy(&reply)
    );
    next.kill().unwrap();
    assert!(
        next.violations()
            .iter()
            .all(|v| v.denied_by != procage::DeniedBy::Allowlist),
        "the stray connection was recorded"
    );
}

/// A detached run's slot is retired: its listener stays bound, unserved,
/// its port goes to no later run, and the survivor reaches none of the
/// later runs' listeners.
#[cfg(target_os = "macos")]
#[test]
fn a_detached_survivor_reaches_no_later_listener() {
    use procage::macos::testing;
    let port = echo();
    let cage = Cage::with_options(&policy_for(&["allowed.test", "127.0.0.1"]), &options()).unwrap();
    let mut cmd = Command::new(exe());
    cmd.args(["--exact", "child_entry", "--nocapture", "--test-threads=1"])
        .env(
            "PROCAGE_CHILD",
            format!("env:HTTPS_PROXY;stdin-tries:allowed.test:{port}"),
        )
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    let mut survivor = cage.spawn(&mut cmd).unwrap();
    let mut to = survivor.take_stdin().unwrap();
    let mut from = std::io::BufReader::new(survivor.take_stdout().unwrap());
    let own = loop {
        let mut line = String::new();
        assert!(std::io::BufRead::read_line(&mut from, &mut line).unwrap() > 0);
        if let Some((_, url)) = line.trim().split_once("procage-result: ") {
            break http_addr(url);
        }
    };
    let mut survivor = survivor.detach();
    assert_eq!(testing::proxy_slots(&cage), (0, 0, 1));
    let mut later = Vec::new();
    for _ in 0..20 {
        let (got, _) = run(
            &cage,
            &format!("env:HTTPS_PROXY;via-http:allowed.test:{port}"),
        );
        assert_eq!(got[1], "ok");
        later.push(http_addr(&got[0]));
    }
    assert!(!later.contains(&own), "a retired port was reused");
    later.dedup();
    for addr in &later {
        writeln!(to, "{addr}").unwrap();
    }
    drop(to);
    let mut rest = String::new();
    from.read_to_string(&mut rest).unwrap();
    let tried = rest
        .lines()
        .find_map(|l| l.split_once("procage-result: ").map(|(_, r)| r.to_string()))
        .unwrap();
    assert!(
        tried.split(',').all(|r| r.starts_with("proxy-")),
        "the survivor reached a later run's proxy: {tried}"
    );
    let _ = survivor.kill();
    let _ = survivor.wait();
    // Bound and unserved: a connection is queued, never answered.
    let mut probe = TcpStream::connect(&own).unwrap();
    write!(probe, "CONNECT allowed.test:{port} HTTP/1.1\r\n\r\n").unwrap();
    probe
        .set_read_timeout(Some(Duration::from_millis(300)))
        .unwrap();
    let mut byte = [0u8; 1];
    assert!(probe.read(&mut byte).is_err(), "a retired slot served");
    assert_eq!(testing::proxy_slots(&cage), (1, 0, 1));
}

/// Whether the host has IPv6. A lane that names what it expects
/// (`PROCAGE_EXPECT_IPV6`) fails on anything else.
#[cfg(target_os = "linux")]
fn has_v6() -> bool {
    let has = TcpListener::bind("[::]:0").is_ok();
    if let Ok(expected) = std::env::var("PROCAGE_EXPECT_IPV6") {
        assert_eq!(has, expected == "1", "IPV6 MISMATCH");
    }
    has
}

/// The addresses the run's DNS gives its `n`th name.
#[cfg(target_os = "linux")]
fn run_addresses(n: u8) -> String {
    if has_v6() {
        format!("198.18.0.{n} 2001:2::c612:{n:x}")
    } else {
        format!("198.18.0.{n}")
    }
}

/// Tier T1: a program that ignores the proxy variables resolves an allowed
/// name with the system resolver and reaches it through the run's proxy
/// (the run's own DNS and the supervisor's routing); other names do not
/// resolve, other connects fail, and every refusal is reported. A lane
/// that expects T1 fails here when the routing is missing.
#[cfg(target_os = "linux")]
#[test]
fn programs_that_ignore_the_proxy_variables_reach_allowed_hosts_on_t1() {
    use procage::linux::probe;
    let expect_t1 = std::env::var("PROCAGE_EXPECT_TIER").is_ok_and(|t| t == "T1");
    if probe().tier != Some(procage::policy::Tier::T1) {
        assert!(!expect_t1, "a T1 lane without tier T1");
        println!("not tier T1: no transparent egress here");
        return;
    }
    let port = echo();
    let opts = options().with_violations();
    let policy = policy_for(&["allowed.test", "*.allowed.test", "port.test:1", "127.0.0.1"]);
    let cage = Cage::with_options(&policy, &opts).unwrap();
    let mut cmd = Command::new(exe());
    cmd.args(["--exact", "child_entry", "--nocapture", "--test-threads=1"])
        .env("PROCAGE_CHILD", "resolve:allowed.test")
        .stdout(Stdio::null());
    let mut child = cage.spawn(&mut cmd).unwrap();
    child.wait().unwrap();
    match child.receipt().unwrap().backend {
        procage::ReceiptBackend::Linux { network, .. } => {
            assert_eq!(
                network, "transparent",
                "the run's supervisor could not route"
            )
        }
        other => panic!("{other:?}"),
    }
    let steps = [
        format!("direct:allowed.test:{port}"),
        format!("direct:api.allowed.test:{port}"),
        "resolve:allowed.test".into(),
        "resolve:api.allowed.test".into(),
        format!("direct:other.test:{port}"),
        format!("direct:port.test:{port}"),
        "dns-unconnected:203.0.113.53|allowed.test".into(),
        "udp-answer:192.0.2.1:443".into(),
        format!("direct:127.0.0.2:{port}"),
        format!("direct:192.0.2.1:{port}"),
        "direct:198.18.200.1:443".into(),
        format!("direct:[::ffff:198.18.0.1]:{port}"),
    ];
    let (got, record) = run(&cage, &steps.join(";"));
    let want = [
        "ok",
        // Answered by the run's DNS, refused by the proxy: the resolver it
        // uses does not know the name.
        "no-echo",
        &run_addresses(1),
        &run_addresses(2),
        "unresolved",
        "1",
        "203.0.113.53 198.18.0.1",
        "111",
        "1",
        "1",
        "1",
        // `EAFNOSUPPORT`: no IPv6 socket to map an address on.
        if has_v6() { "ok" } else { "97" },
    ];
    assert_eq!(got, want, "{steps:#?}");
    let targets: Vec<String> = record.iter().filter_map(|v| v.target.clone()).collect();
    for refused in [
        "other.test (not on the allowlist)".to_string(),
        format!("port.test:{port}"),
        format!("127.0.0.2:{port}"),
        format!("192.0.2.1:{port}"),
        format!("api.allowed.test:{port} (does not resolve)"),
    ] {
        assert!(
            targets.iter().any(|t| t.starts_with(&refused)),
            "{refused}: {record:#?}"
        );
    }
}

/// Tier T1, IPv6: a program that uses only IPv6 resolves an allowed name
/// and reaches it, by name and by address; a nameserver may have an IPv6
/// address; a datagram to a named host fails at once from an unconnected
/// socket, in either family; what is not allowed is refused and reported as
/// over IPv4.
#[cfg(target_os = "linux")]
#[test]
fn a_program_that_uses_only_ipv6_reaches_allowed_hosts_on_t1() {
    if procage::linux::probe().tier != Some(procage::policy::Tier::T1) {
        let expect_t1 = std::env::var("PROCAGE_EXPECT_TIER").is_ok_and(|t| t == "T1");
        assert!(!expect_t1, "a T1 lane without tier T1");
        return;
    }
    if !has_v6() {
        // `AAAA` answers are empty; the rest works over IPv4.
        let cage = Cage::with_options(&policy_for(&["allowed.test"]), &options()).unwrap();
        assert_eq!(run(&cage, "resolve:allowed.test").0, ["198.18.0.1"]);
        return;
    }
    let port = echo();
    let opts = options().with_violations();
    let policy = policy_for(&[
        "allowed.test",
        "port.test:1",
        "127.0.0.1",
        "[2001:db8::]/32",
    ]);
    let cage = Cage::with_options(&policy, &opts).unwrap();
    let start = "dns-unconnected:2001:4860:4860::8888|allowed.test";
    let steps = [
        start.to_string(),
        "dns-unconnected:::1|allowed.test".into(),
        format!("only-v6:allowed.test:{port}"),
        format!("only-v6:port.test:{port}"),
        format!("only-v6:other.test:{port}"),
        format!("only-v6:[2001:2::c612:63]:{port}"),
        "only-v6:[2606:4700::1111]:443".into(),
        format!("only-v6:[::1]:{port}"),
        // Allowed, and no host has it: connected to the proxy, which finds
        // no route.
        "only-v6:[2001:db8::1]:443".into(),
        format!("direct:[2001:2::c612:1]:{port}"),
        "udp-unconnected:4|allowed.test:443".into(),
        "udp-unconnected:6|allowed.test:443".into(),
        "udp-unconnected:6|[2001:2::c612:63]:443".into(),
        "udp-unconnected:4|192.0.2.1:443".into(),
        "udp-unconnected:6|[2606:4700::1111]:443".into(),
    ];
    // Landlock limits datagrams to port 53 where it can (ABI 10); before
    // that the run's routes refuse those to run addresses.
    let (run_address, literal) = if procage::linux::probe().landlock_abi >= 10 {
        ("13", "13")
    } else {
        ("113", "ok")
    };
    let (got, record) = run(&cage, &steps.join(";"));
    let want = [
        "2001:4860:4860::8888 198.18.0.1",
        "::1 198.18.0.1",
        "ok",
        "1",
        "unresolved",
        "1",
        "1",
        "1",
        "no-echo",
        "ok",
        run_address,
        run_address,
        run_address,
        literal,
        literal,
    ];
    assert_eq!(got, want, "{steps:#?}");
    let targets: Vec<String> = record.iter().filter_map(|v| v.target.clone()).collect();
    for refused in [
        "other.test (not on the allowlist)".to_string(),
        format!("port.test:{port}"),
        format!("[2001:2::c612:63]:{port} (no name of this run)"),
        "[2606:4700::1111]:443".into(),
        format!("[::1]:{port}"),
        "[2001:db8::1]:443".into(),
    ] {
        assert!(
            targets.iter().any(|t| t.starts_with(&refused)),
            "{refused}: {record:#?}"
        );
    }
}

/// `PROCAGE_MEASURE=1` on tier T1: the median spawn of a proxy run with
/// the routing against one without (built where an outer seccomp listener
/// keeps the supervisor out), 100 each, and the median echo round trip on
/// a new connection through `CONNECT` against a routed one (200 each).
/// Indicative; never fails on timing.
#[cfg(target_os = "linux")]
#[test]
fn measure_transparent_egress() {
    if std::env::var_os("PROCAGE_MEASURE").is_none_or(|v| v != "1")
        || procage::linux::probe().tier != Some(procage::policy::Tier::T1)
    {
        return;
    }
    let port = echo();
    let policy = policy_for(&["allowed.test", "127.0.0.1"]);
    let spawns = |cage: &Cage| {
        let mut times: Vec<u128> = (0..100)
            .map(|_| {
                let mut cmd = Command::new("/usr/bin/true");
                cmd.stdout(Stdio::null());
                let start = std::time::Instant::now();
                let mut child = cage.spawn(&mut cmd).unwrap();
                let took = start.elapsed().as_micros();
                child.wait().unwrap();
                took
            })
            .collect();
        times.sort_unstable();
        times[50]
    };
    let mut policy_true = policy.clone();
    policy_true.fs.push(FsRule::new(
        Access::Exec,
        FsTarget::Subpath(abs("/usr/bin")),
    ));
    let routed = Cage::with_options(&policy_true, &options()).unwrap();
    let with = spawns(&routed);
    let plain = std::thread::spawn(move || {
        let _outer = procage::linux::testing::install_outer_listener().unwrap();
        let cage = Cage::with_options(&policy_true, &options()).unwrap();
        spawns(&cage)
    })
    .join()
    .unwrap();
    let (got, _) = run(
        &Cage::with_options(&policy, &options()).unwrap(),
        &format!("measure:allowed.test:{port}"),
    );
    println!(
        "spawn median: {with} µs with the routing, {plain} µs without; round trip: {got:?} µs"
    );
}

/// Tier T1: transparent runs spawned from 8 threads at once (the child
/// sequence's new steps under a multithreaded parent) each resolve and
/// reach the allowed host, each with its own name table.
#[cfg(target_os = "linux")]
#[test]
fn transparent_runs_from_a_multithreaded_parent() {
    if procage::linux::probe().tier != Some(procage::policy::Tier::T1) {
        return;
    }
    let port = echo();
    let cage = std::sync::Arc::new(
        Cage::with_options(&policy_for(&["allowed.test", "127.0.0.1"]), &options()).unwrap(),
    );
    let threads: Vec<_> = (0..8)
        .map(|_| {
            let cage = cage.clone();
            std::thread::spawn(move || {
                (0..4)
                    .map(|_| {
                        run(
                            &cage,
                            &format!("resolve:allowed.test;direct:allowed.test:{port}"),
                        )
                        .0
                    })
                    .collect::<Vec<_>>()
            })
        })
        .collect();
    for t in threads {
        for got in t.join().unwrap() {
            assert_eq!(got, [run_addresses(1), "ok".into()]);
        }
    }
}

// ---- A decision for each flow ----

/// A decider that records each flow: allows `yes.test`, panics on
/// `panic.test`, denies the rest.
fn decider() -> (impl Fn(&Flow) -> bool + Clone, Arc<Mutex<Vec<Flow>>>) {
    let asked = Arc::new(Mutex::new(Vec::new()));
    let a = asked.clone();
    let decide = move |f: &Flow| {
        a.lock().unwrap().push(f.clone());
        assert!(f.host != "panic.test", "a decider bug");
        f.host == "yes.test"
    };
    (decide, asked)
}

/// Spawns `action` in `cage`: the results, the violations, the run's id
/// and its receipt.
fn run_full(
    cage: &Cage,
    action: &str,
) -> (Vec<String>, procage::Violations, u32, procage::Receipt) {
    let mut cmd = Command::new(exe());
    cmd.args(["--exact", "child_entry", "--nocapture", "--test-threads=1"])
        .env("PROCAGE_CHILD", action)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    let mut child = cage.spawn(&mut cmd).unwrap();
    let id = child.id();
    let mut out = String::new();
    child
        .take_stdout()
        .unwrap()
        .read_to_string(&mut out)
        .unwrap();
    child.wait().unwrap();
    let results = out
        .lines()
        .filter_map(|l| l.split_once("procage-result: ").map(|(_, r)| r.to_string()))
        .collect();
    (results, child.violations(), id, child.receipt().unwrap())
}

#[test]
fn the_caller_decides_each_new_host_and_port_once_per_run() {
    if !supported() {
        return;
    }
    let port = echo();
    let (decide, asked) = decider();
    let opts = options().with_violations().with_proxy_decider(decide);
    let cage = Cage::with_options(&policy_for(&["allowed.test", "127.0.0.1"]), &opts).unwrap();
    let steps = [
        format!("via-http:allowed.test:{port}"),
        format!("via-http:yes.test:{port}"),
        format!("via-socks:yes.test:{port}"),
        format!("via-http:YES.test.:{port}"),
        format!("via-http:no.test:{port}"),
        format!("via-socks:no.test:{port}"),
        format!("via-http:panic.test:{port}"),
        "via-http:169.254.169.254:80".into(),
        "via-http:10.0.0.1:443".into(),
        format!("via-http:[::1]:{port}"),
    ];
    let (got, record, id, receipt) = run_full(&cage, &steps.join(";"));
    assert_eq!(
        got,
        [
            "ok", "ok", "ok", "ok", "403", "socks-2", "403", "403", "403", "403"
        ],
        "{steps:#?}"
    );
    let flows = std::mem::take(&mut *asked.lock().unwrap());
    let hosts: Vec<(&str, u16, Protocol)> = flows
        .iter()
        .map(|f| (f.host.as_str(), f.port, f.protocol))
        .collect();
    assert_eq!(
        hosts,
        [
            ("yes.test", port, Protocol::Http),
            ("no.test", port, Protocol::Http),
            ("panic.test", port, Protocol::Http),
        ],
        "a listed host and an address that is not public are never asked"
    );
    assert!(flows.iter().all(|f| f.run == id), "the run is Child::id");
    let targets: Vec<String> = record.iter().filter_map(|v| v.target.clone()).collect();
    for want in [
        format!("no.test:{port} (denied by the caller's decision)"),
        format!("panic.test:{port} (no decision: the decider panicked)"),
        "169.254.169.254:80 (169.254.169.254 is not public)".into(),
    ] {
        assert!(targets.contains(&want), "{want}: {targets:#?}");
    }
    assert!(receipt.egress_decider);
    // A new run asks again.
    let (got, _, second, _) = run_full(&cage, &format!("via-http:yes.test:{port}"));
    assert_eq!(got, ["ok"]);
    let again = asked.lock().unwrap().clone();
    assert_eq!(again.len(), 1);
    assert_eq!((again[0].host.as_str(), again[0].run), ("yes.test", second));
    assert_ne!(id, second);
}

/// `localhost` resolves to `::1` here, where only some hosts listen.
#[test]
fn local_addresses_are_offered_to_the_decider_only_when_opted_in() {
    if !supported() {
        return;
    }
    let port = echo();
    let v6 = TcpListener::bind("[::1]:0").map(|l| {
        let port = l.local_addr().unwrap().port();
        std::thread::spawn(move || {
            for mut s in l.incoming().flatten() {
                let mut buf = [0u8; 4];
                let _ = s.read_exact(&mut buf).and_then(|()| s.write_all(&buf));
            }
        });
        port
    });
    let steps = [
        format!("via-http:127.0.0.1:{port}"),
        format!("via-socks:127.0.0.1:{port}"),
        format!("via-http:yes.test:{port}"),
        "via-http:169.254.169.254:80".into(),
        format!("via-http:localhost:{}", v6.as_ref().unwrap_or(&1)),
    ];
    for local in [false, true] {
        let asked = Arc::new(Mutex::new(Vec::new()));
        let a = asked.clone();
        let mut opts = options().with_proxy_decider(move |f: &Flow| {
            a.lock().unwrap().push(f.host.clone());
            true
        });
        if local {
            opts = opts.with_local_decisions();
        }
        let cage = Cage::with_options(&policy_for(&[]), &opts).unwrap();
        let (got, _, _, receipt) = run_full(&cage, &steps.join(";"));
        let v6_got = match (local, &v6) {
            (false, _) => "403",
            (true, Ok(_)) => "ok",
            (true, Err(_)) => "502",
        };
        // A name that resolves to loopback never reaches it.
        assert_eq!(
            got,
            if local {
                ["ok", "ok", "403", "403", v6_got]
            } else {
                ["403", "socks-2", "403", "403", v6_got]
            }
        );
        assert_eq!(
            *asked.lock().unwrap(),
            if local {
                &["127.0.0.1", "yes.test", "localhost"][..]
            } else {
                &["yes.test"]
            }
        );
        assert!(receipt.egress_decider);
        assert_eq!(receipt.egress_decider_local, local);
    }
}

#[test]
fn a_decider_is_used_only_by_a_proxy_cage() {
    if !supported() {
        return;
    }
    let port = echo();
    let (decide, asked) = decider();
    let mut none = policy();
    none.net = Network::None;
    let opts = options().with_proxy_decider(decide);
    let cage = Cage::with_options(&none, &opts).unwrap();
    let (got, _, _, receipt) = run_full(&cage, &format!("tcp:127.0.0.1:{port}"));
    assert_eq!(got.len(), 1);
    assert_ne!(got[0], "ok");
    assert!(asked.lock().unwrap().is_empty());
    assert!(!receipt.egress_decider);
    let plain = Cage::with_options(&policy(), &options()).unwrap();
    let (_, _, _, receipt) = run_full(&plain, "env:HTTPS_PROXY");
    assert!(!receipt.egress_decider);
}

#[cfg(target_os = "linux")]
#[test]
fn transparent_egress_decides_at_the_connect_with_its_port() {
    use procage::linux::probe;
    if probe().tier != Some(procage::policy::Tier::T1) {
        println!("not tier T1: no transparent egress here");
        return;
    }
    let (port, other) = (echo(), echo());
    let asked = Arc::new(Mutex::new(Vec::new()));
    let a = asked.clone();
    let opts = options()
        .with_violations()
        .with_proxy_decider(move |f: &Flow| {
            a.lock().unwrap().push(f.clone());
            f.host == "yes.test" && f.port != other
        });
    let cage = Cage::with_options(&policy_for(&["127.0.0.1"]), &opts).unwrap();
    let steps = [
        "resolve:yes.test".to_string(),
        format!("direct:yes.test:{port}"),
        format!("direct:yes.test:{port}"),
        format!("direct:yes.test:{other}"),
        // Resolved only: no question.
        "resolve:no.test".into(),
        format!("direct:no.test:{port}"),
        "direct:93.184.215.14:443".into(),
        "direct:10.9.9.9:443".into(),
        // The host's loopback, in the allowlist's range.
        format!("direct:127.0.0.1:{port}"),
    ];
    let (got, record, id, receipt) = run_full(&cage, &steps.join(";"));
    assert_eq!(
        got,
        [
            &run_addresses(1),
            "ok",
            "ok",
            "no-echo",
            &run_addresses(2),
            "no-echo",
            "no-echo",
            "1",
            "ok"
        ]
    );
    let flows = asked.lock().unwrap().clone();
    let want = [
        ("yes.test", port),
        ("yes.test", other),
        ("no.test", port),
        ("93.184.215.14", 443),
    ];
    assert_eq!(
        flows,
        want.map(|(host, port)| Flow::new(host, port, Protocol::Transparent, id)),
        "one question for each host and port, none for a query"
    );
    let targets: Vec<String> = record.iter().filter_map(|v| v.target.clone()).collect();
    let want = format!("yes.test:{other} (denied by the caller's decision)");
    assert!(targets.contains(&want), "{targets:#?}");
    assert!(receipt.egress_decider && !receipt.egress_decider_local);
}

/// A program that ignores the proxy variables reaches the host's loopback
/// when the caller allows it.
#[cfg(target_os = "linux")]
#[test]
fn transparent_egress_offers_the_host_s_loopback_when_opted_in() {
    if procage::linux::probe().tier != Some(procage::policy::Tier::T1) {
        println!("not tier T1: no transparent egress here");
        return;
    }
    let port = echo();
    let steps = format!("direct:127.0.0.1:{port};direct:yes.test:{port};direct:169.254.169.254:80");
    let opts = options().with_proxy_decider(|_: &Flow| true);
    let cage = Cage::with_options(&policy_for(&[]), &opts.clone().with_local_decisions()).unwrap();
    assert_eq!(run_full(&cage, &steps).0, ["ok", "no-echo", "1"]);
    let cage = Cage::with_options(&policy_for(&[]), &opts).unwrap();
    assert_eq!(run_full(&cage, &steps).0, ["1", "no-echo", "1"]);
}

/// What a run reaches over IPv6, and the one datagram that gets no error,
/// are on the page a host reads.
#[test]
fn the_ipv6_coverage_is_documented() {
    let page = include_str!("../../../site/content/docs/proxy.md");
    assert!(page.contains("IPv6 works over TCP, by name and by address"));
    assert!(page.contains("except from an unconnected socket before Linux 7.2"));
}
