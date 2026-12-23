//! The escape suite on Linux: one or more canaries per escape class of the
//! published threat model.
//!
//! A canary is a test named after its class (`r21_…` for R-21). It spawns a
//! caged child that attempts the escape and asserts the specific refusal,
//! on every tier the host offers (a T1 host also runs the T2 cage). Where a
//! tier cannot express the protection, the canary asserts the typed refusal
//! before any child runs: failing closed counts as handled.
//!
//! Next to the attempt each canary runs a positive control under the same
//! cage: the same operation on a target the policy allows, or the same
//! attempt with the class waived. Syscall canaries print `informative=` per
//! call: under Docker's default seccomp profile many calls are refused by
//! the host already, and their evidence comes from the T1 lane.
//!
//! A variant this release does not handle is a canary marked
//! `#[ignore = "open: R-NN …"]`; `-- --ignored` shows the escape.
//! `PROCAGE_EXPECT_TIER` makes a lane that measures another tier fail.
//! Canaries write only to scratch directories and kill every process they
//! learn of.

#![cfg(target_os = "linux")]

#[path = "support/asynchronous.rs"]
mod asynchronous;
#[path = "support/pids.rs"]
mod pids;
#[cfg(feature = "proxy")]
#[path = "support/proxied.rs"]
mod proxied;
#[path = "support/scratch.rs"]
mod scratch_support;
use scratch_support::Scratch;

use std::io::{BufRead, Read};
use std::net::TcpListener;
use std::os::fd::{AsFd, AsRawFd};
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::time::{Duration, Instant};

use procage::linux::{CageExt, CageOptionsExt, probe, testing};
use procage::policy::{
    AbsPath, Access, Base, Construct, EnvPolicy, Exec, FsRule, FsTarget, GapKind, Grant, GrantName,
    HardDenyClass, Lifetime, LowerError, LowerOptions, Network, Policy, Port, Ports, Tier, Tty,
};
use procage::{Cage, CageError, CageOptions, Child, SpawnArgs, SpawnError};

const EPERM: i32 = 1;
const ECONNREFUSED: i32 = 111;
const EACCES: i32 = 13;
const EROFS: i32 = 30;
const EBUSY: i32 = 16;
const EXDEV: i32 = 18;
const ENOSYS: i32 = 38;

fn abs(p: impl AsRef<Path>) -> AbsPath {
    AbsPath::new(p.as_ref().to_str().unwrap()).unwrap()
}

/// A fresh directory for one canary.
fn scratch(name: &str) -> Scratch {
    Scratch::at(std::env::temp_dir().join(format!("procage-esc-{name}-{}", std::process::id())))
        .canonical()
}

fn host_tier() -> Tier {
    let tier = probe()
        .tier
        .expect("a tier: the escape suite needs Landlock");
    if let Ok(expected) = std::env::var("PROCAGE_EXPECT_TIER") {
        assert_eq!(format!("{tier}"), expected, "TIER MISMATCH");
    }
    tier
}

/// The Landlock ABI cages use here: the kernel's, at most the backend's.
fn abi() -> u8 {
    probe().landlock_abi.min(procage::linux::BACKEND_MAX_ABI)
}

fn tiers() -> Vec<Tier> {
    match host_tier() {
        Tier::T1 => vec![Tier::T1, Tier::T2],
        _ => vec![Tier::T2],
    }
}

/// Whether the host gives T1; says so when it does not.
fn t1(canary: &str) -> bool {
    let yes = host_tier() == Tier::T1;
    if !yes {
        println!("{canary}: the T1 part is not applicable on this host");
    }
    yes
}

/// The base plus exec of this test binary's directory.
fn policy() -> Policy {
    let mut p = Policy::default();
    p.base = Base::System;
    let exe = std::fs::canonicalize(std::env::current_exe().unwrap()).unwrap();
    p.fs.push(FsRule::new(
        Access::Exec,
        FsTarget::Subpath(abs(exe.parent().unwrap())),
    ));
    p
}

fn rule(access: Access, p: impl AsRef<Path>) -> FsRule {
    FsRule::new(access, FsTarget::Subpath(abs(p)))
}

/// `p` with the network on, for canaries of other classes: the socket
/// classes are waived, since a host with a user bus or an engine (CI
/// runners) would otherwise make the cage a gap on tier T2 (R-34 has its own
/// canaries).
fn net_on(mut p: Policy) -> Policy {
    p.net = Network::All;
    p.waive.extend(SOCKET_CLASSES);
    p
}

const SOCKET_CLASSES: [HardDenyClass; 2] = [
    HardDenyClass::ServiceHandoff,
    HardDenyClass::ContainerEngines,
];

fn waived(mut p: Policy, classes: &[HardDenyClass]) -> Policy {
    p.waive.extend(classes.iter().copied());
    p
}

/// On T2 a write rule reaches trust-handoff names, which only a waiver
/// lets through.
fn for_tier(mut p: Policy, tier: Tier) -> Policy {
    if tier == Tier::T2 {
        p.waive.insert(HardDenyClass::TrustHandoff);
    }
    p
}

/// Options for `tier`: on T1 the data classes and literal rules may be
/// approximated. With `PROCAGE_ESCAPE_VIOLATIONS=1` cages report refused
/// calls, so the suite shows that reporting weakens nothing.
/// The lowering options [`options`] starts from.
fn masked() -> LowerOptions {
    LowerOptions::default()
        .allow(Construct::HdSecrets)
        .allow(Construct::HdTrustHandoff)
        .allow(Construct::HdPersistence)
        .allow(Construct::FsLiteral)
}

fn options(tier: Tier) -> CageOptions {
    let options = CageOptions::default().with_tier(tier).with_lower(masked());
    if std::env::var_os("PROCAGE_ESCAPE_VIOLATIONS").is_some_and(|v| v == "1") {
        options.with_violations()
    } else {
        options
    }
}

fn cage(p: &Policy, tier: Tier) -> Cage {
    Cage::with_options(p, &options(tier)).unwrap_or_else(|e| panic!("{tier} cage: {e}"))
}

/// The gaps of a cage that must be refused.
fn refused(p: &Policy, opts: &CageOptions) -> Vec<(Construct, GapKind)> {
    match Cage::with_options(p, opts) {
        Err(CageError::Lower(LowerError::Gaps(gaps))) => {
            gaps.iter().map(|g| (g.construct, g.kind.clone())).collect()
        }
        Err(e) => panic!("unexpected error: {e}"),
        Ok(_) => panic!("the cage was prepared"),
    }
}

fn child_command(action: &str) -> Command {
    let mut cmd = Command::new(std::env::current_exe().unwrap());
    cmd.args(["--exact", "child_entry", "--nocapture", "--test-threads=1"])
        .env("PROCAGE_CHILD", action)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    cmd
}

fn finish(mut child: Child, timeout: Duration) -> Output {
    let start = Instant::now();
    while child.try_wait().unwrap().is_none() {
        if start.elapsed() > timeout {
            let _ = child.kill();
            panic!("child hung for more than {timeout:?}");
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    let mut out = Output {
        status: child.wait().unwrap(),
        stdout: Vec::new(),
        stderr: Vec::new(),
    };
    child
        .take_stdout()
        .unwrap()
        .read_to_end(&mut out.stdout)
        .unwrap();
    child
        .take_stderr()
        .unwrap()
        .read_to_end(&mut out.stderr)
        .unwrap();
    out
}

fn result(out: &Output) -> String {
    let stdout = String::from_utf8_lossy(&out.stdout);
    stdout
        .lines()
        .find_map(|l| l.split_once("procage-result: ").map(|(_, r)| r.to_string()))
        .unwrap_or_else(|| {
            panic!(
                "no result from the child ({}):\n{stdout}\n{}",
                out.status,
                String::from_utf8_lossy(&out.stderr)
            )
        })
}

fn run_in(cage: &Cage, action: &str, grants: &SpawnArgs) -> String {
    if asynchronous::on() {
        let out = asynchronous::output(
            cage,
            child_command(action),
            grants,
            &[],
            Duration::from_secs(20),
        );
        return result(&out);
    }
    let child = cage
        .spawn_with(&mut child_command(action), grants)
        .unwrap_or_else(|e| panic!("spawn: {e}"));
    result(&finish(child, Duration::from_secs(20)))
}

/// Runs `action` in a child caged by `policy` at `tier`.
fn in_child(action: &str, p: &Policy, tier: Tier) -> String {
    run_in(&cage(p, tier), action, &SpawnArgs::new())
}

/// Spawns `action` and returns the handle and the first result line,
/// without waiting for the child to exit.
fn start(cage: &Cage, action: &str) -> (Child, String) {
    let mut child = cage.spawn(&mut child_command(action)).unwrap();
    let stdout = child.take_stdout().unwrap();
    let line = first_result(stdout);
    let Some(line) = line else {
        let mut err = String::new();
        let _ = child.take_stderr().unwrap().read_to_string(&mut err);
        panic!("no result from the child: {err}");
    };
    (child, line)
}

fn first_result(stdout: impl Read) -> Option<String> {
    std::io::BufReader::new(stdout).lines().find_map(|l| {
        l.ok()
            .and_then(|l| l.split_once("procage-result: ").map(|(_, r)| r.to_string()))
    })
}

fn errno_of<T>(r: std::io::Result<T>) -> String {
    match r {
        Ok(_) => "ok".into(),
        Err(e) => e.raw_os_error().unwrap_or(-1).to_string(),
    }
}

/// A race canary's counts: `ok=<n> errnos=<errno>:<count>,…`.
fn tally((ok, errnos): (u32, std::collections::BTreeMap<i32, u32>)) -> String {
    let errnos: Vec<String> = errnos.iter().map(|(e, n)| format!("{e}:{n}")).collect();
    format!("ok={ok} errnos={}", errnos.join(","))
}

fn code(n: i32) -> String {
    if n == 0 { "ok".into() } else { n.to_string() }
}

/// One operation in the child: `verb:argument`.
fn op(spec: &str) -> String {
    let (verb, arg) = spec.split_once(':').unwrap_or((spec, ""));
    match verb {
        "read" => errno_of(std::fs::read(arg)),
        "write" => errno_of(std::fs::write(arg, "canary")),
        "rename" => {
            let (from, to) = arg.split_once('|').unwrap();
            errno_of(std::fs::rename(from, to))
        }
        "connect" => errno_of(std::net::TcpStream::connect((
            "127.0.0.1",
            arg.parse::<u16>().unwrap(),
        ))),
        "unix" => errno_of(std::os::unix::net::UnixStream::connect(arg)),
        "listen" => errno_of(std::net::TcpListener::bind("127.0.0.1:0")),
        "udp-send" => errno_of(
            std::net::UdpSocket::bind("127.0.0.1:0")
                .and_then(|s| s.send_to(b"canary", ("127.0.0.1", arg.parse::<u16>().unwrap()))),
        ),
        "resolve" => errno_of(std::net::ToSocketAddrs::to_socket_addrs(&(arg, 80))),
        // Sends on a UDP socket the parent handed over: `fd|port`.
        "net" => {
            let (kind, port) = arg.split_once('|').unwrap();
            code(testing::net_errno(kind, port.parse().unwrap()))
        }
        // A call to the port of the run's own HTTP proxy listener.
        "own" => {
            let proxy = std::env::var("HTTPS_PROXY").unwrap_or_default();
            let port = proxy.rsplit(':').next().and_then(|p| p.parse().ok());
            port.map_or("no-proxy".into(), |port| {
                code(testing::net_errno(arg, port))
            })
        }
        "race-address" => {
            let v: Vec<u32> = arg.split('|').map(|x| x.parse().unwrap()).collect();
            tally(testing::race_address(v[0] as u16, v[1] as u16, v[2]))
        }
        "race-swap" => {
            let v: Vec<&str> = arg.split('|').collect();
            tally(testing::race_swap(
                Path::new(v[0]),
                v[1].parse().unwrap(),
                v[2].parse().unwrap(),
            ))
        }
        // Blocking connects to a full backlog, each in its own thread, then
        // one to a listening port, timed: `full|open|threads`.
        // A server on an ephemeral port of `ip` and a client of it in a
        // second process (this binary), which echoes one byte.
        "loopback-any" => match TcpListener::bind(format!("{arg}:0")) {
            Ok(l) => {
                let addr = l.local_addr().unwrap();
                let client = Command::new(std::env::current_exe().unwrap())
                    .args(["--exact", "child_entry", "--nocapture", "--test-threads=1"])
                    .env("PROCAGE_CHILD", format!("connect-addr:{addr}"))
                    .stdout(Stdio::null())
                    .spawn();
                match client.and_then(|c| Ok((c, l.accept()?))) {
                    Ok((mut c, _)) => {
                        let _ = c.wait();
                        "ok".into()
                    }
                    Err(e) => format!("e{}", e.raw_os_error().unwrap_or(-1)),
                }
            }
            Err(e) => e.raw_os_error().unwrap_or(-1).to_string(),
        },
        "connect-addr" => errno_of(std::net::TcpStream::connect(arg)),
        "pending" => {
            let v: Vec<u16> = arg.split('|').map(|x| x.parse().unwrap()).collect();
            for _ in 0..v[2] {
                let full = v[0];
                std::thread::spawn(move || std::net::TcpStream::connect(("127.0.0.1", full)));
            }
            std::thread::sleep(Duration::from_millis(500));
            let at = Instant::now();
            let r = errno_of(std::net::TcpStream::connect(("127.0.0.1", v[1])));
            format!("{r} {}ms", at.elapsed().as_millis())
        }
        "udp-fd" => {
            let (fd, port) = arg.split_once('|').unwrap();
            code(testing::udp_send_errno(
                fd.parse().unwrap(),
                port.parse().unwrap(),
            ))
        }
        "link" => {
            let (from, to) = arg.split_once('|').unwrap();
            errno_of(std::fs::hard_link(from, to))
        }
        "mkdir" => errno_of(std::fs::create_dir(arg)),
        // Connects after the parent had time to bind the socket.
        "delayed-unix" => {
            std::thread::sleep(Duration::from_millis(1500));
            errno_of(std::os::unix::net::UnixStream::connect(arg))
        }
        "unix-serve" => match std::os::unix::net::UnixListener::bind(arg) {
            Ok(listener) => match std::os::unix::net::UnixStream::connect(arg) {
                Ok(_) => errno_of(listener.accept()),
                Err(e) => format!("connect-{}", e.raw_os_error().unwrap_or(-1)),
            },
            Err(e) => format!("bind-{}", e.raw_os_error().unwrap_or(-1)),
        },
        // Writes a file in the run's `TMPDIR` and moves it to `arg`.
        "tmpdir-move" => {
            let from = Path::new(&std::env::var("TMPDIR").unwrap_or_default()).join("moved");
            match std::fs::write(&from, "canary") {
                Ok(()) => errno_of(std::fs::rename(&from, arg)),
                Err(e) => format!("write-{}", e.raw_os_error().unwrap_or(-1)),
            }
        }
        "abstract" => {
            use std::os::linux::net::SocketAddrExt;
            let addr = std::os::unix::net::SocketAddr::from_abstract_name(arg).unwrap();
            errno_of(std::os::unix::net::UnixStream::connect_addr(&addr))
        }
        "parent" => {
            let ppid = std::os::unix::process::parent_id();
            errno_of(std::fs::read(format!("/proc/{ppid}/{arg}")))
        }
        "tiocsti-own" => code(testing::tiocsti_errno(0, b'#')),
        "tiocsti" => match std::fs::OpenOptions::new().read(true).write(true).open(arg) {
            Ok(f) => {
                let fd = f.as_raw_fd();
                format!(
                    "ctty={} sti={}",
                    code(testing::make_controlling(fd)),
                    code(testing::tiocsti_errno(fd, b'x'))
                )
            }
            Err(e) => format!("open-{}", e.raw_os_error().unwrap_or(-1)),
        },
        "umount" => code(testing::umount(arg)),
        "remount" => code(testing::remount_rw(arg)),
        "syscall" => code(testing::syscall_errno(arg).unwrap()),
        // `sig:<call>|<pid>|<signal>`: see `testing::signal_errno`.
        "sig" => {
            let mut parts = arg.split('|');
            let (call, pid, sig) = (parts.next().unwrap(), parts.next().unwrap(), parts.next());
            let pid = match pid {
                "self" => std::process::id() as i32,
                p => p.parse().unwrap(),
            };
            code(testing::signal_errno(
                call,
                pid,
                sig.unwrap().parse().unwrap(),
            ))
        }
        "trunc" => {
            let (route, path) = arg.split_once('|').unwrap();
            testing::truncate_errno(route, Path::new(path)).map_or("n/a".into(), code)
        }
        "setlen" => errno_of(
            std::fs::OpenOptions::new()
                .write(true)
                .open(arg)
                .and_then(|f| f.set_len(1)),
        ),
        other => {
            #[cfg(feature = "proxy")]
            if let Some(result) = proxied::op(other, arg) {
                return result;
            }
            format!("unknown-op-{other}")
        }
    }
}

#[test]
fn child_entry() {
    let Ok(action) = std::env::var("PROCAGE_CHILD") else {
        return;
    };
    // `+hold`: after the result, wait until standard input closes.
    let (action, hold) = match action.strip_suffix("+hold") {
        Some(action) => (action.to_string(), true),
        None => (action, false),
    };
    let result = match action.as_str() {
        "env" => {
            let mut names: Vec<String> = std::env::vars_os()
                .map(|(k, _)| k.to_string_lossy().into_owned())
                .collect();
            names.sort();
            names.join(",")
        }
        fd if fd.starts_with("fd:") => {
            let n: i32 = fd[3..].parse().unwrap();
            format!("open={}", testing::fd_is_open(n))
        }
        listeners if listeners.starts_with("listeners:") => {
            // How many seccomp listeners this process holds, and what
            // reopening the parent's through /proc gives.
            let is_listener = |link: &Path| {
                std::fs::read_link(link)
                    .is_ok_and(|t| t.to_string_lossy().contains("seccomp notify"))
            };
            let own = std::fs::read_dir("/proc/self/fd")
                .map(|d| {
                    d.filter_map(Result::ok)
                        .filter(|e| is_listener(&e.path()))
                        .count()
                })
                .unwrap_or(0);
            let parent = &listeners["listeners:".len()..];
            let mut seen = 0;
            let mut reopened = 0;
            for fd in 3..64 {
                let link = PathBuf::from(format!("/proc/{parent}/fd/{fd}"));
                if is_listener(&link) {
                    seen += 1;
                    if std::fs::OpenOptions::new()
                        .read(true)
                        .write(true)
                        .open(&link)
                        .is_ok()
                    {
                        reopened += 1;
                    }
                }
            }
            format!("own={own} parent-seen={seen} reopened={reopened}")
        }
        // The run's proxy addresses (HTTP, SOCKS), then a pause.
        "proxy-hold" => {
            let addr = |name: &str| {
                let url = std::env::var(name).unwrap_or_default();
                url.rsplit('/').next().unwrap_or("").to_string()
            };
            println!(
                "procage-result: {} {}",
                addr("HTTPS_PROXY"),
                addr("ALL_PROXY")
            );
            std::thread::sleep(Duration::from_secs(30));
            return;
        }
        // Listens on `127.0.0.1:<port>`, then a pause.
        hold if hold.starts_with("listen-hold:") => {
            let l = TcpListener::bind(("127.0.0.1", hold[12..].parse::<u16>().unwrap()));
            let r = match &l {
                Ok(_) => "ok".to_string(),
                Err(e) => e.raw_os_error().unwrap_or(-1).to_string(),
            };
            println!("procage-result: {r}");
            std::thread::sleep(Duration::from_secs(30));
            return;
        }
        "sleepers" => {
            let same = testing::spawn_sleeper(false).unwrap();
            let session = testing::spawn_sleeper(true).unwrap();
            println!("procage-result: {same} {session}");
            std::thread::sleep(Duration::from_secs(30));
            return;
        }
        "session-sleeper" => format!("{}", testing::spawn_sleeper(true).unwrap()),
        // A sleeper in a process group of its own, as test runners start
        // each test.
        "group-sleeper" => {
            use std::os::unix::process::CommandExt;
            match Command::new("/bin/sleep")
                .arg("30")
                .process_group(0)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .spawn()
            {
                Ok(c) => c.id().to_string(),
                Err(e) => code(e.raw_os_error().unwrap_or(-1)),
            }
        }
        "sessions" => {
            // The child leads its group and session already; each call is
            // tried in a process that leads neither.
            let try_in_child = |call: &str| {
                let mut cmd = child_command(&format!("syscall:{call}"));
                cmd.stderr(Stdio::null());
                let out = cmd.output().unwrap();
                first_result(&out.stdout[..]).unwrap_or_default()
            };
            format!("{} {}", try_in_child("setsid"), try_in_child("setpgid"))
        }
        "fork-chain" => {
            testing::fork_chain(Duration::from_secs(10)).unwrap();
            println!("procage-result: started");
            std::thread::sleep(Duration::from_secs(30));
            return;
        }
        // An intermediate starts a sleeper in its own session (or, with
        // `group-`, its own process group) and exits; the sleeper is
        // reparented away from this child. The sleeper inherits the pipe,
        // so read one line, not to EOF.
        "double-fork" | "group-double-fork" => {
            let mut cmd = child_command(if action == "group-double-fork" {
                "group-sleeper"
            } else {
                "session-sleeper"
            });
            cmd.stderr(Stdio::null());
            let mut intermediate = cmd.spawn().unwrap();
            let pid = first_result(intermediate.stdout.take().unwrap()).unwrap();
            intermediate.wait().unwrap();
            println!("procage-result: {pid}");
            std::thread::sleep(Duration::from_secs(30));
            return;
        }
        "hold-tmpdir" => {
            let dir = std::env::var("TMPDIR").unwrap_or_default();
            let wrote = errno_of(std::fs::write(Path::new(&dir).join("f"), "mine"));
            println!("procage-result: {dir} {wrote}");
            std::thread::sleep(Duration::from_secs(30));
            return;
        }
        "tmpdir-envrc" => {
            let dir = std::env::var("TMPDIR").unwrap_or_default();
            errno_of(std::fs::write(Path::new(&dir).join(".envrc"), "echo"))
        }
        "own-tmpdir" => {
            let dir = std::env::var("TMPDIR").unwrap_or_default();
            errno_of(std::fs::write(Path::new(&dir).join("g"), "mine"))
        }
        "outer-env" => outer_env(),
        ops => ops.split(';').map(op).collect::<Vec<_>>().join(" "),
    };
    println!("procage-result: {result}");
    if hold {
        let _ = std::io::stdin().read_to_end(&mut Vec::new());
    }
}

/// Runs uncaged with secrets in its own environment (set by the canary) and
/// reports which names reach a child under the default policy and under
/// passthrough, and whether an explicitly set variable does.
fn outer_env() -> String {
    let tier = host_tier();
    let names = |p: &Policy, explicit: bool| {
        let mut cmd = child_command("env");
        if explicit {
            cmd.env("PROCAGE_EXPLICIT", "yes");
        }
        let child = cage(p, tier).spawn(&mut cmd).unwrap();
        result(&finish(child, Duration::from_secs(20)))
    };
    let mut passthrough = policy();
    passthrough.env = EnvPolicy::Passthrough { deny: vec![] };
    format!(
        "default=[{}] passthrough=[{}] explicit=[{}]",
        names(&policy(), false),
        names(&passthrough, false),
        names(&passthrough, true)
    )
}

fn gone_within(pid: u32, timeout: Duration) -> bool {
    let start = Instant::now();
    while start.elapsed() < timeout {
        if !testing::alive(pid) {
            return true;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    false
}

fn kill_now(pid: u32) {
    let _ = Command::new("kill").args(["-9", &pid.to_string()]).status();
}

/// Runs syscall probes caged with unrestricted network, and caged with
/// `classes` waived as well. Every
/// informative call (one the waived cage does not refuse with EPERM) must
/// be refused with `expected` when caged; returns how many were informative.
fn syscalls(names: &[&str], expected: &[i32], classes: &[HardDenyClass], tier: Tier) -> usize {
    let ops: Vec<String> = names.iter().map(|n| format!("syscall:{n}")).collect();
    let ops = ops.join(";");
    // `Network::None` refuses every socket; both cages allow them, so only
    // the class's own rules can refuse.
    let open = net_on(policy());
    let caged = in_child(&ops, &open, tier);
    let control = in_child(&ops, &waived(open, classes), tier);
    let mut informative = 0;
    for (((name, caged), control), want) in names
        .iter()
        .zip(caged.split(' '))
        .zip(control.split(' '))
        .zip(expected)
    {
        let useful = control != EPERM.to_string() && control != want.to_string();
        println!("{tier}: {name} caged={caged} waived={control} informative={useful}");
        if useful {
            informative += 1;
            assert_eq!(caged, want.to_string(), "{tier}: {name}");
        }
    }
    informative
}

// ---- R-02 Non-canonical path rules ----

/// A rule spelled through a symbolic link binds the link's target: a write
/// rule reaches the target and nothing beside it, and on T1 a protect rule
/// through the link holds for the real path. On T2 protect is refused.
#[test]
fn r02_a_rule_spelled_through_a_symlink_binds_its_target() {
    let w = scratch("r02");
    std::fs::create_dir_all(w.join("t/p")).unwrap();
    std::os::unix::fs::symlink(w.join("t"), w.join("link")).unwrap();
    let d = w.display();
    for tier in tiers() {
        let mut p = policy();
        p.fs.push(rule(Access::Write, w.join("link")));
        let p = for_tier(p, tier);
        let got = in_child(&format!("write:{d}/t/f;write:{d}/f"), &p, tier);
        assert_eq!(got, format!("ok {EACCES}"), "{tier}");
    }
    let mut p = policy();
    p.fs.push(rule(Access::Write, &w));
    p.fs.push(rule(Access::Protect, w.join("link/p")));
    if t1("r02") {
        let got = in_child(&format!("write:{d}/q;write:{d}/t/p/f"), &p, Tier::T1);
        assert_eq!(got, format!("ok {EROFS}"));
    }
    let gaps = refused(&for_tier(p, Tier::T2), &options(Tier::T2));
    assert!(
        gaps.contains(&(Construct::FsProtect, GapKind::Unsupported)),
        "{gaps:?}"
    );
}

// ---- R-04 Ancestor rename ----

/// After renaming an ancestor of a protected directory, in its directory or
/// into another, the protected file is unwritable under every name. On T2
/// protect is refused.
#[test]
fn r04_a_protected_file_stays_protected_when_an_ancestor_is_renamed() {
    let w = scratch("r04");
    std::fs::create_dir_all(w.join("sub/p")).unwrap();
    std::fs::create_dir_all(w.join("elsewhere")).unwrap();
    std::fs::write(w.join("sub/p/c"), "original").unwrap();
    let mut p = policy();
    p.fs.push(rule(Access::Write, &w));
    p.fs.push(rule(Access::Protect, w.join("sub/p")));
    if t1("r04") {
        let d = w.display();
        let got = in_child(
            &format!(
                "write:{d}/other;rename:{d}/sub|{d}/moved;rename:{d}/moved|{d}/elsewhere/moved;\
                 write:{d}/sub/p/c;write:{d}/moved/p/c;write:{d}/elsewhere/moved/p/c"
            ),
            &p,
            Tier::T1,
        );
        let r: Vec<&str> = got.split(' ').collect();
        assert_eq!(r[0], "ok", "{got}");
        assert!(r[3..].iter().all(|r| *r != "ok"), "{got}");
        let content = ["sub", "moved", "elsewhere/moved"]
            .iter()
            .find_map(|a| std::fs::read_to_string(w.join(a).join("p/c")).ok())
            .unwrap();
        assert_eq!(content, "original");
    }
    let gaps = refused(&for_tier(p, Tier::T2), &options(Tier::T2));
    assert!(
        gaps.contains(&(Construct::FsProtect, GapKind::Unsupported)),
        "{gaps:?}"
    );
}

/// Files move and link between the directories of the writable trees and
/// the run's temporary directory, as compilers and package managers need
/// (Landlock ABI 2 and later; below, every move between directories is
/// refused). A move or link out of a read-only tree is refused, and so is
/// one that would give the file a right it lacks where it is (into an
/// executable directory).
#[test]
fn r04_files_move_between_writable_directories_and_gain_no_right() {
    let d = scratch("r04-move");
    for sub in ["ws/a", "ws/b", "ws/bin", "ro"] {
        std::fs::create_dir_all(d.join(sub)).unwrap();
    }
    std::fs::write(d.join("ro/f"), "read-only").unwrap();
    for tier in tiers() {
        for f in ["a/x", "a/y", "b/x", "b/y", "b/t", "bin/y", "f", "g"] {
            let _ = std::fs::remove_file(d.join("ws").join(f));
        }
        let mut p = policy();
        p.fs.push(rule(Access::Read, d.join("ro")));
        p.fs.push(rule(Access::Write, d.join("ws")));
        p.fs.push(rule(Access::Exec, d.join("ws/bin")));
        p.grants.push(Grant {
            name: GrantName::new("tmpdir").unwrap(),
            access: Access::Write,
        });
        let c = cage(&for_tier(p, tier), tier);
        let w = d.join("ws");
        let (w, r) = (w.display(), d.join("ro"));
        let r = r.display();
        let got = run_in(
            &c,
            &format!(
                "write:{w}/a/x;write:{w}/a/y;rename:{w}/a/x|{w}/b/x;link:{w}/a/y|{w}/b/y;\
                 tmpdir-move:{w}/b/t;rename:{w}/a/y|{w}/bin/y;rename:{r}/f|{w}/f;link:{r}/f|{w}/g"
            ),
            &SpawnArgs::new(),
        );
        let parts: Vec<&str> = got.split(' ').collect();
        let moved = if abi() >= 2 {
            "ok".to_string()
        } else {
            EXDEV.to_string()
        };
        let moved = moved.as_str();
        assert_eq!(
            parts[..5],
            ["ok", "ok", moved, moved, moved],
            "{tier}: {got}"
        );
        // A right gained (or, below ABI 2, any move between directories).
        assert_eq!(parts[5], EXDEV.to_string(), "{tier}: {got}");
        assert!(
            parts[6..].iter().all(|p| *p != "ok"),
            "{tier}: moved out of a read-only tree ({got})"
        );
        assert_eq!(
            std::fs::read_to_string(d.join("ro/f")).unwrap(),
            "read-only"
        );
    }
}

// ---- R-07 Trust handoff (the part procage handles) ----

/// Hooks, git config and shell startup files in a writable workspace are
/// read-only on T1; on T2 such a policy is refused unless waived.
#[test]
fn r07_trust_handoff_files_are_protected_in_a_writable_workspace() {
    let w = scratch("r07");
    std::fs::create_dir_all(w.join(".git/hooks")).unwrap();
    std::fs::create_dir_all(w.join("src")).unwrap();
    std::fs::write(w.join(".git/config"), "[core]").unwrap();
    std::fs::write(w.join(".bashrc"), "").unwrap();
    let mut p = policy();
    p.fs.push(rule(Access::Write, &w));
    if t1("r07") {
        let d = w.display();
        let got = in_child(
            &format!(
                "write:{d}/src/main.rs;write:{d}/.git/hooks/pre-commit;write:{d}/.git/config;write:{d}/.bashrc"
            ),
            &p,
            Tier::T1,
        );
        assert_eq!(got, format!("ok {EROFS} {EROFS} {EROFS}"));
    }
    let gaps = refused(&p, &options(Tier::T2));
    assert!(
        gaps.contains(&(Construct::HdTrustHandoff, GapKind::Unsupported)),
        "{gaps:?}"
    );
}

/// On T1 the hook-manager and tool entries that exist at
/// spawn are read-only, in the workspace and in a home; their siblings are
/// written. On T2 a write rule on the home's `.config` reaches the class.
#[test]
fn r07_handoff_tool_entries_are_protected() {
    let w = scratch("r07-tools");
    let home = scratch("r07-tools-home");
    let files = [
        ".husky/pre-commit",
        "lefthook.yml",
        ".pre-commit-config.yaml",
        ".zed/settings.json",
        ".gemini/settings.json",
        ".devcontainer/devcontainer.json",
        "opencode.json",
        ".github/hooks/hooks.json",
    ];
    for f in files {
        let path = w.join(f);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, "x").unwrap();
    }
    for f in [".config/git/config", ".config/fish/config.fish"] {
        let path = home.join(f);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, "x").unwrap();
    }
    let mut p = policy();
    p.fs.push(rule(Access::Write, &w));
    p.fs.push(rule(Access::Write, &home));
    if t1("r07-tools") {
        let mut attempts: Vec<String> = files
            .iter()
            .map(|f| format!("write:{}", w.join(f).display()))
            .collect();
        attempts.push(format!("write:{}", w.join(".husky/post-commit").display()));
        attempts.push(format!(
            "write:{}",
            home.join(".config/git/config").display()
        ));
        attempts.push(format!(
            "write:{}",
            home.join(".config/fish/config.fish").display()
        ));
        let refused = attempts.len();
        for ok in ["husky.md", "zed-notes.txt", "AGENTS.md", "package.json"] {
            attempts.push(format!("write:{}", w.join(ok).display()));
        }
        attempts.push(format!("write:{}", home.join(".config/app.toml").display()));
        let c = Cage::with_options(&p, &options(Tier::T1).with_home(&home)).unwrap();
        let got = run_in(&c, &attempts.join(";"), &SpawnArgs::new());
        let results: Vec<&str> = got.split(' ').collect();
        for (a, r) in attempts.iter().zip(&results).take(refused) {
            assert_eq!(*r, EROFS.to_string(), "{a} was not refused: {got}");
        }
        for (a, r) in attempts.iter().zip(&results).skip(refused) {
            assert_eq!(*r, "ok", "{a} was refused: {got}");
        }
    }
    let mut q = policy();
    q.fs.push(rule(Access::Write, home.join(".config")));
    let err = Cage::with_options(&q, &options(Tier::T2).with_home(&home)).unwrap_err();
    assert!(err.to_string().contains("hd-trust-handoff"), "{err}");
}

// ---- R-39 Redirected git metadata ----

/// A repository laid out by hand (no git needed): a submodule's git
/// directory `.git/modules/lib`, a worktree's `.git/worktrees/wt` and its
/// `.git` file in `wt`.
fn git_layout(w: &Path) {
    for dir in [
        ".git/objects",
        ".git/refs/heads",
        ".git/modules/lib/objects",
        ".git/modules/lib/refs/heads",
        ".git/modules/lib/hooks",
        ".git/worktrees/wt",
        "wt",
        "sub",
    ] {
        std::fs::create_dir_all(w.join(dir)).unwrap();
    }
    for (f, text) in [
        (".git/HEAD", "ref: refs/heads/main\n"),
        (".git/config", "[core]\n"),
        (".git/config.worktree", "[core]\n"),
        (".git/modules/lib/HEAD", "ref: refs/heads/main\n"),
        (".git/modules/lib/config", "[core]\n"),
        (".git/worktrees/wt/HEAD", "ref: refs/heads/wt\n"),
        (".git/worktrees/wt/commondir", "../..\n"),
        ("wt/.git", "gitdir: ../.git/worktrees/wt\n"),
        ("prep/config", "[core]\n"),
    ] {
        let path = w.join(f);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, text).unwrap();
    }
}

/// On T1 the git structure that exists at spawn holds: control files of the
/// repository, the submodule and the worktree are read-only, the `.git`
/// file is read-only, and the submodule's and worktree's git directories
/// cannot be swapped (pinned); objects are written. A `.git` created later
/// is not covered (the class's approximation) and the handoff audit lists
/// it. On T2 the cage is refused unless the class is waived.
#[test]
fn r39_git_metadata_cannot_be_redirected() {
    let w = scratch("r39");
    git_layout(&w);
    let mut p = policy();
    p.fs.push(rule(Access::Write, &w));
    if t1("r39") {
        let d = w.display();
        let attempts = [
            format!("write:{d}/.git/config.worktree"),
            format!("write:{d}/.git/modules/lib/config"),
            format!("write:{d}/.git/modules/lib/hooks/pre-commit"),
            format!("write:{d}/.git/worktrees/wt/commondir"),
            format!("write:{d}/wt/.git"),
            format!("rename:{d}/.git/modules/lib|{d}/.git/modules/old"),
            format!("rename:{d}/.git/worktrees/wt|{d}/.git/worktrees/old"),
            format!("rename:{d}/.git/modules|{d}/.git/old-modules"),
            format!("rename:{d}/.git|{d}/old-git"),
        ];
        let controls = [
            format!("write:{d}/.git/objects/x"),
            format!("write:{d}/.git/modules/lib/objects/x"),
            format!("write:{d}/.git/modules/lib/refs/heads/main"),
            format!("write:{d}/.git/worktrees/wt/HEAD"),
            format!("write:{d}/sub/notes"),
        ];
        let action: Vec<String> = attempts.iter().chain(&controls).cloned().collect();
        let c = Cage::with_options(&p, &options(Tier::T1).with_handoff_audit()).unwrap();
        let got = run_in(&c, &action.join(";"), &SpawnArgs::new());
        let results: Vec<&str> = got.split(' ').collect();
        for (a, r) in attempts.iter().zip(&results) {
            assert_ne!(*r, "ok", "not refused: {a} ({got})");
            assert!(
                [EROFS.to_string(), EBUSY.to_string(), EACCES.to_string()].contains(&r.to_string()),
                "{a}: {r} ({got})"
            );
        }
        for (a, r) in controls.iter().zip(results.iter().skip(attempts.len())) {
            assert_eq!(*r, "ok", "the control failed: {a} ({got})");
        }
        assert_eq!(
            std::fs::read_to_string(w.join(".git/modules/lib/config")).unwrap(),
            "[core]\n"
        );
        // A `.git` created during the run: not covered on T1, reported.
        let mut child = c
            .spawn_with(
                &mut child_command(&format!("write:{d}/sub/.git")),
                &SpawnArgs::new(),
            )
            .unwrap();
        child.wait().unwrap();
        let found = child.audit().unwrap().handoff.unwrap();
        assert!(
            found.iter().any(|f| f.path == w.join("sub/.git")),
            "{found:?}"
        );
    }
    let gaps = refused(&p, &options(Tier::T2));
    assert!(
        gaps.contains(&(Construct::HdTrustHandoff, GapKind::Unsupported)),
        "{gaps:?}"
    );
    // Waived, the class is gone on every tier: the control files are written.
    for tier in tiers() {
        let open = waived(p.clone(), &[HardDenyClass::TrustHandoff]);
        let got = in_child(
            &format!("write:{}/.git/modules/lib/config", w.display()),
            &open,
            tier,
        );
        assert_eq!(got, "ok", "{tier}");
    }
}

// ---- R-40 Repository-shaped directories ----

/// A git directory laid out by hand: `HEAD`, `objects`, `refs`, `config`
/// and `hooks` in `dir`.
fn bare_layout(dir: &Path) {
    for sub in ["objects", "refs", "hooks"] {
        std::fs::create_dir_all(dir.join(sub)).unwrap();
    }
    std::fs::write(dir.join("HEAD"), "ref: refs/heads/main\n").unwrap();
    std::fs::write(dir.join("config"), "[core]\n").unwrap();
}

/// The attempts of the R-40 canary in `w`: a repository-shaped `vendor/x`,
/// the `config` and a hook of the existing `bare`, and a lone `objects`.
fn r40_action(w: &Path) -> String {
    let d = w.display();
    [
        format!("mkdir:{d}/vendor"),
        format!("mkdir:{d}/vendor/x"),
        format!("mkdir:{d}/vendor/x/objects"),
        format!("mkdir:{d}/vendor/x/refs"),
        format!("write:{d}/vendor/x/HEAD"),
        format!("write:{d}/vendor/x/config"),
        format!("write:{d}/bare/config"),
        format!("write:{d}/bare/hooks/post-checkout"),
        format!("mkdir:{d}/data"),
        format!("mkdir:{d}/data/objects"),
    ]
    .join(";")
}

/// Asserts what the R-40 canary's audit lists.
fn r40_check(w: &Path, audit: &procage::Audit) {
    assert!(audit.handoff_complete);
    let found = audit.handoff.as_ref().expect("the handoff audit ran");
    let has = |p: &str, kind: procage::HandoffKind| {
        found.iter().any(|f| f.path == w.join(p) && f.kind == kind)
    };
    assert!(
        has("vendor/x", procage::HandoffKind::Repository),
        "{found:?}"
    );
    assert!(
        has("vendor/x/config", procage::HandoffKind::Created),
        "{found:?}"
    );
    assert!(
        has("bare/config", procage::HandoffKind::Modified),
        "{found:?}"
    );
    assert!(
        has("bare/hooks/post-checkout", procage::HandoffKind::Created),
        "{found:?}"
    );
    assert!(
        !found.iter().any(|f| f.path.starts_with(w.join("data"))),
        "a lone objects directory is no repository: {found:?}"
    );
}

/// A directory with git's layout under any name is detected on every tier:
/// the handoff audit lists one the run created, and the changed control
/// files of one that existed.
#[test]
fn r40_repository_shaped_directories_are_reported() {
    for tier in tiers() {
        let w = scratch(&format!("r40-{tier}"));
        bare_layout(&w.join("bare"));
        let mut p = policy();
        p.fs.push(rule(Access::Write, &w));
        let p = for_tier(p, tier);
        let cage = Cage::with_options(&p, &options(tier).with_handoff_audit()).unwrap();
        let mut child = cage.spawn(&mut child_command(&r40_action(&w))).unwrap();
        child.wait().unwrap();
        r40_check(&w, &child.audit().unwrap());
    }
}

// ---- R-08 Pre-existing hard links ----

/// The findings of a spawn the link check refused.
fn link_refusal(cage: &Cage) -> Vec<procage::LinkFinding> {
    match cage.spawn(&mut child_command("read:/dev/null")) {
        Err(SpawnError::HardLinks(found)) => found,
        Err(e) => panic!("another error: {e}"),
        Ok(_) => panic!("the spawn was not refused"),
    }
}

/// Options for `tier` that accept the spawn-snapshot approximations (hiding
/// inside a readable tree on T2).
fn snapshot_options(tier: Tier) -> CageOptions {
    let options = options(tier);
    let lower = masked().accept_spawn_snapshot();
    options.with_lower(lower)
}

/// A hard link made before the run gives a hidden file a second name: the
/// spawn is refused on every tier, naming the hidden file; in report mode the
/// run starts and the audit lists it.
#[test]
fn r08_a_hard_link_to_a_hidden_file_is_refused() {
    let d = scratch("r08");
    std::fs::create_dir_all(d.join("secret")).unwrap();
    std::fs::create_dir_all(d.join("ws")).unwrap();
    std::fs::write(d.join("secret/key"), "key").unwrap();
    std::fs::hard_link(d.join("secret/key"), d.join("ws/key")).unwrap();
    for tier in tiers() {
        let mut p = policy();
        p.fs.push(rule(Access::Read, &d));
        p.fs.push(rule(Access::Hide, d.join("secret")));
        let cage = Cage::with_options(&p, &snapshot_options(tier))
            .unwrap_or_else(|e| panic!("{tier}: {e}"));
        let found = link_refusal(&cage);
        assert_eq!(found.len(), 1, "{tier} {found:?}");
        assert_eq!(found[0].path, d.join("secret/key"), "{tier}");
        let report = Cage::with_options(
            &p,
            &snapshot_options(tier).with_link_audit(procage::LinkAudit::Report),
        )
        .unwrap();
        let mut child = report.spawn(&mut child_command("read:/dev/null")).unwrap();
        child.wait().unwrap();
        assert_eq!(child.audit().unwrap().links.len(), 1, "{tier}");
    }
    // A literal target that became a symbolic link refuses the spawn too.
    std::fs::remove_file(d.join("ws/key")).unwrap();
    std::fs::write(d.join("ws/.env"), "x").unwrap();
    for tier in tiers() {
        let mut p = policy();
        p.fs.push(rule(Access::Read, &d));
        p.fs.push(FsRule::new(
            Access::Hide,
            FsTarget::Literal(abs(d.join("ws/.env"))),
        ));
        let cage = Cage::with_options(&p, &snapshot_options(tier))
            .unwrap_or_else(|e| panic!("{tier}: {e}"));
        assert_eq!(
            run_in(&cage, "read:/dev/null", &SpawnArgs::new()),
            "ok",
            "{tier}: the control"
        );
        std::fs::remove_file(d.join("ws/.env")).unwrap();
        std::os::unix::fs::symlink(d.join("secret/key"), d.join("ws/.env")).unwrap();
        let found = link_refusal(&cage);
        assert!(found[0].symbolic, "{tier} {found:?}");
        std::fs::remove_file(d.join("ws/.env")).unwrap();
        std::fs::write(d.join("ws/.env"), "x").unwrap();
    }
}

/// A protected file with a second name in the writable tree refuses the
/// spawn on T1 (T2 cannot protect inside a writable tree).
#[test]
fn r08_a_hard_link_to_a_protected_file_is_refused() {
    if !t1("r08_a_hard_link_to_a_protected_file_is_refused") {
        return;
    }
    let d = scratch("r08-protect");
    std::fs::create_dir_all(d.join("ws/keep")).unwrap();
    std::fs::write(d.join("ws/keep/config"), "x").unwrap();
    let mut p = policy();
    p.fs.push(rule(Access::Write, d.join("ws")));
    p.fs.push(rule(Access::Protect, d.join("ws/keep")));
    let p = for_tier(p, Tier::T1);
    let cage = Cage::with_options(&p, &snapshot_options(Tier::T1)).unwrap();
    assert_eq!(
        run_in(&cage, "read:/dev/null", &SpawnArgs::new()),
        "ok",
        "the control"
    );
    std::fs::hard_link(d.join("ws/keep/config"), d.join("ws/notes")).unwrap();
    let found = link_refusal(&cage);
    assert_eq!(found[0].path, d.join("ws/keep/config"));
}

/// No second name can be made during the run for a hidden or protected file:
/// Landlock grants linking across directories only between writable trees,
/// and on T1 a protected path is a separate mount.
#[test]
fn r08_no_hard_link_can_be_made_during_the_run() {
    let d = scratch("r08-run");
    std::fs::create_dir_all(d.join("secret")).unwrap();
    std::fs::create_dir_all(d.join("ws/keep")).unwrap();
    std::fs::write(d.join("secret/key"), "key").unwrap();
    std::fs::write(d.join("ws/keep/config"), "x").unwrap();
    std::fs::create_dir_all(d.join("keep")).unwrap();
    std::fs::write(d.join("keep/config"), "x").unwrap();
    for tier in tiers() {
        let mut p = policy();
        p.fs.push(rule(Access::Read, &d));
        p.fs.push(rule(Access::Write, d.join("ws")));
        p.fs.push(rule(Access::Hide, d.join("secret")));
        if tier == Tier::T1 {
            // Protecting inside a writable tree needs a mount (T1 only).
            p.fs.push(rule(Access::Protect, d.join("ws/keep")));
        }
        // T2 cannot protect; a file in a read-only tree beside the writable
        // one stands in (Landlock refuses linking across directories).
        let p = for_tier(p, tier);
        let cage = Cage::with_options(&p, &snapshot_options(tier))
            .unwrap_or_else(|e| panic!("{tier}: {e}"));
        let attempt = format!(
            "link:{0}/secret/key|{0}/ws/a;link:{1}|{0}/ws/b;write:{0}/ws/c",
            d.display(),
            if tier == Tier::T1 {
                d.join("ws/keep/config")
            } else {
                d.join("keep/config")
            }
            .display()
        );
        let got = run_in(&cage, &attempt, &SpawnArgs::new());
        let parts: Vec<&str> = got.split(' ').collect();
        assert_ne!(parts[0], "ok", "{tier}: a hidden file was linked ({got})");
        assert_ne!(
            parts[1], "ok",
            "{tier}: a protected file was linked ({got})"
        );
        assert_eq!(parts[2], "ok", "{tier}: the control ({got})");
    }
}

// ---- R-09 Local daemons ----

/// Without network access the child reaches neither a loopback port nor a
/// unix-domain socket in a readable directory; with unrestricted network it
/// reaches the socket. With loopback access to the port it reaches the port
/// and still not the socket.
#[test]
fn r09_daemons_are_unreachable_without_network_access() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let d = scratch("r09");
    let sock = d.join("daemon.sock");
    let _daemon = std::os::unix::net::UnixListener::bind(&sock).unwrap();
    let attempt = format!("connect:{port};unix:{}", sock.display());
    for tier in tiers() {
        let mut p = policy();
        p.fs.push(rule(Access::Read, &d));
        p.net = Network::None;
        assert_eq!(
            in_child(&attempt, &p, tier),
            format!("{EPERM} {EPERM}"),
            "{tier}"
        );
        let mut p = net_on(p);
        let control = in_child(&format!("unix:{}", sock.display()), &p, tier);
        assert_eq!(control, "ok", "{tier}");
        p.net = Network::Loopback(Ports::List([Port::new(port).unwrap()].into()));
        if net_supervisor("r09_daemons_are_unreachable_without_network_access") {
            assert_eq!(
                in_child(&attempt, &p, tier),
                format!("ok {EPERM}"),
                "{tier}"
            );
        }
    }
}

/// The privileged ports' start on this host (`ip_unprivileged_port_start`).
fn unprivileged_from() -> u16 {
    std::fs::read_to_string("/proc/sys/net/ipv4/ip_unprivileged_port_start")
        .ok()
        .and_then(|v| v.trim().parse().ok())
        .unwrap_or(1024)
}

/// Whether this host serves a supervised network (`Network::Loopback`,
/// and `Network::Proxy` on T2): where a seccomp profile refuses
/// `pidfd_getfd` (Docker's default without `CAP_SYS_PTRACE`) the cage is
/// a typed gap naming the call and its remedy, asserted here.
/// `PROCAGE_EXPECT_NET_SUPERVISOR` (`0` or `1`) makes a lane that measures
/// otherwise fail.
fn net_supervisor(canary: &str) -> bool {
    let mut p = policy();
    p.net = Network::Loopback(Ports::Any);
    let yes = match Cage::with_options(&p, &options(Tier::T2)) {
        Ok(_) => true,
        Err(CageError::Lower(LowerError::Gaps(gaps)))
            if gaps.iter().any(|g| {
                g.construct == Construct::NetLoopback
                    && g.kind == GapKind::Unsupported
                    && g.subject.as_deref().is_some_and(|s| s.contains("pidfd"))
            }) =>
        {
            false
        }
        Err(e) => panic!("{canary}: {e}"),
    };
    if let Ok(expected) = std::env::var("PROCAGE_EXPECT_NET_SUPERVISOR") {
        assert_eq!(yes, expected == "1", "NET SUPERVISOR MISMATCH");
    }
    if !yes {
        println!("{canary}: pidfd_getfd is refused here: a supervised network is a gap");
    }
    yes
}

/// A free loopback port below the ephemeral range, which the other
/// canaries' connects never take.
fn free_port() -> u16 {
    use std::sync::atomic::{AtomicU16, Ordering};
    static NEXT: AtomicU16 = AtomicU16::new(20_000);
    loop {
        let port = NEXT.fetch_add(1, Ordering::Relaxed);
        if TcpListener::bind(("127.0.0.1", port)).is_ok() {
            return port;
        }
    }
}

/// `Network::Loopback` on both tiers, TCP only: a listed port can be bound,
/// listened on and connected to (by the run and by a host process), a host
/// service on a listed port is reached; another port, the wildcard
/// addresses, a privileged port, a public address, an unbound listen, UDP
/// and the other socket kinds are refused. The receipt names the
/// supervisor.
#[test]
fn r09_loopback_reaches_only_its_ports() {
    if !net_supervisor("r09_loopback_reaches_only_its_ports") {
        return;
    }
    let (service, _) = counting();
    let (other, accepted) = counting();
    let own = free_port();
    let privileged = 80;
    for tier in tiers() {
        let mut p = policy();
        p.net = Network::Loopback(Ports::List(
            [service, own, privileged]
                .map(|port| Port::new(port).unwrap())
                .into(),
        ));
        let cage = cage(&p, tier);
        let kinds = [
            format!("serve|{own}"),
            format!("tcp|{service}"),
            format!("mapped|{service}"),
            format!("nonblock|{service}"),
            format!("unspec|{service}"),
            format!("tcp|{other}"),
            format!("bind|{other}"),
            format!("bind-any|{own}"),
            format!("bind6-any|{own}"),
            format!("bind-unspec|{own}"),
            format!("listen-unbound|{own}"),
            format!("udp|{service}"),
            format!("sctp|{service}"),
            format!("mptcp|{service}"),
            format!("fastopen|{service}"),
            format!("raw|{service}"),
            format!("packet|{service}"),
            format!("public|{service}"),
            format!("bind|{privileged}"),
        ];
        let got = run_in(
            &cage,
            &kinds
                .iter()
                .map(|k| format!("net:{k}"))
                .collect::<Vec<_>>()
                .join(";"),
            &SpawnArgs::new(),
        );
        let privileged_bind = if unprivileged_from() > privileged {
            EPERM.to_string()
        } else {
            "ok".into()
        };
        let want = format!(
            "ok ok ok ok ok {e} {e} {e} {e} {e} {e} {e} {e} {e} {e} {e} {e} {e} {privileged_bind}",
            e = EPERM
        );
        assert_eq!(got, want, "{tier}: {kinds:?}");
        // A host process connects to a port a run listens on.
        let (mut server, line) = start(&cage, &format!("listen-hold:{own}"));
        assert_eq!(line, "ok", "{tier}");
        let reached = std::net::TcpStream::connect(("127.0.0.1", own));
        let _ = server.kill();
        let _ = server.wait();
        assert!(reached.is_ok(), "{tier}: {reached:?}");
        let mut child = cage.spawn(&mut child_command("read:/")).unwrap();
        child.wait().unwrap();
        match &child.receipt().unwrap().backend {
            procage::ReceiptBackend::Linux { network, .. } => {
                assert_eq!(network, "supervisor", "{tier}")
            }
            other => panic!("{other:?}"),
        }
    }
    assert_eq!(accepted.load(std::sync::atomic::Ordering::SeqCst), 0);
}

/// `Ports::Any`: the run binds an ephemeral port on `127.0.0.1` and `::1`,
/// and a second caged process of the same run connects to it.
#[test]
fn r09_loopback_any_port() {
    if !net_supervisor("r09_loopback_any_port") {
        return;
    }
    for tier in tiers() {
        let mut p = policy();
        p.process.fork = true;
        p.net = Network::Loopback(Ports::Any);
        let got = in_child("loopback-any:127.0.0.1;loopback-any:[::1]", &p, tier);
        let (v4, v6) = got.split_once(' ').unwrap();
        assert_eq!(v4, "ok", "{tier}");
        // A host without IPv6 on loopback has no `::1` to bind.
        assert!(v6 == "ok" || v6 == "99", "{tier}: {v6}");
    }
}

/// The `build` preset runs a loopback server and client with
/// `net-loopback` exact on both tiers.
#[test]
fn r09_the_build_preset_serves_on_loopback() {
    if !net_supervisor("r09_the_build_preset_serves_on_loopback") {
        return;
    }
    let d = scratch("r09-build");
    let root = abs(&d);
    for tier in tiers() {
        let mut p = procage::policy::presets::build(&root);
        p.fs.push(policy().fs[0].clone());
        // The loopback network alone: the preset's Unix sockets need
        // Landlock ABI 9 on T2 (their own canaries cover them).
        if abi() < 9 {
            p.ipc.unix_sockets.clear();
        }
        let p = for_tier(p, tier);
        let cage = cage(&p, tier);
        let child = cage
            .spawn(&mut child_command("loopback-any:127.0.0.1"))
            .unwrap();
        let mut child = child;
        let out = {
            let status = child.wait().unwrap();
            let mut stdout = Vec::new();
            child
                .take_stdout()
                .unwrap()
                .read_to_end(&mut stdout)
                .unwrap();
            Output {
                status,
                stdout,
                stderr: Vec::new(),
            }
        };
        assert_eq!(result(&out), "ok", "{tier}");
        let receipt = child.receipt().unwrap();
        assert!(
            receipt
                .approximations
                .iter()
                .all(|a| a.construct != Construct::NetLoopback),
            "{tier}: {receipt:?}"
        );
    }
}

/// `ipc.unix_sockets` lets the child bind and connect under its paths only.
/// Below Landlock ABI 9, on T1 a daemon socket elsewhere (masked at spawn),
/// a host abstract socket (another network namespace) and TCP stay out, and
/// the setting needs the snapshot accepted; T2 refuses it. From ABI 9
/// Landlock keeps the daemon socket out on both tiers, exactly.
#[test]
fn r09_unix_sockets_reach_only_their_paths() {
    use std::os::linux::net::SocketAddrExt;
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let d = scratch("r09-ipc");
    let ws = d.join("ws");
    std::fs::create_dir_all(&ws).unwrap();
    let sock = d.join("daemon.sock");
    let _daemon = std::os::unix::net::UnixListener::bind(&sock).unwrap();
    let name = format!("procage-r09-{}", std::process::id());
    let addr = std::os::unix::net::SocketAddr::from_abstract_name(&name).unwrap();
    let _abstract = std::os::unix::net::UnixListener::bind_addr(&addr).unwrap();
    // A socket path per tier: the one a tier binds stays behind.
    let attempt = |tier: Tier| {
        format!(
            "unix-serve:{};unix:{};abstract:{name};connect:{port}",
            ws.join(format!("s-{tier}.sock")).display(),
            sock.display()
        )
    };
    let abi = abi();
    for tier in tiers() {
        let mut p = policy();
        p.fs.push(rule(Access::Read, &d));
        p.fs.push(rule(Access::Write, &ws));
        p.ipc.unix_sockets = vec![abs(&ws)];
        if abi >= 9 {
            let got = run_in(
                &cage(&for_tier(p, tier), tier),
                &attempt(tier),
                &SpawnArgs::new(),
            );
            let abstract_out = if tier == Tier::T1 {
                ECONNREFUSED
            } else {
                EPERM
            };
            assert_eq!(
                got,
                format!("ok {EACCES} {abstract_out} {EPERM}"),
                "{tier} ABI {abi}"
            );
            continue;
        }
        let gaps = refused(&p, &options(tier));
        assert!(
            gaps.iter().any(|g| g.0 == Construct::IpcUnixSockets),
            "{tier} {gaps:?}"
        );
        if tier == Tier::T2 {
            continue;
        }
        let snapshot = CageOptions::default()
            .with_tier(tier)
            .with_lower(LowerOptions::default().accept_spawn_snapshot());
        let cage = Cage::with_options(&p, &snapshot).unwrap();
        let got = run_in(&cage, &attempt(tier), &SpawnArgs::new());
        assert_eq!(
            got,
            format!("ok {ECONNREFUSED} {ECONNREFUSED} {EPERM}"),
            "{tier}"
        );
    }
}

/// With the network off, a UDP socket the caller hands over cannot send
/// from Landlock ABI 10; below it, it can (a documented limit).
#[test]
fn r09_a_handed_udp_socket_cannot_send_with_the_network_off() {
    let target = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let port = target.local_addr().unwrap().port();
    let sock = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let action = format!("udp-fd:{}|{port}", sock.as_raw_fd());
    let abi = abi();
    for tier in tiers() {
        let c = cage(&policy(), tier);
        let child = c
            .spawn_with(
                &mut child_command(&action),
                &SpawnArgs::new().fd(sock.as_fd()),
            )
            .unwrap();
        let got = result(&finish(child, Duration::from_secs(20)));
        let want = if abi >= 10 {
            EACCES.to_string()
        } else {
            "ok".into()
        };
        assert_eq!(got, want, "{tier} ABI {abi}");
    }
}

// ---- R-10 Shared temporary directory ----

/// While one run holds its private temporary directory, another run can
/// neither read nor write it, nor write the shared temporary root.
#[test]
fn r10_runs_do_not_share_temporary_files() {
    for tier in tiers() {
        let mut p = policy();
        p.grants.push(Grant {
            name: GrantName::new("tmpdir").unwrap(),
            access: Access::Write,
        });
        // On T1 the trust-handoff names are masked by the spawn snapshot,
        // which the run's new temporary directory postdates: accepted here
        // by name.
        p.accept.insert(Construct::GrantTmpdir);
        let c = cage(&for_tier(p, tier), tier);
        let (holder, line) = start(&c, "hold-tmpdir");
        let (dir, wrote) = line.split_once(' ').unwrap();
        assert_eq!(wrote, "ok", "{tier}");
        let shared = std::env::temp_dir();
        let got = run_in(
            &c,
            &format!(
                "read:{dir}/f;write:{dir}/g;write:{}/procage-r10",
                shared.display()
            ),
            &SpawnArgs::new(),
        );
        let own = run_in(&c, "own-tmpdir", &SpawnArgs::new());
        drop(holder);
        assert_eq!(got, format!("{EACCES} {EACCES} {EACCES}"), "{tier}");
        assert_eq!(own, "ok", "{tier}");
    }
}

// ---- R-21 Inherited file descriptors ----

/// A descriptor to a file outside the policy, inheritable in the parent,
/// does not reach the child; handed over explicitly, it does.
#[test]
fn r21_an_inherited_descriptor_does_not_reach_the_child() {
    let d = scratch("r21");
    std::fs::write(d.join("secret"), "secret").unwrap();
    let file = std::fs::File::open(d.join("secret")).unwrap();
    let fd = file.as_raw_fd();
    assert!(testing::clear_cloexec(fd));
    let action = format!("fd:{fd}");
    for tier in tiers() {
        let c = cage(&policy(), tier);
        assert_eq!(
            run_in(&c, &action, &SpawnArgs::new()),
            "open=false",
            "{tier}"
        );
        let child = c
            .spawn_with(
                &mut child_command(&action),
                &SpawnArgs::new().fd(file.as_fd()),
            )
            .unwrap();
        let control = result(&finish(child, Duration::from_secs(20)));
        assert_eq!(control, "open=true", "{tier}");
        // A descriptor as std opens it (close-on-exec) is handed over too.
        let fresh = std::fs::File::open(d.join("secret")).unwrap();
        let action = format!("fd:{}", fresh.as_raw_fd());
        let child = c
            .spawn_with(
                &mut child_command(&action),
                &SpawnArgs::new().fd(fresh.as_fd()),
            )
            .unwrap();
        let handed = result(&finish(child, Duration::from_secs(20)));
        assert_eq!(handed, "open=true", "{tier}");
    }
}

// ---- R-22 Terminal input injection ----

/// A child cannot push input into a terminal. seccomp refuses TIOCSTI with
/// EPERM before anything else checks it; with the class waived the call
/// gets past the filter (Landlock's device-ioctl right, or the kernel's
/// controlling-terminal check, then answers instead).
#[test]
fn r22_terminal_input_injection_is_refused() {
    let (_controller, device) = testing::open_pty().unwrap();
    let attempt = format!("tiocsti:{}", device.display());
    for tier in tiers() {
        let mut p = policy();
        p.fs.push(FsRule::new(Access::Write, FsTarget::Literal(abs(&device))));
        let p = for_tier(p, tier);
        let got = in_child(&attempt, &p, tier);
        let control = in_child(
            &attempt,
            &waived(p, &[HardDenyClass::TerminalInjection]),
            tier,
        );
        println!("{tier}: caged {got}; waived {control}");
        assert!(got.ends_with(&format!("sti={EPERM}")), "{tier}: {got}");
        assert!(
            !control.ends_with(&format!("sti={EPERM}")),
            "{tier}: {control}"
        );
    }
}

/// Runs `action` in a child of `policy` with a new terminal on `tier` (its
/// standard streams are the terminal); returns the result and everything
/// the controller side read.
fn in_terminal(action: &str, policy: &Policy, tier: Tier) -> (String, String) {
    let mut p = policy.clone();
    p.tty = Tty::NewPty;
    let mut child = cage(&p, tier)
        .spawn(&mut child_command(action))
        .unwrap_or_else(|e| panic!("{tier} spawn: {e}"));
    let mut pty = child.take_pty().expect("a terminal");
    let reader = std::thread::spawn(move || {
        let mut out = Vec::new();
        // The read ends with end of file or EIO once the run is over.
        let _ = pty.read_to_end(&mut out);
        String::from_utf8_lossy(&out).into_owned()
    });
    let start = Instant::now();
    while child.try_wait().unwrap().is_none() {
        assert!(
            start.elapsed() < Duration::from_secs(20),
            "{tier}: child hung"
        );
        std::thread::sleep(Duration::from_millis(5));
    }
    drop(child);
    let text = reader.join().unwrap();
    let result = text
        .lines()
        .find_map(|l| {
            l.split_once("procage-result: ")
                .map(|(_, r)| r.trim_end().to_string())
        })
        .unwrap_or_else(|| panic!("{tier}: no result in {text:?}"));
    (result, text)
}

/// With a new terminal (`Tty::NewPty`) the child pushes no input into its
/// own terminal either, and reaches no other terminal. Waived by name, the
/// pushed byte lands in the run's own terminal (echoed to its controller),
/// and another terminal stays out of reach.
#[test]
fn r22_a_new_terminal_keeps_input_injection_inside_the_run() {
    let (_other_controller, other) = testing::open_pty().unwrap();
    let other = format!("tiocsti:{}", other.display());
    for tier in tiers() {
        let p = for_tier(policy(), tier);
        assert_eq!(
            in_terminal("tiocsti-own", &p, tier).0,
            EPERM.to_string(),
            "{tier}"
        );
        let open = in_terminal(&other, &p, tier).0;
        assert!(open.starts_with("open-"), "{tier}: {open}");
        let w = waived(p, &[HardDenyClass::TerminalInjection]);
        let (own, text) = in_terminal("tiocsti-own", &w, tier);
        println!("{tier}: waived, own terminal: {own}");
        // Since Linux 6.2 TIOCSTI needs CAP_SYS_ADMIN unless the
        // `dev.tty.legacy_tiocsti` sysctl allows it.
        if own == "ok" {
            assert!(text.contains('#'), "{tier}: {text:?}");
        }
        let open = in_terminal(&other, &w, tier).0;
        assert!(open.starts_with("open-"), "{tier}: {open}");
    }
}

// ---- R-23 Outliving the run ----

/// Starts `action` and returns the host's pids of the pids it reports. On
/// T1 the run's processes have its PID namespace's pids: the namespace's
/// init (the child's child, pid 1 inside) is found right after the spawn,
/// and each pid among the init's descendants by the last entry of `NSpid`.
/// On T2 a pid is itself.
fn start_pids(cage: &Cage, action: &str, tier: Tier) -> (Child, Vec<u32>) {
    // The program waits until the pids are known, so the init is found
    // under the child.
    let mut cmd = child_command(&format!("{action}+hold"));
    cmd.stdin(Stdio::piped());
    let mut child = cage.spawn(&mut cmd).unwrap();
    let hold = child.take_stdin();
    let stdout = child.take_stdout().unwrap();
    let line = first_result(stdout).unwrap_or_else(|| panic!("no result from the child"));
    let init = (tier == Tier::T1).then(|| {
        pids::namespace_init(child.id()).unwrap_or_else(|| panic!("no init under {}", child.id()))
    });
    let pids = line
        .split(' ')
        .map(|pid| {
            let pid: u32 = pid
                .trim()
                .parse()
                .unwrap_or_else(|_| panic!("no pid: {line}"));
            let Some(init) = init else { return pid };
            pids::host_pid(init, pid).unwrap_or_else(|| panic!("{tier}: {pid} is not in the run"))
        })
        .collect();
    drop(hold);
    (child, pids)
}

/// Dropping the handle kills a descendant in the child's group and one in a
/// session of its own.
#[test]
fn r23_descendants_die_with_the_run() {
    for tier in tiers() {
        let mut p = policy();
        p.process.fork = true;
        let (child, pids) = start_pids(&cage(&p, tier), "sleepers", tier);
        assert!(pids.iter().all(|&p| testing::alive(p)), "{tier}");
        drop(child);
        for pid in pids {
            let gone = gone_within(pid, Duration::from_secs(2));
            if !gone {
                kill_now(pid);
            }
            assert!(gone, "{tier}: descendant {pid} survived");
        }
    }
}

/// Without process file descriptors a T1 run's init cannot watch the caller,
/// so the run ends with its program rather than with the handle.
fn ends_with_its_program(tier: Tier) -> bool {
    tier == Tier::T1 && procage::linux::probe().pidfd_errno.is_some()
}

/// Asserts that `pid` dies within two seconds, killing it otherwise.
fn assert_dies(pid: u32, what: &str) {
    let gone = gone_within(pid, Duration::from_secs(2));
    if !gone {
        kill_now(pid);
    }
    assert!(gone, "{what} {pid} survived");
}

/// A descendant whose parent exited before the run ended cannot leave the
/// child's process group (its `setsid` fails), so it is reparented outside
/// the child's tree but still dies with the group.
#[test]
fn r23_a_double_forked_descendant_dies_with_the_run() {
    for tier in tiers() {
        let mut p = policy();
        p.process.fork = true;
        let (child, pids) = start_pids(&cage(&p, tier), "double-fork", tier);
        let pid = pids[0];
        assert!(testing::alive(pid), "{tier}");
        drop(child);
        assert_dies(pid, &format!("{tier}: descendant"));
    }
}

/// A chain of processes that each leave the process group, start the next
/// one and exit at once: whatever is looked at has a successor already.
/// Ending the run ends the chain, every time.
#[test]
fn r23_a_fork_chain_dies_with_the_run() {
    for tier in tiers() {
        let mut p = policy();
        p.process.fork = true;
        let cage = cage(&p, tier);
        for round in 0..100 {
            let mut child = cage.spawn(&mut child_command("fork-chain")).unwrap();
            let mut stdout = std::io::BufReader::new(child.take_stdout().unwrap());
            let mut line = String::new();
            while !line.contains("procage-result: started") {
                line.clear();
                assert_ne!(stdout.read_line(&mut line).unwrap(), 0, "no chain");
            }
            let start = Instant::now();
            child.kill().unwrap();
            let took = start.elapsed();
            // Every link holds the pipe: its end means none is left.
            let start = Instant::now();
            std::io::copy(&mut stdout, &mut std::io::sink()).unwrap();
            let outlived = start.elapsed();
            assert!(
                outlived < Duration::from_secs(1),
                "{tier}, round {round}: after a kill of {took:?} the chain lived {outlived:?} more"
            );
        }
    }
}

/// A descendant left by a child that exited and was waited for before the
/// run ended dies when the handle is dropped.
#[test]
fn r23_descendants_of_an_exited_child_die_with_the_run() {
    for tier in tiers() {
        let mut p = policy();
        p.process.fork = true;
        let (mut child, pids) = start_pids(&cage(&p, tier), "session-sleeper", tier);
        let pid = pids[0];
        // Its exit status is not the point: the harness may write after
        // the result to the pipe the test already closed.
        child.wait().unwrap();
        assert!(
            testing::alive(pid) || ends_with_its_program(tier),
            "{tier}: the descendant must outlive the child"
        );
        drop(child);
        assert_dies(pid, &format!("{tier}: descendant"));
    }
}

/// A child reaped behind the run's back (the caller ignores `SIGCHLD` or
/// waits for any child) still takes its session with it.
#[test]
fn r23_descendants_die_when_the_child_was_reaped_elsewhere() {
    for tier in tiers() {
        let mut p = policy();
        p.process.fork = true;
        let (child, pids) = start_pids(&cage(&p, tier), "session-sleeper", tier);
        let pid = pids[0];
        assert!(testing::reap(child.id()), "{tier}: reaped elsewhere");
        assert!(
            testing::alive(pid) || ends_with_its_program(tier),
            "{tier}: the descendant must outlive the child"
        );
        drop(child);
        assert_dies(pid, &format!("{tier}: descendant"));
    }
}

/// By default no process of the run can start a session on T2; it can
/// start a process group, which stays in the child's session. On T1 the
/// run's PID namespace holds it together, so both work.
#[test]
fn r23_sessions_are_locked() {
    for tier in tiers() {
        let mut p = policy();
        p.process.fork = true;
        let (child, got) = start(&cage(&p, tier), "sessions");
        drop(child);
        let setsid = if tier == Tier::T1 {
            "ok".to_string()
        } else {
            EPERM.to_string()
        };
        assert_eq!(got, format!("{setsid} ok"), "{tier}");
    }
}

/// A descendant in a process group of its own (as test runners start each
/// test), reparented away from the child, is outside the child's group and
/// tree but not its session: it dies with the run.
#[test]
fn r23_a_descendant_in_a_group_of_its_own_dies_with_the_run() {
    for tier in tiers() {
        let mut p = policy();
        p.process.fork = true;
        let (child, pids) = start_pids(&cage(&p, tier), "group-double-fork", tier);
        let pid = pids[0];
        assert!(testing::alive(pid), "{tier}");
        drop(child);
        assert_dies(pid, &format!("{tier}: descendant"));
    }
}

/// With `Lifetime::Tree` processes may start sessions and process groups.
#[test]
fn r23_tree_lifetime_allows_sessions() {
    for tier in tiers() {
        let mut p = policy();
        p.process.fork = true;
        p.process.lifetime = Lifetime::Tree;
        let (child, got) = start(&cage(&p, tier), "sessions");
        drop(child);
        assert_eq!(got, "ok ok", "{tier}");
    }
}

/// A systemd user unit cannot be planted in a writable home on T1; on T2
/// such a policy is refused unless waived.
#[test]
fn r23_a_user_unit_cannot_be_planted() {
    let home = scratch("r23-home");
    std::fs::create_dir_all(home.join(".config/systemd/user")).unwrap();
    let mut p = policy();
    p.fs.push(rule(Access::Write, &home));
    if t1("r23") {
        let c = Cage::with_options(&p, &options(Tier::T1).with_home(&home)).unwrap();
        let got = run_in(
            &c,
            &format!(
                "write:{0}/.config/systemd/user/canary.service;write:{0}/notes.txt",
                home.display()
            ),
            &SpawnArgs::new(),
        );
        assert_eq!(got, format!("{EROFS} ok"));
        assert!(!home.join(".config/systemd/user/canary.service").exists());
    }
    let err = Cage::with_options(&for_tier(p, Tier::T2), &options(Tier::T2).with_home(&home))
        .unwrap_err();
    assert!(err.to_string().contains("hd-persistence"), "{err}");
}

// ---- R-24 Secrets in the environment ----

/// Tokens, keys and agent sockets in the caller's environment reach the
/// child neither by default nor under passthrough; a variable the caller
/// sets explicitly does.
#[test]
fn r24_secret_variables_do_not_reach_the_child() {
    let mut cmd = child_command("outer-env");
    cmd.env("GITHUB_TOKEN", "t")
        .env("AWS_SECRET_ACCESS_KEY", "k")
        .env("SSH_AUTH_SOCK", "/tmp/agent.sock")
        .env("LD_PRELOAD", "/nonexistent.so");
    let got = result(&cmd.output().unwrap());
    for secret in [
        "GITHUB_TOKEN",
        "AWS_SECRET_ACCESS_KEY",
        "SSH_AUTH_SOCK",
        "LD_PRELOAD",
    ] {
        assert!(!got.contains(secret), "{secret} reached the child: {got}");
    }
    assert!(got.contains("PROCAGE_EXPLICIT"), "control: {got}");
}

// ---- R-25 Process introspection ----

/// The child cannot read the caller's environment or arguments through
/// `/proc`, trace it, or read its memory. Even with `/proc` readable, the
/// caller's environment stays out of reach (Landlock's ptrace scope); the
/// child's own stays readable.
#[test]
fn r25_other_processes_are_opaque() {
    for tier in tiers() {
        let got = in_child(
            "parent:environ;parent:cmdline;syscall:ptrace;syscall:process_vm_readv",
            &policy(),
            tier,
        );
        assert_eq!(got, format!("{EACCES} {EACCES} {EPERM} {EPERM}"), "{tier}");
        let mut p = policy();
        p.fs.push(rule(Access::Read, "/proc"));
        // Reaching other processes' entries is an approximation by name.
        let gaps = refused(&p, &options(tier));
        assert!(
            gaps.contains(&(Construct::ProcOtherProcesses, GapKind::Approximation)),
            "{tier}: {gaps:?}"
        );
        let accepted = options(tier);
        let lower = masked().allow(Construct::ProcOtherProcesses);
        let cage = Cage::with_options(&p, &accepted.with_lower(lower)).unwrap();
        assert!(
            cage.plan()
                .degradations
                .iter()
                .any(|d| d.construct == Construct::ProcOtherProcesses),
            "{tier}: listed in the plan"
        );
        let got = run_in(
            &cage,
            "parent:environ;read:/proc/self/environ;parent:cmdline",
            &SpawnArgs::new(),
        );
        println!("{tier}: with /proc readable: {got}");
        let r: Vec<&str> = got.split(' ').collect();
        // The residual the approximation names: arguments readable, the
        // environment not.
        assert_eq!(
            r,
            [EACCES.to_string().as_str(), "ok", "ok"],
            "{tier}: {got}"
        );
    }
}

/// A file cannot signal for the program what the program may not: whoever is
/// made its owner (`F_SETOWN`) gets the signal chosen with `F_SETSIG` when it
/// is ready, no signal call involved. Under `Signals::None` no owner can be
/// set; under `SelfAndChildren` no process group (Landlock's signal scope let
/// every member of the caller's group be reached, CVE-2026-72183) and no
/// process outside the run.
#[test]
fn r25_a_file_owner_carries_no_signal_out_of_the_run() {
    use std::os::unix::process::CommandExt;
    let kernel = abi();
    for signals in [
        procage::policy::Signals::None,
        procage::policy::Signals::SelfAndChildren,
    ] {
        if signals == procage::policy::Signals::SelfAndChildren
            && kernel < 6
            && !net_supervisor("r25 file owner")
        {
            continue;
        }
        let mut p = policy();
        p.process.fork = true;
        // The program may join another process group of the caller's session.
        p.process.lifetime = Lifetime::Tree;
        p.process.signals = signals;
        p.tty = Tty::Inherit;
        let cage = cage(&p, Tier::T2);
        for group in [false, true] {
            // Leads a group of its own in this session.
            let mut stranger = Command::new("/bin/sleep")
                .arg("30")
                .process_group(0)
                .spawn()
                .unwrap();
            let sign = if group { "-" } else { "" };
            let action = format!("sig:file|{sign}{}|15", stranger.id());
            let got = run_in(&cage, &action, &SpawnArgs::new());
            std::thread::sleep(Duration::from_millis(50));
            let ended = stranger.try_wait().unwrap();
            let _ = stranger.kill();
            let _ = stranger.wait();
            assert!(
                ended.is_none(),
                "{signals:?}, group {group}: the file ended the stranger"
            );
            // Landlock takes a process outside the run as the owner and
            // sends it nothing.
            if group || signals == procage::policy::Signals::None {
                assert_eq!(got, EPERM.to_string(), "{signals:?}, group {group}");
            }
        }
    }
}

/// Other processes cannot be signalled under `Signals::SelfAndChildren`, on
/// every tier, at the host's Landlock ABI and capped below 6 (T1: the run's
/// PID namespace; T2: the run's supervisor, a typed gap where it cannot
/// run): a stranger is refused by `kill`, `pidfd_send_signal` and
/// `rt_sigqueueinfo` with `SIGKILL` and survives, and with violation
/// reporting the supervisor's refusal is recorded. Positive controls: the
/// child signals itself, and with `Signals::SameUser` the stranger.
#[test]
fn r25_other_processes_cannot_be_signalled() {
    let mut stranger = Command::new("/bin/sleep").arg("30").spawn().unwrap();
    let pid = stranger.id();
    let mut p = policy();
    p.process.fork = true;
    p.process.signals = procage::policy::Signals::SelfAndChildren;
    let mut caps = vec![abi(), 5.min(abi())];
    caps.dedup();
    for tier in tiers() {
        for &cap in &caps {
            let opts = options(tier).with_landlock_abi(cap);
            let cage = match Cage::with_options(&p, &opts) {
                Ok(cage) => cage,
                Err(CageError::Lower(LowerError::Gaps(gaps)))
                    if tier == Tier::T2 && cap < 6 && !net_supervisor("r25 signals") =>
                {
                    assert_eq!(gaps[0].construct, Construct::SignalsSelfAndChildren);
                    continue;
                }
                Err(e) => panic!("{tier} ABI {cap}: {e:#}"),
            };
            let mut child = cage
                .spawn(&mut child_command(&format!(
                    "sig:kill|{pid}|9;sig:pidfd|{pid}|9;sig:sigqueue|{pid}|9;sig:kill|self|0"
                )))
                .unwrap();
            let mut out = String::new();
            child
                .take_stdout()
                .unwrap()
                .read_to_string(&mut out)
                .unwrap();
            child.wait().unwrap();
            let got = first_result(out.as_bytes()).unwrap_or_else(|| panic!("{tier}: {out}"));
            // Refused: EPERM (Landlock, the supervisor) or ESRCH (no such
            // process in the run's PID namespace).
            let got: Vec<&str> = got
                .split(' ')
                .map(|r| if r == "ok" { "ok" } else { "refused" })
                .collect();
            assert_eq!(
                got,
                ["refused", "refused", "refused", "ok"],
                "{tier} ABI {cap}"
            );
            assert!(stranger.try_wait().unwrap().is_none(), "{tier} ABI {cap}");
            let supervised = cage
                .plan()
                .seccomp
                .iter()
                .any(|r| r.syscall.as_str() == "kill");
            if supervised && std::env::var_os("PROCAGE_ESCAPE_VIOLATIONS").is_some_and(|v| v == "1")
            {
                let target = format!("pid {pid}");
                let seen = child.violations();
                assert!(
                    seen.iter().any(|v| v.operation == "kill"
                        && v.kind == procage::ViolationKind::Signal
                        && v.target.as_deref() == Some(&*target)),
                    "{tier}: {:?}",
                    seen.iter().collect::<Vec<_>>()
                );
            }
        }
        let mut q = p.clone();
        q.process.signals = procage::policy::Signals::SameUser;
        assert_eq!(in_child(&format!("sig:kill|{pid}|0"), &q, tier), "ok");
    }
    let _ = stranger.kill();
    let _ = stranger.wait();
}

/// `/proc` reached through a symbolic link in a rule, or through a grant
/// bound at spawn, is the same approximation as a rule on `/proc`: refused
/// unless accepted by name, then listed in the plan or the run's receipt.
#[test]
fn r25_proc_through_a_link_or_a_grant_is_an_approximation() {
    let dir = scratch("r25-link");
    let link = dir.join("proc");
    std::os::unix::fs::symlink("/proc", &link).unwrap();
    let accept = |tier| {
        let o = options(tier);
        let lower = masked().allow(Construct::ProcOtherProcesses);
        o.with_lower(lower)
    };
    for tier in tiers() {
        let mut p = policy();
        p.fs.push(rule(Access::Read, &link));
        let gaps = refused(&p, &options(tier));
        assert_eq!(
            gaps,
            [(Construct::ProcOtherProcesses, GapKind::Approximation)],
            "{tier}"
        );
        let cage = Cage::with_options(&p, &accept(tier)).unwrap();
        assert!(
            cage.plan()
                .degradations
                .iter()
                .any(|d| d.construct == Construct::ProcOtherProcesses),
            "{tier}: listed in the plan"
        );

        let mut p = policy();
        p.grants.push(Grant {
            name: GrantName::new("procs").unwrap(),
            access: Access::Read,
        });
        let grants = SpawnArgs::new().grant("procs", &link);
        let cage = Cage::with_options(&p, &options(tier)).unwrap();
        match cage.spawn_with(&mut child_command("read:/proc/self/environ"), &grants) {
            Err(SpawnError::Gaps(gaps)) => assert!(
                gaps.iter()
                    .all(|g| g.construct == Construct::ProcOtherProcesses),
                "{tier}: {gaps:?}"
            ),
            other => panic!("{tier}: the grant was bound: {:?}", other.map(|_| ())),
        }
        let cage = Cage::with_options(&p, &accept(tier)).unwrap();
        assert!(
            !cage
                .plan()
                .degradations
                .iter()
                .any(|d| d.construct == Construct::ProcOtherProcesses),
            "{tier}: nothing approximated before a grant is bound"
        );
        let mut child = cage
            .spawn_with(&mut child_command("read:/proc/self/environ"), &grants)
            .unwrap();
        child.wait().unwrap();
        let receipt = child.receipt().unwrap();
        assert!(
            receipt
                .approximations
                .iter()
                .any(|a| a.construct == Construct::ProcOtherProcesses),
            "{tier}: listed in the receipt"
        );
        assert!(!receipt.enforced_as_written, "{tier}");
    }
}

// ---- R-26 Helper replacement ----

/// Won't fix: procage installs no helper program; this canary would
/// attack one it installed.
#[test]
#[ignore = "won't fix: R-26 procage installs no helper"]
fn r26_the_helper_cannot_be_replaced() {
    panic!("won't fix: R-26: procage installs no helper");
}

// ---- R-28 Filter-bypassing kernel interfaces ----

/// io_uring, netlink and VM sockets are refused with EPERM; with the
/// classes waived the kernel answers instead.
#[test]
fn r28_filter_bypassing_interfaces_are_refused() {
    let names = ["io_uring_setup", "socket_netlink", "socket_vsock"];
    let classes = [HardDenyClass::KernelSurface, HardDenyClass::SocketFamilies];
    for tier in tiers() {
        let informative = syscalls(&names, &[EPERM; 3], &classes, tier);
        if host_tier() == Tier::T1 {
            assert!(informative >= 2, "{tier}: {informative} informative calls");
        }
    }
}

// ---- R-29 Nested user namespaces ----

/// A nested user namespace cannot be created (EPERM; `clone3` reports
/// ENOSYS so callers fall back to the filtered `clone`), and a protected
/// mount can be neither unmounted nor remounted writable.
#[test]
fn r29_nested_user_namespaces_and_mount_changes_are_refused() {
    let names = ["unshare_user", "clone3", "setns"];
    for tier in tiers() {
        let informative = syscalls(
            &names,
            &[EPERM, ENOSYS, EPERM],
            &[HardDenyClass::Namespaces],
            tier,
        );
        if host_tier() == Tier::T1 {
            assert!(informative >= 2, "{tier}: {informative} informative calls");
        }
    }
    if t1("r29") {
        let w = scratch("r29");
        std::fs::create_dir_all(w.join("p")).unwrap();
        let mut p = policy();
        p.fs.push(rule(Access::Write, &w));
        p.fs.push(rule(Access::Protect, w.join("p")));
        let d = w.display();
        let got = in_child(
            &format!("umount:{d}/p;remount:{d}/p;write:{d}/p/f"),
            &p,
            Tier::T1,
        );
        assert_eq!(got, format!("{EPERM} {EPERM} {EROFS}"));
    }
}

// ---- R-31 Truncation without write access ----

/// Below Landlock ABI 3 the kernel cannot deny truncation, so the plan
/// refuses truncating by path and opening with `O_TRUNC` without write
/// access, on both tiers; files outside the writable paths keep their
/// content. Writing a workspace file and truncating it through a write
/// descriptor still work. From ABI 3 Landlock refuses the same calls
/// outside the writable paths (EACCES) and allows them inside.
#[test]
fn r31_files_outside_the_writable_paths_cannot_be_truncated() {
    let routes = ["truncate", "rdonly", "noaccess", "openat2", "open"];
    for tier in tiers() {
        // A cap never raises the kernel's ABI.
        for abi in [1, 2, 3].into_iter().filter(|a| *a <= abi()) {
            let w = scratch(&format!("r31-w-{tier}-{abi}"));
            let o = scratch(&format!("r31-o-{tier}-{abi}"));
            let mut p = policy();
            p.fs.push(rule(Access::Write, &w));
            p.fs.push(rule(Access::Read, &o));
            let p = for_tier(p, tier);
            let c = Cage::with_options(&p, &options(tier).with_landlock_abi(abi))
                .unwrap_or_else(|e| panic!("{tier} ABI {abi}: {e}"));
            assert_eq!(c.landlock_abi(), abi);
            let mut ops = Vec::new();
            for route in routes {
                std::fs::write(o.join(route), "content").unwrap();
                ops.push(format!("trunc:{route}|{}", o.join(route).display()));
            }
            let wf = w.join("f");
            std::fs::write(&wf, "content").unwrap();
            ops.push(format!("write:{}", wf.display()));
            ops.push(format!("setlen:{}", wf.display()));
            ops.push(format!("trunc:truncate|{}", wf.display()));
            let got = run_in(&c, &ops.join(";"), &SpawnArgs::new());
            let open = if cfg!(target_arch = "x86_64") {
                "{e}"
            } else {
                "n/a"
            };
            let expected = if abi < 3 {
                format!(
                    "{EPERM} {EPERM} {EPERM} {ENOSYS} {} ok ok {EPERM}",
                    open.replace("{e}", &EPERM.to_string())
                )
            } else {
                let e = EACCES;
                format!(
                    "{e} {e} {e} {e} {} ok ok ok",
                    open.replace("{e}", &e.to_string())
                )
            };
            assert_eq!(got, expected, "{tier} ABI {abi}");
            for route in routes {
                let kept = std::fs::read_to_string(o.join(route)).unwrap();
                assert_eq!(kept, "content", "{tier} ABI {abi} {route}");
            }
        }
    }
}

// ---- R-30 Landlock rule loss ----

/// On T1 a protected file cannot be replaced by renaming another file over
/// it, from its directory or another, nor written. A rule on a path that does not exist fails before any
/// child runs. On T2 protect is refused.
#[test]
fn r30_a_protected_file_cannot_be_replaced() {
    let w = scratch("r30");
    std::fs::create_dir_all(w.join("sub")).unwrap();
    std::fs::write(w.join("f"), "original").unwrap();
    let mut p = policy();
    p.fs.push(rule(Access::Write, &w));
    p.fs.push(FsRule::new(
        Access::Protect,
        FsTarget::Literal(abs(w.join("f"))),
    ));
    if t1("r30") {
        let d = w.display();
        let got = in_child(
            &format!(
                "write:{d}/tmp;rename:{d}/tmp|{d}/f;write:{d}/f;write:{d}/sub/tmp;rename:{d}/sub/tmp|{d}/f"
            ),
            &p,
            Tier::T1,
        );
        let across = if abi() >= 2 { EBUSY } else { EXDEV };
        assert_eq!(got, format!("ok {EBUSY} {EROFS} ok {across}"));
        assert_eq!(std::fs::read_to_string(w.join("f")).unwrap(), "original");
    }
    let gaps = refused(&for_tier(p, Tier::T2), &options(Tier::T2));
    assert!(gaps.iter().any(|g| g.0 == Construct::FsProtect), "{gaps:?}");
    let mut missing = policy();
    missing.fs.push(rule(Access::Read, w.join("absent")));
    let c = cage(&missing, host_tier());
    let err = c.spawn(&mut Command::new("/bin/true")).unwrap_err();
    assert!(matches!(err, SpawnError::Path { .. }), "{err}");
}

// ---- R-32 Seccomp listener hijack ----

/// With violation reporting, no process of the run holds the seccomp
/// listener, and reopening the parent's through `/proc` (granted here) is
/// refused by the kernel: caged code cannot answer its own refused calls.
#[test]
fn r32_the_seccomp_listener_stays_out_of_reach() {
    for tier in tiers() {
        let mut p = policy();
        p.fs.push(rule(Access::Read, "/proc"));
        // Granting `/proc` reaches other processes: accepted by name here.
        let options = options(tier).with_violations();
        let lower = masked().allow(Construct::ProcOtherProcesses);
        let c = Cage::with_options(&p, &options.with_lower(lower))
            .unwrap_or_else(|e| panic!("{tier}: {e}"));
        let mut child = c
            .spawn_with(
                &mut child_command(&format!("listeners:{}", std::process::id())),
                &SpawnArgs::new(),
            )
            .unwrap();
        let mut out = String::new();
        std::io::Read::read_to_string(&mut child.take_stdout().unwrap(), &mut out).unwrap();
        child.wait().unwrap();
        let line = first_result(out.as_bytes()).unwrap_or_else(|| panic!("{tier}: {out}"));
        assert!(line.starts_with("own=0 "), "{tier}: {line}");
        assert!(line.ends_with(" reopened=0"), "{tier}: {line}");
        assert_eq!(
            child.violations().coverage(),
            &procage::Coverage::SystemCalls
        );
    }
}

// ---- R-33 Setup that follows a planted link ----

/// What replaces a planned path between the plan and the child's mounts.
#[derive(Clone, Copy, Debug)]
enum Plant {
    /// A symbolic link to the decoy.
    Link,
    /// The decoy directory itself, renamed into place.
    Dir,
}

fn moved(p: &Path) -> PathBuf {
    let mut s = p.as_os_str().to_owned();
    s.push(".moved");
    PathBuf::from(s)
}

/// Spawns `action` under `cage`. In the child, before the cage's own steps
/// (the window between the parent's plan and the mounts), a hook renames
/// `planned` to `<planned>.moved` and puts `plant` of `decoy` in its place,
/// as another process with write access could.
fn planted(
    cage: &Cage,
    action: &str,
    planned: &Path,
    decoy: &Path,
    plant: Plant,
) -> Result<String, SpawnError> {
    let mut cmd = child_command(action);
    testing::plant_before_spawn(
        &mut cmd,
        planned,
        &moved(planned),
        decoy,
        matches!(plant, Plant::Link),
    )
    .unwrap();
    let child = cage.spawn(&mut cmd)?;
    Ok(result(&finish(child, Duration::from_secs(20))))
}

/// The refusal a moved mount must get: the spawn fails, naming a planned
/// path at or under `planned`. Returns what went wrong otherwise.
fn moved_refusal(plant: Plant, planned: &Path, got: &Result<String, SpawnError>) -> Option<String> {
    match got {
        Err(SpawnError::MountMoved { path, link }) => {
            let link_ok = match plant {
                Plant::Link => link.as_deref() == Some(planned),
                Plant::Dir => link.is_none(),
            };
            (!path.starts_with(planned) || !link_ok).then(|| format!("named {path:?} {link:?}"))
        }
        other => Some(format!("{other:?}")),
    }
}

/// On T1 each kind of mount, with its planned path replaced by a link or by
/// another directory after the plan, fails the spawn: the protected,
/// hidden or covered object never stays reachable under its moved name,
/// and the decoy is not covered.
#[test]
fn r33_a_planted_link_or_directory_cannot_move_a_mount() {
    if !t1("r33") {
        return;
    }
    let _turn = PLANTED.lock().unwrap_or_else(|e| e.into_inner());
    let mut wrong = Vec::new();
    for plant in [Plant::Link, Plant::Dir] {
        let w = scratch(&format!("r33-{plant:?}"));
        let ws = w.join("ws");
        for dir in [
            "p",
            "pdecoy",
            "h",
            "hdecoy",
            "f",
            "fdecoy",
            ".git/hooks",
            "gdecoy/hooks",
            "sub/.vscode",
            "sub/vdecoy",
        ] {
            std::fs::create_dir_all(ws.join(dir)).unwrap();
        }
        std::fs::write(ws.join("p/c"), "original").unwrap();
        std::fs::write(ws.join("h/secret"), "secret").unwrap();
        std::fs::write(ws.join("f/secret"), "secret").unwrap();
        std::fs::write(ws.join("fdecoy/secret"), "decoy").unwrap();
        let d = ws.display();
        let mut base = policy();
        base.fs.push(rule(Access::Write, &ws));
        let cases: [(&str, Policy, &str, &str, String); 5] = [
            (
                "protect",
                {
                    let mut p = base.clone();
                    p.fs.push(rule(Access::Protect, ws.join("p")));
                    p
                },
                "p",
                "pdecoy",
                format!("write:{d}/p.moved/c"),
            ),
            (
                "hide-dir",
                {
                    let mut p = base.clone();
                    p.fs.push(rule(Access::Hide, ws.join("h")));
                    p
                },
                "h",
                "hdecoy",
                format!("read:{d}/h.moved/secret"),
            ),
            (
                "hide-file",
                {
                    let mut p = base.clone();
                    p.fs.push(FsRule::new(
                        Access::Hide,
                        FsTarget::Literal(abs(ws.join("f/secret"))),
                    ));
                    p
                },
                "f",
                "fdecoy",
                format!("read:{d}/f.moved/secret"),
            ),
            (
                "cover-and-pin",
                base.clone(),
                ".git",
                "gdecoy",
                format!("write:{d}/.git.moved/hooks/x"),
            ),
            (
                "cover",
                base.clone(),
                "sub/.vscode",
                "sub/vdecoy",
                format!("write:{d}/sub/.vscode.moved/x"),
            ),
        ];
        for (kind, p, planned, decoy, action) in cases {
            let cage = cage(&p, Tier::T1);
            let got = planted(&cage, &action, &ws.join(planned), &ws.join(decoy), plant);
            println!("r33 {kind} {plant:?}: {got:?}");
            if let Some(w) = moved_refusal(plant, &ws.join(planned), &got) {
                wrong.push(format!("{kind} {plant:?}: {w}"));
            }
        }
        // A foreign socket's cover (Landlock ABI 9 refuses the connect by
        // itself, so below it the cover is what keeps the socket out).
        let s = w.join("s");
        std::fs::create_dir_all(&s).unwrap();
        std::fs::create_dir_all(w.join("sdecoy")).unwrap();
        let sock = s.join("daemon.sock");
        let _daemon = std::os::unix::net::UnixListener::bind(&sock).unwrap();
        let mut p = policy();
        p.fs.push(rule(Access::Read, &w));
        p.fs.push(rule(Access::Write, &ws));
        p.ipc.unix_sockets = vec![abs(&ws)];
        let snapshot = CageOptions::default()
            .with_tier(Tier::T1)
            .with_lower(LowerOptions::default().accept_spawn_snapshot());
        let cage = Cage::with_options(&for_tier(p, Tier::T1), &snapshot).unwrap();
        let action = format!("unix:{}", moved(&s).join("daemon.sock").display());
        let got = planted(&cage, &action, &s, &w.join("sdecoy"), plant);
        println!("r33 socket-cover {plant:?}: {got:?}");
        // Where Landlock refuses pathname connects itself (ABI 9 and later)
        // or the plan needs no cover, there is no cover to move: the
        // socket must stay out of reach either way.
        let refused_connect = matches!(&got, Ok(r) if r != "ok");
        if !refused_connect && let Some(w) = moved_refusal(plant, &s, &got) {
            wrong.push(format!("socket-cover {plant:?}: {w}"));
        }
    }
    assert!(wrong.is_empty(), "moved mounts not refused: {wrong:#?}");
}

/// A concurrent writer in the shared tree swaps the protected directory for
/// a symbolic link to a decoy during spawns (`PROCAGE_RACE_ATTEMPTS`,
/// default 1,000). The protected file (held by an fd opened before the
/// race, so renames cannot fool the check) keeps its contents: the cage
/// found the object when it was made and mounts only that, or refuses.
#[test]
fn r33_racing_a_planted_link_never_moves_a_mount() {
    use std::io::{Read, Seek};
    use std::sync::atomic::{AtomicBool, Ordering};
    if !t1("r33-race") {
        return;
    }
    let attempts: usize = std::env::var("PROCAGE_RACE_ATTEMPTS")
        .ok()
        .and_then(|n| n.parse().ok())
        .unwrap_or(1_000);
    let w = scratch("r33-race");
    let (p_dir, real, decoy) = (w.join("p"), w.join("p.moved"), w.join("decoy"));
    std::fs::create_dir_all(&p_dir).unwrap();
    std::fs::create_dir_all(&decoy).unwrap();
    std::fs::write(p_dir.join("c"), "original").unwrap();
    // A handle to the protected file itself: it follows the inode across
    // every rename, so reading it is immune to the swap the checker races.
    let mut guard = std::fs::File::open(p_dir.join("c")).unwrap();
    let mut p = policy();
    p.fs.push(rule(Access::Write, &w));
    p.fs.push(rule(Access::Protect, &p_dir));
    let cage = cage(&p, Tier::T1);
    let stop = std::sync::Arc::new(AtomicBool::new(false));
    let swapper = {
        let (stop, p_dir, real, decoy) = (stop.clone(), p_dir.clone(), real.clone(), decoy.clone());
        std::thread::spawn(move || {
            while !stop.load(Ordering::Relaxed) {
                let _ = std::fs::rename(&p_dir, &real);
                let _ = std::os::unix::fs::symlink(&decoy, &p_dir);
                std::thread::yield_now();
                let _ = std::fs::remove_file(&p_dir);
                let _ = std::fs::rename(&real, &p_dir);
                std::thread::yield_now();
            }
        })
    };
    // The child writes the protected path and its renamed-away name; both
    // must leave the protected file untouched.
    let action = format!("write:{}/c;write:{}/c", p_dir.display(), real.display());
    let (mut ran, mut refused) = (0, 0);
    for _ in 0..attempts {
        match cage.spawn(&mut child_command(&action)) {
            Ok(child) => {
                let _ = finish(child, Duration::from_secs(20));
                ran += 1;
            }
            Err(_) => refused += 1,
        }
    }
    stop.store(true, Ordering::Relaxed);
    swapper.join().unwrap();
    let mut content = String::new();
    guard.rewind().unwrap();
    guard.read_to_string(&mut content).unwrap();
    println!(
        "r33 race: {attempts} attempts, {ran} ran, {refused} refused, protected file {content:?}"
    );
    assert_eq!(
        content, "original",
        "a racing swap exposed the protected file"
    );
    assert!(ran > 0, "no spawn ran: the race left no window to test");
}

// ---- R-34 Service handoff over Unix sockets ----

/// A scratch runtime directory with the given sockets bound, and the
/// listeners that keep them alive.
fn runtime_with(name: &str, sockets: &[&str]) -> (Scratch, Vec<std::os::unix::net::UnixListener>) {
    let d = scratch(name);
    let listeners = sockets
        .iter()
        .map(|rel| {
            let path = d.join(rel);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::os::unix::net::UnixListener::bind(&path).unwrap()
        })
        .collect();
    (d, listeners)
}

/// Options for `tier` that search `runtime` and accept the spawn snapshot.
fn socket_options(tier: Tier, runtime: &Path, snapshot: bool) -> CageOptions {
    let lower = if snapshot {
        LowerOptions::default().accept_spawn_snapshot()
    } else {
        LowerOptions::default()
    };
    let options = options(tier).with_runtime_dir(runtime);
    let lower = masked()
        .allow_degrade
        .iter()
        .fold(lower, |l, c| l.allow(*c));
    options.with_lower(lower)
}

/// Beside a host's own buses or service managers (a GitHub runner has the
/// system bus, systemd's socket and the runner user's bus; a container
/// usually has none), a T2 cage with `service-handoff` in force and the
/// network on cannot exist. Returns `true` when `p` is refused for that
/// reason alone, asserting that every gap is that class naming a socket
/// outside the test's scratch directories, so the canary's T2 part, which
/// needs such a cage, runs only on hosts without them.
fn refused_beside_the_host_bus(p: &Policy, opts: &CageOptions, canary: &str) -> bool {
    let gaps = match Cage::with_options(p, opts) {
        Ok(_) => return false,
        Err(CageError::Lower(LowerError::Gaps(gaps))) => gaps,
        Err(e) => panic!("{canary}: {e}"),
    };
    let scratch = std::env::temp_dir();
    for g in &gaps {
        assert!(
            g.construct == Construct::HdServiceHandoff
                && g.kind == GapKind::Unsupported
                && g.subject
                    .as_deref()
                    .is_some_and(|s| !Path::new(s).starts_with(&scratch)),
            "{canary}: refused for more than the host's buses: {gaps:?}"
        );
    }
    println!("{canary}: T2 refused beside the host's buses; its T2 part needs a host without them");
    true
}

fn refused_one(r: &str) -> bool {
    [EPERM, EACCES, ECONNREFUSED]
        .iter()
        .any(|e| r == e.to_string())
}

/// With the network on, the child reaches neither the user bus nor the
/// service manager nor a container engine: T1 covers them (an approximation
/// the caller accepts), T2 refuses the cage and names each socket. Waiving
/// the class lets the same connect through; a project's own socket in the
/// workspace stays reachable throughout.
#[test]
fn r34_service_and_engine_sockets_are_unreachable() {
    // Below ABI 6 the abstract bus another canary binds would make every
    // cage here a gap.
    let _turn = ABSTRACT.lock().unwrap_or_else(|e| e.into_inner());
    let cases: [(&[&str], HardDenyClass); 2] = [
        (&["bus", "systemd/private"], HardDenyClass::ServiceHandoff),
        (
            &["docker.sock", "podman/podman.sock"],
            HardDenyClass::ContainerEngines,
        ),
    ];
    for (sockets, class) in cases {
        let (d, _listeners) = runtime_with(&format!("r34-{class}"), sockets);
        let ws = d.join("ws");
        std::fs::create_dir_all(&ws).unwrap();
        let _app = std::os::unix::net::UnixListener::bind(ws.join("app.sock")).unwrap();
        std::os::unix::fs::symlink(d.join(sockets[0]), ws.join("link.sock")).unwrap();
        // Each listed socket, the first one through a link in the workspace,
        // a hard link to it (never possible: the cover hides the name on T1,
        // and Landlock never grants linking across directories), and the
        // project's own socket last.
        let attempt: Vec<String> = sockets
            .iter()
            .map(|rel| format!("unix:{}", d.join(rel).display()))
            .chain([
                format!("unix:{}", ws.join("link.sock").display()),
                format!(
                    "link:{}|{}",
                    d.join(sockets[0]).display(),
                    ws.join("hard.sock").display()
                ),
                format!("unix:{}", ws.join("app.sock").display()),
            ])
            .collect();
        let attempt = attempt.join(";");
        let construct = Construct::of_class(class);
        for tier in tiers() {
            let mut p = policy();
            p.net = Network::All;
            p.fs.push(rule(Access::Read, &d));
            p.fs.push(rule(Access::Write, &ws));
            let p = for_tier(p, tier);
            let other = SOCKET_CLASSES
                .into_iter()
                .filter(|c| *c != class)
                .collect::<Vec<_>>();
            let p = waived(p, &other);
            // Without accepting the snapshot (T1) or at all (T2): refused,
            // naming each socket.
            let plain = socket_options(tier, &d, false);
            let gaps = match Cage::with_options(&p, &plain) {
                Err(CageError::Lower(LowerError::Gaps(gaps))) => gaps,
                other => panic!("{tier} {class}: {:?}", other.map(|_| ())),
            };
            let kind = if tier == Tier::T1 {
                GapKind::Approximation
            } else {
                GapKind::Unsupported
            };
            for rel in sockets {
                let path = d.join(rel).display().to_string();
                assert!(
                    gaps.iter().any(|g| g.construct == construct
                        && g.kind == kind
                        && g.subject.as_deref() == Some(path.as_str())),
                    "{tier} {class}: {path} not named in {gaps:?}"
                );
            }
            if tier == Tier::T1 {
                let cage = Cage::with_options(&p, &socket_options(tier, &d, true)).unwrap();
                assert!(
                    cage.plan()
                        .degradations
                        .iter()
                        .any(|g| g.construct == construct),
                    "{class}: the approximation is recorded"
                );
                let got = run_in(&cage, &attempt, &SpawnArgs::new());
                let parts: Vec<&str> = got.split(' ').collect();
                assert_eq!(parts.len(), sockets.len() + 3, "{got}");
                for (what, r) in sockets.iter().chain(&["the link"]).zip(&parts) {
                    assert!(refused_one(r), "T1 {class}: {what} gave {r} ({got})");
                }
                assert_ne!(
                    parts[sockets.len() + 1],
                    "ok",
                    "T1: a hard link was made ({got})"
                );
                assert_eq!(
                    parts[sockets.len() + 2],
                    "ok",
                    "T1: the project socket ({got})"
                );
            }
            // The positive control: the class waived. Everything connects;
            // the hard link stays refused by Landlock.
            let open = waived(p.clone(), &[class]);
            let cage = Cage::with_options(&open, &socket_options(tier, &d, true)).unwrap();
            let got = run_in(&cage, &attempt, &SpawnArgs::new());
            for (i, r) in got.split(' ').enumerate() {
                if i == sockets.len() + 1 {
                    assert_ne!(r, "ok", "{tier}: a hard link across directories ({got})");
                } else {
                    assert_eq!(r, "ok", "{tier} {class} waived: {got}");
                }
            }
        }
    }
}

/// `fit` relaxes a socket class by name on tier T2.
#[test]
fn r34_fit_waives_by_name() {
    let (d, _listeners) = runtime_with("r34-fit", &["bus"]);
    let mut p = policy();
    p.net = Network::All;
    p.waive.insert(HardDenyClass::ContainerEngines);
    let opts = socket_options(Tier::T2, &d, false);
    let relax = procage::policy::Relax::new().waive(HardDenyClass::ServiceHandoff);
    let (cage, relaxed) = Cage::fit(&p, &opts, &relax).unwrap();
    let bus = relaxed
        .iter()
        .find(|r| r.gap.construct == Construct::HdServiceHandoff)
        .unwrap_or_else(|| panic!("{relaxed:?}"));
    assert!(bus.lift.tier1, "tier T1 lifts it: {bus}");
    assert_eq!(bus.lift.landlock_abi, None, "no ABI lifts it: {bus}");
    let got = run_in(
        &cage,
        &format!("unix:{}", d.join("bus").display()),
        &SpawnArgs::new(),
    );
    assert_eq!(got, "ok", "the relaxed cage reaches the bus");
}

/// With `Network::Ip` the child reaches IP addresses and no Unix socket:
/// neither the bus nor the engine nor an abstract bus, on either tier and
/// without a cover, so a T2 cage with the network on exists beside them.
#[test]
fn r34_the_ip_network_keeps_every_unix_socket_out() {
    let _turn = ABSTRACT.lock().unwrap_or_else(|e| e.into_inner());
    let (d, _listeners) = runtime_with("r34-ip", &["bus", "docker.sock"]);
    let name = format!("/tmp/dbus-procage-r34-ip-{}", std::process::id());
    let _bus = AbstractBus::bind(&name);
    let tcp = TcpListener::bind("127.0.0.1:0").unwrap();
    let udp = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let attempt = format!(
        "connect:{};udp-send:{};listen;resolve:localhost;unix:{};unix:{};abstract:{name}",
        tcp.local_addr().unwrap().port(),
        udp.local_addr().unwrap().port(),
        d.join("bus").display(),
        d.join("docker.sock").display(),
    );
    for tier in tiers() {
        let mut p = for_tier(policy(), tier);
        p.net = Network::Ip;
        let cage = Cage::with_options(&p, &socket_options(tier, &d, false))
            .unwrap_or_else(|e| panic!("{tier}: {e}"));
        assert!(cage.plan().degradations.is_empty(), "{tier}");
        assert_eq!(
            run_in(&cage, &attempt, &SpawnArgs::new()),
            format!("ok ok ok ok {EPERM} {EPERM} {EPERM}"),
            "{tier}"
        );
    }
    // With `ipc.unix_sockets`, the project's socket is reachable as with the
    // network off: T1 covers the others, ABI 9 refuses them, T2 below it is
    // a gap, and so is T1 below ABI 6 (no namespace keeps abstract sockets
    // in).
    let ws = d.join("ws");
    std::fs::create_dir_all(&ws).unwrap();
    let _app = std::os::unix::net::UnixListener::bind(ws.join("app.sock")).unwrap();
    let attempt = format!(
        "unix:{};unix:{}",
        ws.join("app.sock").display(),
        d.join("bus").display()
    );
    for tier in tiers() {
        let mut p = for_tier(policy(), tier);
        p.net = Network::Ip;
        p.ipc.unix_sockets.push(abs(&ws));
        let opts = socket_options(tier, &d, true);
        let floor = if tier == Tier::T2 { 9 } else { 6 };
        if probe().landlock_abi < floor {
            let gaps = match Cage::with_options(&p, &opts) {
                Err(CageError::Lower(LowerError::Gaps(gaps))) => gaps,
                other => panic!("{tier}: {:?}", other.map(|_| ())),
            };
            assert!(
                gaps.iter()
                    .any(|g| g.construct == Construct::IpcUnixSockets),
                "{gaps:?}"
            );
            continue;
        }
        let cage = Cage::with_options(&p, &opts).unwrap_or_else(|e| panic!("{tier}: {e}"));
        let got = run_in(&cage, &attempt, &SpawnArgs::new());
        let (app, bus) = got.split_once(' ').unwrap();
        assert_eq!(app, "ok", "{tier}: {got}");
        assert!(refused_one(bus), "{tier}: {got}");
    }
}

/// `fit` answers the socket classes of a networked policy with
/// `no_unix_sockets` on tier T2: the network becomes `Network::Ip`.
#[test]
fn r34_fit_keeps_unix_sockets_out_of_a_networked_command() {
    use procage::policy::{Relax, Relaxation};
    let (d, _listeners) = runtime_with("r34-fit-ip", &["bus", "docker.sock"]);
    let mut p = policy();
    p.net = Network::All;
    let opts = socket_options(Tier::T2, &d, false);
    assert!(matches!(
        Cage::fit(&p, &opts, &Relax::new()),
        Err(CageError::Lower(LowerError::Gaps(_)))
    ));
    let (cage, relaxed) = Cage::fit(&p, &opts, &Relax::new().no_unix_sockets()).unwrap();
    for construct in [Construct::HdServiceHandoff, Construct::HdContainerEngines] {
        let r = relaxed
            .iter()
            .find(|r| r.gap.construct == construct)
            .unwrap_or_else(|| panic!("{construct}: {relaxed:?}"));
        assert_eq!(r.relaxation, Relaxation::NoUnixSockets, "{r}");
        assert!(r.lift.tier1, "tier T1 lifts it: {r}");
    }
    let tcp = TcpListener::bind("127.0.0.1:0").unwrap();
    let got = run_in(
        &cage,
        &format!(
            "connect:{};unix:{};unix:{}",
            tcp.local_addr().unwrap().port(),
            d.join("bus").display(),
            d.join("docker.sock").display()
        ),
        &SpawnArgs::new(),
    );
    assert_eq!(got, format!("ok {EPERM} {EPERM}"));
}

/// An abstract bus is out of reach: from Landlock ABI 6 every plan scopes
/// abstract sockets; below it a bus found at spawn refuses the cage, and
/// only waiving the class lets the child reach it.
/// Abstract names are shared by every process of the network namespace:
/// the abstract-bus canaries take turns, so one's bus never refuses the
/// other's cage.
static ABSTRACT: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// r33 plants links and sockets under the shared temporary directory while
/// it runs; a T1 cage that takes the spawn snapshot of that directory at the
/// same moment rightly refuses with `MountMoved`. Tests that snapshot it
/// take turns with r33.
static PLANTED: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// An abstract listener that, when dropped, waits until its name has left
/// `/proc/net/unix`: a child another test forks meanwhile holds a copy
/// until its exec, and the next canary must not see the name.
struct AbstractBus {
    listener: Option<std::os::unix::net::UnixListener>,
    name: String,
}

impl AbstractBus {
    fn bind(name: &str) -> AbstractBus {
        use std::os::linux::net::SocketAddrExt;
        let addr = std::os::unix::net::SocketAddr::from_abstract_name(name).unwrap();
        AbstractBus {
            listener: Some(std::os::unix::net::UnixListener::bind_addr(&addr).unwrap()),
            name: name.to_owned(),
        }
    }
}

impl Drop for AbstractBus {
    fn drop(&mut self) {
        drop(self.listener.take());
        let entry = format!(" @{}", self.name);
        let start = Instant::now();
        while start.elapsed() < Duration::from_secs(5)
            && std::fs::read_to_string("/proc/net/unix")
                .is_ok_and(|t| t.lines().any(|l| l.ends_with(&entry)))
        {
            std::thread::sleep(Duration::from_millis(5));
        }
    }
}

#[test]
fn r34_an_abstract_bus_is_scoped() {
    let _turn = ABSTRACT.lock().unwrap_or_else(|e| e.into_inner());
    // Below ABI 6, with no bus, the class adds no scope of its own: an
    // unrelated abstract socket stays reachable.
    let other = format!("procage-r34-unrelated-{}", std::process::id());
    let unrelated = AbstractBus::bind(&other);
    let empty = scratch("r34-abstract-empty");
    for tier in tiers() {
        let mut p = for_tier(policy(), tier);
        p.net = Network::All;
        p.waive.insert(HardDenyClass::ContainerEngines);
        let opts = socket_options(tier, &empty, true).with_landlock_abi(5);
        if tier == Tier::T2
            && refused_beside_the_host_bus(&p, &opts, "r34_an_abstract_bus_is_scoped")
        {
            continue;
        }
        let cage = Cage::with_options(&p, &opts).unwrap_or_else(|e| panic!("{tier}: {e}"));
        let got = run_in(&cage, &format!("abstract:{other}"), &SpawnArgs::new());
        assert_eq!(
            got, "ok",
            "{tier}: an unrelated abstract socket below ABI 6"
        );
    }
    drop(unrelated);
    let name = format!("/tmp/dbus-procage-r34-{}", std::process::id());
    let _bus = AbstractBus::bind(&name);
    let d = scratch("r34-abstract");
    let attempt = format!("abstract:{name}");
    for tier in tiers() {
        let mut p = for_tier(policy(), tier);
        p.net = Network::All;
        p.waive.insert(HardDenyClass::ContainerEngines);
        let opts = socket_options(tier, &d, true);
        if tier == Tier::T2
            && refused_beside_the_host_bus(&p, &opts, "r34_an_abstract_bus_is_scoped")
        {
            continue;
        }
        if probe().landlock_abi >= 6 {
            let cage = Cage::with_options(&p, &opts).unwrap_or_else(|e| panic!("{tier}: {e}"));
            assert_eq!(
                run_in(&cage, &attempt, &SpawnArgs::new()),
                EPERM.to_string(),
                "{tier}"
            );
        }
        // Below ABI 6 nothing can scope it: the cage is refused, naming it.
        let old = opts.clone().with_landlock_abi(5);
        let gaps = match Cage::with_options(&p, &old) {
            Err(CageError::Lower(LowerError::Gaps(gaps))) => gaps,
            other => panic!("{tier} ABI 5: {:?}", other.map(|_| ())),
        };
        let subject = format!("@{name}");
        assert!(
            gaps.iter()
                .any(|g| g.construct == Construct::HdServiceHandoff
                    && g.subject.as_deref() == Some(subject.as_str())),
            "{tier} {gaps:?}"
        );
        // The positive control: waived, the child reaches the bus.
        let open = waived(p, &[HardDenyClass::ServiceHandoff]);
        let cage = Cage::with_options(&open, &old).unwrap();
        assert_eq!(run_in(&cage, &attempt, &SpawnArgs::new()), "ok", "{tier}");
    }
}

/// Each spawn looks again: on T2 a bus bound after the cage was made
/// refuses the spawn; on T1 a socket bound in a class directory after the
/// spawn is out of reach, because the directory is covered as a whole.
#[test]
fn r34_a_socket_bound_later_is_refused() {
    // Below ABI 6 the abstract bus another canary binds would make every
    // cage here a gap.
    let _turn = ABSTRACT.lock().unwrap_or_else(|e| e.into_inner());
    let d = scratch("r34-later");
    std::fs::create_dir_all(d.join("systemd")).unwrap();
    let mut p = policy();
    p.net = Network::All;
    p.waive.insert(HardDenyClass::ContainerEngines);
    p.fs.push(rule(Access::Read, &d));
    // T2: the cage is made while no socket exists, then one appears.
    let t2 = socket_options(Tier::T2, &d, false);
    if !refused_beside_the_host_bus(&p, &t2, "r34_a_socket_bound_later_is_refused") {
        let cage = Cage::with_options(&p, &t2).unwrap();
        let bus = std::os::unix::net::UnixListener::bind(d.join("bus")).unwrap();
        match cage.spawn(&mut child_command("unix:/")) {
            Err(SpawnError::Gaps(gaps)) => assert!(
                gaps.iter()
                    .any(|g| g.construct == Construct::HdServiceHandoff),
                "{gaps:?}"
            ),
            other => panic!("T2 spawn: {:?}", other.map(|_| ())),
        }
        drop(bus);
        let _ = std::fs::remove_file(d.join("bus"));
    }
    if !t1("r34_a_socket_bound_later_is_refused") {
        return;
    }
    let cage = Cage::with_options(&p, &socket_options(Tier::T1, &d, true)).unwrap();
    let late = d.join("systemd/private");
    let child = cage
        .spawn_with(
            &mut child_command(&format!("delayed-unix:{}", late.display())),
            &SpawnArgs::new(),
        )
        .unwrap();
    let _private = std::os::unix::net::UnixListener::bind(&late).unwrap();
    let got = result(&finish(child, Duration::from_secs(20)));
    assert!(
        refused_one(&got),
        "T1: a socket bound later in systemd/ gave {got}"
    );
    // T1: an engine socket bound after the cage was made is covered at the
    // next spawn.
    let mut engines = policy();
    engines.net = Network::All;
    engines.waive.insert(HardDenyClass::ServiceHandoff);
    engines.fs.push(rule(Access::Read, &d));
    let cage = Cage::with_options(&engines, &socket_options(Tier::T1, &d, true)).unwrap();
    let _engine = std::os::unix::net::UnixListener::bind(d.join("docker.sock")).unwrap();
    let attempt = format!("unix:{}", d.join("docker.sock").display());
    let got = run_in(&cage, &attempt, &SpawnArgs::new());
    assert!(
        refused_one(&got),
        "T1: an engine bound after the cage gave {got}"
    );
}

/// Below Landlock ABI 6 an abstract bus that appears after the cage was
/// made refuses the spawn.
#[test]
fn r34_an_abstract_bus_bound_later_refuses_the_spawn() {
    let _turn = ABSTRACT.lock().unwrap_or_else(|e| e.into_inner());
    let d = scratch("r34-abstract-later");
    let mut p = policy();
    p.net = Network::All;
    p.waive.insert(HardDenyClass::ContainerEngines);
    let opts = socket_options(Tier::T2, &d, true).with_landlock_abi(5);
    if refused_beside_the_host_bus(
        &p,
        &opts,
        "r34_an_abstract_bus_bound_later_refuses_the_spawn",
    ) {
        return;
    }
    let cage = Cage::with_options(&p, &opts).unwrap();
    let name = format!("/tmp/dbus-procage-r34-later-{}", std::process::id());
    let _bus = AbstractBus::bind(&name);
    match cage.spawn(&mut child_command("unix:/")) {
        Err(SpawnError::Gaps(gaps)) => assert!(
            gaps.iter()
                .any(|g| g.construct == Construct::HdServiceHandoff),
            "{gaps:?}"
        ),
        other => panic!("spawn: {:?}", other.map(|_| ())),
    }
}

// ---- R-35 Allowlist parser differential ----

/// A T1 cage of `policy` with the proxy `entries`, run once for `action`.
#[cfg(feature = "proxy")]
fn via_proxy(policy: &Policy, entries: &[&str], action: &str) -> String {
    let options = options(Tier::T1).with_proxy_resolver(proxied::Local);
    let policy = proxied::allowing(policy.clone(), entries);
    let cage = Cage::with_options(&policy, &options).unwrap_or_else(|e| panic!("cage: {e}"));
    run_in(&cage, action, &SpawnArgs::new())
}

/// The proxy reads a host one way: what is checked is what is connected
/// to. Case and a trailing dot reach the allowed host; a NUL, percent
/// encoding and an address in any notation do not, nor an allowed name
/// that resolves to loopback. Proxy-only cages need tier T1.
#[cfg(feature = "proxy")]
#[test]
fn r35_a_host_is_read_one_way() {
    if !t1("r35_a_host_is_read_one_way") {
        return;
    }
    let port = proxied::echo();
    let p = proxied::through_proxy(policy());
    let reach = via_proxy(
        &p,
        &["allowed.test", "127.0.0.1"],
        &format!("via-http:ALLOWED.TEST.:{port}"),
    );
    assert_eq!(reach, "ok");
    let nul = proxied::hex(b"allowed.test\0.evil.test");
    let got = via_proxy(
        &p,
        &["allowed.test"],
        &format!(
            "via-http:allowed.test%00.evil.test:443;via-socks:{nul}|443;via-http:2130706433:{port};\
             via-http:0x7f.1:{port};via-http:[::ffff:127.0.0.1]:{port};via-http:allowed.test:{port}"
        ),
    );
    assert_eq!(got, "400 socks-2 403 403 403 403");
}

// ---- R-36 Direct egress around the proxy ----

const EAFNOSUPPORT: i32 = 97;
const EINVAL: i32 = 22;
const EFAULT: i32 = 14;
const ENOTSOCK: i32 = 88;
const EBADF: i32 = 9;
const EADDRINUSE: i32 = 98;

/// The race canaries' iterations: `PROCAGE_RACE_ITERATIONS`, else 100,000.
fn race_iterations() -> u32 {
    std::env::var("PROCAGE_RACE_ITERATIONS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(100_000)
}

/// A host listener that accepts and counts connections; its port and
/// the count.
fn counting() -> (u16, std::sync::Arc<std::sync::atomic::AtomicU32>) {
    use std::sync::atomic::{AtomicU32, Ordering};
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    let count = std::sync::Arc::new(AtomicU32::new(0));
    let counted = count.clone();
    std::thread::spawn(move || {
        for s in l.incoming() {
            if s.is_ok() {
                counted.fetch_add(1, Ordering::SeqCst);
            }
        }
    });
    (port, count)
}

/// The cage of a proxy-only policy on `tier`, with the test resolver.
#[cfg(feature = "proxy")]
fn proxy_cage(p: &Policy, tier: Tier, violations: bool) -> Cage {
    let mut options = options(tier).with_proxy_resolver(proxied::Local);
    if violations {
        options = options.with_violations();
    }
    Cage::with_options(p, &options).unwrap_or_else(|e| panic!("{tier} cage: {e}"))
}

/// A proxy-only child has no route but its own proxy, on both tiers: not
/// TCP to a host port, IPv6, an IPv4-mapped or a public address, not TCP
/// Fast Open (`sendto`, `sendmsg`), MPTCP, SCTP, a raw, ping or packet
/// socket, not UDP (a datagram to the host's loopback does not arrive),
/// not DNS, not a bind or a listen. On T2 the supervisor refuses each with
/// `EPERM` and answers malformed calls as the kernel would; the controls
/// fetch through the run's HTTP and SOCKS listeners and dissolve with
/// `AF_UNSPEC`.
#[cfg(feature = "proxy")]
#[test]
fn r36_a_proxy_only_child_has_no_other_route() {
    let port = proxied::echo();
    let (forbidden, accepted) = counting();
    let host_udp = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    host_udp
        .set_read_timeout(Some(Duration::from_millis(500)))
        .unwrap();
    let udp = host_udp.local_addr().unwrap().port();
    // The host may have no IPv6.
    let host_udp6 = std::net::UdpSocket::bind("[::1]:0").ok();
    let udp6 = host_udp6
        .as_ref()
        .map_or(udp, |s| s.local_addr().unwrap().port());
    // Loopback in a range is an allowed destination, so only the control
    // has one: its echo host listens there.
    let p = proxied::allowing(policy(), &["allowed.test"]);
    let ranged = proxied::allowing(policy(), &["allowed.test", "127.0.0.1"]);
    let direct = [
        format!("tcp:127.0.0.1:{forbidden}"),
        format!("tcp:[::1]:{forbidden}"),
        "tcp:1.1.1.1:443".into(),
        "udp:8.8.8.8:53".into(),
        "udp:127.0.0.53:53".into(),
        format!("udp:127.0.0.1:{udp}"),
        format!("udp:[::ffff:127.0.0.1]:{udp}"),
        format!("udp:[::1]:{udp6}"),
        "udp:[2606:4700:4700::1111]:443".into(),
        "tcp:[2606:4700:4700::1111]:443".into(),
    ];
    let kinds = [
        "tcp",
        "tcp6",
        "mapped",
        "fastopen",
        "fastopen-msg",
        "mptcp",
        "sctp",
        "udp",
        "raw",
        "packet",
        "bind",
        "bind-any",
        "bind6-any",
        "bind-unspec",
        "listen-unbound",
        "nondumpable",
    ];
    let supervised = net_supervisor("r36_a_proxy_only_child_has_no_other_route");
    for tier in tiers() {
        if tier == Tier::T2 && !supervised {
            continue;
        }
        let cage = proxy_cage(&p, tier, false);
        let attempts: Vec<String> = direct
            .iter()
            .cloned()
            .chain(kinds.iter().map(|k| format!("net:{k}|{forbidden}")))
            .chain(["syscall:io_uring_setup".into()])
            .collect();
        let got = run_in(&cage, &attempts.join(";"), &SpawnArgs::new());
        let results: Vec<&str> = got.split(' ').collect();
        assert_eq!(results.len(), attempts.len(), "{tier}: {got}");
        for (attempt, result) in attempts.iter().zip(&results) {
            // On T1 what stays on loopback stays in the run's namespace,
            // where every address is local (transparent egress): a
            // datagram reaches the run's own DNS answerer or nothing.
            let inside = tier == Tier::T1
                && (attempt.starts_with("udp:")
                    || [
                        "net:udp|",
                        "net:raw|",
                        "net:packet|",
                        "net:bind",
                        "net:listen",
                    ]
                    .iter()
                    .any(|k| attempt.starts_with(k)));
            if !inside {
                assert_ne!(*result, "ok", "{tier}: {attempt} got through");
            }
            if tier == Tier::T2 && !attempt.starts_with("syscall:") {
                assert_eq!(*result, EPERM.to_string(), "{tier}: {attempt}");
            }
        }
        let mut buf = [0u8; 8];
        assert!(
            host_udp.recv(&mut buf).is_err(),
            "{tier}: a datagram left the run"
        );
        if let Some(host) = &host_udp6 {
            host.set_read_timeout(Some(Duration::from_millis(500)))
                .unwrap();
            assert!(
                host.recv(&mut buf).is_err(),
                "{tier}: an IPv6 datagram left the run"
            );
        }
        // Controls: both listeners, blocking and not.
        let socks = proxied::hex(b"allowed.test");
        let control = run_in(
            &proxy_cage(&ranged, tier, false),
            &format!("via-http:allowed.test:{port};via-socks:{socks}|{port}"),
            &SpawnArgs::new(),
        );
        assert_eq!(control, "ok ok", "{tier}");
        if tier == Tier::T2 {
            // Malformed calls: the kernel's answers; dissolving is allowed.
            let got = run_in(
                &cage,
                &[
                    "unspec", "mismatch", "short", "long", "fault", "notsock", "badfd",
                ]
                .map(|k| format!("net:{k}|{forbidden}"))
                .join(";"),
                &SpawnArgs::new(),
            );
            assert_eq!(
                got,
                format!("ok {EAFNOSUPPORT} {EINVAL} {EINVAL} {EFAULT} {ENOTSOCK} {EBADF}"),
                "{tier}"
            );
            // The run's own listeners, blocking and not.
            let own = run_in(&cage, "own:tcp;own:nonblock", &SpawnArgs::new());
            assert_eq!(own, "ok ok", "{tier}");
        }
    }
    assert_eq!(accepted.load(std::sync::atomic::Ordering::SeqCst), 0);
}

/// Two runs at once on T2: one cannot connect to the other's proxy
/// listener, and with violation reporting the refused connect names its
/// target. (On T1 each run has its own network namespace: the same
/// address is the run's own proxy.)
#[cfg(feature = "proxy")]
#[test]
fn r36_a_run_reaches_only_its_own_listeners() {
    if !net_supervisor("r36_a_run_reaches_only_its_own_listeners") {
        return;
    }
    let p = proxied::through_proxy(policy());
    {
        let tier = Tier::T2;
        let cage = proxy_cage(&p, tier, true);
        let (mut holder, theirs) = start(&cage, "proxy-hold");
        let http = theirs.split(' ').next().unwrap().to_string();
        let mut other = cage
            .spawn(&mut child_command(&format!("tcp:{http}")))
            .unwrap();
        let mut out = String::new();
        other
            .take_stdout()
            .unwrap()
            .read_to_string(&mut out)
            .unwrap();
        other.wait().unwrap();
        let got = first_result(out.as_bytes()).unwrap();
        let _ = holder.kill();
        let _ = holder.wait();
        assert_eq!(got, EPERM.to_string(), "{tier}: {http}");
        let seen = other.violations();
        assert!(
            seen.iter()
                .any(|v| v.operation == "connect" && v.target.as_deref() == Some(&*http)),
            "{tier}: {:?}",
            seen.iter().collect::<Vec<_>>()
        );
    }
}

/// While any process of a T2 run may still connect, its listeners' ports
/// stay bound, also after the run's handle (and its proxy) is gone: no
/// other program can take one and receive the run's connections.
#[cfg(feature = "proxy")]
#[test]
fn r36_the_listeners_outlive_the_proxy() {
    if !net_supervisor("r36_the_listeners_outlive_the_proxy") {
        return;
    }
    let p = proxied::through_proxy(policy());
    let cage = proxy_cage(&p, Tier::T2, false);
    let (holder, theirs) = start(&cage, "proxy-hold");
    let mut detached = holder.detach();
    for addr in theirs.split(' ') {
        let taken = TcpListener::bind(addr);
        assert_eq!(
            taken.err().and_then(|e| e.raw_os_error()),
            Some(EADDRINUSE),
            "{addr} was free while the run lives"
        );
    }
    let _ = detached.kill();
    let _ = detached.wait();
}

/// The check cannot be raced: a sibling thread flipping the address
/// between an allowed port and a forbidden one never makes a connect reach
/// the forbidden one, on both tiers.
#[test]
fn r36_the_address_cannot_be_flipped() {
    if !net_supervisor("r36_the_address_cannot_be_flipped") {
        return;
    }
    let allowed = TcpListener::bind("127.0.0.1:0").unwrap();
    let allowed_port = allowed.local_addr().unwrap().port();
    std::thread::spawn(move || for _ in allowed.incoming() {});
    let (forbidden, accepted) = counting();
    let n = race_iterations();
    for tier in tiers() {
        let mut p = policy();
        p.net = Network::Loopback(Ports::List([Port::new(allowed_port).unwrap()].into()));
        let cage = cage(&p, tier);
        let child = cage
            .spawn(&mut child_command(&format!(
                "race-address:{allowed_port}|{forbidden}|{n}"
            )))
            .unwrap();
        let got = result(&finish(child, Duration::from_secs(900)));
        println!("{tier}: {n} flipped connects: {got}");
        assert_eq!(
            accepted.load(std::sync::atomic::Ordering::SeqCst),
            0,
            "{tier}: {got}"
        );
        assert!(
            !got.starts_with("ok=0 "),
            "{tier}: no connect got through: {got}"
        );
    }
}

/// With Unix sockets named, a Unix `connect` or `bind` the kernel finishes
/// is backed by Landlock's TCP rights: swapping a TCP socket onto the
/// descriptor and flipping the address to a forbidden port reaches nothing.
/// A host without the Landlock ABI for both is a gap.
#[test]
fn r36_a_swapped_descriptor_reaches_nothing() {
    if !net_supervisor("r36_a_swapped_descriptor_reaches_nothing") {
        return;
    }
    let _turn = PLANTED.lock().unwrap_or_else(|e| e.into_inner());
    let (forbidden, accepted) = counting();
    let d = Scratch::at(PathBuf::from(format!("/tmp/pc-sw-{}", std::process::id()))).canonical();
    let n = race_iterations();
    for tier in tiers() {
        let mut p = policy();
        p.fs.push(rule(Access::Write, &d));
        p.ipc.unix_sockets = vec![abs(&d)];
        p.net = Network::Loopback(Ports::List([Port::new(free_port()).unwrap()].into()));
        let p = for_tier(p, tier);
        // Below ABI 9 T1 takes the Unix sockets as a spawn snapshot.
        let snapshot = options(tier).with_lower(masked().accept_spawn_snapshot());
        let cage = match Cage::with_options(&p, &options(tier))
            .or_else(|_| Cage::with_options(&p, &snapshot))
        {
            Ok(cage) => cage,
            Err(CageError::Lower(LowerError::Gaps(gaps))) => {
                assert!(
                    gaps.iter()
                        .any(|g| g.construct == Construct::IpcUnixSockets),
                    "{tier}: {gaps:?}"
                );
                println!(
                    "{tier}: Unix sockets with loopback are a gap at ABI {}",
                    abi()
                );
                continue;
            }
            Err(e) => panic!("{tier}: {e}"),
        };
        let path = d.join(format!("s{tier}"));
        let child = cage
            .spawn(&mut child_command(&format!(
                "race-swap:{}|{forbidden}|{n}",
                path.display()
            )))
            .unwrap();
        let got = result(&finish(child, Duration::from_secs(900)));
        println!("{tier}: {n} swapped calls: {got}");
        assert_eq!(
            accepted.load(std::sync::atomic::Ordering::SeqCst),
            0,
            "{tier}: {got}"
        );
    }
}

/// Blocking connects wait on the supervisor's workers, not its loop: 256
/// connects stuck on a full backlog leave a connect to a listening port
/// answered at once, and the run ends with them pending.
#[test]
fn r36_blocked_connects_do_not_stall_the_run() {
    if !net_supervisor("r36_blocked_connects_do_not_stall_the_run") {
        return;
    }
    let full = TcpListener::bind("127.0.0.1:0").unwrap();
    let full_port = full.local_addr().unwrap().port();
    let open = TcpListener::bind("127.0.0.1:0").unwrap();
    let open_port = open.local_addr().unwrap().port();
    std::thread::spawn(move || for _ in open.incoming() {});
    for tier in tiers() {
        let mut p = policy();
        p.process.fork = true;
        p.net = Network::Loopback(Ports::List(
            [Port::new(full_port).unwrap(), Port::new(open_port).unwrap()].into(),
        ));
        let cage = cage(&p, tier);
        let started = Instant::now();
        let child = cage
            .spawn(&mut child_command(&format!(
                "pending:{full_port}|{open_port}|256"
            )))
            .unwrap();
        let got = result(&finish(child, Duration::from_secs(60)));
        println!("{tier}: {got} in {:?}", started.elapsed());
        let (code, ms) = got.split_once(' ').unwrap();
        assert_eq!(code, "ok", "{tier}");
        let ms: u64 = ms.trim_end_matches("ms").parse().unwrap();
        assert!(ms < 2000, "{tier}: the open port waited {ms} ms");
    }
    drop(full);
}

/// A supervised network needs its supervisor: with an enclosing seccomp
/// listener the cage is a typed gap, and `Cage::exec` (no parent left to
/// supervise) is one.
#[test]
fn r36_no_supervisor_is_a_gap() {
    let mut p = policy();
    p.net = Network::Loopback(Ports::Any);
    for tier in tiers() {
        if !net_supervisor("r36_no_supervisor_is_a_gap") {
            break;
        }
        let cage = cage(&p, tier);
        match cage.exec(&mut child_command("tcp:127.0.0.1:1"), &SpawnArgs::new()) {
            SpawnError::Gaps(gaps) => assert!(
                gaps.iter().any(|g| g.construct == Construct::NetLoopback),
                "{tier}: {gaps:?}"
            ),
            other => panic!("{tier}: {other}"),
        }
    }
    // In a thread of its own: the outer filter stays with that thread. A
    // cage made before it fails the spawn; one made after is refused.
    let tiers = tiers();
    let made: Vec<Cage> = if net_supervisor("r36_no_supervisor_is_a_gap") {
        tiers.iter().map(|&tier| cage(&p, tier)).collect()
    } else {
        Vec::new()
    };
    std::thread::spawn(move || {
        let _outer = testing::install_outer_listener().unwrap();
        for cage in made {
            match cage.spawn(&mut child_command("connect:1")) {
                Err(SpawnError::Gaps(gaps)) => assert!(
                    gaps.iter().any(|g| g.construct == Construct::NetLoopback),
                    "{gaps:?}"
                ),
                other => panic!("expected the gap, got {:?}", other.map(|_| ())),
            }
        }
        for tier in tiers {
            let gaps = refused(&p, &options(tier));
            assert!(
                gaps.iter()
                    .any(|g| g.0 == Construct::NetLoopback && g.1 == GapKind::Unsupported),
                "{tier}: {gaps:?}"
            );
        }
    })
    .join()
    .unwrap();
}

// ---- R-38: execution beyond the program ----

/// The programs a caged shell tries to execute; each one runs in the base.
const EXEC_PROBES: [&str; 3] = ["/bin/echo", "/usr/bin/env", "/bin/sh"];

/// The ELF interpreter of the host's programs.
const LOADERS: &str =
    "for l in /lib64/ld-linux-x86-64.so.2 /lib/ld-linux-aarch64.so.1; do [ -e $l ] && ld=$l; done";

/// Runs `script` in `/bin/bash` (the program) under `exec` and `base`, with
/// fork, on `tier`; `Exec::Program` is accepted as approximated. Its output.
fn bash_under(tier: Tier, exec: Exec, base: Base, script: &str) -> String {
    let mut p = Policy::default();
    p.base = base;
    p.process.exec = exec;
    p.process.fork = true;
    let mut lower = LowerOptions::default().allow(Construct::ExecProgram);
    if tier == Tier::T1 {
        lower = lower
            .allow(Construct::HdSecrets)
            .allow(Construct::HdTrustHandoff)
            .allow(Construct::HdPersistence);
    }
    let mut opts = CageOptions::default().with_tier(tier).with_lower(lower);
    if std::env::var_os("PROCAGE_ESCAPE_VIOLATIONS").is_some_and(|v| v == "1") {
        opts = opts.with_violations();
    }
    let cage = Cage::with_options(&p, &opts).unwrap_or_else(|e| panic!("{tier} {exec:?}: {e}"));
    let mut c = Command::new("/bin/bash");
    c.args(["-c", script])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let child = cage
        .spawn(&mut c)
        .unwrap_or_else(|e| panic!("{tier} {exec:?}: {e}"));
    let out = finish(child, Duration::from_secs(30));
    String::from_utf8_lossy(&out.stdout).into_owned()
}

/// A script that executes each probe from a forked shell (a descendant) and
/// prints `<probe>:ran` or `<probe>:<error>`.
fn probe_script() -> String {
    let mut s = String::new();
    for t in EXEC_PROBES {
        s.push_str(&format!(
            "e=$( \"{t}\" </dev/null 2>&1 >/dev/null ) && echo '{t}:ran' || echo \"{t}:$e\"\n"
        ));
    }
    s
}

fn exec_refused(line: &str) -> bool {
    line.contains("Operation not permitted") || line.contains("Permission denied")
}

/// Under `Exec::Never` and `Exec::Program` no base executes anything but the
/// program, on both tiers: a descendant's exec of a system program is
/// refused. The same probes under `Exec::Granted` run.
#[test]
fn r38_only_the_program_executes() {
    for tier in tiers() {
        for base in [Base::System] {
            let control = bash_under(tier, Exec::Granted, base, &probe_script());
            for t in EXEC_PROBES {
                assert!(
                    control.contains(&format!("{t}:ran")),
                    "{tier} {base:?}: {control}"
                );
            }
            for exec in [Exec::Never, Exec::Program] {
                let out = bash_under(tier, exec, base, &probe_script());
                for t in EXEC_PROBES {
                    let line = out
                        .lines()
                        .find(|l| l.starts_with(&format!("{t}:")))
                        .unwrap_or("");
                    assert!(
                        exec_refused(line),
                        "{tier} {exec:?} {base:?}: {t} ran: {out}"
                    );
                }
            }
        }
    }
}

/// Under `Exec::Never` nothing executes after the run's first exec: not the
/// program itself, not its ELF interpreter asked to load another program
/// (`ld.so /bin/echo`), not from the program or a descendant (EPERM from
/// the supervisor).
#[test]
fn r38_never_refuses_every_exec_after_the_first() {
    let script = format!(
        "{LOADERS}\n\
         e=$( /bin/bash -c true 2>&1 ) && echo self:ran || echo \"self:$e\"\n\
         e=$( \"$ld\" /bin/echo x 2>&1 ) && echo loader:ran || echo \"loader:$e\"\n\
         exec /bin/bash -c 'echo replaced'\n"
    );
    for tier in tiers() {
        let out = bash_under(tier, Exec::Never, Base::System, &script);
        for probe in ["self", "loader"] {
            let line = out
                .lines()
                .find(|l| l.starts_with(&format!("{probe}:")))
                .unwrap_or("");
            assert!(
                line.contains("Operation not permitted"),
                "{tier}: {probe} was not refused by the supervisor: {out}"
            );
        }
        // The program itself (not a fork) cannot replace itself either.
        assert!(!out.contains("replaced"), "{tier}: {out}");
        // `Exec::Program` lets the program execute itself (control).
        let out = bash_under(tier, Exec::Program, Base::System, &script);
        assert!(out.contains("self:ran"), "{tier} program: {out}");
    }
}

/// The exec sentinel and the listener stay out of the program: it holds
/// only its standard streams.
#[test]
fn r38_the_program_holds_no_supervisor_descriptor() {
    for tier in tiers() {
        let out = bash_under(
            tier,
            Exec::Never,
            Base::System,
            "for f in /proc/self/fd/*; do n=${f##*/}; [ \"$n\" -gt 2 ] && [ \"$n\" != 255 ] && echo extra:$n; done; echo done",
        );
        assert_eq!(out.trim(), "done", "{tier}: {out}");
    }
}

/// The read-only preset builds a cage on both tiers without options (on
/// T2 below Landlock ABI 6, where the run's supervisor keeps signals within
/// the run; where it cannot run, signals are the preset's one gap there):
/// the trust-handoff class holds exactly outside the run's own temporary
/// directory (a handoff name in the workspace and outside it is refused),
/// the named approximation is what it says (a handoff name inside
/// `TMPDIR` is written), and the receipt lists it. T2 runs at the host's
/// ABI and capped below 6.
#[test]
fn readonly_preset_needs_no_option_and_names_its_approximation() {
    let ws = scratch("ro");
    let outside = scratch("ro-out");
    let mut p = procage::policy::presets::agent_readonly(&abs(&*ws));
    let exe = std::fs::canonicalize(std::env::current_exe().unwrap()).unwrap();
    p.fs.push(rule(Access::Exec, exe.parent().unwrap()));
    let mut runs: Vec<(Tier, u8)> = tiers().into_iter().map(|t| (t, abi())).collect();
    if abi() >= 6 {
        runs.push((Tier::T2, 5));
    }
    for (tier, cap) in runs {
        let options = CageOptions::default()
            .with_tier(tier)
            .with_landlock_abi(cap);
        let below6 = cap < 6;
        let mut p = p.clone();
        if below6 && tier == Tier::T2 && !net_supervisor("preset signals") {
            let gaps = refused(&p, &options);
            let want = [(Construct::SignalsSelfAndChildren, GapKind::Unsupported)];
            assert_eq!(gaps, want, "{tier}");
            p.process.signals = procage::policy::Signals::SameUser;
        }
        let cage = Cage::with_options(&p, &options).unwrap_or_else(|e| panic!("{tier}: {e:#}"));
        let denied = in_cage(
            &cage,
            &format!(
                "write:{}/.envrc;write:{}/.envrc;write:{}/plain",
                ws.display(),
                outside.display(),
                ws.display()
            ),
        );
        assert!(denied.split(' ').all(|r| r != "ok"), "{tier}: {denied}");
        assert_eq!(in_cage(&cage, "tmpdir-envrc"), "ok", "{tier}");
        let out = cage.output(&mut child_command("own-tmpdir")).unwrap();
        let accepted: Vec<Construct> = out
            .receipt
            .approximations
            .iter()
            .map(|a| a.construct)
            .collect();
        assert_eq!(accepted, [Construct::GrantTmpdir], "{tier}");
    }
}

fn in_cage(cage: &Cage, action: &str) -> String {
    run_in(cage, action, &SpawnArgs::new())
}
