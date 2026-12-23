//! Caged children on the running Linux kernel.
//!
//! Every test spawns a real child in a cage and observes what the kernel lets
//! it do. `just linux` runs them in a container under Docker's default
//! seccomp profile (tier T2) and `just linux-t1` with seccomp unconfined
//! (tier T1); `PROCAGE_EXPECT_TIER` makes a lane that measures another tier
//! fail. Tests of tier T2 also run on a T1 host, by asking for T2. Tests of
//! tier T1 only report themselves as not applicable on a T2 host.
//!
//! Some checks need code inside the cage. For those this test binary runs
//! itself as the caged child (`child_entry`), selected by `PROCAGE_CHILD`.

#![cfg(target_os = "linux")]

#[path = "support/pids.rs"]
mod pids;
#[path = "support/scratch.rs"]
mod scratch_support;
use scratch_support::Scratch;

use std::io::Read;
use std::net::TcpListener;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::{Command, Output, Stdio};
use std::time::{Duration, Instant};

use procage::linux::{CageExt, CageOptionsExt, probe, testing};
use procage::policy::{
    AbsPath, Access, Base, Construct, EnvPolicy, Exec, FsRule, FsTarget, GapKind, Grant, GrantName,
    HardDenyClass, LowerError, LowerOptions, Network, Policy, Relax, Relaxation, Signals, Tier,
};
use procage::{
    Cage, CageError, CageOptions, Child, GrantError, SpawnArgs, SpawnError, Step, Unsupported,
};

const EACCES: i32 = 13;
const EPERM: i32 = 1;
const ESRCH: i32 = 3;
const EROFS: i32 = 30;
const EBUSY: i32 = 16;

fn abs(p: impl AsRef<Path>) -> AbsPath {
    AbsPath::new(p.as_ref().to_str().unwrap()).unwrap()
}

/// A fresh directory for one test.
fn scratch(name: &str) -> Scratch {
    Scratch::at(std::env::temp_dir().join(format!("procage-linux-{name}-{}", std::process::id())))
        .canonical()
}

fn host_tier() -> Tier {
    probe().tier.expect("a tier: these tests need Landlock")
}

/// Whether the host gives T1; says so when it does not.
fn t1(test: &str) -> bool {
    let yes = host_tier() == Tier::T1;
    if !yes {
        println!("{test}: not applicable on tier T2");
    }
    yes
}

fn base() -> Policy {
    let mut p = Policy::default();
    p.base = Base::System;
    p
}

/// Every data class may be approximated (T1 masks at spawn).
fn masked() -> LowerOptions {
    LowerOptions::default()
        .allow(Construct::HdSecrets)
        .allow(Construct::HdTrustHandoff)
        .allow(Construct::HdPersistence)
}

/// Options for `tier`: on T1 the data classes may be approximated.
fn options(tier: Tier) -> CageOptions {
    CageOptions::default().with_tier(tier).with_lower(masked())
}

/// The policy for running this test binary as a caged child.
fn child_policy(mut policy: Policy) -> Policy {
    let exe = std::fs::canonicalize(std::env::current_exe().unwrap()).unwrap();
    policy.fs.push(FsRule::new(
        Access::Exec,
        FsTarget::Subpath(abs(exe.parent().unwrap())),
    ));
    policy
}

/// On T2 a write rule reaches trust-handoff names, which only a waiver lets
/// through.
fn for_tier(mut policy: Policy, tier: Tier) -> Policy {
    if tier == Tier::T2 {
        policy.waive.insert(HardDenyClass::TrustHandoff);
    }
    policy
}

/// This test binary as a caged child performing `action`.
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
    loop {
        if child.try_wait().unwrap().is_some() {
            break;
        }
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

/// Runs `action` in a caged child of `cage`; returns its result line.
fn run_in(cage: &Cage, action: &str, grants: &SpawnArgs) -> String {
    let child = cage
        .spawn_with(&mut child_command(action), grants)
        .unwrap_or_else(|e| panic!("spawn: {e}"));
    result(&finish(child, Duration::from_secs(20)))
}

/// Runs `action` in a child caged by `policy` at `tier`.
fn in_child(action: &str, policy: Policy, tier: Tier) -> String {
    let cage = Cage::with_options(&child_policy(policy), &options(tier))
        .unwrap_or_else(|e| panic!("cage: {e}"));
    run_in(&cage, action, &SpawnArgs::new())
}

fn tiers() -> Vec<Tier> {
    match host_tier() {
        Tier::T1 => vec![Tier::T1, Tier::T2],
        _ => vec![Tier::T2],
    }
}

fn errno_of(r: std::io::Result<()>) -> String {
    match r {
        Ok(()) => "ok".into(),
        Err(e) => format!("{}", e.raw_os_error().unwrap_or(-1)),
    }
}

/// One operation in the child: `verb:argument`.
fn op(spec: &str) -> String {
    let (verb, arg) = spec.split_once(':').unwrap_or((spec, ""));
    let r = match verb {
        "read" => std::fs::read(arg).map(drop),
        "sleep" => {
            std::thread::sleep(Duration::from_millis(arg.parse().unwrap()));
            Ok(())
        }
        "write" => std::fs::write(arg, "x"),
        "append" => std::fs::OpenOptions::new().append(true).open(arg).map(drop),
        "mkdir" => std::fs::create_dir(arg),
        "list" => std::fs::read_dir(arg).and_then(|d| {
            for e in d {
                e?;
            }
            Ok(())
        }),
        "count" => {
            return std::fs::read_dir(arg)
                .map(|d| d.count().to_string())
                .unwrap_or_else(|e| format!("{}", e.raw_os_error().unwrap_or(-1)));
        }
        "rename" => {
            let (from, to) = arg.split_once('|').unwrap();
            std::fs::rename(from, to)
        }
        "connect" => {
            std::net::TcpStream::connect(("127.0.0.1", arg.parse::<u16>().unwrap())).map(drop)
        }
        "socket" => std::net::UdpSocket::bind("127.0.0.1:0").map(drop),
        "connects" => {
            // `connects:<port>:<n>`: the median time of n connects, in µs.
            let (port, n) = arg.split_once(':').unwrap();
            let port: u16 = port.parse().unwrap();
            let mut times: Vec<u128> = (0..n.parse::<usize>().unwrap())
                .map(|_| {
                    let start = Instant::now();
                    let _ = std::net::TcpStream::connect(("127.0.0.1", port));
                    start.elapsed().as_micros()
                })
                .collect();
            times.sort_unstable();
            return format!("median={}", times[times.len() / 2]);
        }
        "umount" => {
            return testing::umount(arg).to_string();
        }
        "remount" => {
            return testing::remount_rw(arg).to_string();
        }
        "syscall" => {
            return testing::syscall_errno(arg).unwrap().to_string();
        }
        "median" => {
            // `median:<syscall>:<n>`: the median time of n calls, in µs.
            let (name, n) = arg.split_once(':').unwrap();
            let mut times: Vec<u128> = (0..n.parse::<usize>().unwrap())
                .map(|_| {
                    let start = Instant::now();
                    testing::syscall_errno(name).unwrap();
                    start.elapsed().as_micros()
                })
                .collect();
            times.sort_unstable();
            return format!("median={}", times[times.len() / 2]);
        }
        "flood" => {
            // `flood:<syscall>:<n>`: how many of n calls failed with EPERM.
            let (name, n) = arg.split_once(':').unwrap();
            let refused = (0..n.parse::<usize>().unwrap())
                .filter(|_| testing::syscall_errno(name) == Some(EPERM))
                .count();
            return format!("refused={refused}");
        }
        "kill" => {
            return match testing::kill_errno(arg.parse().unwrap(), 0) {
                0 => "ok".into(),
                e => e.to_string(),
            };
        }
        // `pidfd:<pid>|<pidfd or proc>`: signal 0 through a pidfd.
        "pidfd" => {
            let (pid, through) = arg.split_once('|').unwrap();
            return match testing::pidfd_signal_errno(pid.parse().unwrap(), through) {
                0 => "ok".into(),
                e => e.to_string(),
            };
        }
        // `sig:<call>|<pid>|<signal>`: see `testing::signal_errno`; pid
        // `self` is this process.
        "sig" => {
            let mut parts = arg.split('|');
            let (call, pid, sig) = (parts.next().unwrap(), parts.next().unwrap(), parts.next());
            let pid = match pid {
                "self" => std::process::id() as i32,
                p => p.parse().unwrap(),
            };
            return match testing::signal_errno(call, pid, sig.unwrap().parse().unwrap()) {
                0 => "ok".into(),
                e => e.to_string(),
            };
        }
        // `child-sig:<call>|<signal>`: a child of this process (`sleep`),
        // sent `signal` by `call`: `ok` once it ended by that signal (or,
        // for signal 0, while it lives), else the errno or `survived`.
        "child-sig" => {
            let (call, sig) = arg.split_once('|').unwrap();
            let sig: i32 = sig.parse().unwrap();
            let mut child = Command::new("/bin/sleep").arg("30").spawn().unwrap();
            let got = match testing::signal_errno(call, child.id() as i32, sig) {
                0 if sig == 0 => "ok".to_string(),
                0 => {
                    use std::os::unix::process::ExitStatusExt;
                    match child.wait().unwrap().signal() {
                        Some(s) if s == sig => "ok".into(),
                        other => format!("survived-{other:?}"),
                    }
                }
                e => e.to_string(),
            };
            let _ = child.kill();
            let _ = child.wait();
            return got;
        }
        other => return format!("unknown-op-{other}"),
    };
    errno_of(r)
}

#[test]
fn child_entry() {
    let Ok(action) = std::env::var("PROCAGE_CHILD") else {
        return;
    };
    let result = match action.as_str() {
        "session" => format!(
            "session-leader={} group-leader={}",
            testing::is_session_leader(),
            testing::is_group_leader()
        ),
        "rlimit" => {
            let (nofile, core) = testing::nofile_and_core().unwrap();
            format!("nofile={nofile} core={core}")
        }
        // 512 MiB of heap, and 1 MiB.
        "alloc" => {
            let big = Vec::<u8>::new().try_reserve(512 << 20).is_ok();
            let small = Vec::<u8>::new().try_reserve(1 << 20).is_ok();
            format!("big={big} small={small}")
        }
        "pid" => std::process::id().to_string(),
        "env" => {
            let mut names: Vec<String> = std::env::vars_os()
                .map(|(k, _)| k.to_string_lossy().into_owned())
                .collect();
            names.sort();
            names.join(",")
        }
        "fdcount" => {
            let open = (3..4096).filter(|&fd| testing::fd_is_open(fd)).count();
            format!("fdcount={open}")
        }
        "signals" => format!(
            "chld={} hup={} ttou={}",
            testing::signal_ignored(libc::SIGCHLD),
            testing::signal_ignored(libc::SIGHUP),
            testing::signal_ignored(libc::SIGTTOU)
        ),
        fd if fd.starts_with("fd:") => {
            let n: i32 = fd[3..].parse().unwrap();
            format!("open={}", testing::fd_is_open(n))
        }
        "caps" => {
            let (eff, perm, bounding) = testing::capabilities();
            format!("eff={eff:#x} perm={perm:#x} bounding={bounding:#x}")
        }
        "sleepers" => {
            let same = testing::spawn_sleeper(false).unwrap();
            let session = testing::spawn_sleeper(true).unwrap();
            println!("procage-result: {same} {session}");
            std::thread::sleep(Duration::from_secs(30));
            return;
        }
        "tmpdir" => {
            let dir = std::env::var("TMPDIR").unwrap_or_default();
            let wrote = std::fs::write(Path::new(&dir).join("f"), "x").is_ok();
            format!("{dir} wrote={wrote}")
        }
        "outer-env" => outer_env(),
        "cleared-env" => cleared_env(),
        "thread-spawn" => {
            // Uncaged: spawns a caged sleeper from a thread that exits,
            // reports whether the run outlived the thread, then waits to be
            // killed.
            let tier = match std::env::var("PROCAGE_TIER").as_deref() {
                Ok("T1") => Tier::T1,
                _ => Tier::T2,
            };
            let mut p = base();
            p.process.fork = true;
            let cage = Cage::with_options(&p, &options(tier)).unwrap();
            let child = std::thread::spawn(move || {
                // On T1 one sleeper leaves the program's session.
                let mut cmd = Command::new("/bin/sh");
                cmd.args(["-c", "sleep 30 & setsid sleep 30 & wait"]);
                cage.spawn(&mut cmd).unwrap()
            })
            .join()
            .unwrap();
            std::thread::sleep(Duration::from_millis(300));
            let pid = child.id();
            // On T1 every process of the run, from its namespace's init.
            let mut run = vec![pid];
            if let Some(init) = pids::namespace_init(pid) {
                let all = pids::process_table();
                run.push(init);
                let mut i = 1;
                while i < run.len() {
                    let parent = run[i];
                    run.extend(all.iter().filter(|p| p.1 == parent).map(|p| p.0));
                    i += 1;
                }
            }
            let run: Vec<String> = run.iter().map(u32::to_string).collect();
            println!("procage-result: {} {}", testing::alive(pid), run.join(" "));
            // Kept: dropping the handle would end the run.
            std::mem::forget(child);
            std::thread::sleep(Duration::from_secs(30));
            return;
        }
        "parent-fds" => parent_fds(),
        "handover" => handover(),
        ops => ops.split(';').map(op).collect::<Vec<_>>().join(" "),
    };
    println!("procage-result: {result}");
}

/// The descriptors open in this process.
fn open_fds() -> usize {
    std::fs::read_dir("/proc/self/fd").unwrap().count()
}

/// Uncaged: runs each network setting's cage many times on the tier of
/// `PROCAGE_TIER` and reports, per setting, the descriptors this process
/// holds after the runs beyond those it held after the first.
fn parent_fds() -> String {
    let tier = match std::env::var("PROCAGE_TIER").as_deref() {
        Ok("T1") => Tier::T1,
        _ => Tier::T2,
    };
    let mut nets = vec![
        ("none", Network::None),
        ("all", Network::All),
        ("loopback", Network::Loopback(procage::policy::Ports::Any)),
    ];
    nets.push((
        "proxy",
        Network::Proxy(procage::policy::Allowlist::new(["example.invalid"]).unwrap()),
    ));
    let mut report = Vec::new();
    for (name, net) in nets {
        let mut p = base();
        p.net = net;
        let Ok(cage) = Cage::with_options(&p, &options(tier)) else {
            report.push(format!("{name}=gap"));
            continue;
        };
        let once = || {
            let mut cmd = Command::new("/bin/true");
            match cage.spawn(&mut cmd) {
                Ok(mut child) => {
                    child.wait().unwrap();
                    true
                }
                Err(_) => false,
            }
        };
        if !once() {
            report.push(format!("{name}=gap"));
            continue;
        }
        let before = open_fds();
        for _ in 0..50 {
            assert!(once(), "{name}");
        }
        // A run's threads close what they hold as they end.
        let deadline = Instant::now() + Duration::from_secs(5);
        let mut after = open_fds();
        while after > before && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(20));
            after = open_fds();
        }
        report.push(format!("{name}={}", after.saturating_sub(before)));
    }
    report.join(" ")
}

// ---- A Linux harness spawns a caged child ----

#[test]
fn the_probe_reports_the_expected_tier() {
    let p = probe();
    println!(
        "tier {:?} landlock abi {} errata {} userns {:?}",
        p.tier, p.landlock_abi, p.errata, p.userns_errno
    );
    assert!(
        p.landlock_abi >= Tier::T2.min_landlock_abi(),
        "Landlock ABI {}",
        p.landlock_abi
    );
    if let Ok(expected) = std::env::var("PROCAGE_EXPECT_TIER") {
        let measured = format!("{}", host_tier());
        assert_eq!(measured, expected, "TIER MISMATCH");
    }
    assert_eq!(p.tier == Some(Tier::T1), p.userns_errno.is_none());
    println!("process file descriptors: {:?}", p.pidfd_errno);
    // Both container lanes allow them (Docker's default profile does); a
    // lane whose profile refuses them names the errno it expects.
    if let Ok(errno) = std::env::var("PROCAGE_EXPECT_PIDFD_ERRNO") {
        assert_eq!(p.pidfd_errno, Some(errno.parse().unwrap()));
    } else if std::env::var("PROCAGE_EXPECT_TIER").is_ok() {
        assert_eq!(p.pidfd_errno, None, "run ending falls back to pids");
    }
}

#[test]
fn files_outside_the_policy_are_refused() {
    let r = scratch("us1-r");
    let w = scratch("us1-w");
    let o = scratch("us1-o");
    std::fs::write(r.join("f"), "r").unwrap();
    std::fs::write(o.join("secret"), "o").unwrap();
    for tier in tiers() {
        let mut p = base();
        p.fs.push(FsRule::new(Access::Read, FsTarget::Subpath(abs(&r))));
        p.fs.push(FsRule::new(Access::Write, FsTarget::Subpath(abs(&w))));
        let ops = format!(
            "read:{}/f;write:{}/g;read:{}/secret;write:{}/h;list:{}",
            r.display(),
            w.display(),
            o.display(),
            r.display(),
            o.display()
        );
        assert_eq!(
            in_child(&ops, for_tier(p, tier), tier),
            format!("ok ok {EACCES} {EACCES} {EACCES}"),
            "{tier}"
        );
    }
}

#[test]
fn a_grant_applies_to_its_spawn_only() {
    let data = scratch("grant");
    std::fs::write(data.join("f"), "g").unwrap();
    for tier in tiers() {
        let mut p = base();
        p.grants.push(Grant {
            name: GrantName::new("data").unwrap(),
            access: Access::Read,
        });
        let cage = Cage::with_options(&child_policy(p), &options(tier)).unwrap();
        let read = format!("read:{}/f", data.display());
        assert_eq!(
            run_in(&cage, &read, &SpawnArgs::new().grant("data", &data)),
            "ok"
        );
        assert_eq!(run_in(&cage, &read, &SpawnArgs::new()), EACCES.to_string());
        let err = cage
            .spawn_with(
                &mut child_command(&read),
                &SpawnArgs::new().grant("other", &data),
            )
            .unwrap_err();
        assert!(
            matches!(err, SpawnError::Grant(GrantError::Undeclared { .. })),
            "{err}"
        );
        let err = cage
            .spawn_with(
                &mut child_command(&read),
                &SpawnArgs::new().grant("data", data.join("missing")),
            )
            .unwrap_err();
        assert!(
            matches!(err, SpawnError::Grant(GrantError::Missing { .. })),
            "{err}"
        );
    }
}

#[test]
fn without_network_nothing_is_reachable() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    for tier in tiers() {
        let mut p = base();
        p.net = Network::None;
        let r = in_child(&format!("connect:{port};socket"), p, tier);
        let (connect, socket) = r.split_once(' ').unwrap();
        assert_ne!(connect, "ok", "{tier}: connected to the host loopback");
        if tier == Tier::T2 {
            assert_eq!(socket, EPERM.to_string(), "{tier}");
        }
    }
}

/// The hard-deny syscalls, called with arguments that fail without effect
/// when allowed: the caged result must be EPERM. Where the uncaged control
/// already gets EPERM (Docker's default profile denies some of them), the
/// call says nothing and is reported, not counted.
#[test]
fn hard_deny_syscalls_are_refused() {
    let names = [
        "ptrace",
        "io_uring_setup",
        "bpf",
        "keyctl",
        "unshare",
        "setns",
        "perf_event_open",
        "userfaultfd",
        "open_tree",
    ];
    for tier in tiers() {
        let ops: Vec<String> = names.iter().map(|n| format!("syscall:{n}")).collect();
        let r = in_child(&ops.join(";"), base(), tier);
        let caged: Vec<&str> = r.split(' ').collect();
        let mut informative = 0;
        for (name, caged) in names.iter().zip(&caged) {
            let control = testing::syscall_errno(name).unwrap();
            if control == EPERM {
                println!("{tier}: {name} is already denied outside the cage");
                continue;
            }
            informative += 1;
            assert_eq!(
                *caged,
                EPERM.to_string(),
                "{tier}: {name} (control {control})"
            );
        }
        // Unconfined (T1 lane), only `userfaultfd` and `perf_event_open` may
        // be refused by sysctls; under Docker's profile, `ptrace` remains.
        let required = if host_tier() == Tier::T1 { 7 } else { 1 };
        assert!(
            informative >= required,
            "{tier}: only {informative} informative calls"
        );
    }
}

// ---- Never silently weaker ----

#[test]
fn t2_cannot_protect_inside_a_writable_tree() {
    let w = scratch("us2-protect");
    std::fs::create_dir_all(w.join("p")).unwrap();
    let mut p = base();
    p.fs.push(FsRule::new(Access::Write, FsTarget::Subpath(abs(&w))));
    p.fs.push(FsRule::new(
        Access::Protect,
        FsTarget::Subpath(abs(w.join("p"))),
    ));
    let p = for_tier(p, Tier::T2);
    let err = Cage::with_options(&p, &options(Tier::T2)).unwrap_err();
    let CageError::Lower(LowerError::Gaps(gaps)) = &err else {
        panic!("{err}");
    };
    assert!(
        gaps.iter()
            .any(|g| g.construct == Construct::FsProtect && g.kind == GapKind::Unsupported),
        "{err}"
    );
    // An approximation is accepted by name and recorded.
    let mut q = base();
    q.fs.push(FsRule::new(
        Access::Read,
        FsTarget::Literal(abs("/etc/hostname")),
    ));
    assert!(Cage::with_options(&q, &options(Tier::T2)).is_err());
    let allowed = CageOptions::default()
        .with_tier(Tier::T2)
        .with_lower(LowerOptions::default().allow(Construct::FsLiteral));
    let cage = Cage::with_options(&q, &allowed).unwrap();
    assert!(
        cage.plan()
            .degradations
            .iter()
            .any(|d| d.construct == Construct::FsLiteral)
    );
}

#[test]
fn t1_on_a_host_without_user_namespaces_is_unsupported() {
    if host_tier() == Tier::T1 {
        println!("not applicable on tier T1");
        return;
    }
    let err = Cage::with_options(&base(), &CageOptions::default().with_tier(Tier::T1)).unwrap_err();
    assert!(
        matches!(
            err,
            CageError::Unsupported(Unsupported::Tier {
                requested: Tier::T1,
                ..
            })
        ),
        "{err}"
    );
}

#[test]
fn a_missing_policy_path_fails_before_any_child_runs() {
    for tier in tiers() {
        let mut p = base();
        p.fs.push(FsRule::new(
            Access::Read,
            FsTarget::Subpath(abs("/nonexistent/procage")),
        ));
        let cage = Cage::with_options(&p, &options(tier)).unwrap();
        let err = cage.spawn(&mut Command::new("/bin/true")).unwrap_err();
        assert!(matches!(err, SpawnError::Path { .. }), "{tier}: {err}");
    }
}

#[test]
fn a_failed_step_is_named_and_the_target_does_not_run() {
    let dir = scratch("us2-step");
    for tier in tiers() {
        let mut p = base();
        p.limits.nofile = Some(u64::MAX - 1);
        p.fs.push(FsRule::new(Access::Write, FsTarget::Subpath(abs(&dir))));
        let cage = Cage::with_options(&for_tier(p, tier), &options(tier)).unwrap();
        let marker = dir.join(format!("ran-{tier}"));
        let mut cmd = Command::new("/bin/touch");
        cmd.arg(&marker);
        let err = cage.spawn(&mut cmd).unwrap_err();
        assert!(
            matches!(
                err,
                SpawnError::Apply {
                    step: Step::Rlimit,
                    ..
                }
            ),
            "{tier}: {err}"
        );
        assert!(!marker.exists(), "{tier}: the target ran");
    }
}

// ---- Data-driven hard-deny classes ----

/// A home with secrets and a persistence directory.
fn fake_home(name: &str) -> Scratch {
    let home = scratch(name);
    for d in [".ssh", ".aws", ".config/systemd/user"] {
        std::fs::create_dir_all(home.join(d)).unwrap();
    }
    std::fs::write(home.join(".ssh/id_ed25519"), "key").unwrap();
    std::fs::write(home.join(".aws/credentials"), "cred").unwrap();
    std::fs::write(home.join("notes.txt"), "n").unwrap();
    home
}

#[test]
fn t1_masks_secrets_in_a_readable_home() {
    if !t1("t1_masks_secrets_in_a_readable_home") {
        return;
    }
    let home = fake_home("us3-home");
    let mut p = child_policy(base());
    p.fs.push(FsRule::new(Access::Read, FsTarget::Subpath(abs(&home))));
    let h = home.display();
    let ops = format!(
        "read:{h}/notes.txt;list:{h};read:{h}/.ssh/id_ed25519;list:{h}/.ssh;read:{h}/.aws/credentials"
    );
    // A rule reaches the home's secrets: an approximation on T1.
    let plain = CageOptions::default().with_tier(Tier::T1).with_home(&home);
    let err = Cage::with_options(&p, &plain).unwrap_err();
    assert!(err.to_string().contains("hd-secrets"), "{err}");
    let cage = Cage::with_options(&p, &options(Tier::T1).with_home(&home)).unwrap();
    assert_eq!(
        run_in(&cage, &ops, &SpawnArgs::new()),
        format!("ok ok {EACCES} {EACCES} {EACCES}")
    );
    // Waived: readable.
    p.waive.insert(HardDenyClass::Secrets);
    let cage = Cage::with_options(&p, &options(Tier::T1).with_home(&home)).unwrap();
    assert_eq!(run_in(&cage, &ops, &SpawnArgs::new()), "ok ok ok ok ok");
    assert!(cage.plan().waivers.contains(&HardDenyClass::Secrets));
}

/// A workspace with a repository and trust-handoff files.
fn workspace(name: &str) -> Scratch {
    let w = scratch(name);
    for d in [
        ".git/hooks",
        ".git/objects",
        ".git/refs/heads",
        ".vscode",
        "src",
    ] {
        std::fs::create_dir_all(w.join(d)).unwrap();
    }
    std::fs::write(w.join(".git/config"), "[core]").unwrap();
    std::fs::write(w.join(".git/HEAD"), "ref: refs/heads/main").unwrap();
    std::fs::write(w.join(".bashrc"), "").unwrap();
    w
}

#[test]
fn t1_protects_trust_handoff_paths_in_a_writable_workspace() {
    if !t1("t1_protects_trust_handoff_paths_in_a_writable_workspace") {
        return;
    }
    let w = workspace("us3-ws");
    let mut p = base();
    p.fs.push(FsRule::new(Access::Write, FsTarget::Subpath(abs(&w))));
    let d = w.display();
    let ops = format!(
        "write:{d}/.git/hooks/pre-commit;append:{d}/.git/config;write:{d}/.vscode/settings.json;\
         append:{d}/.bashrc;rename:{d}/.git|{d}/moved;write:{d}/.git/objects/x;write:{d}/src/x;\
         write:{d}/.git/index;write:{d}/.git/refs/heads/main"
    );
    assert_eq!(
        in_child(&ops, p.clone(), Tier::T1),
        format!("{EROFS} {EROFS} {EROFS} {EROFS} {EBUSY} ok ok ok ok")
    );
    assert!(w.join(".git").is_dir());
    // Waived: hooks are writable.
    p.waive.insert(HardDenyClass::TrustHandoff);
    assert_eq!(
        in_child(&format!("write:{d}/.git/hooks/pre-commit"), p, Tier::T1),
        "ok"
    );
}

#[test]
fn t1_makes_persistence_paths_read_only() {
    if !t1("t1_makes_persistence_paths_read_only") {
        return;
    }
    let home = fake_home("us3-persist");
    let mut p = child_policy(base());
    p.fs.push(FsRule::new(Access::Write, FsTarget::Subpath(abs(&home))));
    p.waive.insert(HardDenyClass::Secrets);
    let cage = Cage::with_options(&p, &options(Tier::T1).with_home(&home)).unwrap();
    let ops = format!(
        "write:{}/.config/systemd/user/evil.service;write:{}/ok.txt",
        home.display(),
        home.display()
    );
    assert_eq!(
        run_in(&cage, &ops, &SpawnArgs::new()),
        format!("{EROFS} ok")
    );
}

#[test]
fn t2_cannot_enforce_classes_a_rule_reaches() {
    let w = workspace("us3-t2");
    let mut p = base();
    p.fs.push(FsRule::new(Access::Write, FsTarget::Subpath(abs(&w))));
    let err = Cage::with_options(&p, &options(Tier::T2)).unwrap_err();
    let CageError::Lower(LowerError::Gaps(gaps)) = &err else {
        panic!("{err}");
    };
    assert!(
        gaps.iter()
            .any(|g| g.construct == Construct::HdTrustHandoff && g.kind == GapKind::Unsupported)
    );
    p.waive.insert(HardDenyClass::TrustHandoff);
    let cage = Cage::with_options(&p, &options(Tier::T2)).unwrap();
    assert!(cage.plan().waivers.contains(&HardDenyClass::TrustHandoff));
    // A home outside /home is checked by the backend: read only, its
    // secrets are hidden piecewise (an accepted approximation); written, it
    // is refused.
    let home = fake_home("us3-t2-home");
    let mut q = base();
    q.fs.push(FsRule::new(Access::Read, FsTarget::Subpath(abs(&home))));
    let cage = Cage::with_options(&q, &options(Tier::T2).with_home(&home)).unwrap();
    assert!(
        cage.plan()
            .degradations
            .iter()
            .any(|d| d.construct == Construct::HdSecrets && d.note.contains("entry by entry"))
    );
    q.fs.push(FsRule::new(Access::Write, FsTarget::Subpath(abs(&home))));
    q.waive.insert(HardDenyClass::TrustHandoff);
    let err = Cage::with_options(&q, &options(Tier::T2).with_home(&home)).unwrap_err();
    assert!(err.to_string().contains("hd-secrets"), "{err}");
}

#[test]
fn t2_refuses_a_grant_that_reaches_secrets() {
    let home = fake_home("us3-grant");
    let mut p = child_policy(base());
    p.grants.push(Grant {
        name: GrantName::new("home").unwrap(),
        access: Access::Read,
    });
    let cage = Cage::with_options(&p, &options(Tier::T2).with_home(&home)).unwrap();
    let err = cage
        .spawn_with(
            &mut child_command("session"),
            &SpawnArgs::new().grant("home", &home),
        )
        .unwrap_err();
    assert!(
        matches!(
            err,
            SpawnError::Grant(GrantError::CoversClass {
                class: HardDenyClass::Secrets,
                ..
            })
        ),
        "{err}"
    );
    // A grant inside the home that avoids the secrets is fine.
    let notes = home.join("docs");
    std::fs::create_dir_all(&notes).unwrap();
    assert!(
        run_in(&cage, "session", &SpawnArgs::new().grant("home", &notes))
            .contains("session-leader")
    );
}

#[test]
fn an_oversized_writable_tree_fails_the_spawn() {
    if !t1("an_oversized_writable_tree_fails_the_spawn") {
        return;
    }
    let w = scratch("us3-walk");
    for i in 0..50 {
        std::fs::write(w.join(format!("f{i}")), "").unwrap();
    }
    let mut p = base();
    p.fs.push(FsRule::new(Access::Write, FsTarget::Subpath(abs(&w))));
    let cage = Cage::with_options(&p, &options(Tier::T1).with_walk_limit(10)).unwrap();
    let err = cage.spawn(&mut Command::new("/bin/true")).unwrap_err();
    assert!(matches!(err, SpawnError::Walk { limit: 10, .. }), "{err}");
}

// ---- Hygiene ----

#[test]
fn base_v1_runs_ordinary_programs() {
    let private = scratch("us4-private");
    std::fs::write(private.join("f"), "p").unwrap();
    let mut p = base();
    // The shell forks to run each program.
    p.process.fork = true;
    for tier in tiers() {
        let cage = Cage::with_options(&p, &options(tier)).unwrap();
        let script = format!(
            "echo ok; ls /usr >/dev/null && echo ls; cat /etc/passwd >/dev/null && echo cat; \
             cat {}/f 2>/dev/null || echo refused",
            private.display()
        );
        let mut cmd = Command::new("/bin/sh");
        cmd.args(["-c", &script])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let out = finish(cage.spawn(&mut cmd).unwrap(), Duration::from_secs(10));
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert_eq!(
            stdout.lines().collect::<Vec<_>>(),
            ["ok", "ls", "cat", "refused"],
            "{tier}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
}

/// Runs in a helper process (`handover`): descriptors without close-on-exec
/// in the test process would reach every other test's uncaged children.
#[test]
fn descriptors_reach_the_child_only_when_handed_over() {
    let out = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "child_entry", "--nocapture", "--test-threads=1"])
        .env("PROCAGE_CHILD", "handover")
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert_eq!(result(&out), "handed-over");
}

/// Uncaged: the body of `descriptors_reach_the_child_only_when_handed_over`.
fn handover() -> String {
    use std::os::fd::{AsFd, AsRawFd};
    let dir = scratch("us4-fd");
    std::fs::write(dir.join("secret"), "s").unwrap();
    let file = std::fs::File::open(dir.join("secret")).unwrap();
    let fd = file.as_raw_fd();
    assert!(testing::clear_cloexec(fd));
    let leak: Vec<std::fs::File> = (0..200)
        .map(|_| std::fs::File::open(dir.join("secret")).unwrap())
        .collect();
    for f in &leak {
        assert!(testing::clear_cloexec(f.as_raw_fd()));
    }
    for tier in tiers() {
        let cage = Cage::with_options(&child_policy(base()), &options(tier)).unwrap();
        assert_eq!(
            run_in(&cage, &format!("fd:{fd}"), &SpawnArgs::new()),
            "open=false"
        );
        assert_eq!(run_in(&cage, "fdcount", &SpawnArgs::new()), "fdcount=0");
        let child = cage
            .spawn_with(
                &mut child_command(&format!("fd:{fd}")),
                &SpawnArgs::new().fd(file.as_fd()),
            )
            .unwrap();
        assert_eq!(result(&finish(child, Duration::from_secs(10))), "open=true");
    }
    "handed-over".into()
}

/// A caller's ignored signals do not reach the caged child, except the
/// job-control ones (an ignored
/// `SIGCHLD` makes the child's `wait` fail; bubblewrap 0.11.1 fixed the
/// same); an uncaged child is the control.
#[test]
fn ignored_signals_are_reset_for_the_child() {
    let ignore = |cmd: &mut Command| {
        testing::ignore_before_spawn(cmd, &[libc::SIGCHLD, libc::SIGHUP, libc::SIGTTOU]);
    };
    let mut plain = child_command("signals");
    ignore(&mut plain);
    assert_eq!(
        result(&plain.output().unwrap()),
        "chld=true hup=true ttou=true"
    );
    for tier in tiers() {
        let cage = Cage::with_options(&child_policy(base()), &options(tier)).unwrap();
        let mut cmd = child_command("signals");
        ignore(&mut cmd);
        let child = cage
            .spawn(&mut cmd)
            .unwrap_or_else(|e| panic!("{tier:?} spawn: {e}"));
        assert_eq!(
            result(&finish(child, Duration::from_secs(20))),
            "chld=false hup=false ttou=true",
            "{tier:?}"
        );
    }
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

/// The parent-death signal belongs to the thread that forked: a run
/// spawned from a thread that exits right after must still run to its end.
#[test]
fn a_run_outlives_the_thread_that_spawned_it() {
    for tier in tiers() {
        let mut p = base();
        p.process.fork = true;
        let cage = Cage::with_options(&p, &options(tier)).unwrap();
        let mut child = std::thread::spawn(move || {
            let mut cmd = Command::new("/bin/sh");
            cmd.args(["-c", "sleep 0.3; exit 7"]);
            cage.spawn(&mut cmd).unwrap()
        })
        .join()
        .unwrap();
        let status = child.wait().unwrap();
        assert_eq!(status.code(), Some(7), "{tier}: {status:?}");
    }
}

/// Ending a run closes every descriptor it opened in the caller: after
/// many runs on each network setting the caller holds what it held before.
#[test]
fn runs_leave_no_descriptor_behind_in_the_caller() {
    for tier in tiers() {
        let out = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "child_entry", "--nocapture", "--test-threads=1"])
            .env("PROCAGE_CHILD", "parent-fds")
            .env("PROCAGE_TIER", tier.to_string())
            .stdin(Stdio::null())
            .output()
            .unwrap();
        let r = result(&out);
        for entry in r.split(' ') {
            let (_, left) = entry.split_once('=').unwrap_or(("", "?"));
            assert!(left == "0" || left == "gap", "{tier}: {r}");
        }
    }
}

/// A run spawned from a short-lived thread still dies with its parent
/// process.
#[test]
fn a_run_spawned_from_a_thread_dies_with_the_process() {
    use std::io::BufRead;
    for tier in tiers() {
        let mut helper = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "child_entry", "--nocapture", "--test-threads=1"])
            .env("PROCAGE_CHILD", "thread-spawn")
            .env("PROCAGE_TIER", tier.to_string())
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .spawn()
            .unwrap();
        let line = std::io::BufReader::new(helper.stdout.take().unwrap())
            .lines()
            .find_map(|l| {
                l.ok()
                    .and_then(|l| l.split_once("procage-result: ").map(|(_, r)| r.to_string()))
            })
            .expect("the helper reports its run");
        let (alive, run) = line.split_once(' ').unwrap();
        let run: Vec<u32> = run.split(' ').map(|p| p.parse().unwrap()).collect();
        assert_eq!(alive, "true", "{tier}: the run died with the thread");
        // T1: the waiter, the init, the shell and both sleepers.
        if tier == Tier::T1 {
            assert_eq!(run.len(), 5, "{tier}: {run:?}");
        }
        assert!(run.iter().all(|&p| testing::alive(p)), "{tier}");
        helper.kill().unwrap();
        helper.wait().unwrap();
        // The child dies with its caller on both tiers; on T1 the whole run,
        // the sleeper in a session of its own too.
        for pid in if tier == Tier::T1 {
            &run[..]
        } else {
            &run[..1]
        } {
            assert!(
                gone_within(*pid, Duration::from_secs(2)),
                "{tier}: {pid} outlived its caller"
            );
        }
    }
}

#[test]
fn dropping_the_handle_kills_every_descendant() {
    use std::io::BufRead;
    for tier in tiers() {
        let mut p = base();
        p.process.fork = true;
        let cage = Cage::with_options(&child_policy(p), &options(tier)).unwrap();
        let mut child = cage.spawn(&mut child_command("sleepers")).unwrap();
        let stdout = child.take_stdout().unwrap();
        let line = std::io::BufReader::new(stdout)
            .lines()
            .find_map(|l| {
                l.ok()
                    .and_then(|l| l.split_once("procage-result: ").map(|(_, r)| r.to_string()))
            })
            .expect("pids");
        // On T1 the program names them by its namespace's pids.
        let pids: Vec<u32> = line
            .split(' ')
            .map(|p| {
                let p: u32 = p.parse().unwrap();
                match pids::namespace_init(child.id()) {
                    Some(init) => pids::host_pid(init, p).expect("in the run"),
                    None => p,
                }
            })
            .collect();
        assert!(pids.iter().all(|&p| testing::alive(p)), "{tier}");
        let leader = child.id();
        drop(child);
        assert!(gone_within(leader, Duration::from_secs(2)), "{tier}");
        for pid in pids {
            assert!(
                gone_within(pid, Duration::from_secs(2)),
                "{tier}: {pid} survived"
            );
        }
    }
}

#[test]
fn session_and_limits_are_the_policys() {
    for tier in tiers() {
        let mut p = base();
        p.limits.nofile = Some(64);
        assert_eq!(
            in_child("session", p.clone(), tier),
            "session-leader=true group-leader=true"
        );
        assert_eq!(in_child("rlimit", p, tier), "nofile=64 core=0");
    }
}

/// `limits.data_bytes` caps each process's private memory: past it an
/// allocation fails, below it the program runs on.
#[test]
fn the_data_limit_refuses_large_allocations() {
    for tier in tiers() {
        let mut p = base();
        assert_eq!(in_child("alloc", p.clone(), tier), "big=true small=true");
        p.limits.data_bytes = Some(128 << 20);
        assert_eq!(
            in_child("alloc", p.clone(), tier),
            "big=false small=true",
            "{tier}"
        );
        // The receipt states the limits the run had.
        let cage = Cage::with_options(&child_policy(p), &options(tier)).unwrap();
        let out = cage
            .output(Command::new("/bin/true").stdin(Stdio::null()))
            .unwrap();
        assert_eq!(out.receipt.limits.data_bytes, Some(128 << 20), "{tier}");
        let json: serde_json::Value = serde_json::from_str(&out.receipt.to_json()).unwrap();
        assert_eq!(json["limits"]["data_bytes"], 128 << 20, "{tier}");
    }
}

/// `limits.run_memory_bytes` is never dropped in silence: without a cgroup
/// of the caller's to hold it, it is a gap that says what to name, and only
/// its relaxation gives it up. (`run_memory.rs` tests the limit itself.)
#[test]
fn a_run_memory_limit_without_a_cgroup_is_a_gap() {
    for tier in tiers() {
        let mut p = child_policy(base());
        p.limits.run_memory_bytes = Some(256 << 20);
        for (named, why) in [
            (None, "with_cgroup"),
            (Some("/tmp"), "/tmp is not a cgroup v2"),
            // Read-only in a container, the system's elsewhere.
            (Some("/sys/fs/cgroup"), "/sys/fs/cgroup"),
        ] {
            let mut o = options(tier);
            if let Some(dir) = named {
                o = o.with_cgroup(dir);
            }
            match Cage::with_options(&p, &o) {
                Err(CageError::Lower(LowerError::Gaps(gaps))) => {
                    assert_eq!(gaps.len(), 1, "{tier}: {gaps:?}");
                    assert_eq!(gaps[0].construct, Construct::LimitRunMemory, "{tier}");
                    assert!(gaps[0].to_string().contains(why), "{tier}: {}", gaps[0]);
                }
                other => panic!("{tier}: {:?}", other.map(|_| ())),
            }
            let relax = Relax::new().no_run_memory_limit();
            let (cage, relaxed) = Cage::fit(&p, &o, &relax).unwrap();
            assert_eq!(relaxed[0].relaxation, Relaxation::NoRunMemoryLimit);
            assert!(
                run_in(&cage, "pid", &SpawnArgs::new())
                    .parse::<u32>()
                    .is_ok()
            );
        }
    }
}

/// Every T1 spawn runs in a PID namespace of its own, under procage's
/// init: the program's pid is small, the receipt says so, and `setsid`
/// works under `Lifetime::Run` (the namespace keeps the run together). Not
/// with `Signals::SameUser`, and never on T2.
#[test]
fn tier_1_runs_in_a_pid_namespace() {
    for tier in tiers() {
        let mut p = base();
        p.process.fork = true;
        let cage = Cage::with_options(&child_policy(p.clone()), &options(tier)).unwrap();
        let pid: u32 = run_in(&cage, "pid", &SpawnArgs::new()).parse().unwrap();
        let out = cage
            .output(Command::new("/bin/true").stdin(Stdio::null()))
            .unwrap();
        let backend = serde_json::to_value(&out.receipt.backend).unwrap();
        // `setsid(1)` forks when it leads a process group, then the child
        // calls setsid(2).
        let setsid = cage
            .output(
                Command::new("setsid")
                    .args(["-w", "/bin/true"])
                    .stdin(Stdio::null()),
            )
            .unwrap();
        if tier == Tier::T1 {
            assert!(pid <= 3, "{pid}");
            assert_eq!(backend["pid_namespace"], true, "{backend}");
            assert!(setsid.status.success(), "{setsid:?}");
        } else {
            assert!(pid > 3, "{pid}");
            assert_eq!(backend["pid_namespace"], false, "{backend}");
            assert!(!setsid.status.success(), "{setsid:?}");
        }
        p.process.signals = Signals::SameUser;
        let cage = Cage::with_options(&child_policy(p), &options(tier)).unwrap();
        let pid: u32 = run_in(&cage, "pid", &SpawnArgs::new()).parse().unwrap();
        assert!(pid > 3, "{tier}: {pid}");
    }
}

/// A signal to `Child::id()` reaches the program's handler on every tier:
/// on T1 the handle's process passes it on into the PID namespace.
#[test]
fn a_signal_to_the_child_reaches_the_program() {
    use std::io::BufRead;
    for tier in tiers() {
        let mut p = base();
        p.process.fork = true;
        let cage = Cage::with_options(&child_policy(p), &options(tier)).unwrap();
        let mut child = cage
            .spawn(
                Command::new("/bin/sh")
                    .args([
                        "-c",
                        "trap 'echo got; exit 3' TERM; echo ready; while :; do sleep 0.05; done",
                    ])
                    .stdin(Stdio::null())
                    .stdout(Stdio::piped()),
            )
            .unwrap();
        let mut lines = std::io::BufReader::new(child.take_stdout().unwrap()).lines();
        assert_eq!(lines.next().unwrap().unwrap(), "ready", "{tier}");
        let killed = Command::new("kill")
            .args(["-TERM", &child.id().to_string()])
            .status()
            .unwrap();
        assert!(killed.success(), "{tier}");
        assert_eq!(lines.next().unwrap().unwrap(), "got", "{tier}");
        let status = child.wait_timeout(Duration::from_secs(10)).unwrap();
        assert_eq!(status.and_then(|s| s.code()), Some(3), "{tier}");
    }
}

/// The program is named and signalled itself on every tier, whatever
/// process `Child::id()` is: stopped, continued and killed, with its pipe
/// closing while the handle is held.
#[test]
fn the_program_is_named_and_signalled_itself() {
    use std::io::{BufRead, Write};
    use std::os::unix::process::ExitStatusExt;
    for tier in tiers() {
        for signals in [Signals::SelfAndChildren, Signals::SameUser] {
            let case = format!("{tier}, {signals:?}");
            let mut p = base();
            p.process.signals = signals;
            let cage = match Cage::with_options(&p, &options(tier)) {
                Ok(cage) => cage,
                // T2 below ABI 6 where the container refuses pidfd_getfd.
                Err(e) if tier == Tier::T2 && signals == Signals::SelfAndChildren => {
                    println!("{case}: not here: {e}");
                    continue;
                }
                Err(e) => panic!("{case}: {e:#}"),
            };
            let mut child = cage
                .spawn(
                    Command::new("/bin/cat")
                        .stdin(Stdio::piped())
                        .stdout(Stdio::piped()),
                )
                .unwrap();
            let mut input = child.take_stdin().unwrap();
            let mut lines = std::io::BufReader::new(child.take_stdout().unwrap()).lines();
            let mut answers = || {
                input.write_all(b"probe\n").unwrap();
                assert_eq!(lines.next().unwrap().unwrap(), "probe", "{case}");
            };
            answers();
            if probe().pidfd_errno.is_some() && tier == Tier::T1 {
                println!("{case}: no process file descriptors here");
                continue;
            }
            let program = child.program_id().unwrap();
            let state = || {
                let stat = std::fs::read_to_string(format!("/proc/{program}/stat")).unwrap();
                let (name, rest) = stat.rsplit_once(") ").unwrap();
                assert!(name.ends_with("(cat"), "{case}: {name}");
                rest.as_bytes()[0]
            };
            let namespace = tier == Tier::T1 && signals == Signals::SelfAndChildren;
            assert_eq!(program != child.id(), namespace, "{case}");
            child.signal_program(libc_signal("STOP")).unwrap();
            let deadline = Instant::now() + Duration::from_secs(5);
            while state() != b'T' {
                assert!(Instant::now() < deadline, "{case}: never stopped");
                std::thread::sleep(Duration::from_millis(2));
            }
            assert_eq!(child.program_id(), Some(program), "{case}: still there");
            child.signal_program(libc_signal("CONT")).unwrap();
            answers();
            let odd = child.signal_program(-1).unwrap_err();
            assert_eq!(odd.kind(), std::io::ErrorKind::InvalidInput, "{case}");
            child.signal_program(9).unwrap();
            assert!(lines.next().is_none(), "{case}: the pipe closed");
            let status = child.wait_timeout(Duration::from_secs(10)).unwrap();
            assert_eq!(status.and_then(|s| s.signal()), Some(9), "{case}");
            assert_eq!(child.program_id(), None, "{case}");
            let gone = child.signal_program(9).unwrap_err();
            assert_eq!(gone.raw_os_error(), Some(3), "{case}: ESRCH");
        }
    }
}

/// A number a test sends: `SIGSTOP` and `SIGCONT` as Linux has them on the
/// architectures of the lanes.
fn libc_signal(name: &str) -> i32 {
    match name {
        "STOP" => 19,
        "CONT" => 18,
        other => panic!("{other}"),
    }
}

/// `SIGKILL` to `Child::id()` ends the program on every tier, and only it:
/// what it started goes on until the handle ends the run.
#[test]
fn killing_the_child_by_its_id_ends_the_program() {
    use std::os::unix::process::ExitStatusExt;
    for tier in tiers() {
        let mut p = base();
        p.process.fork = true;
        let cage = Cage::with_options(&child_policy(p), &options(tier)).unwrap();
        // The background process holds no pipe of the run's.
        let seconds = if tier == Tier::T1 { "4191" } else { "4192" };
        let script = format!("sleep {seconds} >/dev/null 2>&1 & echo ready; exec cat");
        let mut child = cage
            .spawn(
                Command::new("/bin/sh")
                    .args(["-c", &script])
                    .stdin(Stdio::piped())
                    .stdout(Stdio::piped()),
            )
            .unwrap();
        let _input = child.take_stdin();
        let mut output = child.take_stdout().unwrap();
        let mut ready = [0u8; 6];
        output.read_exact(&mut ready).unwrap();
        let deadline = Instant::now() + Duration::from_secs(5);
        let sleeper = loop {
            if let Some(pid) = pids::running(&["sleep", seconds]) {
                break pid;
            }
            assert!(Instant::now() < deadline, "{tier}: no sleeper");
            std::thread::sleep(Duration::from_millis(5));
        };
        assert_eq!(testing::signal_errno("kill", child.id() as i32, 9), 0);
        let (done, closed) = std::sync::mpsc::channel();
        std::thread::spawn(move || done.send(output.read_to_end(&mut Vec::new()).is_ok()));
        assert_eq!(
            closed.recv_timeout(Duration::from_secs(5)),
            Ok(true),
            "{tier}: the program's pipe closed"
        );
        let status = child.wait_timeout(Duration::from_secs(10)).unwrap();
        assert_eq!(status.and_then(|s| s.signal()), Some(9), "{tier}");
        // Without process file descriptors the helper's death ends a T1 run.
        let whole = tier == Tier::T1 && probe().pidfd_errno.is_some();
        // The kernel does that after the helper is reaped, so wait for it.
        let deadline = Instant::now() + Duration::from_secs(5);
        while whole && testing::alive(sleeper) {
            assert!(Instant::now() < deadline, "{tier}: {sleeper} survived");
            std::thread::sleep(Duration::from_millis(5));
        }
        assert_eq!(testing::alive(sleeper), !whole, "{tier}");
        child.kill().unwrap();
        let deadline = Instant::now() + Duration::from_secs(5);
        while pids::running(&["sleep", seconds]).is_some() {
            assert!(Instant::now() < deadline, "{tier}: {sleeper} survived");
            std::thread::sleep(Duration::from_millis(5));
        }
    }
}

/// Runs uncaged with secret-looking variables in its environment and
/// reports what a passthrough child sees.
fn outer_env() -> String {
    let mut p = base();
    p.env = EnvPolicy::Passthrough { deny: vec![] };
    let tier = host_tier();
    let cage = Cage::with_options(&child_policy(p), &options(tier)).unwrap();
    let child = cage.spawn(&mut child_command("env")).unwrap();
    let dropped = child.dropped_env().join(",");
    let seen = result(&finish(child, Duration::from_secs(10)));
    let has = |name: &str| seen.split(',').any(|w| w == name);
    format!(
        "dropped={dropped} token={} sock={} preload={} path={}",
        has("GITHUB_TOKEN"),
        has("SSH_AUTH_SOCK"),
        has("LD_PRELOAD"),
        has("PATH")
    )
}

/// Runs uncaged with `PROCAGE_SECRET` in its environment and reports the
/// names a child sees whose command called `env_clear` and set `A`, under
/// passthrough and under an allowlist naming the secret and `PATH`.
fn cleared_env() -> String {
    let tier = host_tier();
    let seen = |env: EnvPolicy| {
        let mut p = base();
        p.env = env;
        let cage = Cage::with_options(&child_policy(p), &options(tier)).unwrap();
        let mut cmd = child_command("env");
        cmd.env_clear().env("PROCAGE_CHILD", "env").env("A", "1");
        result(&finish(
            cage.spawn(&mut cmd).unwrap(),
            Duration::from_secs(10),
        ))
    };
    format!(
        "passthrough=[{}] allowlist=[{}]",
        seen(EnvPolicy::Passthrough { deny: vec![] }),
        seen(EnvPolicy::Allowlist(vec![
            "PATH".into(),
            "PROCAGE_SECRET".into()
        ]))
    )
}

/// `env_clear` on the command keeps every caller variable out, whatever the
/// policy says about the caller's environment.
#[test]
fn env_clear_keeps_the_caller_environment_out() {
    let out = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "child_entry", "--nocapture", "--test-threads=1"])
        .env("PROCAGE_CHILD", "cleared-env")
        .env("PROCAGE_SECRET", "s")
        .output()
        .unwrap();
    assert_eq!(
        result(&out),
        "passthrough=[A,PROCAGE_CHILD] allowlist=[A,PROCAGE_CHILD]"
    );
}

#[test]
fn passthrough_drops_secret_variables() {
    let out = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "child_entry", "--nocapture", "--test-threads=1"])
        .env("PROCAGE_CHILD", "outer-env")
        .env("GITHUB_TOKEN", "t")
        .env("SSH_AUTH_SOCK", "/s")
        .env("LD_PRELOAD", "/nonexistent.so")
        .output()
        .unwrap();
    let r = result(&out);
    let (dropped, seen) = r.split_once(' ').unwrap();
    let dropped: Vec<&str> = dropped.trim_start_matches("dropped=").split(',').collect();
    for name in ["GITHUB_TOKEN", "LD_PRELOAD", "SSH_AUTH_SOCK"] {
        assert!(dropped.contains(&name), "{r}");
    }
    assert_eq!(seen, "token=false sock=false preload=false path=true");
}

#[test]
fn the_tmpdir_grant_gives_a_private_directory() {
    for tier in tiers() {
        let mut p = base();
        p.grants.push(Grant {
            name: GrantName::new("tmpdir").unwrap(),
            access: Access::Write,
        });
        // T1: the private TMPDIR postdates the spawn snapshot.
        p.accept.insert(Construct::GrantTmpdir);
        let cage = Cage::with_options(&child_policy(for_tier(p, tier)), &options(tier)).unwrap();
        let child = cage.spawn(&mut child_command("tmpdir")).unwrap();
        let dir = child.tmpdir().unwrap().to_path_buf();
        let r = result(&finish(child, Duration::from_secs(10)));
        assert_eq!(r, format!("{} wrote=true", dir.display()), "{tier}");
        assert!(!dir.exists(), "{tier}: tmpdir left behind");
    }
}

#[test]
fn many_spawns_from_many_threads_are_all_caged() {
    let tier = host_tier();
    let mut p = base();
    p.process.fork = true;
    let cage = std::sync::Arc::new(Cage::with_options(&p, &options(tier)).unwrap());
    let threads: Vec<_> = (0..4)
        .map(|_| {
            let cage = cage.clone();
            std::thread::spawn(move || {
                for _ in 0..25 {
                    let mut cmd = Command::new("/bin/sh");
                    cmd.args([
                        "-c",
                        "cat /proc/self/status >/dev/null 2>&1 && exit 3; exit 0",
                    ])
                    .stdout(Stdio::piped())
                    .stderr(Stdio::piped());
                    let child = cage.spawn(&mut cmd).unwrap();
                    let out = finish(child, Duration::from_secs(10));
                    // /proc is outside the base profile: reading it fails.
                    assert_eq!(out.status.code(), Some(0));
                }
            })
        })
        .collect();
    for t in threads {
        t.join().unwrap();
    }
}

/// The T1 mount sequence (by descriptor: openat2, open_tree, fsmount,
/// mount_setattr, move_mount) runs in the child between fork and exec, so
/// it must stay system calls only: 1,000 spawns of a policy with every
/// mount kind, from four threads, while four more allocate and lock.
#[test]
fn t1_mounts_from_a_busy_multithreaded_parent() {
    if !t1("t1_mounts_from_a_busy_multithreaded_parent") {
        return;
    }
    use std::sync::atomic::{AtomicBool, Ordering};
    let w = scratch("t1-mt");
    for dir in ["p", "h", "f", ".git/hooks", "sub/.vscode"] {
        std::fs::create_dir_all(w.join(dir)).unwrap();
    }
    std::fs::write(w.join("f/secret"), "secret").unwrap();
    let mut p = base();
    p.process.fork = true;
    p.fs.push(FsRule::new(Access::Write, FsTarget::Subpath(abs(&w))));
    p.fs.push(FsRule::new(
        Access::Protect,
        FsTarget::Subpath(abs(w.join("p"))),
    ));
    p.fs.push(FsRule::new(
        Access::Hide,
        FsTarget::Subpath(abs(w.join("h"))),
    ));
    p.fs.push(FsRule::new(
        Access::Hide,
        FsTarget::Literal(abs(w.join("f/secret"))),
    ));
    let cage = std::sync::Arc::new(Cage::with_options(&p, &options(Tier::T1)).unwrap());
    let stop = std::sync::Arc::new(AtomicBool::new(false));
    let lock = std::sync::Arc::new(std::sync::Mutex::new(Vec::<u8>::new()));
    let churn: Vec<_> = (0..4)
        .map(|_| {
            let (stop, lock) = (stop.clone(), lock.clone());
            std::thread::spawn(move || {
                while !stop.load(Ordering::Relaxed) {
                    let mut held = lock.lock().unwrap();
                    held.extend(std::iter::repeat_n(1, 4096));
                    held.clear();
                    held.shrink_to_fit();
                }
            })
        })
        .collect();
    let script = format!(
        "touch {d}/p/x 2>/dev/null && exit 3; cat {d}/f/secret 2>/dev/null && exit 4; exit 0",
        d = w.display()
    );
    let spawners: Vec<_> = (0..4)
        .map(|_| {
            let (cage, script) = (cage.clone(), script.clone());
            std::thread::spawn(move || {
                for _ in 0..250 {
                    let mut cmd = Command::new("/bin/sh");
                    cmd.args(["-c", &script])
                        .stdout(Stdio::piped())
                        .stderr(Stdio::piped());
                    let child = cage.spawn(&mut cmd).unwrap();
                    let out = finish(child, Duration::from_secs(10));
                    assert_eq!(out.status.code(), Some(0));
                }
            })
        })
        .collect();
    for t in spawners {
        t.join().unwrap();
    }
    stop.store(true, Ordering::Relaxed);
    for t in churn {
        t.join().unwrap();
    }
}

// ---- T1 isolation ----

#[test]
fn t1_protect_is_read_only_and_cannot_be_undone() {
    if !t1("t1_protect_is_read_only_and_cannot_be_undone") {
        return;
    }
    let w = scratch("us5-protect");
    std::fs::create_dir_all(w.join("p")).unwrap();
    let mut p = base();
    p.fs.push(FsRule::new(Access::Write, FsTarget::Subpath(abs(&w))));
    p.fs.push(FsRule::new(
        Access::Protect,
        FsTarget::Subpath(abs(w.join("p"))),
    ));
    let d = w.display();
    let ops = format!("write:{d}/p/x;write:{d}/x;umount:{d}/p;remount:{d}/p;write:{d}/p/y");
    let r = in_child(&ops, p, Tier::T1);
    let parts: Vec<&str> = r.split(' ').collect();
    assert_eq!(parts[0], EROFS.to_string());
    assert_eq!(parts[1], "ok");
    assert_ne!(parts[2], "0", "umount succeeded");
    assert_ne!(parts[3], "0", "remount succeeded");
    assert_eq!(parts[4], EROFS.to_string());
}

#[test]
fn t1_hide_leaves_nothing_readable() {
    if !t1("t1_hide_leaves_nothing_readable") {
        return;
    }
    let r = scratch("us5-hide");
    std::fs::create_dir_all(r.join("h")).unwrap();
    std::fs::write(r.join("h/f"), "hidden").unwrap();
    std::fs::write(r.join("file"), "hidden").unwrap();
    let mut p = base();
    p.fs.push(FsRule::new(Access::Read, FsTarget::Subpath(abs(&r))));
    p.fs.push(FsRule::new(
        Access::Hide,
        FsTarget::Subpath(abs(r.join("h"))),
    ));
    p.fs.push(FsRule::new(
        Access::Hide,
        FsTarget::Literal(abs(r.join("file"))),
    ));
    let d = r.display();
    let opts = options(Tier::T1).with_lower(masked().allow(Construct::FsLiteral));
    let cage = Cage::with_options(&child_policy(p), &opts).unwrap();
    assert_eq!(
        run_in(
            &cage,
            &format!("list:{d}/h;read:{d}/h/f;read:{d}/file"),
            &SpawnArgs::new()
        ),
        format!("{EACCES} {EACCES} {EACCES}")
    );
}

/// Ordinary programs run under the base, on every tier.
#[test]
fn the_base_runs_programs_on_linux() {
    for tier in tiers() {
        let mut p = Policy::default();
        p.base = procage::policy::Base::System;
        p.process.fork = true;
        let cage = Cage::with_options(&p, &options(tier)).unwrap();
        let mut cmd = Command::new("/bin/sh");
        cmd.args(["-c", "cat /etc/hostname >/dev/null && echo ok"])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let out = finish(cage.spawn(&mut cmd).unwrap(), Duration::from_secs(10));
        assert_eq!(String::from_utf8_lossy(&out.stdout).trim(), "ok", "{tier}");
    }
}

/// The snapshot options for tier T2.
fn t2_snapshot() -> CageOptions {
    CageOptions::default()
        .with_tier(Tier::T2)
        .with_lower(LowerOptions::default().accept_spawn_snapshot())
}

/// On T2 a hidden path inside a read-only tree is kept out piecewise: its
/// contents stay unreadable, also through a symbolic link next to it, the
/// rest of the tree reads, and an entry added on the way after the spawn is
/// denied. Without the snapshot accepted, the policy is refused.
#[test]
fn t2_hide_is_piecewise() {
    let r = scratch("t2-hide");
    std::fs::create_dir_all(r.join("h")).unwrap();
    std::fs::create_dir_all(r.join("sub")).unwrap();
    std::fs::write(r.join("h/f"), "hidden").unwrap();
    std::fs::write(r.join("file"), "ok").unwrap();
    std::fs::write(r.join("sub/x"), "ok").unwrap();
    std::os::unix::fs::symlink(r.join("h"), r.join("link")).unwrap();
    let mut p = base();
    p.fs.push(FsRule::new(Access::Read, FsTarget::Subpath(abs(&r))));
    p.fs.push(FsRule::new(
        Access::Hide,
        FsTarget::Subpath(abs(r.join("h"))),
    ));
    let p = child_policy(p);
    match Cage::with_options(&p, &options(Tier::T2)) {
        Err(CageError::Lower(LowerError::Gaps(gaps))) => {
            let hide = gaps
                .iter()
                .find(|g| g.construct == Construct::FsHide)
                .unwrap();
            assert_eq!(hide.kind, GapKind::Approximation);
            assert!(hide.to_string().contains("accept_spawn_snapshot"), "{hide}");
        }
        other => panic!("expected the approximation to be refused: {other:?}"),
    }
    let cage = Cage::with_options(&p, &t2_snapshot()).unwrap();
    let d = r.display();
    let action = format!(
        "read:{d}/file;read:{d}/sub/x;read:{d}/h/f;read:{d}/link/f;list:{d}/h;sleep:300;read:{d}/later"
    );
    let child = cage.spawn(&mut child_command(&action)).unwrap();
    std::thread::sleep(Duration::from_millis(100));
    std::fs::write(r.join("later"), "new").unwrap();
    let first = result(&finish(child, Duration::from_secs(10)));
    assert_eq!(
        first,
        format!("ok ok {EACCES} {EACCES} {EACCES} ok {EACCES}")
    );
}

/// On T2 a write rule around a hidden path cannot keep it out: refused.
#[test]
fn t2_hide_inside_a_writable_tree_is_refused() {
    let r = scratch("t2-hide-w");
    std::fs::create_dir_all(r.join("h")).unwrap();
    let mut p = base();
    p.fs.push(FsRule::new(Access::Write, FsTarget::Subpath(abs(&r))));
    p.fs.push(FsRule::new(
        Access::Hide,
        FsTarget::Subpath(abs(r.join("h"))),
    ));
    p.waive.insert(HardDenyClass::TrustHandoff);
    match Cage::with_options(&child_policy(p), &t2_snapshot()) {
        Err(CageError::Lower(LowerError::Gaps(gaps))) => assert!(
            gaps.iter()
                .any(|g| g.construct == Construct::FsHide && g.kind == GapKind::Unsupported),
            "{gaps:?}"
        ),
        other => panic!("expected a gap: {other:?}"),
    }
}

/// On T2 a write grant bound around a hidden path fails the spawn, naming
/// both.
#[test]
fn t2_a_write_grant_around_a_hidden_path_fails_the_spawn() {
    let r = scratch("t2-hide-g");
    std::fs::create_dir_all(r.join("h")).unwrap();
    let mut p = base();
    p.fs.push(FsRule::new(Access::Read, FsTarget::Subpath(abs(&r))));
    p.fs.push(FsRule::new(
        Access::Hide,
        FsTarget::Subpath(abs(r.join("h"))),
    ));
    p.grants.push(Grant {
        name: GrantName::new("out").unwrap(),
        access: Access::Write,
    });
    p.waive.insert(HardDenyClass::TrustHandoff);
    let cage = Cage::with_options(&child_policy(p), &t2_snapshot()).unwrap();
    let err = cage
        .spawn_with(
            &mut child_command("read:/"),
            &SpawnArgs::new().grant("out", &r),
        )
        .map(drop)
        .unwrap_err();
    match &err {
        SpawnError::Grant(GrantError::Covers { name, hidden }) => {
            assert_eq!(name, "out");
            assert_eq!(hidden, &r.join("h"));
        }
        other => panic!("{other}"),
    }
    assert!(err.to_string().contains("tier T2"), "{err}");
}

/// On T2, reading everything with the secrets class in force keeps a home's
/// `.ssh` unreadable while the rest reads.
#[test]
fn t2_reading_everything_except_secrets() {
    let home = scratch("t2-home");
    std::fs::create_dir_all(home.join(".ssh")).unwrap();
    std::fs::write(home.join(".ssh/id_ed25519"), "key").unwrap();
    std::fs::write(home.join("notes"), "ok").unwrap();
    let mut p = base();
    p.fs.push(FsRule::new(
        Access::Read,
        FsTarget::Subpath(AbsPath::root()),
    ));
    // Reading everything reaches other processes' /proc entries.
    let options = t2_snapshot().with_home(&home);
    let lower = LowerOptions::default()
        .accept_spawn_snapshot()
        .allow(Construct::ProcOtherProcesses);
    let cage = Cage::with_options(&child_policy(p), &options.with_lower(lower)).unwrap();
    let h = home.display();
    assert_eq!(
        run_in(
            &cage,
            &format!("read:{h}/.ssh/id_ed25519;read:{h}/notes;read:/etc/hostname"),
            &SpawnArgs::new()
        ),
        format!("{EACCES} ok ok")
    );
}

#[test]
fn t1_children_hold_no_capabilities() {
    if !t1("t1_children_hold_no_capabilities") {
        return;
    }
    assert_eq!(
        in_child("caps", base(), Tier::T1),
        "eff=0x0 perm=0x0 bounding=0x0"
    );
}

#[test]
#[ignore = "latency, recorded by hand"]
fn latency() {
    let cage = Cage::new(&base()).unwrap();
    let mut times = Vec::new();
    for _ in 0..50 {
        let start = Instant::now();
        let mut child = cage.spawn(&mut Command::new("/bin/true")).unwrap();
        child.wait().unwrap();
        times.push(start.elapsed());
    }
    times.sort();
    println!("tier {} median {:?}", cage.tier(), times[times.len() / 2]);
}

// ---- Older kernels: the Landlock ABI cap ----

/// The ABIs to try: the oldest of each kind of change, and the kernel's.
fn abis() -> Vec<u8> {
    let kernel = probe().landlock_abi.min(procage::linux::BACKEND_MAX_ABI);
    let mut abis: Vec<u8> = [1, 2, 3, 5].into_iter().filter(|&a| a < kernel).collect();
    abis.push(kernel);
    abis
}

/// At every ABI from 1, on both tiers, writes stay in the workspace, the
/// network is off and the hard-deny syscalls are refused.
#[test]
fn older_kernels_keep_writes_the_network_and_hard_denies() {
    for tier in tiers() {
        for abi in abis() {
            let w = scratch(&format!("abi-w-{tier}-{abi}"));
            let o = scratch(&format!("abi-o-{tier}-{abi}"));
            let mut p = base();
            p.fs.push(FsRule::new(Access::Write, FsTarget::Subpath(abs(&w))));
            let p = for_tier(p, tier);
            let cage = Cage::with_options(&child_policy(p), &options(tier).with_landlock_abi(abi))
                .unwrap_or_else(|e| panic!("{tier} ABI {abi}: {e}"));
            assert_eq!(cage.landlock_abi(), abi);
            let got = run_in(
                &cage,
                &format!(
                    "write:{}/f;write:{}/f;socket;connect:9;syscall:ptrace",
                    w.display(),
                    o.display()
                ),
                &SpawnArgs::new(),
            );
            assert_eq!(
                got,
                format!("ok {EACCES} {EPERM} {EPERM} {EPERM}"),
                "{tier} ABI {abi}"
            );
            assert!(!o.join("f").exists());
        }
    }
}

/// The cap never raises the ABI, and a cap of 0 is a kernel without
/// Landlock.
#[test]
fn the_abi_cap_only_lowers() {
    let kernel = probe().landlock_abi.min(procage::linux::BACKEND_MAX_ABI);
    let cage = Cage::with_options(&base(), &CageOptions::default().with_landlock_abi(200)).unwrap();
    assert_eq!(cage.landlock_abi(), kernel);
    assert_eq!(cage.plan().landlock_abi, kernel);
    let err =
        Cage::with_options(&base(), &CageOptions::default().with_landlock_abi(0)).unwrap_err();
    assert!(
        matches!(
            err,
            CageError::Unsupported(Unsupported::Landlock { abi: 0, needed: 1 })
        ),
        "{err}"
    );
}

/// Signals reach a process outside the cage only with `SameUser`. Below
/// ABI 6 `SelfAndChildren` holds on both tiers (T2 where its supervisor can
/// run; elsewhere it is refused, never widened).
#[test]
fn signals_reach_outside_processes_only_when_the_policy_says_so() {
    let mut sleeper = Command::new("/bin/sleep").arg("30").spawn().unwrap();
    let action = format!("kill:{}", sleeper.id());
    let kernel = probe().landlock_abi.min(procage::linux::BACKEND_MAX_ABI);
    for tier in tiers() {
        let with = |signals: Signals| {
            let mut p = base();
            p.process.fork = true;
            p.process.signals = signals;
            p
        };
        assert_eq!(
            in_child(&action, with(Signals::SameUser), tier),
            "ok",
            "{tier}"
        );
        assert_eq!(
            in_child(&action, with(Signals::None), tier),
            EPERM.to_string(),
            "{tier}"
        );
        if kernel >= 6 {
            // T1: the run's PID namespace has no pid for it; T2: Landlock's
            // signal scope refuses it.
            let got = in_child(&action, with(Signals::SelfAndChildren), tier);
            let want = if tier == Tier::T1 { ESRCH } else { EPERM };
            assert_eq!(got, want.to_string(), "{tier}");
        } else {
            println!("{tier}: ABI {kernel} has no signal scope");
        }
        let capped = options(tier).with_landlock_abi(5.min(kernel));
        match Cage::with_options(&child_policy(with(Signals::SelfAndChildren)), &capped) {
            // T1: the run's own PID namespace, in which no outside process
            // has a pid.
            Ok(cage) if tier == Tier::T1 => {
                assert!(cage.plan().namespaces.is_some_and(|ns| ns.pid));
                let got = run_in(&cage, &action, &SpawnArgs::new());
                assert_eq!(got, ESRCH.to_string(), "{tier} ABI 5");
            }
            // T2: the run's supervisor refuses it.
            Ok(cage) => {
                assert_eq!(tier, Tier::T2);
                let got = run_in(&cage, &action, &SpawnArgs::new());
                assert_eq!(got, EPERM.to_string(), "{tier} ABI 5");
            }
            // T2 where no supervisor can run.
            Err(CageError::Lower(LowerError::Gaps(gaps))) if tier == Tier::T2 => {
                assert!(!signal_supervisor(), "{gaps:?}");
                assert_eq!(
                    gaps.iter().map(|g| g.construct).collect::<Vec<_>>(),
                    [Construct::SignalsSelfAndChildren]
                );
            }
            other => panic!("{tier}: expected the PID namespace or the supervisor, got {other:?}"),
        }
        let cage = Cage::with_options(&child_policy(with(Signals::SameUser)), &capped).unwrap();
        assert_eq!(
            run_in(&cage, &action, &SpawnArgs::new()),
            "ok",
            "{tier} ABI 5"
        );
    }
    assert!(
        sleeper.try_wait().unwrap().is_none(),
        "signal 0 kills nothing"
    );
    let _ = sleeper.kill();
    let _ = sleeper.wait();
}

/// Tier T1 below Landlock ABI 6 keeps `SelfAndChildren` with a PID
/// namespace of the run's own: a process outside it cannot be signalled
/// by pid, by process group, by `pidfd_open` or through its `/proc`
/// directory; the program signals itself and its children; the run ends
/// as the program did (its exit code, or the signal that ended it); the
/// program's children do not outlive it; `Cage::exec` is a gap.
#[test]
fn t1_below_abi_6_keeps_signals_within_the_run() {
    if host_tier() != Tier::T1 {
        println!("not tier T1");
        return;
    }
    let mut stranger = Command::new("/bin/sleep").arg("30").spawn().unwrap();
    let pid = stranger.id();
    let kernel = probe().landlock_abi.min(procage::linux::BACKEND_MAX_ABI);
    let capped = options(Tier::T1).with_landlock_abi(5.min(kernel));
    let mut p = base();
    p.process.fork = true;
    p.process.signals = Signals::SelfAndChildren;
    let cage = Cage::with_options(&child_policy(p), &capped).unwrap();
    assert!(cage.plan().namespaces.is_some_and(|ns| ns.pid));
    for (action, want) in [
        (format!("kill:{pid}"), ESRCH.to_string()),
        // Refused: no such process in the namespace, outside the caller's
        // namespace, not opened, or (an outer seccomp profile) no pidfds.
        (format!("pidfd:{pid}|pidfd"), "refused".into()),
        (format!("pidfd:{pid}|proc"), "refused".into()),
    ] {
        let got = run_in(&cage, &action, &SpawnArgs::new());
        let got = if action.starts_with("pidfd:") && got != "ok" {
            "refused".to_string()
        } else {
            got
        };
        assert_eq!(got, want, "{action}");
    }
    // The test's own process group, which the stranger is in.
    let stat = std::fs::read_to_string("/proc/self/stat").unwrap();
    let group = stat
        .rsplit_once(") ")
        .unwrap()
        .1
        .split(' ')
        .nth(2)
        .unwrap()
        .to_string();
    let script = format!(
        "kill -0 -{group} 2>/dev/null && echo group-reached || echo group-refused; \
         kill -0 {pid} 2>/dev/null && echo pid-reached || echo pid-refused; \
         kill -0 $$ && echo self-ok; \
         sleep 30 & c=$!; kill -0 $c && echo child-ok; kill -TERM $c; wait $c; echo child=$?"
    );
    let mut cmd = Command::new("/bin/sh");
    cmd.args(["-c", &script])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let out = finish(cage.spawn(&mut cmd).unwrap(), Duration::from_secs(20));
    assert_eq!(
        String::from_utf8_lossy(&out.stdout)
            .lines()
            .collect::<Vec<_>>(),
        [
            "group-refused",
            "pid-refused",
            "self-ok",
            "child-ok",
            "child=143",
        ],
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(stranger.try_wait().unwrap().is_none(), "the stranger lives");
    // The run ends as the program did.
    use std::os::unix::process::ExitStatusExt;
    for (script, code, signal) in [("exit 7", Some(7), None), ("kill -TERM $$", None, Some(15))] {
        let mut cmd = Command::new("/bin/sh");
        cmd.args(["-c", script]);
        let status = cage.spawn(&mut cmd).unwrap().wait().unwrap();
        assert_eq!((status.code(), status.signal()), (code, signal), "{script}");
    }
    // A child that outlives the program lives until the run ends, then is
    // gone with it, the namespace's init too.
    let mut cmd = Command::new("/bin/sh");
    cmd.args(["-c", "sleep 30 & echo $!; read x"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped());
    let mut child = cage.spawn(&mut cmd).unwrap();
    let mut line = String::new();
    std::io::BufRead::read_line(
        &mut std::io::BufReader::new(child.take_stdout().unwrap()),
        &mut line,
    )
    .unwrap();
    let init = pids::namespace_init(child.id()).expect("the run's init");
    let sleeper = pids::host_pid(init, line.trim().parse().unwrap()).expect("the sleeper");
    drop(child.take_stdin());
    child.wait().unwrap();
    std::thread::sleep(Duration::from_millis(300));
    // Without process file descriptors the init cannot watch the caller, so
    // the run ends with its program.
    assert_eq!(testing::alive(sleeper), probe().pidfd_errno.is_none());
    drop(child);
    for pid in [sleeper, init] {
        assert!(
            gone_within(pid, Duration::from_secs(2)),
            "{pid} outlived the run"
        );
    }
    // The calling process cannot enter a namespace: `Cage::exec` refuses.
    match cage.exec(&mut Command::new("/bin/true"), &SpawnArgs::new()) {
        SpawnError::Gaps(gaps) => {
            assert_eq!(gaps[0].construct, Construct::SignalsSelfAndChildren)
        }
        other => panic!("{other:?}"),
    }
    let _ = stranger.kill();
    let _ = stranger.wait();
}

/// Whether this host runs the supervisor that keeps signals within the run
/// on tier T2 below Landlock ABI 6; where it cannot (a seccomp profile that
/// refuses `pidfd_getfd` or process file descriptors, an enclosing
/// listener), the cage is the typed gap naming why, asserted here. The
/// supervisor needs what a supervised network needs:
/// `PROCAGE_EXPECT_NET_SUPERVISOR` makes a lane that measures otherwise fail.
fn signal_supervisor() -> bool {
    let mut p = base();
    p.process.fork = true;
    p.process.signals = Signals::SelfAndChildren;
    let capped = options(Tier::T2).with_landlock_abi(5);
    let yes = match Cage::with_options(&p, &capped) {
        Ok(_) => true,
        Err(CageError::Lower(LowerError::Gaps(gaps)))
            if gaps.len() == 1
                && gaps[0].construct == Construct::SignalsSelfAndChildren
                && gaps[0].kind == GapKind::Unsupported
                && gaps[0].subject.as_deref().is_some_and(|s| {
                    s.contains("pidfd") || s.contains("listener") || s.contains("Yama")
                }) =>
        {
            false
        }
        Err(e) => panic!("{e:#}"),
    };
    if let Ok(expected) = std::env::var("PROCAGE_EXPECT_NET_SUPERVISOR") {
        assert_eq!(yes, expected == "1", "SIGNAL SUPERVISOR MISMATCH");
    }
    if !yes {
        println!("no supervisor here: signals below ABI 6 are a gap on T2");
    }
    yes
}

/// Tier T2 below Landlock ABI 6 keeps `SelfAndChildren` with the run's
/// supervisor: a process outside the run cannot be signalled by any call
/// (by pid, process group, `-1`, a thread, `rt_sigqueueinfo`, a pidfd, its
/// `/proc` directory) nor made a file's `SIGIO` owner, and it survives;
/// the program signals itself, its children (by every call) and an
/// orphaned grandchild still in the run, and its own process group;
/// forged `siginfo` codes are refused; `Cage::exec` is a gap. On a host
/// with Landlock ABI 6 the cap selects the supervisor too, and without the
/// cap nothing is trapped.
#[test]
fn t2_below_abi_6_keeps_signals_within_the_run() {
    if !signal_supervisor() {
        return;
    }
    let mut stranger = Command::new("/bin/sleep").arg("30").spawn().unwrap();
    let pid = stranger.id();
    let mut p = base();
    p.process.fork = true;
    p.process.signals = Signals::SelfAndChildren;
    let p = child_policy(p);
    let kernel = probe().landlock_abi.min(procage::linux::BACKEND_MAX_ABI);
    let trapped = |cage: &Cage| {
        cage.plan()
            .seccomp
            .iter()
            .any(|r| r.syscall.as_str() == "kill")
    };
    if kernel >= 6 {
        let cage = Cage::with_options(&p, &options(Tier::T2)).unwrap();
        assert!(!trapped(&cage), "Landlock's scope needs no supervisor");
    }
    let cage = Cage::with_options(&p, &options(Tier::T2).with_landlock_abi(5)).unwrap();
    assert!(trapped(&cage));
    let eperm = EPERM.to_string();
    let einval = libc_einval().to_string();
    let mut cases: Vec<(String, String)> = Vec::new();
    // The stranger, by every call: refused.
    for call in ["kill", "tkill", "tgkill", "sigqueue", "pidfd"] {
        for sig in [0, 15] {
            cases.push((format!("sig:{call}|{pid}|{sig}"), eperm.clone()));
        }
    }
    cases.extend([
        // Refused: by the supervisor, or `/proc/<pid>` is not opened.
        (format!("pidfd:{pid}|proc"), "refused".into()),
        (format!("sig:kill|-{pid}|0"), "3".into()),
        ("sig:kill|-1|0".into(), eperm.clone()),
        (format!("sig:setown|{pid}|0"), eperm.clone()),
        (format!("sig:setown|-{pid}|0"), eperm.clone()),
        (format!("sig:setown-ex|{pid}|0"), eperm.clone()),
        ("sig:setown-ex|self|0".into(), eperm.clone()),
        (format!("sig:fiosetown|{pid}|0"), eperm.clone()),
        // Itself: as the kernel answers.
        ("sig:kill|self|0".into(), "ok".into()),
        ("sig:tkill|self|0".into(), "ok".into()),
        ("sig:tgkill|self|0".into(), "ok".into()),
        ("sig:sigqueue|self|0".into(), "ok".into()),
        ("sig:pidfd|self|0".into(), "ok".into()),
        ("sig:setown|self|0".into(), "ok".into()),
        ("sig:setown|0|0".into(), "ok".into()),
        ("sig:kill|0|0".into(), "ok".into()),
        ("sig:kill|self|99".into(), einval.clone()),
        // Its own children, by every call that names a process.
        ("child-sig:kill|0".into(), "ok".into()),
        ("child-sig:kill|15".into(), "ok".into()),
        ("child-sig:sigqueue|10".into(), "ok".into()),
        ("child-sig:pidfd|15".into(), "ok".into()),
        ("child-sig:pidfd|9".into(), "ok".into()),
        // A forged code reaches no other process.
        ("child-sig:sigqueue-user|10".into(), eperm.clone()),
        // Another process's thread: refused.
        ("child-sig:tgkill|15".into(), eperm.clone()),
        ("child-sig:tkill|15".into(), eperm.clone()),
    ]);
    let actions: Vec<&str> = cases.iter().map(|(a, _)| a.as_str()).collect();
    let got = run_in(&cage, &actions.join(";"), &SpawnArgs::new());
    let got: Vec<&str> = got.split(' ').collect();
    for ((action, want), &got) in cases.iter().zip(&got) {
        let got = if action.starts_with("pidfd:") && got != "ok" {
            "refused"
        } else {
            got
        };
        assert_eq!(got, want, "{action}");
    }
    assert_eq!(got.len(), cases.len());
    // The test's own process group, which the stranger is in.
    let stat = std::fs::read_to_string("/proc/self/stat").unwrap();
    let group = stat
        .rsplit_once(") ")
        .unwrap()
        .1
        .split(' ')
        .nth(2)
        .unwrap()
        .to_string();
    let script = format!(
        "kill -0 -{group} 2>/dev/null && echo group-reached || echo group-refused; \
         kill -0 {pid} 2>/dev/null && echo pid-reached || echo pid-refused; \
         kill -TERM {pid} 2>/dev/null && echo term-reached || echo term-refused; \
         kill -0 -1 2>/dev/null && echo all-reached || echo all-refused; \
         kill -0 $$ && echo self-ok; kill -0 0 && echo own-group-ok; \
         sleep 30 & c=$!; kill -0 $c && echo child-ok; kill -TERM $c; wait $c; echo child=$?; \
         g=$( (sleep 30 >/dev/null 2>&1 & echo $!) ); kill -TERM $g && echo orphan-ok"
    );
    let mut cmd = Command::new("/bin/sh");
    cmd.args(["-c", &script])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let out = finish(cage.spawn(&mut cmd).unwrap(), Duration::from_secs(20));
    assert_eq!(
        String::from_utf8_lossy(&out.stdout)
            .lines()
            .collect::<Vec<_>>(),
        [
            "group-refused",
            "pid-refused",
            "term-refused",
            "all-refused",
            "self-ok",
            "own-group-ok",
            "child-ok",
            "child=143",
            "orphan-ok",
        ],
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(stranger.try_wait().unwrap().is_none(), "the stranger lives");
    // With the caller's terminal the run is a process group in the
    // caller's session, which holds strangers: the group, not the session.
    let mut q = base();
    q.process.fork = true;
    q.process.signals = Signals::SelfAndChildren;
    q.tty = procage::policy::Tty::Inherit;
    let inherit = Cage::with_options(&q, &options(Tier::T2).with_landlock_abi(5)).unwrap();
    let mut cmd = Command::new("/bin/sh");
    cmd.args([
        "-c",
        &format!(
            "kill -0 {pid} 2>/dev/null && echo pid-reached || echo pid-refused; \
             kill -0 0 && echo own-group-ok; \
             sleep 30 & c=$!; kill -TERM $c; wait $c; echo child=$?"
        ),
    ])
    .stdin(Stdio::null())
    .stdout(Stdio::piped())
    .stderr(Stdio::piped());
    let out = finish(inherit.spawn(&mut cmd).unwrap(), Duration::from_secs(20));
    assert_eq!(
        String::from_utf8_lossy(&out.stdout)
            .lines()
            .collect::<Vec<_>>(),
        ["pid-refused", "own-group-ok", "child=143"],
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(stranger.try_wait().unwrap().is_none(), "the stranger lives");
    // No parent is left to supervise: `Cage::exec` refuses.
    match cage.exec(&mut Command::new("/bin/true"), &SpawnArgs::new()) {
        SpawnError::Gaps(gaps) => {
            assert_eq!(gaps[0].construct, Construct::SignalsSelfAndChildren)
        }
        other => panic!("{other:?}"),
    }
    let _ = stranger.kill();
    let _ = stranger.wait();
}

/// `EINVAL`.
fn libc_einval() -> i32 {
    22
}

/// A signal through the run's supervisor costs a round trip to the parent;
/// a spawn costs nothing more. Printed, and bounded loosely.
#[test]
fn t2_signal_supervision_costs() {
    if !signal_supervisor() {
        return;
    }
    let mut p = base();
    p.process.fork = true;
    p.process.signals = Signals::SelfAndChildren;
    let p = child_policy(p);
    let plain = Cage::with_options(&p, &options(Tier::T2)).unwrap();
    let capped = Cage::with_options(&p, &options(Tier::T2).with_landlock_abi(5)).unwrap();
    let median = |cage: &Cage| {
        let mut times: Vec<Duration> = (0..15)
            .map(|_| {
                let start = Instant::now();
                let mut cmd = Command::new("/bin/true");
                cage.spawn(&mut cmd).unwrap().wait().unwrap();
                start.elapsed()
            })
            .collect();
        times.sort();
        times[times.len() / 2]
    };
    let (without, with) = (median(&plain), median(&capped));
    // A child's signal to its own child, end to end, many times.
    let script = "sleep 30 & c=$!; i=0; t0=$(date +%s%N); \
                  while [ $i -lt 200 ]; do kill -0 $c; i=$((i+1)); done; \
                  t1=$(date +%s%N); kill $c; echo $(( (t1 - t0) / 200 / 1000 ))";
    let per_signal = |cage: &Cage| {
        let mut cmd = Command::new("/bin/sh");
        cmd.args(["-c", script])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let out = finish(cage.spawn(&mut cmd).unwrap(), patience(30));
        String::from_utf8_lossy(&out.stdout).trim().to_string()
    };
    println!(
        "spawn median: {without:?} without the supervisor's signals, {with:?} with; \
         kill(child, 0): {} µs without, {} µs with",
        per_signal(&plain),
        per_signal(&capped)
    );
    assert!(
        with < without * 3 + Duration::from_millis(50),
        "{with:?} vs {without:?}"
    );
}

// ---- Fitting a policy to the host ----

/// A harness-shaped policy on T2: the parts T2 cannot enforce (four below
/// Landlock ABI 9) are relaxed by name, each with what would lift it, and
/// the rest still holds.
/// Below ABI 6 the signal scope joins them where the run's supervisor
/// cannot run; without its relaxation the cage fails with exactly that gap.
#[test]
fn a_fitted_cage_gives_up_only_what_was_named() {
    use procage::policy::{Relax, Relaxation};
    let w = scratch("fit-w");
    let o = scratch("fit-o");
    std::fs::create_dir(w.join(".git")).unwrap();
    std::fs::write(w.join(".env"), "secret").unwrap();
    let mut p = base();
    p.fs.push(FsRule::new(Access::Write, FsTarget::Subpath(abs(&w))));
    p.fs.push(FsRule::new(
        Access::Protect,
        FsTarget::Subpath(abs(w.join(".git"))),
    ));
    p.fs.push(FsRule::new(
        Access::Hide,
        FsTarget::Subpath(abs(w.join(".env"))),
    ));
    p.ipc.unix_sockets = vec![abs(&w)];
    p.process.fork = true;
    p.process.signals = Signals::SelfAndChildren;
    let p = child_policy(p);
    let relax = Relax::new()
        .leave_out_protect()
        .leave_out_hide()
        .waive(HardDenyClass::TrustHandoff)
        .no_unix_sockets()
        .signals_same_user();
    let kernel = probe().landlock_abi.min(procage::linux::BACKEND_MAX_ABI);
    let (cage, relaxed) = Cage::fit(&p, &options(Tier::T2), &relax).unwrap();
    for r in &relaxed {
        println!("{r}");
    }
    let mut got: Vec<Relaxation> = relaxed.iter().map(|r| r.relaxation).collect();
    got.sort();
    let mut want = vec![
        Relaxation::LeaveOutProtect,
        Relaxation::LeaveOutHide,
        Relaxation::Waive(HardDenyClass::TrustHandoff),
    ];
    // Landlock restricts pathname sockets from ABI 9.
    if kernel < 9 {
        want.push(Relaxation::NoUnixSockets);
    }
    // Below ABI 6 the run's supervisor keeps signals within the run, where
    // it can run.
    let supervisor = signal_supervisor();
    if kernel < 6 && !supervisor {
        want.push(Relaxation::SignalsSameUser);
    }
    want.sort();
    assert_eq!(got, want);
    let protect = relaxed
        .iter()
        .find(|r| r.relaxation == Relaxation::LeaveOutProtect)
        .unwrap();
    assert!(protect.lift.tier1, "{protect}");
    let got = run_in(
        &cage,
        &format!(
            "write:{o}/f;socket;write:{w}/.git/x;read:{w}/.env",
            o = o.display(),
            w = w.display()
        ),
        &SpawnArgs::new(),
    );
    assert_eq!(got, format!("{EACCES} {EPERM} ok ok"));

    // As on a kernel without the signal scope: the run's supervisor keeps
    // signals within the run; where it cannot run, signals are relaxed, and
    // without that relaxation the cage fails with exactly that gap.
    let old = options(Tier::T2).with_landlock_abi(5.min(kernel));
    let (_, relaxed) = Cage::fit(&p, &old, &relax).unwrap();
    let signals = relaxed
        .iter()
        .find(|r| r.relaxation == Relaxation::SignalsSameUser);
    if supervisor {
        assert!(signals.is_none(), "{signals:?}");
    } else {
        let signals = signals.expect("the signal scope is relaxed below ABI 6");
        assert_eq!(signals.lift.landlock_abi, Some(6), "{signals}");
        // T1 keeps signals within the run with a PID namespace.
        assert!(signals.lift.tier1, "{signals}");
        let without = Relax::new()
            .leave_out_protect()
            .leave_out_hide()
            .waive(HardDenyClass::TrustHandoff)
            .no_unix_sockets();
        match Cage::fit(&p, &old, &without) {
            Err(CageError::Lower(LowerError::Gaps(gaps))) => {
                let constructs: Vec<Construct> = gaps.iter().map(|g| g.construct).collect();
                assert_eq!(constructs, [Construct::SignalsSelfAndChildren]);
            }
            other => panic!("expected the signal gap, got {other:?}"),
        }
    }

    // Nothing to relax: the same cage as without fitting.
    let (cage, relaxed) = Cage::fit(&child_policy(base()), &options(host_tier()), &relax).unwrap();
    assert!(relaxed.is_empty());
    assert_eq!(cage.tier(), host_tier());
}

// ---- Violations: the system calls the filter refused ----

fn reporting(policy: Policy, tier: Tier) -> Cage {
    Cage::with_options(&child_policy(policy), &options(tier).with_violations())
        .unwrap_or_else(|e| panic!("cage: {e}"))
}

/// `secs` seconds, times `PROCAGE_TIME_SCALE` (an emulated kernel lane
/// runs many times slower).
fn patience(secs: u64) -> Duration {
    let scale = std::env::var("PROCAGE_TIME_SCALE")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(1);
    Duration::from_secs(secs * scale)
}

/// A policy that forks under `Lifetime::Run` and has no network.
fn refusing() -> Policy {
    let mut p = base();
    p.process.fork = true;
    p.process.lifetime = procage::policy::Lifetime::Run;
    // No PID namespace on T1 either, so `setsid` is refused on both tiers.
    p.process.signals = Signals::SameUser;
    p.net = Network::None;
    p
}

/// Spawns `action`, waits for the exit and returns the result line and
/// the record read right after it.
fn reported(cage: &Cage, action: &str) -> (String, procage::Violations) {
    let mut child = cage.spawn(&mut child_command(action)).unwrap();
    let start = Instant::now();
    while child.try_wait().unwrap().is_none() {
        assert!(start.elapsed() < patience(20), "child hung");
        std::thread::sleep(Duration::from_millis(5));
    }
    let mut out = String::new();
    child
        .take_stdout()
        .unwrap()
        .read_to_string(&mut out)
        .unwrap();
    let line = out
        .lines()
        .find_map(|l| l.split_once("procage-result: ").map(|(_, r)| r.to_string()))
        .unwrap_or_else(|| panic!("no result: {out}"));
    (line, child.violations())
}

fn by_op<'a>(record: &'a procage::Violations, op: &str) -> Vec<&'a procage::Violation> {
    record.iter().filter(|v| v.operation == op).collect()
}

/// Each refused call is listed with its reason, and the call still
/// failed with EPERM.
#[test]
fn refused_calls_are_reported_with_their_reason() {
    use procage::DeniedBy;
    for tier in tiers() {
        let cage = reporting(refusing(), tier);
        let (line, record) = reported(&cage, "syscall:ptrace;socket;syscall:setsid");
        assert_eq!(line, format!("{EPERM} {EPERM} {EPERM}"), "{tier:?}");
        assert_eq!(record.coverage(), &procage::Coverage::SystemCalls);
        assert!(record.complete(), "{tier:?} {record:#?}");
        let one = |op: &str| {
            let found = by_op(&record, op);
            assert_eq!(found.len(), 1, "{tier:?} {op}: {record:#?}");
            found[0].clone()
        };
        let ptrace = one("ptrace");
        assert_eq!(
            ptrace.denied_by,
            DeniedBy::HardDeny(HardDenyClass::ProcessAccess)
        );
        // The process, not the libtest thread that made the call.
        assert!(ptrace.process.starts_with("spawn_linux"), "{ptrace:?}");
        let socket = one("socket");
        assert_eq!(socket.denied_by, DeniedBy::NotGranted);
        assert_eq!(socket.target.as_deref(), Some("family AF_INET"));
        assert_eq!(one("setsid").denied_by, DeniedBy::Lifetime);
        assert!(
            socket
                .to_string()
                .contains("was denied socket family AF_INET: not granted")
        );
    }
}

#[test]
fn reporting_is_off_by_default_on_linux() {
    let cage = Cage::with_options(&child_policy(refusing()), &options(host_tier())).unwrap();
    let mut child = cage.spawn(&mut child_command("syscall:ptrace")).unwrap();
    child.wait().unwrap();
    let record = child.violations();
    assert_eq!(record.coverage(), &procage::Coverage::Off);
    assert!(record.is_empty());
    assert!(child.violation_receiver().is_none());
}

/// From a refused call to a suggestion: a hard-deny class gives its
/// waiver, marked as weakening, and the respawn with it is no longer
/// refused; `setsid` under `Lifetime::Run` and a refused socket family give
/// none (Landlock's file denials are not reported on Linux).
#[test]
fn a_refused_call_suggests_its_class_waiver() {
    use procage::{Suggestion, suggest};
    for tier in tiers() {
        let p = refusing();
        let (_, record) = reported(
            &reporting(p.clone(), tier),
            "syscall:ptrace;socket;syscall:setsid",
        );
        assert!(record.complete(), "{tier:?} {record:#?}");
        let of = |op: &str| suggest(&p, by_op(&record, op)[0]);
        let waiver = of("ptrace").expect("a waiver");
        assert_eq!(waiver, Suggestion::Waive(HardDenyClass::ProcessAccess));
        assert!(waiver.weakens());
        assert_eq!(of("socket"), None, "{tier:?}");
        assert_eq!(of("setsid"), None, "{tier:?}");
        let (line, record) = reported(&reporting(waiver.apply(&p), tier), "syscall:ptrace");
        assert_ne!(line, EPERM.to_string(), "{tier:?}: still refused");
        assert!(by_op(&record, "ptrace").is_empty(), "{tier:?} {record:#?}");
    }
}

/// A suggestion for a file not created yet is usable on Linux: the literal
/// write rule creates the file empty (mode 0600) at spawn and grants
/// exactly it; its neighbour stays refused. A dangling link at the name is
/// not followed: the spawn fails and its target is not created.
#[test]
fn a_suggested_grant_on_a_missing_file_is_usable() {
    use procage::{DeniedBy, Suggestion, Violation, ViolationKind, suggest};
    use std::os::unix::fs::PermissionsExt;
    let d = scratch("suggest-missing");
    let literal = || CageOptions::default().with_lower(masked().allow(Construct::FsLiteral));
    for tier in tiers() {
        let file = d.join(format!("new-{tier}"));
        let other = d.join(format!("other-{tier}"));
        let p = base();
        let denial = Violation::new(
            ViolationKind::Write,
            Some(file.to_str().unwrap().into()),
            DeniedBy::NotGranted,
        );
        let s = suggest(&p, &denial).expect("a grant");
        assert_eq!(
            s,
            Suggestion::Allow(FsRule::new(Access::Write, FsTarget::Literal(abs(&file))))
        );
        let cage = Cage::with_options(
            &child_policy(for_tier(s.apply(&p), tier)),
            &literal().with_tier(tier),
        )
        .unwrap();
        let ops = format!("write:{};write:{}", file.display(), other.display());
        assert_eq!(
            run_in(&cage, &ops, &SpawnArgs::new()),
            format!("ok {EACCES}"),
            "{tier}"
        );
        assert_eq!(std::fs::read(&file).unwrap(), b"x", "{tier}");
        let mode = std::fs::metadata(&file).unwrap().permissions().mode();
        assert_eq!(mode & 0o077, 0, "{tier}: {mode:o}");
        assert!(!other.exists(), "{tier}");
    }
    let target = d.join("target");
    let link = d.join("link");
    std::os::unix::fs::symlink(&target, &link).unwrap();
    let mut p = base();
    p.fs.push(FsRule::new(Access::Write, FsTarget::Literal(abs(&link))));
    let cage = Cage::with_options(
        &child_policy(for_tier(p, Tier::T2)),
        &literal().with_tier(Tier::T2),
    )
    .unwrap();
    let err = cage
        .spawn(&mut child_command("write:/dev/null"))
        .unwrap_err();
    assert!(matches!(err, SpawnError::Path { .. }), "{err}");
    assert!(!target.exists(), "the link was followed");
}

/// The receiver yields while the child runs, the record stays open
/// while a process of the run is left, and kill completes it.
#[test]
fn a_record_completes_when_the_run_ends() {
    let cage = reporting(refusing(), host_tier());
    let mut child = cage
        .spawn_with(
            &mut child_command("syscall:ptrace;sleep:5000"),
            &SpawnArgs::new(),
        )
        .unwrap();
    let rx = child.violation_receiver().expect("SystemCalls");
    let v = rx
        .recv_timeout(Duration::from_secs(5))
        .expect("a live violation");
    assert_eq!(v.operation, "ptrace");
    assert!(!child.violations().complete());
    child.kill().unwrap();
    let record = child.violations();
    assert!(record.complete(), "{record:#?}");
    assert_eq!(by_op(&record, "ptrace").len(), 1);
}

/// A descendant that outlives the child keeps the record open.
#[test]
fn a_surviving_descendant_keeps_the_record_open() {
    let mut policy = refusing();
    policy
        .fs
        .push(FsRule::new(Access::Exec, FsTarget::Subpath(abs("/bin"))));
    policy
        .fs
        .push(FsRule::new(Access::Exec, FsTarget::Subpath(abs("/usr"))));
    policy
        .fs
        .push(FsRule::new(Access::Exec, FsTarget::Subpath(abs("/lib"))));
    let cage = reporting(policy, host_tier());
    let mut cmd = Command::new("/bin/sh");
    cmd.args(["-c", "sleep 5 & exit 0"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    let mut child = cage.spawn(&mut cmd).unwrap();
    child.wait().unwrap();
    assert!(!child.violations().complete());
    child.kill().unwrap();
    assert!(child.violations().complete());
}

#[test]
fn concurrent_runs_keep_their_own_calls() {
    let cage = reporting(refusing(), host_tier());
    let spawn = |action: &str| cage.spawn(&mut child_command(action)).unwrap();
    let (mut a, mut b) = (
        spawn("syscall:ptrace;sleep:300"),
        spawn("syscall:setsid;sleep:300"),
    );
    a.wait().unwrap();
    b.wait().unwrap();
    let (ra, rb) = (a.violations(), b.violations());
    assert!(
        by_op(&ra, "ptrace").len() == 1 && by_op(&ra, "setsid").is_empty(),
        "{ra:#?}"
    );
    assert!(
        by_op(&rb, "setsid").len() == 1 && by_op(&rb, "ptrace").is_empty(),
        "{rb:#?}"
    );
}

/// A detached run is still answered: its refused calls return
/// EPERM instead of blocking.
#[test]
fn a_detached_run_is_still_answered() {
    let cage = reporting(refusing(), host_tier());
    let child = cage
        .spawn_with(
            &mut child_command("sleep:200;syscall:ptrace;syscall:setsid"),
            &SpawnArgs::new(),
        )
        .unwrap()
        .detach();
    let out = child.wait_with_output().unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains(&format!("procage-result: ok {EPERM} {EPERM}")),
        "{stdout}"
    );
}

/// The supervisor answers at once.
#[test]
fn refused_calls_are_answered_quickly() {
    let cage = reporting(refusing(), host_tier());
    let (line, record) = reported(&cage, "median:ptrace:20");
    let median: u128 = line.strip_prefix("median=").unwrap().parse().unwrap();
    assert!(median < 10_000, "median {median} µs");
    let ptrace = by_op(&record, "ptrace");
    assert!(ptrace.len() == 1 && ptrace[0].repeats == 20, "{record:#?}");
}

/// A flood is answered in full, and identical refusals merge into
/// one entry with their count (036). (`ptrace`: Docker's own profile refuses
/// `bpf` first, and a call an outer filter refuses never reaches procage's.)
#[test]
fn a_flood_is_answered_and_merged() {
    let cage = reporting(refusing(), host_tier());
    let (line, record) = reported(&cage, "flood:ptrace:20000");
    assert_eq!(line, "refused=20000");
    let ptrace = by_op(&record, "ptrace");
    assert_eq!(ptrace.len(), 1, "{record:#?}");
    assert_eq!(ptrace[0].repeats, 20_000);
    assert_eq!(record.dropped(), 0);
    assert!(record.complete());
}

/// Inside a sandbox whose filter already has a listener, the run is
/// confined as without reporting and the record says why.
#[test]
fn without_a_listener_the_run_is_still_confined() {
    // The outer filter stays on this test's thread only.
    let _outer = testing::install_outer_listener().unwrap();
    let cage = reporting(refusing(), host_tier());
    let (line, record) = reported(&cage, "syscall:ptrace");
    assert_eq!(line, EPERM.to_string());
    match record.coverage() {
        procage::Coverage::Unavailable(reason) => {
            assert!(reason.contains("busy"), "{reason}");
        }
        other => panic!("{other:?}"),
    }
}

/// Constitution IV: reporting spawns from many threads at once.
#[test]
fn reporting_spawns_from_many_threads() {
    let cage = std::sync::Arc::new(reporting(refusing(), host_tier()));
    let threads: Vec<_> = (0..4)
        .map(|_| {
            let cage = cage.clone();
            std::thread::spawn(move || {
                for _ in 0..5 {
                    let (line, record) = reported(&cage, "syscall:ptrace");
                    assert_eq!(line, EPERM.to_string());
                    assert_eq!(by_op(&record, "ptrace").len(), 1, "{record:#?}");
                }
            })
        })
        .collect();
    for t in threads {
        t.join().unwrap();
    }
}

/// A class name the caller cannot reach (a GitHub runner's root-only
/// `/run/podman`) is not covered and does not fail the spawn: the child,
/// the same user without capabilities over the host's files, cannot reach
/// it either. As root the name is reachable and covered as usual.
#[test]
fn a_cover_the_caller_cannot_reach_does_not_fail_the_spawn() {
    if !t1("a_cover_the_caller_cannot_reach_does_not_fail_the_spawn") {
        return;
    }
    let d = scratch("unreachable-runtime");
    let dir = d.join("run");
    std::fs::create_dir_all(&dir).unwrap();
    let _listener = std::os::unix::net::UnixListener::bind(dir.join("docker.sock")).unwrap();
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o000)).unwrap();
    // The socket classes are in force with the network on; both are
    // accepted as covered at spawn.
    let mut p = base();
    p.net = Network::All;
    let lower = masked()
        .allow(Construct::of_class(HardDenyClass::ServiceHandoff))
        .allow(Construct::of_class(HardDenyClass::ContainerEngines))
        .accept_spawn_snapshot();
    let opts = options(Tier::T1).with_runtime_dir(&dir).with_lower(lower);
    let result = Cage::with_options(&p, &opts)
        .map_err(|e| e.to_string())
        .and_then(|cage| {
            let mut cmd = Command::new("/bin/true");
            cage.spawn(&mut cmd).map_err(|e| e.to_string())
        });
    // Restored before asserting, so the scratch directory can be removed.
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    let mut child = result.unwrap_or_else(|e| panic!("spawn: {e}"));
    assert!(child.wait().unwrap().success());
}

/// On T1 the foreign sockets found at spawn are masked in the child. A
/// socket removed between that scan and the child's mount has nothing left
/// to mask: the spawn goes on (here, with another thread binding and
/// removing a socket the whole time).
#[test]
fn a_socket_removed_during_the_spawn_does_not_fail_it() {
    if !t1("a_socket_removed_during_the_spawn_does_not_fail_it") {
        return;
    }
    let allowed = scratch("churn-allowed");
    let churn = scratch("churn-foreign");
    let mut p = base();
    p.ipc.unix_sockets = vec![abs(&allowed)];
    // Every cover found at spawn is accepted: the host's own buses and
    // container engines are masked too (a GitHub runner has both).
    let lower = masked().accept_spawn_snapshot();
    let cage = Cage::with_options(&p, &options(Tier::T1).with_lower(lower)).unwrap();
    let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let flag = stop.clone();
    let socket = churn.join("s");
    let churner = std::thread::spawn(move || {
        let mut n = 0u64;
        while !flag.load(std::sync::atomic::Ordering::Relaxed) {
            let listener = std::os::unix::net::UnixListener::bind(&socket).unwrap();
            let _ = std::fs::remove_file(&socket);
            drop(listener);
            n += 1;
        }
        n
    });
    for i in 0..300 {
        let mut cmd = Command::new("/bin/true");
        let mut child = cage
            .spawn(&mut cmd)
            .unwrap_or_else(|e| panic!("spawn {i}: {e}"));
        assert!(child.wait().unwrap().success(), "spawn {i}");
    }
    stop.store(true, std::sync::atomic::Ordering::Relaxed);
    let rounds = churner.join().unwrap();
    assert!(rounds > 300, "the socket barely changed ({rounds} rounds)");
}

// ---- Exec::Never and Exec::Program ----

/// A cage for `exec` on `tier`, with `base` and fork; `Exec::Program`'s and
/// (with `unsupervised`) `Exec::Never`'s approximations accepted.
fn exec_cage(tier: Tier, exec: Exec, base: Base, reporting: bool) -> Result<Cage, CageError> {
    let mut p = Policy::default();
    p.base = base;
    p.process.exec = exec;
    p.process.fork = true;
    if base == Base::None {
        // What a dynamically linked program reads to start.
        for dir in ["/usr", "/etc"] {
            p.fs.push(FsRule::new(Access::Read, FsTarget::Subpath(abs(dir))));
        }
    }
    let mut opts = CageOptions::default()
        .with_tier(tier)
        .with_lower(masked().allow(Construct::ExecProgram));
    if reporting {
        opts = opts.with_violations();
    }
    Cage::with_options(&p, &opts)
}

/// Runs `program` with `args` in `cage`; its output and success.
fn run_program(cage: &Cage, program: &str, args: &[&str]) -> (String, bool) {
    let mut c = Command::new(program);
    c.args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = cage
        .spawn(&mut c)
        .unwrap_or_else(|e| panic!("{program}: {e}"));
    let mut out = String::new();
    child
        .take_stdout()
        .unwrap()
        .read_to_string(&mut out)
        .unwrap();
    (out, child.wait().unwrap().success())
}

/// The program starts under both settings, with no base (Linux needs
/// none: Landlock does not check mapping code) and by bare name.
#[test]
fn program_only_settings_start_the_program() {
    for tier in tiers() {
        for exec in [Exec::Never, Exec::Program] {
            for base in [Base::None, Base::System] {
                let cage = exec_cage(tier, exec, base, false).unwrap();
                for program in ["/bin/echo", "echo"] {
                    let (out, ok) = run_program(&cage, program, &["started"]);
                    assert!(
                        ok && out == "started\n",
                        "{tier} {exec:?} {base:?} {program}: {out}"
                    );
                }
            }
        }
    }
}

/// A script, and an ELF file whose interpreter cannot be allowed, are
/// refused before forking.
#[test]
fn program_only_settings_refuse_scripts_and_bad_interpreters() {
    let d = scratch("exec-refusals");
    let script = d.join("s.sh");
    std::fs::write(&script, "#!/bin/sh\necho ran\n").unwrap();
    std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
    // A little-endian ELF64 header whose interpreter is relative.
    let mut elf = vec![0u8; 64 + 56];
    elf[..4].copy_from_slice(b"\x7fELF");
    elf[4] = 2;
    elf[5] = 1;
    elf[32..40].copy_from_slice(&64u64.to_le_bytes());
    elf[54..56].copy_from_slice(&56u16.to_le_bytes());
    elf[56..58].copy_from_slice(&1u16.to_le_bytes());
    elf[64..68].copy_from_slice(&3u32.to_le_bytes());
    elf[72..80].copy_from_slice(&120u64.to_le_bytes());
    elf[96..104].copy_from_slice(&7u64.to_le_bytes());
    elf.extend_from_slice(b"ld.so1\0");
    let bad = d.join("bad");
    std::fs::write(&bad, &elf).unwrap();
    std::fs::set_permissions(&bad, std::fs::Permissions::from_mode(0o755)).unwrap();
    let cage = exec_cage(host_tier(), Exec::Never, Base::System, false).unwrap();
    let err = cage
        .spawn(&mut Command::new(&script))
        .map(|_| ())
        .unwrap_err();
    assert!(matches!(err, SpawnError::Script { .. }), "{err}");
    let err = cage.spawn(&mut Command::new(&bad)).map(|_| ()).unwrap_err();
    assert!(
        matches!(&err, SpawnError::Interpreter { reason, .. } if reason.contains("not absolute")),
        "{err}"
    );
}

/// A refused exec is a violation with its reason; the program had started.
#[test]
fn a_refused_exec_is_reported() {
    use procage::DeniedBy;
    for tier in tiers() {
        let cage = exec_cage(tier, Exec::Never, Base::System, true).unwrap();
        let mut c = Command::new("/bin/bash");
        c.args(["-c", "echo started; /bin/echo no 2>/dev/null; exit 0"])
            .stdin(Stdio::null())
            .stdout(Stdio::piped());
        let mut child = cage.spawn(&mut c).unwrap();
        let mut out = String::new();
        child
            .take_stdout()
            .unwrap()
            .read_to_string(&mut out)
            .unwrap();
        assert!(child.wait().unwrap().success(), "{tier}");
        assert_eq!(out, "started\n", "{tier}");
        let record = child.violations();
        let execs = by_op(&record, "execve");
        assert_eq!(execs.len(), 1, "{tier}: {record:#?}");
        assert_eq!(execs[0].denied_by, DeniedBy::Exec, "{tier}");
    }
}

/// Constitution IV: spawns under `Exec::Never` from many threads at once
/// all return (the supervisor answers each run's exec), with and without
/// reporting.
#[test]
fn exec_never_spawns_from_many_threads() {
    for reporting in [false, true] {
        let cage = std::sync::Arc::new(
            exec_cage(host_tier(), Exec::Never, Base::System, reporting).unwrap(),
        );
        let threads: Vec<_> = (0..8)
            .map(|_| {
                let cage = cage.clone();
                std::thread::spawn(move || {
                    for _ in 0..12 {
                        let (out, ok) = run_program(&cage, "/bin/echo", &["x"]);
                        assert!(ok && out == "x\n");
                    }
                })
            })
            .collect();
        for t in threads {
            t.join().unwrap();
        }
    }
}

/// Without a listener (an enclosing filter has one) `Exec::Never` is a gap;
/// accepted, Landlock alone keeps other programs out, and the receipt says
/// so.
#[test]
fn exec_never_without_a_listener_is_a_gap() {
    // The outer filter stays on this test's thread only.
    let _outer = testing::install_outer_listener().unwrap();
    let tier = host_tier();
    let mut p = Policy::default();
    p.base = Base::System;
    p.process.exec = Exec::Never;
    p.process.fork = true;
    let opts = CageOptions::default().with_tier(tier).with_lower(masked());
    let Err(CageError::Lower(LowerError::Gaps(gaps))) = Cage::with_options(&p, &opts) else {
        panic!("expected the exec-never gap");
    };
    assert_eq!(
        (gaps[0].construct, gaps[0].kind.clone()),
        (Construct::ExecNever, GapKind::Approximation)
    );
    assert!(
        gaps[0].to_string().contains("allow(Construct::ExecNever)"),
        "{}",
        gaps[0]
    );
    let opts = CageOptions::default()
        .with_tier(tier)
        .with_lower(masked().allow(Construct::ExecNever));
    let cage = Cage::with_options(&p, &opts).unwrap();
    let mut c = Command::new("/bin/bash");
    c.args(["-c", "/bin/echo no 2>/dev/null || echo refused"])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = cage.spawn(&mut c).unwrap();
    let (mut out, mut err) = (String::new(), String::new());
    child
        .take_stdout()
        .unwrap()
        .read_to_string(&mut out)
        .unwrap();
    child
        .take_stderr()
        .unwrap()
        .read_to_string(&mut err)
        .unwrap();
    let status = child.wait().unwrap();
    assert_eq!(out, "refused\n", "{status}: {err}");
    let receipt = child.receipt().unwrap();
    assert!(
        receipt
            .approximations
            .iter()
            .any(|a| a.construct == Construct::ExecNever),
        "{receipt:?}"
    );
}

/// `Exec::Program` on Linux: a gap whose message names the call that
/// accepts it; accepted, the program executes itself again, nothing else,
/// and the receipt lists the approximation.
#[test]
fn program_reexecutes_itself_and_nothing_else() {
    let tier = host_tier();
    let mut p = Policy::default();
    p.base = Base::System;
    p.process.exec = Exec::Program;
    let opts = CageOptions::default().with_tier(tier).with_lower(masked());
    let Err(CageError::Lower(LowerError::Gaps(gaps))) = Cage::with_options(&p, &opts) else {
        panic!("expected the exec-program gap");
    };
    assert!(
        gaps[0].to_string().contains("allow=[\"exec-program\"]"),
        "{}",
        gaps[0]
    );
    for tier in tiers() {
        let cage = exec_cage(tier, Exec::Program, Base::System, false).unwrap();
        let mut c = Command::new("/bin/bash");
        c.args([
            "-c",
            "/bin/bash -c 'echo copy'; /bin/echo no 2>/dev/null || echo echo-refused",
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::piped());
        let mut child = cage.spawn(&mut c).unwrap();
        let mut out = String::new();
        child
            .take_stdout()
            .unwrap()
            .read_to_string(&mut out)
            .unwrap();
        child.wait().unwrap();
        assert_eq!(out, "copy\necho-refused\n", "{tier}");
        let receipt = child.receipt().unwrap();
        assert!(
            receipt
                .approximations
                .iter()
                .any(|a| a.construct == Construct::ExecProgram),
            "{tier}"
        );
    }
}

/// The allowance is the spawn's own, and stays with the file it resolved:
/// another run of the same cage cannot execute this run's program, and a
/// program renamed over by another file cannot execute the new one.
/// One `Command` spawned twice runs twice, confined both times: std keeps
/// the first spawn's child sequence on the command, and the second skips it.
#[test]
fn a_command_spawns_again() {
    let d = scratch("again");
    let secret = d.join("secret");
    std::fs::write(&secret, "x").unwrap();
    let cage = Cage::with_options(&base(), &options(host_tier())).unwrap();
    let mut c = Command::new("/bin/cat");
    c.arg(&secret)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    for _ in 0..2 {
        let child = cage.spawn(&mut c).unwrap();
        let out = finish(child, Duration::from_secs(10));
        assert!(!out.status.success() && out.stdout.is_empty(), "{out:?}");
    }
}

#[test]
fn the_program_allowance_is_per_spawn_and_per_file() {
    let d = scratch("exec-allowance");
    let tier = host_tier();
    let mut p = Policy::default();
    p.base = Base::System;
    p.process.exec = Exec::Program;
    p.process.fork = true;
    p.fs.push(FsRule::new(Access::Write, FsTarget::Subpath(abs(&*d))));
    if tier == Tier::T2 {
        p.waive.insert(HardDenyClass::TrustHandoff);
    }
    let opts = CageOptions::default()
        .with_tier(tier)
        .with_lower(masked().allow(Construct::ExecProgram));
    let cage = Cage::with_options(&p, &opts).unwrap();
    // A run of /bin/sh (dash) while a run of bash tries to execute it.
    // sh waits, without using the CPU, until its standard input closes.
    let mut sh = Command::new("/bin/sh");
    sh.args(["-c", "read line"]).stdin(Stdio::piped());
    let mut other = cage.spawn(&mut sh).unwrap();
    let (out, _) = run_program(
        &cage,
        "/bin/bash",
        &["-c", "/bin/sh -c 'echo ran' 2>/dev/null || echo sh-refused"],
    );
    let _ = other.kill();
    let _ = other.wait();
    assert_eq!(out, "sh-refused\n");
    // A copy of bash in the writable tree replaces itself by rename and
    // tries to execute the new file at its path.
    // The caged program waits (builtins only) while the caller renames
    // another file over its path, then executes the path.
    let prog = d.join("prog");
    let next = d.join("next");
    let go = d.join("go");
    std::fs::copy("/bin/bash", &prog).unwrap();
    std::fs::copy("/bin/bash", &next).unwrap();
    let script = format!(
        "while [ ! -e {go} ]; do :; done; {prog} -c 'echo ran' 2>/dev/null || echo replaced-refused",
        go = go.display(),
        prog = prog.display()
    );
    let mut c = Command::new(&prog);
    c.args(["-c", &script])
        .stdin(Stdio::null())
        .stdout(Stdio::piped());
    // A file just written can be busy for a moment: a test running in
    // parallel may have forked while it was open for writing, and its child
    // holds that descriptor until it executes (ETXTBSY).
    let mut tries = 0;
    let mut child = loop {
        match cage.spawn(&mut c) {
            Err(SpawnError::Io(e)) if e.raw_os_error() == Some(libc::ETXTBSY) && tries < 100 => {
                tries += 1;
                std::thread::sleep(Duration::from_millis(10));
            }
            other => break other.unwrap(),
        }
    };
    std::fs::rename(&next, &prog).unwrap();
    std::fs::write(&go, "").unwrap();
    let mut out = String::new();
    child
        .take_stdout()
        .unwrap()
        .read_to_string(&mut out)
        .unwrap();
    child.wait().unwrap();
    assert_eq!(out, "replaced-refused\n");
}

// ---- Ending runs: only the run's processes, without polling ----

/// Sentinel processes, killed if a test fails before it ends them: an hour
/// of sleep must not outlive the test binary.
struct Sentinels(Vec<std::process::Child>);

impl Drop for Sentinels {
    fn drop(&mut self) {
        for s in &mut self.0 {
            let _ = s.kill();
            let _ = s.wait();
        }
    }
}

/// Ending runs whose descendants come and go never signals another
/// process: sentinels (same user, started while runs end) all survive the
/// runs and die only of the test's own `SIGTERM`. `PROCAGE_STRESS` sets the
/// number of runs per tier (default 300).
#[test]
fn ending_runs_signals_no_stranger() {
    use std::os::unix::process::ExitStatusExt;
    let runs: usize = std::env::var("PROCAGE_STRESS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(300);
    for tier in tiers() {
        let mut p = base();
        p.process.fork = true;
        let cage = Cage::with_options(&p, &options(tier)).unwrap();
        let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        // Sentinels take whatever pids the runs' descendants give back.
        let churn = {
            let stop = stop.clone();
            std::thread::spawn(move || {
                let mut sentinels = Sentinels(Vec::new());
                while !stop.load(std::sync::atomic::Ordering::Relaxed) {
                    let _ = Command::new("/bin/true").status();
                    if sentinels.0.len() < 200 {
                        sentinels.0.push(
                            // Longer than any run count takes: a sentinel
                            // must not end on its own.
                            Command::new("/bin/sleep")
                                .arg("3600")
                                .stdin(Stdio::null())
                                .spawn()
                                .unwrap(),
                        );
                    }
                }
                sentinels
            })
        };
        // Judged only once the sentinels are ended: a panic here would leave
        // them running.
        let mut failed = Vec::new();
        for _ in 0..runs {
            let mut sh = Command::new("/bin/sh");
            sh.args([
                "-c",
                "for i in 1 2 3 4 5 6; do /bin/sh -c 'exit 0' & done; /bin/sleep 30 & wait",
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
            let ended = cage.spawn(&mut sh).map(|mut child| child.kill());
            if !matches!(ended, Ok(Ok(()))) {
                failed.push(format!("{ended:?}"));
            }
        }
        stop.store(true, std::sync::atomic::Ordering::Relaxed);
        let mut sentinels = churn.join().unwrap();
        assert!(!sentinels.0.is_empty());
        assert!(failed.is_empty(), "{tier}: {failed:?}");
        while let Some(mut s) = sentinels.0.pop() {
            let pid = s.id();
            Command::new("/bin/sh")
                .args(["-c", &format!("kill -TERM {pid}")])
                .status()
                .unwrap();
            let status = s.wait().unwrap();
            assert_eq!(
                status.signal(),
                Some(15),
                "{tier}: sentinel {pid} ended with {status:?}"
            );
        }
    }
}

/// Eight threads end 1,000 reporting runs: every `kill` returns, and
/// every record is complete.
#[test]
fn reporting_runs_end_from_many_threads() {
    for tier in tiers() {
        let cage = std::sync::Arc::new(reporting(base(), tier));
        let threads: Vec<_> = (0..8)
            .map(|_| {
                let cage = cage.clone();
                std::thread::spawn(move || {
                    for _ in 0..125 {
                        let mut t = Command::new("/bin/true");
                        t.stdin(Stdio::null())
                            .stdout(Stdio::null())
                            .stderr(Stdio::null());
                        let mut child = cage.spawn(&mut t).unwrap();
                        child.wait().unwrap();
                        child.kill().unwrap();
                        assert!(child.violations().complete(), "{tier}");
                    }
                })
            })
            .collect();
        for t in threads {
            t.join().unwrap();
        }
    }
}

// ---- The network mechanism ----

/// Whether a supervised network can be served here (see the escape
/// suite's `net_supervisor`).
fn supervised_net() -> bool {
    let mut p = child_policy(base());
    p.net = Network::Loopback(procage::policy::Ports::Any);
    Cage::with_options(&p, &options(Tier::T2)).is_ok()
}

/// The receipt names how the network was confined, per setting and tier.
#[test]
fn the_receipt_names_the_network_mechanism() {
    let mut settings = vec![
        (Network::None, "filter", "namespace"),
        (Network::All, "filter", "filter"),
    ];
    if supervised_net() {
        settings.push((
            Network::Loopback(procage::policy::Ports::Any),
            "supervisor",
            "supervisor",
        ));
    }
    for tier in tiers() {
        for (net, t2, t1) in &settings {
            let mut p = child_policy(base());
            p.net = net.clone();
            // A host with a user bus or an engine would make `All` a
            // socket-class gap on T2 (their own tests cover them).
            if *net == Network::All {
                p.waive.extend([
                    HardDenyClass::ServiceHandoff,
                    HardDenyClass::ContainerEngines,
                ]);
            }
            let cage = Cage::with_options(&p, &options(tier)).unwrap();
            let mut child = cage.spawn(&mut child_command("read:/")).unwrap();
            child.wait().unwrap();
            let receipt = child.receipt().unwrap();
            let want = if tier == Tier::T1 { t1 } else { t2 };
            match &receipt.backend {
                procage::ReceiptBackend::Linux { network, .. } => {
                    assert_eq!(network, want, "{tier} {net:?}")
                }
                other => panic!("{other:?}"),
            }
            // Nothing about the network was accepted short of the policy
            // (an old Landlock ABI may approximate other constructs).
            assert!(
                receipt
                    .approximations
                    .iter()
                    .all(|a| a.construct != Construct::NetLoopback),
                "{tier}: {receipt:?}"
            );
            if *want == "supervisor" && probe().landlock_abi >= 4 {
                assert!(receipt.enforced_as_written, "{tier}: {receipt:?}");
            }
        }
    }
}

/// `PROCAGE_MEASURE=1`: the median added latency of a supervised loopback
/// connect (10,000) and of a spawn with a supervised network (300), each
/// against the same without the supervisor. Indicative; never fails on
/// timing.
#[test]
fn measure_the_supervised_network() {
    if std::env::var_os("PROCAGE_MEASURE").is_none_or(|v| v != "1") || !supervised_net() {
        return;
    }
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || for _ in listener.incoming() {});
    let median = |samples: &mut Vec<u128>| {
        samples.sort_unstable();
        samples[samples.len() / 2]
    };
    for tier in tiers() {
        let mut row = Vec::new();
        for net in [Network::All, Network::Loopback(procage::policy::Ports::Any)] {
            let mut p = child_policy(base());
            p.net = net;
            let cage = Cage::with_options(&p, &options(tier)).unwrap();
            let connect = run_in(&cage, &format!("connects:{port}:10000"), &SpawnArgs::new());
            let mut spawns: Vec<u128> = (0..300)
                .map(|_| {
                    let start = Instant::now();
                    let mut c = Command::new("/bin/true");
                    let _ = cage.output(&mut c).unwrap();
                    start.elapsed().as_micros()
                })
                .collect();
            row.push(format!("{connect} spawn-median={}", median(&mut spawns)));
        }
        println!(
            "measure {tier}: unsupervised [{}] supervised [{}]",
            row[0], row[1]
        );
    }
}
