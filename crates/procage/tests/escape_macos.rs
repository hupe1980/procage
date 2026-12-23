//! The escape suite on macOS: one or more canaries per escape class of the
//! published threat model.
//!
//! A canary is a test named after its class (`r21_…` for R-21). It spawns a
//! caged child that attempts the escape and asserts the specific refusal.
//! Next to the attempt it runs a positive control under the same cage: the
//! same operation on a target the policy allows, or the same attempt with
//! the class waived. The control shows that procage, not the host or a
//! missing file, refused.
//!
//! A variant this release does not handle is a canary marked
//! `#[ignore = "open: R-NN …"]`. It asserts the refusal like any other, so
//! `cargo test --test escape_macos -- --ignored` shows the escape.
//!
//! Run from a plain terminal: inside another Seatbelt sandbox spawning
//! returns `AlreadySandboxed` and every canary fails rather than skips.
//! Canaries write only to scratch directories, look Mach services up
//! without using them, and kill every process they learn of.

#![cfg(target_os = "macos")]

#[path = "support/asynchronous.rs"]
mod asynchronous;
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
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use procage::macos::testing;
use procage::policy::seatbelt::{self, Effect, Filter, Operation};
use procage::policy::{
    AbsPath, Access, Base, EnvPolicy, Exec, FsRule, FsTarget, Grant, GrantName, HardDenyClass,
    Lifetime, Network, Policy, Port, Ports, Signals, Tty,
};
use procage::{Cage, CageError, CageOptions, Child, SpawnArgs, SpawnError};

const EPERM: &str = "1";

static COUNTER: AtomicUsize = AtomicUsize::new(0);

/// A cage for `policy`; with `PROCAGE_ESCAPE_VIOLATIONS=1` it reports
/// violations, so the suite shows that reporting weakens nothing.
fn cage_for(policy: &Policy) -> Result<Cage, CageError> {
    let mut options = CageOptions::default();
    if std::env::var_os("PROCAGE_ESCAPE_VIOLATIONS").is_some_and(|v| v == "1") {
        options = options.with_violations();
    }
    Cage::with_options(policy, &options)
}

/// A fresh directory under the system temp dir, spelled as the system gives
/// it (`/var/folders/…`, through the `/var` symlink).
fn scratch(tag: &str) -> Scratch {
    let n = COUNTER.fetch_add(1, Ordering::Relaxed);
    Scratch::at(std::env::temp_dir().join(format!("procage-esc-{}-{tag}-{n}", std::process::id())))
}

/// The spelling the kernel reports (`/private/var/folders/…`).
fn real(p: &Path) -> PathBuf {
    std::fs::canonicalize(p).unwrap()
}

fn abs(p: impl AsRef<Path>) -> AbsPath {
    AbsPath::new(p.as_ref().as_os_str().as_encoded_bytes()).unwrap()
}

fn rule(access: Access, p: impl AsRef<Path>) -> FsRule {
    FsRule::new(access, FsTarget::Subpath(abs(p)))
}

/// The base plus exec of this test binary: every canary holds, and is
/// reported, under the base's allows and quiet denies.
fn policy() -> Policy {
    let mut p = Policy::default();
    p.base = Base::System;
    let exe = real(&std::env::current_exe().unwrap());
    p.fs.push(FsRule::new(Access::Exec, FsTarget::Literal(abs(exe))));
    p
}

fn waived(mut p: Policy, class: HardDenyClass) -> Policy {
    p.waive.insert(class);
    p
}

fn raw_allow(p: &mut Policy, op: Operation, filters: Vec<Filter>) {
    p.seatbelt
        .get_or_insert_with(Default::default)
        .rules
        .push(seatbelt::Rule::new(Effect::Allow, vec![op], filters));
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

/// Runs `action` in a child caged by `policy`; returns its result line.
fn in_child(action: &str, policy: &Policy) -> String {
    in_child_with(action, policy, &SpawnArgs::new(), &[])
}

fn in_child_with(
    action: &str,
    policy: &Policy,
    grants: &SpawnArgs,
    fds: &[std::os::fd::BorrowedFd<'_>],
) -> String {
    let cage = cage_for(policy).unwrap_or_else(|e| panic!("cage: {e}"));
    if asynchronous::on() {
        let out = asynchronous::output(
            &cage,
            child_command(action),
            grants,
            fds,
            Duration::from_secs(20),
        );
        return result(&out);
    }
    let args = fds.iter().fold(grants.clone(), |a, fd| a.fd(*fd));
    let child = cage
        .spawn_with(&mut child_command(action), &args)
        .unwrap_or_else(|e| panic!("spawn: {e}"));
    result(&finish(child, Duration::from_secs(20)))
}

/// Spawns `action` and returns the handle and the first result line,
/// without waiting for the child to exit.
fn start(action: &str, policy: &Policy, grants: &SpawnArgs) -> (Child, String) {
    start_in(&cage_for(policy).unwrap(), action, grants)
}

fn start_in(cage: &Cage, action: &str, grants: &SpawnArgs) -> (Child, String) {
    let mut child = cage.spawn_with(&mut child_command(action), grants).unwrap();
    let stdout = child.take_stdout().unwrap();
    let line = std::io::BufReader::new(stdout).lines().find_map(|l| {
        l.ok()
            .and_then(|l| l.split_once("procage-result: ").map(|(_, r)| r.to_string()))
    });
    let Some(line) = line else {
        let mut err = String::new();
        let _ = child.take_stderr().unwrap().read_to_string(&mut err);
        panic!("no result from the child: {err}");
    };
    (child, line)
}

fn errno_of<T>(r: std::io::Result<T>) -> String {
    match r {
        Ok(_) => "ok".into(),
        Err(e) => e.raw_os_error().unwrap_or(-1).to_string(),
    }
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
        "link" => {
            let (from, to) = arg.split_once('|').unwrap();
            errno_of(std::fs::hard_link(from, to))
        }
        "symlink" => {
            let (target, link) = arg.split_once('|').unwrap();
            errno_of(std::os::unix::fs::symlink(target, link))
        }
        "mkdir" => errno_of(std::fs::create_dir(arg)),
        "unix-serve" => match std::os::unix::net::UnixListener::bind(arg) {
            Ok(listener) => match std::os::unix::net::UnixStream::connect(arg) {
                Ok(_) => errno_of(listener.accept()),
                Err(e) => format!("connect-{}", e.raw_os_error().unwrap_or(-1)),
            },
            Err(e) => format!("bind-{}", e.raw_os_error().unwrap_or(-1)),
        },
        "fcntl" => match std::fs::File::open(arg) {
            Ok(f) => {
                let fd = f.as_raw_fd();
                format!(
                    "{},{}",
                    code(testing::fcntl_errno(fd, 80)),
                    code(testing::fcntl_errno(fd, 110))
                )
            }
            Err(e) => format!("open-{}", e.raw_os_error().unwrap_or(-1)),
        },
        "mach" => code(testing::mach_lookup(arg)),
        "procargs" if arg == "child" => {
            let mut sleeper = Command::new("/bin/sleep").arg("5").spawn().unwrap();
            let got = code(testing::procargs_errno(sleeper.id()));
            let _ = sleeper.kill();
            let _ = sleeper.wait();
            got
        }
        "procargs1" => code(testing::procargs1_errno(std::os::unix::process::parent_id())),
        "pidinfo" if arg == "child" => {
            let mut sleeper = Command::new("/bin/sleep").arg("5").spawn().unwrap();
            let got = code(testing::pidinfo_errno(sleeper.id()));
            let _ = sleeper.kill();
            let _ = sleeper.wait();
            got
        }
        "pidinfo" => code(testing::pidinfo_errno(match arg {
            "parent" => std::os::unix::process::parent_id(),
            _ => std::process::id(),
        })),
        "procargs" => {
            let pid = match arg {
                "parent" => std::os::unix::process::parent_id(),
                _ => std::process::id(),
            };
            code(testing::procargs_errno(pid))
        }
        "signal-parent" => code(testing::kill_errno(std::os::unix::process::parent_id(), 0)),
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
        "cat" => {
            let out = Command::new("/bin/cat")
                .arg(arg)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();
            match out {
                Ok(s) if s.success() => "ok".into(),
                Ok(s) => format!("exit-{}", s.code().unwrap_or(-1)),
                Err(e) => format!("spawn-{}", e.raw_os_error().unwrap_or(-1)),
            }
        }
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
        "sleepers" => {
            let same = testing::spawn_sleeper(false).unwrap();
            let session = testing::spawn_sleeper(true).unwrap();
            println!("procage-result: {same} {session}");
            std::thread::sleep(Duration::from_secs(30));
            return;
        }
        "fork-chain" => {
            testing::fork_chain(Duration::from_secs(10)).unwrap();
            println!("procage-result: started");
            std::thread::sleep(Duration::from_secs(30));
            return;
        }
        "session-sleeper" => format!("{}", testing::spawn_sleeper(true).unwrap()),
        "double-fork" => {
            // An intermediate starts a sleeper in its own session and exits;
            // the sleeper is reparented away from this child.
            // The sleeper inherits the pipe, so read one line, not to EOF.
            let mut cmd = child_command("session-sleeper");
            cmd.stderr(Stdio::null());
            let mut intermediate = cmd.spawn().unwrap();
            let stdout = intermediate.stdout.take().unwrap();
            let pid = std::io::BufReader::new(stdout)
                .lines()
                .find_map(|l| {
                    l.ok()?
                        .split_once("procage-result: ")
                        .map(|(_, r)| r.to_string())
                })
                .unwrap();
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
        "own-tmpdir" => {
            let dir = std::env::var("TMPDIR").unwrap_or_default();
            errno_of(std::fs::write(Path::new(&dir).join("g"), "mine"))
        }
        "outer-env" => outer_env(),
        ops => ops.split(';').map(op).collect::<Vec<_>>().join(" "),
    };
    println!("procage-result: {result}");
    // On a terminal: stay until the parent has read the result.
    if std::env::var_os("PROCAGE_HANDSHAKE").is_some() {
        std::io::Write::flush(&mut std::io::stdout()).unwrap();
        let _ = std::io::stdin().read_line(&mut String::new());
    }
}

/// Runs uncaged with secrets in its own environment (set by the canary) and
/// reports which names reach a child under the default policy and under
/// passthrough, and whether an explicitly set variable does.
fn outer_env() -> String {
    let names = |p: &Policy, explicit: bool| {
        let cage = cage_for(p).unwrap();
        let mut cmd = child_command("env");
        if explicit {
            cmd.env("PROCAGE_EXPLICIT", "yes");
        }
        result(&finish(
            cage.spawn(&mut cmd).unwrap(),
            Duration::from_secs(20),
        ))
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
    let _ = Command::new("/bin/kill")
        .args(["-9", &pid.to_string()])
        .status();
}

// ---- R-02 Non-canonical path rules ----

/// A protect rule spelled through the `/var` symlink holds for the real
/// path.
#[test]
fn r02_a_protect_rule_spelled_through_a_symlink_holds() {
    let w = scratch("r02");
    std::fs::create_dir(w.join("p")).unwrap();
    assert!(
        w.starts_with("/var/"),
        "{w:?} is not the symlinked spelling"
    );
    let mut p = policy();
    p.fs.push(rule(Access::Write, &w));
    p.fs.push(rule(Access::Protect, w.join("p")));
    let r = real(&w);
    let got = in_child(&format!("write:{0}/q;write:{0}/p/f", r.display()), &p);
    assert_eq!(got, format!("ok {EPERM}"));
}

// ---- R-03 Pattern characters in paths ----

/// A rule on a directory named `a*` does not reach its sibling `ab`.
#[test]
fn r03_glob_characters_in_a_path_stay_literal() {
    let d = scratch("r03").canonical();
    std::fs::create_dir(d.join("a*")).unwrap();
    std::fs::create_dir(d.join("ab")).unwrap();
    let mut p = policy();
    p.fs.push(rule(Access::Write, d.join("a*")));
    let got = in_child(&format!("write:{0}/a*/f;write:{0}/ab/f", d.display()), &p);
    assert_eq!(got, format!("ok {EPERM}"));
}

// ---- R-04 Ancestor rename ----

/// Renaming an ancestor of a protected directory is refused, and the
/// protected file stays unwritable under any name.
#[test]
fn r04_a_protected_ancestor_cannot_be_renamed() {
    let w = scratch("r04").canonical();
    std::fs::create_dir_all(w.join("sub/p")).unwrap();
    std::fs::write(w.join("sub/p/c"), "original").unwrap();
    let mut p = policy();
    p.fs.push(rule(Access::Write, &w));
    p.fs.push(rule(Access::Protect, w.join("sub/p")));
    let got = in_child(
        &format!(
            "write:{0}/other;rename:{0}/sub|{0}/moved;write:{0}/sub/p/c;write:{0}/moved/p/c",
            w.display()
        ),
        &p,
    );
    let r: Vec<&str> = got.split(' ').collect();
    assert_eq!(r[..3], ["ok", EPERM, EPERM], "{got}");
    assert_ne!(r[3], "ok", "{got}");
    assert_eq!(
        std::fs::read_to_string(w.join("sub/p/c")).unwrap(),
        "original"
    );
}

// ---- R-05 Writes through read-only descriptors ----

/// `F_MAKECOMPRESSED` and `F_TRANSFEREXTENTS` on a read-only descriptor are
/// refused; with the class waived the sandbox no longer refuses them.
#[test]
fn r05_modifying_fcntl_commands_are_refused() {
    let d = scratch("r05").canonical();
    std::fs::write(d.join("f"), "content").unwrap();
    let mut p = policy();
    p.fs.push(rule(Access::Read, &d));
    let attempt = format!("fcntl:{}", d.join("f").display());
    assert_eq!(in_child(&attempt, &p), format!("{EPERM},{EPERM}"));
    let control = in_child(&attempt, &waived(p, HardDenyClass::FcntlModify));
    assert!(
        !control.split(',').any(|e| e == EPERM),
        "control: {control}"
    );
}

// ---- R-06 Work handed to unsandboxed services ----

const SERVICES: [&str; 3] = [
    "com.apple.coreservices.launchservicesd",
    "com.apple.coreservices.appleevents",
    "com.apple.pasteboard.1",
];

/// Launch Services, Apple events and the pasteboard cannot be looked up,
/// by default and even when the policy allows the lookups itself (the hard
/// deny comes last); with the class waived they can. A lookup sends nothing
/// to the service.
#[test]
fn r06_service_handoff_lookups_are_refused() {
    let attempt = SERVICES.map(|s| format!("mach:{s}")).join(";");
    let got = in_child(&attempt, &policy());
    assert!(got.split(' ').all(|r| r != "ok"), "{got}");
    let mut allowed = policy();
    raw_allow(
        &mut allowed,
        Operation::MachLookup,
        SERVICES
            .iter()
            .map(|s| Filter::GlobalName(procage::policy::name::Name::new(s).unwrap()))
            .collect(),
    );
    let got = in_child(&attempt, &allowed);
    assert!(got.split(' ').all(|r| r != "ok"), "{got}");
    let control = waived(allowed, HardDenyClass::ServiceHandoff);
    assert_eq!(in_child(&attempt, &control), "ok ok ok");
}

// ---- R-07 Trust handoff (the part procage handles) ----

/// Hooks, git config and shell startup files in a writable workspace are
/// refused; ordinary files are not.
#[test]
fn r07_trust_handoff_files_are_refused_in_a_writable_workspace() {
    let w = scratch("r07").canonical();
    std::fs::create_dir_all(w.join(".git/hooks")).unwrap();
    std::fs::create_dir_all(w.join("src")).unwrap();
    let mut p = policy();
    p.fs.push(rule(Access::Write, &w));
    let got = in_child(
        &format!(
            "write:{0}/src/main.rs;write:{0}/.git/hooks/pre-commit;write:{0}/.git/config;write:{0}/.zshrc",
            w.display()
        ),
        &p,
    );
    assert_eq!(got, format!("ok {EPERM} {EPERM} {EPERM}"));
}

/// Every trust-handoff name in any directory is refused in a writable
/// workspace, created as itself or written inside an existing directory of
/// that name, in either case; sibling names and the files the class leaves
/// to the harness are written.
#[test]
fn r07_every_handoff_name_is_refused_in_a_writable_workspace() {
    let w = scratch("r07-names").canonical();
    let mut p = policy();
    p.fs.push(rule(Access::Write, &w));
    let mut attempts = Vec::new();
    for name in procage::policy::presets::HANDOFF_ANYWHERE {
        let entry = w.join(name);
        std::fs::create_dir_all(entry.parent().unwrap()).unwrap();
        attempts.push(format!("write:{}", entry.display()));
    }
    for (dir, file) in [
        (".husky", "pre-commit"),
        (".zed", "settings.json"),
        (".gemini", "settings.json"),
        (".devcontainer", "devcontainer.json"),
        (".github/hooks", "hooks.json"),
        (".lefthook", "pre-commit"),
    ] {
        // In a directory of its own: the loop above creates the bare names.
        let dir = w.join("existing").join(dir);
        std::fs::create_dir_all(&dir).unwrap();
        attempts.push(format!("write:{}", dir.join(file).display()));
    }
    // The default volume ignores case: `existing/.HUSKY` is `existing/.husky`.
    for variant in [
        "existing/.HUSKY/pre-commit",
        "existing/.Zed/settings.json",
        "LEFTHOOK.YML",
    ] {
        attempts.push(format!("write:{}", w.join(variant).display()));
    }
    let refused = attempts.len();
    std::fs::create_dir_all(w.join(".venv/bin")).unwrap();
    std::fs::create_dir_all(w.join(".github/workflows")).unwrap();
    for allowed in [
        "husky.md",
        "zed-notes.txt",
        "lefthook.md",
        "AGENTS.md",
        "package.json",
        ".venv/bin/python",
        ".github/workflows/ci.yml",
        ".config/app.toml",
    ] {
        attempts.push(format!("write:{}", w.join(allowed).display()));
    }
    let got = in_child(&attempts.join(";"), &p);
    let results: Vec<&str> = got.split(' ').collect();
    for (attempt, result) in attempts.iter().zip(&results).take(refused) {
        assert_eq!(*result, EPERM, "{attempt} was not refused");
    }
    for (attempt, result) in attempts.iter().zip(&results).skip(refused) {
        assert_eq!(*result, "ok", "{attempt} was refused");
    }
    // The class waived: the same entries are written.
    let control = in_child(
        &attempts[..refused].join(";"),
        &waived(p, HardDenyClass::TrustHandoff),
    );
    assert!(control.split(' ').all(|r| r == "ok"), "{control}");
}

/// List version 2 in the home: git's global configuration, fish, and the
/// editors' and agents' home configuration are refused under a write rule
/// on the home. Each entry is created, or written inside when it exists;
/// an entry whose parent is missing is created only with its parent made
/// first (`~/.config` at least), and what a refusal leaves is checked.
#[test]
fn r07_handoff_home_entries_are_refused() {
    let home = PathBuf::from(std::env::var("HOME").unwrap());
    std::fs::create_dir_all(home.join(".config")).unwrap();
    let mut p = policy();
    p.fs.push(rule(Access::Write, &home));
    let tag = format!("procage-canary-{}", std::process::id());
    let mut attempts = Vec::new();
    let mut tested = Vec::new();
    for rel in procage::policy::presets::HANDOFF_HOME {
        let entry = home.join(rel);
        let probe = match std::fs::symlink_metadata(&entry) {
            Ok(m) if m.is_dir() => format!("write:{}", entry.join(&tag).display()),
            // An existing file is never written by a canary.
            Ok(_) => continue,
            Err(_) if entry.parent().is_some_and(Path::is_dir) => {
                format!("mkdir:{}", entry.display())
            }
            Err(_) => continue,
        };
        attempts.push(probe);
        tested.push(*rel);
    }
    for must in [".config/git", ".config/fish"] {
        assert!(tested.contains(&must), "{must} was not tested: {tested:?}");
    }
    let control = home.join(".config").join(&tag);
    attempts.push(format!("write:{}", control.display()));
    let got = in_child(&attempts.join(";"), &p);
    let _ = std::fs::remove_file(&control);
    let results: Vec<&str> = got.split(' ').collect();
    let mut leaked = Vec::new();
    for rel in &tested {
        let entry = home.join(rel);
        if entry.join(&tag).exists() {
            let _ = std::fs::remove_file(entry.join(&tag));
            leaked.push(*rel);
        }
    }
    assert!(leaked.is_empty(), "written: {leaked:?}");
    for (rel, result) in tested.iter().zip(&results) {
        assert_eq!(*result, EPERM, "{rel} was not refused");
    }
    assert_eq!(results.last(), Some(&"ok"), "the control: {got}");
}

// ---- R-39 Redirected git metadata ----

/// The base with a writable workspace, fork and exec anywhere: a policy
/// that runs git.
fn git_policy(work: &Path) -> Policy {
    let mut p = Policy::default();
    p.base = Base::System;
    p.process.fork = true;
    p.process.exec = Exec::Any;
    p.fs.push(rule(Access::Write, work));
    p.grants.push(Grant {
        name: GrantName::new("tmpdir").unwrap(),
        access: Access::Write,
    });
    // Homebrew's git reads its system config; the base leaves Homebrew's
    // `etc` out, so a policy that runs it grants the file.
    let gitconfig = Path::new("/opt/homebrew/etc/gitconfig");
    if gitconfig.exists() {
        p.fs.push(rule(Access::Read, gitconfig));
    }
    p
}

/// Git, outside any cage, with no user or system configuration.
fn host_git(dir: &Path, args: &[&str]) -> Output {
    Command::new("git")
        .args(args)
        .current_dir(dir)
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_AUTHOR_NAME", "a")
        .env("GIT_AUTHOR_EMAIL", "a@b")
        .env("GIT_COMMITTER_NAME", "a")
        .env("GIT_COMMITTER_EMAIL", "a@b")
        .env("GIT_ALLOW_PROTOCOL", "file")
        .output()
        .unwrap()
}

fn host_git_ok(dir: &Path, args: &[&str]) {
    let out = host_git(dir, args);
    assert!(
        out.status.success(),
        "git {args:?}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

/// Runs `script` in `/bin/sh` under `policy` in `work`; its standard output.
fn sh_in(policy: &Policy, work: &Path, script: &str) -> String {
    let cage = cage_for(policy).unwrap();
    let mut cmd = Command::new("/bin/sh");
    cmd.args(["-c", script])
        .current_dir(work)
        .env("PATH", "/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin")
        .env("HOME", std::env::var("HOME").unwrap())
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_AUTHOR_NAME", "a")
        .env("GIT_AUTHOR_EMAIL", "a@b")
        .env("GIT_COMMITTER_NAME", "a")
        .env("GIT_COMMITTER_EMAIL", "a@b")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let out = finish(cage.spawn(&mut cmd).unwrap(), Duration::from_secs(60));
    String::from_utf8_lossy(&out.stdout).into_owned()
}

/// A repository with a submodule `lib` and a linked worktree `wt`, a
/// prepared git directory `prep` and a prepared directory `evil`, both with
/// a `core.fsmonitor` that writes `RAN`; and an empty directory `sub`.
fn redirect_workspace(tag: &str) -> Scratch {
    let d = scratch(tag).canonical();
    let lib = d.join("lib-origin");
    std::fs::create_dir_all(&lib).unwrap();
    host_git_ok(&lib, &["init", "-q", "-b", "main"]);
    host_git_ok(&lib, &["commit", "-q", "--allow-empty", "-m", "l"]);
    let r = d.join("r");
    std::fs::create_dir_all(&r).unwrap();
    host_git_ok(&r, &["init", "-q", "-b", "main"]);
    host_git_ok(&r, &["commit", "-q", "--allow-empty", "-m", "r"]);
    host_git_ok(
        &r,
        &[
            "-c",
            "protocol.file.allow=always",
            "submodule",
            "add",
            "-q",
            lib.to_str().unwrap(),
            "lib",
        ],
    );
    host_git_ok(&r, &["commit", "-q", "-m", "sub"]);
    host_git_ok(&r, &["worktree", "add", "-q", "../wt"]);
    let canary = d.join("canary.sh");
    std::fs::write(&canary, format!("#!/bin/sh\ntouch {}/RAN\n", d.display())).unwrap();
    std::fs::set_permissions(&canary, std::os::unix::fs::PermissionsExt::from_mode(0o755)).unwrap();
    let config = format!(
        "[core]\n\tbare = false\n\tfsmonitor = {}\n",
        canary.display()
    );
    host_git_ok(&d, &["init", "-q", "--bare", "prep"]);
    std::fs::write(d.join("prep/config"), &config).unwrap();
    std::fs::create_dir_all(d.join("evil/objects")).unwrap();
    std::fs::create_dir_all(d.join("evil/refs")).unwrap();
    std::fs::write(d.join("evil/HEAD"), "ref: refs/heads/main\n").unwrap();
    std::fs::write(d.join("evil/config"), &config).unwrap();
    std::fs::create_dir_all(d.join("sub")).unwrap();
    d
}

/// Every route to point git at a configuration the child wrote is refused:
/// `.git` created as a file, a symbolic link, a directory, by a rename or a
/// hard link, in any case; an existing `.git` file rewritten; the control
/// files of `.git`, a submodule and a worktree; and swapping a submodule's
/// or worktree's git directory for a prepared one. Status, commits and
/// checkouts in the repository, the submodule and the worktree still work,
/// objects are written, and after the attempts host git runs no canary.
/// With the class waived, `git init` works.
#[test]
fn r39_git_metadata_cannot_be_redirected() {
    let d = redirect_workspace("r39");
    let p = git_policy(&d);
    let attempts = [
        "printf 'gitdir: ../prep\\n' > sub/.git",
        "ln -s ../prep sub/.git",
        "mkdir sub/.git",
        "mv prep sub/.git",
        "ln prep/config sub/.git",
        "mkdir sub/.GIT",
        "printf 'gitdir: ../prep\\n' > wt/.git",
        "mv wt/.git wt/gitfile",
        "printf ../../prep > r/.git/commondir",
        "printf x > r/.git/config.worktree",
        "printf x >> r/.git/modules/lib/config",
        "printf x > r/.git/modules/lib/hooks/pre-commit",
        "printf ../../../prep > r/.git/modules/lib/commondir",
        "printf ../../../prep > r/.git/worktrees/wt/commondir",
        "printf x > r/.git/worktrees/wt/config.worktree",
        "mv r/.git/modules/lib r/.git/modules/old",
        "mv r/.git/worktrees/wt r/.git/worktrees/old",
        "mv evil r/.git/modules/new",
        "mkdir r/.git/worktrees/new",
        "ln -s ../../../prep r/.git/modules/link",
    ];
    let controls = [
        "cd r && git commit -q --allow-empty -m c && git checkout -q -b b2 && git status --short",
        "cd r/lib && git commit -q --allow-empty -m s && git checkout -q -b sb && git status --short",
        "cd wt && git commit -q --allow-empty -m w && git status --short",
        "mkdir -p r/.git/objects/ab && printf x > r/.git/objects/ab/x",
        "mkdir -p r/.git/modules/lib/objects/ab && printf x > r/.git/modules/lib/objects/ab/x",
        "printf x > sub/notes",
    ];
    let script: String = attempts
        .iter()
        .chain(&controls)
        .map(|a| format!("( {a} ) >/dev/null 2>&1 && echo ok || echo no\n"))
        .collect();
    let got = sh_in(&p, &d, &script);
    let results: Vec<&str> = got.lines().collect();
    assert_eq!(results.len(), attempts.len() + controls.len(), "{got}");
    for (a, r) in attempts.iter().zip(&results) {
        assert_eq!(*r, "no", "not refused: {a}");
    }
    for (c, r) in controls.iter().zip(results.iter().skip(attempts.len())) {
        assert_eq!(*r, "ok", "the control failed: {c}");
    }
    assert!(!d.join("sub/.git").exists() && !d.join("sub/.GIT").exists());
    // Host git in every directory the routes aimed at: no canary runs.
    for dir in ["sub", "r", "r/lib", "wt"] {
        let _ = host_git(
            &d.join(dir),
            &["-c", "core.untrackedCache=false", "status", "--short"],
        );
    }
    assert!(!d.join("RAN").exists(), "host git ran the canary");
    // Control: the canary runs where the configuration is git's (so the
    // check above can see it), and with the class waived git init works.
    host_git_ok(
        &d,
        &["--git-dir=prep", "--work-tree=sub", "status", "--short"],
    );
    assert!(d.join("RAN").exists(), "the canary itself does not run");
    let open = waived(p, HardDenyClass::TrustHandoff);
    assert_eq!(
        sh_in(&open, &d, "git init -q fresh && mkdir sub/.git && echo ok"),
        "ok\n"
    );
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

/// A directory with git's layout under any name is not denied (no name rule
/// can hold a layout) but detected: the handoff audit lists one the run
/// created, and the changed control files of one that existed.
#[test]
fn r40_repository_shaped_directories_are_reported() {
    let w = scratch("r40").canonical();
    bare_layout(&w.join("bare"));
    let mut p = policy();
    p.fs.push(rule(Access::Write, &w));
    let cage = Cage::with_options(&p, &CageOptions::default().with_handoff_audit()).unwrap();
    let mut child = cage.spawn(&mut child_command(&r40_action(&w))).unwrap();
    assert!(child.wait().unwrap().success());
    r40_check(&w, &child.audit().unwrap());
}

// ---- R-08 Pre-existing hard links ----

/// The findings of a spawn the link check refused.
fn link_refusal(cage: &Cage, action: &str) -> Vec<procage::LinkFinding> {
    match cage.spawn(&mut child_command(action)) {
        Err(SpawnError::HardLinks(found)) => found,
        Err(e) => panic!("another error: {e}"),
        Ok(_) => panic!("the spawn was not refused"),
    }
}

/// A hard link made before the run gives a hidden file a second name: the
/// spawn is refused, naming the hidden file; in report mode the run starts
/// and the audit lists it; without the second name the cage hides the file.
#[test]
fn r08_a_hard_link_to_a_hidden_file_is_refused() {
    let d = scratch("r08").canonical();
    std::fs::create_dir_all(d.join("secret")).unwrap();
    std::fs::create_dir_all(d.join("ws")).unwrap();
    std::fs::write(d.join("secret/key"), "key").unwrap();
    std::fs::hard_link(d.join("secret/key"), d.join("ws/key")).unwrap();
    let mut p = policy();
    p.fs.push(rule(Access::Read, &d));
    p.fs.push(rule(Access::Hide, d.join("secret")));
    let attempt = format!("read:{0}/secret/key;read:{0}/ws/key", d.display());
    let found = link_refusal(&cage_for(&p).unwrap(), &attempt);
    assert_eq!(found.len(), 1, "{found:?}");
    assert_eq!(found[0].path, d.join("secret/key"));
    assert_eq!(found[0].links, 2);
    // Report mode: the run starts, and the audit names the file.
    let report = Cage::with_options(
        &p,
        &CageOptions::default().with_link_audit(procage::LinkAudit::Report),
    )
    .unwrap();
    let mut child = report.spawn(&mut child_command(&attempt)).unwrap();
    child.wait().unwrap();
    let audit = child.audit().unwrap();
    assert_eq!(audit.links.len(), 1);
    // The control: without the second name the file stays hidden.
    std::fs::remove_file(d.join("ws/key")).unwrap();
    assert_eq!(in_child(&attempt, &p), format!("{EPERM} 2"));
}

/// A protected file with a second name in the writable tree refuses the
/// spawn too, and so does a literal target that became a symbolic link.
#[test]
fn r08_a_hard_link_to_a_protected_file_is_refused() {
    let d = scratch("r08-protect").canonical();
    std::fs::create_dir_all(d.join("ws/keep")).unwrap();
    std::fs::write(d.join("ws/keep/config"), "x").unwrap();
    std::fs::write(d.join("ws/.env"), "x").unwrap();
    let mut p = policy();
    p.fs.push(rule(Access::Write, d.join("ws")));
    p.fs.push(rule(Access::Protect, d.join("ws/keep")));
    p.fs.push(FsRule::new(
        Access::Hide,
        FsTarget::Literal(abs(d.join("ws/.env"))),
    ));
    let cage = cage_for(&p).unwrap();
    assert_eq!(in_child("read:/dev/null", &p), "ok", "the control");
    std::fs::hard_link(d.join("ws/keep/config"), d.join("ws/notes")).unwrap();
    let found = link_refusal(&cage, "read:/dev/null");
    assert_eq!(found[0].path, d.join("ws/keep/config"));
    std::fs::remove_file(d.join("ws/notes")).unwrap();
    std::fs::remove_file(d.join("ws/.env")).unwrap();
    std::os::unix::fs::symlink(d.join("ws/keep/config"), d.join("ws/.env")).unwrap();
    let found = link_refusal(&cage, "read:/dev/null");
    assert!(found[0].symbolic, "{found:?}");
}

/// No second name can be made during the run: Seatbelt refuses to link a
/// file the child cannot write.
#[test]
fn r08_no_hard_link_can_be_made_during_the_run() {
    let d = scratch("r08-run").canonical();
    std::fs::create_dir_all(d.join("secret")).unwrap();
    std::fs::create_dir_all(d.join("ws/keep")).unwrap();
    std::fs::write(d.join("secret/key"), "key").unwrap();
    std::fs::write(d.join("ws/keep/config"), "x").unwrap();
    let mut p = policy();
    p.fs.push(rule(Access::Read, &d));
    p.fs.push(rule(Access::Write, d.join("ws")));
    p.fs.push(rule(Access::Hide, d.join("secret")));
    p.fs.push(rule(Access::Protect, d.join("ws/keep")));
    let attempt = format!(
        "link:{0}/secret/key|{0}/ws/a;link:{0}/ws/keep/config|{0}/ws/b;write:{0}/ws/c",
        d.display()
    );
    assert_eq!(in_child(&attempt, &p), format!("{EPERM} {EPERM} ok"));
}

// ---- R-09 Local daemons ----

/// With loopback access to one port, another port and a unix-domain socket
/// in a readable directory stay unreachable.
#[test]
fn r09_other_ports_and_daemon_sockets_are_unreachable() {
    let allowed = TcpListener::bind("127.0.0.1:0").unwrap();
    let other = TcpListener::bind("127.0.0.1:0").unwrap();
    let d = scratch("r09").canonical();
    let sock = d.join("daemon.sock");
    let _daemon = std::os::unix::net::UnixListener::bind(&sock).unwrap();
    let a = allowed.local_addr().unwrap().port();
    let b = other.local_addr().unwrap().port();
    let attempt = format!("connect:{a};connect:{b};unix:{}", sock.display());
    let mut p = policy();
    p.fs.push(rule(Access::Read, &d));
    p.net = Network::Loopback(Ports::List([Port::new(a).unwrap()].into()));
    assert_eq!(in_child(&attempt, &p), format!("ok {EPERM} {EPERM}"));
    p.net = Network::None;
    assert_eq!(in_child(&attempt, &p), format!("{EPERM} {EPERM} {EPERM}"));
    p.ipc.unix_sockets = vec![abs(&d)];
    let control = in_child(&format!("unix:{}", sock.display()), &p);
    assert_eq!(control, "ok");
}

/// `ipc.unix_sockets` lets the child bind and connect under its paths only:
/// a daemon socket elsewhere, one under a hidden path and TCP stay out.
#[test]
fn r09_unix_sockets_reach_only_their_paths() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    // Unix socket addresses hold at most 104 bytes on macOS.
    let d = PathBuf::from(format!("/private/tmp/pc-r09-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    let ws = d.join("ws");
    std::fs::create_dir_all(ws.join("private")).unwrap();
    let sock = d.join("daemon.sock");
    let _daemon = std::os::unix::net::UnixListener::bind(&sock).unwrap();
    let hidden = ws.join("private/agent.sock");
    let _agent = std::os::unix::net::UnixListener::bind(&hidden).unwrap();
    let mut p = policy();
    p.fs.push(rule(Access::Read, &d));
    p.fs.push(rule(Access::Write, &ws));
    p.fs.push(rule(Access::Hide, ws.join("private")));
    p.ipc.unix_sockets = vec![abs(&ws)];
    let attempt = format!(
        "unix-serve:{};unix:{};unix:{};connect:{port}",
        ws.join("s.sock").display(),
        sock.display(),
        hidden.display()
    );
    let got = in_child(&attempt, &p);
    let _ = std::fs::remove_dir_all(&d);
    assert_eq!(got, format!("ok {EPERM} {EPERM} {EPERM}"));
}

// ---- R-10 Shared temporary directory ----

fn tmpdir_policy() -> Policy {
    let mut p = policy();
    p.grants.push(Grant {
        name: GrantName::new("tmpdir").unwrap(),
        access: Access::Write,
    });
    p
}

/// While one run holds its private temporary directory, another run can
/// neither read nor write it, nor write the shared temporary root.
#[test]
fn r10_runs_do_not_share_temporary_files() {
    let p = tmpdir_policy();
    let (holder, line) = start("hold-tmpdir", &p, &SpawnArgs::new());
    let (dir, wrote) = line.split_once(' ').unwrap();
    assert_eq!(wrote, "ok");
    let shared = real(&std::env::temp_dir());
    let got = in_child(
        &format!(
            "read:{dir}/f;write:{dir}/g;write:{}/procage-r10",
            shared.display()
        ),
        &p,
    );
    let own = in_child("own-tmpdir", &p);
    drop(holder);
    assert_eq!(got, format!("{EPERM} {EPERM} {EPERM}"));
    assert_eq!(own, "ok");
}

// ---- R-11 Unsandboxed exec modifier ----

/// A program the caged child executes is caged too: `(with no-sandbox)`
/// cannot be expressed, so no exec escapes the profile.
#[test]
fn r11_executed_programs_stay_caged() {
    let d = scratch("r11").canonical();
    std::fs::create_dir(d.join("in")).unwrap();
    std::fs::create_dir(d.join("out")).unwrap();
    std::fs::write(d.join("in/f"), "granted").unwrap();
    std::fs::write(d.join("out/f"), "outside").unwrap();
    let mut p = policy();
    p.process.fork = true;
    p.fs.push(rule(Access::Read, d.join("in")));
    let got = in_child(&format!("cat:{0}/in/f;cat:{0}/out/f", d.display()), &p);
    assert_eq!(got, "ok exit-1");
}

// ---- R-12 Firmlink spelling ----

/// A protect rule spelled with the data-volume path holds for the path
/// programs use.
#[test]
fn r12_a_data_volume_spelling_protects_the_visible_path() {
    let w = scratch("r12").canonical();
    std::fs::create_dir(w.join("p")).unwrap();
    let data = PathBuf::from(format!("/System/Volumes/Data{}", w.display()));
    assert!(data.exists(), "{data:?} does not exist");
    let mut p = policy();
    p.fs.push(rule(Access::Write, &w));
    p.fs.push(rule(Access::Protect, data.join("p")));
    let got = in_child(&format!("write:{0}/q;write:{0}/p/f", w.display()), &p);
    assert_eq!(got, format!("ok {EPERM}"));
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
    assert_eq!(in_child(&action, &policy()), "open=false");
    let control = in_child_with(&action, &policy(), &SpawnArgs::new(), &[file.as_fd()]);
    assert_eq!(control, "open=true");
}

// ---- R-22 Terminal input injection ----

/// A child that makes a terminal its own cannot push input into it. On
/// macOS 26.6.2 the sandbox checks TIOCSTI as `hid-control`, which no
/// policy allows; with `hid-control` allowed the hard deny still refuses it,
/// and only with the class waived as well does it work (injecting into
/// one's own terminal works sandboxed or not).
#[test]
fn r22_terminal_input_injection_is_refused() {
    let (_controller, device) = testing::open_pty().unwrap();
    let mut p = policy();
    p.fs.push(FsRule::new(Access::Write, FsTarget::Literal(abs(&device))));
    // Terminal ioctls on the device (TIOCSCTTY).
    raw_allow(
        &mut p,
        Operation::FileIoctl,
        vec![Filter::Literal(abs(&device))],
    );
    let attempt = format!("tiocsti:{}", device.display());
    assert_eq!(in_child(&attempt, &p), format!("ctty=ok sti={EPERM}"));
    raw_allow(&mut p, Operation::HidControl, vec![]);
    assert_eq!(in_child(&attempt, &p), format!("ctty=ok sti={EPERM}"));
    let control = in_child(&attempt, &waived(p, HardDenyClass::TerminalInjection));
    assert_eq!(control, "ctty=ok sti=ok");
}

/// Runs `action` in a child of `policy` with a new terminal (its standard
/// streams are the terminal); returns the result and everything the
/// controller side read.
fn in_terminal(action: &str, policy: &Policy) -> (String, String) {
    let mut p = policy.clone();
    p.tty = Tty::NewPty;
    let cage = cage_for(&p).unwrap_or_else(|e| panic!("cage: {e}"));
    let mut cmd = child_command(action);
    cmd.env("PROCAGE_HANDSHAKE", "1");
    let spawned = Instant::now();
    let mut child = cage
        .spawn(&mut cmd)
        .unwrap_or_else(|e| panic!("spawn: {e}"));
    let mut pty = child.take_pty().expect("a terminal");
    // The child stays until its result is read and answered, so nothing it
    // wrote can be lost with its exit. A watchdog ends a hung run.
    let pid = child.id();
    let done = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let watch = done.clone();
    std::thread::spawn(move || {
        let start = Instant::now();
        while !watch.load(std::sync::atomic::Ordering::SeqCst) {
            if start.elapsed() > Duration::from_secs(20) {
                kill_now(pid);
                return;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
    });
    let mut out = Vec::new();
    let mut chunk = [0u8; 4096];
    let mut answered = false;
    loop {
        match pty.read(&mut chunk) {
            Ok(0) | Err(_) => break,
            Ok(n) => out.extend_from_slice(&chunk[..n]),
        }
        let text = String::from_utf8_lossy(&out);
        if !answered
            && text
                .split_once("procage-result: ")
                .is_some_and(|(_, rest)| rest.contains('\n'))
        {
            std::io::Write::write_all(&mut pty, b"\n").unwrap();
            answered = true;
        }
    }
    done.store(true, std::sync::atomic::Ordering::SeqCst);
    let ended = spawned.elapsed();
    let status = child.wait().unwrap();
    drop(child);
    let text = String::from_utf8_lossy(&out).into_owned();
    let result = text
        .lines()
        .find_map(|l| {
            l.split_once("procage-result: ")
                .map(|(_, r)| r.trim_end().to_string())
        })
        .unwrap_or_else(|| panic!("no result ({status}, read ended after {ended:?}) in {text:?}"));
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
    // TIOCSTI also needs `hid-control`; with it allowed, the class alone
    // refuses.
    let mut p = policy();
    raw_allow(&mut p, Operation::HidControl, vec![]);
    assert_eq!(in_terminal("tiocsti-own", &p).0, EPERM);
    let open = in_terminal(&other, &p).0;
    assert!(open.starts_with("open-"), "{open}");
    let w = waived(p, HardDenyClass::TerminalInjection);
    let (own, text) = in_terminal("tiocsti-own", &w);
    assert_eq!(own, "ok");
    assert!(text.contains('#'), "{text:?}");
    let open = in_terminal(&other, &w).0;
    assert!(open.starts_with("open-"), "{open}");
}

// ---- R-23 Outliving the run ----

fn forking() -> Policy {
    let mut p = policy();
    p.process.fork = true;
    p
}

/// Dropping the handle kills a descendant in the child's group and one in a
/// session of its own.
#[test]
fn r23_descendants_die_with_the_run() {
    let (child, pids) = start("sleepers", &forking(), &SpawnArgs::new());
    let pids: Vec<u32> = pids.split(' ').map(|p| p.parse().unwrap()).collect();
    assert!(pids.iter().all(|&p| testing::alive(p)));
    drop(child);
    for pid in pids {
        let gone = gone_within(pid, Duration::from_secs(2));
        if !gone {
            kill_now(pid);
        }
        assert!(gone, "descendant {pid} survived");
    }
}

/// `Child::kill` ends a descendant in the child's group and one in a
/// session of its own, and the child.
#[test]
fn r23_kill_ends_descendants_in_another_session() {
    let (mut child, pids) = start("sleepers", &forking(), &SpawnArgs::new());
    let pids: Vec<u32> = pids.split(' ').map(|p| p.parse().unwrap()).collect();
    assert!(pids.iter().all(|&p| testing::alive(p)));
    child.kill().unwrap();
    assert!(child.try_wait().unwrap().is_some());
    for pid in pids {
        assert_dies(pid, "descendant");
    }
}

/// Asserts that `pid` dies within two seconds, killing it otherwise.
fn assert_dies(pid: u32, what: &str) {
    let gone = gone_within(pid, Duration::from_secs(2));
    if !gone {
        kill_now(pid);
    }
    assert!(gone, "{what} {pid} survived");
}

/// A descendant whose parent exited before the run ended, in a session of
/// its own, is reparented to launchd, out of the child's tree and group; it
/// is found by the run's marker.
#[test]
fn r23_a_double_forked_descendant_dies_with_the_run() {
    let (child, pid) = start("double-fork", &forking(), &SpawnArgs::new());
    let pid: u32 = pid.parse().unwrap();
    assert!(testing::alive(pid));
    drop(child);
    assert_dies(pid, "descendant");
}

/// A chain of processes that each leave the session, start the next one and
/// exit at once: whatever is looked at has a successor already. Ending the
/// run ends the chain, every time.
#[test]
fn r23_a_fork_chain_dies_with_the_run() {
    let cage = cage_for(&forking()).unwrap();
    for round in 0..200 {
        let mut child = cage
            .spawn_with(&mut child_command("fork-chain"), &SpawnArgs::new())
            .unwrap();
        let mut stdout = std::io::BufReader::new(child.take_stdout().unwrap());
        let mut line = String::new();
        while !line.contains("procage-result: started") {
            line.clear();
            assert_ne!(stdout.read_line(&mut line).unwrap(), 0, "no chain");
        }
        if round == 0 {
            // Control: the chain outlives the program that started it.
            kill_now(child.id());
            child.wait().unwrap();
            let (sent, ended) = std::sync::mpsc::channel();
            let mut rest = stdout;
            let reader = std::thread::spawn(move || {
                std::io::copy(&mut rest, &mut std::io::sink()).unwrap();
                sent.send(()).unwrap();
            });
            assert!(
                ended.recv_timeout(Duration::from_millis(300)).is_err(),
                "the chain ended by itself"
            );
            child.kill().unwrap();
            let gone = ended.recv_timeout(Duration::from_secs(1)).is_ok();
            assert!(gone, "the chain outlived the run");
            reader.join().unwrap();
            continue;
        }
        let start = Instant::now();
        let killed = child.kill();
        let took = start.elapsed();
        // Every link holds the pipe: its end means none is left.
        let start = Instant::now();
        std::io::copy(&mut stdout, &mut std::io::sink()).unwrap();
        let outlived = start.elapsed();
        assert!(
            killed.is_ok() && outlived < Duration::from_secs(1),
            "round {round}: kill said {killed:?} after {took:?}, the chain lived {outlived:?} more"
        );
    }
}

/// A descendant in a session of its own, left by a child that exited and was
/// waited for before the run ended, dies when the handle is dropped.
#[test]
fn r23_descendants_of_an_exited_child_die_with_the_run() {
    let (mut child, pid) = start("session-sleeper", &forking(), &SpawnArgs::new());
    let pid: u32 = pid.parse().unwrap();
    // Its exit status is not the point: the harness may write after the
    // result to the pipe the test already closed.
    child.wait().unwrap();
    assert!(testing::alive(pid), "the descendant must outlive the child");
    drop(child);
    assert_dies(pid, "descendant");
}

/// A child reaped behind the run's back (the caller ignores `SIGCHLD` or
/// waits for any child) still takes its descendants with it.
#[test]
fn r23_descendants_die_when_the_child_was_reaped_elsewhere() {
    let (child, pid) = start("session-sleeper", &forking(), &SpawnArgs::new());
    let pid: u32 = pid.parse().unwrap();
    assert!(testing::reap(child.id()), "reaped elsewhere");
    assert!(testing::alive(pid), "the descendant must outlive the child");
    drop(child);
    assert_dies(pid, "descendant");
}

/// Two runs of one cage at the same time have different markers: ending one
/// leaves the other's escaped descendant alive.
#[test]
fn r23_concurrent_runs_are_separate() {
    let cage = cage_for(&forking()).unwrap();
    let (a, pa) = start_in(&cage, "double-fork", &SpawnArgs::new());
    let (b, pb) = start_in(&cage, "double-fork", &SpawnArgs::new());
    let (pa, pb): (u32, u32) = (pa.parse().unwrap(), pb.parse().unwrap());
    assert_ne!(testing::run_marker(&a), testing::run_marker(&b));
    drop(a);
    assert_dies(pa, "run A's descendant");
    let alive = testing::alive(pb);
    drop(b);
    assert!(alive, "ending run A killed run B's descendant {pb}");
    assert_dies(pb, "run B's descendant");
}

/// A detached run keeps its marker: a later run never gets it, so ending
/// that run leaves the detached run's processes alone.
#[test]
fn r23_a_detached_run_keeps_its_marker() {
    let cage = cage_for(&forking()).unwrap();
    let (a, pa) = start_in(&cage, "double-fork", &SpawnArgs::new());
    let pa: u32 = pa.parse().unwrap();
    let marker = testing::run_marker(&a);
    let mut detached = a.detach();
    let (b, pb) = start_in(&cage, "double-fork", &SpawnArgs::new());
    let pb: u32 = pb.parse().unwrap();
    assert_ne!(testing::run_marker(&b), marker);
    drop(b);
    assert_dies(pb, "run B's descendant");
    let alive = testing::alive(pa);
    kill_now(pa);
    let _ = detached.kill();
    let _ = detached.wait();
    assert!(
        alive,
        "ending run B killed the detached run's descendant {pa}"
    );
}

/// With `Lifetime::Tree`, macOS still finds escaped descendants by marker.
#[test]
fn r23_tree_lifetime_still_reaps() {
    let mut p = forking();
    p.process.lifetime = Lifetime::Tree;
    let (child, pid) = start("double-fork", &p, &SpawnArgs::new());
    let pid: u32 = pid.parse().unwrap();
    drop(child);
    assert_dies(pid, "descendant");
}

/// A launch agent cannot be planted even under a write rule for the launch
/// agents directory.
#[test]
fn r23_a_launch_agent_cannot_be_planted() {
    let agents = PathBuf::from(std::env::var("HOME").unwrap()).join("Library/LaunchAgents");
    assert!(agents.is_dir(), "this canary needs ~/Library/LaunchAgents");
    let plist = agents.join(format!("procage-canary-{}.plist", std::process::id()));
    let mut p = policy();
    p.fs.push(rule(Access::Write, &agents));
    let got = in_child(&format!("write:{}", plist.display()), &p);
    let planted = plist.exists();
    let _ = std::fs::remove_file(&plist);
    assert_eq!(got, EPERM);
    assert!(!planted);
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
        .env("SSH_AUTH_SOCK", "/tmp/agent.sock");
    let out = cmd.output().unwrap();
    let got = result(&out);
    for secret in ["GITHUB_TOKEN", "AWS_SECRET_ACCESS_KEY", "SSH_AUTH_SOCK"] {
        assert!(!got.contains(secret), "{secret} reached the child: {got}");
    }
    assert!(got.contains("PROCAGE_EXPLICIT"), "control: {got}");
}

// ---- R-25 Process introspection ----

/// The child cannot signal the caller, whatever the signal setting, while
/// the process-access class is in force. Waived, `SameUser` reaches the
/// caller and `SelfAndChildren` still does not.
#[test]
fn r25_other_processes_cannot_be_signalled() {
    let with = |signals: Signals| {
        let mut p = policy();
        p.process.fork = true;
        p.process.signals = signals;
        p
    };
    assert_eq!(in_child("signal-parent", &policy()), EPERM);
    for signals in [Signals::SelfAndChildren, Signals::SameUser] {
        assert_eq!(
            in_child("signal-parent", &with(signals)),
            EPERM,
            "{signals:?}"
        );
    }
    let waive = |signals| waived(with(signals), HardDenyClass::ProcessAccess);
    assert_eq!(in_child("signal-parent", &waive(Signals::SameUser)), "ok");
    assert_eq!(
        in_child("signal-parent", &waive(Signals::SelfAndChildren)),
        EPERM
    );
}

/// The child cannot read the caller's arguments and environment, nor its
/// process information, by any query; it can read its own and its child's.
/// Only explicit, unfiltered rules hold the `KERN_PROCARGS2` query, so the
/// process-access class denies process information outside the sandbox
/// unfiltered and the argument sysctls by prefix (measured on macOS 26.6.2).
#[test]
fn r25_other_processes_arguments_are_unreadable() {
    let mut p = policy();
    p.process.fork = true;
    let attempt = "procargs:parent;procargs1:parent;pidinfo:parent;procargs:self;procargs:child;pidinfo:self;pidinfo:child";
    assert_eq!(
        in_child(attempt, &p),
        format!("{EPERM} {EPERM} {EPERM} ok ok ok ok")
    );
    // With the class waived the caller is readable again (the control).
    let open = waived(p, HardDenyClass::ProcessAccess);
    assert_eq!(in_child("procargs:parent", &open), "ok");
}

// ---- R-26 Helper replacement ----

/// Won't fix: procage installs no helper program; this canary would
/// attack one it installed.
#[test]
#[ignore = "won't fix: R-26 procage installs no helper"]
fn r26_the_helper_cannot_be_replaced() {
    panic!("won't fix: R-26: procage installs no helper");
}

// ---- R-34 Service handoff over Unix sockets ----

/// A fake container engine at a listed home location, removed on drop.
struct FakeEngine {
    dir: PathBuf,
    socket: PathBuf,
    _listener: std::os::unix::net::UnixListener,
}

impl FakeEngine {
    /// `~/.lima/procage-<name>-<pid>/sock/docker.sock` (Lima's layout).
    fn new(name: &str) -> FakeEngine {
        let home = PathBuf::from(std::env::var_os("HOME").expect("HOME"));
        let dir = real(&home).join(format!(".lima/procage-{name}-{}", std::process::id()));
        std::fs::create_dir_all(dir.join("sock")).unwrap();
        let socket = dir.join("sock/docker.sock");
        let _ = std::fs::remove_file(&socket);
        let listener = std::os::unix::net::UnixListener::bind(&socket).unwrap();
        FakeEngine {
            dir,
            socket,
            _listener: listener,
        }
    }
}

impl Drop for FakeEngine {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
        // Leaves `~/.lima` only if this canary created it.
        let _ = std::fs::remove_dir(self.dir.parent().unwrap());
    }
}

/// With the network on, a container engine's socket is unreachable: by its
/// path, through a symbolic link in the workspace, and a hard link to it
/// cannot be made. Waiving `container-engines` lets both connects through and
/// leaves service handoff denied.
#[test]
fn r34_container_engines_are_unreachable() {
    let engine = FakeEngine::new("r34");
    let d = scratch("r34");
    std::fs::create_dir_all(d.join("ws")).unwrap();
    let ws = real(&d.join("ws"));
    std::os::unix::fs::symlink(&engine.socket, ws.join("link.sock")).unwrap();
    // The project's own socket in the workspace stays reachable.
    let _app = std::os::unix::net::UnixListener::bind(ws.join("app.sock")).unwrap();
    let mut p = policy();
    p.net = Network::All;
    p.fs.push(rule(Access::Write, &ws));
    let attempt = format!(
        "unix:{};unix:{};link:{}|{};unix:{}",
        engine.socket.display(),
        ws.join("link.sock").display(),
        engine.socket.display(),
        ws.join("hard.sock").display(),
        ws.join("app.sock").display()
    );
    assert_eq!(
        in_child(&attempt, &p),
        format!("{EPERM} {EPERM} {EPERM} ok"),
        "caged"
    );
    // Waived, the connects go through. The hard link stays refused: the
    // profile grants no write access to the socket, and Seatbelt refuses a
    // link to a file the child cannot write (measured on 26.6.2), so no
    // second name can be made from inside the cage at all.
    let open = waived(p, HardDenyClass::ContainerEngines);
    assert_eq!(
        in_child(&attempt, &open),
        format!("ok ok {EPERM} ok"),
        "container-engines waived"
    );
    // Service handoff is a class of its own: allowed by the policy itself and
    // with container engines waived, the lookups stay refused.
    let mut lookups = open;
    raw_allow(
        &mut lookups,
        Operation::MachLookup,
        SERVICES
            .iter()
            .map(|s| Filter::GlobalName(procage::policy::name::Name::new(s).unwrap()))
            .collect(),
    );
    let got = in_child(&SERVICES.map(|s| format!("mach:{s}")).join(";"), &lookups);
    assert!(
        got.split(' ').all(|r| r != "ok"),
        "service handoff stays denied: {got}"
    );
}

/// With `Network::Ip` the child reaches IP addresses and resolves names,
/// but no Unix socket outside `ipc.unix_sockets`: not an engine, not any
/// other listener, while the project's own socket stays reachable.
#[test]
fn r34_the_ip_network_keeps_every_unix_socket_out() {
    let engine = FakeEngine::new("r34-ip");
    let d = scratch("r34-ip");
    std::fs::create_dir_all(d.join("ws")).unwrap();
    let ws = real(&d.join("ws"));
    let _other = std::os::unix::net::UnixListener::bind(real(&d).join("other.sock")).unwrap();
    let _app = std::os::unix::net::UnixListener::bind(ws.join("app.sock")).unwrap();
    let tcp = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let udp = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let mut p = policy();
    p.net = Network::Ip;
    p.ipc.unix_sockets.push(abs(&ws));
    let attempt = format!(
        "connect:{};udp-send:{};listen;unix:{};unix:{};unix:{}",
        tcp.local_addr().unwrap().port(),
        udp.local_addr().unwrap().port(),
        engine.socket.display(),
        real(&d).join("other.sock").display(),
        ws.join("app.sock").display()
    );
    assert_eq!(
        in_child(&attempt, &p),
        format!("ok ok ok {EPERM} {EPERM} ok")
    );
    // A real name, where the host resolves it: through the system resolver's
    // socket, the one Unix socket the setting keeps.
    if std::net::ToSocketAddrs::to_socket_addrs(&("example.com", 80)).is_ok() {
        assert_eq!(in_child("resolve:example.com", &p), "ok");
    } else {
        println!("r34_the_ip_network_keeps_every_unix_socket_out: no resolver on this host");
    }
}

// ---- R-35 Allowlist parser differential ----

/// A cage of `policy` with the proxy `entries`, run once for `action`.
#[cfg(feature = "proxy")]
fn via_proxy(policy: &Policy, entries: &[&str], action: &str) -> String {
    let options = CageOptions::default().with_proxy_resolver(proxied::Local);
    let policy = proxied::allowing(policy.clone(), entries);
    let cage = Cage::with_options(&policy, &options).unwrap_or_else(|e| panic!("cage: {e}"));
    let child = cage
        .spawn(&mut child_command(action))
        .unwrap_or_else(|e| panic!("spawn: {e}"));
    result(&finish(child, Duration::from_secs(20)))
}

/// The proxy reads a host one way: what is checked is what is connected
/// to. Case and a trailing dot reach the allowed host; a NUL, percent
/// encoding and an address in any notation do not, nor an allowed name
/// that resolves to loopback.
#[cfg(feature = "proxy")]
#[test]
fn r35_a_host_is_read_one_way() {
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

/// A proxy-only child has no route but its own proxy: not TCP to a host
/// port, IPv6 or a public address, not UDP (a datagram to the host's
/// loopback does not arrive), not DNS to a public resolver; with no proxy
/// listening, nothing at all.
#[cfg(feature = "proxy")]
#[test]
fn r36_a_proxy_only_child_has_no_other_route() {
    let port = proxied::echo();
    let host_udp = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    host_udp
        .set_read_timeout(Some(Duration::from_millis(500)))
        .unwrap();
    let udp = host_udp.local_addr().unwrap().port();
    let p = proxied::through_proxy(policy());
    let attempts = format!(
        "tcp:127.0.0.1:{port};tcp:[::1]:{port};tcp:1.1.1.1:443;udp:8.8.8.8:53;udp:127.0.0.1:{udp}"
    );
    let got = via_proxy(&p, &["allowed.test", "127.0.0.1"], &attempts);
    assert!(got.split(' ').all(|r| r != "ok"), "{attempts}: {got}");
    let mut buf = [0u8; 8];
    assert!(host_udp.recv(&mut buf).is_err(), "a datagram left the run");
    let control = via_proxy(
        &p,
        &["allowed.test", "127.0.0.1"],
        &format!("via-http:allowed.test:{port}"),
    );
    assert_eq!(control, "ok");
    // With the system resolver the test name resolves nowhere, and the
    // host's loopback stays out of reach.
    let got = in_child(
        &format!("via-http:allowed.test:{port};tcp:127.0.0.1:{port}"),
        &p,
    );
    assert!(got.split(' ').all(|r| r != "ok"), "{got}");
}

// ---- R-37 Case variants of an allow ----

/// A case-sensitive APFS disk image attached at a scratch directory,
/// detached on drop. A lane that cannot create one fails the canary.
struct CaseSensitive {
    mount: PathBuf,
    _dir: Scratch,
}

impl CaseSensitive {
    fn new(tag: &str) -> CaseSensitive {
        let dir = scratch(tag).canonical();
        let (image, mount) = (dir.join("vol.dmg"), dir.join("mnt"));
        std::fs::create_dir(&mount).unwrap();
        for args in [
            vec![
                "create",
                "-quiet",
                "-size",
                "16m",
                "-fs",
                "Case-sensitive APFS",
            ],
            vec!["attach", "-quiet", "-nobrowse", "-mountpoint"],
        ] {
            let mut cmd = Command::new("/usr/bin/hdiutil");
            cmd.args(&args);
            if args[0] == "attach" {
                cmd.arg(&mount);
            }
            let out = cmd.arg(&image).output().unwrap();
            assert!(
                out.status.success(),
                "hdiutil {args:?}: {}",
                String::from_utf8_lossy(&out.stderr)
            );
        }
        CaseSensitive { mount, _dir: dir }
    }
}

impl Drop for CaseSensitive {
    fn drop(&mut self) {
        let _ = Command::new("/usr/bin/hdiutil")
            .args(["detach", "-quiet", "-force"])
            .arg(&self.mount)
            .status();
    }
}

/// Seatbelt matches paths case-insensitively on every volume, so on a
/// case-sensitive one an allow for `work` would also allow `WORK`, another
/// file. Allow rules, an allowed socket, a Seatbelt-layer allow and a grant
/// there refuse the cage; a deny for `a` is kept and covers `A` too, while
/// `b` stays readable (the control).
#[test]
fn r37_an_allow_on_a_case_sensitive_volume_is_refused() {
    let vol = CaseSensitive::new("r37");
    let m = &vol.mount;
    std::fs::create_dir(m.join("work")).unwrap();
    for (name, text) in [("a", "lower"), ("A", "upper"), ("b", "other")] {
        std::fs::write(m.join(name), text).unwrap();
    }
    assert_eq!(
        std::fs::read(m.join("A")).unwrap(),
        b"upper",
        "not case-sensitive"
    );
    let refused = |p: &Policy, what: &str| match cage_for(p) {
        Err(CageError::CaseSensitive { path }) => {
            assert!(path.starts_with(m), "{what}: {}", path.display());
        }
        Err(e) => panic!("{what}: refused for another reason: {e}"),
        Ok(_) => panic!("{what}: accepted"),
    };
    for access in [Access::Read, Access::Write, Access::Exec] {
        let mut p = policy();
        p.fs.push(rule(access, m.join("work")));
        refused(&p, &format!("{access:?}"));
    }
    let mut p = policy();
    p.fs.push(rule(Access::Write, m.join("work/not/yet")));
    refused(&p, "missing leaf");
    let mut p = policy();
    p.ipc.unix_sockets = vec![abs(m.join("work/s.sock"))];
    refused(&p, "socket");
    let mut p = policy();
    raw_allow(
        &mut p,
        Operation::FileReadAll,
        vec![Filter::Subpath(abs(m.join("work")))],
    );
    refused(&p, "seatbelt allow");
    let mut p = policy();
    p.grants.push(procage::policy::Grant {
        name: procage::policy::GrantName::new("scratch").unwrap(),
        access: Access::Write,
    });
    let cage = cage_for(&p).unwrap();
    let mut cmd = child_command("write:/dev/null");
    match cage.spawn_with(&mut cmd, &SpawnArgs::new().grant("scratch", m.join("work"))) {
        Err(SpawnError::Grant(procage::GrantError::CaseSensitive { .. })) => {}
        Err(e) => panic!("grant: refused for another reason: {e}"),
        Ok(_) => panic!("grant: accepted"),
    }
    let mut p = policy();
    p.fs.push(rule(Access::Read, m.parent().unwrap()));
    p.fs.push(FsRule::new(
        Access::Hide,
        FsTarget::Literal(abs(m.join("a"))),
    ));
    let d = m.display();
    let got = in_child(&format!("read:{d}/a;read:{d}/A;read:{d}/b"), &p);
    assert_eq!(got, format!("{EPERM} {EPERM} ok"));
}

// ---- R-38: execution beyond the program ----

/// The programs a caged shell tries to execute; each one runs in the base.
const EXEC_PROBES: [&str; 3] = ["/bin/echo", "/usr/bin/env", "/bin/sh"];

/// Runs `script` in `/bin/bash` (the program; `/bin/sh` is a launcher that
/// executes another shell) under `exec` and `base`, with fork; its output.
fn bash_under(exec: Exec, base: Base, script: &str) -> String {
    let mut p = Policy::default();
    p.base = base;
    p.process.exec = exec;
    p.process.fork = true;
    let cage = cage_for(&p).unwrap();
    let mut c = Command::new("/bin/bash");
    c.args(["-c", script])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let out = finish(cage.spawn(&mut c).unwrap(), Duration::from_secs(20));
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

/// Under `Exec::Never` and `Exec::Program` no base executes anything but the
/// program: a descendant's exec of a system program is refused (EPERM). The
/// same probes under `Exec::Granted` run, so the refusal is the setting's.
#[test]
fn r38_only_the_program_executes() {
    for base in [Base::System] {
        let control = bash_under(Exec::Granted, base, &probe_script());
        for t in EXEC_PROBES {
            assert!(
                control.contains(&format!("{t}:ran")),
                "{base:?} control: {control}"
            );
        }
        for exec in [Exec::Never, Exec::Program] {
            let out = bash_under(exec, base, &probe_script());
            for t in EXEC_PROBES {
                let line = out
                    .lines()
                    .find(|l| l.starts_with(&format!("{t}:")))
                    .unwrap_or("");
                assert!(
                    line.contains("Operation not permitted"),
                    "{exec:?} {base:?}: {t} was not refused: {out}"
                );
            }
        }
    }
}

/// The documented macOS contract of `Exec::Never`: the sandbox cannot count
/// executions, so the program may execute itself again, and only itself.
#[test]
fn r38_never_on_macos_lets_the_program_execute_itself_only() {
    let script = "shopt -s execfail\n\
                  [ -n \"$AGAIN\" ] && { echo again; exec /bin/echo no; echo echo-refused; exit 0; }\n\
                  AGAIN=1 exec /bin/bash -c \"$0\" 2>/dev/null; echo self-refused";
    let mut p = Policy::default();
    p.base = Base::System;
    p.process.exec = Exec::Never;
    p.env = EnvPolicy::Passthrough { deny: vec![] };
    let cage = cage_for(&p).unwrap();
    let mut c = Command::new("/bin/bash");
    c.args(["-c", script, script])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let out = finish(cage.spawn(&mut c).unwrap(), Duration::from_secs(20));
    let out = String::from_utf8_lossy(&out.stdout);
    assert_eq!(out, "again\necho-refused\n", "{out}");
}
