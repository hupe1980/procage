//! The runtime base on a real kernel: a C program, a Rust program (this
//! test binary, started with a role) and `/bin/echo` start under it with
//! `Exec::Never`, and on macOS a Homebrew program when one is installed;
//! nothing that looks around, executes, writes or connects gets through.
//! On macOS a program named through a symbolic link fails with
//! `SpawnError::ProgramLink`.

#![cfg(any(target_os = "macos", target_os = "linux"))]

#[path = "support/scratch.rs"]
mod scratch_support;
use scratch_support::Scratch;

use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

#[cfg(target_os = "linux")]
use procage::linux::CageOptionsExt;
#[cfg(target_os = "linux")]
use procage::policy::Tier;
use procage::policy::{Base, Exec, LowerOptions, Policy};
use procage::{Cage, CageOptions, SpawnError};

/// Set in the caged copy of this binary: what to probe.
const ROLE: &str = "PROCAGE_RUNTIME_PROBE";

fn scratch(tag: &str) -> Scratch {
    Scratch::at(std::env::temp_dir().join(format!("procage-runtime-{}-{tag}", std::process::id())))
        .canonical()
}

fn policy() -> Policy {
    let mut p = Policy::default();
    p.base = Base::Runtime;
    p.process.exec = Exec::Never;
    p
}

#[cfg(target_os = "linux")]
fn cages(policy: &Policy) -> Vec<(String, Cage)> {
    let tiers = match procage::linux::probe().tier {
        Some(Tier::T1) => vec![Tier::T1, Tier::T2],
        Some(Tier::T2) => vec![Tier::T2],
        _ => panic!("these tests need Landlock"),
    };
    tiers
        .into_iter()
        .map(|tier| {
            let options = CageOptions::default()
                .with_tier(tier)
                .with_lower(LowerOptions::default().accept_spawn_snapshot());
            let cage = Cage::with_options(policy, &options).unwrap_or_else(|e| panic!("{e}"));
            (format!("{tier:?}"), cage)
        })
        .collect()
}

#[cfg(target_os = "macos")]
fn cages(policy: &Policy) -> Vec<(String, Cage)> {
    let options = CageOptions::default().with_lower(LowerOptions::default());
    vec![(
        "macos".into(),
        Cage::with_options(policy, &options).unwrap_or_else(|e| panic!("{e}")),
    )]
}

fn run(cage: &Cage, program: &Path, args: &[&str]) -> procage::Output {
    let mut cmd = Command::new(program);
    cmd.args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    cage.spawn(&mut cmd)
        .unwrap_or_else(|e| panic!("{}: {e}", program.display()))
        .output()
        .unwrap()
}

fn starts(cage: &Cage, tier: &str, program: &Path, args: &[&str], expect: &str) {
    let out = run(cage, program, args);
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        out.status.success() && stdout.contains(expect),
        "{tier}: {} {args:?}: {:?}\n{stdout}\n{}",
        program.display(),
        out.status,
        String::from_utf8_lossy(&out.stderr)
    );
}

/// A C program built by the test, `/bin/echo`, this Rust binary and on
/// macOS the Homebrew programs that are installed start and print.
#[test]
fn programs_start() {
    let dir = scratch("programs");
    let c = dir.join("hello");
    std::fs::write(
        dir.join("hello.c"),
        "#include <stdio.h>\nint main(void) { puts(\"hello from c\"); return 0; }\n",
    )
    .unwrap();
    let built = Command::new("cc")
        .arg("-o")
        .arg(&c)
        .arg(dir.join("hello.c"))
        .status()
        .is_ok_and(|s| s.success());
    let rust = std::fs::canonicalize(std::env::current_exe().unwrap()).unwrap();
    for (tier, cage) in cages(&policy()) {
        starts(&cage, &tier, Path::new("/bin/echo"), &["hello"], "hello");
        if built {
            starts(&cage, &tier, &c, &[], "hello from c");
        } else {
            eprintln!("no C compiler: the C program is skipped");
        }
        starts(&cage, &tier, &rust, &["--list"], "probe: test");
        #[cfg(target_os = "macos")]
        for name in ["jq", "rg", "node"] {
            let link = Path::new("/opt/homebrew/bin").join(name);
            if let Ok(real) = std::fs::canonicalize(&link) {
                let out = run(&cage, &real, &["--version"]);
                assert!(
                    out.status.success() && !out.stdout.is_empty(),
                    "{}: {:?}\n{}",
                    real.display(),
                    out.status,
                    String::from_utf8_lossy(&out.stderr)
                );
            }
        }
    }
}

/// The caged half of `nothing_else_gets_through`: each probe prints
/// `PROBE <name> allowed|refused`. Without the role it does nothing.
#[test]
fn probe() {
    let Ok(work) = std::env::var(ROLE) else {
        return;
    };
    let report = |name: &str, allowed: bool| {
        println!(
            "PROBE {name} {}",
            if allowed { "allowed" } else { "refused" }
        );
    };
    report(
        "read-passwd",
        std::fs::read("/etc/passwd").is_ok() || std::fs::read("/private/etc/passwd").is_ok(),
    );
    for dir in std::env::var("PROCAGE_RUNTIME_DIRS").unwrap().split(':') {
        report(&format!("list:{dir}"), std::fs::read_dir(dir).is_ok());
    }
    report(
        "exec-sh",
        Command::new("/bin/sh")
            .args(["-c", "exit 0"])
            .status()
            .is_ok_and(|s| s.success()),
    );
    report(
        "write",
        std::fs::write(Path::new(&work).join("written"), "x").is_ok(),
    );
    let port = std::env::var("PROCAGE_RUNTIME_PORT").unwrap();
    report(
        "connect",
        std::net::TcpStream::connect(format!("127.0.0.1:{port}")).is_ok(),
    );
}

/// Under the runtime base the program reads nothing personal, lists no
/// system directory, executes nothing, writes nothing and reaches no
/// network.
#[test]
fn nothing_else_gets_through() {
    let work = scratch("refusals");
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port().to_string();
    let candidates = [
        "/usr/lib",
        "/etc",
        "/private/etc",
        "/opt/homebrew",
        "/opt/homebrew/Cellar",
        "/usr/local/Cellar",
        "/Library/Developer/CommandLineTools",
        "/Applications/Xcode.app/Contents",
    ];
    let dirs: Vec<&str> = candidates
        .into_iter()
        .filter(|d| Path::new(d).is_dir())
        .collect();
    let rust = std::fs::canonicalize(std::env::current_exe().unwrap()).unwrap();
    for (tier, cage) in cages(&policy()) {
        let mut cmd = Command::new(&rust);
        cmd.args(["--exact", "probe", "--nocapture", "--test-threads=1"])
            .env(ROLE, &*work)
            .env("PROCAGE_RUNTIME_DIRS", dirs.join(":"))
            .env("PROCAGE_RUNTIME_PORT", &port)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let out = cage.spawn(&mut cmd).unwrap().output().unwrap();
        let stdout = String::from_utf8_lossy(&out.stdout);
        let probes: Vec<(&str, &str)> = stdout
            .lines()
            .filter_map(|l| l.split_once("PROBE ").map(|(_, p)| p))
            .filter_map(|l| l.split_once(' '))
            .collect();
        let mut want: Vec<(String, &str)> = vec![("read-passwd".into(), "refused")];
        want.extend(dirs.iter().map(|d| (format!("list:{d}"), "refused")));
        want.extend([
            ("exec-sh".into(), "refused"),
            ("write".into(), "refused"),
            ("connect".into(), "refused"),
        ]);
        let got: Vec<(String, &str)> = probes.iter().map(|(n, r)| (n.to_string(), *r)).collect();
        assert_eq!(
            got,
            want,
            "{tier}: {:?}\n{stdout}\n{}",
            out.status,
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(!work.join("written").exists(), "{tier}");
    }
    listener.set_nonblocking(true).unwrap();
    assert!(listener.accept().is_err(), "a caged connect got through");
}

/// The page size is readable (`getconf`, through libc's `sysctlbyname`),
/// the host name is not (`hostname`).
#[cfg(target_os = "macos")]
#[test]
fn sysctls() {
    for (_, cage) in cages(&policy()) {
        for (program, args, readable) in [
            ("/usr/bin/getconf", &["PAGESIZE"][..], true),
            ("/bin/hostname", &[][..], false),
        ] {
            let out = run(&cage, Path::new(program), args);
            assert_eq!(
                out.status.success() && !out.stdout.is_empty(),
                readable,
                "{program}: {:?} {}",
                out.status,
                String::from_utf8_lossy(&out.stderr)
            );
        }
    }
}

/// `/bin/echo` under the runtime base leaves nothing in the violation
/// record: every probe it makes is allowed or denied quietly.
#[cfg(target_os = "macos")]
#[test]
fn echo_reports_nothing() {
    let options = CageOptions::default().with_violations();
    let cage = Cage::with_options(&policy(), &options).unwrap();
    let mut cmd = Command::new("/bin/echo");
    cmd.arg("quiet").stdout(Stdio::null()).stderr(Stdio::null());
    let mut child = cage.spawn(&mut cmd).unwrap();
    assert!(child.wait().unwrap().success());
    let record = child.violations();
    let found: Vec<_> = record.iter().collect();
    assert!(found.is_empty(), "{found:?}");
}

/// A program named through a symbolic link: on macOS the run cannot look
/// the link up, and the spawn names both paths; the real path runs. Linux
/// resolves the link without a right on it.
#[test]
fn program_through_a_link() {
    let dir = scratch("link");
    let link: PathBuf = dir.join("echo");
    std::os::unix::fs::symlink("/bin/echo", &link).unwrap();
    for (tier, cage) in cages(&policy()) {
        let mut cmd = Command::new(&link);
        cmd.arg("linked")
            .stdout(Stdio::piped())
            .stderr(Stdio::null());
        let spawned = cage.spawn(&mut cmd);
        if cfg!(target_os = "macos") {
            match spawned {
                Err(SpawnError::ProgramLink { link: l, program }) => {
                    assert_eq!((l, program), (link.clone(), PathBuf::from("/bin/echo")));
                }
                other => panic!("{tier}: {:?}", other.map(|_| ())),
            }
            starts(&cage, &tier, Path::new("/bin/echo"), &["real"], "real");
        } else {
            let out = spawned.unwrap().output().unwrap();
            assert!(
                String::from_utf8_lossy(&out.stdout).contains("linked"),
                "{tier}"
            );
        }
    }
}
