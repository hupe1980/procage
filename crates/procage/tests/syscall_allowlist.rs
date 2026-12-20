//! The syscall allowlist on a real kernel (Linux T1 and T2): programs start
//! under `@startup`, unlisted calls fail with `ENOSYS`, a listed call keeps
//! its deny, misses are recorded by name, and `restrict_self` restricts
//! every thread of a helper process.

#![cfg(target_os = "linux")]

#[path = "support/scratch.rs"]
mod scratch_support;
use scratch_support::Scratch;

use std::path::Path;
use std::process::{Command, Stdio};

use procage::linux::{CageOptionsExt, OnRefusal, restrict_self};
use procage::policy::linux::{Layer, Syscall, SyscallGroup, SyscallSet};
use procage::policy::{AbsPath, Access, Base, Exec, FsRule, FsTarget, LowerOptions, Policy, Tier};
use procage::{Cage, CageOptions, DeniedBy};

/// Set in the caged copy of this binary: which probe to run.
const ROLE: &str = "PROCAGE_ALLOWLIST_PROBE";

fn policy(set: SyscallSet) -> Policy {
    let mut p = Policy::default();
    p.base = Base::Runtime;
    p.process.exec = Exec::Never;
    p.linux = Some(Layer::default().with_syscalls_allow(set));
    p
}

fn cages(policy: &Policy, violations: bool) -> Vec<(String, Cage)> {
    let tiers = match procage::linux::probe().tier {
        Some(Tier::T1) => vec![Tier::T1, Tier::T2],
        Some(Tier::T2) => vec![Tier::T2],
        _ => panic!("these tests need Landlock"),
    };
    tiers
        .into_iter()
        .map(|tier| {
            let mut options = CageOptions::default()
                .with_tier(tier)
                .with_lower(LowerOptions::default().accept_spawn_snapshot());
            if violations {
                options = options.with_violations();
            }
            let cage = Cage::with_options(policy, &options).unwrap_or_else(|e| panic!("{e}"));
            (format!("{tier:?}"), cage)
        })
        .collect()
}

fn me() -> std::path::PathBuf {
    std::fs::canonicalize(std::env::current_exe().unwrap()).unwrap()
}

/// This binary, caged, running the probe `role`: its `PROBE` lines.
fn probe(cage: &Cage, role: &str) -> (procage::Output, Vec<(String, String)>) {
    let mut cmd = Command::new(me());
    cmd.args(["--exact", "caged_probe", "--nocapture", "--test-threads=1"])
        .env(ROLE, role)
        .stdin(Stdio::null());
    let out = cage.output(&mut cmd).unwrap();
    let lines = String::from_utf8_lossy(&out.stdout)
        .lines()
        .filter_map(|l| l.split_once("PROBE ").map(|(_, p)| p.to_string()))
        .filter_map(|l| {
            l.split_once(' ')
                .map(|(a, b)| (a.to_string(), b.to_string()))
        })
        .collect();
    (out, lines)
}

fn outcome(name: &str) -> String {
    match procage::linux::testing::zero_args_call(name) {
        Ok(_) => "ok".into(),
        Err(e) if e == libc::ENOSYS => "enosys".into(),
        Err(e) => format!("errno{e}"),
    }
}

/// The caged half: without the role it does nothing.
#[test]
fn caged_probe() {
    let Ok(role) = std::env::var(ROLE) else {
        return;
    };
    match role.as_str() {
        "calls" => {
            for name in ["getpid", "socket", "personality", "listmount"] {
                println!("PROBE {name} {}", outcome(name));
            }
            let udp = std::net::UdpSocket::bind("127.0.0.1:0").map_err(|e| e.raw_os_error());
            println!(
                "PROBE udp {}",
                match udp {
                    Ok(_) => "ok".to_string(),
                    Err(Some(e)) if e == libc::ENOSYS => "enosys".into(),
                    Err(e) => format!("errno{e:?}"),
                }
            );
        }
        "restrict" | "restrict-kill" => {
            let kill = role == "restrict-kill";
            let (tx, rx) = std::sync::mpsc::channel::<()>();
            let (done_tx, done_rx) = std::sync::mpsc::channel::<String>();
            let worker = std::thread::spawn(move || {
                rx.recv().unwrap();
                done_tx.send(outcome("personality")).unwrap();
            });
            let refusal = if kill {
                OnRefusal::KillProcess
            } else {
                OnRefusal::Enosys
            };
            restrict_self(&SyscallSet::startup(), refusal).unwrap();
            println!("PROBE main-getpid {}", outcome("getpid"));
            if !kill {
                // `@startup` has no `execve`, and restrict_self adds none.
                println!("PROBE main-execve {}", outcome("execve"));
            }
            if kill {
                // Killed here.
                println!("PROBE main-personality {}", outcome("personality"));
            }
            tx.send(()).unwrap();
            println!("PROBE worker-personality {}", done_rx.recv().unwrap());
            println!("PROBE main-personality {}", outcome("personality"));
            worker.join().unwrap();
        }
        other => panic!("unknown role {other}"),
    }
}

/// `/bin/echo`, a C program built by the test and this Rust binary start
/// under each group on every tier.
#[test]
fn programs_start_under_each_group() {
    let dir =
        Scratch::at(std::env::temp_dir().join(format!("procage-allowlist-{}", std::process::id())))
            .canonical();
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
    let cases = [SyscallSet::startup(), SyscallSet::renderer()]
        .into_iter()
        .flat_map(|set| cages(&policy(set), false));
    for (tier, cage) in cases {
        let mut runs: Vec<(&Path, Vec<&str>, &str)> =
            vec![(Path::new("/bin/echo"), vec!["hello"], "hello")];
        let rust = me();
        runs.push((&rust, vec!["--list"], "caged_probe: test"));
        if built {
            runs.push((&c, vec![], "hello from c"));
        }
        for (program, args, expect) in runs {
            let out = cage
                .output(Command::new(program).args(&args).stdin(Stdio::null()))
                .unwrap();
            assert!(
                out.status.success() && String::from_utf8_lossy(&out.stdout).contains(expect),
                "{tier}: {}: {:?}\n{}",
                program.display(),
                out.status,
                String::from_utf8_lossy(&out.stderr)
            );
        }
    }
}

/// Unlisted calls fail with `ENOSYS`; a listed call keeps its deny.
#[test]
fn unlisted_calls_are_enosys_and_listed_calls_keep_their_deny() {
    // Without a network, the socket deny answers first, listed or not.
    for set in [
        SyscallSet::startup(),
        SyscallSet::startup().with(Syscall::Socket),
    ] {
        for (tier, cage) in cages(&policy(set), false) {
            let (out, lines) = probe(&cage, "calls");
            let get = |name: &str| {
                lines
                    .iter()
                    .find(|(n, _)| n == name)
                    .map(|(_, v)| v.clone())
                    .unwrap_or_else(|| {
                        panic!(
                            "{tier}: no {name}: {:?}\n{}",
                            out.status,
                            String::from_utf8_lossy(&out.stderr)
                        )
                    })
            };
            assert_eq!(get("getpid"), "ok", "{tier}");
            assert_eq!(get("personality"), "enosys", "{tier}");
            assert_eq!(get("listmount"), "enosys", "{tier}");
            let got = get("udp");
            assert!(got != "enosys" && got != "ok", "{tier}: {got}");
        }
    }
}

/// With violation reporting, a miss is recorded by name, and still fails
/// with `ENOSYS`.
#[test]
fn misses_are_recorded_by_name() {
    for (tier, cage) in cages(&policy(SyscallSet::startup()), true) {
        let (out, lines) = probe(&cage, "calls");
        assert!(
            lines.contains(&("personality".into(), "enosys".into())),
            "{tier}: {lines:?}"
        );
        let found = out.violations.iter().find(|v| v.operation == "personality");
        assert!(
            found.is_some_and(|v| v.denied_by == DeniedBy::NotGranted),
            "{tier}: {:?}",
            out.violations.iter().collect::<Vec<_>>()
        );
    }
}

/// `@renderer` starts Node.js where it is installed.
#[test]
fn node_starts_under_renderer() {
    let Ok(node) = std::fs::canonicalize("/usr/bin/node")
        .or_else(|_| std::fs::canonicalize("/usr/local/bin/node"))
    else {
        eprintln!("no Node.js: skipped");
        return;
    };
    // Debian's Node.js loads part of its own JavaScript from here: the
    // program's data, which the runtime base leaves to the caller.
    let mut p = policy(SyscallSet::new().with_group(SyscallGroup::Renderer));
    let data = Path::new("/usr/share/nodejs");
    if data.is_dir() {
        let data = AbsPath::try_from(data).unwrap();
        p.fs.push(FsRule::new(Access::Read, FsTarget::Subpath(data)));
    }
    for (tier, cage) in cages(&p, false) {
        let out = cage
            .output(Command::new(&node).args(["-e", "console.log(6*7)"]))
            .unwrap();
        assert!(
            String::from_utf8_lossy(&out.stdout).contains("42"),
            "{tier}: {:?}\n{}",
            out.status,
            String::from_utf8_lossy(&out.stderr)
        );
    }
}

/// `restrict_self` restricts every thread of the process: `ENOSYS` on the
/// main thread and a worker started before the call, or a `SIGSYS` kill.
#[test]
fn restrict_self_restricts_every_thread() {
    use std::os::unix::process::ExitStatusExt;
    let run = |role: &str| {
        Command::new(me())
            .args(["--exact", "caged_probe", "--nocapture", "--test-threads=1"])
            .env(ROLE, role)
            .stdin(Stdio::null())
            .output()
            .unwrap()
    };
    let out = run("restrict");
    let stdout = String::from_utf8_lossy(&out.stdout);
    for line in [
        "PROBE main-getpid ok",
        "PROBE main-execve enosys",
        "PROBE worker-personality enosys",
        "PROBE main-personality enosys",
    ] {
        assert!(stdout.contains(line), "{line}\n{stdout}");
    }
    let out = run("restrict-kill");
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("PROBE main-getpid ok"), "{stdout}");
    assert!(!stdout.contains("main-personality"), "{stdout}");
    assert_eq!(out.status.signal(), Some(libc::SIGSYS), "{:?}", out.status);
}

/// Every call in the table can be denied by name (`acct` used to fail the
/// cage).
#[test]
fn any_known_call_can_be_denied() {
    let mut p = Policy::default();
    p.base = Base::Runtime;
    p.linux = Some(Layer::new(
        vec![Syscall::from_name("acct").unwrap()],
        vec![],
    ));
    cages(&p, false);
}
