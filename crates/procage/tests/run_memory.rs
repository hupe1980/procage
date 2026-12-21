//! The memory limit of a whole run (`limits.run_memory_bytes`) on a real
//! kernel, on both tiers.
//!
//! These tests need a cgroup v2 subtree of the caller's own: start them in
//! a cgroup below it and name it in `PROCAGE_TEST_CGROUP` (`..` for the one
//! above the test's own). Without it they fail. `just linux-cgroup` runs
//! them so, with the caller exempt from the OOM killer.

#![cfg(target_os = "linux")]

#[path = "support/pids.rs"]
mod pids;

use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use procage::linux::{CageOptionsExt, testing};
use procage::policy::{
    AbsPath, Access, Base, Construct, FsRule, FsTarget, Grant, GrantName, HardDenyClass, Lifetime,
    LowerError, LowerOptions, Policy, Relax, Relaxation, Tier,
};
use procage::{Cage, CageError, CageOptions, Output, SpawnArgs, SpawnError};

const MIB: u64 = 1 << 20;

/// Set in the caged copy of this binary: what to do.
const ROLE: &str = "PROCAGE_RUN_MEMORY_ROLE";

/// The delegated cgroup, as the caller names it.
fn named() -> PathBuf {
    std::env::var_os("PROCAGE_TEST_CGROUP")
        .map(PathBuf::from)
        .expect("PROCAGE_TEST_CGROUP names a delegated cgroup (see `just linux-cgroup`)")
}

/// The cgroup of process `pid` as a path (the tests' cgroup namespace has
/// its root at the mount).
fn cgroup_of(pid: &str) -> PathBuf {
    let text = std::fs::read_to_string(format!("/proc/{pid}/cgroup")).unwrap();
    let path = text.lines().find_map(|l| l.strip_prefix("0::/")).unwrap();
    Path::new("/sys/fs/cgroup").join(path)
}

/// The delegated cgroup's path.
fn parent() -> PathBuf {
    std::fs::canonicalize(cgroup_of("self").join(named())).unwrap()
}

fn abs(path: &Path) -> AbsPath {
    AbsPath::try_from(path.to_path_buf()).unwrap()
}

fn tiers() -> Vec<Tier> {
    let tier = procage::linux::probe().tier;
    if let Ok(expected) = std::env::var("PROCAGE_EXPECT_TIER") {
        assert_eq!(tier.map(|t| t.to_string()), Some(expected));
    }
    match tier {
        Some(Tier::T1) => vec![Tier::T1, Tier::T2],
        Some(Tier::T2) => vec![Tier::T2],
        _ => panic!("these tests need Landlock"),
    }
}

/// A policy that can run this test binary and `sh`, limited to `mib`.
fn policy(mib: u64) -> Policy {
    let mut p = Policy::default();
    p.base = Base::System;
    p.process.fork = true;
    let exe = std::fs::canonicalize(std::env::current_exe().unwrap()).unwrap();
    p.fs.push(FsRule::new(
        Access::Exec,
        FsTarget::Subpath(abs(exe.parent().unwrap())),
    ));
    p.limits.run_memory_bytes = Some(mib * MIB);
    p
}

fn options(tier: Tier) -> CageOptions {
    CageOptions::default()
        .with_tier(tier)
        .with_lower(LowerOptions::default().accept_spawn_snapshot())
        .with_cgroup(named())
}

fn cage(policy: &Policy, tier: Tier) -> Cage {
    Cage::with_options(policy, &options(tier)).unwrap_or_else(|e| panic!("{tier}: {e:#}"))
}

/// `count` copies of this binary side by side, each doing `role`.
fn copies(count: usize, role: &str) -> Command {
    let exe = std::fs::canonicalize(std::env::current_exe().unwrap()).unwrap();
    // `sh` gives a background command /dev/null; descriptor 3 keeps the input.
    let one = "\"$0\" --exact caged_role --nocapture --test-threads=1 <&3 &";
    let mut c = Command::new("/bin/sh");
    c.arg("-c")
        .arg(format!("exec 3<&0; {} wait", one.repeat(count)))
        .arg(exe)
        .env(ROLE, role)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    c
}

fn sh(script: &str) -> Command {
    let mut c = Command::new("/bin/sh");
    c.args(["-c", script])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    c
}

fn text(out: &Output) -> String {
    format!(
        "{:?}\n{}{}",
        out.status,
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    )
}

fn until(what: &str, mut done: impl FnMut() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(10);
    while !done() {
        assert!(Instant::now() < deadline, "not within 10 s: {what}");
        std::thread::sleep(Duration::from_millis(5));
    }
}

/// The reason of the one gap in `gaps`, which must be the run limit's.
fn reason(gaps: &[procage::policy::CapabilityGap]) -> String {
    let [gap] = gaps else {
        panic!("one gap expected: {gaps:?}");
    };
    assert_eq!(gap.construct, Construct::LimitRunMemory);
    gap.subject.clone().unwrap()
}

fn refused(policy: &Policy, options: &CageOptions) -> String {
    match Cage::with_options(policy, options) {
        Err(CageError::Lower(LowerError::Gaps(gaps))) => reason(&gaps),
        other => panic!("expected the gap: {:?}", other.map(|_| ())),
    }
}

/// The caged half of these tests; without the role it does nothing.
#[test]
fn caged_role() {
    let Ok(role) = std::env::var(ROLE) else {
        return;
    };
    let (what, arg) = role.split_once(' ').unwrap();
    match what {
        // Touch that many MiB, say so, and hold them.
        "hold" => {
            let mib: usize = arg.parse().unwrap();
            let held = vec![1u8; mib << 20];
            println!("ROLE held");
            std::thread::sleep(Duration::from_millis(1500));
            assert_eq!(std::hint::black_box(&held)[held.len() - 1], 1);
            println!("ROLE done");
        }
        // Try to leave the cgroup `arg/...` or lift its limit.
        "escape" => {
            // The caller says which cgroup this run is in.
            let mut own = String::new();
            std::io::stdin().read_line(&mut own).unwrap();
            let own = Path::new(own.trim());
            let sibling = Path::new(arg);
            for file in [
                own.join("memory.max"),
                own.join("cgroup.procs"),
                sibling.join("cgroup.procs"),
                sibling.join("cgroup.subtree_control"),
            ] {
                let opened = std::fs::OpenOptions::new().write(true).open(&file);
                println!("ROLE write {:?}", opened.map(|_| ()).map_err(|e| e.kind()));
            }
            println!("ROLE clone3 {:?}", testing::clone_into_cgroup(sibling));
        }
        other => panic!("no role {other}"),
    }
}

/// Two related processes, each below the limit per process, cross the
/// run's limit together: that run is ended whole and says why, the run
/// beside it finishes, and both cgroups are gone.
#[test]
fn processes_share_the_limit_and_only_their_run_ends() {
    for tier in tiers() {
        let mut p = policy(160);
        p.limits.data_bytes = Some(140 * MIB);
        let cage = cage(&p, tier);
        let over = cage.spawn(&mut copies(2, "hold 100")).unwrap();
        let beside = cage.spawn(&mut copies(2, "hold 20")).unwrap();
        let cgroups = [&over, &beside].map(|c| cgroup_of(&c.id().to_string()));
        assert_ne!(cgroups[0], cgroups[1]);
        for c in &cgroups {
            assert_eq!(c.parent().unwrap(), parent(), "{tier}");
        }

        let over = over.output().unwrap();
        assert!(
            !text(&over).contains("ROLE done"),
            "{tier}: {}",
            text(&over)
        );
        let exit = over.receipt.exit;
        assert_eq!(
            (exit.signal, exit.ended_by_caller),
            (Some(9), false),
            "{tier}"
        );
        assert_eq!(over.receipt.limits.run_memory_bytes, Some(160 * MIB));
        let used = over.receipt.run_memory.expect("a run limit");
        assert!(used.limit_reached, "{tier}: {used:?}");

        let beside = beside.output().unwrap();
        assert!(beside.success(), "{tier}: {}", text(&beside));
        assert_eq!(text(&beside).matches("ROLE done").count(), 2, "{tier}");
        let used = beside.receipt.run_memory.expect("a run limit");
        assert!(!used.limit_reached, "{tier}: {used:?}");
        if let Some(peak) = used.peak_bytes {
            assert!((40 * MIB..160 * MIB).contains(&peak), "{tier}: {peak}");
        }
        for c in &cgroups {
            assert!(!c.exists(), "{tier}: {}", c.display());
        }
        let json = beside.receipt.to_json();
        assert_eq!(procage::Receipt::from_json(&json).unwrap(), beside.receipt);
    }
}

/// A program killed below the limit did not reach it.
#[test]
fn a_killed_program_did_not_reach_the_limit() {
    for tier in tiers() {
        let mut run = cage(&policy(160), tier)
            .spawn(&mut sh("exec sleep 60"))
            .unwrap();
        run.signal_program(9).unwrap();
        let out = run.output().unwrap();
        let exit = out.receipt.exit;
        assert_eq!(
            (exit.signal, exit.ended_by_caller),
            (Some(9), false),
            "{tier}"
        );
        let used = out.receipt.run_memory.expect("a run limit");
        assert!(!used.limit_reached, "{tier}: {used:?}");
    }
}

/// Without a run limit the same pair finishes, the cage makes no cgroup
/// and the receipt has no run memory.
#[test]
fn without_the_limit_nothing_is_limited_or_reported() {
    for tier in tiers() {
        let mut p = policy(160);
        p.limits.run_memory_bytes = None;
        let run = cage(&p, tier).spawn(&mut copies(2, "hold 100")).unwrap();
        assert_eq!(cgroup_of(&run.id().to_string()), cgroup_of("self"));
        let out = run.output().unwrap();
        assert!(out.success(), "{tier}: {}", text(&out));
        assert_eq!(out.receipt.run_memory, None);
    }
}

/// A caller exempt from the OOM killer does not pass that on: such a run
/// would hang at its limit.
#[test]
fn the_run_is_never_exempt_from_the_oom_killer() {
    let own = std::fs::read_to_string("/proc/self/oom_score_adj").unwrap();
    assert_eq!(own.trim(), "-1000", "the lane starts the caller exempt");
    for tier in tiers() {
        let seconds = if tier == Tier::T1 { "4178" } else { "4179" };
        let run = cage(&policy(64), tier)
            .spawn(&mut sh(&format!("sleep {seconds}; true")))
            .unwrap();
        let args = ["sleep", seconds];
        until("the program runs", || pids::running(&args).is_some());
        let program = pids::running(&args).unwrap();
        let adj = std::fs::read_to_string(format!("/proc/{program}/oom_score_adj")).unwrap();
        assert_eq!(adj.trim(), "0", "{tier}");
        drop(run);
    }
}

/// The caged program can write no cgroup file and start no process in
/// another cgroup, with the namespaces class waived too.
#[test]
fn the_run_cannot_lift_or_leave_its_limit() {
    let sibling = cgroup_of("self");
    for tier in tiers() {
        for waived in [false, true] {
            let mut p = policy(64);
            if waived {
                p.waive.insert(HardDenyClass::Namespaces);
            }
            let role = format!("escape {}", sibling.display());
            let mut command = copies(1, &role);
            command.stdin(Stdio::piped());
            let mut run = cage(&p, tier).spawn(&mut command).unwrap();
            let own = cgroup_of(&run.id().to_string());
            let mut stdin = run.take_stdin().unwrap();
            writeln!(stdin, "{}", own.display()).unwrap();
            drop(stdin);
            let out = run.output().unwrap();
            let shown = text(&out);
            assert_eq!(
                shown.matches("ROLE write Err(PermissionDenied)").count(),
                4,
                "{tier}, waived {waived}: {shown}"
            );
            assert!(
                shown.contains(&format!("ROLE clone3 Err({ENOSYS})")),
                "{tier}, waived {waived}: {shown}"
            );
        }
    }
    // The call works for a process that is not caged: the refusal is the
    // cage's.
    testing::clone_into_cgroup(&sibling).unwrap();
}

/// `ENOSYS`.
const ENOSYS: i32 = 38;

/// A write rule or a write grant that reaches a cgroup file system, from
/// above, inside or through a link, is the gap.
#[test]
fn writing_cgroups_is_the_gap() {
    let link = std::env::temp_dir().join(format!("procage-cg-link-{}", std::process::id()));
    let _ = std::fs::remove_file(&link);
    std::os::unix::fs::symlink(parent(), &link).unwrap();
    for tier in tiers() {
        for path in [Path::new("/sys"), &parent(), &link] {
            let mut p = policy(64);
            p.waive.extend(HardDenyClass::ALL.iter().copied());
            p.fs.push(FsRule::new(Access::Write, FsTarget::Subpath(abs(path))));
            let why = refused(&p, &options(tier));
            assert!(why.contains("lift its own limit"), "{tier}: {why}");
        }
        let mut p = policy(64);
        p.grants.push(Grant {
            name: GrantName::new("out").unwrap(),
            access: Access::Write,
        });
        p.waive.extend(HardDenyClass::ALL.iter().copied());
        let cage = cage(&p, tier);
        let args = SpawnArgs::new().grant("out", &link);
        match cage.spawn_with(&mut sh("true"), &args) {
            Err(SpawnError::Gaps(gaps)) => {
                assert!(reason(&gaps).contains("lift its own limit"));
            }
            other => panic!("{tier}: {:?}", other.map(|_| ())),
        }
    }
    std::fs::remove_file(&link).unwrap();
}

/// Each reason the limit cannot hold is named when the cage is made, and
/// only the named relaxation gives the limit up.
#[test]
fn every_reason_is_a_gap_when_the_cage_is_made() {
    for tier in tiers() {
        let at = |dir: &str| options(tier).with_cgroup(dir);
        let p = policy(64);
        for (dir, why) in [
            ("/tmp", "is not a cgroup v2 directory"),
            ("/sys/fs/cgroup/procage-none", "No such file"),
            // The caller's own cgroup holds the caller.
            (".", "it holds processes itself"),
        ] {
            let found = refused(&p, &at(dir));
            assert!(found.contains(why), "{tier}, {dir}: {found}");
        }
        let relax = Relax::new().accept(Relaxation::NoRunMemoryLimit);
        let (cage, relaxed) = Cage::fit(&p, &at("/tmp"), &relax).unwrap();
        assert_eq!(relaxed[0].relaxation, Relaxation::NoRunMemoryLimit);
        let out = cage.output(&mut sh("true")).unwrap();
        assert!(!out.receipt.enforced_as_written);
        assert_eq!(out.receipt.limits.run_memory_bytes, None);
        assert_eq!(out.receipt.run_memory, None);
    }
}

/// `Cage::exec` leaves nobody to end the run: refused before the process
/// changes.
#[test]
fn exec_is_the_gap() {
    for tier in tiers() {
        match cage(&policy(64), tier).exec(&mut sh("true"), &SpawnArgs::new()) {
            SpawnError::Gaps(gaps) => assert!(reason(&gaps).contains("Cage::exec")),
            other => panic!("{tier}: {other}"),
        }
    }
}

/// Ending a run ends the descendant that left its session, on T2 with
/// `Lifetime::Tree` too, where nothing else finds it.
#[test]
fn ending_the_run_ends_every_process_in_its_cgroup() {
    for (i, tier) in tiers().into_iter().enumerate() {
        let mut p = policy(64);
        p.process.lifetime = Lifetime::Tree;
        let seconds = (4180 + i).to_string();
        let mut run = cage(&p, tier)
            .spawn(&mut sh(&format!("(setsid sleep {seconds} &) ; sleep 0.2")))
            .unwrap();
        let cgroup = cgroup_of(&run.id().to_string());
        let args = ["sleep", &seconds];
        until("the descendant runs", || pids::running(&args).is_some());
        assert!(run.wait().unwrap().success(), "{tier}");
        let left = pids::running(&args).expect("it outlives the child");
        assert_eq!(cgroup_of(&left.to_string()), cgroup, "{tier}");
        drop(run);
        assert_eq!(pids::running(&args), None, "{tier}");
        assert!(!cgroup.exists(), "{tier}");
    }
}

/// A detached run keeps its cgroup and its limit.
#[test]
fn a_detached_run_stays_limited() {
    for tier in tiers() {
        let run = cage(&policy(64), tier).spawn(&mut sh("sleep 30")).unwrap();
        let cgroup = cgroup_of(&run.id().to_string());
        let mut child = run.detach();
        assert!(child.try_wait().unwrap().is_none(), "{tier}: still running");
        let max = std::fs::read_to_string(cgroup.join("memory.max")).unwrap();
        assert_eq!(max.trim(), (64 * MIB).to_string(), "{tier}");
        std::fs::write(cgroup.join("cgroup.kill"), "1").unwrap();
        child.wait().unwrap();
        until("the cgroup is empty", || {
            std::fs::remove_dir(&cgroup).is_ok()
        });
    }
}

/// The next cage removes the empty cgroups of dead callers and no other.
#[test]
fn cgroups_of_dead_callers_are_removed() {
    let mut gone = Command::new("/bin/true").spawn().unwrap();
    let dead = parent().join(format!("procage-{}-0", gone.id()));
    gone.wait().unwrap();
    let live = parent().join("procage-1-0");
    let other = parent().join("not-procage");
    for dir in [&dead, &live, &other] {
        std::fs::create_dir(dir).unwrap();
    }
    cage(&policy(64), Tier::T2);
    let found = [&dead, &live, &other].map(|d| d.exists());
    for dir in [&live, &other] {
        std::fs::remove_dir(dir).unwrap();
    }
    assert_eq!(found, [false, true, true]);
}

/// A limit no program fits in ends the run; it never hangs or runs
/// without the limit.
#[test]
fn a_limit_below_any_program_ends_the_run() {
    for tier in tiers() {
        let mut p = policy(64);
        p.limits.run_memory_bytes = Some(4096);
        match cage(&p, tier).output(&mut sh("echo ran")) {
            Ok(out) => {
                assert!(!out.success(), "{tier}: {}", text(&out));
                assert!(out.receipt.run_memory.unwrap().limit_reached, "{tier}");
            }
            Err(e) => eprintln!("{tier}: refused: {e}"),
        }
    }
}

/// With violation reporting the run has a supervisor in the caller; the
/// limit and the record both hold.
#[test]
fn the_limit_holds_beside_a_supervisor() {
    for tier in tiers() {
        let options = options(tier).with_violations();
        let cage = Cage::with_options(&policy(96), &options).unwrap();
        let out = cage
            .spawn(&mut copies(2, "hold 70"))
            .unwrap()
            .output()
            .unwrap();
        assert!(out.receipt.run_memory.unwrap().limit_reached, "{tier}");
        assert!(out.violations.complete(), "{tier}");
    }
}
