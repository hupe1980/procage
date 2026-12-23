//! The portable surface: this file uses only the crate root, which is the
//! same on every OS, and builds and runs on macOS and Linux without `cfg`
//! in the test bodies.

#![cfg(any(target_os = "macos", target_os = "linux"))]

use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use procage::policy::{Access, Base, Grant, GrantName, LowerOptions, Policy, Tty};
use procage::{Cage, CageError, CageOptions, Child, SpawnArgs, SpawnError};

fn policy() -> Policy {
    let mut p = Policy::default();
    p.base = Base::System;
    p.grants.push(Grant {
        name: GrantName::new("data").unwrap(),
        access: Access::Read,
    });
    p
}

fn cage(p: &Policy) -> Cage {
    let options =
        CageOptions::default().with_lower(LowerOptions::default().accept_spawn_snapshot());
    Cage::with_options(p, &options).unwrap_or_else(|e| panic!("{e}"))
}

/// The profile cache is an option everywhere and does something where a
/// profile is compiled: on Linux not even its directory is made.
#[test]
fn a_profile_cache_is_made_on_macos_only() {
    let dir = std::env::temp_dir().join(format!("procage-portable-{}", std::process::id()));
    let options = CageOptions::default()
        .with_lower(LowerOptions::default().accept_spawn_snapshot())
        .with_profile_cache(&dir);
    Cage::with_options(&policy(), &options).unwrap_or_else(|e| panic!("{e}"));
    let made = dir.exists();
    let _ = std::fs::remove_dir_all(&dir);
    assert_eq!(made, cfg!(target_os = "macos"));
}

/// A directory of its own per call: tests run in parallel, and rewriting a
/// shared file truncates it under another test's reader.
fn data_dir() -> std::path::PathBuf {
    static N: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    let n = N.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let dir = std::fs::canonicalize(std::env::temp_dir())
        .unwrap()
        .join(format!("procage-portable-{}-{n}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("f"), "granted").unwrap();
    dir
}

fn quiet(program: &str, arg: &str) -> Command {
    let mut c = Command::new(program);
    c.arg(arg).stdin(Stdio::null()).stderr(Stdio::null());
    c
}

fn alive(pid: u32) -> bool {
    Command::new("/bin/kill")
        .args(["-0", &pid.to_string()])
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
}

fn gone_within(child: &mut Child, timeout: Duration) -> bool {
    let start = Instant::now();
    while start.elapsed() < timeout {
        if child.try_wait().unwrap().is_some() {
            return true;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    false
}

#[test]
fn a_granted_file_is_read_through_the_common_subset() {
    let dir = data_dir();
    let cage = cage(&policy());
    let mut cmd = quiet("/bin/cat", dir.join("f").to_str().unwrap());
    cmd.stdout(Stdio::piped());
    let child = cage
        .spawn_with(&mut cmd, &SpawnArgs::new().grant("data", &dir))
        .unwrap();
    assert!(child.dropped_env().is_empty());
    assert!(child.tmpdir().is_none());
    let out = child.output().unwrap();
    assert!(out.success());
    assert_eq!(String::from_utf8_lossy(&out.stdout), "granted");
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn kill_and_detach_have_the_same_meaning() {
    let cage = cage(&policy());
    let mut child = cage.spawn(&mut quiet("/bin/sleep", "30")).unwrap();
    child.kill().unwrap();
    assert!(gone_within(&mut child, Duration::from_secs(2)));
    let child = cage.spawn(&mut quiet("/bin/sleep", "30")).unwrap();
    let mut detached = child.detach();
    assert!(alive(detached.id()));
    detached.kill().unwrap();
    detached.wait().unwrap();
}

#[test]
fn errors_explain_themselves() {
    let mut p = policy();
    p.tty = Tty::NewPty;
    let cage = Cage::new(&p).unwrap();
    // No handle would hold the terminal: refused before the process changes.
    let err = cage.exec(&mut Command::new("/bin/true"), &SpawnArgs::new());
    assert!(err.to_string().contains("Tty::NewPty"), "{err}");
    // An undeclared grant: one line plain, the remedy with `{:#}`.
    let err = cage
        .spawn_with(
            &mut quiet("/bin/echo", "x"),
            &SpawnArgs::new().grant("nope", "/"),
        )
        .unwrap_err();
    assert!(matches!(err, SpawnError::Grant(_)), "{err:?}");
    let plain = err.to_string();
    assert!(!plain.contains('\n'), "{plain}");
    let hint = err.hint().expect("a remedy");
    assert_eq!(format!("{err:#}"), format!("{plain}\nhint: {hint}"));
}

/// A policy that contradicts itself is a cage error with every item.
#[test]
fn a_contradiction_is_a_cage_error() {
    use procage::policy::{AbsPath, Exec, FsRule};
    let mut p = policy();
    p.process.exec = Exec::Never;
    p.fs.push(FsRule::tree(Access::Exec, AbsPath::new("/usr").unwrap()));
    let err = Cage::new(&p).unwrap_err();
    assert!(matches!(err, CageError::Lower(_)), "{err:?}");
    assert!(err.hint().is_some(), "{err}");
}

/// Fitting is part of the subset: a policy every host enforces relaxes
/// nothing, and a relaxed entry reads as a sentence.
#[test]
fn fitting_has_the_same_shape() {
    use procage::policy::{Relax, Relaxed};
    let options =
        CageOptions::default().with_lower(LowerOptions::default().accept_spawn_snapshot());
    let relax = Relax::new().leave_out_protect().signals_same_user();
    let (cage, relaxed): (Cage, Vec<Relaxed>) =
        Cage::fit(&policy(), &options, &relax).unwrap_or_else(|e| panic!("{e}"));
    assert!(relaxed.is_empty(), "{relaxed:?}");
    let mut c = cage
        .spawn_with(
            &mut quiet("/bin/echo", "ok"),
            &SpawnArgs::new().grant("data", data_dir()),
        )
        .unwrap();
    assert!(c.wait().unwrap().success());
}

/// Violation reporting has the same shape: macOS observes denials, Linux
/// refused system calls, and neither leaves reporting silently off.
#[test]
fn violation_records_have_the_same_shape() {
    use procage::Coverage;
    let options = CageOptions::default()
        .with_lower(LowerOptions::default().accept_spawn_snapshot())
        .with_violations();
    let cage = Cage::with_options(&policy(), &options).unwrap_or_else(|e| panic!("{e}"));
    let mut child = cage
        .spawn_with(
            &mut quiet("/bin/echo", "ok"),
            &SpawnArgs::new().grant("data", data_dir()),
        )
        .unwrap();
    assert!(child.wait().unwrap().success());
    let record = child.violations();
    assert!(
        matches!(
            record.coverage(),
            Coverage::Observed | Coverage::SystemCalls
        ),
        "{:?}",
        record.coverage()
    );
    for v in &record {
        assert!(!v.operation.is_empty());
        assert!(!v.kind.as_str().is_empty());
    }
}

/// Without the `proxy` feature a policy that needs the run's proxy builds no
/// cage, and the error names the feature.
#[cfg(not(feature = "proxy"))]
#[test]
fn a_proxy_policy_needs_the_proxy_feature() {
    let mut p = policy();
    p.net =
        procage::policy::Network::Proxy(procage::policy::Allowlist::new(["example.com"]).unwrap());
    let err = Cage::new(&p).unwrap_err();
    assert!(matches!(err, CageError::ProxyFeature), "{err:?}");
    assert!(err.hint().is_some_and(|h| h.contains("proxy")), "{err:#}");
}

/// A workdir the policy does not grant builds no cage, and the error names
/// the directory.
#[test]
fn an_ungranted_workdir_builds_no_cage() {
    let mut p = policy();
    let dir = procage::policy::AbsPath::new("/procage-no-such-workdir").unwrap();
    p.workdir = Some(dir.clone());
    let err = Cage::new(&p).unwrap_err();
    assert!(
        matches!(
            &err,
            CageError::Lower(procage::policy::LowerError::Invalid(errors))
                if errors.contains(&procage::policy::PolicyError::Workdir { path: dir.clone() })
        ),
        "{err:?}"
    );
    assert!(
        err.to_string().contains("/procage-no-such-workdir"),
        "{err}"
    );
}
