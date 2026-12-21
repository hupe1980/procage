//! Running a command to completion: `Cage::output`, `Child::output_timeout`,
//! the output limit, `wait_timeout`, ending a run, and the policy's
//! `workdir`. Portable: only the crate root, no `cfg` in the test bodies.

#![cfg(any(target_os = "macos", target_os = "linux"))]

#[path = "support/pids.rs"]
mod pids;

use std::os::unix::fs::PermissionsExt;
use std::os::unix::process::ExitStatusExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use procage::policy::{AbsPath, LowerOptions, Policy, presets};
use procage::{Cage, CageOptions, Coverage, SpawnError};

/// A workspace of its own per test, canonical (the kernel's spelling).
fn workspace(name: &str) -> PathBuf {
    let dir = std::fs::canonicalize(std::env::temp_dir())
        .unwrap()
        .join(format!("procage-output-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn abs(p: &Path) -> AbsPath {
    AbsPath::try_from(p).unwrap()
}

fn options() -> CageOptions {
    let lower = LowerOptions::default().accept_spawn_snapshot();
    // The preset's hard-deny classes are only approximated on Linux: accepted
    // here, as the Linux suites do, since these tests are about running.
    #[cfg(target_os = "linux")]
    let lower = {
        use procage::policy::Construct;
        lower
            .allow(Construct::HdSecrets)
            .allow(Construct::HdPersistence)
    };
    CageOptions::default().with_lower(lower)
}

fn readonly(ws: &Path) -> Policy {
    #[allow(unused_mut)]
    let mut p = presets::agent_readonly(&abs(ws));
    // Tier T2 cannot keep trust-handoff paths out at all: waived there.
    #[cfg(target_os = "linux")]
    p.waive.insert(procage::policy::HardDenyClass::TrustHandoff);
    // Below Landlock ABI 6 (the kernel matrix) signals cannot be scoped to
    // the run; these tests are about running, not signals.
    #[cfg(target_os = "linux")]
    if procage::linux::probe().landlock_abi < 6 {
        p.process.signals = procage::policy::Signals::SameUser;
    }
    p
}

fn cage(p: &Policy, options: &CageOptions) -> Cage {
    Cage::with_options(p, options).unwrap_or_else(|e| panic!("{e:#}"))
}

fn alive(pid: u32) -> bool {
    // A killed orphan stays a zombie until its new parent reaps it (in a
    // container that parent may never): a zombie runs nothing.
    #[cfg(target_os = "linux")]
    if let Ok(stat) = std::fs::read_to_string(format!("/proc/{pid}/stat")) {
        let state = stat.rsplit_once(") ").map(|(_, rest)| rest.as_bytes()[0]);
        return state != Some(b'Z');
    }
    Command::new("/bin/kill")
        .args(["-0", &pid.to_string()])
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
}

/// Whether `pid` is gone within 2 s (a signal is delivered asynchronously).
fn gone(pid: u32) -> bool {
    let deadline = Instant::now() + Duration::from_secs(2);
    while alive(pid) {
        if Instant::now() > deadline {
            return false;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    true
}

/// The host's pid of the caged `sleep <seconds>`, once it runs. The pid the
/// shell prints is the namespace's on Linux T1, where the same number on the
/// host is another process or none. `seconds` is unique to the test.
fn sleeper(seconds: &str) -> u32 {
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        if let Some(pid) = pids::running(&["sleep", seconds]) {
            return pid;
        }
        assert!(Instant::now() < deadline, "sleep {seconds} never ran");
        std::thread::sleep(Duration::from_millis(5));
    }
}

#[test]
fn output_collects_streams_status_violations_and_receipt() {
    let ws = workspace("collect");
    let cage = cage(&readonly(&ws), &options().with_violations());
    let out = cage
        .output(Command::new("/bin/sh").args(["-c", "echo out; echo err >&2; exit 3"]))
        .unwrap();
    assert_eq!(out.stdout, b"out\n");
    assert_eq!(out.stderr, b"err\n");
    assert_eq!(out.status.code(), Some(3));
    assert!(!out.success() && !out.timed_out && !out.truncated);
    assert!(
        matches!(
            out.violations.coverage(),
            Coverage::Observed | Coverage::SystemCalls
        ),
        "{:?}",
        out.violations.coverage()
    );
    assert!(
        out.receipt.to_json().contains("\"policy_digest\""),
        "{}",
        out.receipt.to_json()
    );
    let _ = std::fs::remove_dir_all(ws);
}

#[test]
fn a_deadline_ends_the_whole_run() {
    let ws = workspace("deadline");
    let cage = cage(&readonly(&ws), &options());
    let mut cmd = Command::new("/bin/sh");
    cmd.args(["-c", "sleep 4171 & wait"]).stdout(Stdio::piped());
    let start = Instant::now();
    let child = cage.spawn(&mut cmd).unwrap();
    let grandchild = sleeper("4171");
    let out = child.output_timeout(Duration::from_millis(300)).unwrap();
    assert!(start.elapsed() < Duration::from_secs(5));
    assert!(out.timed_out && !out.success());
    assert_eq!(
        out.status.signal(),
        Some(libc_sigkill()),
        "{:?}",
        out.status
    );
    assert!(gone(grandchild), "the background sleep outlived the run");
    let _ = std::fs::remove_dir_all(ws);
}

fn libc_sigkill() -> i32 {
    9
}

#[test]
fn the_output_limit_cuts_a_stream_without_blocking_the_child() {
    let ws = workspace("limit");
    let cage = cage(&readonly(&ws), &options().with_output_limit(1000));
    let out = cage
        .output(Command::new("/bin/sh").args([
            "-c",
            "i=0; while [ $i -lt 2000 ]; do echo 0123456789012345678901234567890123456789; i=$((i+1)); done",
        ]))
        .unwrap();
    assert!(out.status.success(), "{:?}", out.status);
    assert_eq!(out.stdout.len(), 1000);
    assert!(out.truncated);
    let _ = std::fs::remove_dir_all(ws);
}

/// A background process that keeps standard output open does not hold
/// `output` past the shell's exit: the run ends first.
#[test]
fn a_descendant_holding_the_pipe_does_not_hold_output() {
    let ws = workspace("holder");
    let cage = cage(&readonly(&ws), &options());
    let mut cmd = Command::new("/bin/sh");
    cmd.args(["-c", "sleep 4172 & echo started"])
        .stdout(Stdio::piped());
    let child = cage.spawn(&mut cmd).unwrap();
    let holder = sleeper("4172");
    let start = Instant::now();
    let out = child.output().unwrap();
    assert!(
        start.elapsed() < Duration::from_secs(1),
        "{:?}",
        start.elapsed()
    );
    assert!(out.success() && !out.timed_out);
    assert_eq!(out.stdout, b"started\n");
    assert!(gone(holder), "the background sleep outlived the run");
    let _ = std::fs::remove_dir_all(ws);
}

/// 256 MiB written against a 1 MiB limit: 1 MiB kept, the rest read and
/// dropped, and the writer never blocks.
#[test]
fn a_large_stream_is_cut_at_the_limit() {
    let ws = workspace("large");
    let cage = cage(&readonly(&ws), &options().with_output_limit(1 << 20));
    let out = cage
        .output(Command::new("/bin/dd").args(["if=/dev/zero", "bs=1048576", "count=256"]))
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(out.stdout.len(), 1 << 20);
    assert!(out.truncated && !out.timed_out);
    let _ = std::fs::remove_dir_all(ws);
}

#[test]
fn wait_timeout_gives_none_then_the_status() {
    let ws = workspace("wait");
    let cage = cage(&readonly(&ws), &options());
    let mut child = cage.spawn(Command::new("/bin/sleep").arg("0.3")).unwrap();
    assert!(
        child
            .wait_timeout(Duration::from_millis(20))
            .unwrap()
            .is_none()
    );
    let status = child.wait_timeout(Duration::from_secs(10)).unwrap();
    assert!(status.is_some_and(|s| s.success()), "{status:?}");
    // Once exited, it answers at once.
    let start = Instant::now();
    assert!(
        child
            .wait_timeout(Duration::from_secs(10))
            .unwrap()
            .is_some()
    );
    assert!(start.elapsed() < Duration::from_secs(1));
    let _ = std::fs::remove_dir_all(ws);
}

#[test]
fn kill_ends_the_run() {
    let ws = workspace("kill");
    let cage = cage(&readonly(&ws), &options());
    let mut cmd = Command::new("/bin/sh");
    cmd.args(["-c", "sleep 30 & echo $!; wait"])
        .stdout(Stdio::piped());
    let mut child = cage.spawn(&mut cmd).unwrap();
    let mut line = String::new();
    std::io::BufRead::read_line(
        &mut std::io::BufReader::new(child.take_stdout().unwrap()),
        &mut line,
    )
    .unwrap();
    let grandchild: u32 = line.trim().parse().unwrap();
    // In a PID namespace (Linux T1) the shell names it by the namespace's pid.
    let grandchild = pids::host_pid(child.id(), grandchild).unwrap_or(grandchild);
    assert!(alive(grandchild));
    child.kill().unwrap();
    assert!(child.try_wait().unwrap().is_some());
    assert!(gone(grandchild));
    assert!(child.receipt().is_some());
    let _ = std::fs::remove_dir_all(ws);
}

#[test]
fn a_command_without_a_directory_starts_in_the_workdir() {
    let ws = workspace("workdir");
    let cage = cage(&readonly(&ws), &options());
    let out = cage.output(&mut Command::new("/bin/pwd")).unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let pwd = PathBuf::from(String::from_utf8_lossy(&out.stdout).trim());
    assert_eq!(std::fs::canonicalize(pwd).unwrap(), ws);
    // The workdir gives no access: a file beside the workspace stays denied.
    let beside = workspace("workdir-beside");
    std::fs::write(beside.join("f"), "beside").unwrap();
    let out = cage
        .output(Command::new("/bin/cat").arg(beside.join("f")))
        .unwrap();
    assert!(!out.status.success() && out.stdout.is_empty(), "{out:?}");
    let _ = std::fs::remove_dir_all(beside);
    // The command's own directory wins.
    let sub = ws.join("sub");
    std::fs::create_dir(&sub).unwrap();
    let out = cage
        .output(Command::new("/bin/pwd").current_dir(&sub))
        .unwrap();
    let pwd = PathBuf::from(String::from_utf8_lossy(&out.stdout).trim());
    assert_eq!(std::fs::canonicalize(pwd).unwrap(), sub);
    let _ = std::fs::remove_dir_all(ws);
}

#[test]
fn a_missing_workdir_fails_before_the_fork() {
    let ws = workspace("missing");
    let cage = cage(&readonly(&ws), &options());
    std::fs::remove_dir_all(&ws).unwrap();
    let err = cage.output(&mut Command::new("/bin/pwd")).unwrap_err();
    assert!(
        matches!(&err, SpawnError::Workdir { path, .. } if *path == ws),
        "{err:?}"
    );
    assert!(err.hint().is_some());
}

/// A relative program is found where the run starts (the workdir), as a
/// shell finds `./tool` there.
#[test]
fn a_relative_program_resolves_against_the_workdir() {
    let ws = workspace("relative");
    let tool = ws.join("tool");
    std::fs::write(&tool, "#!/bin/sh\necho tool ran\n").unwrap();
    std::fs::set_permissions(&tool, std::fs::Permissions::from_mode(0o755)).unwrap();
    let mut p = readonly(&ws);
    p.fs.push(procage::policy::FsRule::tree(
        procage::policy::Access::Exec,
        abs(&ws),
    ));
    let cage = cage(&p, &options());
    let out = cage.output(&mut Command::new("./tool")).unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(out.stdout, b"tool ran\n");
    let _ = std::fs::remove_dir_all(ws);
}

/// What a copy of this test binary does when run as a caged `tool`: the
/// action comes as an extra filter argument (`procage-act=…`), which
/// matches no test; the preset's environment allowlist would drop a
/// variable.
#[test]
fn child_entry() {
    let Some(action) =
        std::env::args().find_map(|a| a.strip_prefix("procage-act=").map(String::from))
    else {
        return;
    };
    if action == "pwd" {
        println!("procage-cwd={}", std::env::current_dir().unwrap().display());
    } else {
        println!("procage-ran");
        let started = Command::new(&action).status().is_ok();
        println!("procage-exec={started}");
    }
}

/// Runs a copy of this test binary as `./tool` with `action`.
fn tool(action: &str) -> Command {
    let mut cmd = Command::new("./tool");
    cmd.args([
        "--exact",
        "child_entry",
        "--nocapture",
        "--test-threads=1",
        &format!("procage-act={action}"),
    ]);
    cmd
}

/// The value after `key=` on a line of `out`'s stdout.
fn said(out: &procage::Output, key: &str) -> Option<String> {
    let key = format!("{key}=");
    String::from_utf8_lossy(&out.stdout).lines().find_map(|l| {
        l.split_once(key.as_str())
            .map(|(_, v)| v.trim().to_string())
    })
}

/// A relative program is resolved once, where the run starts, and the exec
/// allowance names that file: under `Exec::Never` the program in the
/// workdir runs and cannot execute another `tool`; with a command directory
/// of its own, the file there runs.
#[test]
fn a_relative_program_is_resolved_once_where_the_run_starts() {
    let ws = workspace("once");
    let other = workspace("once-other");
    let me = std::env::current_exe().unwrap();
    std::fs::copy(&me, ws.join("tool")).unwrap();
    std::fs::copy(&me, other.join("tool")).unwrap();
    let mut p = readonly(&ws);
    // Readable, and no exec rule: under `Exec::Never` only the spawned
    // program executes.
    p.fs.push(procage::policy::FsRule::tree(
        procage::policy::Access::Read,
        abs(&other),
    ));
    p.process.exec = procage::policy::Exec::Never;
    let cage = cage(&p, &options());
    let out = cage
        .output(&mut tool(other.join("tool").to_str().unwrap()))
        .unwrap();
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(
        text.contains("procage-ran"),
        "{text}{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(
        said(&out, "procage-exec").as_deref(),
        Some("false"),
        "{text}"
    );
    let out = cage.output(tool("pwd").current_dir(&other)).unwrap();
    let cwd = said(&out, "procage-cwd").unwrap_or_else(|| {
        panic!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        )
    });
    assert_eq!(std::fs::canonicalize(cwd).unwrap(), other);
    let _ = std::fs::remove_dir_all(ws);
    let _ = std::fs::remove_dir_all(other);
}

/// The program is named and signalled on every system; the run stays the
/// handle's to end.
#[test]
fn the_program_is_signalled_by_its_handle() {
    use std::io::Read;
    let ws = workspace("signal-program");
    let mut child = cage(&readonly(&ws), &options())
        .spawn(
            Command::new("/bin/cat")
                .stdin(Stdio::piped())
                .stdout(Stdio::piped()),
        )
        .unwrap();
    let _input = child.take_stdin();
    assert!(alive(child.program_id().unwrap()));
    child.signal_program(15).unwrap();
    let mut out = child.take_stdout().unwrap();
    assert_eq!(out.read_to_end(&mut Vec::new()).unwrap(), 0);
    let status = child.wait_timeout(Duration::from_secs(10)).unwrap();
    assert_eq!(status.and_then(|s| s.signal()), Some(15));
    assert_eq!(child.program_id(), None);
    assert_eq!(
        child.signal_program(15).unwrap_err().raw_os_error(),
        Some(3)
    );
    let receipt = child.receipt().unwrap();
    assert_eq!(
        (receipt.exit.signal, receipt.exit.ended_by_caller),
        (Some(15), false)
    );
}
