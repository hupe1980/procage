//! `procage run` with caged children on a real kernel (constitution III):
//! exit codes, signals, the report and receipt files, violations and
//! their escaping (spec 059, SR-001 to SR-008). These fail, never skip,
//! inside another sandbox.

#[path = "support/stability.rs"]
mod stability;
#[path = "cli/support.rs"]
mod support;

use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::time::{Duration, Instant};

use serde_json::{Value, json};
use support::*;

/// A workspace and a policy file for it (outside it, so the child cannot
/// change it), written as `procage preset` prints it.
struct Ws {
    dir: Scratch,
    outside: Scratch,
    policy: PathBuf,
}

impl Ws {
    fn new(tag: &str) -> Ws {
        let dir = Scratch::new(tag);
        let outside = Scratch::new(&format!("{tag}-out"));
        let out = procage([
            "preset".as_ref(),
            "agent_workspace".as_ref(),
            "--workspace".as_ref(),
            dir.path().as_os_str(),
        ]);
        assert!(out.status.success(), "{}", text(&out.stderr));
        let policy = outside.join("policy.json");
        std::fs::write(&policy, &out.stdout).unwrap();
        Ws {
            dir,
            outside,
            policy,
        }
    }

    /// `procage run -p POLICY [consent] EXTRA... -- CMD...`.
    fn cmd(&self, extra: &[&str], command: &[&str]) -> Command {
        let mut c = Command::new(exe());
        c.arg("run")
            .arg("-p")
            .arg(&self.policy)
            .args(host_consent())
            .args(extra);
        c.arg("--").args(command);
        c.current_dir(self.dir.path()).stdin(Stdio::null());
        c
    }

    fn run(&self, extra: &[&str], command: &[&str]) -> Output {
        self.cmd(extra, command).output().unwrap()
    }

    fn report_path(&self) -> PathBuf {
        self.outside.join("report.json")
    }

    fn report(&self) -> Value {
        let text = std::fs::read_to_string(self.report_path()).unwrap();
        serde_json::from_str(&text).unwrap_or_else(|e| panic!("{e}: {text}"))
    }
}

fn arg(p: &Path) -> &str {
    p.to_str().unwrap()
}

#[test]
fn the_commands_status_passes_through() {
    let ws = Ws::new("status");
    let report = ws.report_path();
    for code in [0, 1, 3, 125, 255] {
        let out = ws.run(
            &["--report", arg(&report), "-q"],
            &["sh", "-c", &format!("exit {code}")],
        );
        assert_eq!(out.status.code(), Some(code), "{}", text(&out.stderr));
        let r = ws.report();
        assert_eq!(r["version"], stability::version("`procage run --report`"));
        assert_eq!(r["started"], true, "{code}");
        assert_eq!(r["exit"]["code"], code);
        assert!(r["receipt"]["policy_digest"].is_string());
    }
    let out = ws.run(
        &["--report", arg(&report), "-q"],
        &["sh", "-c", "kill -TERM $$"],
    );
    assert_eq!(out.status.code(), Some(143), "{}", text(&out.stderr));
    assert_eq!(ws.report()["exit"]["signal"], 15);
}

#[test]
fn a_command_that_did_not_start_is_125_126_or_127() {
    let ws = Ws::new("start");
    let report = ws.report_path();
    let out = ws.run(&["--report", arg(&report)], &["/nonexistent/program"]);
    assert_eq!(out.status.code(), Some(127), "{}", text(&out.stderr));
    assert!(text(&out.stderr).contains("command not found"));
    assert_eq!(ws.report()["started"], false);
    let script = ws.dir.join("not-executable");
    std::fs::write(&script, "#!/bin/sh\n").unwrap();
    let out = ws.run(&["--report", arg(&report)], &[arg(&script)]);
    assert_eq!(out.status.code(), Some(126), "{}", text(&out.stderr));
    assert_eq!(ws.report()["started"], false);
    // A capability gap: nothing runs.
    let gap = if cfg!(target_os = "macos") {
        r#"{"version": 2, "process": {"exec": "never"}}"#
    } else {
        r#"{"version": 2, "base": "system", "fs": [{"access": "read", "target": {"glob": "/usr/**/*.so"}}]}"#
    };
    let p = ws.outside.write("gap.json", gap);
    let marker = ws.outside.join("ran");
    let out = Command::new(exe())
        .args(["run", "-p", arg(&p), "--", "/usr/bin/touch", arg(&marker)])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(125), "{}", text(&out.stderr));
    let err = text(&out.stderr);
    assert!(
        err.contains("nothing ran") && err.contains("accept:"),
        "{err}"
    );
    assert!(!marker.exists());
}

/// SR-002: what a flag adds is shown and is in the policy the receipt names.
#[test]
fn additions_are_listed_and_in_the_receipts_digest() {
    let ws = Ws::new("added");
    let extra = Scratch::new("added-dir");
    let dry = ws.run(&["--write", arg(extra.path()), "--dry-run"], &["true"]);
    assert_eq!(dry.status.code(), Some(0), "{}", text(&dry.stderr));
    assert!(text(&dry.stderr).contains(&format!("--write {}", extra.path().display())));
    let mut printed: Value = serde_json::from_slice(&dry.stdout).unwrap();
    let receipt = ws.outside.join("receipt.json");
    let report = ws.outside.join("added-report.json");
    let file = extra.join("out");
    let out = ws.run(
        &[
            "--write",
            arg(extra.path()),
            "--receipt",
            arg(&receipt),
            "--report",
            arg(&report),
        ],
        &["sh", "-c", &format!("echo ok > '{}'", file.display())],
    );
    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
    assert!(text(&out.stderr).contains(&format!(
        "added by flags: --write {}",
        extra.path().display()
    )));
    assert_eq!(std::fs::read_to_string(&file).unwrap(), "ok\n");
    // The receipt names the policy that ran: the printed one, with what
    // the command line relaxed on this host (class waivers on Linux T2).
    let rep: Value = serde_json::from_str(&std::fs::read_to_string(&report).unwrap()).unwrap();
    for relaxed in rep["relaxed"].as_array().unwrap() {
        let name = relaxed["relaxation"].as_str().unwrap();
        let class = name
            .strip_prefix("waive:")
            .expect("only waivers relax here");
        let waive = printed
            .as_object_mut()
            .unwrap()
            .entry("waive")
            .or_insert_with(|| json!([]));
        if !waive.as_array().unwrap().contains(&json!(class)) {
            waive.as_array_mut().unwrap().push(json!(class));
        }
    }
    if cfg!(target_os = "macos") {
        assert_eq!(rep["relaxed"], json!([]));
    }
    let ran: procage::policy::Policy = serde_json::from_value(printed).unwrap();
    let r: Value = serde_json::from_str(&std::fs::read_to_string(&receipt).unwrap()).unwrap();
    assert_eq!(r["policy_digest"], procage::policy_digest(&ran));
    // The receipt file is the user's alone.
    let mode = std::fs::metadata(&receipt).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600);
}

/// SR-001: never a file the child may write, never through a link.
#[test]
fn report_files_are_safe_from_the_child() {
    let ws = Ws::new("files");
    // Inside the workspace: refused before anything runs.
    let inside = ws.dir.join("report.json");
    let marker = ws.dir.join("ran");
    let out = ws.run(&["--report", arg(&inside)], &["touch", arg(&marker)]);
    assert_eq!(out.status.code(), Some(125), "{}", text(&out.stderr));
    assert!(text(&out.stderr).contains("may write this path"));
    assert!(!marker.exists() && !inside.exists());
    // A link at the path: refused, its target unchanged.
    let victim = ws.outside.write("victim", "precious\n");
    let link = ws.outside.join("link.json");
    symlink(&victim, &link).unwrap();
    let out = ws.run(&["--report", arg(&link)], &["true"]);
    assert_eq!(out.status.code(), Some(125), "{}", text(&out.stderr));
    assert!(
        text(&out.stderr).contains("symbolic link"),
        "{}",
        text(&out.stderr)
    );
    assert_eq!(std::fs::read_to_string(&victim).unwrap(), "precious\n");
    // Swapped for a link while the command runs: the report goes to the
    // file opened before the start, the link's target is unchanged.
    let report = ws.report_path();
    let mut child = ws
        .cmd(&["--report", arg(&report), "-q"], &["sleep", "1"])
        .spawn()
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(5);
    while !report.exists() && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(10));
    }
    let moved = ws.outside.join("moved.json");
    std::fs::rename(&report, &moved).unwrap();
    symlink(&victim, &report).unwrap();
    assert!(child.wait().unwrap().success());
    assert_eq!(std::fs::read_to_string(&victim).unwrap(), "precious\n");
    let r: Value = serde_json::from_str(&std::fs::read_to_string(&moved).unwrap()).unwrap();
    assert_eq!(r["started"], true);
    assert_eq!(
        std::fs::metadata(&moved).unwrap().permissions().mode() & 0o777,
        0o600
    );
    // Not a regular file.
    let out = ws.run(&["--report", "/dev/null"], &["true"]);
    assert_eq!(out.status.code(), Some(125), "{}", text(&out.stderr));
}

/// SR-005: a policy file the child may write is called out.
#[test]
fn a_policy_the_child_may_rewrite_is_called_out() {
    let ws = Ws::new("selfpolicy");
    let inside = ws.dir.join("policy.json");
    std::fs::copy(&ws.policy, &inside).unwrap();
    let report = ws.report_path();
    let out = Command::new(exe())
        .args(["run", "-p", arg(&inside), "--report", arg(&report)])
        .args(host_consent())
        .args(["--", "true"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
    assert!(text(&out.stderr).contains("may write its own policy file"));
    assert_eq!(ws.report()["policy_writable_by_child"], true);
    let out = ws.run(&["--report", arg(&report)], &["true"]);
    assert!(out.status.success());
    assert_eq!(ws.report()["policy_writable_by_child"], false);
}

/// Whether a process with exactly this command line runs. A substring would
/// also match the shell and the `procage` whose script names it.
fn alive(command: &str) -> bool {
    Command::new("pgrep")
        .args(["-xf", command])
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
}

/// SR-008: a signal is passed on, the whole run ends, the receipt is
/// written, the status says which signal.
#[test]
fn an_interrupt_is_passed_on_and_ends_the_run() {
    let ws = Ws::new("signal");
    let receipt = ws.outside.join("receipt.json");
    // The descendant ignores SIGINT; the command does not.
    let script = "(trap '' INT; exec sleep 4159) & exec sleep 4158";
    let mut child = ws
        .cmd(&["--receipt", arg(&receipt), "-q"], &["sh", "-c", script])
        .spawn()
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(10);
    while !(alive("sleep 4159") && alive("sleep 4158")) {
        assert!(Instant::now() < deadline, "the run did not start");
        std::thread::sleep(Duration::from_millis(20));
    }
    let pid = child.id().to_string();
    assert!(
        Command::new("kill")
            .args(["-INT", &pid])
            .status()
            .unwrap()
            .success()
    );
    let status = child.wait().unwrap();
    assert_eq!(status.code(), Some(130));
    let deadline = Instant::now() + Duration::from_secs(5);
    while alive("sleep 4159") || alive("sleep 4158") {
        assert!(Instant::now() < deadline, "a process of the run survived");
        std::thread::sleep(Duration::from_millis(20));
    }
    let r: Value = serde_json::from_str(&std::fs::read_to_string(&receipt).unwrap()).unwrap();
    assert_eq!(r["exit"]["signal"], 2);
}

/// SR-008: the command starts with no signal blocked, so the forwarded
/// signal reaches a handler it sets; a second signal ends the run.
#[test]
fn the_command_receives_the_signal_and_a_second_one_ends_the_run() {
    let ws = Ws::new("signal2");
    let out_file = ws.dir.join("got");
    let script = format!(
        "trap 'echo got-term > {}; exit 7' TERM; sleep 4160 & wait",
        out_file.display()
    );
    let mut child = ws.cmd(&["-q"], &["sh", "-c", &script]).spawn().unwrap();
    let deadline = Instant::now() + Duration::from_secs(10);
    while !alive("sleep 4160") {
        assert!(Instant::now() < deadline);
        std::thread::sleep(Duration::from_millis(20));
    }
    Command::new("kill")
        .args(["-TERM", &child.id().to_string()])
        .status()
        .unwrap();
    assert_eq!(child.wait().unwrap().code(), Some(7));
    assert_eq!(std::fs::read_to_string(&out_file).unwrap(), "got-term\n");
    assert!(!alive("sleep 4160"));
    // A command that ignores the signal: the second one ends the run.
    let mut child = ws
        .cmd(
            &["-q"],
            &["sh", "-c", "trap '' INT; sleep 4161; sleep 4161"],
        )
        .spawn()
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(10);
    while !alive("sleep 4161") {
        assert!(Instant::now() < deadline);
        std::thread::sleep(Duration::from_millis(20));
    }
    let pid = child.id().to_string();
    Command::new("kill").args(["-INT", &pid]).status().unwrap();
    std::thread::sleep(Duration::from_millis(300));
    assert!(
        child.try_wait().unwrap().is_none(),
        "the first SIGINT is only passed on"
    );
    Command::new("kill").args(["-INT", &pid]).status().unwrap();
    assert_eq!(child.wait().unwrap().code(), Some(130));
    assert!(!alive("sleep 4161"));
}

/// US5: a script uses the command's stdio and status, and reads the report.
#[test]
fn a_script_drives_a_caged_command() {
    let ws = Ws::new("script");
    let report = ws.report_path();
    let mut cmd = ws.cmd(
        &["--report", arg(&report), "-q"],
        &["sh", "-c", "read x; echo \"out:$x\"; echo err >&2; exit 4"],
    );
    cmd.stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = cmd.spawn().unwrap();
    use std::io::Write;
    child.stdin.take().unwrap().write_all(b"hello\n").unwrap();
    let out = child.wait_with_output().unwrap();
    assert_eq!(out.status.code(), Some(4));
    assert_eq!(text(&out.stdout), "out:hello\n");
    assert_eq!(text(&out.stderr), "err\n");
    let r = ws.report();
    assert_eq!(
        (r["started"].clone(), r["exit"]["code"].clone()),
        (true.into(), 4.into())
    );
}

/// SR-003 and SR-004 (macOS reports file denials; Linux reports system
/// calls only): a denied path with control characters is escaped, and a
/// weakening suggestion is marked and never applied.
#[cfg(target_os = "macos")]
#[test]
fn denials_are_escaped_and_suggestions_marked() {
    let ws = Ws::new("denials");
    let p = ws.outside.write(
        "protect.json",
        &format!(
            r#"{{"version": 2, "base": "system", "workdir": "{w}",
                "fs": [{{"access": "write", "target": {{"subpath": "{w}"}}}},
                       {{"access": "exec", "target": {{"subpath": "{w}"}}}},
                       {{"access": "protect", "target": {{"subpath": "{w}/locked"}}}}],
                "env": {{"allowlist": ["PATH"]}}}}"#,
            w = ws.dir.path().display()
        ),
    );
    let before = std::fs::read(&p).unwrap();
    std::fs::create_dir(ws.dir.join("locked")).unwrap();
    let forged = format!("{}/x\u{1b}[2K\rforged", ws.outside.path().display());
    let script = format!("echo a > locked/f; echo b > '{forged}'; exit 0");
    let out = Command::new(exe())
        .args(["run", "-p", arg(&p), "--", "sh", "-c", &script])
        .current_dir(ws.dir.path())
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0));
    // The summary (after the command's own error output, which is the
    // command's to write) holds no raw control character.
    let all = text(&out.stderr);
    let err = &all[all.find("procage: ").unwrap()..];
    assert!(!err.bytes().any(|b| b == 0x1b || b == b'\r'), "{err:?}");
    assert!(err.contains("x\\x1b[2K\\x0dforged"), "{err}");
    assert!(
        err.contains("suggestion [weakens]: leave out the protect rule"),
        "{err}"
    );
    assert!(err.contains("suggestion: allow writing"), "{err}");
    assert_eq!(std::fs::read(&p).unwrap(), before);
}

/// `--profile-cache` keeps one compiled policy (macOS), relative to the
/// caller's directory, and is refused where others could write it.
#[test]
fn a_profile_cache_is_kept_and_checked() {
    use std::os::unix::fs::PermissionsExt;
    let ws = Ws::new("profile-cache");
    let dir = ws.policy.parent().unwrap().join("cache");
    let flag = dir.to_str().unwrap();
    for _ in 0..2 {
        let out = ws.run(&["--profile-cache", flag], &["true"]);
        assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
    }
    let store = dir.join("procage-profiles");
    assert_eq!(store.exists(), cfg!(target_os = "macos"));
    if !cfg!(target_os = "macos") {
        return;
    }
    assert_eq!(std::fs::read_dir(&store).unwrap().count(), 1);
    std::fs::set_permissions(&store, PermissionsExt::from_mode(0o777)).unwrap();
    let out = ws.run(&["--profile-cache", flag], &["true"]);
    assert_eq!(out.status.code(), Some(125));
    let err = text(&out.stderr);
    assert!(err.contains("is open to its group"), "{err}");
}

/// `limits.run_memory_bytes` needs `--cgroup` on Linux and is not there on
/// macOS: the refusal says so, and only the relaxation gives it up. With a
/// cgroup of the caller's (`PROCAGE_TEST_CGROUP`) the report names the run
/// that reached the limit.
#[test]
fn a_run_memory_limit_names_its_option_and_its_end() {
    let ws = Ws::new("run-memory");
    let mut policy: Value = serde_json::from_slice(&std::fs::read(&ws.policy).unwrap()).unwrap();
    policy["limits"]["run_memory_bytes"] = json!(64 << 20);
    std::fs::write(&ws.policy, policy.to_string()).unwrap();

    let out = ws.run(&[], &["true"]);
    assert_eq!(out.status.code(), Some(125), "{}", text(&out.stderr));
    let err = text(&out.stderr);
    let wanted = if cfg!(target_os = "macos") {
        "macOS has no memory limit"
    } else {
        "named with --cgroup DIR"
    };
    assert!(
        err.contains(wanted) && err.contains("--relax no-run-memory-limit"),
        "{err}"
    );
    assert!(!err.contains("CageOptionsExt"), "{err}");
    let out = ws.run(&["--relax", "no-run-memory-limit"], &["true"]);
    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));

    let Some(dir) = std::env::var_os("PROCAGE_TEST_CGROUP") else {
        return;
    };
    let dir = dir.to_str().unwrap();
    let out = ws.run(&["--cgroup", dir], &["true"]);
    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
    // The shell doubles a variable until the run's memory is used up.
    let grow = "x=0123456789abcdef; while :; do x=$x$x; done";
    let out = ws.run(&["--cgroup", dir], &["sh", "-c", grow]);
    assert_eq!(out.status.code(), Some(128 + 9), "{}", text(&out.stderr));
    let err = text(&out.stderr);
    assert!(
        err.contains("reached its memory limit of 67108864 bytes"),
        "{err}"
    );
}
