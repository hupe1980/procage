//! The command's analysis subcommands, help, usage and exit codes (spec
//! 059). The caged runs are in `run.rs`.

#[path = "support/stability.rs"]
mod stability;
#[path = "cli/support.rs"]
mod support;

use std::io::Write;
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use serde_json::{Value, json};
use support::*;

const PROTECTED: &str = r#"{"version": 2,
  "fs": [{"access": "write", "target": {"subpath": "/w"}},
         {"access": "protect", "target": {"subpath": "/w/.git"}}]}"#;

fn json_out(out: &std::process::Output) -> Value {
    serde_json::from_slice(&out.stdout).unwrap_or_else(|e| panic!("{e}: {}", text(&out.stdout)))
}

#[test]
fn help_texts_match_the_golden_files() {
    let golden = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/cli/golden");
    let bless = std::env::var_os("PROCAGE_BLESS").is_some();
    for (name, args) in [
        ("procage", vec!["--help"]),
        ("run", vec!["help", "run"]),
        ("check", vec!["help", "check"]),
        ("explain", vec!["explain", "--help"]),
        ("diff", vec!["diff", "-h"]),
        ("lower", vec!["help", "lower"]),
        ("schema", vec!["help", "schema"]),
        ("preset", vec!["help", "preset"]),
    ] {
        let out = procage(&args);
        assert_eq!(out.status.code(), Some(0), "{name}");
        let file = golden.join(format!("{name}.txt"));
        if bless {
            std::fs::write(&file, &out.stdout).unwrap();
        }
        assert_eq!(
            text(&out.stdout),
            std::fs::read_to_string(&file).unwrap_or_default(),
            "{name}: help differs from {} (PROCAGE_BLESS=1 rewrites it)",
            file.display()
        );
        // Every help text fits a terminal of 80 columns.
        for line in text(&out.stdout).lines() {
            assert!(line.chars().count() <= 80, "{name}: {line}");
        }
    }
}

#[test]
fn version_and_usage_errors() {
    let out = procage(["--version"]);
    assert_eq!(out.status.code(), Some(0));
    assert!(text(&out.stdout).starts_with(&format!("procage {}", env!("CARGO_PKG_VERSION"))));
    let out = procage::<[&str; 0], &str>([]);
    assert_eq!(out.status.code(), Some(2));
    let out = procage(["frobnicate"]);
    assert_eq!(out.status.code(), Some(2));
    assert!(text(&out.stderr).contains("unknown command frobnicate"));
    let out = procage(["check", "--bogus", "p.json"]);
    assert_eq!(out.status.code(), Some(2));
    let err = text(&out.stderr);
    assert!(
        err.contains("unknown flag --bogus") && err.contains("Usage: procage check"),
        "{err}"
    );
    // `run`'s usage errors are 125, like any refusal to start the command.
    let out = procage(["run", "--preset", "minimal"]);
    assert_eq!(out.status.code(), Some(125));
    assert!(text(&out.stderr).contains("put it after `--`"));
    let out = procage(["run", "--preset", "minimal", "--no-such", "--", "true"]);
    assert_eq!(out.status.code(), Some(125));
    // A help flag after `--` belongs to the command.
    let out = procage([
        "run",
        "--preset",
        "minimal",
        "--dry-run",
        "--",
        "x",
        "--help",
    ]);
    assert_eq!(out.status.code(), Some(0));
    assert!(json_out(&out).get("version").is_some());
}

#[test]
fn check_a_valid_policy_on_each_target() {
    let s = Scratch::new("check");
    let p = s.write("p.json", r#"{"version": 2, "base": "system"}"#);
    for target in ["macos", "linux-t1", "linux-t2:6"] {
        let out = procage([
            "check".as_ref(),
            p.as_os_str(),
            "--target".as_ref(),
            target.as_ref(),
        ]);
        assert_eq!(
            out.status.code(),
            Some(0),
            "{target}: {}",
            text(&out.stdout)
        );
        assert!(text(&out.stdout).contains("enforceable as written"));
    }
}

#[test]
fn check_refuses_invalid_documents_with_their_place() {
    let s = Scratch::new("invalid");
    let p = s.write("p.json", "{\"version\": 2,\n \"allow_everything\": true}");
    let out = procage([
        "check".as_ref(),
        p.as_os_str(),
        "--target".as_ref(),
        "macos".as_ref(),
    ]);
    assert_eq!(out.status.code(), Some(2));
    let err = text(&out.stderr);
    assert!(
        err.contains("allow_everything") && err.contains("line 2"),
        "{err}"
    );
    assert!(err.contains("hint: "), "{err}");
    let p = s.write("v1.json", r#"{"version": 1}"#);
    let out = procage(["check".as_ref(), p.as_os_str(), "--json".as_ref()]);
    assert_eq!(out.status.code(), Some(2));
    let doc = json_out(&out);
    assert_eq!(doc["error"]["kind"], "invalid");
    assert!(
        doc["error"]["message"]
            .as_str()
            .unwrap()
            .contains("version 2")
    );
}

#[test]
fn check_names_each_gap_with_the_argument_that_accepts_it() {
    let s = Scratch::new("gaps");
    let p = s.write("p.json", PROTECTED);
    let args = |extra: &[&str]| {
        let mut a = vec![
            "check".to_string(),
            p.display().to_string(),
            "--target".into(),
            "linux-t2:6".into(),
        ];
        a.extend(extra.iter().map(|x| x.to_string()));
        procage(a)
    };
    let out = args(&[]);
    assert_eq!(out.status.code(), Some(1));
    let t = text(&out.stdout);
    assert!(
        t.contains("fs-protect") && t.contains("--relax leave-out-protect"),
        "{t}"
    );
    assert!(
        t.contains("tier T1 (user namespaces) would enforce it"),
        "{t}"
    );
    // The library's lift, in the command's terms.
    assert!(
        t.contains("tier T1 (user namespaces) with --accept spawn-snapshot would enforce it"),
        "{t}"
    );
    let out = args(&["--json"]);
    assert_eq!(out.status.code(), Some(1));
    let doc = json_out(&out);
    assert_eq!(doc["version"], 1);
    assert_eq!(doc["enforceable"], false);
    assert_eq!(doc["target"], "linux-t2:6");
    let protect = doc["gaps"]
        .as_array()
        .unwrap()
        .iter()
        .find(|g| g["construct"] == "fs-protect")
        .unwrap();
    assert_eq!(protect["kind"], "unsupported");
    assert_eq!(protect["subject"], "/w/.git");
    assert_eq!(protect["accept"], json!(["--relax leave-out-protect"]));
    assert_eq!(protect["lift"]["tier1"], true);
    assert_eq!(protect["lift"]["tier1_with_snapshot"], false);
    // A hard-deny class under a writable tree: T1 enforces it only with the
    // spawn snapshot accepted, and the lift says so.
    let handoff = doc["gaps"]
        .as_array()
        .unwrap()
        .iter()
        .find(|g| g["construct"] == "hd-trust-handoff")
        .unwrap();
    assert_eq!(handoff["accept"], json!(["--relax waive:trust-handoff"]));
    assert_eq!(handoff["lift"]["tier1"], true);
    assert_eq!(handoff["lift"]["tier1_with_snapshot"], true);
    let out = args(&[
        "--relax",
        "leave-out-protect",
        "--relax",
        "waive:trust-handoff",
        "--json",
    ]);
    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stdout));
    let doc = json_out(&out);
    assert_eq!(doc["relaxed"].as_array().unwrap().len(), 2);
    // On tier T1 the class is approximated: accepted by name.
    let out = procage([
        "check".as_ref(),
        p.as_os_str(),
        "--target".as_ref(),
        "linux-t1".as_ref(),
        "--accept".as_ref(),
        "spawn-snapshot".as_ref(),
    ]);
    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stdout));
    assert!(text(&out.stdout).contains("approximated: hd-trust-handoff"));
}

#[test]
fn check_stops_reading_after_one_mebibyte() {
    let mut child = Command::new(exe())
        .args(["check", "-", "--target", "macos"])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    let writer = std::thread::spawn(move || {
        let chunk = [b' '; 64 * 1024];
        let mut sent = 0usize;
        while stdin.write_all(&chunk).is_ok() {
            sent += chunk.len();
            if sent > 64 << 20 {
                break;
            }
        }
        sent
    });
    let out = child.wait_with_output().unwrap();
    let sent = writer.join().unwrap();
    assert_eq!(out.status.code(), Some(2));
    assert!(
        text(&out.stderr).contains("larger than 1 MiB"),
        "{}",
        text(&out.stderr)
    );
    // It stopped reading (the writer saw the pipe close well before 64 MiB).
    assert!(sent < 8 << 20, "{sent}");
}

#[test]
fn check_is_fast_for_every_preset() {
    let s = Scratch::new("fast");
    for name in ["minimal", "agent_readonly", "agent_workspace", "build"] {
        let mut args = vec![
            "check".to_string(),
            "--preset".into(),
            name.into(),
            "--target".into(),
            "linux-t1".into(),
        ];
        if name != "minimal" {
            args.extend(["--workspace".into(), s.path().display().to_string()]);
        }
        let start = Instant::now();
        let out = procage(&args);
        let took = start.elapsed();
        assert!(
            matches!(out.status.code(), Some(0 | 1)),
            "{name}: {}",
            text(&out.stderr)
        );
        // SC-006: under 100 ms (generous for a debug build on a loaded lane).
        assert!(took < Duration::from_millis(1000), "{name}: {took:?}");
    }
}

#[test]
fn explain_names_the_rule_and_the_remedy() {
    let s = Scratch::new("explain");
    let p = s.write("p.json", PROTECTED);
    let run = |args: &[&str]| {
        let mut a = vec![
            "explain".to_string(),
            "-p".into(),
            p.display().to_string(),
            "--target".into(),
            "macos".into(),
        ];
        a.extend(args.iter().map(|x| x.to_string()));
        procage(a)
    };
    let out = run(&["read", "/w/src/main.rs"]);
    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stdout));
    let out = run(&["write", "/w/.git/hooks/pre-commit", "--json"]);
    assert_eq!(out.status.code(), Some(1));
    let doc = json_out(&out);
    assert_eq!(doc["decision"], "denied");
    assert_eq!(
        doc["by"],
        json!({"kind": "hard-deny", "class": "trust-handoff"})
    );
    let changes = doc["remedy"]["changes"].as_array().unwrap();
    assert!(
        changes.contains(&json!({"waive": "trust-handoff"})),
        "{changes:?}"
    );
    let out = run(&["write", "/w/.git/config"]);
    assert_eq!(out.status.code(), Some(1));
    let t = text(&out.stdout);
    assert!(
        t.contains("remove from \"fs\"") && t.contains("weakens"),
        "{t}"
    );
    // A path asked as written is made canonical for the target, and said so.
    let out = run(&["write", "/tmp/x"]);
    assert_eq!(out.status.code(), Some(1));
    let t = text(&out.stdout);
    assert!(
        t.contains("/private/tmp/x") && t.contains("--write /private/tmp/x"),
        "{t}"
    );
    let out = run(&["delete", "/w/x"]);
    assert_eq!(out.status.code(), Some(2));
    // On the host, a relative path below a directory that does not exist
    // yet is answered for its form, and said so.
    let out = Command::new(exe())
        .current_dir(&s.0)
        .args(["explain", "--preset", "agent_workspace", "--workspace", "."])
        .args(["write", "not/yet/there"])
        .args(support::host_consent())
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
    assert!(text(&out.stdout).contains("does not exist yet"));
    assert!(text(&out.stdout).contains("/not/yet/there: allowed"));
}

#[test]
fn diff_lists_what_changed_per_target() {
    let s = Scratch::new("diff");
    let old = s.write(
        "old.json",
        r#"{"version": 2, "base": "system", "fs": [{"access": "read", "target": {"subpath": "/w"}}]}"#,
    );
    let new = s.write("new.json", r#"{"version": 2, "base": "system", "fs": [{"access": "read", "target": {"subpath": "/w"}}, {"access": "read", "target": {"subpath": "/data"}}]}"#);
    let out = procage(["diff".as_ref(), old.as_os_str(), old.as_os_str()]);
    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stdout));
    let out = procage([
        "diff".as_ref(),
        old.as_os_str(),
        new.as_os_str(),
        "--json".as_ref(),
    ]);
    assert_eq!(out.status.code(), Some(1));
    let doc = json_out(&out);
    let targets = doc["targets"].as_array().unwrap();
    assert_eq!(targets.len(), 3);
    for t in targets {
        assert_eq!(t["compared"], true, "{t}");
        assert!(
            t["entries"]
                .as_array()
                .unwrap()
                .iter()
                .any(|e| e["direction"] == "loosens"
                    && e["ops"].as_array().unwrap().contains(&json!("read"))),
            "{t}"
        );
    }
    let out = procage([
        "diff".as_ref(),
        new.as_os_str(),
        old.as_os_str(),
        "--target".as_ref(),
        "macos".as_ref(),
    ]);
    assert_eq!(out.status.code(), Some(1));
    assert!(
        text(&out.stdout).contains("- NEW no longer allows read"),
        "{}",
        text(&out.stdout)
    );
    // A target where a policy does not lower is listed, not compared.
    let prot = s.write("prot.json", PROTECTED);
    let out = procage(["diff".as_ref(), prot.as_os_str(), prot.as_os_str()]);
    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stdout));
    assert!(text(&out.stdout).contains("linux-t2:11: not compared"));
    let out = procage([
        "diff".as_ref(),
        prot.as_os_str(),
        prot.as_os_str(),
        "--target".as_ref(),
        "linux-t2".as_ref(),
    ]);
    assert_eq!(out.status.code(), Some(2));
}

#[test]
fn lower_prints_the_profile_or_the_plan() {
    let s = Scratch::new("lower");
    let p = s.write("p.json", r#"{"version": 2, "base": "system"}"#);
    let out = procage([
        "lower".as_ref(),
        p.as_os_str(),
        "--target".as_ref(),
        "macos".as_ref(),
    ]);
    assert_eq!(out.status.code(), Some(0));
    assert!(text(&out.stdout).contains("(version 1)"));
    let out = procage([
        "lower".as_ref(),
        "-p".as_ref(),
        p.as_os_str(),
        "--target".as_ref(),
        "linux-t2:6".as_ref(),
    ]);
    assert_eq!(out.status.code(), Some(0));
    assert!(text(&out.stdout).contains("LinuxPlan"));
}

#[test]
fn presets_are_listed_and_printed() {
    let out = procage(["preset"]);
    assert_eq!(out.status.code(), Some(0));
    assert!(text(&out.stdout).contains("agent_workspace --workspace DIR"));
    let s = Scratch::new("preset");
    let out = procage([
        "preset".as_ref(),
        "agent_readonly".as_ref(),
        "--workspace".as_ref(),
        s.path().as_os_str(),
    ]);
    assert_eq!(out.status.code(), Some(0));
    let doc = json_out(&out);
    assert_eq!(doc["version"], 2);
    assert_eq!(doc["workdir"], json!(s.path().to_str().unwrap()));
    let out = procage(["preset", "agent_readonly"]);
    assert_eq!(out.status.code(), Some(2));
    assert!(text(&out.stderr).contains("agent_readonly"));
}

/// SR-006: nothing but the arguments changes a policy.
#[test]
fn no_file_or_variable_changes_the_effective_policy() {
    let s = Scratch::new("ambient");
    let home = Scratch::new("home");
    let dry = |ambient: bool| {
        let mut cmd = Command::new(exe());
        cmd.args(["run", "--preset", "agent_workspace", "--workspace"])
            .arg(s.path())
            .args(["--write", "/tmp/added", "--dry-run", "--", "true"])
            .current_dir(s.path())
            .env("HOME", home.path())
            .stdin(Stdio::null());
        if ambient {
            for name in [
                ".procage.json",
                "procage.json",
                ".procagerc",
                "procage.toml",
            ] {
                std::fs::write(s.join(name), r#"{"version": 2, "net": "all"}"#).unwrap();
                std::fs::write(home.join(name), r#"{"version": 2, "net": "all"}"#).unwrap();
            }
            std::fs::create_dir_all(home.join(".config/procage")).unwrap();
            std::fs::write(home.join(".config/procage/config.json"), "{}").unwrap();
            for var in [
                "PROCAGE_POLICY",
                "PROCAGE_PRESET",
                "PROCAGE_RELAX",
                "PROCAGE_ACCEPT",
                "PROCAGE_NET",
            ] {
                cmd.env(var, "all");
            }
        }
        let out = cmd.output().unwrap();
        assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
        out.stdout
    };
    assert_eq!(dry(false), dry(true));
}

/// SR-013: no library or binding code starts or looks for the command.
#[test]
fn the_library_never_starts_the_command() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let mut stack = vec![
        root.join("crates/procage/src"),
        root.join("crates/procage-policy/src"),
        root.join("crates/procage-proxy/src"),
        root.join("bindings/python/src"),
        root.join("bindings/python/python"),
        root.join("bindings/nodejs/src"),
    ];
    let needles = [
        "procage-cli",
        "procage_cli",
        "Command::new(\"procage\")",
        "which(\"procage\")",
        "spawn(\"procage\"",
        "exec(\"procage\"",
        "execFile(\"procage\"",
        "subprocess.run([\"procage\"",
    ];
    let code = ["rs", "py", "ts", "js", "mjs", "cjs"];
    let mut seen = 0;
    while let Some(dir) = stack.pop() {
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        for e in entries {
            let p = e.unwrap().path();
            if p.is_dir() {
                stack.push(p);
            } else if !p.extension().is_some_and(|x| code.iter().any(|c| x == *c)) {
                continue;
            } else if let Ok(t) = std::fs::read_to_string(&p) {
                seen += 1;
                for n in needles {
                    assert!(!t.contains(n), "{} mentions {n}", p.display());
                }
            }
        }
    }
    assert!(seen > 50, "only {seen} files searched");
}

/// `check`, `explain` and `diff` print the JSON version the stability page
/// states.
#[test]
fn json_outputs_carry_the_stated_version() {
    let want = stability::version("`procage check`, `explain`, `diff` `--json`");
    let s = Scratch::new("versions");
    let p = s.write("p.json", PROTECTED);
    let runs: [Vec<&std::ffi::OsStr>; 3] = [
        vec!["check".as_ref(), p.as_os_str(), "--json".as_ref()],
        vec![
            "explain".as_ref(),
            "-p".as_ref(),
            p.as_os_str(),
            "--target".as_ref(),
            "macos".as_ref(),
            "read".as_ref(),
            "/w/a".as_ref(),
            "--json".as_ref(),
        ],
        vec![
            "diff".as_ref(),
            p.as_os_str(),
            p.as_os_str(),
            "--json".as_ref(),
        ],
    ];
    for args in runs {
        let doc = json_out(&procage(&args));
        assert_eq!(doc["version"], want, "{args:?}: {doc}");
    }
}
