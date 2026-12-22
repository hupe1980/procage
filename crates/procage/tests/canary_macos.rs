//! The in-child enforcement check on the running macOS kernel: every child
//! opens the path its profile denies last and runs its program only when
//! the kernel refused it.
//!
//! The canary can be replaced once per process, so this binary holds one
//! test, in order: a fresh process compiles one profile and forks one child
//! per spawn; then, with a canary the profile does not deny, a spawn and
//! `Cage::exec` (in a copy of this binary, `PROCAGE_CANARY_EXEC`) fail with
//! `Unsupported::ApplyMethod` and never run their program.

#![cfg(target_os = "macos")]

#[path = "support/scratch.rs"]
mod scratch_support;
use scratch_support::Scratch;

use std::path::Path;
use std::process::{Command, Stdio};

use procage::macos::testing;
use procage::policy::{AbsPath, Access, FsRule, FsTarget, Policy};
use procage::{Cage, SpawnArgs, SpawnError, Unsupported};

/// A canary that does not exist: an enforced profile cannot make its open
/// fail with `EPERM` (`ENOENT` comes first).
const ABSENT: &str = "/private/var/empty/procage-no-such-canary";

fn abs(p: impl AsRef<Path>) -> AbsPath {
    AbsPath::new(p.as_ref().as_os_str().as_encoded_bytes()).unwrap()
}

/// Runs programs from the system and writes `dir`; reads everything,
/// the canary's directory included.
fn policy(dir: &Path) -> Policy {
    let mut p = Policy::default();
    for d in ["/usr/lib", "/System", "/bin", "/usr/bin"] {
        p.fs.push(FsRule::new(Access::Exec, FsTarget::Subpath(abs(d))));
    }
    p.fs.push(FsRule::new(Access::Read, FsTarget::Subpath(abs("/"))));
    p.fs.push(FsRule::new(Access::Write, FsTarget::Subpath(abs(dir))));
    p
}

fn touch(marker: &Path) -> Command {
    let mut c = Command::new("/usr/bin/touch");
    c.arg(marker)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    c
}

fn refused(err: &SpawnError) -> bool {
    matches!(
        err,
        SpawnError::Unsupported(Unsupported::ApplyMethod { detail, .. })
            if detail.contains(ABSENT) && detail.contains("not EPERM")
    )
}

#[test]
fn every_child_proves_enforcement_before_its_program() {
    if let Some(marker) = std::env::var_os("PROCAGE_CANARY_EXEC") {
        // The copy: replace the canary, then exec; `exec` returns only on
        // failure, and the parent reads what it printed.
        let marker = Path::new(&marker);
        assert!(testing::replace_canary(ABSENT));
        let cage = Cage::new(&policy(marker.parent().unwrap())).unwrap();
        // Inherited stdio: `exec` redirects this very process's descriptors.
        let mut command = Command::new("/usr/bin/touch");
        command.arg(marker);
        let err = cage.exec(&mut command, &SpawnArgs::default());
        println!("procage-exec: refused={}", refused(&err));
        return;
    }

    let w =
        Scratch::at(std::env::temp_dir().join(format!("procage-canary-{}", std::process::id())));
    std::fs::create_dir_all(&w).unwrap();
    let cage = Cage::new(&policy(&w)).unwrap();

    // A fresh process: the cage's profile is the only compile, and each
    // spawn's child is caged and runs (no probe, no throwaway child).
    assert_eq!(testing::libsandbox_compiles(), 1);
    for n in 0..2 {
        let ran = w.join(format!("ran-{n}"));
        let status = cage.spawn(&mut touch(&ran)).unwrap().wait().unwrap();
        assert!(status.success() && ran.exists());
    }
    // The kernel refuses the canary even though the policy reads `/`.
    let errors = w.join("ls.err");
    let mut ls = Command::new("/bin/ls");
    ls.arg(procage::policy::APPLY_CANARY)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(std::fs::File::create(&errors).unwrap());
    let status = cage.spawn(&mut ls).unwrap().wait().unwrap();
    let stderr = std::fs::read_to_string(&errors).unwrap();
    assert!(!status.success());
    assert!(stderr.contains("Operation not permitted"), "{stderr}");
    assert_eq!(testing::libsandbox_compiles(), 1);

    // A canary the profile cannot refuse: the spawn fails and its program
    // never runs.
    assert!(testing::replace_canary(ABSENT));
    assert!(!testing::replace_canary(ABSENT));
    let marker = w.join("spawned");
    let err = cage.spawn(&mut touch(&marker)).unwrap_err();
    assert!(refused(&err), "{err}");
    assert!(
        err.to_string().contains("in-child enforcement check"),
        "{err}"
    );
    assert!(!marker.exists());

    // The same for `Cage::exec`, in a copy of this binary.
    let marker = w.join("execed");
    let out = Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "every_child_proves_enforcement_before_its_program",
            "--nocapture",
        ])
        .env("PROCAGE_CANARY_EXEC", &marker)
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("procage-exec: refused=true"), "{stdout}");
    assert!(!marker.exists());
}
