//! The in-child marker check on the running macOS kernel: a forking run
//! starts its program only when its sandbox carries the marker the handle
//! searches for.
//!
//! The fault is set for the whole process, so this binary holds one test.

#![cfg(target_os = "macos")]

#[path = "support/scratch.rs"]
mod scratch_support;
use scratch_support::Scratch;

use std::process::{Command, Stdio};

use procage::macos::testing;
use procage::policy::{AbsPath, Access, Base, FsRule, FsTarget, Policy};
use procage::{Cage, SpawnError, Unsupported};

#[test]
fn a_run_without_its_marker_never_starts() {
    let w =
        Scratch::at(std::env::temp_dir().join(format!("procage-marker-{}", std::process::id())));
    std::fs::create_dir_all(&w).unwrap();
    let w = std::fs::canonicalize(&w).unwrap();
    let mut p = Policy::default();
    p.base = Base::System;
    p.process.fork = true;
    let dir = AbsPath::new(w.as_os_str().as_encoded_bytes()).unwrap();
    p.fs.push(FsRule::new(Access::Write, FsTarget::Subpath(dir)));
    let cage = Cage::new(&p).unwrap();
    let touch = |name: &str| {
        let mut c = Command::new("/usr/bin/touch");
        c.arg(w.join(name)).stdin(Stdio::null());
        cage.spawn(&mut c).map(|mut child| child.wait().unwrap())
    };
    assert!(touch("before").unwrap().success());
    assert!(w.join("before").exists());

    testing::stamp_another_marker(true);
    let err = touch("faulty").unwrap_err();
    testing::stamp_another_marker(false);
    assert!(
        matches!(&err, SpawnError::Unsupported(Unsupported::RunMarker { detail, .. })
            if detail.contains("does not carry")),
        "{err}"
    );
    assert!(!w.join("faulty").exists());

    assert!(touch("after").unwrap().success());
    assert!(w.join("after").exists());
}
