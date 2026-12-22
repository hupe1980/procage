//! The violation monitor's start on the running macOS kernel, in a fresh
//! process: creating a reporting cage starts it in the background, and the
//! first spawn still runs its program only once the stream delivers, so a
//! denial made at once is recorded and the record is complete.
//!
//! One test in its own binary: the monitor is per process.

#![cfg(target_os = "macos")]

use std::process::{Command, Stdio};

use procage::policy::{Base, Policy};
use procage::{Cage, CageOptions, Coverage};

#[test]
fn the_first_spawn_of_a_fresh_process_records_its_denials() {
    let mut policy = Policy::default();
    policy.base = Base::System;
    let cage = Cage::with_options(&policy, &CageOptions::default().with_violations()).unwrap();
    // An existing file outside the policy, read at once (a missing one
    // fails with ENOENT before the sandbox is asked).
    let dir = std::env::temp_dir().join(format!("procage-report-start-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let target = std::fs::canonicalize(&dir).unwrap().join("secret");
    std::fs::write(&target, "x").unwrap();
    let mut cat = Command::new("/bin/cat");
    cat.arg(&target)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    let mut child = cage.spawn(&mut cat).unwrap();
    child.wait().unwrap();
    let record = child.violations();
    assert_eq!(record.coverage(), &Coverage::Observed);
    assert!(record.complete(), "{record:?}");
    let _ = std::fs::remove_dir_all(&dir);
    let target = target.to_str().unwrap();
    assert!(
        record
            .iter()
            .any(|v| v.operation.starts_with("file-read") && v.target.as_deref() == Some(target)),
        "{record:?}"
    );
    // The canary is never one of them.
    assert!(
        record
            .iter()
            .all(|v| v.target.as_deref() != Some(procage::policy::APPLY_CANARY))
    );
}
