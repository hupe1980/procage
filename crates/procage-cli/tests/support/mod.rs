//! What the command's tests share: the built binary, scratch directories
//! and the arguments a Linux lane needs to cage a workspace policy.

#![allow(dead_code)]

use std::ffi::OsStr;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicU32, Ordering};

pub fn exe() -> &'static str {
    env!("CARGO_BIN_EXE_procage")
}

/// `procage ARGS` with a null stdin.
pub fn procage<I, S>(args: I) -> Output
where
    I: IntoIterator<Item = S>,
    S: AsRef<OsStr>,
{
    Command::new(exe())
        .args(args)
        .stdin(Stdio::null())
        .output()
        .unwrap()
}

pub fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

/// A scratch directory, resolved (no `/tmp` → `/private/tmp` surprise), removed on drop.
pub struct Scratch(pub PathBuf);

impl Scratch {
    pub fn new(tag: &str) -> Scratch {
        static N: AtomicU32 = AtomicU32::new(0);
        let base = std::env::temp_dir().join(format!(
            "procage-cli-{tag}-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).unwrap();
        Scratch(std::fs::canonicalize(&base).unwrap())
    }

    pub fn path(&self) -> &Path {
        &self.0
    }

    pub fn join(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }

    pub fn write(&self, name: &str, text: &str) -> PathBuf {
        let p = self.join(name);
        std::fs::write(&p, text).unwrap();
        p
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// What a Linux lane must accept to cage a policy with a writable
/// workspace: the spawn snapshot on tier T1, the class waivers on tier T2
/// (Landlock cannot deny inside a writable tree). Nothing on macOS.
pub fn host_consent() -> Vec<&'static str> {
    if cfg!(target_os = "linux") {
        vec![
            "--accept",
            "spawn-snapshot",
            "--relax",
            "waive:trust-handoff",
            "--relax",
            "waive:persistence",
            "--relax",
            "waive:secrets",
        ]
    } else {
        Vec::new()
    }
}
