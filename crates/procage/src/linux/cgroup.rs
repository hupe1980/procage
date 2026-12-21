//! The memory limit of a whole run (`limits.run_memory_bytes`): a cgroup
//! v2 per run, below a directory the caller names and owns.
//!
//! The run's processes cannot leave it: moving one needs a write to a
//! `cgroup.procs` (the cage refuses a write rule or grant that reaches a
//! cgroup file system), and `clone3`, which can start a process in another
//! cgroup, is refused.

use std::io;
use std::os::fd::OwnedFd;
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use super::sys;
use crate::receipt::ReceiptRunMemory;

/// How long the last processes of an ended run may take to be gone.
const EMPTY: Duration = Duration::from_secs(2);

/// The cgroup the caller named, ready to hold the runs' cgroups.
#[derive(Debug)]
pub(super) struct Parent {
    dir: PathBuf,
    limit: u64,
    next: AtomicU64,
}

impl Parent {
    /// `named`, with the memory controller on for its children, after a
    /// throwaway child entered a cgroup below it as a run will. A relative
    /// path starts at the caller's own cgroup. The error is the reason a
    /// run limit cannot be enforced there.
    pub(super) fn open(named: &Path, limit: u64) -> Result<Parent, String> {
        let dir = if named.is_absolute() {
            named.to_path_buf()
        } else {
            own()?.join(named)
        };
        let dir = std::fs::canonicalize(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
        if !mounts()?.iter().any(|m| dir.starts_with(m)) {
            return Err(format!("{} is not a cgroup v2 directory", dir.display()));
        }
        enable_memory(&dir)?;
        sweep(&dir);
        let parent = Parent {
            dir,
            limit,
            next: AtomicU64::new(0),
        };
        let probe = parent.group()?;
        sys::probe_enter(&probe.procs).map_err(|errno| {
            format!(
                "a run cannot enter a cgroup below {}: {} (the caller must be in a cgroup \
                 beside or below it, in the same delegated subtree)",
                parent.dir.display(),
                io::Error::from_raw_os_error(errno)
            )
        })?;
        Ok(parent)
    }

    /// A new cgroup for one run, with the limit set.
    pub(super) fn group(&self) -> Result<Group, String> {
        loop {
            let n = self.next.fetch_add(1, Ordering::Relaxed);
            let dir = self.dir.join(format!("{PREFIX}{}-{n}", sys::pid()));
            match std::fs::create_dir(&dir) {
                Ok(()) => return Group::new(dir, self.limit),
                // Another cage of this process on the same parent.
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
                Err(e) => return Err(format!("creating {}: {e}", dir.display())),
            }
        }
    }
}

/// The name of a run's cgroup: this, the caller's pid, a number.
const PREFIX: &str = "procage-";

/// One run's cgroup. Dropping it ends every process in it and removes it.
#[derive(Debug)]
pub(super) struct Group {
    dir: PathBuf,
    /// `cgroup.procs`, open for writing: the child enters through it.
    procs: OwnedFd,
    kept: bool,
}

impl Group {
    fn new(dir: PathBuf, limit: u64) -> Result<Group, String> {
        let set = |file: &str, value: &str| std::fs::write(dir.join(file), value);
        let setup = || -> Result<OwnedFd, String> {
            let failed = |file: &str, e| format!("{}: {e}", dir.join(file).display());
            set("memory.max", &limit.to_string()).map_err(|e| failed("memory.max", e))?;
            // The kernel ends the run as a whole, never one process of it.
            set("memory.oom.group", "1").map_err(|e| failed("memory.oom.group", e))?;
            // Swapped-out memory is not counted by `memory.max`.
            match set("memory.swap.max", "0") {
                Ok(()) => {}
                Err(e) if e.kind() == io::ErrorKind::NotFound && !swap() => {}
                Err(e) => return Err(failed("memory.swap.max", e)),
            }
            std::fs::OpenOptions::new()
                .write(true)
                .open(dir.join("cgroup.procs"))
                .map(OwnedFd::from)
                .map_err(|e| failed("cgroup.procs", e))
        };
        match setup() {
            Ok(procs) => Ok(Group {
                dir,
                procs,
                kept: false,
            }),
            Err(e) => {
                let _ = std::fs::remove_dir(&dir);
                Err(e)
            }
        }
    }

    /// The descriptor the child enters through.
    pub(super) fn entrance(&self) -> io::Result<OwnedFd> {
        self.procs.try_clone()
    }

    /// Kills every process of the run at once, those being forked
    /// included; `false` where the kernel has no `cgroup.kill` (before
    /// Linux 5.14).
    pub(super) fn kill(&self) -> bool {
        std::fs::write(self.dir.join("cgroup.kill"), "1").is_ok()
    }

    /// Waits until no live process is left, at most [`EMPTY`].
    fn emptied(&self) -> bool {
        let deadline = Instant::now() + EMPTY;
        let mut pause = Duration::from_micros(100);
        loop {
            match std::fs::read_to_string(self.dir.join("cgroup.events")) {
                Ok(events) if counter(&events, "populated") != Some(0) => {}
                _ => return true,
            }
            if Instant::now() >= deadline {
                return false;
            }
            std::thread::sleep(pause);
            pause = (pause * 2).min(Duration::from_millis(10));
        }
    }

    /// What the ended run used, once its last process is gone.
    pub(super) fn usage(&self) -> ReceiptRunMemory {
        self.emptied();
        let read = |file: &str| std::fs::read_to_string(self.dir.join(file)).unwrap_or_default();
        ReceiptRunMemory {
            peak_bytes: read("memory.peak").trim().parse().ok(),
            limit_reached: limit_reached(&read("memory.events")),
        }
    }

    /// Leaves the cgroup and its processes alone (a detached run).
    pub(super) fn keep(mut self) {
        self.kept = true;
    }
}

impl Drop for Group {
    fn drop(&mut self) {
        if self.kept {
            return;
        }
        // The usual case: the run ended and nothing is left.
        if std::fs::remove_dir(&self.dir).is_ok() {
            return;
        }
        self.kill();
        self.emptied();
        let _ = std::fs::remove_dir(&self.dir);
    }
}

/// Whether the cgroup's own limit ended processes. `oom_kill` alone also
/// counts the host's OOM killer and that of a cgroup above.
fn limit_reached(events: &str) -> bool {
    let some = |key| counter(events, key).is_some_and(|n| n > 0);
    some("oom") && some("oom_kill")
}

/// The number after `key` in a flat keyed file.
fn counter(text: &str, key: &str) -> Option<u64> {
    text.lines()
        .find_map(|l| l.strip_prefix(key)?.strip_prefix(' ')?.trim().parse().ok())
}

/// Turns the memory controller on for the children of `dir`.
fn enable_memory(dir: &Path) -> Result<(), String> {
    let file = dir.join("cgroup.subtree_control");
    let on = |text: &str| text.split_whitespace().any(|c| c == "memory");
    match std::fs::read_to_string(&file) {
        Ok(text) if on(&text) => return Ok(()),
        Ok(_) => {}
        Err(e) => return Err(format!("{}: {e}", file.display())),
    }
    std::fs::write(&file, "+memory").map_err(|e| {
        let why = match e.raw_os_error() {
            Some(libc::EBUSY) => {
                ": it holds processes itself; the caller must run in a cgroup below it (systemd: \
                 DelegateSubgroup=)"
            }
            Some(libc::ENOENT) => ": the memory controller is not delegated to it",
            Some(libc::EROFS) => ": cgroups are mounted read-only, as in a default container",
            _ => "",
        };
        format!("enabling memory in {}: {e}{why}", file.display())
    })
}

/// Removes the empty cgroups of callers that died before they could. The
/// kernel refuses to remove one that holds a process.
fn sweep(dir: &Path) {
    for entry in std::fs::read_dir(dir).into_iter().flatten().flatten() {
        let name = entry.file_name();
        let owner = name
            .to_str()
            .and_then(|n| n.strip_prefix(PREFIX)?.split('-').next()?.parse().ok());
        if let Some(pid) = owner
            && !sys::alive(pid)
        {
            let _ = std::fs::remove_dir(entry.path());
        }
    }
}

/// Whether the host has swap.
fn swap() -> bool {
    std::fs::read_to_string("/proc/swaps").map_or(true, |s| s.lines().count() > 1)
}

/// The caller's own cgroup.
fn own() -> Result<PathBuf, String> {
    let file = "/proc/self/cgroup";
    let text = std::fs::read(file).map_err(|e| format!("{file}: {e}"))?;
    let path = text
        .split(|&b| b == b'\n')
        .find_map(|l| l.strip_prefix(b"0::/"))
        .ok_or("the caller is in no cgroup v2")?;
    let mount = mounts()?
        .into_iter()
        .next()
        .ok_or("no cgroup v2 file system is mounted")?;
    Ok(mount.join(std::ffi::OsStr::from_bytes(path)))
}

/// Where cgroup v2 file systems are mounted.
pub(super) fn mounts() -> Result<Vec<PathBuf>, String> {
    let file = "/proc/self/mountinfo";
    let text = std::fs::read(file).map_err(|e| format!("{file}: {e}"))?;
    Ok(mounts_in(&text))
}

/// The cgroup v2 mount points of a `mountinfo`:
/// `id parent dev root mount-point options... - type source options`.
fn mounts_in(text: &[u8]) -> Vec<PathBuf> {
    text.split(|&b| b == b'\n')
        .filter_map(|line| {
            let mut fields = line.split(|&b| b == b' ');
            let at = fields.nth(4)?;
            let kind = fields.skip_while(|f| *f != b"-").nth(1)?;
            (kind == b"cgroup2").then(|| PathBuf::from(std::ffi::OsString::from_vec(unescape(at))))
        })
        .collect()
}

/// `\040` and the like, as `mountinfo` writes blanks and backslashes.
fn unescape(field: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(field.len());
    let mut rest = field;
    while let Some((&b, tail)) = rest.split_first() {
        let octal = (b == b'\\')
            .then(|| tail.get(..3))
            .flatten()
            .and_then(|d| u8::from_str_radix(std::str::from_utf8(d).ok()?, 8).ok());
        match octal {
            Some(byte) => {
                out.push(byte);
                rest = &tail[3..];
            }
            None => {
                out.push(b);
                rest = tail;
            }
        }
    }
    out
}

/// Whether writing at or below `path` reaches a cgroup file system.
pub(super) fn reached_by(path: &Path, mounts: &[PathBuf]) -> bool {
    let real = std::fs::canonicalize(path);
    let path = real.as_deref().unwrap_or(path);
    mounts
        .iter()
        .any(|m| m.starts_with(path) || path.starts_with(m))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_cgroups_own_limit_counts() {
        let events = |oom, kill| {
            format!("low 0\nhigh 0\nmax 9\noom {oom}\noom_kill {kill}\noom_group_kill 0\n")
        };
        assert!(limit_reached(&events(1, 2)));
        assert!(!limit_reached(&events(0, 2)), "another OOM killer");
        assert!(!limit_reached(&events(1, 0)), "nothing was ended");
        assert!(!limit_reached(""));
    }

    #[test]
    fn cgroup_mounts_are_found_and_unescaped() {
        let text = b"29 23 0:26 / /sys/fs/cgroup rw,nosuid shared:4 - cgroup2 cgroup2 rw\n\
            30 23 0:27 / /proc rw - proc proc rw\n\
            31 23 0:26 /a /mnt/my\\040cg rw - cgroup2 cgroup2 rw\n";
        let mounts = mounts_in(text);
        assert_eq!(
            mounts,
            [Path::new("/sys/fs/cgroup"), Path::new("/mnt/my cg")]
        );
        for path in ["/", "/sys", "/sys/fs/cgroup/x/y", "/mnt"] {
            assert!(reached_by(Path::new(path), &mounts), "{path}");
        }
        for path in ["/sys/fs/cgroups-not", "/home"] {
            assert!(!reached_by(Path::new(path), &mounts), "{path}");
        }
    }
}
