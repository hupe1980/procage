//! Run markers: how the handle finds every process of a run.
//!
//! A forking policy's profile ends with a block that denies looking up any
//! service name starting with [`RUN_PREFIX`] and allows one such name, the
//! run's marker. The profile names a placeholder ([`RUN_MARKER`]); each run's
//! own marker, of the same length, is written over it in a copy of the
//! compiled profile ([`super::profiles`]), so every run shares one compile.
//! Before its program runs, the child asks the kernel whether its sandbox
//! allows its marker and denies another name with the prefix (the probe).
//!
//! The sandbox is inherited by every process the child starts and cannot be
//! changed from inside, so each of them carries the marker wherever it is
//! reparented, and the parent finds them by asking the same two questions
//! about each process of the user that the kernel created after the run's
//! child. The caller, unsandboxed processes and sandboxes that allow every
//! lookup allow both names; other sandboxes deny the marker.
//!
//! A marker holds the caller's process id, random digits of the process and
//! a counter, so no two processes make the same one. A run gets the marker of
//! an earlier run only when that run is known to be over ([`Run::free`]);
//! otherwise it is never used again. Reuse is worth it: the kernel keeps
//! recently applied profiles by their content, and a marker it has seen saves
//! about 0.25 ms per spawn.

use std::collections::BTreeSet;
use std::ffi::{CStr, CString};
use std::io;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, OnceLock};
use std::time::Duration;

use procage_policy::{RUN_MARKER, RUN_PREFIX};

use super::sys;
use crate::unix::{SWEEP, sweep_for};

/// A name with the prefix that is no run's marker: every run's sandbox
/// denies it.
pub(crate) const PROBE: &CStr = c"org.procage.run.probe";

/// The digits of a marker that count this process's runs.
const COUNT: usize = 12;

/// What the markers of this process start with: [`RUN_PREFIX`], the process
/// id (8 digits; another one after a `fork` without `exec`) and 12 random
/// digits.
pub(crate) fn prefix() -> String {
    static RANDOM: OnceLock<u64> = OnceLock::new();
    let random = RANDOM.get_or_init(|| {
        use std::hash::{BuildHasher, Hasher};
        // std seeds `RandomState` from the operating system's generator.
        std::collections::hash_map::RandomState::new()
            .build_hasher()
            .finish()
            >> 16
    });
    format!("{RUN_PREFIX}{:08x}{random:012x}", std::process::id())
}

/// A marker of this process ending in `count`.
fn name(count: u64) -> CString {
    let name = format!("{}{count:0COUNT$x}", prefix());
    debug_assert_eq!(name.len(), RUN_MARKER.len());
    CString::new(name).unwrap_or_else(|_| unreachable!("hex digits and dots only"))
}

/// The message of a violation fence's denial: no run's marker.
pub(crate) fn fence_marker() -> String {
    format!("{}{}", prefix(), "f".repeat(COUNT))
}

/// The markers of runs that are over, the latest last.
static FREE: Mutex<Vec<CString>> = Mutex::new(Vec::new());

/// One run of a forking or reporting policy.
#[derive(Debug)]
pub(crate) struct Run {
    marker: CString,
    /// The unique id of the run's child, once it was started and its id
    /// could be read; 0 before, which excludes no process.
    floor: u64,
}

impl Run {
    /// A run with a marker no process and no other run has.
    pub(crate) fn new() -> Run {
        static NEXT: AtomicU64 = AtomicU64::new(1);
        let free = FREE.lock().unwrap_or_else(|e| e.into_inner()).pop();
        // After a `fork` of the caller, the parent has the same list.
        let own = free.filter(|m| m.to_bytes().starts_with(prefix().as_bytes()));
        Run {
            marker: own.unwrap_or_else(|| name(NEXT.fetch_add(1, Ordering::Relaxed))),
            floor: 0,
        }
    }

    /// The run is over: none of its processes is left, and every denial it
    /// reported has arrived. A later run may have its marker.
    pub(crate) fn free(self) {
        FREE.lock()
            .unwrap_or_else(|e| e.into_inner())
            .push(self.marker);
    }

    /// The run's child was started as `pid` and is not reaped yet.
    pub(crate) fn started(&mut self, pid: u32) {
        self.floor = libc::pid_t::try_from(pid)
            .ok()
            .and_then(sys::unique_id)
            .unwrap_or(0);
    }

    /// The run's marker, which also tags its reported denials.
    pub(crate) fn marker(&self) -> &str {
        self.marker
            .to_str()
            .unwrap_or_else(|_| unreachable!("hex digits and dots only"))
    }

    /// The marker for the child's own check.
    pub(crate) fn marker_c(&self) -> &CStr {
        &self.marker
    }
}

/// What one look at the user's processes found of a run.
#[derive(Debug, Default)]
pub(crate) struct Look {
    /// The live processes whose sandbox carries the run's marker.
    pub(crate) found: Vec<libc::pid_t>,
    /// The unique ids of processes that were gone or dead when examined and
    /// may have been of the run; `None` for one that no longer has any.
    died: Vec<Option<u64>>,
}

/// Looks at every process of the calling user for those whose sandbox
/// carries `run`'s marker, handing each to `each` as it is found.
pub(crate) fn look(
    lib: &sys::Libsandbox,
    run: &Run,
    mut each: impl FnMut(libc::pid_t),
) -> io::Result<Look> {
    let mut seen = Look::default();
    // Only the caller's effective uid: a process of another user cannot be
    // signalled anyway (a set-user-id program is out of reach, as documented).
    for pid in sys::user_pids().map_err(io::Error::from_raw_os_error)? {
        if pid <= 0 {
            continue;
        }
        let id = sys::unique_id(pid);
        let standing = standing(
            id.is_some_and(|id| id < run.floor),
            || lib.allows_lookup(pid, PROBE),
            || lib.allows_lookup(pid, &run.marker),
            || sys::live_of_user(pid),
        );
        match standing.map_err(io::Error::from_raw_os_error)? {
            Standing::Other => {}
            Standing::Died => seen.died.push(id),
            Standing::Member => {
                each(pid);
                seen.found.push(pid);
            }
        }
    }
    Ok(seen)
}

/// What a process is to a run.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Standing {
    /// No process of the run.
    Other,
    /// A live process of the run.
    Member,
    /// Gone or dead when it was examined, and it may have been of the run.
    Died,
}

/// What one process is to the run, from its sandbox's answers for the probe
/// name and the marker, asked in that order and only as far as needed. A
/// process older than the run's child (`older`) is asked nothing: it cannot
/// descend from the child. `Err` carries the errno of a query that failed
/// for a process that is still alive.
///
/// The probe first: a process another run has just forked may apply its
/// sandbox between the two queries, and unsandboxed it allows the marker
/// too. A process is only ever sandboxed later, never unsandboxed, so a
/// denied probe means the marker query sees the same sandbox. A process
/// that allows the probe name (unsandboxed, or a sandbox that allows every
/// lookup) is never a member and is asked nothing more.
///
/// Then whether it is alive, after the queries: about a process that is gone
/// or a zombie the kernel says "denied" for every name, the same as for a
/// sandbox of somebody else.
fn standing(
    older: bool,
    probe: impl FnOnce() -> Result<bool, i32>,
    marker: impl FnOnce() -> Result<bool, i32>,
    alive: impl FnOnce() -> bool,
) -> Result<Standing, i32> {
    if older {
        return Ok(Standing::Other);
    }
    let answer = match probe() {
        Ok(true) => return Ok(Standing::Other),
        Ok(false) => marker(),
        Err(errno) => Err(errno),
    };
    match answer {
        _ if !alive() => Ok(Standing::Died),
        Ok(true) => Ok(Standing::Member),
        Ok(false) => Ok(Standing::Other),
        Err(errno) => Err(errno),
    }
}

/// Repeats `look`, which kills what it finds, until none is left (see
/// [`sweep_for`]). A failure names the processes the last look found.
fn reap(mut look: impl FnMut() -> io::Result<Look>) -> io::Result<()> {
    // Zombies seen by an earlier look: dead before the next one began.
    let mut dead = BTreeSet::new();
    let mut last = Vec::new();
    sweep_for(SWEEP, || {
        let Look { found, died } = look()?;
        let mut clear = found.is_empty();
        for id in died {
            // A zombie seen before was dead before this look's listing.
            clear &= id.is_some_and(|id| !dead.insert(id));
        }
        if !found.is_empty() {
            // Let the signals land before looking again.
            std::thread::sleep(Duration::from_millis(1));
        }
        last = found;
        Ok(clear)
    })
    .map_err(|e| match last[..] {
        [] => e,
        _ => io::Error::other(format!("{e}: {last:?}")),
    })
}

/// Kills every process of `run`.
pub(crate) fn end(run: &Run) -> io::Result<()> {
    let lib = super::libsandbox().map_err(io::Error::other)?;
    reap(|| look(lib, run, sys::kill))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The decision table of one process, with the queries each row asks.
    #[test]
    fn membership_asks_only_what_it_needs() {
        use Standing::{Died, Member, Other};
        use std::cell::Cell;
        type Answer = Result<bool, i32>;
        type Row = (Answer, Answer, bool, Result<Standing, i32>, [bool; 2]);
        // Every process here is as young as the run's child.
        // probe, marker, alive => standing, [marker asked, alive asked]
        let rows: [Row; 10] = [
            (Ok(true), Ok(true), true, Ok(Other), [false, false]),
            (Ok(false), Ok(true), true, Ok(Member), [true, true]),
            (Ok(false), Ok(true), false, Ok(Died), [true, true]),
            (Ok(false), Ok(false), true, Ok(Other), [true, true]),
            (Ok(false), Ok(false), false, Ok(Died), [true, true]),
            (Ok(false), Err(3), false, Ok(Died), [true, true]),
            (Ok(false), Err(3), true, Err(3), [true, true]),
            (Err(3), Ok(true), false, Ok(Died), [false, true]),
            (Err(5), Ok(true), true, Err(5), [false, true]),
            (Ok(true), Err(3), true, Ok(Other), [false, false]),
        ];
        for (i, (probe, marker, alive, want, asked)) in rows.into_iter().enumerate() {
            let (m, a) = (Cell::new(false), Cell::new(false));
            let got = standing(
                false,
                || probe,
                || {
                    m.set(true);
                    marker
                },
                || {
                    a.set(true);
                    alive
                },
            );
            assert_eq!(got, want, "row {i}");
            assert_eq!([m.get(), a.get()], asked, "row {i}");
        }
    }

    /// A process older than the run's child is asked nothing, whatever it
    /// would answer.
    #[test]
    fn an_older_process_is_asked_nothing() {
        let got = standing(
            true,
            || panic!("probe asked"),
            || panic!("marker asked"),
            || panic!("liveness asked"),
        );
        assert_eq!(got, Ok(Standing::Other));
    }

    #[test]
    fn live_runs_never_share_a_marker() {
        let mut seen = std::collections::BTreeSet::new();
        // Dropped without `free`, a run keeps its marker for good.
        for _ in 0..1000 {
            let run = Run::new();
            let m = run.marker();
            assert_eq!(m.len(), RUN_MARKER.len(), "{m}");
            assert!(m.starts_with(&prefix()), "{m}");
            let digits = m.strip_prefix(RUN_PREFIX).unwrap();
            assert!(
                digits
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)),
                "{m}"
            );
            assert!(seen.insert(m.to_string()));
        }
        // Another process's marker (the parent's, after a fork) is not taken.
        let foreign = format!("{RUN_PREFIX}{}", "e".repeat(32));
        Run {
            marker: CString::new(foreign.clone()).unwrap(),
            floor: 0,
        }
        .free();
        let next = Run::new();
        assert!(next.marker() != foreign && !seen.contains(next.marker()));
        assert!(!seen.contains(&fence_marker()));
        assert_eq!(fence_marker().len(), RUN_MARKER.len());
        assert!(!seen.contains(PROBE.to_str().unwrap()));
        // The process id is in it, so a forked caller's markers differ.
        assert!(prefix().starts_with(&format!("{RUN_PREFIX}{:08x}", std::process::id())));
    }

    /// The kernel's unique ids: this process has one, a child's is larger,
    /// a zombie keeps it, and no process has it once reaped.
    #[test]
    fn a_child_is_younger_than_its_parent() {
        let own = sys::unique_id(std::process::id().cast_signed()).unwrap();
        let mut child = std::process::Command::new("/usr/bin/true").spawn().unwrap();
        let pid = child.id().cast_signed();
        let id = sys::unique_id(pid).unwrap();
        assert!(id > own, "{id} <= {own}");
        assert!(sys::wait_exit_for(pid, Duration::from_secs(10)).unwrap());
        assert_eq!(sys::unique_id(pid), Some(id), "a zombie");
        child.wait().unwrap();
        assert_ne!(sys::unique_id(pid), Some(id), "reaped");
    }

    /// The kernel answers for a process that no longer runs as for one whose
    /// sandbox denies the name: only its liveness tells them apart.
    #[test]
    fn a_dead_process_looks_like_a_sandboxed_one() {
        let lib = super::super::libsandbox().unwrap();
        let mut child = std::process::Command::new("/usr/bin/true").spawn().unwrap();
        let pid = child.id().cast_signed();
        assert!(sys::wait_exit_for(pid, Duration::from_secs(10)).unwrap());
        for state in ["a zombie", "reaped"] {
            assert_eq!(lib.allows_lookup(pid, PROBE), Ok(false), "{state}");
            assert!(!sys::live_of_user(pid), "{state}");
            let run = Run::new();
            let seen = standing(
                false,
                || lib.allows_lookup(pid, PROBE),
                || lib.allows_lookup(pid, &run.marker),
                || sys::live_of_user(pid),
            );
            assert_eq!(seen, Ok(Standing::Died), "{state}");
            child.wait().unwrap();
        }
    }

    fn seen(found: &[libc::pid_t], died: &[Option<u64>]) -> Look {
        Look {
            found: found.to_vec(),
            died: died.to_vec(),
        }
    }

    #[test]
    fn a_run_that_keeps_living_is_reported() {
        let err = reap(|| Ok(seen(&[4242], &[]))).unwrap_err();
        assert!(err.to_string().contains("[4242]"), "{err}");
    }

    /// A process that died while it was looked for may have started another
    /// one: only a look without a new death says that none is left.
    #[test]
    fn a_death_during_a_look_is_looked_into() {
        let mut looks = vec![
            seen(&[1, 2], &[]),
            // Gone without a trace, twice; then a zombie, which stays.
            seen(&[], &[None]),
            seen(&[], &[None, Some(7)]),
            seen(&[3], &[Some(7)]),
            seen(&[], &[Some(7), Some(8)]),
            seen(&[], &[Some(7), Some(8)]),
            seen(&[99], &[]),
        ]
        .into_iter();
        reap(|| Ok(looks.next().unwrap())).unwrap();
        assert_eq!(looks.next().unwrap().found, [99], "one look too many");
        // Never clear: an error, not "none left".
        assert!(reap(|| Ok(seen(&[], &[None]))).is_err());
    }
}
