//! Signals kept within the run by its supervisor: tier T2 below Landlock
//! ABI 6 under `Signals::SelfAndChildren`, where no Landlock scope and no
//! PID namespace can.
//!
//! The run is the child's session (with `Tty::Inherit`, the process group
//! it leads in the caller's session). Under `Lifetime::Run` no process of
//! the run can leave it, and only a process of the run can join it: a
//! session or group holds its id while it has a member, so a target that
//! is in it while the caller is in it too belongs to the run. A caller
//! that left with `setsid` (`Lifetime::Tree`) reaches its own new session
//! only, which no process outside the run can join. Every boundary a
//! decision relies on thus has the caller, blocked in its call, as a
//! member, and its id cannot name another session or group meanwhile.
//!
//! The supervisor decides each call and acts on the object it checked:
//!
//! - a call aimed at the caller's own process (or its own thread, or its
//!   own process group once that is the run's) runs as asked
//!   (`SECCOMP_USER_NOTIF_FLAG_CONTINUE`): the target is pinned by the
//!   blocked caller, and the call's registers cannot change;
//! - any other process is opened as a process file descriptor, read from
//!   `/proc`, and confirmed not reaped since (signal 0 on the descriptor),
//!   so what was read is that process's; if it is in the run, the kernel's
//!   own permission check passes for the caller and the call is still
//!   pending, the supervisor sends the signal through that descriptor
//!   (never by number: a pid can be reused), with the caller's pid and uid
//!   (`si_code` `SI_QUEUE`, the closest the kernel lets another process
//!   send). A process group is signalled member by member, the same way,
//!   until a look finds no new member;
//! - `pidfd_send_signal` acts on a duplicate of the caller's descriptor
//!   (`pidfd_getfd`), never on its number;
//! - everything else is refused with `EPERM`: another process's thread
//!   (`tgkill`, `rt_tgsigqueueinfo`, `tkill`), `kill(-1)`, a `siginfo`
//!   whose code only the kernel or the target itself may use, and
//!   `F_SETOWN` to anything but the caller or its own group (the owner
//!   given in memory, `F_SETOWN_EX`, `FIOSETOWN` and `SIOCSPGRP`, is
//!   refused by the filter itself).

use std::os::fd::OwnedFd;

use procage_policy::linux::Syscall;

use super::sys::{self, SIGINFO_LEN};

/// Which processes belong to a run.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Run {
    /// The pid of the run's first process: the id of the run's session, or
    /// with `home` of its process group.
    pub(crate) id: libc::pid_t,
    /// With `Tty::Inherit`: the session the run's process group is in (the
    /// caller's).
    pub(crate) home: Option<libc::pid_t>,
}

impl Run {
    /// Whether a process in session `sid` and process group `pgrp` belongs
    /// to the run, as `caller` sees it: in the run's session (or group)
    /// when the caller is in it too, else in the caller's own session when
    /// the caller started it (`setsid` under `Lifetime::Tree`).
    fn holds(&self, caller: &Caller, sid: libc::pid_t, pgrp: libc::pid_t) -> bool {
        match self.home {
            None if caller.sid == self.id => sid == self.id,
            None => sid == caller.sid,
            Some(_) if caller.pgrp == self.id => pgrp == self.id,
            Some(home) => caller.sid != home && sid == caller.sid,
        }
    }
}

/// Whether `syscall` is one the supervisor decides for signals.
pub(crate) fn traps(syscall: &Syscall) -> bool {
    matches!(
        syscall,
        Syscall::Kill
            | Syscall::Tkill
            | Syscall::Tgkill
            | Syscall::RtSigqueueinfo
            | Syscall::RtTgsigqueueinfo
            | Syscall::PidfdSendSignal
            | Syscall::Fcntl
    )
}

/// The calling process's session (for a run that shares it).
pub(crate) fn own_session() -> std::io::Result<libc::pid_t> {
    let stat = std::fs::read_to_string("/proc/self/stat")?;
    parse_stat(&stat)
        .map(|(_, sid)| sid)
        .ok_or_else(|| std::io::Error::from_raw_os_error(libc::EPROTO))
}

/// What became of one call.
pub(crate) enum Verdict {
    /// The call runs as asked.
    Continue,
    /// Answered with this result.
    Answer(Result<i64, i32>),
    /// Refused by the policy: `EPERM`, recorded with this target.
    Refuse(String),
    /// Withdrawn meanwhile: nothing is performed, nothing answered.
    Withdrawn,
}

/// The calling thread, as `/proc` shows it while it is blocked in its call.
struct Caller {
    tid: libc::pid_t,
    tgid: libc::pid_t,
    pgrp: libc::pid_t,
    sid: libc::pid_t,
    uid: u32,
    euid: u32,
    cap_kill: bool,
}

impl Caller {
    fn read(tid: u32) -> Option<Caller> {
        let tid = libc::pid_t::try_from(tid).ok()?;
        let status = Status::read(tid)?;
        let (pgrp, sid) = stat_ids(tid)?;
        Some(Caller {
            tid,
            tgid: status.tgid,
            pgrp,
            sid,
            uid: status.uid[0],
            euid: status.uid[1],
            cap_kill: status.cap_eff & (1 << CAP_KILL) != 0,
        })
    }

    /// Whether the kernel lets the caller signal a process with real and
    /// saved uid `uid` and `suid` in session `sid` (`kill_ok_by_cred`, and
    /// `SIGCONT` within a session).
    fn may_signal(&self, target: &Target, sig: i32) -> bool {
        self.cap_kill
            || [self.uid, self.euid]
                .iter()
                .any(|&u| u == target.uid || u == target.suid)
            || (sig == libc::SIGCONT && self.sid == target.sid)
    }

    /// A `siginfo_t` for `sig` from this caller (`SI_QUEUE`, its pid and
    /// real uid).
    fn info(&self, sig: i32) -> [u8; SIGINFO_LEN] {
        let mut info = [0u8; SIGINFO_LEN];
        info[0..4].copy_from_slice(&sig.to_ne_bytes());
        info[8..12].copy_from_slice(&libc::SI_QUEUE.to_ne_bytes());
        info[16..20].copy_from_slice(&self.tgid.to_ne_bytes());
        info[20..24].copy_from_slice(&self.uid.to_ne_bytes());
        info
    }
}

/// The fields of `/proc/<pid>/status` a decision needs.
struct Status {
    tgid: libc::pid_t,
    /// Real, effective, saved and filesystem uid.
    uid: [u32; 4],
    cap_eff: u64,
}

impl Status {
    fn read(pid: libc::pid_t) -> Option<Status> {
        let text = std::fs::read_to_string(format!("/proc/{pid}/status")).ok()?;
        let field = |name: &str| {
            text.lines()
                .find_map(|l| l.strip_prefix(name)?.strip_prefix(':'))
                .map(str::trim)
        };
        let mut uid = [0u32; 4];
        let mut ids = field("Uid")?.split_whitespace();
        for u in &mut uid {
            *u = ids.next()?.parse().ok()?;
        }
        Some(Status {
            tgid: field("Tgid")?.parse().ok()?,
            uid,
            cap_eff: u64::from_str_radix(field("CapEff")?, 16).ok()?,
        })
    }
}

/// `(pgrp, session)` from a `/proc/<pid>/stat` line, whose name may hold
/// spaces and `)`.
fn parse_stat(stat: &str) -> Option<(libc::pid_t, libc::pid_t)> {
    let mut rest = stat[stat.rfind(')')? + 1..].split_whitespace();
    // state, ppid, pgrp, session
    let pgrp = rest.nth(2)?.parse().ok()?;
    let sid = rest.next()?.parse().ok()?;
    Some((pgrp, sid))
}

fn stat_ids(pid: libc::pid_t) -> Option<(libc::pid_t, libc::pid_t)> {
    parse_stat(&std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?)
}

/// A process (or thread) another process of the run aims at, held by a
/// process file descriptor, with what `/proc` showed while the descriptor
/// named it.
struct Target {
    pidfd: OwnedFd,
    pgrp: libc::pid_t,
    sid: libc::pid_t,
    uid: u32,
    suid: u32,
}

impl Target {
    /// Process `pid` now (a thread's id names its process, as `kill`
    /// takes it). `ESRCH`: none.
    fn open(pid: libc::pid_t) -> Result<Target, i32> {
        if pid <= 0 {
            return Err(libc::ESRCH);
        }
        let (pidfd, leader) = match sys::pidfd_open(pid) {
            Ok(pidfd) => (pidfd, pid),
            // A thread that does not lead its process: `EINVAL` before
            // Linux 6.9, `ENOENT` after; its process then, while the
            // thread is still in it (checked below).
            Err(libc::EINVAL | libc::ENOENT) => {
                let tgid = Status::read(pid).ok_or(libc::ESRCH)?.tgid;
                (sys::pidfd_open(tgid)?, tgid)
            }
            Err(e) => return Err(e),
        };
        Target::held(pidfd, leader, (leader != pid).then_some(pid))
    }

    /// `pidfd`, which named `pid` when it was opened (with `thread`, a
    /// thread of it that must still be one), read from `/proc`.
    fn held(pidfd: OwnedFd, pid: libc::pid_t, thread: Option<libc::pid_t>) -> Result<Target, i32> {
        let (pgrp, sid) = stat_ids(pid).ok_or(libc::ESRCH)?;
        let status = Status::read(pid).ok_or(libc::ESRCH)?;
        if let Some(tid) = thread
            && !std::path::Path::new(&format!("/proc/{pid}/task/{tid}")).exists()
        {
            return Err(libc::ESRCH);
        }
        // Not reaped since it was opened: `pid` named this process while
        // `/proc` was read.
        sys::pidfd_signal(&pidfd, 0)?;
        Ok(Target {
            pidfd,
            pgrp,
            sid,
            uid: status.uid[0],
            suid: status.uid[2],
        })
    }
}

/// `CAP_KILL`'s bit.
const CAP_KILL: u32 = 5;
/// `SI_TKILL`: a code only the sender's own process may use.
const SI_TKILL: i32 = -6;
/// `pidfd_send_signal`'s flags (Linux 6.9).
const PIDFD_SIGNAL_THREAD: u32 = 1;
const PIDFD_SIGNAL_THREAD_GROUP: u32 = 1 << 1;
const PIDFD_SIGNAL_PROCESS_GROUP: u32 = 1 << 2;

fn valid(sig: i32) -> bool {
    (0..=64).contains(&sig)
}

/// Decides one call of the run that sends a signal (or sets a file's
/// owner), and performs it where it is allowed and not left to the kernel.
pub(crate) fn decide(
    listener: &OwnedFd,
    n: &sys::Notification,
    syscall: &Syscall,
    run: &Run,
) -> Verdict {
    let caller = Caller::read(n.pid);
    // The thread read is the blocked caller (its id was not reused).
    if !sys::notification_valid(listener, n.id) {
        return Verdict::Withdrawn;
    }
    let Some(caller) = caller else {
        return Verdict::Refuse("a caller the supervisor cannot read".into());
    };
    let call = Call {
        listener,
        n,
        caller: &caller,
        run,
    };
    // The kernel takes these arguments as `int`.
    let a = |i: usize| n.args[i] as i32;
    match syscall {
        Syscall::Kill => call.kill(a(0), a(1)),
        Syscall::Tkill => call.tkill(a(0), a(1)),
        Syscall::Tgkill | Syscall::RtTgsigqueueinfo => {
            let (tgid, tid) = (a(0), a(1));
            if tgid <= 0 || tid <= 0 {
                Verdict::Answer(Err(libc::EINVAL))
            } else if tgid == caller.tgid {
                Verdict::Continue
            } else {
                Verdict::Refuse(format!("thread {tid} of pid {tgid}"))
            }
        }
        Syscall::RtSigqueueinfo => call.sigqueueinfo(a(0), a(1), n.args[2]),
        Syscall::PidfdSendSignal => call.pidfd(a(0), a(1), n.args[2], n.args[3] as u32),
        Syscall::Fcntl => call.setown(a(2)),
        other => Verdict::Refuse(other.to_string()),
    }
}

/// One call being decided.
struct Call<'a> {
    listener: &'a OwnedFd,
    n: &'a sys::Notification,
    caller: &'a Caller,
    run: &'a Run,
}

impl Call<'_> {
    fn pending(&self) -> bool {
        sys::notification_valid(self.listener, self.n.id)
    }

    /// Whether the caller's own process group belongs to the run.
    fn own_group(&self) -> bool {
        self.run
            .holds(self.caller, self.caller.sid, self.caller.pgrp)
    }

    fn kill(&self, pid: i32, sig: i32) -> Verdict {
        let c = self.caller;
        if pid > 0 && (pid == c.tgid || pid == c.tid) {
            return Verdict::Continue;
        }
        if !valid(sig) {
            return Verdict::Answer(Err(libc::EINVAL));
        }
        match pid {
            -1 => Verdict::Refuse("every process (-1)".into()),
            0 if self.own_group() => Verdict::Continue,
            0 => Verdict::Refuse(format!("process group {}", c.pgrp)),
            i32::MIN => Verdict::Answer(Err(libc::ESRCH)),
            p if p < 0 && -p == c.pgrp && self.own_group() => Verdict::Continue,
            p if p < 0 => self.group(-p, sig, &c.info(sig)),
            p => self.process(p, sig, &c.info(sig)),
        }
    }

    fn tkill(&self, tid: i32, sig: i32) -> Verdict {
        let c = self.caller;
        if tid <= 0 {
            return Verdict::Answer(Err(libc::EINVAL));
        }
        if tid == c.tid {
            return Verdict::Continue;
        }
        if !valid(sig) {
            return Verdict::Answer(Err(libc::EINVAL));
        }
        // Another thread of the caller's process: the kernel delivers only
        // if it is one, and the caller pins its process's id.
        if !self.pending() {
            return Verdict::Withdrawn;
        }
        match sys::tgsigqueueinfo(c.tgid, tid, sig, &c.info(sig)) {
            Err(libc::ESRCH) if std::path::Path::new(&format!("/proc/{tid}")).exists() => {
                Verdict::Refuse(format!("thread {tid} of another process"))
            }
            r => Verdict::Answer(r.map(|()| 0)),
        }
    }

    fn sigqueueinfo(&self, pid: i32, sig: i32, at: u64) -> Verdict {
        let c = self.caller;
        if pid > 0 && (pid == c.tgid || pid == c.tid) {
            return Verdict::Continue;
        }
        if !valid(sig) {
            return Verdict::Answer(Err(libc::EINVAL));
        }
        if pid <= 0 {
            return Verdict::Answer(Err(libc::ESRCH));
        }
        let mut info = match self.read_info(at) {
            Ok(info) => info,
            Err(e) => return Verdict::Answer(Err(e)),
        };
        info[0..4].copy_from_slice(&sig.to_ne_bytes());
        self.process(pid, sig, &info)
    }

    fn pidfd(&self, fd: i32, sig: i32, at: u64, flags: u32) -> Verdict {
        let c = self.caller;
        if !valid(sig) {
            return Verdict::Answer(Err(libc::EINVAL));
        }
        let known = PIDFD_SIGNAL_THREAD | PIDFD_SIGNAL_THREAD_GROUP | PIDFD_SIGNAL_PROCESS_GROUP;
        if flags & !known != 0 || (flags & known).count_ones() > 1 {
            return Verdict::Answer(Err(libc::EINVAL));
        }
        // The caller's descriptor, duplicated: the object checked is the
        // object acted on.
        let dup = match sys::pidfd_open(c.tgid).and_then(|own| sys::pidfd_getfd(&own, fd)) {
            Ok(dup) => dup,
            Err(libc::EBADF) => return Verdict::Answer(Err(libc::EBADF)),
            Err(e) => {
                return Verdict::Refuse(format!(
                    "descriptor {fd}, which the parent cannot take ({})",
                    std::io::Error::from_raw_os_error(e)
                ));
            }
        };
        let info = if at == 0 {
            c.info(sig)
        } else {
            match self.read_info(at) {
                Ok(info) => {
                    let signo = i32::from_ne_bytes([info[0], info[1], info[2], info[3]]);
                    if signo != sig {
                        return Verdict::Answer(Err(libc::EINVAL));
                    }
                    info
                }
                Err(e) => return Verdict::Answer(Err(e)),
            }
        };
        let pid = match pidfd_pid(&dup) {
            Some(pid) if pid > 0 => pid,
            Some(-1) => return Verdict::Answer(Err(libc::ESRCH)),
            Some(_) => return Verdict::Refuse(format!("descriptor {fd}, another PID namespace")),
            None => return Verdict::Refuse(format!("descriptor {fd}, not a process descriptor")),
        };
        let target = match Target::held(dup, pid, None) {
            Ok(t) => t,
            Err(libc::EPERM) => return Verdict::Refuse(format!("pid {pid}")),
            Err(e) => return Verdict::Answer(Err(e)),
        };
        if flags & PIDFD_SIGNAL_PROCESS_GROUP != 0 {
            return self.group(target.pgrp, sig, &info);
        }
        self.deliver(target, &format!("pid {pid}"), sig, &info, flags)
    }

    fn setown(&self, owner: i32) -> Verdict {
        let c = self.caller;
        if owner == 0 || owner == c.tgid {
            return Verdict::Continue;
        }
        if owner < 0 && owner != i32::MIN && -owner == c.pgrp && self.own_group() {
            return Verdict::Continue;
        }
        Verdict::Refuse(if owner < 0 {
            format!("F_SETOWN to process group {}", owner.unsigned_abs())
        } else {
            format!("F_SETOWN to pid {owner}")
        })
    }

    /// The caller's `siginfo_t` at `at`, read once, with a code another
    /// process may send (the supervisor is never the target).
    fn read_info(&self, at: u64) -> Result<[u8; SIGINFO_LEN], i32> {
        let mut info = [0u8; SIGINFO_LEN];
        let tid = libc::pid_t::try_from(self.n.pid).map_err(|_| libc::EFAULT)?;
        sys::read_memory(tid, at, &mut info)?;
        let code = i32::from_ne_bytes([info[8], info[9], info[10], info[11]]);
        if code >= 0 || code == SI_TKILL {
            return Err(libc::EPERM);
        }
        Ok(info)
    }

    /// Signals process `pid` if it belongs to the run.
    fn process(&self, pid: i32, sig: i32, info: &[u8; SIGINFO_LEN]) -> Verdict {
        match Target::open(pid) {
            Ok(target) => self.deliver(target, &format!("pid {pid}"), sig, info, 0),
            Err(libc::EPERM) => Verdict::Refuse(format!("pid {pid}")),
            Err(e) => Verdict::Answer(Err(e)),
        }
    }

    fn deliver(
        &self,
        target: Target,
        name: &str,
        sig: i32,
        info: &[u8; SIGINFO_LEN],
        flags: u32,
    ) -> Verdict {
        if !self.run.holds(self.caller, target.sid, target.pgrp) {
            return Verdict::Refuse(name.into());
        }
        if !self.caller.may_signal(&target, sig) {
            return Verdict::Answer(Err(libc::EPERM));
        }
        if !self.pending() {
            return Verdict::Withdrawn;
        }
        if sig == 0 {
            return Verdict::Answer(Ok(0));
        }
        Verdict::Answer(sys::pidfd_send(&target.pidfd, sig, info, flags).map(|()| 0))
    }

    /// Signals every member of process group `pgrp` that belongs to the
    /// run, each through its own process file descriptor, until a look
    /// finds no new member (as the kernel does, it succeeds if one got
    /// it). A group with no member of the run is refused.
    fn group(&self, pgrp: i32, sig: i32, info: &[u8; SIGINFO_LEN]) -> Verdict {
        let mut seen: Vec<libc::pid_t> = Vec::new();
        let (mut delivered, mut denied, mut foreign) = (false, false, false);
        for _ in 0..64 {
            let members: Vec<libc::pid_t> = members(pgrp)
                .into_iter()
                .filter(|p| !seen.contains(p))
                .collect();
            if members.is_empty() {
                break;
            }
            for pid in members {
                seen.push(pid);
                let Ok(target) = Target::open(pid) else {
                    continue;
                };
                // Left the group meanwhile.
                if target.pgrp != pgrp {
                    continue;
                }
                if !self.run.holds(self.caller, target.sid, target.pgrp) {
                    foreign = true;
                    continue;
                }
                if !self.caller.may_signal(&target, sig) {
                    denied = true;
                    continue;
                }
                if !self.pending() {
                    return Verdict::Withdrawn;
                }
                if sig == 0 {
                    delivered = true;
                    continue;
                }
                match sys::pidfd_send(&target.pidfd, sig, info, 0) {
                    Ok(()) => delivered = true,
                    Err(libc::ESRCH) => {}
                    Err(_) => denied = true,
                }
            }
            if sig == 0 {
                break;
            }
        }
        if delivered {
            Verdict::Answer(Ok(0))
        } else if foreign {
            Verdict::Refuse(format!("process group {pgrp}"))
        } else if denied {
            Verdict::Answer(Err(libc::EPERM))
        } else {
            Verdict::Answer(Err(libc::ESRCH))
        }
    }
}

/// The processes whose process group is `pgrp` now.
fn members(pgrp: libc::pid_t) -> Vec<libc::pid_t> {
    let Ok(entries) = std::fs::read_dir("/proc") else {
        return Vec::new();
    };
    entries
        .flatten()
        .filter_map(|e| e.file_name().to_str()?.parse::<libc::pid_t>().ok())
        .filter(|&pid| stat_ids(pid).is_some_and(|(g, _)| g == pgrp))
        .collect()
}

/// The pid a process file descriptor names, from its `fdinfo` (`-1` once
/// the process was reaped, `0` outside this PID namespace); `None` for a
/// descriptor that is not one.
pub(super) fn pidfd_pid(fd: &OwnedFd) -> Option<libc::pid_t> {
    use std::os::fd::AsRawFd;
    let info = std::fs::read_to_string(format!("/proc/self/fdinfo/{}", fd.as_raw_fd())).ok()?;
    info.lines()
        .find_map(|l| l.strip_prefix("Pid:"))?
        .trim()
        .parse()
        .ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stat_lines_give_group_and_session() {
        assert_eq!(
            parse_stat("42 (a) b) c) S 1 40 30 0 -1 4194560 0"),
            Some((40, 30))
        );
        assert_eq!(parse_stat("42 (x"), None);
    }

    fn caller(sid: i32, pgrp: i32) -> Caller {
        Caller {
            tid: 7,
            tgid: 7,
            pgrp,
            sid,
            uid: 1000,
            euid: 1000,
            cap_kill: false,
        }
    }

    #[test]
    fn a_run_holds_only_what_its_caller_pins() {
        // The run's own session, id 10.
        let run = Run { id: 10, home: None };
        let inside = caller(10, 12);
        assert!(run.holds(&inside, 10, 15));
        assert!(!run.holds(&inside, 20, 20));
        // A caller in a session it started reaches that session only.
        let left = caller(30, 30);
        assert!(run.holds(&left, 30, 31));
        assert!(!run.holds(&left, 10, 10));
        // A process group in the caller's session (id 5).
        let run = Run {
            id: 10,
            home: Some(5),
        };
        assert!(run.holds(&caller(5, 10), 5, 10));
        assert!(!run.holds(&caller(5, 10), 5, 11));
        // Left the run's group in the caller's session: nothing.
        assert!(!run.holds(&caller(5, 11), 5, 11));
        assert!(run.holds(&caller(30, 30), 30, 31));
    }

    #[test]
    fn the_info_names_the_caller() {
        let info = caller(1, 1).info(libc::SIGTERM);
        assert_eq!(i32::from_ne_bytes(info[0..4].try_into().unwrap()), 15);
        assert_eq!(i32::from_ne_bytes(info[8..12].try_into().unwrap()), -1);
        assert_eq!(i32::from_ne_bytes(info[16..20].try_into().unwrap()), 7);
        assert_eq!(u32::from_ne_bytes(info[20..24].try_into().unwrap()), 1000);
    }
}
