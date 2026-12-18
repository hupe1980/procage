//! The supervisor of a run whose seccomp filter notifies
//! (`SECCOMP_RET_USER_NOTIF`). It answers:
//!
//! - with violation reporting, every `EPERM` deny: `EPERM`, then records it;
//! - under `Exec::Never`, `execve` and `execveat`: `CONTINUE` while the exec
//!   sentinel is open, `EPERM` once it has hung up.
//!
//! The child hands over the listener (and with `Exec::Never` the read end of
//! the sentinel, a pipe whose close-on-exec write end only the child holds)
//! before its exec. The kernel closes the write end before the program's
//! first instruction, so an open sentinel means the call comes from the
//! child sequence itself. No argument is checked, so the `CONTINUE` race
//! does not apply.
//!
//! `Command::spawn` returns only after the exec, so the supervisor starts
//! before it. The listener hangs up when no process of the run is left: the
//! record is then complete. Without a supervisor the kernel answers
//! `ENOSYS`, so a call stays refused.

use std::os::fd::OwnedFd;
use std::sync::mpsc;
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, SystemTime};

use procage_policy::linux::{Action, SeccompRule, Syscall};

use super::{seccomp, sys};
use crate::violation::{DeniedBy, Sink, Violation, lock};

/// What the hand-over gave.
pub(crate) enum Started {
    /// The supervisor serves the run; the flag is set once the listener has
    /// hung up (no process of the run uses the filter any more).
    Serving(Arc<Done>),
    /// The kernel refused a listener (the errno); the plain filter is in
    /// force (reporting only: supervised exec fails the spawn instead).
    Refused(i32),
    /// Nothing arrived from the child (the errno of the last receive).
    Missing(i32),
}

/// A supervisor waiting for the hand-over of a spawn in progress. Dropping
/// it (or [`Pending::started`]) wakes it once the spawn has returned.
pub(crate) struct Pending {
    wake: Option<OwnedFd>,
    started: mpsc::Receiver<Started>,
}

impl Pending {
    /// The spawn returned: what the hand-over gave.
    pub(crate) fn started(mut self) -> Started {
        drop(self.wake.take());
        self.started.recv().unwrap_or(Started::Missing(libc::EPIPE))
    }
}

/// Starts the supervisor of one run on the parent's end `socket`, before
/// the spawn; `record` when the run reports violations.
pub(crate) fn start(
    socket: OwnedFd,
    rules: Arc<[SeccompRule]>,
    record: Option<Sink>,
) -> std::io::Result<Pending> {
    let (wake_read, wake_write) = sys::pipe()?;
    let (tell, started) = mpsc::sync_channel(1);
    std::thread::Builder::new()
        .name("procage-supervisor".into())
        .spawn(move || {
            // The child sends before its exec; the parent wakes this thread
            // when the spawn returned, and then the message, if any, is
            // already there.
            while !sys::wait_either(&socket, &wake_read, 1000) {
                if sys::hung_up(&wake_read) {
                    break;
                }
            }
            let (listener, sentinel) = match sys::receive(&socket) {
                Ok(sys::HandOver::Listener(listener, sentinel)) => (listener, sentinel),
                Ok(sys::HandOver::Refused(errno)) => {
                    let _ = tell.send(Started::Refused(errno));
                    return;
                }
                Err(errno) => {
                    let _ = tell.send(Started::Missing(errno));
                    return;
                }
            };
            let done = Arc::new(Done::default());
            let _ = tell.send(Started::Serving(done.clone()));
            drop(tell);
            // Set however the thread ends, so no wait outlives it.
            let _set = SetOnDrop(&done);
            supervise(&listener, sentinel.as_ref(), &rules, record.as_ref());
        })?;
    Ok(Pending {
        wake: Some(wake_write),
        started,
    })
}

/// Set when no process of a run is left (the supervisor ended); waited for
/// by the run's end without polling.
#[derive(Debug, Default)]
pub(crate) struct Done {
    set: Mutex<bool>,
    changed: Condvar,
}

impl Done {
    fn set(&self) {
        *self.set.lock().unwrap_or_else(|e| e.into_inner()) = true;
        self.changed.notify_all();
    }

    /// Waits until set, at most `timeout`; whether it is set.
    pub(crate) fn wait(&self, timeout: Duration) -> bool {
        let set = self.set.lock().unwrap_or_else(|e| e.into_inner());
        *self
            .changed
            .wait_timeout_while(set, timeout, |set| !*set)
            .unwrap_or_else(|e| e.into_inner())
            .0
    }
}

struct SetOnDrop<'a>(&'a Done);

impl Drop for SetOnDrop<'_> {
    fn drop(&mut self) {
        self.0.set();
    }
}

fn supervise(
    listener: &OwnedFd,
    sentinel: Option<&OwnedFd>,
    rules: &[SeccompRule],
    record: Option<&Sink>,
) {
    let numbered: Vec<(u32, &SeccompRule)> = rules
        .iter()
        .filter(|r| matches!(r.action, Action::Eperm | Action::Supervise))
        .filter_map(|r| match (seccomp::NATIVE.number)(&r.syscall) {
            Ok(Some(nr)) => Some((nr, r)),
            _ => None,
        })
        .collect();
    loop {
        match sys::wait_listener(listener, 1000) {
            Ok(sys::Wait::Ready) => {}
            Ok(sys::Wait::Idle) => continue,
            Ok(sys::Wait::HungUp) | Err(_) => return,
        }
        let Ok(n) = sys::receive_notification(listener) else {
            // Withdrawn between the wake-up and the receive.
            continue;
        };
        let rule = numbered
            .iter()
            .find(|(nr, r)| *nr == n.nr && r.condition.matches(&n.args))
            .map(|(_, r)| *r);
        // The run's own exec: the sentinel is open, so the program has not
        // started yet. Anything else is refused.
        if rule.is_some_and(|r| r.action == Action::Supervise)
            && sentinel.is_some_and(|s| !sys::hung_up(s))
        {
            let _ = sys::answer_continue(listener, n.id);
            continue;
        }
        // Answered before anything else is done with it. ENOENT: withdrawn.
        // The kernel gives the calling thread; the violation names its
        // process. The caller is blocked until the answer, so the name is
        // read first and checked against a withdrawn call (a reused id).
        let Some(record) = record else {
            let _ = sys::answer_eperm(listener, n.id);
            continue;
        };
        let (pid, name) = process_of(n.pid)
            .filter(|_| sys::notification_valid(listener, n.id))
            .unwrap_or((n.pid, "?".to_string()));
        let _ = sys::answer_eperm(listener, n.id);
        let operation = rule.map_or_else(|| format!("syscall {}", n.nr), |r| r.syscall.to_string());
        let violation = Violation {
            pid,
            process: name,
            kind: crate::ViolationKind::of(&operation),
            operation,
            target: rule.and_then(|r| target(&r.syscall, &n.args)),
            denied_by: rule.map_or(DeniedBy::Unknown("unmatched".into()), |r| {
                DeniedBy::from_reason(r.reason)
            }),
            received: SystemTime::now(),
            repeats: 1,
        };
        lock(record).push(violation);
    }
}

/// The process (thread group) of thread `tid` and its name.
fn process_of(tid: u32) -> Option<(u32, String)> {
    let status = std::fs::read_to_string(format!("/proc/{tid}/status")).ok()?;
    let tgid: u32 = status
        .lines()
        .find_map(|l| l.strip_prefix("Tgid:"))?
        .trim()
        .parse()
        .ok()?;
    let name = std::fs::read_to_string(format!("/proc/{tgid}/comm")).ok()?;
    Some((tgid, name.trim_end().to_string()))
}

/// What a refused call was aimed at, where its arguments name it.
fn target(syscall: &Syscall, args: &[u64; 6]) -> Option<String> {
    let low = |n: usize| args[n] as u32;
    match syscall {
        Syscall::Socket => Some(format!("family {}", family(low(0)))),
        Syscall::Ioctl => Some(match low(1) {
            0x5412 => "command TIOCSTI".to_string(),
            0x541c => "command TIOCLINUX".to_string(),
            c => format!("command {c:#x}"),
        }),
        Syscall::Clone => Some(format!("flags {:#x}", low(0))),
        Syscall::Open => Some(format!("flags {:#o}", low(1))),
        Syscall::Openat => Some(format!("flags {:#o}", low(2))),
        Syscall::Kill | Syscall::Tkill => Some(format!("pid {}", args[0] as i32)),
        Syscall::Tgkill => Some(format!("pid {}", args[1] as i32)),
        Syscall::Ptrace => Some(format!("pid {}", args[1] as i32)),
        _ => None,
    }
}

fn family(af: u32) -> String {
    match af as i32 {
        libc::AF_UNIX => "AF_UNIX".into(),
        libc::AF_INET => "AF_INET".into(),
        libc::AF_INET6 => "AF_INET6".into(),
        libc::AF_NETLINK => "AF_NETLINK".into(),
        libc::AF_PACKET => "AF_PACKET".into(),
        libc::AF_VSOCK => "AF_VSOCK".into(),
        other => other.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn targets_name_what_the_arguments_name() {
        let args = |a0: u64, a1: u64, a2: u64| [a0, a1, a2, 0, 0, 0];
        assert_eq!(
            target(&Syscall::Socket, &args(libc::AF_INET as u64, 1, 0)).as_deref(),
            Some("family AF_INET")
        );
        assert_eq!(
            target(&Syscall::Ioctl, &args(0, 0x5412, 0)).as_deref(),
            Some("command TIOCSTI")
        );
        assert_eq!(
            target(&Syscall::Openat, &args(0, 0, 0o1000)).as_deref(),
            Some("flags 0o1000")
        );
        assert_eq!(target(&Syscall::Setsid, &args(0, 0, 0)), None);
    }
}
