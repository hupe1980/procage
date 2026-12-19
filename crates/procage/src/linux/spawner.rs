//! The thread a Linux spawn forks on.
//!
//! The parent-death signal (`PR_SET_PDEATHSIG`) that ends a run with the
//! caller belongs to the *thread* that forked the child, not to the
//! process: when that thread exits, the kernel kills the child. A caller
//! that spawns from a short-lived thread (a worker of a pool, a Python
//! `threading.Thread`, tokio's blocking threads) would lose the run with
//! the thread. So each spawn forks on a thread of its own, started by the
//! calling thread, which then lives until the child has exited; the calling
//! thread waits for the fork. When the process dies, that thread dies with
//! it, and the signal still kills the child.
//!
//! The thread is started by the calling thread, so it carries what a fork
//! there would have passed on: the thread's seccomp filters, Landlock
//! domain, `no_new_privs`, credentials and namespaces. No state outlives
//! the run.

use std::io;
use std::os::fd::OwnedFd;
use std::sync::{Arc, Mutex, mpsc};

use super::sys;

/// Runs `fork` on a new thread with `command` and gives back the command
/// and the result; the thread then waits until the child (whose pid `pid`
/// reads from the result) has exited. Fails, keeping `command`, when the
/// thread cannot be started.
fn on_run_thread<C: Send + 'static, R: Send + 'static>(
    command: C,
    fork: impl FnOnce(&mut C) -> io::Result<R> + Send + 'static,
    pid: impl Fn(&R) -> Option<u32> + Send + 'static,
) -> (C, io::Result<R>) {
    let slot = Arc::new(Mutex::new(Some(command)));
    let theirs = slot.clone();
    let (tx, rx) = mpsc::sync_channel(1);
    let started = std::thread::Builder::new()
        .name("procage-run".into())
        .spawn(move || {
            let Some(mut command) = theirs.lock().unwrap_or_else(|e| e.into_inner()).take() else {
                return;
            };
            let spawned = fork(&mut command);
            let child = spawned.as_ref().ok().and_then(&pid);
            // Opened before the caller can reap the child: until then its
            // pid is its own.
            let pidfd = child.and_then(pidfd_of);
            if tx.send((command, spawned)).is_err() {
                return;
            }
            if let Some(child) = child {
                outlive(child, pidfd);
            }
        });
    if let Err(e) = started {
        let command = slot.lock().unwrap_or_else(|e| e.into_inner()).take();
        return (
            command.unwrap_or_else(|| unreachable!("the thread never started")),
            Err(e),
        );
    }
    match rx.recv() {
        Ok(back) => back,
        // The thread panicked: the command went with it.
        Err(_) => {
            let command = slot.lock().unwrap_or_else(|e| e.into_inner()).take();
            match command {
                Some(command) => (command, Err(io::Error::other("the spawn thread failed"))),
                None => std::panic::panic_any("procage's spawn thread panicked"),
            }
        }
    }
}

/// A process descriptor of `pid`, where the probe found them usable.
fn pidfd_of(pid: u32) -> Option<OwnedFd> {
    let pid = libc::pid_t::try_from(pid).ok()?;
    if super::probe().pidfd_errno.is_some() {
        return None;
    }
    sys::pidfd_open(pid).ok()
}

/// Blocks until the child `pid` has exited, without reaping it: through
/// its descriptor, or `waitid` with `WNOWAIT` (which also returns once the
/// caller reaped it).
fn outlive(pid: u32, pidfd: Option<OwnedFd>) {
    match pidfd {
        Some(pidfd) => while let Ok(sys::Wait::Idle) = sys::wait_listener(&pidfd, -1) {},
        None => {
            if let Ok(pid) = libc::pid_t::try_from(pid) {
                let _ = sys::wait_exit(pid);
            }
        }
    }
}

/// `command.spawn()`, forked on a thread of the run's own.
pub(super) fn spawn(command: &mut std::process::Command) -> io::Result<std::process::Child> {
    let owned = std::mem::replace(command, std::process::Command::new(""));
    let (back, spawned) = on_run_thread(owned, |c| c.spawn(), |c| Some(c.id()));
    *command = back;
    spawned
}

/// `command.spawn()` for tokio, forked on a thread of the run's own inside
/// the caller's runtime.
#[cfg(feature = "tokio")]
pub(crate) fn spawn_tokio(
    command: &mut tokio::process::Command,
) -> io::Result<tokio::process::Child> {
    let runtime = tokio::runtime::Handle::try_current().map_err(io::Error::other)?;
    let owned = std::mem::replace(command, tokio::process::Command::new(""));
    let (back, spawned) = on_run_thread(
        owned,
        move |c| {
            let _entered = runtime.enter();
            c.spawn()
        },
        tokio::process::Child::id,
    );
    *command = back;
    spawned
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_fork_runs_on_another_thread_and_the_command_comes_back() {
        let here = std::thread::current().id();
        let mut cmd = std::process::Command::new("/bin/true");
        cmd.arg("x");
        let (back, there) = on_run_thread(
            cmd,
            move |c| Ok(std::thread::current().id() != here && c.get_args().count() == 1),
            |_| None,
        );
        assert!(there.unwrap());
        assert_eq!(back.get_program(), "/bin/true");
        let mut cmd = std::process::Command::new("/nonexistent/procage-test");
        let err = spawn(&mut cmd).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::NotFound);
        assert_eq!(cmd.get_program(), "/nonexistent/procage-test");
    }
}
