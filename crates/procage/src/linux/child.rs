//! The handle of a caged child: it kills the child and its descendants when
//! dropped, and removes the run's private temporary directory.

use std::collections::BTreeSet;
use std::io;
use std::path::{Path, PathBuf};

use std::os::fd::OwnedFd;
use std::sync::Arc;
use std::time::Duration;

use crate::unix::{Proc, SWEEP, sweep_for};
use crate::violation::{Coverage, Sink, Violation, Violations, lock};

use super::supervisor::Done;
use super::sys;

/// A spawn's violation reporting.
#[derive(Debug)]
pub(super) enum Reporting {
    /// The cage was built without it.
    Off,
    /// No listener (the reason); the kernel answers refused calls.
    Unavailable(String),
    /// The supervisor records into `record` and sets `done` when no process
    /// of the run is left.
    On { record: Sink, done: Arc<Done> },
}

/// Which process the program is.
#[derive(Debug)]
pub(super) enum Program {
    /// The child itself.
    Child,
    /// In a PID namespace, where the child is procage's helper: the
    /// program, by the descriptor it sent.
    Held(OwnedFd),
    /// The same, where the kernel refused that descriptor.
    Unknown,
}

/// A running caged child: the handle of one run.
///
/// Wait for it ([`Child::wait`], [`Child::wait_timeout`]), take its pipes
/// ([`Child::take_stdout`]), or collect everything at once
/// ([`Child::output`]). The run ends when the handle is dropped or
/// [`Child::kill`] is called, not when the child exits by itself. Ending it
/// kills the child's session and process group and every descendant that can
/// still be found from the child, then reaps the child. Under the default
/// [`Lifetime::Run`](procage_policy::Lifetime::Run) no process of the run can
/// leave the child's session (`setsid` fails; process groups stay in it), so
/// the session kill reaches all of them, also after the child exited. With
/// `Lifetime::Tree`, a descendant whose parent exits in a session of its own
/// is out of reach, unless the run has a cgroup (`limits.run_memory_bytes`),
/// which ends whole. [`Child::detach`] gives up that control.
#[derive(Debug)]
pub struct Child {
    inner: Option<Proc>,
    /// The child's pid, which is also its process group's id.
    pid: u32,
    /// The child's process file descriptor, where the probe found them
    /// usable: it signals the child and no process that later has its pid.
    pidfd: Option<OwnedFd>,
    program: Program,
    dropped_env: Vec<String>,
    tmpdir: Option<PathBuf>,
    reporting: Reporting,
    /// What the run's receipt is made of.
    receipt: crate::receipt::RunFacts,
    /// The caller ended the run while it was running.
    killed: bool,
    /// No process of the run is left: its pid may be another process's.
    over: bool,
    /// The run's audits.
    audit: crate::audit::RunAudit,
    /// The run's proxy; dropped when the run ends.
    #[cfg(feature = "proxy")]
    proxy: Option<procage_proxy::Run>,
    /// The controller of the run's new terminal, until taken.
    pty: Option<crate::Pty>,
    /// The most bytes of each stream `output` keeps.
    output_limit: usize,
    /// The run's cgroup, until the run ended.
    group: Option<super::cgroup::Group>,
}

impl Child {
    pub(super) fn new(
        inner: Proc,
        dropped_env: Vec<String>,
        tmpdir: Option<PathBuf>,
        reporting: Reporting,
        receipt: crate::receipt::RunFacts,
        audit: crate::audit::RunAudit,
    ) -> Self {
        let pid = inner.pid();
        // Opened before the child is reaped: until then its pid is its own.
        let pidfd = match (super::probe().pidfd_errno, libc::pid_t::try_from(pid)) {
            (None, Ok(pid)) => sys::pidfd_open(pid).ok(),
            _ => None,
        };
        Self {
            pid,
            pidfd,
            program: Program::Child,
            inner: Some(inner),
            dropped_env,
            tmpdir,
            reporting,
            receipt,
            killed: false,
            over: false,
            audit,
            #[cfg(feature = "proxy")]
            proxy: None,
            pty: None,
            output_limit: crate::options::OUTPUT_LIMIT,
            group: None,
        }
    }

    pub(super) fn set_group(&mut self, group: Option<super::cgroup::Group>) {
        self.group = group;
    }

    pub(super) fn set_program(&mut self, program: Program) {
        self.program = program;
    }

    /// The program's pid while it runs, where it is known.
    pub(crate) fn find_program(&mut self) -> Option<u32> {
        match &self.program {
            Program::Child => self.inner_mut().running().ok()?.then_some(self.pid),
            Program::Held(own) => super::signals::pidfd_pid(own)
                .and_then(|pid| u32::try_from(pid).ok())
                .filter(|&pid| pid > 0),
            Program::Unknown => None,
        }
    }

    /// Sends `signal` to the program and to no process that later has its
    /// pid.
    pub(crate) fn send_to_program(&mut self, signal: i32) -> io::Result<()> {
        let sent = match &self.program {
            Program::Child => {
                // Unreaped, so the pid is still the child's.
                if !self.inner_mut().running()? {
                    return Err(io::Error::from_raw_os_error(libc::ESRCH));
                }
                match (&self.pidfd, libc::pid_t::try_from(self.pid)) {
                    (Some(pidfd), _) => sys::pidfd_signal(pidfd, signal),
                    (None, Ok(pid)) => sys::send_signal(pid, signal),
                    (None, Err(_)) => Err(libc::ESRCH),
                }
            }
            Program::Held(own) => sys::pidfd_signal(own, signal),
            Program::Unknown => {
                return Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    "this host refuses process file descriptors (pidfd_open), so the program \
                     in the run's PID namespace cannot be named",
                ));
            }
        };
        sent.map_err(io::Error::from_raw_os_error)
    }

    pub(super) fn set_output_limit(&mut self, bytes: usize) {
        self.output_limit = bytes;
    }

    pub(crate) fn output_limit(&self) -> usize {
        self.output_limit
    }

    /// Waits at most `limit` for the child's exit, woken by the kernel
    /// through the child's pidfd; `None` without one.
    pub(crate) fn exit_notice(&self, limit: std::time::Duration) -> Option<io::Result<bool>> {
        let pidfd = self.pidfd.as_ref()?;
        let ms = i32::try_from(limit.as_millis().max(1)).unwrap_or(i32::MAX);
        Some(
            sys::wait_listener(pidfd, ms)
                .map(|w| !matches!(w, sys::Wait::Idle))
                .map_err(io::Error::from_raw_os_error),
        )
    }

    pub(super) fn set_pty(&mut self, pty: Option<crate::Pty>) {
        self.pty = pty;
    }

    /// The controller side of the run's new terminal (`Tty::NewPty`), once:
    /// `None` without one or after the first call. Until it is taken the
    /// handle holds it, and ending the run closes it.
    pub fn take_pty(&mut self) -> Option<crate::Pty> {
        self.pty.take()
    }

    #[cfg(feature = "proxy")]
    pub(super) fn set_proxy(&mut self, run: Option<procage_proxy::Run>) {
        self.proxy = run;
    }

    /// The run's [audits](crate::audit): `None` while the child runs. Once it
    /// has exited, this ends the run (as [`Child::kill`] does), so no
    /// descendant writes after the walk, and gives the link check's findings
    /// (report mode) and, with the handoff audit, what the run created or
    /// changed.
    pub fn audit(&mut self) -> Option<crate::Audit> {
        self.inner_mut().try_wait().ok()??;
        let ended = self.kill().is_ok();
        Some(self.audit.finish(ended))
    }

    /// The run's [receipt](crate::Receipt): `None` while the child runs,
    /// the receipt once it has exited (after [`wait`](std::process::Child::wait),
    /// or once [`try_wait`](std::process::Child::try_wait) saw it exit). It
    /// ends the run (as [`Child::kill`] does) so its audit summary covers
    /// a finished run.
    pub fn receipt(&mut self) -> Option<crate::Receipt> {
        let status = self.inner_mut().try_wait().ok()??;
        // The audit's second walk needs the run over, as `audit` does.
        let ended = self.kill().is_ok();
        let record = self.violations();
        let audit = self.audit.finish(ended);
        Some(self.receipt.receipt(status, &record, self.killed, &audit))
    }

    /// Marks the record complete once the supervisor is done and the child
    /// reaped: every refused call of the run has then been recorded.
    fn settle(&mut self) {
        let Reporting::On { record, done } = &self.reporting else {
            return;
        };
        let reaped = self
            .inner
            .as_mut()
            .is_some_and(|c| matches!(c.try_wait(), Ok(Some(_))));
        if !reaped {
            return;
        }
        // The listener hangs up as soon as the last process of the run is
        // gone; a descendant that outlives the child keeps it open.
        if done.wait(Duration::from_secs(1)) {
            lock(record).finish();
        }
    }

    pub(crate) fn inner(&self) -> &Proc {
        self.inner
            .as_ref()
            .unwrap_or_else(|| unreachable!("present until drop or detach"))
    }

    pub(crate) fn inner_mut(&mut self) -> &mut Proc {
        self.inner
            .as_mut()
            .unwrap_or_else(|| unreachable!("present until drop or detach"))
    }

    /// Kills the child, the descendants reachable from it, and the child's
    /// session and process group, then waits for the child, at most five
    /// seconds: a child still there then (stuck in the kernel while it
    /// exits) fails with `TimedOut`, and a later call or the drop of the
    /// handle tries again; the drop hands it to a reaper thread rather than
    /// block.
    pub fn kill(&mut self) -> io::Result<()> {
        self.signal()?;
        let waited = self.reap_killed();
        self.end(waited)
    }

    /// Kills what is left of the run once its child is reaped. Nothing can be
    /// left in a PID namespace, whose init is dead.
    fn finish(&mut self) -> io::Result<()> {
        if matches!(self.program, Program::Child) {
            let pid = libc::pid_t::try_from(self.pid)
                .map_err(|_| io::Error::other("pid out of range"))?;
            let pidfds = self.pidfd.is_some();
            // The kernel keeps the id of a session or group while it has a
            // member, whatever that member does: a free id is the proof that
            // none is left. A process with that id took it after that.
            let over = || sys::id_is_free(pid) || sys::alive(pid);
            if !over() {
                sweep_session(pid, pidfds, SWEEP, over)?;
            }
        }
        self.over = true;
        Ok(())
    }

    /// The first half of ending the run: kills the descendants still
    /// reachable from a running child, the child's session and its process
    /// group.
    pub(crate) fn signal(&mut self) -> io::Result<()> {
        let pid =
            libc::pid_t::try_from(self.pid).map_err(|_| io::Error::other("pid out of range"))?;
        if self.over {
            return Ok(());
        }
        let running = self.inner_mut().running()?;
        self.killed |= running;
        // The run's cgroup holds every process of it, wherever it went.
        if self.group.as_ref().is_some_and(super::cgroup::Group::kill) {
            return Ok(());
        }
        let pidfds = self.pidfd.is_some();
        if running {
            // Found before the child dies (its children are reparented when
            // it exits); the child is killed first, so it cannot see a
            // descendant die and exit by itself.
            let below = descendants(pid);
            match &self.pidfd {
                Some(pidfd) => {
                    let _ = sys::pidfd_signal(pidfd, libc::SIGKILL);
                }
                None => sys::kill(pid),
            }
            for descendant in &below {
                descendant.kill(pidfds);
            }
        }
        // The child leads its own session unless it shares the caller's
        // terminal; under `Lifetime::Run` no descendant can leave it, though
        // it may start process groups. Once the child is reaped its pid may
        // be reused, but not while the session has a member: a live process
        // with that pid means no member is left, and the session or group
        // of that id is another's.
        if running || !sys::alive(pid) {
            // Whether any is left is asked once the child is reaped.
            let _ = kill_session_with(pid, pidfds, Duration::ZERO);
        }
        Ok(())
    }

    /// The second half, once the child is reaped (`waited`): the record.
    pub(crate) fn end(&mut self, waited: io::Result<()>) -> io::Result<()> {
        // The run's connections close with it, before its record does.
        #[cfg(feature = "proxy")]
        drop(self.proxy.take());
        let ended = match &waited {
            // Not reaped: the caller learns that, and may try again.
            Err(e) if e.kind() == io::ErrorKind::TimedOut => Ok(()),
            _ if self.over => Ok(()),
            _ => self.finish(),
        };
        // Read once the last process is gone; then the cgroup goes too.
        if waited.is_ok()
            && let Some(group) = self.group.take()
        {
            self.receipt.run_memory = Some(group.usage());
        }
        // No process of the run is left: the listener hangs up at once.
        if let Reporting::On { done, .. } = &self.reporting {
            done.wait(Duration::from_secs(2));
        }
        self.settle();
        if let Reporting::On { record, .. } = &self.reporting {
            lock(record).close();
        }
        waited.and(ended)
    }

    /// Gives up lifetime control: the child keeps running after this handle
    /// is gone. The private temporary directory and the run's cgroup (with
    /// its limit), if any, are left in place.
    pub fn detach(self) -> std::process::Child {
        match self.release() {
            Proc::Std(c) => c,
            #[cfg(feature = "tokio")]
            Proc::Tokio(_) => unreachable!("an async handle detaches through AsyncChild"),
        }
    }

    pub(crate) fn release(mut self) -> Proc {
        self.tmpdir = None;
        if let Some(group) = self.group.take() {
            group.keep();
        }
        self.inner
            .take()
            .unwrap_or_else(|| unreachable!("present until drop or detach"))
    }

    /// Environment names the passthrough denylist dropped for this spawn.
    pub fn dropped_env(&self) -> &[String] {
        &self.dropped_env
    }

    /// The run's private temporary directory (`TMPDIR`), when the policy
    /// declares the `tmpdir` grant.
    pub fn tmpdir(&self) -> Option<&Path> {
        self.tmpdir.as_deref()
    }

    /// The system calls the seccomp filter refused this run so far, with the
    /// kind of rule behind each (see [`crate::violation`]).
    ///
    /// The record is [`complete`](Violations::complete) once the child has
    /// exited and no process of the run is left; a descendant that outlives
    /// the child keeps it open until it exits or [`Child::kill`] ends
    /// it. Its coverage is [`Coverage::SystemCalls`]: file, network and
    /// signal denials by Landlock are not in it. Without
    /// [`CageOptions::with_violations`](super::CageOptions::with_violations)
    /// the coverage is [`Coverage::Off`].
    pub fn violations(&mut self) -> Violations {
        self.settle();
        match &self.reporting {
            Reporting::Off => Violations::empty(Coverage::Off),
            Reporting::Unavailable(reason) => {
                Violations::empty(Coverage::Unavailable(reason.clone()))
            }
            Reporting::On { record, .. } => lock(record).snapshot(),
        }
    }

    /// The run's refused calls as they happen, once (later calls return
    /// `None`); `None` as well when reporting is off or unavailable. The
    /// receiver buffers 1,024; when it lags, later ones are only in
    /// [`Child::violations`].
    pub fn violation_receiver(&mut self) -> Option<std::sync::mpsc::Receiver<Violation>> {
        match &self.reporting {
            Reporting::On { record, .. } => lock(record).take_receiver(),
            _ => None,
        }
    }

    #[cfg(feature = "tokio")]
    pub(crate) fn violation_stream(&mut self) -> Option<crate::ViolationStream> {
        match &self.reporting {
            Reporting::On { record, .. } => lock(record).take_stream(),
            _ => None,
        }
    }
}

/// Kills every live process of session `sid`, then process group `sid`;
/// see [`crate::unix::sweep_for`] for when none can be left. The session and the
/// group outlive a reaped leader while members remain, and their id cannot
/// be handed to another process while they exist.
pub(super) fn kill_session(sid: libc::pid_t) -> io::Result<()> {
    kill_session_with(sid, super::probe().pidfd_errno.is_none(), SWEEP)
}

/// [`kill_session`], through process file descriptors when `pidfds`, for at
/// most `limit`.
fn kill_session_with(sid: libc::pid_t, pidfds: bool, limit: Duration) -> io::Result<()> {
    let swept = sweep_session(sid, pidfds, limit, || false);
    sys::killpg(sid);
    swept
}

/// Kills the processes of session `sid` until a look is clear or, asked
/// before each, `over` says that none is left.
fn sweep_session(
    sid: libc::pid_t,
    pidfds: bool,
    limit: Duration,
    over: impl Fn() -> bool,
) -> io::Result<()> {
    let mut search = Search {
        sid,
        pidfds,
        done: BTreeSet::new(),
        others: BTreeSet::new(),
    };
    let mut open = false;
    sweep_for(limit, || {
        if over() {
            return Ok(true);
        }
        let mut pids: Vec<libc::pid_t> = Vec::new();
        for entry in std::fs::read_dir("/proc")? {
            pids.extend(
                entry?
                    .file_name()
                    .to_str()
                    .and_then(|n| n.parse::<i32>().ok()),
            );
        }
        // The newest first, and each killed as it is read: a process that
        // starts the next one and exits gets the least time for it.
        pids.sort_unstable_by(|a, b| b.cmp(a));
        let mut clear = true;
        if open && let Some(&newest) = pids.first() {
            clear &= search.await_births(newest);
        }
        for pid in pids {
            clear &= search.examine(pid);
        }
        open = !clear;
        Ok(clear)
    })
}

/// The state of a search for the processes of session `sid`.
struct Search {
    sid: libc::pid_t,
    pidfds: bool,
    /// Processes a look need not think about again: killed, or dead before
    /// that look began.
    done: BTreeSet<(libc::pid_t, u64)>,
    /// Pids of processes in other sessions. One that is gone at the next
    /// look left nothing behind in this session.
    others: BTreeSet<libc::pid_t>,
}

impl Search {
    /// Kills process `pid` if it is in the session. `false` when it was, or
    /// is gone and may have been: it may have started another process.
    fn examine(&mut self, pid: libc::pid_t) -> bool {
        match read_stat(pid) {
            // Another user's, where `/proc` hides those: out of reach.
            Err(e) if e.kind() == io::ErrorKind::PermissionDenied => true,
            // Gone, or released by the kernel while it was read, which then
            // no longer says whose it was.
            Err(_) => self.others.contains(&pid),
            Ok(p) if p.session < 0 => self.others.contains(&pid),
            Ok(p) if p.session != self.sid => {
                self.others.insert(pid);
                true
            }
            Ok(p) => {
                let new = self.done.insert((p.pid, p.start));
                if new && !p.zombie {
                    p.kill(self.pidfds);
                }
                !new
            }
        }
    }

    /// Kills processes of the session as they are born, for a millisecond.
    /// Reading all of `/proc` takes longer than a short-lived process needs
    /// to start its successor, so killing what a listing shows can come too
    /// late every time. The kernel gives out pids in order and says which
    /// was the last. `false` when a process born since `newest` may have
    /// started another one, which the listing cannot show.
    fn await_births(&mut self, newest: libc::pid_t) -> bool {
        let Ok(load) = std::fs::File::open("/proc/loadavg") else {
            return true;
        };
        let start = std::time::Instant::now();
        let mut examined = newest;
        let mut clear = true;
        while start.elapsed() < Duration::from_millis(1) {
            let Some(last) = last_pid(&load) else { break };
            // The next one too: it may be born meanwhile. The newest first,
            // and only a few: older ones have had their time.
            for pid in (last.saturating_sub(16).max(examined) + 1..=last + 1).rev() {
                if sys::alive(pid) {
                    clear &= self.examine(pid);
                }
            }
            // Again next time, unless it was seen: it may be on its way.
            examined = last - 1;
        }
        clear
    }
}

/// The pid the kernel gave out last in this PID namespace: the last field
/// of `/proc/loadavg`.
fn last_pid(load: &std::fs::File) -> Option<libc::pid_t> {
    use std::os::unix::fs::FileExt;
    let mut buf = [0; 128];
    let n = load.read_at(&mut buf, 0).ok()?;
    let line = std::str::from_utf8(&buf[..n]).ok()?;
    line.split_whitespace().last()?.parse().ok()
}

/// Every process with its parent, session and start time, from
/// `/proc/<pid>/stat` (readable for every process, unlike the `children`
/// lists, which some kernels lack).
fn processes() -> Vec<Process> {
    let Ok(entries) = std::fs::read_dir("/proc") else {
        return Vec::new();
    };
    entries
        .flatten()
        .filter_map(|e| {
            let pid: libc::pid_t = e.file_name().to_str()?.parse().ok()?;
            stat(pid)
        })
        .collect()
}

/// Process `pid` as `/proc/<pid>/stat` shows it now.
fn stat(pid: libc::pid_t) -> Option<Process> {
    read_stat(pid).ok()
}

/// [`stat`], saying why there is none.
fn read_stat(pid: libc::pid_t) -> io::Result<Process> {
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat"))?;
    parse_stat(pid, &stat).ok_or_else(|| io::ErrorKind::InvalidData.into())
}

/// `pid (comm) state ppid pgrp session ... starttime ...`; comm may contain
/// spaces and ')'.
fn parse_stat(pid: libc::pid_t, stat: &str) -> Option<Process> {
    let mut rest = stat[stat.rfind(')')? + 1..].split_whitespace();
    let zombie = rest.next()? == "Z";
    let ppid = rest.next()?.parse().ok()?;
    let session = rest.nth(1)?.parse().ok()?;
    // Field 22, in clock ticks since boot; this was field 6.
    let start = rest.nth(15)?.parse().ok()?;
    Some(Process {
        pid,
        ppid,
        session,
        zombie,
        start,
    })
}

/// One process, from `/proc/<pid>/stat`.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Process {
    pid: libc::pid_t,
    ppid: libc::pid_t,
    session: libc::pid_t,
    zombie: bool,
    /// When it started: with the pid, it names one process.
    start: u64,
}

impl Process {
    /// Sends `SIGKILL` to this process. With `pidfds`, through a process
    /// file descriptor, and only when the process the descriptor names
    /// started when the listing said: a pid reused since then belongs to
    /// another process, which is left alone (`false`). Without, by pid.
    fn kill(&self, pidfds: bool) -> bool {
        if !pidfds {
            sys::kill(self.pid);
            return true;
        }
        let pidfd = match sys::pidfd_open(self.pid) {
            Ok(pidfd) => pidfd,
            // Gone: nothing to signal.
            Err(libc::ESRCH) => return false,
            // Refused although the probe allowed it: by pid, as without.
            Err(_) => {
                sys::kill(self.pid);
                return true;
            }
        };
        // The descriptor names whatever had the pid at the open; the
        // start time read after it says whether that is the one listed.
        if !confirmed(self, stat(self.pid).as_ref()) {
            return false;
        }
        sys::pidfd_signal(&pidfd, libc::SIGKILL).is_ok()
    }
}

/// Whether `now` (read after opening a descriptor) is the process
/// `listed`.
fn confirmed(listed: &Process, now: Option<&Process>) -> bool {
    now.is_some_and(|now| now.pid == listed.pid && now.start == listed.start)
}

/// Every process below `pid` that can still be found from it.
fn descendants(pid: libc::pid_t) -> Vec<Process> {
    let all = processes();
    let mut out: Vec<Process> = Vec::new();
    let mut queue = vec![pid];
    while let Some(p) = queue.pop() {
        for proc in &all {
            if proc.ppid == p && !out.iter().any(|o| o.pid == proc.pid) {
                out.push(proc.clone());
                queue.push(proc.pid);
            }
        }
    }
    out
}

impl Drop for Child {
    fn drop(&mut self) {
        if self.inner.is_some() {
            let _ = self.kill();
            // A killed child still not reaped (stuck while it exits) is
            // reaped on a thread of its own: dropping never blocks without
            // a bound.
            if let Some(mut proc) = self.inner.take()
                && matches!(proc.try_wait(), Ok(None))
            {
                crate::unix::reap_later(proc);
            }
        }
        if let Some(dir) = self.tmpdir.take() {
            let _ = std::fs::remove_dir_all(dir);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_start_time_is_read_past_any_comm() {
        let line = "42 (a) b) c) S 7 42 42 0 -1 4194560 1 0 0 0 0 0 0 0 20 0 1 0 987654 1 2";
        let p = parse_stat(42, line).unwrap();
        assert_eq!(
            (p.ppid, p.session, p.start, p.zombie),
            (7, 42, 987_654, false)
        );
        assert!(parse_stat(1, "1 (x) S 0").is_none());
        // A process the kernel has released: no parent, group or session.
        let dead = "42 (a) X 0 -1 -1 0 -1 4194564 1 0 0 0 0 0 0 0 20 0 0 0 987654 0 0";
        assert_eq!(parse_stat(42, dead).unwrap().session, -1);
    }

    #[test]
    fn the_last_pid_is_read() {
        let load = std::fs::File::open("/proc/loadavg").unwrap();
        let mut child = std::process::Command::new("/bin/true").spawn().unwrap();
        let pid = libc::pid_t::try_from(child.id()).unwrap();
        // Other processes start meanwhile, but few.
        let last = last_pid(&load).unwrap();
        assert!((pid..pid + 1000).contains(&last), "{pid} {last}");
        child.wait().unwrap();
    }

    #[test]
    fn a_reused_pid_is_not_signalled() {
        let listed = stat(sys::pid()).unwrap();
        assert!(confirmed(&listed, Some(&listed.clone())));
        let other = Process {
            start: listed.start + 1,
            ..listed.clone()
        };
        assert!(!confirmed(&listed, Some(&other)));
        assert!(!confirmed(&listed, None));
        // A listed process whose start differs from the live one with its
        // pid (this process) is left alone: this test lives on.
        let stale = Process {
            start: listed.start.saturating_sub(1),
            ..listed
        };
        if super::super::probe().pidfd_errno.is_none() {
            assert!(!stale.kill(true));
        }
    }

    /// The id of a session outlives its reaped leader while a member lives,
    /// and is free soon after the last one is gone.
    #[test]
    fn an_id_is_free_once_no_session_has_it() {
        let mut child = std::process::Command::new("setsid")
            .args(["/bin/sh", "-c", "sleep 30 & exit 0"])
            .spawn()
            .unwrap();
        let sid = libc::pid_t::try_from(child.id()).unwrap();
        child.wait().unwrap();
        assert!(!sys::alive(sid));
        assert!(!sys::id_is_free(sid), "the sleeper is in the session");
        sweep_session(sid, false, SWEEP, || false).unwrap();
        // The orphan is reaped by the system's init, not by this process.
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        while !sys::id_is_free(sid) {
            assert!(std::time::Instant::now() < deadline, "never freed");
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    #[test]
    fn both_paths_end_a_session() {
        for pidfds in [true, false] {
            if pidfds && super::super::probe().pidfd_errno.is_some() {
                continue;
            }
            // A session of its own, so the kill reaches only these.
            let mut child = std::process::Command::new("setsid")
                .args(["/bin/sh", "-c", "sleep 30 & sleep 30 & wait"])
                .spawn()
                .unwrap();
            let sid = libc::pid_t::try_from(child.id()).unwrap();
            // Until the members exist.
            let deadline = std::time::Instant::now() + Duration::from_secs(5);
            while processes().iter().filter(|p| p.session == sid).count() < 3
                && std::time::Instant::now() < deadline
            {
                std::thread::sleep(Duration::from_millis(5));
            }
            kill_session_with(sid, pidfds, SWEEP).unwrap();
            child.wait().unwrap();
            // SIGKILL is sent; a loaded host may take a moment to deliver it.
            let deadline = std::time::Instant::now() + Duration::from_secs(5);
            let left = loop {
                let left: Vec<_> = processes()
                    .into_iter()
                    .filter(|p| p.session == sid && !p.zombie)
                    .collect();
                if left.is_empty() || std::time::Instant::now() > deadline {
                    break left;
                }
                std::thread::sleep(Duration::from_millis(5));
            };
            assert!(left.is_empty(), "pidfds {pidfds}: {left:?}");
        }
    }
}
