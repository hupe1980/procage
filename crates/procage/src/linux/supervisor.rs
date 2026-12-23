//! The supervisor of a run whose seccomp filter notifies
//! (`SECCOMP_RET_USER_NOTIF`). It answers:
//!
//! - with violation reporting, every `EPERM` deny: `EPERM`, then records it;
//! - under `Exec::Never`, `execve` and `execveat`: `CONTINUE` while the exec
//!   sentinel is open, `EPERM` once it has hung up;
//! - under a supervised network (`Network::Proxy` on tier T2,
//!   `Network::Loopback`), `connect`, `bind` and `listen`: see [`network`];
//! - under `Network::Proxy` on tier T1, `connect`, routed to the run's proxy
//!   (transparent egress, see [`super::transparent`]);
//! - under `Signals::SelfAndChildren` on tier T2 below Landlock ABI 6, the
//!   calls that send a signal and `fcntl(F_SETOWN)`: see [`super::signals`].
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

use std::collections::VecDeque;
use std::os::fd::OwnedFd;
use std::sync::mpsc;
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, SystemTime};

use procage_policy::linux::endpoint::{self, Addr, Call};
use procage_policy::linux::{Action, SeccompRule, Syscall};

use super::{seccomp, signals, sys};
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
    /// The supervised network cannot be served: the parent could not take
    /// the child's descriptor or read its memory (the errno, and which).
    /// The child was told and fails before its exec.
    Unconfirmed(i32, &'static str),
}

/// A run's supervised network: what it allows, whether Unix `connect` and
/// `bind` may be left to the kernel, the number of the child's end of the
/// hand-over socket (for the confirmation), and what the supervisor keeps
/// until no process of the run is left (the run's proxy).
pub(crate) struct Net {
    pub(crate) rule: endpoint::Rule,
    /// The child's Landlock domain refuses its own TCP connect and bind.
    pub(crate) backstop: bool,
    pub(crate) child_socket: libc::c_int,
    /// The run's proxy, put here once it serves: it serves, and its
    /// listeners stay bound, while any process of the run may connect, so
    /// a port it listens on is never another program's for this run. On
    /// tier T1, the run's DNS answerer.
    pub(crate) keep: Keep,
    /// Tier T1: every TCP connect is routed (transparent egress), and the
    /// rule is not used.
    #[cfg(feature = "proxy")]
    pub(crate) route: Option<super::transparent::Route>,
}

/// A run whose signals the supervisor keeps within it: the number of the
/// child's end of the hand-over socket (for the confirmation) and, with
/// `Tty::Inherit`, the session the run's process group is in.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Signals {
    pub(crate) child_socket: libc::c_int,
    pub(crate) home: Option<libc::pid_t>,
}

/// What a supervisor keeps until no process of its run is left.
pub(crate) type Keep = Arc<Mutex<Option<Box<dyn Send>>>>;

/// Drops what a supervisor keeps, when the supervisor ends.
struct Kept(Keep);

impl Drop for Kept {
    fn drop(&mut self) {
        drop(self.0.lock().unwrap_or_else(|e| e.into_inner()).take());
    }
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
    allowlist: bool,
    record: Option<Sink>,
    net: Option<Net>,
    signals: Option<Signals>,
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
            let (listener, sentinel, pid) = match sys::receive(&socket) {
                Ok(sys::HandOver::Listener {
                    listener,
                    sentinel,
                    pid,
                    at,
                }) => {
                    let child_socket = net
                        .as_ref()
                        .map(|n| n.child_socket)
                        .or(signals.map(|s| s.child_socket));
                    if let Some(child_socket) = child_socket {
                        // The child waits for this before its exec.
                        let confirmed = confirm(pid, at, child_socket);
                        let _ = sys::confirm(&socket, confirmed.map_err(|(e, _)| e));
                        if let Err((errno, what)) = confirmed {
                            let _ = tell.send(Started::Unconfirmed(errno, what));
                            return;
                        }
                    }
                    (listener, sentinel, pid)
                }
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
            let run = signals.map(|s| signals::Run {
                id: pid,
                home: s.home,
            });
            supervise(
                Arc::new(listener),
                sentinel.as_ref(),
                &rules,
                allowlist,
                record.as_ref(),
                net,
                run.as_ref(),
            );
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

/// That the parent can take descriptors of process `pid` and read its
/// memory: a duplicate of `fd` (the child's end of the hand-over socket)
/// and the byte at `at`, which holds 1.
fn confirm(pid: libc::pid_t, at: u64, fd: libc::c_int) -> Result<(), (i32, &'static str)> {
    let pidfd = sys::pidfd_open(pid).map_err(|e| (e, "pidfd_open"))?;
    drop(sys::pidfd_getfd(&pidfd, fd).map_err(|e| (e, "pidfd_getfd"))?);
    let mut byte = [0u8; 1];
    sys::read_memory(pid, at, &mut byte).map_err(|e| (e, "process_vm_readv"))?;
    if byte[0] == 1 {
        Ok(())
    } else {
        Err((libc::EPROTO, "process_vm_readv"))
    }
}

fn supervise(
    listener: Arc<OwnedFd>,
    sentinel: Option<&OwnedFd>,
    rules: &[SeccompRule],
    allowlist: bool,
    record: Option<&Sink>,
    net: Option<Net>,
    run: Option<&signals::Run>,
) {
    // Ended when this returns (no process of the run is left), before the
    // run's end is signalled: the proxy's refusals are in the record.
    let _kept = net.as_ref().map(|net| Kept(net.keep.clone()));
    let net = net.map(|net| Served {
        workers: Workers::new(listener.clone()),
        net,
    });
    let listener = &*listener;
    let numbered: Vec<(u32, &SeccompRule)> = rules
        .iter()
        .filter(|r| matches!(r.action, Action::Eperm | Action::Supervise))
        .filter_map(|r| match seccomp::NATIVE.number(&r.syscall) {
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
        if let Some(r) =
            rule.filter(|r| r.action == Action::Supervise && signals::traps(&r.syscall))
        {
            signal(listener, &n, &r.syscall, run, record);
            continue;
        }
        if let Some(call) = rule.and_then(network_call) {
            match &net {
                Some(served) => network(listener, &n, call, served, record),
                None => {
                    let _ = sys::answer_eperm(listener, n.id);
                }
            }
            continue;
        }
        // The run's own exec: the sentinel is open, so the program has not
        // started yet. Anything else is refused.
        if rule.is_some_and(|r| r.action == Action::Supervise)
            && sentinel.is_some_and(|s| !sys::hung_up(s))
        {
            let _ = sys::answer_continue(listener, n.id);
            continue;
        }
        // No rule matched: under an allowlist, a call it does not list,
        // which fails with ENOSYS as it would without reporting.
        let miss = rule.is_none() && allowlist;
        let errno = if miss { libc::ENOSYS } else { libc::EPERM };
        // Answered before anything else is done with it. ENOENT: withdrawn.
        // The kernel gives the calling thread; the violation names its
        // process. The caller is blocked until the answer, so the name is
        // read first and checked against a withdrawn call (a reused id).
        let Some(record) = record else {
            let _ = sys::answer(listener, n.id, Err(errno));
            continue;
        };
        let (pid, name) = process_of(n.pid)
            .filter(|_| sys::notification_valid(listener, n.id))
            .unwrap_or((n.pid, "?".to_string()));
        let _ = sys::answer(listener, n.id, Err(errno));
        let operation = rule.map_or_else(
            || {
                procage_policy::linux::SyscallArch::NATIVE
                    .and_then(|arch| procage_policy::linux::syscall_name(n.nr, arch))
                    .map_or_else(|| format!("syscall {}", n.nr), String::from)
            },
            |r| r.syscall.to_string(),
        );
        push(
            record,
            pid,
            name,
            operation,
            rule.and_then(|r| target(&r.syscall, &n.args)),
            match rule {
                Some(r) => DeniedBy::from_reason(r.reason),
                None if miss => DeniedBy::NotGranted,
                None => DeniedBy::Unknown("unmatched".into()),
            },
        );
    }
}

/// Records one refused call.
fn push(
    record: &Sink,
    pid: u32,
    process: String,
    operation: String,
    target: Option<String>,
    denied_by: DeniedBy,
) {
    lock(record).push(Violation {
        pid,
        process,
        kind: crate::ViolationKind::of(&operation),
        operation,
        target,
        denied_by,
        received: SystemTime::now(),
        repeats: 1,
    });
}

/// The network call a supervised rule stands for.
fn network_call(rule: &SeccompRule) -> Option<Call> {
    if rule.action != Action::Supervise {
        return None;
    }
    match rule.syscall {
        Syscall::Connect => Some(Call::Connect),
        Syscall::Bind => Some(Call::Bind),
        Syscall::Listen => Some(Call::Listen),
        _ => None,
    }
}

/// Decides one call of the run that sends a signal (see [`signals`]);
/// `EPERM` without the run's signal scope.
fn signal(
    listener: &OwnedFd,
    n: &sys::Notification,
    syscall: &Syscall,
    run: Option<&signals::Run>,
    record: Option<&Sink>,
) {
    let verdict = match run {
        Some(run) => signals::decide(listener, n, syscall, run),
        None => signals::Verdict::Refuse(syscall.to_string()),
    };
    let target = match verdict {
        signals::Verdict::Withdrawn => return,
        signals::Verdict::Continue => {
            let _ = sys::answer_continue(listener, n.id);
            return;
        }
        signals::Verdict::Answer(result) => {
            let _ = sys::answer(listener, n.id, result);
            return;
        }
        signals::Verdict::Refuse(target) => target,
    };
    let _ = sys::answer_eperm(listener, n.id);
    if let Some(record) = record {
        let (pid, name) = process_of(n.pid).unwrap_or((n.pid, "?".to_string()));
        push(
            record,
            pid,
            name,
            syscall.to_string(),
            Some(target),
            DeniedBy::NotGranted,
        );
    }
}

/// A run's supervised network while it is served.
struct Served {
    net: Net,
    workers: Workers,
}

/// What became of one supervised network call.
enum Verdict {
    /// Answered with this result (an error the kernel would give itself, or
    /// the performed call's).
    Answer(Result<i64, i32>),
    /// Refused by the policy: `EPERM`, recorded with this target.
    Refuse(String),
    /// Refused by the allowlist (a routed connect): `EPERM`, recorded with
    /// this target.
    #[cfg(feature = "proxy")]
    NotAllowed(String),
    /// A Unix `connect` or `bind`, left to the kernel.
    Continue,
    /// Withdrawn meanwhile: nothing is performed, nothing answered.
    Withdrawn,
    /// A blocking connect handed to a worker, which answers.
    Queued,
}

/// Decides and, where allowed, performs one `connect`, `bind` or `listen`
/// of the run:
///
/// 1. the calling thread's process, and a duplicate of the socket it names
///    (`pidfd_getfd`): the object checked is the object acted on;
/// 2. its family, type and protocol, read from the duplicate. A Unix
///    `connect` or `bind` resolves a path in the child's context and is
///    left to the kernel (`CONTINUE`) only where the child's Landlock
///    domain refuses its own TCP connect and bind, so a sibling thread that
///    puts a TCP socket at the descriptor gains nothing; a Unix `listen` is
///    performed. Any socket but TCP is refused;
/// 3. the address, read once into the supervisor's memory (`listen`: the
///    duplicate's own address), parsed and decided by the
///    [`endpoint::Rule`];
/// 4. the call still pending (`SECCOMP_IOCTL_NOTIF_ID_VALID`), the allowed
///    call is performed on the duplicate with the supervisor's copy, and
///    the kernel's result is the child's. A blocking `connect` runs on a
///    worker, so it never delays another call of the run.
///
/// `CONTINUE` is never the answer to an IP call.
fn network(
    listener: &OwnedFd,
    n: &sys::Notification,
    call: Call,
    served: &Served,
    record: Option<&Sink>,
) {
    let verdict = decide(listener, n, call, served);
    let refused = match verdict {
        Verdict::Withdrawn | Verdict::Queued => return,
        Verdict::Continue => {
            let _ = sys::answer_continue(listener, n.id);
            return;
        }
        Verdict::Answer(result) => {
            let _ = sys::answer(listener, n.id, result);
            return;
        }
        Verdict::Refuse(target) => (target, DeniedBy::NotGranted),
        #[cfg(feature = "proxy")]
        Verdict::NotAllowed(target) => (target, DeniedBy::Allowlist),
    };
    let _ = sys::answer_eperm(listener, n.id);
    if let Some(record) = record {
        let (pid, name) = process_of(n.pid).unwrap_or((n.pid, "?".to_string()));
        let operation = match call {
            Call::Connect => "connect",
            Call::Bind => "bind",
            _ => "listen",
        };
        push(
            record,
            pid,
            name,
            operation.into(),
            Some(refused.0),
            refused.1,
        );
    }
}

fn decide(listener: &OwnedFd, n: &sys::Notification, call: Call, served: &Served) -> Verdict {
    let pidfd = match process_fd(n.pid) {
        Ok(pidfd) => pidfd,
        Err(e) => {
            return Verdict::Refuse(format!(
                "a process the parent cannot open ({})",
                std::io::Error::from_raw_os_error(e)
            ));
        }
    };
    let dup = match sys::pidfd_getfd(&pidfd, n.args[0] as i32) {
        Ok(dup) => dup,
        Err(libc::EBADF) => return Verdict::Answer(Err(libc::EBADF)),
        Err(e) => {
            return Verdict::Refuse(format!(
                "a socket the parent cannot take ({})",
                std::io::Error::from_raw_os_error(e)
            ));
        }
    };
    let (domain, kind, protocol) = match sys::socket_kind(&dup) {
        Ok(k) => k,
        Err(e) => return Verdict::Answer(Err(e)),
    };
    #[cfg(feature = "proxy")]
    if let Some(route) = &served.net.route {
        return routed(listener, n, dup, (domain, kind, protocol), route, served);
    }
    if domain == libc::AF_UNIX {
        return match call {
            Call::Connect | Call::Bind if served.net.backstop => {
                if sys::notification_valid(listener, n.id) {
                    Verdict::Continue
                } else {
                    Verdict::Withdrawn
                }
            }
            Call::Connect | Call::Bind => {
                Verdict::Refuse("AF_UNIX without Landlock's TCP rights".into())
            }
            _ => performed(listener, n, &dup, &sys::NetCall::Listen(n.args[1] as i32)),
        };
    }
    let tcp = (domain == libc::AF_INET || domain == libc::AF_INET6)
        && kind & 0xf == libc::SOCK_STREAM
        && protocol == libc::IPPROTO_TCP;
    if !tcp {
        return Verdict::Refuse(format!("family {domain} type {kind} protocol {protocol}"));
    }
    let (buf, len, addr) = match address(n, &dup, call, domain) {
        Ok(read) => read,
        Err(verdict) => return verdict,
    };
    let bytes = &buf[..len];
    if !served.net.rule.allows(call, &addr) {
        return Verdict::Refuse(match addr {
            Addr::Ip(a) => a.to_string(),
            _ => "AF_UNSPEC".into(),
        });
    }
    if !sys::notification_valid(listener, n.id) {
        return Verdict::Withdrawn;
    }
    match call {
        Call::Connect if !sys::nonblocking(&dup).unwrap_or(false) => {
            served.workers.submit(Job {
                id: n.id,
                fd: dup,
                addr: bytes.to_vec(),
                or: None,
                record: None,
            });
            Verdict::Queued
        }
        Call::Connect => performed(listener, n, &dup, &sys::NetCall::Connect(bytes)),
        Call::Bind => performed(listener, n, &dup, &sys::NetCall::Bind(bytes)),
        _ => performed(listener, n, &dup, &sys::NetCall::Listen(n.args[1] as i32)),
    }
}

/// Decides and performs one `connect` of a routed run (tier T1, whose
/// network namespace is the boundary): a Unix connect is left to the
/// kernel, any other socket but TCP connects where it asked (inside the
/// namespace), and a TCP connect as [`Route::decide`] says: to a proxy
/// listener as asked, to the proxy's transparent listener followed by the
/// target record, or refused.
///
/// [`Route::decide`]: super::transparent::Route::decide
#[cfg(feature = "proxy")]
fn routed(
    listener: &OwnedFd,
    n: &sys::Notification,
    dup: OwnedFd,
    (domain, kind, protocol): (i32, i32, i32),
    route: &super::transparent::Route,
    served: &Served,
) -> Verdict {
    use super::transparent::{Routed, relay_addresses};
    if domain == libc::AF_UNIX {
        return if sys::notification_valid(listener, n.id) {
            Verdict::Continue
        } else {
            Verdict::Withdrawn
        };
    }
    let (buf, len, addr) = match address(n, &dup, Call::Connect, domain) {
        Ok(read) => read,
        Err(verdict) => return verdict,
    };
    let bytes = &buf[..len];
    let tcp = kind & 0xf == libc::SOCK_STREAM && protocol == libc::IPPROTO_TCP;
    let (Addr::Ip(to), true) = (addr, tcp) else {
        return performed(listener, n, &dup, &sys::NetCall::Connect(bytes));
    };
    let ((addr, or), record) = match route.decide(to) {
        Routed::AsAsked => ((bytes.to_vec(), None), None),
        Routed::Relay(record) => (relay_addresses(domain, to.ip()), Some(record)),
        Routed::Refuse(target) => return Verdict::NotAllowed(target),
    };
    if !sys::notification_valid(listener, n.id) {
        return Verdict::Withdrawn;
    }
    served.workers.submit(Job {
        id: n.id,
        fd: dup,
        addr,
        or,
        record,
    });
    Verdict::Queued
}

/// The address of a supervised call, read once into the supervisor's
/// memory (`listen`: the duplicate's own), checked as the kernel checks it
/// for a socket of `domain`: its bytes, their length and the parsed form;
/// or the verdict a malformed one gets.
fn address(
    n: &sys::Notification,
    dup: &OwnedFd,
    call: Call,
    domain: i32,
) -> Result<([u8; endpoint::MAX_LEN], usize, Addr), Verdict> {
    let mut buf = [0u8; endpoint::MAX_LEN];
    let len = match call {
        Call::Listen => match sys::local_address(dup) {
            Ok((own, len)) => {
                buf = own;
                len
            }
            Err(e) => return Err(Verdict::Answer(Err(e))),
        },
        _ => {
            // As the kernel: a negative or oversized length is `EINVAL`.
            let len = n.args[2] as i32;
            let Some(len) = usize::try_from(len)
                .ok()
                .filter(|&l| l <= endpoint::MAX_LEN)
            else {
                return Err(Verdict::Answer(Err(libc::EINVAL)));
            };
            let Ok(tid) = libc::pid_t::try_from(n.pid) else {
                return Err(Verdict::Answer(Err(libc::EFAULT)));
            };
            if let Err(e) = sys::read_memory(tid, n.args[1], &mut buf[..len]) {
                return Err(Verdict::Answer(Err(e)));
            }
            len
        }
    };
    let bytes = &buf[..len];
    // As the kernel: the family first (a connect to `AF_UNSPEC` dissolves
    // the association; a bind to it on an IPv4 socket is the wildcard),
    // then the length the socket's own family needs.
    let [a, b, ..] = *bytes else {
        return Err(Verdict::Answer(Err(libc::EINVAL)));
    };
    let family = i32::from(u16::from_ne_bytes([a, b]));
    let unspec = family == libc::AF_UNSPEC;
    if family != domain && !(unspec && call == Call::Connect) {
        if unspec && call == Call::Bind && domain == libc::AF_INET {
            return Err(Verdict::Refuse("AF_UNSPEC (the wildcard address)".into()));
        }
        let needed = if domain == libc::AF_INET6 { 24 } else { 16 };
        return Err(Verdict::Answer(Err(if len < needed {
            libc::EINVAL
        } else {
            libc::EAFNOSUPPORT
        })));
    }
    let addr = match endpoint::parse(bytes) {
        Ok(addr) => addr,
        Err(endpoint::AddrError::Short) => return Err(Verdict::Answer(Err(libc::EINVAL))),
        Err(_) => return Err(Verdict::Answer(Err(libc::EAFNOSUPPORT))),
    };
    Ok((buf, len, addr))
}

/// `call` performed on `fd` once the notification is confirmed pending.
fn performed(
    listener: &OwnedFd,
    n: &sys::Notification,
    fd: &OwnedFd,
    call: &sys::NetCall<'_>,
) -> Verdict {
    if !sys::notification_valid(listener, n.id) {
        return Verdict::Withdrawn;
    }
    Verdict::Answer(sys::perform(fd, call).map(|()| 0))
}

/// The most workers that perform a run's blocking connects at once.
const MAX_WORKERS: usize = 512;

/// A connect, decided and confirmed pending, to perform: a blocking one,
/// or a routed one (either kind), which writes `record` once connected and
/// tries the address `or` where the kernel has no `addr`.
struct Job {
    id: u64,
    fd: OwnedFd,
    addr: Vec<u8>,
    or: Option<Vec<u8>>,
    record: Option<Vec<u8>>,
}

#[derive(Default)]
struct Queue {
    jobs: VecDeque<Job>,
    idle: usize,
    total: usize,
    closed: bool,
}

/// The workers of one run: started when a job finds no idle one, reused,
/// at most [`MAX_WORKERS`]; a job past that waits for one. Each waiting
/// job is a blocked thread of the child, so the child's own thread count
/// bounds them first.
struct Workers {
    listener: Arc<OwnedFd>,
    state: Arc<(Mutex<Queue>, Condvar)>,
}

impl Workers {
    fn new(listener: Arc<OwnedFd>) -> Workers {
        Workers {
            listener,
            state: Arc::default(),
        }
    }

    fn submit(&self, job: Job) {
        let (queue, wake) = &*self.state;
        let mut q = queue.lock().unwrap_or_else(|e| e.into_inner());
        q.jobs.push_back(job);
        if q.jobs.len() > q.idle && q.total < MAX_WORKERS {
            let (listener, state) = (self.listener.clone(), self.state.clone());
            let started = std::thread::Builder::new()
                .name("procage-connect".into())
                .stack_size(64 * 1024)
                .spawn(move || work(&listener, &state));
            if started.is_ok() {
                q.total += 1;
            } else if q.total == 0 {
                // No worker at all: perform it here rather than never.
                let job = q.jobs.pop_back();
                drop(q);
                if let Some(job) = job {
                    run(&self.listener, job);
                }
                return;
            }
        }
        wake.notify_one();
    }
}

impl Drop for Workers {
    fn drop(&mut self) {
        let (queue, wake) = &*self.state;
        queue.lock().unwrap_or_else(|e| e.into_inner()).closed = true;
        wake.notify_all();
    }
}

fn work(listener: &OwnedFd, state: &(Mutex<Queue>, Condvar)) {
    let (queue, wake) = state;
    loop {
        let mut q = queue.lock().unwrap_or_else(|e| e.into_inner());
        let job = loop {
            if let Some(job) = q.jobs.pop_front() {
                break job;
            }
            if q.closed {
                q.total -= 1;
                return;
            }
            q.idle += 1;
            q = wake.wait(q).unwrap_or_else(|e| e.into_inner());
            q.idle -= 1;
        };
        drop(q);
        run(listener, job);
    }
}

fn run(listener: &OwnedFd, job: Job) {
    let connect = |addr: &[u8]| sys::perform(&job.fd, &sys::NetCall::Connect(addr));
    let connected = match (connect(&job.addr), &job.or) {
        (Err(libc::EADDRNOTAVAIL | libc::ENETUNREACH), Some(or)) => connect(or),
        (result, _) => result,
    };
    let result = match &job.record {
        None => connected,
        // Routed: the connection to the transparent listener (on loopback,
        // so a non-blocking one completes at once), then the target record
        // ahead of any byte of the child's. A socket already connected or
        // connecting gets the kernel's answer, and no record.
        Some(record) => match connected {
            Ok(()) => sys::send_all(&job.fd, record),
            Err(libc::EINPROGRESS) => sys::wait_connected(&job.fd, ROUTE_DEADLINE_MS)
                .and_then(|()| sys::send_all(&job.fd, record)),
            Err(e) => Err(e),
        },
    };
    let _ = sys::answer(listener, job.id, result.map(|()| 0));
}

/// How long a routed connect waits for the transparent listener.
const ROUTE_DEADLINE_MS: i32 = 10_000;

/// A process file descriptor of the process of thread `tid`: the thread
/// itself when it leads its process (`pidfd_open` refuses other threads
/// before Linux 6.9), else the process `/proc` names. A thread that exited
/// and whose id was reused is caught later: its notification is no longer
/// valid, and nothing is performed.
fn process_fd(tid: u32) -> Result<OwnedFd, i32> {
    let tid = libc::pid_t::try_from(tid).map_err(|_| libc::ESRCH)?;
    // A thread that does not lead its group: `EINVAL` before Linux 6.9,
    // `ENOENT` after; its group's leader then.
    match sys::pidfd_open(tid) {
        Err(libc::EINVAL | libc::ENOENT) => {
            let tgid = tgid_of(tid.unsigned_abs()).ok_or(libc::ESRCH)?;
            sys::pidfd_open(libc::pid_t::try_from(tgid).map_err(|_| libc::ESRCH)?)
        }
        other => other,
    }
}

fn tgid_of(tid: u32) -> Option<u32> {
    let status = std::fs::read_to_string(format!("/proc/{tid}/status")).ok()?;
    status
        .lines()
        .find_map(|l| l.strip_prefix("Tgid:"))?
        .trim()
        .parse()
        .ok()
}

/// The process (thread group) of thread `tid` and its name.
fn process_of(tid: u32) -> Option<(u32, String)> {
    let tgid = tgid_of(tid)?;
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
