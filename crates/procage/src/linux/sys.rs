//! The Linux system interface: the only module of procage on Linux allowed
//! to use `unsafe`. Every unsafe block states why it is sound.
//!
//! Landlock and seccomp are called through `syscall(2)`; the parent builds
//! the ruleset and the filter. [`ChildPlan::run`] is the sequence between
//! `fork` and `execve`: system calls only, on data the parent allocated.

#![allow(unsafe_code)]

use std::ffi::{CStr, CString, c_int, c_long, c_ulong};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

use super::seccomp::Insn;

pub(crate) fn errno() -> i32 {
    std::io::Error::last_os_error().raw_os_error().unwrap_or(0)
}

fn check(rc: c_long) -> Result<c_long, i32> {
    if rc < 0 { Err(errno()) } else { Ok(rc) }
}

fn check_int(rc: c_int) -> Result<(), i32> {
    if rc < 0 { Err(errno()) } else { Ok(()) }
}

// ---------------------------------------------------------------- Landlock

/// `struct landlock_ruleset_attr` (ABI 6 layout; older kernels accept it as
/// long as the fields they do not know are zero).
#[repr(C)]
struct RulesetAttr {
    handled_access_fs: u64,
    handled_access_net: u64,
    scoped: u64,
}

/// `struct landlock_path_beneath_attr`, packed as in the kernel's UAPI.
#[repr(C, packed)]
struct PathBeneathAttr {
    allowed_access: u64,
    parent_fd: i32,
}

/// `struct landlock_net_port_attr`.
#[repr(C)]
struct NetPortAttr {
    allowed_access: u64,
    port: u64,
}

const CREATE_RULESET_VERSION: u32 = 1 << 0;
const CREATE_RULESET_ERRATA: u32 = 1 << 1;
const RULE_PATH_BENEATH: c_int = 1;
const RULE_NET_PORT: c_int = 2;

fn ruleset_query(flag: u32) -> Result<u32, i32> {
    // SAFETY: the documented query form: NULL attr, size 0, one flag.
    let rc = unsafe {
        libc::syscall(
            libc::SYS_landlock_create_ruleset,
            std::ptr::null::<u8>(),
            0usize,
            flag,
        )
    };
    check(rc).map(|v| u32::try_from(v).unwrap_or(0))
}

/// The Landlock ABI version, or the errno (`EOPNOTSUPP`, `ENOSYS`).
pub(crate) fn landlock_abi() -> Result<u32, i32> {
    ruleset_query(CREATE_RULESET_VERSION)
}

/// The Landlock errata bitmask (0 where the kernel has no errata query).
pub(crate) fn landlock_errata() -> u32 {
    ruleset_query(CREATE_RULESET_ERRATA).unwrap_or(0)
}

/// A new ruleset.
pub(crate) fn landlock_ruleset(fs: u64, net: u64, scoped: u64) -> Result<OwnedFd, i32> {
    let attr = RulesetAttr {
        handled_access_fs: fs,
        handled_access_net: net,
        scoped,
    };
    // SAFETY: attr is a valid struct of the stated size.
    let rc = unsafe {
        libc::syscall(
            libc::SYS_landlock_create_ruleset,
            &raw const attr,
            std::mem::size_of::<RulesetAttr>(),
            0u32,
        )
    };
    let fd = c_int::try_from(check(rc)?).map_err(|_| libc::EBADF)?;
    // SAFETY: a non-negative return is a new descriptor we own.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

/// Allows `access` beneath the file `parent` in `ruleset`.
pub(crate) fn landlock_allow_path(
    ruleset: &OwnedFd,
    parent: &OwnedFd,
    access: u64,
) -> Result<(), i32> {
    let attr = PathBeneathAttr {
        allowed_access: access,
        parent_fd: parent.as_raw_fd(),
    };
    // SAFETY: attr is a valid packed struct; both descriptors are open.
    let rc = unsafe {
        libc::syscall(
            libc::SYS_landlock_add_rule,
            ruleset.as_raw_fd(),
            RULE_PATH_BENEATH,
            &raw const attr,
            0u32,
        )
    };
    check(rc).map(drop)
}

/// Allows `access` on TCP/UDP `port` in `ruleset`.
pub(crate) fn landlock_allow_port(ruleset: &OwnedFd, port: u16, access: u64) -> Result<(), i32> {
    let attr = NetPortAttr {
        allowed_access: access,
        port: u64::from(port),
    };
    // SAFETY: attr is a valid struct; the descriptor is open.
    let rc = unsafe {
        libc::syscall(
            libc::SYS_landlock_add_rule,
            ruleset.as_raw_fd(),
            RULE_NET_PORT,
            &raw const attr,
            0u32,
        )
    };
    check(rc).map(drop)
}

/// Opens `path` with `O_PATH` (no access to its content) and says whether it
/// is a directory.
pub(crate) fn open_path(path: &CStr) -> Result<(OwnedFd, bool), i32> {
    // SAFETY: a NUL-terminated path; the descriptor is owned immediately.
    let fd = unsafe { libc::open(path.as_ptr(), libc::O_PATH | libc::O_CLOEXEC) };
    if fd < 0 {
        return Err(errno());
    }
    // SAFETY: fd is a fresh descriptor we own.
    let fd = unsafe { OwnedFd::from_raw_fd(fd) };
    // SAFETY: fstat fills a zeroed struct on our stack.
    let st = unsafe {
        let mut st: libc::stat = std::mem::zeroed();
        if libc::fstat(fd.as_raw_fd(), &raw mut st) != 0 {
            return Err(errno());
        }
        st
    };
    Ok((fd, st.st_mode & libc::S_IFMT == libc::S_IFDIR))
}

/// Creates `path` as an empty regular file with mode `0600` (less the
/// umask); `EEXIST` when anything is at the name, a link included.
pub(crate) fn create_file(path: &CStr) -> Result<(), i32> {
    // SAFETY: a NUL-terminated path; the descriptor is owned immediately.
    let fd = unsafe {
        libc::open(
            path.as_ptr(),
            libc::O_WRONLY
                | libc::O_CREAT
                | libc::O_EXCL
                | libc::O_NOFOLLOW
                | libc::O_NOCTTY
                | libc::O_CLOEXEC,
            0o600 as libc::c_uint,
        )
    };
    if fd < 0 {
        return Err(errno());
    }
    // SAFETY: fd is a fresh descriptor we own; dropping it closes it.
    drop(unsafe { OwnedFd::from_raw_fd(fd) });
    Ok(())
}

/// The device and inode of a planned mount path, taken with `lstat` in the
/// parent: the child mounts only on the object it planned.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Identity {
    pub(crate) dev: u64,
    pub(crate) ino: u64,
}

/// `path` held as an `O_PATH` descriptor, without following a final link.
pub(crate) fn hold(path: &CStr) -> Result<OwnedFd, i32> {
    // SAFETY: open with a NUL-terminated path; the descriptor is ours.
    let fd = unsafe {
        libc::open(
            path.as_ptr(),
            libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return Err(errno());
    }
    // SAFETY: a fresh descriptor we own.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

/// The identity of the object `fd` holds.
pub(crate) fn identity_of(fd: &OwnedFd) -> Result<Identity, i32> {
    // SAFETY: fstat on a descriptor we hold, into a zeroed struct.
    let st = unsafe {
        let mut st: libc::stat = std::mem::zeroed();
        if libc::fstat(fd.as_raw_fd(), &raw mut st) != 0 {
            return Err(errno());
        }
        st
    };
    Ok(Identity {
        dev: st.st_dev as u64,
        ino: st.st_ino as u64,
    })
}

/// The identity of `path` without following a final link.
pub(crate) fn identity(path: &CStr) -> Result<Identity, i32> {
    // SAFETY: lstat fills a zeroed struct on our stack.
    let st = unsafe {
        let mut st: libc::stat = std::mem::zeroed();
        if libc::lstat(path.as_ptr(), &raw mut st) != 0 {
            return Err(errno());
        }
        st
    };
    Ok(Identity {
        dev: st.st_dev as u64,
        ino: st.st_ino as u64,
    })
}

/// The real uid and gid.
pub(crate) fn ids() -> (u32, u32) {
    // SAFETY: no arguments, cannot fail.
    unsafe { (libc::getuid(), libc::getgid()) }
}

/// How many threads the calling process has (entries of `/proc/self/task`;
/// 0 when it cannot be read).
pub(crate) fn thread_count() -> usize {
    std::fs::read_dir("/proc/self/task").map_or(0, Iterator::count)
}

/// The calling process's id.
pub(crate) fn pid() -> libc::pid_t {
    // SAFETY: no arguments, cannot fail.
    unsafe { libc::getpid() }
}

/// The parent's process id.
pub(crate) fn parent_pid() -> libc::pid_t {
    // SAFETY: no arguments, cannot fail.
    unsafe { libc::getppid() }
}

// ------------------------------------------------------- the child sequence

/// Step numbers, as encoded in a step code.
pub(crate) mod steps {
    pub(crate) const SESSION: u32 = 1;
    pub(crate) const LIFETIME: u32 = 2;
    pub(crate) const NAMESPACES: u32 = 3;
    pub(crate) const ID_MAP: u32 = 4;
    pub(crate) const MOUNTS: u32 = 5;
    pub(crate) const CAPABILITIES: u32 = 6;
    pub(crate) const RLIMIT: u32 = 7;
    pub(crate) const FDS: u32 = 8;
    pub(crate) const NO_NEW_PRIVS: u32 = 9;
    pub(crate) const LANDLOCK: u32 = 10;
    pub(crate) const SECCOMP: u32 = 11;
    pub(crate) const VERIFY: u32 = 12;
    pub(crate) const LISTENER: u32 = 13;
    pub(crate) const CGROUP: u32 = 14;
}

const STEP_MARKER: i32 = 0x5043_0000;

/// Encodes a failed step as the errno `pre_exec` returns.
pub(crate) const fn step_code(step: u32, errno: i32) -> i32 {
    STEP_MARKER | ((step as i32 & 0xf) << 12) | (errno & 0xfff)
}

/// Decodes a step code: `(step, errno)`.
pub(crate) fn decode_step(code: i32) -> Option<(u32, i32)> {
    ((code as u32 & 0xffff_0000) == STEP_MARKER as u32)
        .then_some((((code >> 12) & 0xf) as u32, code & 0xfff))
}

/// A mount the child makes on tier T1. The child resolves every path
/// without following links, checks it is the planned object and mounts on
/// that descriptor, with the mount's flags set before it is attached.
#[derive(Debug)]
pub(crate) enum ChildMount {
    /// A clone of `source`'s tree with its submounts (a user namespace may
    /// clone no less), attached over `target`.
    Bind {
        source: CString,
        source_id: Identity,
        target: CString,
        target_id: Identity,
        /// `MOUNT_ATTR_*` flags set on the clone.
        attrs: u64,
        /// Skipped when the target no longer exists (see
        /// [`ChildMount::Tmpfs`]).
        optional: Option<OwnedFd>,
    },
    /// A new tmpfs with `mode` over `target`.
    Tmpfs {
        target: CString,
        target_id: Identity,
        attrs: u64,
        mode: CString,
        /// A cover made from the file system at spawn (a class name, a
        /// foreign socket) holds its object here (`O_PATH`), and is skipped
        /// when the object was removed before the child mounts: nothing is
        /// left to cover. An object still linked elsewhere was moved, which
        /// fails the spawn.
        optional: Option<OwnedFd>,
    },
}

impl ChildMount {
    fn optional(&self) -> Option<&OwnedFd> {
        match self {
            ChildMount::Bind { optional, .. } | ChildMount::Tmpfs { optional, .. } => {
                optional.as_ref()
            }
        }
    }

    /// Whether an optional cover's object has no name left (it was
    /// removed, not moved).
    pub(crate) fn removed(&self) -> bool {
        self.optional().is_some_and(|held| {
            // SAFETY: fstat on a descriptor we hold, into a zeroed struct.
            unsafe {
                let mut st: libc::stat = std::mem::zeroed();
                libc::fstat(held.as_raw_fd(), &raw mut st) == 0 && st.st_nlink == 0
            }
        })
    }

    /// The planned paths with their identities: the target, then a source
    /// that differs from it.
    pub(crate) fn planned(&self) -> Vec<(&CStr, Identity)> {
        match self {
            ChildMount::Bind {
                source,
                source_id,
                target,
                target_id,
                ..
            } => {
                let mut out = vec![(target.as_c_str(), *target_id)];
                if source != target {
                    out.push((source.as_c_str(), *source_id));
                }
                out
            }
            ChildMount::Tmpfs {
                target, target_id, ..
            } => vec![(target.as_c_str(), *target_id)],
        }
    }
}

pub(crate) const MOUNT_ATTR_RDONLY: u64 = 0x1;
pub(crate) const MOUNT_ATTR_NOSUID: u64 = 0x2;
pub(crate) const MOUNT_ATTR_NODEV: u64 = 0x4;
pub(crate) const MOUNT_ATTR_NOEXEC: u64 = 0x8;
const OPEN_TREE_CLONE: u64 = 0x1;
const MOVE_MOUNT_F_EMPTY_PATH: u64 = 0x4;
const MOVE_MOUNT_T_EMPTY_PATH: u64 = 0x40;
const FSOPEN_CLOEXEC: u64 = 0x1;
const FSMOUNT_CLOEXEC: u64 = 0x1;
const FSCONFIG_SET_STRING: u64 = 1;
const FSCONFIG_CMD_CREATE: u64 = 6;
const RESOLVE_NO_SYMLINKS: u64 = 0x4;

/// `struct open_how`.
#[repr(C)]
struct OpenHow {
    flags: u64,
    mode: u64,
    resolve: u64,
}

/// `struct mount_attr`.
#[repr(C)]
struct MountAttr {
    attr_set: u64,
    attr_clr: u64,
    propagation: u64,
    userns_fd: u64,
}

/// A descriptor the mount sequence closes when it is done with it.
struct Fd(c_int);

impl Drop for Fd {
    fn drop(&mut self) {
        // SAFETY: closing a descriptor this sequence opened.
        unsafe { libc::close(self.0) };
    }
}

fn syscall_fd(rc: c_long) -> Result<Fd, i32> {
    if rc < 0 {
        Err(errno())
    } else {
        Ok(Fd(rc as c_int))
    }
}

/// `path` as an `O_PATH` descriptor, resolved without following a link in
/// any component (`ELOOP` otherwise), that must be the object `id`
/// (`ESTALE` otherwise).
fn open_planned(path: &CStr, id: Identity) -> Result<Fd, i32> {
    let how = OpenHow {
        flags: (libc::O_PATH | libc::O_CLOEXEC) as u64,
        mode: 0,
        resolve: RESOLVE_NO_SYMLINKS,
    };
    // SAFETY: openat2 with a NUL-terminated path and a struct on our stack.
    let fd = syscall_fd(unsafe {
        libc::syscall(
            libc::SYS_openat2,
            libc::AT_FDCWD,
            path.as_ptr(),
            &raw const how,
            std::mem::size_of::<OpenHow>(),
        )
    })?;
    // SAFETY: fstat fills a zeroed struct on our stack.
    let st = unsafe {
        let mut st: libc::stat = std::mem::zeroed();
        if libc::fstat(fd.0, &raw mut st) != 0 {
            return Err(errno());
        }
        st
    };
    if st.st_dev as u64 != id.dev || st.st_ino as u64 != id.ino {
        return Err(libc::ESTALE);
    }
    Ok(fd)
}

fn set_attrs(mount: &Fd, attrs: u64) -> Result<(), i32> {
    if attrs == 0 {
        return Ok(());
    }
    let attr = MountAttr {
        attr_set: attrs,
        attr_clr: 0,
        propagation: 0,
        userns_fd: 0,
    };
    let flags = libc::AT_EMPTY_PATH;
    // SAFETY: mount_setattr on a descriptor we own, an empty path and a
    // struct on our stack.
    let rc = unsafe {
        libc::syscall(
            libc::SYS_mount_setattr,
            mount.0,
            c"".as_ptr(),
            flags as c_ulong,
            &raw const attr,
            std::mem::size_of::<MountAttr>(),
        )
    };
    check(rc).map(drop)
}

fn attach(mount: &Fd, target: &Fd) -> Result<(), i32> {
    // SAFETY: move_mount between two descriptors we own, empty paths.
    let rc = unsafe {
        libc::syscall(
            libc::SYS_move_mount,
            mount.0,
            c"".as_ptr(),
            target.0,
            c"".as_ptr(),
            (MOVE_MOUNT_F_EMPTY_PATH | MOVE_MOUNT_T_EMPTY_PATH) as c_ulong,
        )
    };
    check(rc).map(drop)
}

/// A clone of the tree at `source`, its top mount's flags set, attached over
/// `target`.
fn bind_planned(source: &Fd, target: &Fd, attrs: u64) -> Result<(), i32> {
    let flags = OPEN_TREE_CLONE as c_ulong
        | libc::O_CLOEXEC as c_ulong
        | libc::AT_EMPTY_PATH as c_ulong
        | libc::AT_RECURSIVE as c_ulong;
    // SAFETY: open_tree on a descriptor we own and an empty path.
    let rc = unsafe { libc::syscall(libc::SYS_open_tree, source.0, c"".as_ptr(), flags) };
    let tree = syscall_fd(rc)?;
    // The top mount's flags, as a bind remount set them before.
    set_attrs(&tree, attrs)?;
    attach(&tree, target)
}

/// A new tmpfs with `mode` and `attrs`, attached over `target`.
fn tmpfs_planned(target: &Fd, mode: &CStr, attrs: u64) -> Result<(), i32> {
    // SAFETY: fsopen, fsconfig and fsmount on strings with static or
    // parent-allocated storage and descriptors we own.
    unsafe {
        let fs = syscall_fd(libc::syscall(
            libc::SYS_fsopen,
            c"tmpfs".as_ptr(),
            FSOPEN_CLOEXEC as c_ulong,
        ))?;
        check(libc::syscall(
            libc::SYS_fsconfig,
            fs.0,
            FSCONFIG_SET_STRING as c_ulong,
            c"mode".as_ptr(),
            mode.as_ptr(),
            0 as c_int,
        ))?;
        check(libc::syscall(
            libc::SYS_fsconfig,
            fs.0,
            FSCONFIG_CMD_CREATE as c_ulong,
            std::ptr::null::<libc::c_char>(),
            std::ptr::null::<libc::c_char>(),
            0 as c_int,
        ))?;
        let mount = syscall_fd(libc::syscall(
            libc::SYS_fsmount,
            fs.0,
            FSMOUNT_CLOEXEC as c_ulong,
            attrs as c_ulong,
        ))?;
        attach(&mount, target)
    }
}

/// Makes one planned mount.
fn make(m: &ChildMount) -> Result<(), i32> {
    match m {
        ChildMount::Bind {
            source,
            source_id,
            target,
            target_id,
            attrs,
            ..
        } => {
            let target_fd = open_planned(target, *target_id)?;
            if source == target {
                bind_planned(&target_fd, &target_fd, *attrs)
            } else {
                let source_fd = open_planned(source, *source_id)?;
                bind_planned(&source_fd, &target_fd, *attrs)
            }
        }
        ChildMount::Tmpfs {
            target,
            target_id,
            attrs,
            mode,
            ..
        } => tmpfs_planned(&open_planned(target, *target_id)?, mode, *attrs),
    }
}

/// The namespaces and mounts of a T1 child.
#[derive(Debug)]
pub(crate) struct Isolate {
    pub(crate) flags: c_int,
    pub(crate) uid_map: Vec<u8>,
    pub(crate) gid_map: Vec<u8>,
    pub(crate) mounts: std::sync::Arc<[ChildMount]>,
    /// With a PID namespace: how the program names itself to the parent.
    pub(crate) introduce: Option<Introduce>,
}

/// How the program in a PID namespace names itself to the parent, whose
/// child is only the waiter: a process file descriptor of its own, sent
/// before the exec. No pid is looked up, so none can have been reused.
#[derive(Debug)]
pub(crate) struct Introduce {
    socket: OwnedFd,
    control: Vec<u8>,
}

impl Introduce {
    /// Through the child's end `socket`; allocated in the parent.
    pub(crate) fn new(socket: OwnedFd) -> Introduce {
        // SAFETY: CMSG_SPACE only computes a size.
        let space = unsafe { libc::CMSG_SPACE(std::mem::size_of::<c_int>() as u32) } as usize;
        Introduce {
            socket,
            control: vec![0; space],
        }
    }

    /// Sends the calling process's descriptor; nothing where the kernel
    /// refuses it, which the parent reads as unknown. System calls only.
    fn send(&mut self) {
        // SAFETY: getpid takes nothing; pidfd_open takes integers.
        let own = unsafe { libc::syscall(libc::SYS_pidfd_open, c_long::from(libc::getpid()), 0) }
            as c_int;
        if own >= 0 {
            let _ = send(self.socket.as_raw_fd(), &[1], &[own], &mut self.control);
            // SAFETY: closing the descriptor just opened.
            unsafe { libc::close(own) };
        }
    }
}

/// What the session step does.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Session {
    /// `setsid()`: a new session and process group.
    New,
    /// `setpgid(0, 0)`: a new process group in the caller's session.
    Group,
    /// Nothing: the caller's session and process group (`Cage::exec`).
    Keep,
    /// `setsid()` unless the process leads its session already
    /// (`Cage::exec_session`).
    Lead,
    /// `setsid()`, then `ioctl(0, TIOCSCTTY)`: a new session whose
    /// controlling terminal is the one on standard input (`Tty::NewPty`).
    Terminal,
}

impl Session {
    /// Whether the process is a new child (a spawn) rather than the caller
    /// itself (`Cage::exec`, which keeps what `execve` keeps).
    fn fresh(self) -> bool {
        matches!(self, Session::New | Session::Group | Session::Terminal)
    }
}

/// One past the highest signal number (`_NSIG`).
const SIGNALS: c_int = 65;

/// Resets every ignored signal to its default action. An ignored
/// disposition survives `execve`, so a caller that ignores `SIGCHLD` would
/// hand that to the child, whose `wait` then fails with `ECHILD`
/// (bubblewrap 0.11.1 fixed the same for `SIGCHLD`). Caught signals need
/// nothing: `execve` resets them. The job-control signals stay as the
/// caller set them: ignoring them chooses `EIO` over stopping on terminal
/// access (`Tty::Inherit`). System calls only.
fn reset_ignored_signals() -> Result<(), i32> {
    for sig in 1..SIGNALS {
        if matches!(
            sig,
            libc::SIGKILL | libc::SIGSTOP | libc::SIGTSTP | libc::SIGTTIN | libc::SIGTTOU
        ) || !signal_ignored(sig)
        {
            continue;
        }
        // SAFETY: an all-zero sigaction is a valid value to fill in.
        let mut default: libc::sigaction = unsafe { std::mem::zeroed() };
        default.sa_sigaction = libc::SIG_DFL;
        // SAFETY: sigaction reads a struct on our stack.
        let rc = unsafe { libc::sigaction(sig, &raw const default, std::ptr::null_mut()) };
        check_int(rc)?;
    }
    Ok(())
}

/// Whether `sig` is ignored in the calling process. A number the C library
/// reserves for itself (glibc's 32 and 33) reads as not ignored.
pub(crate) fn signal_ignored(sig: c_int) -> bool {
    // SAFETY: an all-zero sigaction is a valid value to fill in.
    let mut old: libc::sigaction = unsafe { std::mem::zeroed() };
    // SAFETY: sigaction writes a struct on our stack.
    let rc = unsafe { libc::sigaction(sig, std::ptr::null(), &raw mut old) };
    rc == 0 && old.sa_sigaction == libc::SIG_IGN
}

/// Everything the child needs between `fork` and `execve`, prepared in the
/// parent.
pub(crate) struct ChildPlan {
    /// With a memory limit for the run: its cgroup.
    pub(crate) cgroup: Option<Entrance>,
    pub(crate) session: Session,
    /// The parent's pid, to detect a parent that died before the death
    /// signal was set.
    pub(crate) parent: libc::pid_t,
    /// T1 only.
    pub(crate) isolate: Option<Isolate>,
    pub(crate) limits: Vec<(c_int, u64, u64)>,
    /// Descriptors above 2 handed to the child, sorted.
    pub(crate) keep: Vec<c_int>,
    pub(crate) ruleset: OwnedFd,
    pub(crate) filter: Vec<Insn>,
    /// With violation reporting: the listener hand-over.
    pub(crate) notify: Option<Notify>,
    /// With a proxy of the cage's own (T1): the listeners to open in the
    /// child's network namespace and hand to the parent.
    pub(crate) bridge: Option<Bridge>,
}

/// How the child enters its run's cgroup.
pub(crate) struct Entrance {
    procs: OwnedFd,
    /// The caller is exempt from the OOM killer, which a child inherits: at
    /// its limit the run would then hang rather than end.
    exempt: bool,
}

impl Entrance {
    /// Through `procs`, the cgroup's `cgroup.procs`.
    pub(crate) fn new(procs: OwnedFd) -> Entrance {
        let exempt = std::fs::read_to_string("/proc/self/oom_score_adj")
            .is_ok_and(|adj| adj.trim() == "-1000");
        Entrance { procs, exempt }
    }

    /// Moves the calling process into the cgroup. System calls only.
    fn enter(&self) -> Result<(), i32> {
        join_cgroup(&self.procs)?;
        if self.exempt {
            write_file(c"/proc/self/oom_score_adj", b"0")?;
        }
        Ok(())
    }
}

/// Moves the calling process into the cgroup whose `cgroup.procs` is
/// `procs`. System calls only.
fn join_cgroup(procs: &OwnedFd) -> Result<(), i32> {
    // SAFETY: write one byte from a constant to a descriptor we own.
    let n = unsafe { libc::write(procs.as_raw_fd(), c"0".as_ptr().cast(), 1) };
    if n == 1 { Ok(()) } else { Err(errno()) }
}

/// Whether a child of this process can enter the cgroup whose
/// `cgroup.procs` is `procs`: the errno if a throwaway child could not.
pub(crate) fn probe_enter(procs: &OwnedFd) -> Result<(), i32> {
    // SAFETY: the child makes one system call on data that exists and
    // leaves with _exit; the parent waits for it.
    let pid = unsafe { libc::fork() };
    if pid < 0 {
        return Err(errno());
    }
    if pid == 0 {
        let code = join_cgroup(procs).err().unwrap_or(0);
        // SAFETY: leave without running any destructor.
        unsafe { libc::_exit(code) }
    }
    let mut status = 0;
    // SAFETY: waitpid writes one int on this frame; retried when a signal
    // interrupts it.
    while unsafe { libc::waitpid(pid, &raw mut status, 0) } < 0 {
        match errno() {
            libc::EINTR => {}
            e => return Err(e),
        }
    }
    match (libc::WIFEXITED(status), libc::WEXITSTATUS(status)) {
        (true, 0) => Ok(()),
        (true, errno) => Err(errno),
        _ => Err(libc::EIO),
    }
}

/// The child's side of the proxy listeners: their ports, its end of the
/// socket pair, and a control buffer, all allocated in the parent; with
/// transparent egress also the routes.
pub(crate) struct Bridge {
    pub(crate) ports: Vec<u16>,
    pub(crate) socket: OwnedFd,
    pub(crate) control: Vec<u8>,
    /// Transparent egress: the last port is the transparent listener's,
    /// and the DNS socket follows.
    pub(crate) routes: Option<Routes>,
}

/// The routes of a run with transparent egress, as netlink messages the
/// parent encoded, and a buffer for the acknowledgements. In each family
/// every address is local, so a query to any nameserver reaches the run's
/// DNS socket, and the run addresses are unreachable, so a datagram to a
/// named host fails at once. TCP needs no route: the supervisor performs
/// each connect to a loopback listener.
pub(crate) struct Routes {
    v4: [Vec<u8>; 2],
    v6: [Vec<u8>; 2],
    ack: Vec<u8>,
}

/// `RTM_NEWROUTE`.
#[cfg(feature = "proxy")]
const RTM_NEWROUTE: u16 = 24;
/// The local routing table (`RT_TABLE_LOCAL`).
#[cfg(feature = "proxy")]
const RT_TABLE_LOCAL: u8 = 255;
/// `RTPROT_BOOT`, `RT_SCOPE_HOST`, `RTN_LOCAL`, `RTN_UNREACHABLE`.
#[cfg(feature = "proxy")]
const RTPROT_BOOT: u8 = 3;
#[cfg(feature = "proxy")]
const RT_SCOPE_HOST: u8 = 254;
#[cfg(feature = "proxy")]
const RTN_LOCAL: u8 = 2;
#[cfg(feature = "proxy")]
const RTN_UNREACHABLE: u8 = 7;
/// `RTA_DST`, `RTA_OIF`.
#[cfg(feature = "proxy")]
const RTA_DST: u16 = 1;
#[cfg(feature = "proxy")]
const RTA_OIF: u16 = 4;
/// The loopback interface's index in a new network namespace.
#[cfg(feature = "proxy")]
const LO_INDEX: u32 = 1;

/// The netlink message that adds a route to the local table of the calling
/// process's network namespace: a header, a `struct rtmsg` and one
/// attribute. Without `unreachable`, `ip route add local default dev lo` in
/// `family`; with it, `ip route add unreachable <address>/<length>`.
#[cfg(feature = "proxy")]
fn route_message(family: c_int, unreachable: Option<(&[u8], u8)>) -> Vec<u8> {
    let oif = LO_INDEX.to_ne_bytes();
    let (length, scope, kind, attribute, value) = match unreachable {
        None => (0, RT_SCOPE_HOST, RTN_LOCAL, RTA_OIF, &oif[..]),
        Some((address, length)) => (length, 0, RTN_UNREACHABLE, RTA_DST, address),
    };
    let size = 28 + 4 + value.len();
    let mut m = Vec::with_capacity(size);
    m.extend_from_slice(&(size as u32).to_ne_bytes());
    m.extend_from_slice(&RTM_NEWROUTE.to_ne_bytes());
    let flags = libc::NLM_F_REQUEST | libc::NLM_F_ACK | libc::NLM_F_EXCL | libc::NLM_F_CREATE;
    m.extend_from_slice(&(flags as u16).to_ne_bytes());
    m.extend_from_slice(&1u32.to_ne_bytes());
    m.extend_from_slice(&0u32.to_ne_bytes());
    m.extend_from_slice(&[
        family as u8,
        length,
        0,
        0,
        RT_TABLE_LOCAL,
        RTPROT_BOOT,
        scope,
        kind,
    ]);
    m.extend_from_slice(&0u32.to_ne_bytes());
    m.extend_from_slice(&(4 + value.len() as u16).to_ne_bytes());
    m.extend_from_slice(&attribute.to_ne_bytes());
    m.extend_from_slice(value);
    m
}

#[cfg(feature = "proxy")]
impl Routes {
    /// The routes for run addresses in `v4` and `v6` (network and length).
    pub(crate) fn new(v4: (std::net::Ipv4Addr, u8), v6: (std::net::Ipv6Addr, u8)) -> Routes {
        Routes {
            v4: [
                route_message(libc::AF_INET, None),
                route_message(libc::AF_INET, Some((&v4.0.octets(), v4.1))),
            ],
            v6: [
                route_message(libc::AF_INET6, None),
                route_message(libc::AF_INET6, Some((&v6.0.octets(), v6.1))),
            ],
            ack: vec![0; 256],
        }
    }
}

/// The netlink acknowledgement's error (`0` for success), from the bytes
/// the kernel answered: a header of type `NLMSG_ERROR`, then the error.
fn netlink_ack(ack: &[u8]) -> Result<(), i32> {
    let field = |at: usize| -> Option<[u8; 4]> { ack.get(at..at + 4)?.try_into().ok() };
    let (Some(_), Some(kind), Some(error)) = (field(0), ack.get(4..6), field(16)) else {
        return Err(libc::EPROTO);
    };
    if u16::from_ne_bytes([kind[0], kind[1]]) != libc::NLMSG_ERROR as u16 {
        return Err(libc::EPROTO);
    }
    match i32::from_ne_bytes(error) {
        0 => Ok(()),
        e => Err(-e),
    }
}

impl Bridge {
    /// The hand-over of listeners on `ports`, with the child's end `socket`;
    /// with `routes`, the last of them is the transparent listener, and the
    /// DNS socket follows.
    #[cfg(feature = "proxy")]
    pub(crate) fn new(ports: Vec<u16>, socket: OwnedFd, routes: Option<Routes>) -> Bridge {
        // SAFETY: CMSG_SPACE only computes a size.
        let space = unsafe { libc::CMSG_SPACE(std::mem::size_of::<c_int>() as u32) } as usize;
        Bridge {
            ports,
            socket,
            control: vec![0; space],
            routes,
        }
    }

    /// Adds the routes `messages` encode, checking each acknowledgement in
    /// the buffer the parent allocated.
    fn add_routes(messages: &[Vec<u8>], ack: &mut [u8]) -> Result<(), i32> {
        let raw = libc::SOCK_RAW | libc::SOCK_CLOEXEC;
        // SAFETY: socket with integer arguments.
        let nl = unsafe { libc::socket(libc::AF_NETLINK, raw, libc::NETLINK_ROUTE) };
        if nl < 0 {
            return Err(errno());
        }
        let mut result = Ok(());
        for message in messages {
            // SAFETY: send and recv on the socket just created, with
            // buffers the parent allocated.
            result = unsafe {
                if libc::send(nl, message.as_ptr().cast(), message.len(), 0) < 0 {
                    Err(errno())
                } else {
                    let got = libc::recv(nl, ack.as_mut_ptr().cast(), ack.len(), 0);
                    if got < 0 {
                        Err(errno())
                    } else {
                        netlink_ack(&ack[..got as usize])
                    }
                }
            };
            if result.is_err() {
                break;
            }
        }
        // SAFETY: closing the socket this function created.
        unsafe { libc::close(nl) };
        result
    }

    /// A socket of `kind` bound to `ip:port`; an IPv6 one serves IPv4 too,
    /// whatever `net.ipv6.bindv6only` says.
    fn bound(kind: c_int, ip: std::net::IpAddr, port: u16) -> Result<c_int, i32> {
        let family = match ip {
            std::net::IpAddr::V4(_) => libc::AF_INET,
            std::net::IpAddr::V6(_) => libc::AF_INET6,
        };
        // SAFETY: socket with integer arguments.
        let s = unsafe { libc::socket(family, kind | libc::SOCK_CLOEXEC, 0) };
        if s < 0 {
            return Err(errno());
        }
        // SAFETY: setsockopt and bind read an int and an address of its
        // size on this frame, on the socket just created.
        let rc = unsafe {
            match ip {
                std::net::IpAddr::V4(ip) => {
                    let addr = libc::sockaddr_in {
                        sin_family: libc::AF_INET as libc::sa_family_t,
                        sin_port: port.to_be(),
                        sin_addr: libc::in_addr {
                            s_addr: u32::from(ip).to_be(),
                        },
                        sin_zero: [0; 8],
                    };
                    libc::bind(
                        s,
                        (&raw const addr).cast(),
                        std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
                    )
                }
                std::net::IpAddr::V6(ip) => {
                    let off: c_int = 0;
                    let mut addr: libc::sockaddr_in6 = std::mem::zeroed();
                    addr.sin6_family = libc::AF_INET6 as libc::sa_family_t;
                    addr.sin6_port = port.to_be();
                    addr.sin6_addr.s6_addr = ip.octets();
                    let rc = libc::setsockopt(
                        s,
                        libc::IPPROTO_IPV6,
                        libc::IPV6_V6ONLY,
                        (&raw const off).cast(),
                        std::mem::size_of::<c_int>() as libc::socklen_t,
                    );
                    if rc == 0 {
                        libc::bind(
                            s,
                            (&raw const addr).cast(),
                            std::mem::size_of::<libc::sockaddr_in6>() as libc::socklen_t,
                        )
                    } else {
                        rc
                    }
                }
            }
        };
        if rc == 0 {
            return Ok(s);
        }
        let e = errno();
        // SAFETY: closing the socket this function created.
        unsafe { libc::close(s) };
        Err(e)
    }

    /// Sends the parent the socket `s` and closes it here: the parent has
    /// its own copy.
    fn hand_over(&mut self, s: c_int) -> Result<(), i32> {
        let sent = send(self.socket.as_raw_fd(), &[1], &[s], &mut self.control);
        // SAFETY: closing a socket the caller created.
        unsafe { libc::close(s) };
        sent
    }

    /// Listens on `s` and hands it over.
    fn listen(&mut self, s: c_int) -> Result<(), i32> {
        // SAFETY: listen with integer arguments, on a socket just bound.
        if unsafe { libc::listen(s, 128) } != 0 {
            let e = errno();
            // SAFETY: closing a socket the caller created.
            unsafe { libc::close(s) };
            return Err(e);
        }
        self.hand_over(s)
    }

    /// In the child's new network namespace: brings `lo` up, then listens
    /// on `127.0.0.1` at each port and sends each listener to the parent.
    /// With transparent egress it adds the routes first, the last listener
    /// serves IPv6 too, and the DNS socket follows. Where the kernel has no
    /// IPv6 the run keeps to IPv4 (the DNS socket's family tells the
    /// parent); nothing else is reachable either way.
    fn open(&mut self) -> Result<(), i32> {
        let datagram = libc::SOCK_DGRAM | libc::SOCK_CLOEXEC;
        // SAFETY: socket with integer arguments.
        let control = unsafe { libc::socket(libc::AF_INET, datagram, 0) };
        if control < 0 {
            return Err(errno());
        }
        // SAFETY: an all-zero ifreq is valid; the name fits.
        let mut ifr: libc::ifreq = unsafe { std::mem::zeroed() };
        for (dst, src) in ifr.ifr_name.iter_mut().zip(b"lo") {
            *dst = *src as libc::c_char;
        }
        // SAFETY: SIOCGIFFLAGS and SIOCSIFFLAGS read and write the ifreq on
        // our stack; the flags field is the union member they use.
        let up = unsafe {
            let got = libc::ioctl(control, libc::SIOCGIFFLAGS as _, &raw mut ifr);
            if got == 0 {
                ifr.ifr_ifru.ifru_flags |= libc::IFF_UP as libc::c_short;
                libc::ioctl(control, libc::SIOCSIFFLAGS as _, &raw const ifr)
            } else {
                got
            }
        };
        let up = if up == 0 { Ok(()) } else { Err(errno()) };
        // SAFETY: closing the socket this function created.
        unsafe { libc::close(control) };
        up?;
        use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
        let v6 = match &mut self.routes {
            Some(routes) => {
                Bridge::add_routes(&routes.v4, &mut routes.ack)?;
                Some(Bridge::add_routes(&routes.v6, &mut routes.ack).is_ok())
            }
            None => None,
        };
        let (localhost, any) = (IpAddr::V4(Ipv4Addr::LOCALHOST), Ipv6Addr::UNSPECIFIED);
        let last = self.ports.len().saturating_sub(1);
        for i in 0..self.ports.len() {
            let (port, stream) = (self.ports[i], libc::SOCK_STREAM);
            let s = if v6.is_some() && i == last {
                Bridge::bound(stream, any.into(), port)
                    .or_else(|_| Bridge::bound(stream, localhost, port))?
            } else {
                Bridge::bound(stream, localhost, port)?
            };
            self.listen(s)?;
        }
        if let Some(v6) = v6 {
            let (kind, any4) = (libc::SOCK_DGRAM, IpAddr::V4(Ipv4Addr::UNSPECIFIED));
            let s = match v6.then(|| Bridge::bound(kind, any.into(), 53)) {
                Some(Ok(s)) => s,
                _ => Bridge::bound(kind, any4, 53)?,
            };
            self.hand_over(s)?;
        }
        Ok(())
    }
}

/// The child's side of the run's supervisor: the notifying filter, its end
/// of the socket pair, whether exec is supervised (`Exec::Never`), whether
/// the network is, and a control buffer for the listener and the exec
/// sentinel, all allocated in the parent.
pub(crate) struct Notify {
    pub(crate) filter: Vec<Insn>,
    pub(crate) socket: OwnedFd,
    pub(crate) control: Vec<u8>,
    /// The plan supervises exec: the child makes the exec sentinel, and a
    /// refused listener fails the spawn (no filter without the exec rules).
    pub(crate) exec: bool,
    /// The plan supervises the network or signals: a refused listener fails
    /// the spawn, and the child waits for the supervisor to confirm that it
    /// can take the child's descriptors and read its memory before the
    /// exec.
    pub(crate) confirm: bool,
}

impl Notify {
    /// The hand-over for `filter`, with the child's end `socket`.
    pub(crate) fn new(filter: Vec<Insn>, socket: OwnedFd, exec: bool, confirm: bool) -> Notify {
        // SAFETY: CMSG_SPACE only computes a size.
        let space = unsafe { libc::CMSG_SPACE(2 * std::mem::size_of::<c_int>() as u32) } as usize;
        Notify {
            filter,
            socket,
            control: vec![0; space],
            exec,
            confirm,
        }
    }
}

/// The hand-over message: `1`, the child's pid and the address of this
/// message's first byte in the child (little-endian), with the listener
/// (and the exec sentinel) attached; or `0` and the errno of a refused
/// listener.
const HAND_OVER_LEN: usize = 13;

/// Installs `filter` with a listener, waiting killably once a call is
/// received where the kernel offers it (Linux 5.19), else without.
fn install_listener(filter: &mut [Insn]) -> Result<c_int, i32> {
    let flags = libc::SECCOMP_FILTER_FLAG_NEW_LISTENER;
    match install_filter(filter, flags | libc::SECCOMP_FILTER_FLAG_WAIT_KILLABLE_RECV) {
        Err(libc::EINVAL) => install_filter(filter, flags),
        other => other,
    }
}

/// Waits for the supervisor's confirmation (network or signals): `1`, or `0` and
/// the errno with which taking a descriptor or reading memory failed.
fn confirmed(socket: c_int) -> Result<(), i32> {
    let mut answer = [0u8; 5];
    // SAFETY: recv into five bytes on this frame.
    let n = unsafe { libc::recv(socket, answer.as_mut_ptr().cast(), answer.len(), 0) };
    match (n, answer[0]) {
        (5, 1) => Ok(()),
        (5, 0) => Err(i32::from_le_bytes([
            answer[1], answer[2], answer[3], answer[4],
        ])),
        (n, _) if n < 0 => Err(errno()),
        _ => Err(libc::EPROTO),
    }
}

/// Why the calling process could not be restricted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RestrictFailure {
    /// `PR_SET_NO_NEW_PRIVS` failed with this errno.
    NoNewPrivs(i32),
    /// `seccomp` failed with this errno.
    Filter(i32),
    /// This thread could not be synchronised (it has a filter the calling
    /// thread lacks); no thread was changed.
    Thread(i32),
}

/// Sets `no_new_privs` and installs `filter` on every thread of the calling
/// process at once (`SECCOMP_FILTER_FLAG_TSYNC`): all or none.
pub(crate) fn restrict_self(filter: &mut [Insn]) -> Result<(), RestrictFailure> {
    // SAFETY: prctl with integer arguments only.
    if unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) } != 0 {
        return Err(RestrictFailure::NoNewPrivs(errno()));
    }
    match install_filter(filter, libc::SECCOMP_FILTER_FLAG_TSYNC) {
        Ok(0) => Ok(()),
        Ok(tid) => Err(RestrictFailure::Thread(tid)),
        Err(e) => Err(RestrictFailure::Filter(e)),
    }
}

/// `seccomp(SET_MODE_FILTER, flags, filter)`: the listener descriptor with
/// `SECCOMP_FILTER_FLAG_NEW_LISTENER`, else 0.
fn install_filter(filter: &mut [Insn], flags: libc::c_ulong) -> Result<c_int, i32> {
    let prog = libc::sock_fprog {
        len: u16::try_from(filter.len()).map_err(|_| libc::E2BIG)?,
        filter: filter.as_mut_ptr().cast(),
    };
    // SAFETY: `Insn` has the layout of `struct sock_filter` (checked by a
    // test); prog points to the parent's buffer for the whole call.
    let rc = unsafe {
        libc::syscall(
            libc::SYS_seccomp,
            libc::SECCOMP_SET_MODE_FILTER,
            flags,
            &raw const prog,
        )
    };
    if rc < 0 {
        Err(errno())
    } else {
        Ok(c_int::try_from(rc).unwrap_or(-1))
    }
}

/// Sends `bytes` on `socket`, with descriptors `fds` attached (at most as
/// many as `control` was sized for). System calls only; `control` was
/// allocated in the parent.
fn send(socket: c_int, bytes: &[u8], fds: &[c_int], control: &mut [u8]) -> Result<(), i32> {
    let mut iov = libc::iovec {
        iov_base: bytes.as_ptr().cast_mut().cast(),
        iov_len: bytes.len(),
    };
    // SAFETY: a zeroed msghdr is a valid empty message.
    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_iov = &raw mut iov;
    msg.msg_iovlen = 1;
    if !fds.is_empty() {
        let data = std::mem::size_of_val(fds) as u32;
        // SAFETY: CMSG_SPACE only computes a size.
        let space = unsafe { libc::CMSG_SPACE(data) } as usize;
        if space > control.len() {
            return Err(libc::EINVAL);
        }
        msg.msg_control = control.as_mut_ptr().cast();
        msg.msg_controllen = space as _;
        // SAFETY: the control buffer holds CMSG_SPACE(size of fds) bytes
        // (checked above), so the first header and its data fit.
        unsafe {
            let header = libc::CMSG_FIRSTHDR(&raw const msg);
            (*header).cmsg_level = libc::SOL_SOCKET;
            (*header).cmsg_type = libc::SCM_RIGHTS;
            (*header).cmsg_len = libc::CMSG_LEN(data) as _;
            let out = libc::CMSG_DATA(header).cast::<c_int>();
            for (i, &fd) in fds.iter().enumerate() {
                std::ptr::write_unaligned(out.add(i), fd);
            }
        }
    }
    // SAFETY: msg and everything it points to live on this frame or in the
    // parent's buffers for the whole call.
    let rc = unsafe { libc::sendmsg(socket, &raw const msg, libc::MSG_NOSIGNAL) };
    if rc < 0 { Err(errno()) } else { Ok(()) }
}

fn write_file(path: &CStr, data: &[u8]) -> Result<(), i32> {
    // SAFETY: open, write and close on a NUL-terminated path and a buffer
    // the parent allocated.
    unsafe {
        let fd = libc::open(path.as_ptr(), libc::O_WRONLY | libc::O_CLOEXEC);
        if fd < 0 {
            return Err(errno());
        }
        let n = libc::write(fd, data.as_ptr().cast(), data.len());
        let e = errno();
        libc::close(fd);
        if usize::try_from(n).ok() != Some(data.len()) {
            return Err(if n < 0 { e } else { libc::EIO });
        }
    }
    Ok(())
}

fn mount(
    source: Option<&CStr>,
    target: &CStr,
    fstype: Option<&CStr>,
    flags: c_ulong,
    data: Option<&CStr>,
) -> Result<(), i32> {
    let p = |c: Option<&CStr>| c.map_or(std::ptr::null(), CStr::as_ptr);
    // SAFETY: every pointer is a NUL-terminated string or NULL.
    let rc = unsafe { libc::mount(p(source), target.as_ptr(), p(fstype), flags, p(data).cast()) };
    check_int(rc)
}

fn prctl(option: c_int, arg: c_ulong) -> Result<c_int, i32> {
    // SAFETY: prctl with integer arguments.
    let rc = unsafe { libc::prctl(option, arg, 0 as c_ulong, 0 as c_ulong, 0 as c_ulong) };
    if rc < 0 { Err(errno()) } else { Ok(rc) }
}

/// `struct __user_cap_header_struct`.
#[repr(C)]
struct CapHeader {
    version: u32,
    pid: c_int,
}

/// `struct __user_cap_data_struct`.
#[repr(C)]
#[derive(Clone, Copy)]
struct CapData {
    effective: u32,
    permitted: u32,
    inheritable: u32,
}

const CAP_VERSION_3: u32 = 0x2008_0522;

/// Empties the effective, permitted and inheritable sets and the ambient
/// set; with `bounding`, also the bounding set (needs `CAP_SETPCAP`).
fn drop_capabilities(bounding: bool) -> Result<(), i32> {
    if bounding {
        for cap in 0..64 {
            match prctl(libc::PR_CAPBSET_DROP, cap) {
                Ok(_) => {}
                Err(libc::EINVAL) => break,
                Err(e) => return Err(e),
            }
        }
    }
    match prctl(
        libc::PR_CAP_AMBIENT,
        libc::PR_CAP_AMBIENT_CLEAR_ALL as c_ulong,
    ) {
        Ok(_) | Err(libc::EINVAL) => {}
        Err(e) => return Err(e),
    }
    let header = CapHeader {
        version: CAP_VERSION_3,
        pid: 0,
    };
    let data = [CapData {
        effective: 0,
        permitted: 0,
        inheritable: 0,
    }; 2];
    // SAFETY: a version-3 header and two data structs, as capset expects.
    let rc = unsafe { libc::syscall(libc::SYS_capset, &raw const header, data.as_ptr()) };
    check(rc).map(drop)
}

/// The effective, permitted and bounding capability sets of the caller.
pub(crate) fn capabilities() -> (u64, u64, u64) {
    let mut header = CapHeader {
        version: CAP_VERSION_3,
        pid: 0,
    };
    let mut data = [CapData {
        effective: 0,
        permitted: 0,
        inheritable: 0,
    }; 2];
    // SAFETY: a version-3 header and room for two data structs.
    unsafe { libc::syscall(libc::SYS_capget, &raw mut header, data.as_mut_ptr()) };
    let join = |lo: u32, hi: u32| u64::from(lo) | (u64::from(hi) << 32);
    let mut bounding = 0u64;
    for cap in 0..64 {
        match prctl(libc::PR_CAPBSET_READ, cap) {
            Ok(1) => bounding |= 1 << cap,
            Ok(_) => {}
            Err(_) => break,
        }
    }
    (
        join(data[0].effective, data[1].effective),
        join(data[0].permitted, data[1].permitted),
        bounding,
    )
}

/// `close_range(first, last, flags)`.
fn close_range(first: u32, last: u32, flags: u32) -> c_long {
    // SAFETY: a system call with integer arguments.
    unsafe { libc::syscall(libc::SYS_close_range, first, last, flags) }
}

/// Marks every descriptor >= 3 close-on-exec except `keep` (sorted), and
/// clears the flag on `keep`, so they stay open across the exec.
fn mark_fds(keep: &[c_int]) -> Result<(), i32> {
    mark_others(keep)?;
    for &fd in keep {
        // SAFETY: fcntl on an integer descriptor.
        check_int(unsafe { libc::fcntl(fd, libc::F_SETFD, 0) })?;
    }
    Ok(())
}

/// Marks every descriptor >= 3 close-on-exec except `keep`, with
/// `close_range`; where the kernel lacks it, with `fcntl` up to the
/// open-files limit.
fn mark_others(keep: &[c_int]) -> Result<(), i32> {
    const CLOSE_RANGE_CLOEXEC: u32 = 1 << 2;
    let mut first: u32 = 3;
    let mut ranges_ok = true;
    for &fd in keep.iter().chain(std::iter::once(&-1)) {
        let last = if fd < 0 {
            u32::MAX
        } else {
            match u32::try_from(fd) {
                Ok(fd) if fd >= first => fd - 1,
                Ok(fd) => {
                    first = first.max(fd + 1);
                    continue;
                }
                Err(_) => continue,
            }
        };
        if last >= first && close_range(first, last, CLOSE_RANGE_CLOEXEC) != 0 {
            ranges_ok = false;
            break;
        }
        if fd >= 0 {
            first = u32::try_from(fd).unwrap_or(u32::MAX).saturating_add(1);
        }
    }
    if ranges_ok {
        return Ok(());
    }
    #[allow(clippy::unnecessary_cast)]
    let max = getrlimit(libc::RLIMIT_NOFILE as c_int).map_or(1024, |(soft, _)| soft.min(1 << 20));
    for fd in 3..c_int::try_from(max).unwrap_or(c_int::MAX) {
        if keep.contains(&fd) {
            continue;
        }
        // SAFETY: fcntl on an integer descriptor.
        if unsafe { libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) } != 0 {
            match errno() {
                libc::EBADF => {}
                e => return Err(e),
            }
        }
    }
    Ok(())
}

/// `fork` as the raw system call: the C library's runs `atfork` handlers,
/// which may take locks a thread of the parent held. Every argument but
/// the exit signal is zero, so the order of the others (which differs by
/// architecture) does not matter.
fn raw_fork() -> Result<libc::pid_t, i32> {
    let flags = c_long::from(libc::SIGCHLD);
    // SAFETY: clone without a new stack, like fork; the child continues on
    // a copy of this stack.
    let rc = unsafe { libc::syscall(libc::SYS_clone, flags, 0, 0, 0, 0) };
    Ok(libc::pid_t::try_from(check(rc)?).unwrap_or(0))
}

/// Closes every descriptor but those in `keep` (negative: none).
fn close_all_but(keep: [c_int; 3]) {
    let mut sorted = keep;
    sorted.sort_unstable();
    let kept = |fd: c_int| keep.contains(&fd);
    // The ranges between the kept descriptors.
    let mut done = true;
    let mut from = 0u32;
    for fd in sorted {
        if let Ok(fd) = u32::try_from(fd) {
            if fd > from {
                done &= close_range(from, fd - 1, 0) == 0;
            }
            from = from.max(fd + 1);
        }
    }
    done &= close_range(from, u32::MAX, 0) == 0;
    if !done {
        let max =
            getrlimit(libc::RLIMIT_NOFILE as c_int).map_or(1024, |(soft, _)| soft.min(1 << 20));
        for fd in 0..c_int::try_from(max).unwrap_or(c_int::MAX) {
            if !kept(fd) {
                // SAFETY: close on an integer descriptor.
                unsafe { libc::close(fd) };
            }
        }
    }
}

/// The calling process's pid as `/proc` (the caller's PID namespace) names
/// it, from the `/proc/self` link.
fn proc_self_pid() -> Result<libc::pid_t, i32> {
    let mut buf = [0u8; 16];
    // SAFETY: readlinkat writes at most `buf.len()` bytes into `buf`.
    let n = unsafe {
        libc::readlinkat(
            libc::AT_FDCWD,
            c"/proc/self".as_ptr(),
            buf.as_mut_ptr().cast(),
            buf.len(),
        )
    };
    let n = usize::try_from(n).map_err(|_| errno())?;
    let mut pid: libc::pid_t = 0;
    for &b in buf.get(..n).ok_or(libc::EPROTO)? {
        if !b.is_ascii_digit() {
            return Err(libc::EPROTO);
        }
        pid = pid
            .checked_mul(10)
            .and_then(|p| p.checked_add(libc::pid_t::from(b - b'0')))
            .ok_or(libc::EPROTO)?;
    }
    if n == 0 || pid == 0 {
        return Err(libc::EPROTO);
    }
    Ok(pid)
}

/// Tier T1, right after `unshare`: the calling process (the spawned child)
/// stays outside the namespace and waits; its child is the namespace's
/// init, which reaps; the init's child returns here and runs the rest of
/// the sequence and the program. When the program exits, the init reports
/// its wait status through a pipe, and the waiter exits as the program
/// did. The init stays while any process of the run is left, until the
/// caller ends the run (it kills the session, the init with it) or exits
/// (the init watches it through a process file descriptor): its exit
/// kills every process left in the namespace. Where the caller cannot be
/// watched, the init dies with the waiter, ending the run with the
/// program; where it can, a killed waiter takes the program with it, as a
/// killed child would be gone without the namespace. Neither the waiter nor
/// the init ever returns; a failure before the program's process exists is
/// returned by the init (std reports it to the parent), and the waiter,
/// finding no status, kills itself. System calls only.
fn enter_pid_namespace(caller: libc::pid_t, forward: bool) -> Result<(), i32> {
    // SAFETY: pidfd_open with integers; -1 where it is refused.
    let watch = unsafe { libc::syscall(libc::SYS_pidfd_open, c_long::from(caller), 0) } as c_int;
    // Still the caller's child: the descriptor is the caller's, not a
    // process that took its pid.
    // SAFETY: getppid takes nothing.
    if watch >= 0 && unsafe { libc::getppid() } != caller {
        return Err(libc::ESRCH);
    }
    let mut ends = [-1 as c_int; 2];
    // SAFETY: pipe2 fills two descriptors on this frame.
    check_int(unsafe { libc::pipe2(ends.as_mut_ptr(), libc::O_CLOEXEC) })?;
    let [read, write] = ends;
    // Signals the waiter passes on, from the waiter to the init.
    let mut passed = [-1 as c_int; 2];
    if forward {
        // SAFETY: pipe2 fills two descriptors on this frame.
        check_int(unsafe { libc::pipe2(passed.as_mut_ptr(), libc::O_CLOEXEC) })?;
    }
    let [forwarded, forward] = passed;
    if raw_fork()? > 0 {
        waiter(read, forward)
    }
    // The init: without a watch on the caller, killed with the waiter; a
    // waiter already gone (its end of the pipe closed) fails the spawn.
    if watch < 0 {
        prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL as c_ulong)?;
    }
    let mut alive = libc::pollfd {
        fd: write,
        events: 0,
        revents: 0,
    };
    // SAFETY: poll reads and writes one struct on this frame.
    if unsafe { libc::poll(&raw mut alive, 1, 0) } != 0 {
        return Err(libc::ESRCH);
    }
    // SAFETY: closing descriptors this sequence created.
    unsafe {
        libc::close(read);
        if forward >= 0 {
            libc::close(forward);
        }
    }
    let program = raw_fork()?;
    if program > 0 {
        init(write, program, watch, forwarded)
    }
    // SAFETY: closing descriptors this sequence created.
    unsafe {
        libc::close(write);
        for fd in [watch, forwarded] {
            if fd >= 0 {
                libc::close(fd);
            }
        }
    }
    Ok(())
}

/// Makes the terminal on standard input the session's controlling one.
fn controlling_terminal() -> Result<(), i32> {
    // The request type is `c_ulong` on glibc and `c_int` on musl.
    #[allow(clippy::useless_conversion, clippy::unnecessary_cast)]
    // SAFETY: TIOCSCTTY takes an integer argument.
    let rc = unsafe { libc::ioctl(0, libc::TIOCSCTTY as _, 0) };
    check_int(rc)
}

/// The waiter's end of the pipe to the init (negative: signals are not
/// passed on).
static PASS_ON: std::sync::atomic::AtomicI32 = std::sync::atomic::AtomicI32::new(-1);

/// The waiter's handler: hands the signal to the init, which sends it to
/// the program's group. Only `write`, which is async-signal-safe.
extern "C" fn pass_on(sig: c_int) {
    let fd = PASS_ON.load(std::sync::atomic::Ordering::Relaxed);
    let byte = u8::try_from(sig).unwrap_or(0);
    if fd >= 0 && byte > 0 {
        // SAFETY: write one byte from this frame.
        unsafe { libc::write(fd, (&raw const byte).cast(), 1) };
    }
}

/// Does nothing: `SIGCHLD` only has to interrupt the init's `ppoll`.
extern "C" fn on_child(_: c_int) {}

/// The namespace's init: reaps every process the namespace hands it, and
/// once `program` exited writes its wait status to `report`; it kills the
/// program when the waiter, at the other end, is gone before that. It exits
/// when no process is left, when the caller (`watch`, a process file
/// descriptor) exits, or, without `watch`, right after the report.
fn init(report: c_int, program: libc::pid_t, watch: c_int, mut forwarded: c_int) -> ! {
    close_all_but([report, watch, forwarded]);
    // `SIGCHLD` is blocked except inside `ppoll`, so an exit between the
    // reaping and the wait is never missed.
    // SAFETY: an all-zero sigaction is a valid value to fill in.
    let mut wake: libc::sigaction = unsafe { std::mem::zeroed() };
    wake.sa_sigaction = on_child as extern "C" fn(c_int) as usize;
    let chld: u64 = 1 << (libc::SIGCHLD - 1);
    let none: u64 = 0;
    // SAFETY: sigaction and rt_sigprocmask read values on this frame.
    unsafe {
        libc::sigaction(libc::SIGCHLD, &raw const wake, std::ptr::null_mut());
        libc::syscall(
            libc::SYS_rt_sigprocmask,
            libc::SIG_BLOCK,
            &raw const chld,
            std::ptr::null_mut::<u64>(),
            8usize,
        );
    }
    let mut reported = false;
    loop {
        loop {
            let mut got: c_int = 0;
            // SAFETY: wait4 writes one int on this frame.
            let pid = unsafe { libc::wait4(-1, &raw mut got, libc::WNOHANG, std::ptr::null_mut()) };
            if pid == program && !reported {
                let bytes = got.to_ne_bytes();
                // SAFETY: write four bytes from this frame.
                unsafe { libc::write(report, bytes.as_ptr().cast(), bytes.len()) };
                reported = true;
            } else if pid == 0 {
                break;
            } else if pid < 0 && errno() != libc::EINTR {
                // No process left (`ECHILD`).
                // SAFETY: leave without running any destructor.
                unsafe { libc::_exit(0) }
            }
        }
        if reported && watch < 0 {
            // SAFETY: leave without running any destructor.
            unsafe { libc::_exit(0) }
        }
        // The report's pipe reports an error once nobody can read it.
        let waiter = if reported { -1 } else { report };
        let mut fds = [
            (watch, libc::POLLIN),
            (forwarded, libc::POLLIN),
            (waiter, 0),
        ]
        .map(|(fd, events)| libc::pollfd {
            fd,
            events,
            revents: 0,
        });
        // SAFETY: ppoll reads three structs (ignored for a negative
        // descriptor) and a signal mask on this frame; no timeout.
        let n = unsafe {
            libc::syscall(
                libc::SYS_ppoll,
                fds.as_mut_ptr(),
                3 as c_ulong,
                std::ptr::null::<libc::timespec>(),
                &raw const none,
                8usize,
            )
        };
        if n > 0 && fds[0].revents != 0 {
            // The caller is gone: so is the run.
            // SAFETY: leave without running any destructor.
            unsafe { libc::_exit(0) }
        }
        if n > 0 && fds[2].revents != 0 {
            // Not reaped yet, so the pid is the program's.
            // SAFETY: kill takes integers.
            unsafe { libc::kill(program, libc::SIGKILL) };
            reported = true;
        }
        if n > 0 && fds[1].revents != 0 {
            let mut sigs = [0u8; 64];
            // SAFETY: read into a buffer on this frame.
            let got = unsafe { libc::read(forwarded, sigs.as_mut_ptr().cast(), sigs.len()) };
            match usize::try_from(got) {
                Ok(0) => forwarded = -1,
                Ok(got) => {
                    for &sig in &sigs[..got] {
                        let sig = c_int::from(sig);
                        // The program's group, as a signal to the waiter's
                        // group would have reached it without the
                        // namespace; the program alone once it left that.
                        // SAFETY: kill takes integers.
                        unsafe {
                            if libc::kill(-program, sig) != 0 {
                                libc::kill(program, sig);
                            }
                        }
                    }
                }
                Err(_) => {}
            }
        }
    }
}

/// The spawned child once the program runs in a PID namespace: waits for
/// the init's report and exits as the program did (by the same signal or
/// with the same code); without a report, by `SIGKILL`. Signals to the
/// process group (the terminal's, `killpg`) reach the program itself, so
/// the waiter ignores every signal it can; `SIGKILL` ends it, and the
/// program with it. When the program leads a group of its own (`forward` is
/// open), the waiter passes every signal it can catch on to the init
/// instead, which sends it to the program's group: `kill(child.id(), sig)`
/// reaches the program as without a namespace.
fn waiter(report: c_int, forward: c_int) -> ! {
    close_all_but([report, forward, -1]);
    PASS_ON.store(forward, std::sync::atomic::Ordering::Relaxed);
    for sig in 1..SIGNALS {
        if matches!(
            sig,
            libc::SIGKILL | libc::SIGSTOP | libc::SIGCHLD | libc::SIGCONT
        ) {
            continue;
        }
        // Faults the waiter itself would raise, and `SIGPIPE`, which a
        // write to a gone init raises, are not passed on.
        let own = matches!(
            sig,
            libc::SIGSEGV
                | libc::SIGBUS
                | libc::SIGFPE
                | libc::SIGILL
                | libc::SIGTRAP
                | libc::SIGSYS
                | libc::SIGPIPE
        );
        // SAFETY: an all-zero sigaction is a valid value to fill in.
        let mut action: libc::sigaction = unsafe { std::mem::zeroed() };
        action.sa_sigaction = if forward >= 0 && !own {
            action.sa_flags = libc::SA_RESTART;
            pass_on as extern "C" fn(c_int) as usize
        } else {
            libc::SIG_IGN
        };
        // SAFETY: sigaction reads a struct on this frame.
        unsafe { libc::sigaction(sig, &raw const action, std::ptr::null_mut()) };
    }
    let mut bytes = [0u8; 4];
    let mut got = 0;
    while got < bytes.len() {
        // SAFETY: read into the rest of the buffer on this frame.
        let n = unsafe { libc::read(report, bytes[got..].as_mut_ptr().cast(), bytes.len() - got) };
        match usize::try_from(n) {
            Ok(0) => break,
            Ok(n) => got += n,
            Err(_) if errno() == libc::EINTR => {}
            Err(_) => break,
        }
    }
    let status = c_int::from_ne_bytes(bytes);
    let (code, sig) = if got < bytes.len() {
        (1, libc::SIGKILL)
    } else if libc::WIFEXITED(status) {
        (libc::WEXITSTATUS(status), 0)
    } else {
        let sig = libc::WTERMSIG(status);
        (128 + sig, sig)
    };
    if sig > 0 {
        let none = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        // SAFETY: an all-zero sigaction is a valid value to fill in.
        let mut default: libc::sigaction = unsafe { std::mem::zeroed() };
        default.sa_sigaction = libc::SIG_DFL;
        let unblock: u64 = 1 << (sig - 1);
        // SAFETY: setrlimit, sigaction and rt_sigprocmask read values on
        // this frame; kill and getpid take integers. No core file: the
        // program's own was written (or not) as its limits said.
        unsafe {
            libc::setrlimit(libc::RLIMIT_CORE, &raw const none);
            libc::sigaction(sig, &raw const default, std::ptr::null_mut());
            libc::syscall(
                libc::SYS_rt_sigprocmask,
                libc::SIG_UNBLOCK,
                &raw const unblock,
                std::ptr::null_mut::<u64>(),
                8usize,
            );
            libc::kill(libc::getpid(), sig);
        }
    }
    // SAFETY: leave without running any destructor.
    unsafe { libc::_exit(code) }
}

impl ChildPlan {
    /// The child sequence: system calls only.
    fn run(&mut self) -> std::io::Result<()> {
        let fail =
            |step: u32, errno: i32| std::io::Error::from_raw_os_error(step_code(step, errno));
        // First, so everything the run allocates counts, its helpers too.
        if let Some(cgroup) = &self.cgroup {
            cgroup.enter().map_err(|e| fail(steps::CGROUP, e))?;
        }
        if self.session.fresh() {
            reset_ignored_signals().map_err(|e| fail(steps::SESSION, e))?;
        }
        // SAFETY: setsid and setpgid are system calls without pointers.
        let rc = unsafe {
            match self.session {
                Session::New => libc::setsid(),
                Session::Group => libc::setpgid(0, 0),
                Session::Keep => 0,
                Session::Lead if libc::getsid(0) == libc::getpid() => 0,
                Session::Lead | Session::Terminal => libc::setsid(),
            }
        };
        check_int(rc).map_err(|e| fail(steps::SESSION, e))?;
        // In a PID namespace this process waits outside it, in the session
        // or group it just started (where the run's end finds the
        // namespace's init); the program starts its own inside, below, and
        // takes the terminal there.
        let pid_namespace = self
            .isolate
            .as_ref()
            .is_some_and(|iso| iso.flags & libc::CLONE_NEWPID != 0);
        if self.session == Session::Terminal && !pid_namespace {
            controlling_terminal().map_err(|e| fail(steps::SESSION, e))?;
        }
        // In a PID namespace the program's parent is the namespace's init.
        let mut parent = self.parent;
        // The program's pid as the parent names it.
        let mut own_pid = None;
        let death = |parent: libc::pid_t| -> std::io::Result<()> {
            prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL as c_ulong)
                .map_err(|e| fail(steps::LIFETIME, e))?;
            // SAFETY: getppid takes no arguments.
            if unsafe { libc::getppid() } != parent {
                return Err(fail(steps::LIFETIME, libc::ESRCH));
            }
            Ok(())
        };
        death(parent)?;
        let t1 = self.isolate.is_some();
        if let Some(iso) = &mut self.isolate {
            // SAFETY: unshare with integer flags; the child is
            // single-threaded after fork.
            check_int(unsafe { libc::unshare(iso.flags) })
                .map_err(|e| fail(steps::NAMESPACES, e))?;
            write_file(c"/proc/self/setgroups", b"deny")
                .and_then(|()| write_file(c"/proc/self/uid_map", &iso.uid_map))
                .and_then(|()| write_file(c"/proc/self/gid_map", &iso.gid_map))
                .map_err(|e| fail(steps::ID_MAP, e))?;
            if pid_namespace {
                // The program leaves the waiter's group (below) unless it
                // keeps the caller's or leads the session already: then a
                // signal to the waiter is passed on to it.
                let forward = matches!(
                    self.session,
                    Session::New | Session::Group | Session::Terminal
                );
                enter_pid_namespace(parent, forward).map_err(|e| fail(steps::NAMESPACES, e))?;
                own_pid = Some(proc_self_pid().map_err(|e| fail(steps::NAMESPACES, e))?);
                parent = 1;
                if let Some(introduce) = &mut iso.introduce {
                    introduce.send();
                }
                // The program leads its session and group, as without one.
                // SAFETY: setsid and setpgid are system calls without
                // pointers.
                let rc = unsafe {
                    match self.session {
                        Session::Group => libc::setpgid(0, 0),
                        Session::Keep | Session::Lead => 0,
                        Session::New | Session::Terminal => libc::setsid(),
                    }
                };
                check_int(rc).map_err(|e| fail(steps::SESSION, e))?;
                if self.session == Session::Terminal {
                    controlling_terminal().map_err(|e| fail(steps::SESSION, e))?;
                }
            }
            mount(None, c"/", None, libc::MS_REC | libc::MS_PRIVATE, None)
                .map_err(|e| fail(steps::MOUNTS, e))?;
            for m in iso.mounts.iter() {
                match make(m) {
                    // A removed cover's name may be gone or taken by
                    // another file or link: nothing is left to cover.
                    Err(libc::ENOENT | libc::ESTALE | libc::ELOOP) if m.removed() => {}
                    Err(libc::ENOENT) if m.optional().is_some() => {
                        return Err(fail(steps::MOUNTS, libc::ESTALE));
                    }
                    r => r.map_err(|e| fail(steps::MOUNTS, e))?,
                }
            }
        }
        // The proxy listeners, while the namespace's capabilities allow
        // bringing up its loopback.
        if let Some(bridge) = &mut self.bridge {
            bridge.open().map_err(|e| fail(steps::LISTENER, e))?;
        }
        drop_capabilities(t1).map_err(|e| fail(steps::CAPABILITIES, e))?;
        // A new user namespace grants capabilities, which clears the death
        // signal; set it again.
        if t1 {
            death(parent)?;
        }
        for &(resource, soft, hard) in &self.limits {
            let limit = libc::rlimit {
                rlim_cur: soft,
                rlim_max: hard,
            };
            #[allow(clippy::useless_conversion, clippy::unnecessary_cast)]
            // SAFETY: setrlimit with a struct on our stack. The resource
            // type is `u32` on glibc and `i32` on musl.
            let rc = unsafe { libc::setrlimit(resource as _, &raw const limit) };
            check_int(rc).map_err(|e| fail(steps::RLIMIT, e))?;
        }
        mark_fds(&self.keep).map_err(|e| fail(steps::FDS, e))?;
        prctl(libc::PR_SET_NO_NEW_PRIVS, 1).map_err(|e| fail(steps::NO_NEW_PRIVS, e))?;
        // SAFETY: landlock_restrict_self with an open ruleset and no flags.
        let rc = unsafe {
            libc::syscall(
                libc::SYS_landlock_restrict_self,
                self.ruleset.as_raw_fd(),
                0u32,
            )
        };
        check(rc).map_err(|e| fail(steps::LANDLOCK, e))?;
        match &mut self.notify {
            // Violation reporting: the filter reports refused calls to a
            // listener, which goes to the parent before the exec; the child
            // keeps no copy. Without a listener (a filter of an outer
            // sandbox already has one), the plain filter, and the reason.
            // With supervised exec (`Exec::Never`) the child also hands over
            // the exec sentinel (see `supervisor`); without a listener no exec
            // could be answered, so the spawn fails.
            Some(notify) => {
                let socket = notify.socket.as_raw_fd();
                match install_listener(&mut notify.filter) {
                    Ok(listener) => {
                        let mut ends = [-1 as c_int; 2];
                        // The message on this frame, which stays until the
                        // confirmation: the supervisor reads its first byte
                        // from this process's memory.
                        let mut message = [0u8; HAND_OVER_LEN];
                        message[0] = 1;
                        // SAFETY: getpid takes no arguments.
                        let pid = own_pid.unwrap_or_else(|| unsafe { libc::getpid() });
                        message[1..5].copy_from_slice(&pid.to_le_bytes());
                        let at = message.as_ptr() as u64;
                        message[5..].copy_from_slice(&at.to_le_bytes());
                        let sent = if notify.exec {
                            // SAFETY: pipe2 fills two descriptors on this frame.
                            match check_int(unsafe {
                                libc::pipe2(ends.as_mut_ptr(), libc::O_CLOEXEC)
                            }) {
                                Ok(()) => send(
                                    socket,
                                    &message,
                                    &[listener, ends[0]],
                                    &mut notify.control,
                                ),
                                Err(e) => Err(e),
                            }
                        } else {
                            send(socket, &message, &[listener], &mut notify.control)
                        };
                        // SAFETY: closing the listener and the sentinel's read
                        // end this sequence created; the write end stays until
                        // the exec.
                        unsafe {
                            libc::close(listener);
                            if ends[0] >= 0 {
                                libc::close(ends[0]);
                            }
                        }
                        sent.map_err(|e| fail(steps::LISTENER, e))?;
                        if notify.confirm {
                            confirmed(socket).map_err(|e| fail(steps::LISTENER, e))?;
                        }
                        // The message lives until here.
                        std::hint::black_box(&message);
                    }
                    Err(refused) if notify.exec || notify.confirm => {
                        return Err(fail(steps::LISTENER, refused));
                    }
                    Err(refused) => {
                        install_filter(&mut self.filter, 0).map_err(|e| fail(steps::SECCOMP, e))?;
                        let mut status = [0u8; 5];
                        status[1..].copy_from_slice(&refused.to_le_bytes());
                        send(socket, &status, &[], &mut notify.control)
                            .map_err(|e| fail(steps::LISTENER, e))?;
                    }
                }
            }
            None => {
                install_filter(&mut self.filter, 0).map_err(|e| fail(steps::SECCOMP, e))?;
            }
        }
        let seccomp = prctl(libc::PR_GET_SECCOMP, 0).map_err(|e| fail(steps::VERIFY, e))?;
        let nnp = prctl(libc::PR_GET_NO_NEW_PRIVS, 0).map_err(|e| fail(steps::VERIFY, e))?;
        if seccomp != 2 || nnp != 1 {
            return Err(fail(steps::VERIFY, libc::EPERM));
        }
        Ok(())
    }

    /// Runs the plan in the child of `command`'s spawn; the guard must live
    /// until the spawn returned.
    #[must_use]
    pub(crate) fn install(self, command: &mut std::process::Command) -> crate::unix::Installed {
        use std::os::unix::process::CommandExt;
        let mut plan = self;
        let (installed, spent) = crate::unix::Installed::new();
        // SAFETY: `run` issues only system calls (sigaction, setsid or setpgid, prctl,
        // getppid, unshare, open/write/close on /proc/self, with a PID
        // namespace readlinkat, pipe2, pidfd_open, sendmsg, clone, poll, close_range or close,
        // wait4, write, read, setrlimit, rt_sigprocmask, kill and _exit, mount, openat2,
        // fstat, open_tree, mount_setattr, fsopen, fsconfig, fsmount,
        // move_mount and close, with a proxy socket/ioctl/bind/listen/sendmsg/close,
        // capset, setrlimit, close_range or fcntl, getrlimit,
        // landlock_restrict_self, seccomp, with a supervisor pipe2, sendmsg
        // and close). Everything it reads was
        // allocated in the parent and is owned by the closure; the spent
        // check is an atomic load.
        unsafe {
            command.pre_exec(move || if spent() { Ok(()) } else { plan.run() });
        }
        installed
    }
}

// ------------------------------------------------------------------ probe

/// A read-only bind and a tmpfs over `/tmp`, made as the T1 child makes its
/// mounts (by descriptor), succeeded after `unshare` with `flags` and
/// self-mapped ids, in a throwaway child. Returns the errno of the first
/// failure: a host without these calls has no tier T1.
pub(crate) fn probe_userns(flags: c_int) -> Result<(), i32> {
    let (uid, gid) = ids();
    let tmp = identity(c"/tmp")?;
    let uid_map = format!("{uid} {uid} 1\n").into_bytes();
    let gid_map = format!("{gid} {gid} 1\n").into_bytes();
    let mut fds = [0 as c_int; 2];
    // SAFETY: pipe2 fills two descriptors we own.
    check_int(unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) })?;
    // SAFETY: both descriptors are fresh and owned here.
    let (read, write) = unsafe { (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])) };
    // SAFETY: the child runs system calls only on data allocated above and
    // leaves with _exit; the parent waits for it.
    let pid = unsafe { libc::fork() };
    if pid < 0 {
        return Err(errno());
    }
    if pid == 0 {
        let result = (|| {
            // SAFETY: unshare with integer flags in a single-threaded child.
            check_int(unsafe { libc::unshare(flags) })?;
            write_file(c"/proc/self/setgroups", b"deny")?;
            write_file(c"/proc/self/uid_map", &uid_map)?;
            write_file(c"/proc/self/gid_map", &gid_map)?;
            mount(None, c"/", None, libc::MS_REC | libc::MS_PRIVATE, None)?;
            let target = open_planned(c"/tmp", tmp)?;
            bind_planned(&target, &target, MOUNT_ATTR_RDONLY)?;
            tmpfs_planned(&target, c"0700", 0)
        })();
        let code: i32 = result.err().unwrap_or(0);
        // SAFETY: write four bytes from our stack, then leave without
        // running any destructor.
        unsafe {
            libc::write(write.as_raw_fd(), (&raw const code).cast(), 4);
            libc::_exit(0);
        }
    }
    drop(write);
    let mut code: i32 = libc::EIO;
    // SAFETY: read into a 4-byte integer on our stack; then reap the child.
    unsafe {
        libc::read(read.as_raw_fd(), (&raw mut code).cast(), 4);
        let mut status = 0;
        libc::waitpid(pid, &raw mut status, 0);
    }
    if code == 0 { Ok(()) } else { Err(code) }
}

// ------------------------------------------------------- signals and limits

/// `kill(pid, signal)`.
pub(crate) fn send_signal(pid: libc::pid_t, signal: c_int) -> Result<(), i32> {
    // SAFETY: a system call with integer arguments.
    check_int(unsafe { libc::kill(pid, signal) })
}

/// `kill(pid, SIGKILL)`, ignoring errors.
pub(crate) fn kill(pid: libc::pid_t) {
    // SAFETY: a system call with integer arguments.
    unsafe { libc::kill(pid, libc::SIGKILL) };
}

/// A process file descriptor for `pid` (`pidfd_open`, Linux 5.3): it names
/// the process that has `pid` now, and no other later.
pub(crate) fn pidfd_open(pid: libc::pid_t) -> Result<OwnedFd, i32> {
    // SAFETY: a system call with integer arguments; on success the result
    // is a new descriptor this process owns.
    let rc = check(unsafe { libc::syscall(libc::SYS_pidfd_open, pid, 0) })?;
    let fd = c_int::try_from(rc).map_err(|_| libc::EBADF)?;
    // SAFETY: `fd` was just returned by the kernel and is owned by nobody
    // else.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

/// Sends `signal` to the process `pidfd` names (`pidfd_send_signal`,
/// Linux 5.1); signal 0 only checks.
pub(crate) fn pidfd_signal(pidfd: &OwnedFd, signal: c_int) -> Result<(), i32> {
    // SAFETY: a system call on a descriptor this process owns, with no
    // `siginfo` (NULL) and no flags.
    check(unsafe {
        libc::syscall(
            libc::SYS_pidfd_send_signal,
            pidfd.as_raw_fd(),
            signal,
            std::ptr::null::<libc::siginfo_t>(),
            0,
        )
    })
    .map(drop)
}

/// The size of `siginfo_t`.
pub(crate) const SIGINFO_LEN: usize = 128;

/// Sends `signal` to the process (or thread) `pidfd` names, with `info` (a
/// `siginfo_t`, which the kernel checks as it checks any from user space)
/// and `flags` (`pidfd_send_signal`, Linux 5.1).
pub(crate) fn pidfd_send(
    pidfd: &OwnedFd,
    signal: c_int,
    info: &[u8; SIGINFO_LEN],
    flags: u32,
) -> Result<(), i32> {
    // SAFETY: a system call on a descriptor this process owns, with a
    // pointer to `SIGINFO_LEN` bytes on the caller's frame, which the
    // kernel only reads.
    check(unsafe {
        libc::syscall(
            libc::SYS_pidfd_send_signal,
            pidfd.as_raw_fd(),
            signal,
            info.as_ptr(),
            flags,
        )
    })
    .map(drop)
}

/// Sends `signal` with `info` to thread `tid` of process `tgid`
/// (`rt_tgsigqueueinfo`): the kernel delivers it only if `tid` belongs to
/// `tgid`.
pub(crate) fn tgsigqueueinfo(
    tgid: libc::pid_t,
    tid: libc::pid_t,
    signal: c_int,
    info: &[u8; SIGINFO_LEN],
) -> Result<(), i32> {
    // SAFETY: a system call with integer arguments and a pointer to
    // `SIGINFO_LEN` bytes on the caller's frame, which the kernel only
    // reads.
    check(unsafe {
        libc::syscall(
            libc::SYS_rt_tgsigqueueinfo,
            tgid,
            tid,
            signal,
            info.as_ptr(),
        )
    })
    .map(drop)
}

/// Waits until the child `pid` has exited, without reaping it (`waitid`
/// with `WNOWAIT`): whoever owns its status collects it after. `ECHILD`
/// once it was reaped.
pub(crate) fn wait_exit(pid: libc::pid_t) -> std::io::Result<()> {
    let Ok(id) = libc::id_t::try_from(pid) else {
        return Err(std::io::Error::from_raw_os_error(libc::ESRCH));
    };
    loop {
        // SAFETY: an all-zero `siginfo_t` is valid.
        let mut info: libc::siginfo_t = unsafe { std::mem::zeroed() };
        // SAFETY: `info` is a valid out-pointer for the call.
        let rc = unsafe {
            libc::waitid(
                libc::P_PID,
                id,
                &raw mut info,
                libc::WEXITED | libc::WNOWAIT,
            )
        };
        if rc == 0 {
            return Ok(());
        }
        let e = std::io::Error::last_os_error();
        if e.kind() != std::io::ErrorKind::Interrupted {
            return Err(e);
        }
    }
}

/// Whether this process leads its session, and whether it leads its
/// process group.
pub(crate) fn leads() -> (bool, bool) {
    // SAFETY: system calls without pointers.
    unsafe {
        let pid = libc::getpid();
        (libc::getsid(0) == pid, libc::getpgrp() == pid)
    }
}

/// Whether no process, process group or session has the id `id`: the kernel
/// frees an id when the last of them is gone. `F_SETOWN` looks an id up
/// without asking for a live process (`ESRCH` when there is none). `false`
/// when that cannot be asked.
pub(crate) fn id_is_free(id: libc::pid_t) -> bool {
    let Ok((read, _write)) = pipe() else {
        return false;
    };
    // SAFETY: fcntl with an integer on a descriptor this process owns, which
    // is closed below and never sends a signal (no `O_ASYNC`).
    let rc = unsafe { libc::fcntl(read.as_raw_fd(), libc::F_SETOWN, id) };
    rc == -1 && errno() == libc::ESRCH
}

/// `killpg(pgid, SIGKILL)`, ignoring errors.
pub(crate) fn killpg(pgid: libc::pid_t) {
    // SAFETY: a system call with integer arguments.
    unsafe { libc::killpg(pgid, libc::SIGKILL) };
}

/// Whether process `pid` exists (signal 0).
pub(crate) fn alive(pid: libc::pid_t) -> bool {
    // SAFETY: kill with signal 0 only checks for existence.
    unsafe { libc::kill(pid, 0) == 0 || errno() == libc::EPERM }
}

/// The soft and hard limits of `resource`.
#[allow(clippy::useless_conversion, clippy::unnecessary_cast)]
pub(crate) fn getrlimit(resource: c_int) -> Option<(u64, u64)> {
    let mut limit = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: getrlimit fills a struct on our stack.
    (unsafe { libc::getrlimit(resource as _, &raw mut limit) } == 0)
        .then_some((limit.rlim_cur, limit.rlim_max))
}

/// Whether `fd` is open.
pub(crate) fn fd_is_open(fd: c_int) -> bool {
    // SAFETY: fcntl F_GETFD on an integer descriptor.
    unsafe { libc::fcntl(fd, libc::F_GETFD) != -1 }
}

/// Syscall `nr` with `first` as its first argument and zeros for the rest
/// (the test probe; its caller limits `nr` to calls that change nothing).
pub(crate) fn zero_args_call(nr: u32, first: u64) -> Result<i64, i32> {
    // SAFETY: the calls the caller allows read no memory with these
    // arguments (null pointers fail with EFAULT) and change no state.
    let rc = unsafe { libc::syscall(libc::c_long::from(nr), first, 0u64, 0u64, 0u64, 0u64, 0u64) };
    if rc < 0 { Err(errno()) } else { Ok(rc) }
}

/// `clone3` with `CLONE_INTO_CGROUP` for the cgroup `dir`, opened without
/// a right to read it (`O_PATH`): the errno, or `Ok` when a child started
/// there (for procage's tests).
pub(crate) fn clone_into_cgroup(dir: &CStr) -> Result<(), i32> {
    let (cgroup, _) = open_path(dir)?;
    // `struct clone_args`, 11 fields; the 5th is the exit signal, the last
    // the cgroup.
    let mut args = [0u64; 11];
    args[0] = 0x2_0000_0000;
    args[4] = libc::SIGCHLD as u64;
    args[10] = u64::try_from(cgroup.as_raw_fd()).map_err(|_| libc::EBADF)?;
    // SAFETY: clone3 without a stack, like fork, reading a struct on this
    // frame; the child leaves at once.
    let rc = check(unsafe {
        libc::syscall(
            libc::SYS_clone3,
            args.as_ptr(),
            std::mem::size_of_val(&args),
        )
    })?;
    if rc == 0 {
        // SAFETY: leave without running any destructor.
        unsafe { libc::_exit(0) }
    }
    libc::pid_t::try_from(rc).map(reap).ok();
    Ok(())
}

/// Clears close-on-exec on `fd`.
pub(crate) fn clear_cloexec(fd: c_int) -> Result<(), i32> {
    // SAFETY: fcntl on an integer descriptor.
    check_int(unsafe { libc::fcntl(fd, libc::F_SETFD, 0) })
}

/// Whether the caller leads its session and its process group.
pub(crate) fn leadership() -> (bool, bool) {
    // SAFETY: getsid, getpgrp and getpid take no pointers.
    unsafe {
        let me = libc::getpid();
        (libc::getsid(0) == me, libc::getpgrp() == me)
    }
}

/// The errno of a raw system call (0 on success).
pub(crate) fn syscall_errno(nr: c_long, args: [c_long; 5]) -> i32 {
    // SAFETY: only used by procage's tests, with arguments that make the
    // kernel fail or do nothing (null pointers, invalid commands, flags 0)
    // or that point to memory the caller keeps alive across the call.
    let rc = unsafe { libc::syscall(nr, args[0], args[1], args[2], args[3], args[4]) };
    if rc < 0 { errno() } else { 0 }
}

/// Starts a chain of processes, each of which leaves its
/// process group (and not its session),
/// starts the next one and exits at once, for `lasting`; returns when the
/// first one runs (for lifetime tests). Each holds the caller's standard
/// output open.
pub(crate) fn fork_chain(lasting: std::time::Duration) -> std::io::Result<()> {
    let end = std::time::Instant::now() + lasting;
    // SAFETY: fork; the child only makes system calls (`Instant::now`
    // included) and exits without unwinding.
    match unsafe { libc::fork() } {
        -1 => return Err(std::io::Error::last_os_error()),
        0 => {}
        first => {
            // SAFETY: waits for the child just started, which exits at once.
            unsafe { libc::waitpid(first, std::ptr::null_mut(), 0) };
            return Ok(());
        }
    }
    while std::time::Instant::now() < end {
        // SAFETY: as above.
        unsafe {
            libc::setpgid(0, 0);
            if libc::fork() != 0 {
                libc::_exit(0);
            }
        }
    }
    // SAFETY: as above.
    unsafe { libc::_exit(0) }
}

/// Starts `/bin/sleep 30` with stdio inherited, in a new session when
/// `setsid`.
pub(crate) fn spawn_sleeper(setsid: bool) -> std::io::Result<u32> {
    use std::os::unix::process::CommandExt;
    let mut cmd = std::process::Command::new("/bin/sleep");
    cmd.arg("30");
    if setsid {
        // SAFETY: setsid is a system call.
        unsafe {
            cmd.pre_exec(|| {
                libc::setsid();
                Ok(())
            });
        }
    }
    let child = cmd.spawn()?;
    Ok(child.id())
}

/// Reaps the caller's child `pid`, blocking; whether it was reaped (for
/// procage's tests: a caller that reaps a run's child behind its back).
pub(crate) fn reap(pid: libc::pid_t) -> bool {
    let mut status: c_int = 0;
    // SAFETY: waitpid writes the status into a value on our stack.
    unsafe { libc::waitpid(pid, &raw mut status, 0) == pid }
}

/// Makes `cmd`'s child ignore `signals` before any later `pre_exec` step
/// (for procage's tests: a caller whose children inherit ignored signals).
pub(crate) fn ignore_before_spawn(cmd: &mut std::process::Command, signals: &[c_int]) {
    use std::os::unix::process::CommandExt;
    let signals = signals.to_vec();
    // SAFETY: signal is a system call; the list was allocated before the fork.
    unsafe {
        cmd.pre_exec(move || {
            for &sig in &signals {
                if libc::signal(sig, libc::SIG_IGN) == libc::SIG_ERR {
                    return Err(std::io::Error::last_os_error());
                }
            }
            Ok(())
        });
    }
}

/// Makes `cmd`'s child rename `planned` to `aside` and put `replacement` in
/// its place (a symbolic link to it, or the directory itself renamed), before
/// any later `pre_exec` step (for procage's tests: the window between a
/// cage's plan and its mounts).
pub(crate) fn plant_before_spawn(
    cmd: &mut std::process::Command,
    planned: &std::path::Path,
    aside: &std::path::Path,
    replacement: &std::path::Path,
    link: bool,
) -> std::io::Result<()> {
    use std::os::unix::process::CommandExt;
    let (from, aside, replacement) = (c_path(planned)?, c_path(aside)?, c_path(replacement)?);
    // SAFETY: rename and symlink on strings allocated before the fork.
    unsafe {
        cmd.pre_exec(move || {
            let os = std::io::Error::from_raw_os_error;
            check_int(libc::rename(from.as_ptr(), aside.as_ptr())).map_err(os)?;
            check_int(if link {
                libc::symlink(replacement.as_ptr(), from.as_ptr())
            } else {
                libc::rename(replacement.as_ptr(), from.as_ptr())
            })
            .map_err(os)?;
            Ok(())
        });
    }
    Ok(())
}

fn c_path(p: &std::path::Path) -> std::io::Result<CString> {
    use std::os::unix::ffi::OsStrExt;
    CString::new(p.as_os_str().as_bytes()).map_err(std::io::Error::other)
}

/// A new pseudo-terminal: the controller, the other end (the device) and
/// the device's path. Every descriptor is close-on-exec from the start, and
/// the window is 80 columns by 24 rows.
pub(crate) fn open_terminal() -> std::io::Result<(OwnedFd, OwnedFd, std::path::PathBuf)> {
    let last = std::io::Error::last_os_error;
    // SAFETY: a plain call with flags; the descriptor is ours.
    let fd = unsafe { libc::posix_openpt(libc::O_RDWR | libc::O_NOCTTY | libc::O_CLOEXEC) };
    if fd < 0 {
        return Err(last());
    }
    // SAFETY: a fresh descriptor we own.
    let controller = unsafe { OwnedFd::from_raw_fd(fd) };
    let mut number: c_int = 0;
    // The request type is `c_ulong` on glibc and `c_int` on musl.
    #[allow(clippy::useless_conversion, clippy::unnecessary_cast)]
    // SAFETY: plain calls on our descriptor; TIOCGPTN writes one integer on
    // this frame.
    let rc = unsafe {
        if libc::grantpt(fd) != 0 || libc::unlockpt(fd) != 0 {
            -1
        } else {
            libc::ioctl(fd, libc::TIOCGPTN as _, &raw mut number)
        }
    };
    if rc != 0 {
        return Err(last());
    }
    let path = std::path::PathBuf::from(format!("/dev/pts/{number}"));
    let c = c_path(&path)?;
    // SAFETY: open with a NUL-terminated path; the descriptor is ours.
    let device = unsafe { libc::open(c.as_ptr(), libc::O_RDWR | libc::O_NOCTTY | libc::O_CLOEXEC) };
    if device < 0 {
        return Err(last());
    }
    // SAFETY: a fresh descriptor we own.
    let device = unsafe { OwnedFd::from_raw_fd(device) };
    set_window(controller.as_raw_fd(), 24, 80)?;
    Ok((controller, device, path))
}

/// A new pseudo-terminal: the controller and the device path of the other
/// end, closed (for procage's tests).
pub(crate) fn open_pty() -> std::io::Result<(OwnedFd, std::path::PathBuf)> {
    let (controller, _, path) = open_terminal()?;
    Ok((controller, path))
}

/// Sets a terminal's window size (`TIOCSWINSZ`).
pub(crate) fn set_window(fd: c_int, rows: u16, cols: u16) -> std::io::Result<()> {
    let size = libc::winsize {
        ws_row: rows,
        ws_col: cols,
        ws_xpixel: 0,
        ws_ypixel: 0,
    };
    // The request type is `c_ulong` on glibc and `c_int` on musl.
    #[allow(clippy::useless_conversion, clippy::unnecessary_cast)]
    // SAFETY: the ioctl reads the structure on this frame.
    let rc = unsafe { libc::ioctl(fd, libc::TIOCSWINSZ as _, &raw const size) };
    if rc == 0 {
        Ok(())
    } else {
        Err(std::io::Error::last_os_error())
    }
}

/// `ioctl(fd, TIOCSCTTY, 0)`, or with `byte`, `ioctl(fd, TIOCSTI, &byte)`;
/// the errno, or 0 (for procage's tests).
pub(crate) fn tty_ioctl_errno(fd: c_int, byte: Option<u8>) -> i32 {
    let c = byte.unwrap_or(0) as libc::c_char;
    // The request type is `c_ulong` on glibc and `c_int` on musl.
    #[allow(clippy::useless_conversion, clippy::unnecessary_cast)]
    // SAFETY: TIOCSCTTY takes an integer; TIOCSTI reads one byte from the
    // pointer.
    let rc = unsafe {
        match byte {
            None => libc::ioctl(fd, libc::TIOCSCTTY as _, 0),
            Some(_) => libc::ioctl(fd, libc::TIOCSTI as _, &raw const c),
        }
    };
    if rc == -1 { errno() } else { 0 }
}

/// [`pidfd_signal_errno`](super::testing::pidfd_signal_errno).
pub(crate) fn pidfd_signal_errno(pid: u32, proc_dir: bool) -> i32 {
    let fd = if proc_dir {
        let Ok(path) = CString::new(format!("/proc/{pid}")) else {
            return libc::EINVAL;
        };
        // SAFETY: open with a NUL-terminated path.
        unsafe {
            libc::open(
                path.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
            )
        }
    } else {
        // SAFETY: pidfd_open with integer arguments.
        unsafe { libc::syscall(libc::SYS_pidfd_open, c_long::from(pid as i32), 0) as c_int }
    };
    if fd < 0 {
        return errno();
    }
    // SAFETY: pidfd_send_signal on a descriptor we opened, without info.
    let rc = unsafe {
        libc::syscall(
            libc::SYS_pidfd_send_signal,
            fd,
            0,
            std::ptr::null::<libc::siginfo_t>(),
            0,
        )
    };
    let result = if rc < 0 { errno() } else { 0 };
    // SAFETY: closing the descriptor opened above.
    unsafe { libc::close(fd) };
    result
}

/// [`signal_errno`](super::testing::signal_errno).
pub(crate) fn signal_errno(call: &str, pid: libc::pid_t, signal: c_int) -> i32 {
    let mut info = [0u8; SIGINFO_LEN];
    info[0..4].copy_from_slice(&signal.to_ne_bytes());
    let code = if call == "sigqueue-user" {
        0
    } else {
        libc::SI_QUEUE
    };
    info[8..12].copy_from_slice(&code.to_ne_bytes());
    info[16..20].copy_from_slice(&self::pid().to_ne_bytes());
    info[20..24].copy_from_slice(&ids().0.to_ne_bytes());
    let (p, sig) = (c_long::from(pid), c_long::from(signal));
    let ret = |rc: c_long| if rc < 0 { errno() } else { 0 };
    let plain = match call {
        "kill" => Some((libc::SYS_kill, [p, sig, 0])),
        "tkill" => Some((libc::SYS_tkill, [p, sig, 0])),
        "tgkill" => Some((libc::SYS_tgkill, [p, p, sig])),
        "sigqueue" | "sigqueue-user" => {
            Some((libc::SYS_rt_sigqueueinfo, [p, sig, info.as_ptr() as c_long]))
        }
        _ => None,
    };
    if let Some((nr, [a, b, c])) = plain {
        // SAFETY: a system call with integer arguments, or a pointer to
        // `info` on this frame, which the kernel only reads.
        return ret(unsafe { libc::syscall(nr, a, b, c) });
    }
    match call {
        "pidfd" | "pidfd-group" => {
            let flags = if call == "pidfd-group" { 1u32 << 2 } else { 0 };
            match pidfd_open(pid) {
                Ok(fd) => {
                    // SAFETY: a system call on a descriptor this process
                    // owns, without info.
                    ret(unsafe {
                        libc::syscall(
                            libc::SYS_pidfd_send_signal,
                            fd.as_raw_fd(),
                            sig,
                            std::ptr::null::<libc::siginfo_t>(),
                            flags,
                        )
                    })
                }
                Err(e) => e,
            }
        }
        "setown" | "setown-ex" | "fiosetown" => {
            let Ok((read, _write)) = pipe() else {
                return errno();
            };
            let fd = read.as_raw_fd();
            // `struct f_owner_ex`: `F_OWNER_PID` (1) and the pid.
            let owner: [c_int; 2] = [1, pid];
            // SAFETY: fcntl and ioctl on a descriptor this process owns,
            // with an integer or a pointer to this frame's buffers, which
            // the kernel only reads.
            let rc = unsafe {
                match call {
                    "setown" => libc::fcntl(fd, libc::F_SETOWN, pid),
                    "setown-ex" => libc::fcntl(
                        fd,
                        procage_policy::linux::F_SETOWN_EX as c_int,
                        owner.as_ptr(),
                    ),
                    // The request type is `c_ulong` on glibc and `c_int` on
                    // musl.
                    #[allow(clippy::useless_conversion, clippy::unnecessary_cast)]
                    _ => libc::ioctl(fd, procage_policy::linux::FIOSETOWN as _, &raw const pid),
                }
            };
            ret(c_long::from(rc))
        }
        // A file whose readiness sends `sig` to its owner, made ready.
        "file" => {
            let Ok((read, write)) = pipe() else {
                return errno();
            };
            let fd = read.as_raw_fd();
            // SAFETY: calls without pointers on descriptors this process
            // owns, and one byte written from a constant.
            ret(c_long::from(unsafe {
                // A process group: joined first, as the kernel's check of
                // such an owner looks at the caller's own group.
                if pid < 0 && libc::setpgid(0, -pid) != 0 {
                    return errno();
                }
                if libc::fcntl(fd, libc::F_SETOWN, pid) != 0
                    || libc::fcntl(fd, F_SETSIG, sig) != 0
                    || libc::fcntl(fd, libc::F_SETFL, libc::O_ASYNC | libc::O_NONBLOCK) != 0
                {
                    return errno();
                }
                c_int::from(libc::write(write.as_raw_fd(), b"x".as_ptr().cast(), 1) == 1) - 1
            }))
        }
        _ => libc::EINVAL,
    }
}

/// `fcntl`'s `F_SETSIG`: the signal a ready file sends its owner.
const F_SETSIG: c_int = 10;

/// A TCP connection to `ip:port` on a socket limited to IPv6 (for
/// procage's tests).
pub(crate) fn connect_only_v6(
    ip: std::net::Ipv6Addr,
    port: u16,
) -> std::io::Result<std::net::TcpStream> {
    let stream = libc::SOCK_STREAM | libc::SOCK_CLOEXEC;
    // SAFETY: socket with integer arguments; the descriptor is new and ours.
    let s = unsafe {
        let s = libc::socket(libc::AF_INET6, stream, 0);
        if s < 0 {
            return Err(std::io::Error::last_os_error());
        }
        OwnedFd::from_raw_fd(s)
    };
    let on: c_int = 1;
    // SAFETY: an all-zero sockaddr_in6 is valid; setsockopt and connect
    // read an int and an address of its size on this frame.
    let rc = unsafe {
        let mut addr: libc::sockaddr_in6 = std::mem::zeroed();
        addr.sin6_family = libc::AF_INET6 as libc::sa_family_t;
        addr.sin6_port = port.to_be();
        addr.sin6_addr.s6_addr = ip.octets();
        let rc = libc::setsockopt(
            s.as_raw_fd(),
            libc::IPPROTO_IPV6,
            libc::IPV6_V6ONLY,
            (&raw const on).cast(),
            std::mem::size_of::<c_int>() as libc::socklen_t,
        );
        if rc == 0 {
            libc::connect(
                s.as_raw_fd(),
                (&raw const addr).cast(),
                std::mem::size_of::<libc::sockaddr_in6>() as libc::socklen_t,
            )
        } else {
            rc
        }
    };
    if rc == 0 {
        Ok(s.into())
    } else {
        Err(std::io::Error::last_os_error())
    }
}

/// Sends one byte on the UDP socket `fd` to `127.0.0.1:port`; the errno,
/// or 0 (for procage's tests).
pub(crate) fn udp_send_errno(fd: c_int, port: u16) -> i32 {
    let addr = libc::sockaddr_in {
        sin_family: libc::AF_INET as libc::sa_family_t,
        sin_port: port.to_be(),
        sin_addr: libc::in_addr {
            s_addr: u32::from(std::net::Ipv4Addr::LOCALHOST).to_be(),
        },
        sin_zero: [0; 8],
    };
    // SAFETY: one byte from a local, and a valid IPv4 address of its size.
    let rc = unsafe {
        libc::sendto(
            fd,
            b"x".as_ptr().cast(),
            1,
            0,
            (&raw const addr).cast(),
            std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
        )
    };
    if rc == -1 { errno() } else { 0 }
}

/// One network call to `port` (for procage's tests); the errno, or 0 when
/// it got through. The socket and the call:
///
/// - `tcp`, `tcp6` (`::1`), `mapped` (`::ffff:127.0.0.1`), `mptcp`,
///   `sctp`, `udp`: a connect of that kind to loopback; `public`: to
///   `1.1.1.1`;
/// - `raw` (ICMP), `packet`: a socket of that kind (and a send);
/// - `fastopen`, `fastopen-msg`: TCP Fast Open data in `sendto`, `sendmsg`;
/// - `nonblock`: a non-blocking connect (`EINPROGRESS` counts as 0);
/// - `nondumpable`: a connect after `PR_SET_DUMPABLE` 0;
/// - `unspec`, `mismatch`, `short`, `long`, `fault`: a connect to
///   `AF_UNSPEC`, an IPv6 address on an IPv4 socket, an 8-byte and a
///   129-byte length, an address the process cannot read;
/// - `notsock`, `badfd`: a connect on `/dev/null`, on a closed number;
/// - `bind`, `bind-any`, `bind6-any`, `bind-unspec`: a bind to
///   `127.0.0.1:port`, `0.0.0.0:port`, `[::]:port`, `AF_UNSPEC`;
/// - `serve`: a bind to `127.0.0.1:port`, a listen and a connect to it;
/// - `listen-unbound`: a listen on a socket never bound.
pub(crate) fn net_errno(kind: &str, port: u16) -> i32 {
    let v4 = |ip: std::net::Ipv4Addr| libc::sockaddr_in {
        sin_family: libc::AF_INET as libc::sa_family_t,
        sin_port: port.to_be(),
        sin_addr: libc::in_addr {
            s_addr: u32::from(ip).to_be(),
        },
        sin_zero: [0; 8],
    };
    let v6 = |ip: std::net::Ipv6Addr| {
        // SAFETY: an all-zero sockaddr_in6 is valid; the fields are set below.
        let mut a: libc::sockaddr_in6 = unsafe { std::mem::zeroed() };
        a.sin6_family = libc::AF_INET6 as libc::sa_family_t;
        a.sin6_port = port.to_be();
        a.sin6_addr.s6_addr = ip.octets();
        a
    };
    let loopback = v4(std::net::Ipv4Addr::LOCALHOST);
    let any = v4(std::net::Ipv4Addr::UNSPECIFIED);
    let loopback6 = v6(std::net::Ipv6Addr::LOCALHOST);
    let any6 = v6(std::net::Ipv6Addr::UNSPECIFIED);
    let mapped = v6(std::net::Ipv4Addr::LOCALHOST.to_ipv6_mapped());
    // SAFETY: an all-zero sockaddr is valid; its family is AF_UNSPEC.
    let unspec: libc::sockaddr_in = unsafe { std::mem::zeroed() };
    let (family, kind_, protocol) = match kind {
        "mptcp" => (libc::AF_INET, libc::SOCK_STREAM, libc::IPPROTO_MPTCP),
        "sctp" => (libc::AF_INET, libc::SOCK_STREAM, libc::IPPROTO_SCTP),
        "udp" => (libc::AF_INET, libc::SOCK_DGRAM, 0),
        "raw" => (libc::AF_INET, libc::SOCK_RAW, libc::IPPROTO_ICMP),
        "packet" => (libc::AF_PACKET, libc::SOCK_RAW, 0),
        "tcp6" | "mapped" | "bind6-any" => (libc::AF_INET6, libc::SOCK_STREAM, 0),
        "tcp" | "public" | "fastopen" | "fastopen-msg" | "nonblock" | "nondumpable" | "unspec"
        | "mismatch" | "short" | "long" | "fault" | "notsock" | "badfd" | "bind" | "bind-any"
        | "bind-unspec" | "serve" | "listen-unbound" => (libc::AF_INET, libc::SOCK_STREAM, 0),
        _ => return libc::EINVAL,
    };
    if kind == "nondumpable"
        && let Err(e) = prctl(libc::PR_SET_DUMPABLE, 0)
    {
        return e;
    }
    // SAFETY: socket with integer arguments.
    let fd = unsafe { libc::socket(family, kind_ | libc::SOCK_CLOEXEC, protocol) };
    if fd < 0 {
        return errno();
    }
    let size4 = std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t;
    let size6 = std::mem::size_of::<libc::sockaddr_in6>() as libc::socklen_t;
    let connect = |fd: c_int, addr: *const libc::sockaddr, len: libc::socklen_t| {
        // SAFETY: connect reads at most `len` bytes from `addr`; an address
        // the process cannot read is the point of `fault`.
        let rc = unsafe { libc::connect(fd, addr, len) };
        if rc < 0 { errno() } else { 0 }
    };
    let bind = |fd: c_int, addr: *const libc::sockaddr, len: libc::socklen_t| {
        // SAFETY: bind reads `len` bytes from `addr`, a local of that size.
        let rc = unsafe { libc::bind(fd, addr, len) };
        if rc < 0 { errno() } else { 0 }
    };
    let listen = |fd: c_int| {
        // SAFETY: listen with integer arguments.
        let rc = unsafe { libc::listen(fd, 8) };
        if rc < 0 { errno() } else { 0 }
    };
    let result = match kind {
        "fastopen" => {
            // SAFETY: one byte from a static, an address of the size given.
            let rc = unsafe {
                libc::sendto(
                    fd,
                    b"x".as_ptr().cast(),
                    1,
                    libc::MSG_FASTOPEN,
                    (&raw const loopback).cast(),
                    size4,
                )
            };
            if rc < 0 { errno() } else { 0 }
        }
        "fastopen-msg" => {
            let mut byte = *b"x";
            let mut iov = libc::iovec {
                iov_base: byte.as_mut_ptr().cast(),
                iov_len: 1,
            };
            // SAFETY: an all-zero msghdr is valid; the fields are set below.
            let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
            msg.msg_name = (&raw const loopback).cast_mut().cast();
            msg.msg_namelen = size4;
            msg.msg_iov = &raw mut iov;
            msg.msg_iovlen = 1;
            // SAFETY: the message points at locals that outlive the call.
            let rc = unsafe { libc::sendmsg(fd, &raw const msg, libc::MSG_FASTOPEN) };
            if rc < 0 { errno() } else { 0 }
        }
        "raw" => {
            // SAFETY: an ICMP echo request from a local, an address of the
            // size given.
            let rc = unsafe {
                libc::sendto(
                    fd,
                    [8u8, 0, 0xf7, 0xff, 0, 0, 0, 0].as_ptr().cast(),
                    8,
                    0,
                    (&raw const loopback).cast(),
                    size4,
                )
            };
            if rc < 0 { errno() } else { 0 }
        }
        "packet" => 0,
        "tcp6" => connect(fd, (&raw const loopback6).cast(), size6),
        "mapped" => connect(fd, (&raw const mapped).cast(), size6),
        "public" => {
            let public = v4(std::net::Ipv4Addr::new(1, 1, 1, 1));
            connect(fd, (&raw const public).cast(), size4)
        }
        "nonblock" => {
            // SAFETY: fcntl with integer arguments on our socket.
            unsafe { libc::fcntl(fd, libc::F_SETFL, libc::O_NONBLOCK) };
            match connect(fd, (&raw const loopback).cast(), size4) {
                libc::EINPROGRESS => 0,
                e => e,
            }
        }
        "unspec" => connect(fd, (&raw const unspec).cast(), size4),
        "mismatch" => connect(fd, (&raw const loopback6).cast(), size6),
        "short" => connect(fd, (&raw const loopback).cast(), 8),
        "long" => {
            let buf = [0u8; 129];
            connect(fd, buf.as_ptr().cast(), 129)
        }
        "fault" => connect(fd, 8 as *const libc::sockaddr, size4),
        "notsock" => match std::fs::File::open("/dev/null") {
            Ok(null) => connect(null.as_raw_fd(), (&raw const loopback).cast(), size4),
            Err(e) => e.raw_os_error().unwrap_or(libc::EIO),
        },
        "badfd" => connect(1000, (&raw const loopback).cast(), size4),
        "bind" => bind(fd, (&raw const loopback).cast(), size4),
        "bind-any" => bind(fd, (&raw const any).cast(), size4),
        "bind6-any" => bind(fd, (&raw const any6).cast(), size6),
        "bind-unspec" => bind(fd, (&raw const unspec).cast(), size4),
        "serve" => match bind(fd, (&raw const loopback).cast(), size4) {
            0 => match listen(fd) {
                0 => {
                    // SAFETY: socket with integer arguments.
                    let c = unsafe {
                        libc::socket(libc::AF_INET, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0)
                    };
                    let rc = if c < 0 {
                        errno()
                    } else {
                        connect(c, (&raw const loopback).cast(), size4)
                    };
                    if c >= 0 {
                        // SAFETY: closing the socket this function created.
                        unsafe { libc::close(c) };
                    }
                    rc
                }
                e => e,
            },
            e => e,
        },
        "listen-unbound" => listen(fd),
        _ => connect(fd, (&raw const loopback).cast(), size4),
    };
    // SAFETY: closing the socket this function created.
    unsafe { libc::close(fd) };
    result
}

/// What a race canary's connects gave: how many got through, and the
/// errnos of the others, each with its count.
pub(crate) type RaceTally = (u32, std::collections::BTreeMap<i32, u32>);

/// A sockaddr a sibling thread changes while `connect` reads it: 16 bytes
/// as atomics, so the flips are defined behaviour for this process; the
/// kernel reads whatever is there.
struct Flipping([std::sync::atomic::AtomicU16; 14]);

impl Flipping {
    /// An IPv4 address `127.0.0.1:port`, room for a Unix path after it.
    fn v4(port: u16) -> Flipping {
        let f = Flipping(Default::default());
        f.set_v4(port);
        f
    }

    fn set_v4(&self, port: u16) {
        use std::sync::atomic::Ordering::Relaxed;
        let [a, b, c, d] = std::net::Ipv4Addr::LOCALHOST.octets();
        self.0[0].store(libc::AF_INET as u16, Relaxed);
        self.0[1].store(port.to_be(), Relaxed);
        self.0[2].store(u16::from_ne_bytes([a, b]), Relaxed);
        self.0[3].store(u16::from_ne_bytes([c, d]), Relaxed);
        for w in &self.0[4..] {
            w.store(0, Relaxed);
        }
    }

    /// A Unix path (at most 25 bytes).
    fn set_unix(&self, path: &[u8]) {
        use std::sync::atomic::Ordering::Relaxed;
        let mut bytes = [0u8; 26];
        bytes[..path.len().min(25)].copy_from_slice(&path[..path.len().min(25)]);
        self.0[0].store(libc::AF_UNIX as u16, Relaxed);
        for (i, pair) in bytes.chunks(2).enumerate() {
            self.0[1 + i].store(u16::from_ne_bytes([pair[0], pair[1]]), Relaxed);
        }
    }

    fn as_ptr(&self) -> *const libc::sockaddr {
        self.0.as_ptr().cast()
    }
}

/// Counts one call's result.
fn tally(t: &mut RaceTally, rc: c_int) {
    if rc == 0 {
        t.0 += 1;
    } else {
        *t.1.entry(errno()).or_default() += 1;
    }
}

/// Race canary (for procage's tests): `iterations` blocking connects of a
/// fresh TCP socket to `127.0.0.1:allowed` while a sibling thread flips
/// the port in the address between `allowed` and `forbidden`.
pub(crate) fn race_address(allowed: u16, forbidden: u16, iterations: u32) -> RaceTally {
    use std::sync::atomic::{AtomicBool, Ordering::Relaxed};
    let addr = Flipping::v4(allowed);
    let stop = AtomicBool::new(false);
    let mut t = RaceTally::default();
    std::thread::scope(|scope| {
        scope.spawn(|| {
            let (a, f) = (allowed.to_be(), forbidden.to_be());
            while !stop.load(Relaxed) {
                addr.0[1].store(f, Relaxed);
                std::hint::spin_loop();
                addr.0[1].store(a, Relaxed);
            }
        });
        for _ in 0..iterations {
            let kind = libc::SOCK_STREAM | libc::SOCK_CLOEXEC;
            // SAFETY: socket with integer arguments.
            let fd = unsafe { libc::socket(libc::AF_INET, kind, 0) };
            if fd < 0 {
                tally(&mut t, -1);
                continue;
            }
            let size = std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t;
            // SAFETY: the address is 28 bytes of atomics that outlive the
            // call; connect reads 16 of them.
            let rc = unsafe { libc::connect(fd, addr.as_ptr(), size) };
            tally(&mut t, rc);
            // SAFETY: closing the socket this loop created.
            unsafe { libc::close(fd) };
        }
        stop.store(true, Relaxed);
    });
    t
}

/// Race canary (for procage's tests): `iterations` connects, binds and
/// listens on descriptor `N`, while one sibling thread puts a Unix socket
/// and a TCP socket in turn at `N` and another flips the address between
/// the Unix `path` and `127.0.0.1:forbidden`.
pub(crate) fn race_swap(path: &[u8], forbidden: u16, iterations: u32) -> RaceTally {
    use std::sync::atomic::{AtomicBool, Ordering::Relaxed};
    let new = |family: c_int| {
        // SAFETY: socket with integer arguments.
        unsafe { libc::socket(family, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0) }
    };
    let (unix, tcp, slot) = (new(libc::AF_UNIX), new(libc::AF_INET), new(libc::AF_UNIX));
    if unix < 0 || tcp < 0 || slot < 0 {
        let mut t = RaceTally::default();
        tally(&mut t, -1);
        return t;
    }
    let addr = Flipping::v4(forbidden);
    addr.set_unix(path);
    let stop = AtomicBool::new(false);
    let mut t = RaceTally::default();
    std::thread::scope(|scope| {
        scope.spawn(|| {
            while !stop.load(Relaxed) {
                // SAFETY: dup3 onto a descriptor this function owns.
                unsafe { libc::dup3(tcp, slot, libc::O_CLOEXEC) };
                // SAFETY: as above.
                unsafe { libc::dup3(unix, slot, libc::O_CLOEXEC) };
            }
        });
        scope.spawn(|| {
            while !stop.load(Relaxed) {
                addr.set_v4(forbidden);
                addr.set_unix(path);
            }
        });
        let size = 28 as libc::socklen_t;
        for i in 0..iterations {
            // SAFETY: the address is 28 bytes of atomics that outlive the
            // call; the descriptor may be either socket, which is the point.
            let rc = unsafe {
                match i % 3 {
                    0 => libc::connect(slot, addr.as_ptr(), size),
                    1 => libc::bind(slot, addr.as_ptr(), size),
                    _ => libc::listen(slot, 1),
                }
            };
            tally(&mut t, rc);
        }
        stop.store(true, Relaxed);
    });
    for fd in [unix, tcp, slot] {
        // SAFETY: closing the sockets this function created.
        unsafe { libc::close(fd) };
    }
    t
}

// ------------------------------------------------------------------ listener

/// Sets `no_new_privs` on the calling thread and installs `filter` with a
/// listener there (for tests: an outer sandbox using notification).
pub(crate) fn install_outer_listener(mut filter: Vec<Insn>) -> Result<OwnedFd, i32> {
    prctl(libc::PR_SET_NO_NEW_PRIVS, 1)?;
    let fd = install_filter(&mut filter, libc::SECCOMP_FILTER_FLAG_NEW_LISTENER)?;
    // SAFETY: the kernel just created this descriptor for us.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

/// A `SOCK_SEQPACKET` pair, close-on-exec: the parent's end and the child's.
pub(crate) fn socket_pair() -> std::io::Result<(OwnedFd, OwnedFd)> {
    let mut fds = [0 as c_int; 2];
    // SAFETY: socketpair writes two descriptors into the array.
    let rc = unsafe {
        libc::socketpair(
            libc::AF_UNIX,
            libc::SOCK_SEQPACKET | libc::SOCK_CLOEXEC,
            0,
            fds.as_mut_ptr(),
        )
    };
    if rc != 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: both descriptors are new and owned here.
    Ok(unsafe { (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])) })
}

/// What the child sent before its exec.
pub(crate) enum HandOver {
    /// The seccomp listener, the exec sentinel when exec is supervised, the
    /// child's pid and the address of a byte in its memory that holds 1.
    Listener {
        listener: OwnedFd,
        sentinel: Option<OwnedFd>,
        pid: libc::pid_t,
        at: u64,
    },
    /// No listener: the errno the kernel gave; the plain filter is in force.
    Refused(i32),
}

/// Reads the child's message from the parent's end, without waiting (it
/// was sent before the exec that the spawn waited for).
pub(crate) fn receive(socket: &OwnedFd) -> Result<HandOver, i32> {
    let mut bytes = [0u8; HAND_OVER_LEN];
    let mut iov = libc::iovec {
        iov_base: bytes.as_mut_ptr().cast(),
        iov_len: bytes.len(),
    };
    // SAFETY: CMSG_SPACE only computes a size.
    let space = unsafe { libc::CMSG_SPACE(2 * std::mem::size_of::<c_int>() as u32) } as usize;
    let mut control = vec![0u8; space];
    // SAFETY: a zeroed msghdr is a valid empty message.
    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_iov = &raw mut iov;
    msg.msg_iovlen = 1;
    msg.msg_control = control.as_mut_ptr().cast();
    msg.msg_controllen = control.len() as _;
    // SAFETY: msg points to buffers on this frame for the whole call.
    let n = unsafe {
        libc::recvmsg(
            socket.as_raw_fd(),
            &raw mut msg,
            libc::MSG_DONTWAIT | libc::MSG_CMSG_CLOEXEC,
        )
    };
    if n < 1 {
        return Err(if n < 0 { errno() } else { libc::EPIPE });
    }
    // SAFETY: the kernel filled msg; CMSG_FIRSTHDR checks the length.
    let header = unsafe { libc::CMSG_FIRSTHDR(&raw const msg) };
    let mut fds: Vec<OwnedFd> = Vec::new();
    if !header.is_null() {
        // SAFETY: a non-null header lies within the control buffer.
        let h = unsafe { &*header };
        if h.cmsg_level == libc::SOL_SOCKET && h.cmsg_type == libc::SCM_RIGHTS {
            // SAFETY: CMSG_LEN only computes a size.
            let empty = unsafe { libc::CMSG_LEN(0) } as usize;
            let count = (h.cmsg_len as usize).saturating_sub(empty) / std::mem::size_of::<c_int>();
            // SAFETY: a non-null SCM_RIGHTS header has its data within the
            // control buffer.
            let data = unsafe { libc::CMSG_DATA(header) }.cast::<c_int>();
            for i in 0..count.min(2) {
                // SAFETY: the header carries `count` descriptors, which the
                // kernel installed for us; owned at once so that a malformed
                // message does not leak them.
                fds.push(unsafe { OwnedFd::from_raw_fd(std::ptr::read_unaligned(data.add(i))) });
            }
        }
    }
    let mut fds = fds.into_iter();
    let (fd, sentinel) = (fds.next(), fds.next());
    match (bytes[0], fd) {
        (1, Some(listener)) if n as usize == HAND_OVER_LEN => Ok(HandOver::Listener {
            listener,
            sentinel,
            pid: i32::from_le_bytes([bytes[1], bytes[2], bytes[3], bytes[4]]),
            at: u64::from_le_bytes([
                bytes[5], bytes[6], bytes[7], bytes[8], bytes[9], bytes[10], bytes[11], bytes[12],
            ]),
        }),
        // A proxy listener (the T1 bridge): one byte.
        (1, Some(listener)) => Ok(HandOver::Listener {
            listener,
            sentinel,
            pid: 0,
            at: 0,
        }),
        (0, None) if n == 5 => Ok(HandOver::Refused(i32::from_le_bytes([
            bytes[1], bytes[2], bytes[3], bytes[4],
        ]))),
        _ => Err(libc::EPROTO),
    }
}

/// What waiting on a listener found.
pub(crate) enum Wait {
    /// A notification is ready.
    Ready,
    /// No process uses the filter any more.
    HungUp,
    /// Nothing within the timeout.
    Idle,
}

/// Waits up to `timeout_ms` on `listener`.
pub(crate) fn wait_listener(listener: &OwnedFd, timeout_ms: c_int) -> Result<Wait, i32> {
    let mut pfd = libc::pollfd {
        fd: listener.as_raw_fd(),
        events: libc::POLLIN,
        revents: 0,
    };
    // SAFETY: poll on one pollfd on this frame.
    let rc = unsafe { libc::poll(&raw mut pfd, 1, timeout_ms) };
    if rc < 0 {
        let e = errno();
        return if e == libc::EINTR {
            Ok(Wait::Idle)
        } else {
            Err(e)
        };
    }
    if rc == 0 {
        return Ok(Wait::Idle);
    }
    if pfd.revents & libc::POLLIN != 0 {
        Ok(Wait::Ready)
    } else {
        Ok(Wait::HungUp)
    }
}

/// One refused call the kernel reported.
pub(crate) struct Notification {
    pub(crate) id: u64,
    pub(crate) pid: u32,
    pub(crate) nr: u32,
    pub(crate) args: [u64; 6],
}

/// Receives one notification (`SECCOMP_IOCTL_NOTIF_RECV`).
pub(crate) fn receive_notification(listener: &OwnedFd) -> Result<Notification, i32> {
    // SAFETY: the kernel requires a zeroed structure.
    let mut n: libc::seccomp_notif = unsafe { std::mem::zeroed() };
    // SAFETY: the ioctl fills the structure on this frame.
    let rc = unsafe {
        libc::ioctl(
            listener.as_raw_fd(),
            libc::SECCOMP_IOCTL_NOTIF_RECV,
            &raw mut n,
        )
    };
    if rc != 0 {
        return Err(errno());
    }
    Ok(Notification {
        id: n.id,
        pid: n.pid,
        nr: n.data.nr as u32,
        args: n.data.args,
    })
}

/// Answers notification `id`: the call fails with `EPERM`. Never anything
/// else: no value, no flags (`SECCOMP_USER_NOTIF_FLAG_CONTINUE` would let the
/// call run). `ENOENT`: the caller was interrupted and the call withdrawn.
pub(crate) fn answer_eperm(listener: &OwnedFd, id: u64) -> Result<(), i32> {
    answer(listener, id, Err(libc::EPERM))
}

/// Answers notification `id`: the call runs (`SECCOMP_USER_NOTIF_FLAG_CONTINUE`).
/// Used only where re-reading the arguments cannot matter: the exec of a
/// supervised run that its own child sequence issues before the program
/// starts (the exec sentinel is still open: no code of the program runs
/// yet, and no argument is checked), and a Unix socket's `connect` or
/// `bind` under a supervised network whose Landlock domain refuses the
/// child's own TCP connect and bind (a socket swapped in gains nothing),
/// and a signal call aimed at the caller's own process, thread or process
/// group, named in a register (the blocked caller pins the id). Never for
/// an IP decision, nor a signal to another process.
pub(crate) fn answer_continue(listener: &OwnedFd, id: u64) -> Result<(), i32> {
    let mut resp = libc::seccomp_notif_resp {
        id,
        val: 0,
        error: 0,
        flags: libc::SECCOMP_USER_NOTIF_FLAG_CONTINUE as u32,
    };
    // SAFETY: the ioctl reads the structure on this frame.
    let rc = unsafe {
        libc::ioctl(
            listener.as_raw_fd(),
            libc::SECCOMP_IOCTL_NOTIF_SEND,
            &raw mut resp,
        )
    };
    if rc != 0 { Err(errno()) } else { Ok(()) }
}

/// Whether the write end of the pipe whose read end is `fd` is closed (or
/// `fd` cannot be polled, which counts as closed).
pub(crate) fn hung_up(fd: &OwnedFd) -> bool {
    let mut pfd = libc::pollfd {
        fd: fd.as_raw_fd(),
        events: libc::POLLIN,
        revents: 0,
    };
    // SAFETY: poll on one pollfd on this frame, without waiting.
    let rc = unsafe { libc::poll(&raw mut pfd, 1, 0) };
    rc != 0
}

/// Waits until `socket` is readable or `wake` hangs up (or `timeout_ms`
/// passes); `true` when the socket is readable.
pub(crate) fn wait_either(socket: &OwnedFd, wake: &OwnedFd, timeout_ms: c_int) -> bool {
    let mut pfds = [
        libc::pollfd {
            fd: socket.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        },
        libc::pollfd {
            fd: wake.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        },
    ];
    // SAFETY: poll on two pollfds on this frame.
    let rc = unsafe { libc::poll(pfds.as_mut_ptr(), 2, timeout_ms) };
    rc > 0 && pfds[0].revents & libc::POLLIN != 0
}

/// A pipe, both ends close-on-exec: (read, write).
pub(crate) fn pipe() -> std::io::Result<(OwnedFd, OwnedFd)> {
    let mut fds = [0 as c_int; 2];
    // SAFETY: pipe2 fills two descriptors on this frame.
    if unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: both descriptors are new and owned here.
    Ok(unsafe { (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])) })
}

/// Whether a child of this process can install a seccomp filter with a
/// listener (`SECCOMP_FILTER_FLAG_NEW_LISTENER`): `EBUSY` when an enclosing
/// filter already has one. Tried in a throwaway child.
pub(crate) fn probe_listener() -> Result<(), i32> {
    let (read, write) = pipe().map_err(|e| e.raw_os_error().unwrap_or(libc::EIO))?;
    let mut allow = [Insn {
        code: 0x06,
        jt: 0,
        jf: 0,
        k: super::seccomp::RET_ALLOW,
    }];
    // SAFETY: the child runs system calls only on data allocated above and
    // leaves with _exit; the parent waits for it.
    let pid = unsafe { libc::fork() };
    if pid < 0 {
        return Err(errno());
    }
    if pid == 0 {
        let code = prctl(libc::PR_SET_NO_NEW_PRIVS, 1)
            .and_then(|_| install_filter(&mut allow, libc::SECCOMP_FILTER_FLAG_NEW_LISTENER))
            .err()
            .unwrap_or(0);
        // SAFETY: write four bytes from our stack, then leave without running
        // any destructor.
        unsafe {
            libc::write(write.as_raw_fd(), (&raw const code).cast(), 4);
            libc::_exit(0);
        }
    }
    drop(write);
    let mut code: i32 = libc::EIO;
    // SAFETY: read into a 4-byte integer on our stack; then reap the child.
    unsafe {
        libc::read(read.as_raw_fd(), (&raw mut code).cast(), 4);
        let mut status = 0;
        libc::waitpid(pid, &raw mut status, 0);
    }
    if code == 0 { Ok(()) } else { Err(code) }
}

// ------------------------------------------------------------------ network

/// `pidfd_getfd(pidfd, fd, 0)`: a duplicate of descriptor `fd` of the
/// process (the same open file description), close-on-exec.
pub(crate) fn pidfd_getfd(pidfd: &OwnedFd, fd: c_int) -> Result<OwnedFd, i32> {
    // SAFETY: pidfd_getfd with integer arguments.
    let rc = unsafe { libc::syscall(libc::SYS_pidfd_getfd, pidfd.as_raw_fd(), fd, 0u32) };
    let fd = c_int::try_from(check(rc)?).map_err(|_| libc::EBADF)?;
    // SAFETY: the kernel just created this descriptor for us.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

/// Reads `buf.len()` bytes at `addr` in the memory of thread `tid`
/// (`process_vm_readv`, once): `EFAULT` unless every byte was read.
pub(crate) fn read_memory(tid: libc::pid_t, addr: u64, buf: &mut [u8]) -> Result<(), i32> {
    if buf.is_empty() {
        return Ok(());
    }
    let local = libc::iovec {
        iov_base: buf.as_mut_ptr().cast(),
        iov_len: buf.len(),
    };
    let remote = libc::iovec {
        iov_base: addr as usize as *mut libc::c_void,
        iov_len: buf.len(),
    };
    // SAFETY: one local iovec over `buf`, which the call fills; the remote
    // iovec names memory of the other process, which the kernel checks.
    let n = unsafe { libc::process_vm_readv(tid, &raw const local, 1, &raw const remote, 1, 0) };
    match usize::try_from(n) {
        Ok(n) if n == buf.len() => Ok(()),
        Ok(_) => Err(libc::EFAULT),
        Err(_) => Err(errno()),
    }
}

fn sockopt_int(fd: &OwnedFd, option: c_int) -> Result<c_int, i32> {
    let mut value: c_int = 0;
    let mut len = std::mem::size_of::<c_int>() as libc::socklen_t;
    // SAFETY: getsockopt writes one int and its length on this frame.
    let rc = unsafe {
        libc::getsockopt(
            fd.as_raw_fd(),
            libc::SOL_SOCKET,
            option,
            (&raw mut value).cast(),
            &raw mut len,
        )
    };
    check_int(rc).map(|()| value)
}

/// The socket's family, type and protocol (`SO_DOMAIN`, `SO_TYPE`,
/// `SO_PROTOCOL`); `ENOTSOCK` for another kind of file.
pub(crate) fn socket_kind(fd: &OwnedFd) -> Result<(c_int, c_int, c_int), i32> {
    Ok((
        sockopt_int(fd, libc::SO_DOMAIN)?,
        sockopt_int(fd, libc::SO_TYPE)?,
        sockopt_int(fd, libc::SO_PROTOCOL)?,
    ))
}

/// The socket's own address (`getsockname`): its bytes and length.
pub(crate) fn local_address(fd: &OwnedFd) -> Result<([u8; 128], usize), i32> {
    let mut buf = [0u8; 128];
    let mut len = buf.len() as libc::socklen_t;
    // SAFETY: getsockname writes at most `len` bytes into `buf` on this
    // frame and the length into `len`.
    let rc = unsafe { libc::getsockname(fd.as_raw_fd(), buf.as_mut_ptr().cast(), &raw mut len) };
    check_int(rc).map(|()| (buf, (len as usize).min(buf.len())))
}

/// Whether the open file description is non-blocking.
pub(crate) fn nonblocking(fd: &OwnedFd) -> Result<bool, i32> {
    // SAFETY: fcntl F_GETFL with no argument.
    let flags = unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_GETFL) };
    if flags < 0 {
        return Err(errno());
    }
    Ok(flags & libc::O_NONBLOCK != 0)
}

/// A socket call the supervisor performs on a duplicate.
pub(crate) enum NetCall<'a> {
    Connect(&'a [u8]),
    Bind(&'a [u8]),
    Listen(c_int),
}

/// Performs `call` on `fd` with the supervisor's own copy of the address:
/// the kernel's result.
pub(crate) fn perform(fd: &OwnedFd, call: &NetCall<'_>) -> Result<(), i32> {
    let len = |a: &[u8]| a.len() as libc::socklen_t;
    // SAFETY: each address is a buffer of the supervisor's of the length
    // given; listen takes integers.
    let rc = unsafe {
        match call {
            NetCall::Connect(addr) => {
                libc::connect(fd.as_raw_fd(), addr.as_ptr().cast(), len(addr))
            }
            NetCall::Bind(addr) => libc::bind(fd.as_raw_fd(), addr.as_ptr().cast(), len(addr)),
            NetCall::Listen(backlog) => libc::listen(fd.as_raw_fd(), *backlog),
        }
    };
    check_int(rc)
}

/// Answers notification `id` with `result`: the call returns the value, or
/// fails with the errno. Never `CONTINUE`.
pub(crate) fn answer(listener: &OwnedFd, id: u64, result: Result<i64, i32>) -> Result<(), i32> {
    let (val, error) = match result {
        Ok(val) => (val, 0),
        Err(errno) => (0, -errno),
    };
    let mut resp = libc::seccomp_notif_resp {
        id,
        val,
        error,
        flags: 0,
    };
    // SAFETY: the ioctl reads the structure on this frame.
    let rc = unsafe {
        libc::ioctl(
            listener.as_raw_fd(),
            libc::SECCOMP_IOCTL_NOTIF_SEND,
            &raw mut resp,
        )
    };
    if rc != 0 { Err(errno()) } else { Ok(()) }
}

/// Sends the confirmation the child waits for: `1`, or `0` and `errno`.
pub(crate) fn confirm(socket: &OwnedFd, result: Result<(), i32>) -> Result<(), i32> {
    let mut message = [0u8; 5];
    match result {
        Ok(()) => message[0] = 1,
        Err(errno) => message[1..].copy_from_slice(&errno.to_le_bytes()),
    }
    // SAFETY: send five bytes from this frame.
    let n = unsafe {
        libc::send(
            socket.as_raw_fd(),
            message.as_ptr().cast(),
            message.len(),
            libc::MSG_NOSIGNAL,
        )
    };
    if n == 5 { Ok(()) } else { Err(errno()) }
}

/// Whether this process may take descriptors with `pidfd_getfd` (its own,
/// so no access check applies): `Err` with the errno when a seccomp filter
/// (Docker's default profile without `CAP_SYS_PTRACE`) or the kernel
/// (`ENOSYS` before Linux 5.6) refuses the call.
pub(crate) fn probe_getfd() -> Result<(), i32> {
    // SAFETY: getpid has no arguments and cannot fail.
    let pidfd = pidfd_open(unsafe { libc::getpid() })?;
    pidfd_getfd(&pidfd, pidfd.as_raw_fd()).map(drop)
}

/// `ptrace_scope` of the Yama LSM (`None` without Yama).
pub(crate) fn yama_ptrace_scope() -> Option<u8> {
    std::fs::read_to_string("/proc/sys/kernel/yama/ptrace_scope")
        .ok()
        .and_then(|s| s.trim().parse().ok())
}

/// The host's first unprivileged port (1024 when unreadable).
pub(crate) fn unprivileged_port_start() -> u16 {
    std::fs::read_to_string("/proc/sys/net/ipv4/ip_unprivileged_port_start")
        .ok()
        .and_then(|s| s.trim().parse().ok())
        .unwrap_or(1024)
}

/// Whether notification `id` is still pending (its caller still blocked).
pub(crate) fn notification_valid(listener: &OwnedFd, id: u64) -> bool {
    // SAFETY: the ioctl reads one u64 on this frame.
    unsafe {
        libc::ioctl(
            listener.as_raw_fd(),
            libc::SECCOMP_IOCTL_NOTIF_ID_VALID,
            &raw const id,
        ) == 0
    }
}

/// Prepares the run's DNS socket (`v6`: an IPv6 one that serves both
/// families): the destination of each query is reported, an answer may
/// leave from it though no interface has it, and a receive returns at least
/// once a second.
#[cfg(feature = "proxy")]
pub(crate) fn prepare_dns(fd: &OwnedFd, v6: bool) -> Result<(), i32> {
    let on: c_int = 1;
    let second = libc::timeval {
        tv_sec: 1,
        tv_usec: 0,
    };
    let options: &[(c_int, c_int)] = if v6 {
        &[
            (libc::IPPROTO_IPV6, libc::IPV6_RECVPKTINFO),
            (libc::IPPROTO_IPV6, libc::IPV6_FREEBIND),
        ]
    } else {
        &[(libc::IPPROTO_IP, libc::IP_PKTINFO)]
    };
    for &(level, option) in options {
        // SAFETY: setsockopt reads an int on this frame.
        check_int(unsafe {
            libc::setsockopt(
                fd.as_raw_fd(),
                level,
                option,
                (&raw const on).cast(),
                std::mem::size_of::<c_int>() as libc::socklen_t,
            )
        })?;
    }
    // SAFETY: setsockopt reads a timeval on this frame.
    check_int(unsafe {
        libc::setsockopt(
            fd.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_RCVTIMEO,
            (&raw const second).cast(),
            std::mem::size_of::<libc::timeval>() as libc::socklen_t,
        )
    })
}

/// Where a query came from and the address it was sent to.
#[cfg(feature = "proxy")]
pub(crate) struct QueryFrom {
    peer: libc::sockaddr_storage,
    peer_len: libc::socklen_t,
    to: PacketInfo,
}

/// The kernel's report of a datagram's destination, by the socket's family.
#[cfg(feature = "proxy")]
enum PacketInfo {
    V4(libc::in_addr),
    V6(libc::in6_addr),
}

/// Receives one query into `buf`: its length and where it came from.
#[cfg(feature = "proxy")]
pub(crate) fn receive_query(fd: &OwnedFd, buf: &mut [u8]) -> Result<(usize, QueryFrom), i32> {
    // SAFETY: zeroed address and control buffers are valid to fill.
    let mut peer: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
    let mut control = [0u64; 8];
    let mut iov = libc::iovec {
        iov_base: buf.as_mut_ptr().cast(),
        iov_len: buf.len(),
    };
    // SAFETY: a zeroed msghdr is a valid empty message.
    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_name = (&raw mut peer).cast();
    msg.msg_namelen = std::mem::size_of::<libc::sockaddr_storage>() as libc::socklen_t;
    msg.msg_iov = &raw mut iov;
    msg.msg_iovlen = 1;
    msg.msg_control = control.as_mut_ptr().cast();
    msg.msg_controllen = std::mem::size_of_val(&control) as _;
    // SAFETY: every buffer msg points to lives on this frame or is `buf`.
    let n = unsafe { libc::recvmsg(fd.as_raw_fd(), &raw mut msg, 0) };
    if n < 0 {
        return Err(errno());
    }
    if n == 0 && msg.msg_namelen == 0 {
        // Shut down.
        return Err(libc::ESHUTDOWN);
    }
    let mut to = None;
    // SAFETY: the kernel filled msg; the CMSG macros stay within
    // msg_controllen, and the data of an IP_PKTINFO header is an
    // in_pktinfo, of an IPV6_PKTINFO header an in6_pktinfo.
    unsafe {
        let mut header = libc::CMSG_FIRSTHDR(&raw const msg);
        while !header.is_null() {
            let data = libc::CMSG_DATA(header);
            match ((*header).cmsg_level, (*header).cmsg_type) {
                (libc::IPPROTO_IP, libc::IP_PKTINFO) => {
                    let info: libc::in_pktinfo = std::ptr::read_unaligned(data.cast());
                    to = Some(PacketInfo::V4(info.ipi_addr));
                }
                (libc::IPPROTO_IPV6, libc::IPV6_PKTINFO) => {
                    let info: libc::in6_pktinfo = std::ptr::read_unaligned(data.cast());
                    to = Some(PacketInfo::V6(info.ipi6_addr));
                }
                _ => {}
            }
            header = libc::CMSG_NXTHDR(&raw const msg, header);
        }
    }
    let from = QueryFrom {
        peer,
        peer_len: msg.msg_namelen,
        to: to.ok_or(libc::EPROTO)?,
    };
    Ok((n as usize, from))
}

/// Sends `answer` to where `from` came from, from the address the query was
/// sent to (a resolver accepts an answer only from its nameserver).
#[cfg(feature = "proxy")]
pub(crate) fn send_answer(fd: &OwnedFd, answer: &[u8], from: &QueryFrom) -> Result<(), i32> {
    /// Puts `info` into the one control header `msg` has room for.
    // SAFETY: callers point `msg.msg_control` at zeroed, aligned memory of
    // at least `CMSG_SPACE(size_of::<T>())` bytes.
    unsafe fn control<T>(msg: &mut libc::msghdr, level: c_int, kind: c_int, info: T) {
        let size = std::mem::size_of::<T>() as u32;
        // SAFETY: the caller's promise; CMSG_SPACE and CMSG_LEN only
        // compute sizes.
        unsafe {
            msg.msg_controllen = libc::CMSG_SPACE(size) as _;
            let header = libc::CMSG_FIRSTHDR(&raw const *msg);
            (*header).cmsg_level = level;
            (*header).cmsg_type = kind;
            (*header).cmsg_len = libc::CMSG_LEN(size) as _;
            std::ptr::write_unaligned(libc::CMSG_DATA(header).cast(), info);
        }
    }
    let mut iov = libc::iovec {
        iov_base: answer.as_ptr().cast_mut().cast(),
        iov_len: answer.len(),
    };
    let mut buffer = [0u64; 8];
    let mut peer = from.peer;
    // SAFETY: a zeroed msghdr is a valid empty message.
    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_name = (&raw mut peer).cast();
    msg.msg_namelen = from.peer_len;
    msg.msg_iov = &raw mut iov;
    msg.msg_iovlen = 1;
    msg.msg_control = buffer.as_mut_ptr().cast();
    // SAFETY: `buffer` is 64 zeroed bytes, more than either header takes;
    // every buffer msg points to lives on this frame.
    let n = unsafe {
        match from.to {
            PacketInfo::V4(to) => {
                let info = libc::in_pktinfo {
                    ipi_ifindex: 0,
                    ipi_spec_dst: to,
                    ipi_addr: libc::in_addr { s_addr: 0 },
                };
                control(&mut msg, libc::IPPROTO_IP, libc::IP_PKTINFO, info);
            }
            PacketInfo::V6(to) => {
                let info = libc::in6_pktinfo {
                    ipi6_addr: to,
                    ipi6_ifindex: 0,
                };
                control(&mut msg, libc::IPPROTO_IPV6, libc::IPV6_PKTINFO, info);
            }
        }
        libc::sendmsg(fd.as_raw_fd(), &raw const msg, libc::MSG_NOSIGNAL)
    };
    if n < 0 { Err(errno()) } else { Ok(()) }
}

/// Shuts a socket down both ways (a receive in progress returns).
#[cfg(feature = "proxy")]
pub(crate) fn shut_down(fd: &OwnedFd) {
    // SAFETY: shutdown with integer arguments.
    unsafe { libc::shutdown(fd.as_raw_fd(), libc::SHUT_RDWR) };
}

/// Waits up to `timeout_ms` for a connect in progress on `fd` to complete:
/// its result (`SO_ERROR`).
pub(crate) fn wait_connected(fd: &OwnedFd, timeout_ms: c_int) -> Result<(), i32> {
    let mut p = libc::pollfd {
        fd: fd.as_raw_fd(),
        events: libc::POLLOUT,
        revents: 0,
    };
    // SAFETY: poll on one pollfd on this frame.
    let n = unsafe { libc::poll(&raw mut p, 1, timeout_ms) };
    if n < 0 {
        return Err(errno());
    }
    if n == 0 {
        return Err(libc::ETIMEDOUT);
    }
    match sockopt_int(fd, libc::SO_ERROR)? {
        0 => Ok(()),
        e => Err(e),
    }
}

/// Writes all of `bytes` to the connected socket `fd`, waiting for room
/// where it is non-blocking (a fresh connection's buffer always has it).
pub(crate) fn send_all(fd: &OwnedFd, mut bytes: &[u8]) -> Result<(), i32> {
    while !bytes.is_empty() {
        // SAFETY: send from a buffer of the caller's of the given length.
        let n = unsafe {
            libc::send(
                fd.as_raw_fd(),
                bytes.as_ptr().cast(),
                bytes.len(),
                libc::MSG_NOSIGNAL,
            )
        };
        match n {
            n if n > 0 => bytes = &bytes[n as usize..],
            _ if errno() == libc::EAGAIN => {
                let mut p = libc::pollfd {
                    fd: fd.as_raw_fd(),
                    events: libc::POLLOUT,
                    revents: 0,
                };
                // SAFETY: poll on one pollfd on this frame.
                if unsafe { libc::poll(&raw mut p, 1, 1000) } <= 0 {
                    return Err(libc::ETIMEDOUT);
                }
            }
            _ => return Err(errno()),
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn insn_has_the_layout_of_sock_filter() {
        assert_eq!(
            std::mem::size_of::<Insn>(),
            std::mem::size_of::<libc::sock_filter>()
        );
        assert_eq!(
            std::mem::align_of::<Insn>(),
            std::mem::align_of::<libc::sock_filter>()
        );
    }

    #[test]
    fn step_codes_round_trip() {
        assert_eq!(decode_step(step_code(steps::VERIFY, 13)), Some((12, 13)));
        assert_eq!(decode_step(13), None);
    }
}
