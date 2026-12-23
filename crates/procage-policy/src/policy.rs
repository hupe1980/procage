//! The intent layer: what a child may do, independent of the backend.
//!
//! A policy states what a child may do; [`crate::lower()`] turns it into a
//! plan, and procage's spawn backends apply the plan. [`Policy::default()`]
//! allows nothing: no file access, no network, no process creation, no
//! signals, no IPC, an empty environment, no terminal. There is no way to
//! express allow-by-default.

use alloc::collections::BTreeSet;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;
use core::str::FromStr;

use crate::glob::Glob;
use crate::linux;
use crate::name::{GrantName, Port};
use crate::path::AbsPath;
use crate::seatbelt;

/// The kind of access a file rule or grant gives.
///
/// Closed: these five kinds are the model of file access (allow read,
/// write or exec; take write or all access away), and every backend lowers
/// each of them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[cfg_attr(
    feature = "serde",
    derive(serde::Serialize, serde::Deserialize),
    serde(rename_all = "kebab-case")
)]
pub enum Access {
    /// Read files and list directories.
    Read,
    /// Read and write (create, modify, delete).
    Write,
    /// Read and execute.
    Exec,
    /// Read-only inside a writable tree: the policy takes write access away
    /// even where another rule gives it.
    Protect,
    /// Neither readable nor writable inside a readable tree: the policy takes
    /// all access away even where another rule gives it.
    Hide,
}

/// What a file rule applies to. The kind is always chosen explicitly.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[cfg_attr(
    feature = "serde",
    derive(serde::Serialize, serde::Deserialize),
    serde(rename_all = "kebab-case")
)]
#[non_exhaustive]
pub enum FsTarget {
    /// Exactly this path.
    Literal(AbsPath),
    /// This path and everything below it.
    Subpath(AbsPath),
    /// Every path the glob matches.
    Glob(Glob),
}

/// One file rule.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[cfg_attr(
    feature = "serde",
    derive(serde::Serialize, serde::Deserialize),
    serde(deny_unknown_fields)
)]
pub struct FsRule {
    /// The access given (or, for protect and hide, taken away).
    pub access: Access,
    /// What it applies to.
    pub target: FsTarget,
}

impl FsRule {
    /// A rule giving `access` to `target`.
    pub fn new(access: Access, target: FsTarget) -> Self {
        Self { access, target }
    }

    /// A rule giving `access` to `path` and everything below it
    /// ([`FsTarget::Subpath`]).
    ///
    /// ```
    /// use procage_policy::{AbsPath, Access, FsRule};
    /// let rule = FsRule::tree(Access::Write, AbsPath::new("/work")?);
    /// # Ok::<(), procage_policy::PathError>(())
    /// ```
    pub fn tree(access: Access, path: AbsPath) -> Self {
        Self::new(access, FsTarget::Subpath(path))
    }

    /// A rule giving `access` to exactly `path` ([`FsTarget::Literal`]).
    pub fn file(access: Access, path: AbsPath) -> Self {
        Self::new(access, FsTarget::Literal(path))
    }
}

/// A set of ports.
///
/// Closed: every port, or a list of them.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[cfg_attr(
    feature = "serde",
    derive(serde::Serialize, serde::Deserialize),
    serde(rename_all = "kebab-case")
)]
pub enum Ports {
    /// Every port.
    Any,
    /// These ports (at least one).
    List(BTreeSet<Port>),
}

/// Network access.
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash)]
#[cfg_attr(
    feature = "serde",
    derive(serde::Serialize, serde::Deserialize),
    serde(rename_all = "kebab-case", deny_unknown_fields)
)]
#[non_exhaustive]
pub enum Network {
    /// No network at all.
    #[default]
    None,
    /// Connect to and listen on the loopback interface. On Linux (both
    /// tiers) TCP only, through the run's seccomp supervisor: connect to
    /// `127.0.0.0/8` and `::1` at the ports, bind there at unprivileged
    /// ports (port 0 with [`Ports::Any`]), listen only there; UDP sockets
    /// are refused.
    Loopback(Ports),
    /// Connect only to the run's own proxy, which reaches the hosts the
    /// allowlist names and nothing else. Each run gets the proxy on
    /// loopback listeners of its own (HTTP `CONNECT` and SOCKS5, both
    /// decided by this allowlist), and the proxy variables (`HTTP_PROXY`,
    /// `HTTPS_PROXY`, `ALL_PROXY`) name them. macOS, Linux tier T1 (a
    /// network namespace) and T2 (the run's seccomp supervisor, which needs
    /// `pidfd_getfd`). Needs procage's `proxy` feature (on by default).
    ///
    /// On Linux tier T1 programs that ignore the proxy variables reach the
    /// same hosts through the same proxy: the run answers its own DNS (an
    /// allowed name gets addresses of the run's own, from `198.18.0.0/15`
    /// and `2001:2::/48`, any other name `NXDOMAIN`) and its seccomp
    /// supervisor routes a connect to such an address, or to an allowlisted
    /// range, to the proxy, which decides it as a `CONNECT`.
    ///
    /// procage's `CageOptions::with_proxy_decider` lets the caller allow,
    /// per run, hosts and ports the allowlist does not name.
    ///
    /// A proxy of the caller's own on a fixed loopback port (for URL-level
    /// rules, a TLS-terminating one) is [`Network::Loopback`] with the
    /// proxy variables set on the command.
    Proxy(crate::net::Allowlist),
    /// Connect to and listen on any IP address. Unix sockets only at
    /// [`Ipc::unix_sockets`], as with the network off, so the D-Bus and
    /// container-engine sockets stay out of reach on every Linux tier. On
    /// macOS the system resolver's socket stays reachable, so names resolve.
    Ip,
    /// Unrestricted network, Unix sockets included.
    All,
}

/// Where the child may execute programs.
///
/// Under [`Program`](Exec::Program) and [`Never`](Exec::Never) each spawn
/// allows its own program (found as `execvp` finds it); the base executes
/// nothing, and no `Exec` rule or grant may exist. A script cannot be the
/// program: start its interpreter instead.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
#[cfg_attr(
    feature = "serde",
    derive(serde::Serialize, serde::Deserialize),
    serde(rename_all = "kebab-case")
)]
#[non_exhaustive]
pub enum Exec {
    /// Where an [`Access::Exec`] rule, a grant or the base allows it.
    #[default]
    Granted,
    /// Anywhere the child can read.
    Any,
    /// The program, once: nothing executes after the start.
    ///
    /// Linux: exact; where no seccomp supervisor can run (an enclosing
    /// filter has a listener, or `Cage::exec`) it is the gap `exec-never`.
    /// macOS: needs a base; the program may execute itself again.
    Never,
    /// The program, as often as it likes (Python `multiprocessing`,
    /// `child_process.fork`, `/proc/self/exe`).
    ///
    /// macOS: exact, needs a base. Linux: the gap `exec-program`, since the
    /// program's ELF interpreter can start any ELF file the run can read.
    Program,
}

impl Exec {
    /// Whether the run may execute only its program (`Program` or `Never`).
    pub fn program_only(self) -> bool {
        matches!(self, Exec::Program | Exec::Never)
    }
}

/// Which processes the child may signal.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
#[cfg_attr(
    feature = "serde",
    derive(serde::Serialize, serde::Deserialize),
    serde(rename_all = "kebab-case")
)]
#[non_exhaustive]
pub enum Signals {
    /// Itself and its descendants.
    SelfAndChildren,
    /// Every process the operating system lets it signal: on Linux, every
    /// process of the same user. Hard-deny classes still apply. For hosts
    /// that cannot keep signals within the run (Linux tier T2 below Landlock
    /// ABI 6 where the run's supervisor cannot take the child's
    /// descriptors), chosen knowingly; procage never picks it on its own.
    SameUser,
    /// None.
    #[default]
    None,
}

/// How long the processes the child starts may live. It matters only when
/// the child may fork.
///
/// The run ends when the child's handle is dropped or kills it. A child that
/// exits by itself does not end the run.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
#[cfg_attr(
    feature = "serde",
    derive(serde::Serialize, serde::Deserialize),
    serde(rename_all = "kebab-case")
)]
#[non_exhaustive]
pub enum Lifetime {
    /// Every process the child starts belongs to the run and is killed when
    /// it ends, wherever it was reparented and also after the child exited.
    ///
    /// On Linux tier T1 the run is a PID namespace of its own (except with
    /// `Signals::SameUser`): ending it ends every process in it, and nothing
    /// is refused. Without the namespace (tier T2, `Signals::SameUser`,
    /// `Cage::exec`), `setsid` fails with `EPERM` inside the cage, so every
    /// descendant stays in the child's session, process groups included
    /// (with `Tty::Inherit` or `Cage::exec`, which keep the caller's
    /// session, `setpgid` fails too).
    /// Programs that daemonize fail there (git's automatic
    /// `gc --auto` prints `setsid failed`; set `gc.autoDetach=false` for
    /// caged git). On macOS, where
    /// the sandbox cannot filter those calls, the run's processes carry a
    /// marker in their sandbox profile and are found by it.
    #[default]
    Run,
    /// Programs may start their own sessions and process groups (job-control
    /// shells). On Linux tier T1 it behaves like [`Lifetime::Run`]; on T2 the
    /// run kills the child's process group and the
    /// descendants found from the child, so a descendant whose parent exits
    /// in a session of its own outlives the run. On macOS it behaves like
    /// [`Lifetime::Run`].
    Tree,
}

/// Process creation and signals.
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash)]
#[cfg_attr(
    feature = "serde",
    derive(serde::Serialize, serde::Deserialize),
    serde(deny_unknown_fields, default)
)]
#[non_exhaustive]
pub struct Process {
    /// Where programs may be executed.
    pub exec: Exec,
    /// Whether the child may create processes.
    pub fork: bool,
    /// Which processes it may signal.
    pub signals: Signals,
    /// How long the processes it starts may live.
    pub lifetime: Lifetime,
}

/// Inter-process communication.
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash)]
#[cfg_attr(
    feature = "serde",
    derive(serde::Serialize, serde::Deserialize),
    serde(deny_unknown_fields, default)
)]
#[non_exhaustive]
pub struct Ipc {
    /// POSIX shared memory.
    pub posix_shm: bool,
    /// System V IPC (shared memory, semaphores, message queues).
    pub sysv: bool,
    /// Unix-domain sockets at or under these paths: the child may create
    /// Unix sockets and bind, listen on and connect to pathname sockets
    /// here, whatever [`Network`] says. Binding also needs write access to
    /// the directory, as for any new file. Socket addresses are short (104
    /// bytes on macOS, 108 on Linux), so keep these paths short. On Linux
    /// below Landlock ABI 9 this
    /// is approximated on tier T1 (listening sockets elsewhere are masked at
    /// spawn) and refused on tier T2; see the lowering table.
    pub unix_sockets: Vec<AbsPath>,
}

/// The child's environment. Carried into the plan for the spawn backend.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
#[cfg_attr(
    feature = "serde",
    derive(serde::Serialize, serde::Deserialize),
    serde(rename_all = "kebab-case", deny_unknown_fields)
)]
#[non_exhaustive]
pub enum EnvPolicy {
    /// Only these variables are passed.
    Allowlist(Vec<String>),
    /// Every variable except these is passed.
    Passthrough {
        /// Variables that are never passed.
        deny: Vec<String>,
    },
}

impl Default for EnvPolicy {
    fn default() -> Self {
        EnvPolicy::Allowlist(Vec::new())
    }
}

/// Resource limits. Carried into the plan for the spawn backend.
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash)]
#[cfg_attr(
    feature = "serde",
    derive(serde::Serialize, serde::Deserialize),
    serde(deny_unknown_fields, default)
)]
#[non_exhaustive]
pub struct Rlimits {
    /// Maximum number of processes.
    pub nproc: Option<u64>,
    /// CPU time in seconds.
    pub cpu_seconds: Option<u64>,
    /// Largest file the child may write, in bytes.
    pub fsize_bytes: Option<u64>,
    /// Maximum number of open files.
    pub nofile: Option<u64>,
    /// Private writable memory per process, in bytes: heap, stacks and
    /// anonymous writable mappings (`RLIMIT_DATA`). An allocation past it
    /// fails (`ENOMEM`); memory reserved without access (`PROT_NONE`, as V8
    /// and Go reserve address space) does not count. Linux only: macOS does
    /// not enforce it, so there it is the gap `limit-data`.
    pub data_bytes: Option<u64>,
    /// Memory of all processes of the run together, in bytes: what they
    /// allocate, shared memory, the files they write to a tmpfs, and the
    /// kernel's memory for them. The run is ended when it cannot stay
    /// below. Linux only, in a cgroup the caller names (`procage`'s
    /// `CageOptionsExt::with_cgroup`); anywhere else it is the gap
    /// `limit-run-memory`.
    // Left out when unset, so older policies keep their digests.
    #[cfg_attr(feature = "serde", serde(skip_serializing_if = "Option::is_none"))]
    pub run_memory_bytes: Option<u64>,
    /// Core dump size in bytes (0 by default: no core dumps).
    pub core_bytes: u64,
}

/// The child's terminal. Carried into the plan for the spawn backend.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
#[cfg_attr(
    feature = "serde",
    derive(serde::Serialize, serde::Deserialize),
    serde(rename_all = "kebab-case")
)]
#[non_exhaustive]
pub enum Tty {
    /// No controlling terminal.
    #[default]
    None,
    /// The caller's terminal.
    Inherit,
    /// A new pseudo-terminal.
    NewPty,
}

/// The rules that let ordinary programs and developer tools start (see
/// [`crate::base`]). A policy has none unless it names one.
///
/// Quiet denies (benign probes kept out of the violation record) may change
/// in any release; a new allow is a Security entry in the changelog.
/// Receipts record the base's revision, a digest of its rules.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[cfg_attr(
    feature = "serde",
    derive(serde::Serialize, serde::Deserialize),
    serde(rename_all = "kebab-case")
)]
#[non_exhaustive]
pub enum Base {
    /// No base: only what the policy states.
    #[default]
    None,
    /// System code, data, devices and services, and developer tools (Xcode,
    /// the Command Line Tools, Homebrew); benign probes denied quietly.
    System,
    /// What a dynamically linked program needs to load and start, and
    /// nothing to look around with: the dynamic loader and the system's
    /// shared libraries (read and map, never list), the standard devices.
    /// No system data (`/etc`), no system programs, no developer tools.
    /// For a program the caller knows, such as a renderer.
    Runtime,
}

/// A member of the hard-deny tier, emitted last in every plan.
///
/// A class can be removed only by naming it in [`Policy::waive`], and every
/// waiver is listed in the plan.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[cfg_attr(
    feature = "serde",
    derive(serde::Serialize, serde::Deserialize),
    serde(try_from = "String", into = "String")
)]
#[non_exhaustive]
pub enum HardDenyClass {
    /// macOS `fcntl` commands that modify a file through a read-only fd.
    FcntlModify,
    /// setuid/setgid writes and setuid/setgid execution.
    Privilege,
    /// Handing work to unsandboxed services: on macOS Launch Services, Apple
    /// events, the pasteboard and XPC services; on Linux the D-Bus buses and
    /// the systemd service managers' sockets (connect denied).
    ServiceHandoff,
    /// Task ports, signals, ptrace and reading other processes (on macOS
    /// their arguments and environment); the run's own processes stay
    /// readable.
    ProcessAccess,
    /// Renaming a writable root or an ancestor of a protected or hidden path.
    RenameAnchors,
    /// Injecting keystrokes into a terminal (TIOCSTI, TIOCLINUX).
    TerminalInjection,
    /// Linux kernel interfaces with a large attack surface (io_uring, bpf,
    /// perf events, userfaultfd, keyrings).
    KernelSurface,
    /// Creating or entering Linux namespaces and changing mounts.
    Namespaces,
    /// Linux socket families that bypass socket and file filters (AF_VSOCK,
    /// AF_NETLINK).
    SocketFamilies,
    /// Credentials and private data in home directories (read and write
    /// denied).
    Secrets,
    /// Files an unsandboxed tool later runs or reads as configuration (git
    /// hooks and config, rc files, editor and agent config; write denied).
    TrustHandoff,
    /// Launch agents, launch daemons and login items (write denied).
    Persistence,
    /// Container engines' control sockets (Docker, Podman, containerd,
    /// BuildKit, Incus and LXD; on macOS also Colima, OrbStack, Lima, Rancher
    /// Desktop and Podman machines): connect denied. A build that needs an
    /// engine waives exactly this class.
    ContainerEngines,
}

impl HardDenyClass {
    /// Every class, in emission order.
    pub const ALL: &'static [HardDenyClass] = &[
        HardDenyClass::FcntlModify,
        HardDenyClass::Privilege,
        HardDenyClass::ServiceHandoff,
        HardDenyClass::ProcessAccess,
        HardDenyClass::RenameAnchors,
        HardDenyClass::TerminalInjection,
        HardDenyClass::KernelSurface,
        HardDenyClass::Namespaces,
        HardDenyClass::SocketFamilies,
        HardDenyClass::Secrets,
        HardDenyClass::TrustHandoff,
        HardDenyClass::Persistence,
        HardDenyClass::ContainerEngines,
    ];

    /// The kebab-case name.
    pub fn as_str(self) -> &'static str {
        match self {
            HardDenyClass::FcntlModify => "fcntl-modify",
            HardDenyClass::Privilege => "privilege",
            HardDenyClass::ServiceHandoff => "service-handoff",
            HardDenyClass::ProcessAccess => "process-access",
            HardDenyClass::RenameAnchors => "rename-anchors",
            HardDenyClass::TerminalInjection => "terminal-injection",
            HardDenyClass::KernelSurface => "kernel-surface",
            HardDenyClass::Namespaces => "namespaces",
            HardDenyClass::SocketFamilies => "socket-families",
            HardDenyClass::Secrets => "secrets",
            HardDenyClass::TrustHandoff => "trust-handoff",
            HardDenyClass::Persistence => "persistence",
            HardDenyClass::ContainerEngines => "container-engines",
        }
    }
}

/// A name that is not a hard-deny class.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnknownClass(pub String);

impl fmt::Display for UnknownClass {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "unknown hard-deny class {:?}", self.0)
    }
}

impl core::error::Error for UnknownClass {}

impl FromStr for HardDenyClass {
    type Err = UnknownClass;

    fn from_str(name: &str) -> Result<Self, UnknownClass> {
        HardDenyClass::ALL
            .iter()
            .copied()
            .find(|c| c.as_str() == name)
            .ok_or_else(|| UnknownClass(name.into()))
    }
}

impl TryFrom<String> for HardDenyClass {
    type Error = UnknownClass;

    fn try_from(name: String) -> Result<Self, UnknownClass> {
        name.parse()
    }
}

impl From<HardDenyClass> for String {
    fn from(class: HardDenyClass) -> String {
        class.as_str().into()
    }
}

impl fmt::Display for HardDenyClass {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// The preset a policy was built from, for receipts.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[cfg_attr(
    feature = "serde",
    derive(serde::Serialize, serde::Deserialize),
    serde(deny_unknown_fields)
)]
#[non_exhaustive]
pub struct PresetTag {
    /// The preset's name, e.g. `agent_workspace`.
    pub name: String,
}

impl PresetTag {
    /// The tag of the preset `name`.
    pub fn new(name: impl Into<String>) -> PresetTag {
        PresetTag { name: name.into() }
    }
}

/// A named slot for a path that is bound per spawn.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[cfg_attr(
    feature = "serde",
    derive(serde::Serialize, serde::Deserialize),
    serde(deny_unknown_fields)
)]
pub struct Grant {
    /// The slot's name.
    pub name: GrantName,
    /// Read, write or exec.
    pub access: Access,
}

/// The grant name procage binds itself: each run gets a private temporary
/// directory, created empty at spawn, removed when the run ends, and set as
/// the child's `TMPDIR`. A policy declares it like any grant; a spawn
/// cannot bind it.
pub const TMPDIR_GRANT: &str = "tmpdir";

/// The portable policy.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[cfg_attr(
    feature = "serde",
    derive(serde::Serialize, serde::Deserialize),
    serde(from = "crate::format::PolicyRepr", into = "crate::format::PolicyRepr")
)]
#[non_exhaustive]
pub struct Policy {
    /// File rules, in any order.
    pub fs: Vec<FsRule>,
    /// Network access.
    pub net: Network,
    /// Process creation and signals.
    pub process: Process,
    /// Inter-process communication.
    pub ipc: Ipc,
    /// The child's environment.
    pub env: EnvPolicy,
    /// Resource limits.
    pub limits: Rlimits,
    /// The child's terminal.
    pub tty: Tty,
    /// The base profile.
    pub base: Base,
    /// The preset this policy was built from, if any (informational).
    pub preset: Option<PresetTag>,
    /// The directory a run starts in when its command names none (a
    /// directory set on the command wins). It gives no access: a read,
    /// write or exec rule of the policy must cover it
    /// ([`PolicyError::Workdir`]). Every preset that takes a workspace sets
    /// it to the workspace; `None` starts runs in the caller's directory.
    pub workdir: Option<AbsPath>,
    /// Hard-deny classes removed by name.
    pub waive: BTreeSet<HardDenyClass>,
    /// Approximations the policy accepts, by construct name: where a
    /// target can only approximate one of them, the cage is built and the
    /// plan, the receipt and `explain` list the approximation, as for
    /// [`LowerOptions::allow_degrade`](crate::LowerOptions::allow_degrade).
    /// Part of the policy, so of its digest. Presets accept
    /// [`Construct::GrantTmpdir`](crate::Construct::GrantTmpdir) only.
    pub accept: BTreeSet<crate::lower::Construct>,
    /// Per-spawn grants.
    pub grants: Vec<Grant>,
    /// Raw Seatbelt rules (macOS only).
    pub seatbelt: Option<seatbelt::Layer>,
    /// Raw Linux additions (Linux only).
    pub linux: Option<linux::Layer>,
}

/// A policy whose parts contradict each other.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[non_exhaustive]
pub enum PolicyError {
    /// `Exec::Never` or `Exec::Program` together with an `Exec` rule or
    /// grant.
    ExecConflict,
    /// The `workdir` is not readable under the policy's own rules: no read,
    /// write or exec rule (literal or subpath) covers it, or a hide rule
    /// does. A run would start where it cannot read.
    Workdir {
        /// The directory.
        path: AbsPath,
    },
    /// `Ports::List` with no port.
    EmptyPorts,
    /// A grant whose access is protect or hide.
    GrantAccess {
        /// The grant.
        name: GrantName,
    },
    /// Two grants with the same name.
    DuplicateGrant {
        /// The grant.
        name: GrantName,
    },
    /// A raw Seatbelt rule without operations.
    EmptyOperations {
        /// Index of the rule in the layer.
        index: usize,
    },
    /// A Linux layer path rule whose access is protect or hide.
    LandlockExtraAccess {
        /// The path.
        path: AbsPath,
    },
}

impl fmt::Display for PolicyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            PolicyError::ExecConflict => f.write_str(
                "exec is `never` or `program` (only the spawned program) but a rule or \
                     grant allows exec: remove it, or use `granted`",
            ),
            PolicyError::Workdir { path } => write!(
                f,
                "the workdir {path} is not readable under the policy: add a read rule for it, \
                 or choose a directory a rule grants"
            ),
            PolicyError::EmptyPorts => f.write_str("a port list is empty"),
            PolicyError::GrantAccess { name } => {
                write!(f, "grant {name} must give read, write or exec")
            }
            PolicyError::DuplicateGrant { name } => write!(f, "grant {name} is defined twice"),
            PolicyError::EmptyOperations { index } => {
                write!(f, "raw Seatbelt rule {index} has no operation")
            }
            PolicyError::LandlockExtraAccess { path } => {
                write!(
                    f,
                    "Linux layer rule for {path} must give read, write or exec"
                )
            }
        }
    }
}

impl core::error::Error for PolicyError {}

fn ports_ok(ports: &Ports) -> bool {
    !matches!(ports, Ports::List(list) if list.is_empty())
}

impl Policy {
    /// Whether a read, write or exec rule (literal or subpath) covers
    /// `dir` and no hide rule does.
    fn grants_reading(&self, dir: &AbsPath) -> bool {
        let covers = |rule: &FsRule| match &rule.target {
            FsTarget::Literal(p) => p == dir,
            FsTarget::Subpath(p) => dir.starts_with_path(p),
            FsTarget::Glob(_) => false,
        };
        let granted = self
            .fs
            .iter()
            .any(|r| matches!(r.access, Access::Read | Access::Write | Access::Exec) && covers(r));
        let hidden = self
            .fs
            .iter()
            .any(|r| r.access == Access::Hide && covers(r));
        granted && !hidden
    }

    /// Checks the rules that span several fields. [`crate::lower()`] calls it
    /// first; it returns every problem, not only the first.
    pub fn validate(&self) -> Result<(), Vec<PolicyError>> {
        let mut errors = Vec::new();
        let grants_exec = self.grants.iter().any(|g| g.access == Access::Exec);
        let rules_exec = self.fs.iter().any(|r| r.access == Access::Exec);
        if self.process.exec.program_only() && (grants_exec || rules_exec) {
            errors.push(PolicyError::ExecConflict);
        }
        if let Network::Loopback(ports) = &self.net
            && !ports_ok(ports)
        {
            errors.push(PolicyError::EmptyPorts);
        }
        if let Some(dir) = &self.workdir
            && !self.grants_reading(dir)
        {
            errors.push(PolicyError::Workdir { path: dir.clone() });
        }
        let mut names = BTreeSet::new();
        for grant in &self.grants {
            if matches!(grant.access, Access::Protect | Access::Hide) {
                errors.push(PolicyError::GrantAccess {
                    name: grant.name.clone(),
                });
            }
            if !names.insert(&grant.name) {
                errors.push(PolicyError::DuplicateGrant {
                    name: grant.name.clone(),
                });
            }
        }
        if let Some(layer) = &self.seatbelt {
            for (index, rule) in layer.rules.iter().enumerate() {
                if rule.ops.is_empty() {
                    errors.push(PolicyError::EmptyOperations { index });
                }
                for filter in &rule.filters {
                    if let seatbelt::Filter::RemoteLoopback(p) | seatbelt::Filter::LocalLoopback(p) =
                        filter
                        && !ports_ok(p)
                    {
                        errors.push(PolicyError::EmptyPorts);
                    }
                }
            }
        }
        if let Some(layer) = &self.linux {
            for (path, access) in &layer.landlock_extra {
                if matches!(access, Access::Protect | Access::Hide) {
                    errors.push(PolicyError::LandlockExtraAccess { path: path.clone() });
                }
            }
        }
        errors.sort();
        errors.dedup();
        if errors.is_empty() {
            Ok(())
        } else {
            Err(errors)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    #[test]
    fn default_denies_everything() {
        let p = Policy::default();
        assert!(p.fs.is_empty() && p.grants.is_empty() && p.waive.is_empty());
        assert_eq!(p.net, Network::None);
        assert_eq!(
            p.process,
            Process {
                exec: Exec::Granted,
                fork: false,
                signals: Signals::None,
                lifetime: Lifetime::Run,
            }
        );
        assert_eq!(
            p.ipc,
            Ipc {
                posix_shm: false,
                sysv: false,
                unix_sockets: vec![],
            }
        );
        assert_eq!(p.env, EnvPolicy::Allowlist(vec![]));
        assert_eq!(p.limits.core_bytes, 0);
        assert_eq!(p.tty, Tty::None);
        assert!(p.validate().is_ok());
    }

    #[test]
    fn class_names_round_trip() {
        for class in HardDenyClass::ALL {
            assert_eq!(class.as_str().parse::<HardDenyClass>().unwrap(), *class);
        }
        assert!("no-such-class".parse::<HardDenyClass>().is_err());
    }
}
