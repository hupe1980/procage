//! Why no cage was built ([`CageError`]) and why no run started
//! ([`SpawnError`]), with the same variants on every OS.
//!
//! Each error prints one line with `{}`. With `{:#}` it prints the message,
//! one line per item (capability gap, policy error, hard link) and, where
//! there is one, the remedy (`hint: …`), which [`CageError::hint`] and
//! [`SpawnError::hint`] also return. A remedy that lifts a protection says
//! so (`(lifts a protection)`) and comes after the narrower ones.
//!
//! Every enum here is `#[non_exhaustive]`: match with a wildcard arm. A
//! variant that one OS never builds says so.

use std::fmt;
use std::io;
use std::path::PathBuf;

use procage_policy::explain::ExplainError;
use procage_policy::{CapabilityGap, Construct, GapKind, HardDenyClass, LowerError, Tier};

/// The words that mark a remedy that lifts a protection.
pub(crate) const LIFTS: &str = "(lifts a protection)";

/// A step of the in-child sequence (both OSes; each step names the OS that
/// has it).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Step {
    /// Resetting ignored signals to their default action (a spawn), then
    /// starting a new session or process group.
    Session,
    /// Setting the parent-death signal (Linux).
    Lifetime,
    /// Creating the namespaces (Linux T1).
    Namespaces,
    /// Writing the uid and gid maps (Linux T1).
    IdMap,
    /// Making the mounts (Linux T1).
    Mounts,
    /// Dropping capabilities (Linux).
    Capabilities,
    /// Setting resource limits.
    Rlimit,
    /// Marking inherited descriptors close-on-exec.
    Fds,
    /// Setting `no_new_privs` (Linux).
    NoNewPrivs,
    /// Restricting the process with Landlock (Linux).
    Landlock,
    /// Installing the seccomp filter (Linux).
    Seccomp,
    /// Applying the compiled profile (macOS).
    Apply,
    /// Confirming that the process is sandboxed.
    Verify,
    /// Consuming a grant token (macOS).
    Consume,
    /// Handing a listener to the parent: the seccomp listener (violation
    /// reporting), or the proxy listeners after bringing up the namespace's
    /// loopback (Linux).
    Listener,
}

impl fmt::Display for Step {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Step::Session => "new session",
            Step::Lifetime => "parent-death signal",
            Step::Namespaces => "create namespaces",
            Step::IdMap => "write id maps",
            Step::Mounts => "mounts",
            Step::Capabilities => "drop capabilities",
            Step::Rlimit => "resource limits",
            Step::Fds => "close inherited descriptors",
            Step::NoNewPrivs => "no_new_privs",
            Step::Landlock => "apply Landlock",
            Step::Seccomp => "install seccomp filter",
            Step::Apply => "apply profile",
            Step::Verify => "verify sandbox",
            Step::Consume => "consume grant token",
            Step::Listener => "hand over a listener",
        })
    }
}

/// Something this host, this OS release or this procage version cannot do.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Unsupported {
    /// A private libsandbox symbol is missing (macOS).
    Symbol {
        /// The symbol.
        symbol: &'static str,
        /// `kern.osversion`.
        os_build: String,
    },
    /// The in-child apply method failed its probe on this release (macOS).
    ApplyMethod {
        /// `kern.osversion`.
        os_build: String,
        /// What the probe observed.
        detail: String,
    },
    /// The query that finds a run's processes by their sandbox failed its
    /// probe on this release (macOS).
    RunMarker {
        /// `kern.osversion`.
        os_build: String,
        /// What the probe observed.
        detail: String,
    },
    /// Landlock is missing or older than the tier needs (Linux).
    Landlock {
        /// The ABI the kernel reports (0: none).
        abi: u8,
        /// The ABI the tier needs.
        needed: u8,
    },
    /// The requested tier is not available on this host (Linux).
    Tier {
        /// The tier asked for.
        requested: Tier,
        /// The errno of the user-namespace probe, if it failed.
        userns_errno: Option<i32>,
    },
    /// A system call in the policy has no number on this architecture
    /// (Linux).
    Syscall {
        /// Its name.
        name: String,
    },
    /// `Cage::exec` on tier T1 was called in a process with more than one
    /// thread, which user namespaces refuse (Linux).
    ExecThreads {
        /// The threads the process has.
        threads: usize,
    },
    /// A policy setting or combination this backend cannot apply.
    Setting {
        /// The setting.
        setting: &'static str,
    },
    /// `EnvPolicy::Passthrough` cannot be used: this standard library does
    /// not show whether `Command::env_clear` was called, so procage cannot
    /// tell whether the caller's environment may be passed.
    EnvClear,
}

impl fmt::Display for Unsupported {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Unsupported::Symbol { symbol, os_build } => write!(
                f,
                "libsandbox symbol `{symbol}` is missing on macOS build {os_build}"
            ),
            Unsupported::ApplyMethod { os_build, detail } => write!(
                f,
                "the in-child apply method failed its probe on macOS build {os_build}: {detail}"
            ),
            Unsupported::RunMarker { os_build, detail } => write!(
                f,
                "the run-marker query failed its probe on macOS build {os_build}: {detail}"
            ),
            Unsupported::Landlock { abi: 0, needed } => {
                write!(f, "Landlock is not available (ABI {needed} needed)")
            }
            Unsupported::Landlock { abi, needed } => {
                write!(f, "Landlock ABI {abi} is older than the {needed} needed")
            }
            Unsupported::Tier {
                requested,
                userns_errno,
            } => {
                write!(f, "tier {requested} is not available on this host")?;
                match userns_errno {
                    Some(e) => write!(
                        f,
                        " (user namespaces: {})",
                        io::Error::from_raw_os_error(*e)
                    ),
                    None => Ok(()),
                }
            }
            Unsupported::Syscall { name } => {
                write!(f, "syscall `{name}` has no number on this architecture")
            }
            Unsupported::ExecThreads { threads } => write!(
                f,
                "Cage::exec on tier T1 needs a single-threaded process (this one has {threads} \
                 threads, which user namespaces refuse)"
            ),
            Unsupported::Setting { setting } => {
                write!(f, "{setting} is not supported in this release")
            }
            Unsupported::EnvClear => f.write_str(
                "EnvPolicy::Passthrough needs to see whether Command::env_clear was called, \
                 which this Rust standard library does not show",
            ),
        }
    }
}

impl std::error::Error for Unsupported {}

impl Unsupported {
    /// What to do about it, if anything.
    pub fn hint(&self) -> Option<String> {
        Some(match self {
            Unsupported::Symbol { .. }
            | Unsupported::ApplyMethod { .. }
            | Unsupported::RunMarker { .. } => {
                "procage does not run a child unsandboxed on this macOS release: update \
                 procage, and report the build if the newest version fails too"
                    .into()
            }
            Unsupported::Landlock { .. } => {
                "run on Linux 5.13 or later with Landlock enabled (`lsm=landlock` on the \
                 kernel command line where it is not on by default)"
                    .into()
            }
            Unsupported::Tier { .. } => {
                "allow unprivileged user namespaces (a container: seccomp and AppArmor \
                 unconfined), or choose tier T2 with linux::CageOptionsExt::with_tier"
                    .into()
            }
            Unsupported::ExecThreads { .. } => {
                "call Cage::exec before starting threads, or choose tier T2 with \
                 linux::CageOptionsExt::with_tier"
                    .into()
            }
            Unsupported::EnvClear => "use EnvPolicy::Allowlist".into(),
            Unsupported::Syscall { .. } | Unsupported::Setting { .. } => return None,
        })
    }
}

/// A problem with a per-spawn grant binding.
#[derive(Debug)]
#[non_exhaustive]
pub enum GrantError {
    /// The policy declares no grant of this name.
    Undeclared {
        /// The name.
        name: String,
    },
    /// The bound path cannot be resolved (it must exist).
    Missing {
        /// The grant.
        name: String,
        /// The path as bound.
        path: PathBuf,
        /// Why.
        error: io::Error,
    },
    /// The grant name is reserved for procage (`tmpdir`).
    Reserved {
        /// The name.
        name: String,
    },
    /// The policy declares the `tmpdir` grant, which `Cage::exec` cannot
    /// provide: no handle would remove the directory.
    TmpdirWithExec,
    /// libsandbox issued no token for the path (macOS).
    Issue {
        /// The grant.
        name: String,
        /// The resolved path.
        path: String,
    },
    /// The bound path is on a case-sensitive volume, where Seatbelt would
    /// also allow its case variants, which are other files (macOS).
    CaseSensitive {
        /// The grant.
        name: String,
        /// The resolved path.
        path: PathBuf,
    },
    /// On tier T2, a grant with write access was bound around a hidden
    /// path, which piecewise grants cannot keep out (Linux).
    Covers {
        /// The grant.
        name: String,
        /// The hidden path inside it.
        hidden: PathBuf,
    },
    /// On tier T2, the bound path reaches paths of a hard-deny class that
    /// Landlock cannot deny inside it (Linux).
    CoversClass {
        /// The grant.
        name: String,
        /// The class.
        class: HardDenyClass,
    },
}

impl fmt::Display for GrantError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            GrantError::Undeclared { name } => {
                write!(f, "the policy declares no grant named {name:?}")
            }
            GrantError::Missing { name, path, error } => write!(
                f,
                "grant {name}: cannot resolve {}: {error}",
                path.display()
            ),
            GrantError::Reserved { name } => write!(
                f,
                "grant {name} is bound by procage itself (a private temporary directory)"
            ),
            GrantError::TmpdirWithExec => f.write_str(
                "the tmpdir grant needs a handle that removes the directory, and Cage::exec \
                 returns none",
            ),
            GrantError::Issue { name, path } => {
                write!(f, "grant {name}: no extension token issued for {path}")
            }
            GrantError::CaseSensitive { name, path } => write!(
                f,
                "grant {name}: {} is on a case-sensitive volume, where Seatbelt would also \
                 allow its case variants",
                path.display()
            ),
            GrantError::Covers { name, hidden } => write!(
                f,
                "grant {name} gives write access around {}, which tier T2 cannot keep hidden \
                 inside a writable tree",
                hidden.display()
            ),
            GrantError::CoversClass { name, class } => write!(
                f,
                "grant {name} reaches paths of the hard-deny class {class}, which tier T2 \
                 cannot deny inside it"
            ),
        }
    }
}

impl std::error::Error for GrantError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            GrantError::Missing { error, .. } => Some(error),
            _ => None,
        }
    }
}

impl GrantError {
    /// What to do about it, if anything.
    pub fn hint(&self) -> Option<String> {
        Some(match self {
            GrantError::Undeclared { .. } => {
                "declare the grant in the policy's `grants`, or bind only declared names".into()
            }
            GrantError::Missing { .. } => "bind the grant to a path that exists".into(),
            GrantError::Reserved { .. } => {
                "procage binds `tmpdir` itself: bind your directory to another grant".into()
            }
            GrantError::TmpdirWithExec => {
                "use Cage::spawn, or bind a directory of your own to another grant".into()
            }
            GrantError::CaseSensitive { .. } => {
                "bind the grant to a path on a case-insensitive volume".into()
            }
            GrantError::Covers { .. } => {
                "bind the grant to a tree without the hidden path, or use tier T1".into()
            }
            GrantError::CoversClass { class, .. } => format!(
                "bind the grant to a narrower path, or use tier T1; or waive the {class} class \
                 {LIFTS}"
            ),
            GrantError::Issue { .. } => return None,
        })
    }
}

/// Why no cage was built: [`Cage::new`](crate::Cage::new),
/// [`Cage::with_options`](crate::Cage::with_options),
/// [`Cage::fit`](crate::Cage::fit), and the `explain` queries.
#[derive(Debug)]
#[non_exhaustive]
pub enum CageError {
    /// The calling process is already sandboxed; a second profile would fail
    /// or be ignored by the kernel (macOS).
    AlreadySandboxed,
    /// This host, release or version cannot do it.
    Unsupported(Unsupported),
    /// The policy could not be lowered for this host: it contradicts
    /// itself, or has capability gaps here.
    Lower(LowerError),
    /// A policy path, or the path of a question, could not be resolved.
    Path {
        /// The path.
        path: PathBuf,
        /// Why.
        error: io::Error,
    },
    /// An allow rule, an allowed Unix socket or a grant lies on a
    /// case-sensitive volume, where Seatbelt would also allow the path's
    /// case variants, which are other files (macOS).
    CaseSensitive {
        /// The path.
        path: PathBuf,
    },
    /// libsandbox refused the profile (macOS).
    Compile {
        /// libsandbox's message.
        message: String,
    },
    /// The profile has more rules than the in-process compile limit
    /// (macOS).
    LimitExceeded {
        /// The limit.
        limit: usize,
        /// The profile's rule count.
        rules: usize,
    },
    /// A grant binding of an `explain_with` question is wrong.
    Grant(GrantError),
    /// A question to `explain` has no answer.
    Explain(ExplainError),
    /// The policy's network is `Network::Proxy`, and procage was built
    /// without its `proxy` feature.
    ProxyFeature,
    /// The host refused something the cage needs (a proxy listener, a
    /// directory listing).
    Io(io::Error),
}

impl fmt::Display for CageError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            CageError::AlreadySandboxed => f.write_str("the calling process is already sandboxed"),
            CageError::Unsupported(u) => write!(f, "unsupported: {u}"),
            CageError::Lower(e) => e.fmt(f),
            CageError::Path { path, error } => {
                write!(f, "cannot resolve {}: {error}", path.display())
            }
            CageError::CaseSensitive { path } => write!(
                f,
                "{} is on a case-sensitive volume, where Seatbelt would also allow its case \
                 variants: allow rules and grants there are refused",
                path.display()
            ),
            CageError::Compile { message } => {
                write!(f, "libsandbox refused the profile: {message}")
            }
            CageError::LimitExceeded { limit, rules } => write!(
                f,
                "the profile has {rules} rules, more than the in-process compile limit of {limit}"
            ),
            CageError::Grant(e) => e.fmt(f),
            CageError::Explain(e) => e.fmt(f),
            CageError::ProxyFeature => f.write_str(
                "the policy's network is Network::Proxy, and procage was built without its \
                 `proxy` feature",
            ),
            CageError::Io(e) => e.fmt(f),
        }?;
        with_hint(f, self.hint())
    }
}

impl std::error::Error for CageError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            CageError::Lower(e) => Some(e),
            CageError::Path { error, .. } | CageError::Io(error) => Some(error),
            CageError::Grant(e) => Some(e),
            _ => None,
        }
    }
}

impl From<LowerError> for CageError {
    fn from(e: LowerError) -> Self {
        CageError::Lower(e)
    }
}

impl CageError {
    /// What to do about it: the remedy, or `None` where there is none. A
    /// remedy that lifts a protection says so and comes after the narrower
    /// ones.
    pub fn hint(&self) -> Option<String> {
        match self {
            CageError::AlreadySandboxed => Some(ALREADY_SANDBOXED.into()),
            CageError::Unsupported(u) => u.hint(),
            CageError::Lower(e) => lower_hint(e),
            CageError::Path { .. } => {
                Some("create the path, or remove the rule that names it".into())
            }
            CageError::CaseSensitive { .. } => Some(
                "keep allow rules and grants on a case-insensitive volume, or give that tree \
                 no allow rule"
                    .into(),
            ),
            CageError::Compile { .. } => Some(COMPILE.into()),
            CageError::LimitExceeded { .. } => Some(LIMIT.into()),
            CageError::Grant(e) => e.hint(),
            CageError::ProxyFeature => Some(
                "build procage with its `proxy` feature (on by default), or reach a proxy of \
                 your own through Network::Loopback"
                    .into(),
            ),
            CageError::Explain(_) | CageError::Io(_) => None,
        }
    }
}

/// Why no run started: the spawn, output and exec calls.
#[derive(Debug)]
#[non_exhaustive]
pub enum SpawnError {
    /// The calling process is sandboxed now (macOS): a sandbox was applied
    /// to it after the cage was made.
    AlreadySandboxed,
    /// This host, release or version cannot do it.
    Unsupported(Unsupported),
    /// A policy path could not be used at this spawn.
    Path {
        /// The path.
        path: PathBuf,
        /// Why.
        error: io::Error,
    },
    /// libsandbox refused the profile of a concurrent run's slot (macOS).
    Compile {
        /// libsandbox's message.
        message: String,
    },
    /// A grant binding is wrong.
    Grant(GrantError),
    /// A descriptor handed to the spawn is not open.
    Fd {
        /// The descriptor.
        fd: i32,
    },
    /// The run's private temporary directory could not be created.
    Tmpdir(io::Error),
    /// The policy's `workdir`, which the command would start in (it names
    /// no directory), cannot be used.
    Workdir {
        /// The directory.
        path: PathBuf,
        /// Why.
        error: io::Error,
    },
    /// A writable tree has more entries than the walk for hard-deny paths
    /// may visit (Linux).
    Walk {
        /// The tree.
        root: PathBuf,
        /// The limit.
        limit: usize,
    },
    /// On tier T1, a path the cage mounts over no longer leads to the
    /// object it planned (a link or another file was put in its place
    /// after the plan); nothing was mounted and the target did not run
    /// (Linux).
    MountMoved {
        /// The planned path.
        path: PathBuf,
        /// The symbolic link on the way, if the path now passes one.
        link: Option<PathBuf>,
    },
    /// Something the cage cannot enforce appeared after it was made (a
    /// service socket on Linux T2), as capability gaps.
    Gaps(Vec<CapabilityGap>),
    /// A step in the child failed; the target did not run.
    Apply {
        /// The step.
        step: Step,
        /// The OS error number.
        errno: i32,
    },
    /// Spawning failed (for example, the program cannot be found or
    /// executed).
    Io(io::Error),
    /// Under `Exec::Never` or `Exec::Program` the program is a script
    /// (`#!`). Allowing its interpreter would let the run execute every
    /// script it can read.
    Script {
        /// The script.
        program: PathBuf,
    },
    /// Under `Exec::Never` or `Exec::Program`, the ELF interpreter the
    /// program names cannot be used (Linux).
    Interpreter {
        /// The program.
        program: PathBuf,
        /// Why.
        reason: String,
    },
    /// A protected, hidden or class file has another name (a hard link),
    /// which path rules do not cover; see [`LinkAudit`](crate::LinkAudit).
    HardLinks(Vec<crate::LinkFinding>),
    /// `Cage::exec_session` in a process that leads a process group but no
    /// session, which cannot start one.
    GroupLeader,
    /// `Cage::spawn_async` was called outside a tokio runtime (only built
    /// with the `tokio` feature).
    NoRuntime,
}

impl fmt::Display for SpawnError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SpawnError::AlreadySandboxed => f.write_str("the calling process is already sandboxed"),
            SpawnError::Unsupported(u) => write!(f, "unsupported: {u}"),
            SpawnError::Path { path, error } => {
                write!(f, "cannot use {}: {error}", path.display())
            }
            SpawnError::Compile { message } => {
                write!(f, "libsandbox refused the profile: {message}")
            }
            SpawnError::Grant(e) => e.fmt(f),
            SpawnError::Fd { fd } => write!(f, "descriptor {fd} handed to the spawn is not open"),
            SpawnError::Tmpdir(e) => {
                write!(f, "cannot create the private temporary directory: {e}")
            }
            SpawnError::Workdir { path, error } => {
                write!(f, "cannot start in the workdir {}: {error}", path.display())
            }
            SpawnError::Walk { root, limit } => write!(
                f,
                "{} has more than {limit} entries to search for hard-deny paths",
                root.display()
            ),
            SpawnError::MountMoved { path, link } => {
                write!(f, "{} moved after the mount plan", path.display())?;
                if let Some(link) = link {
                    write!(f, " (through the link {})", link.display())?;
                }
                f.write_str("; nothing was mounted and the target did not run")
            }
            SpawnError::Gaps(gaps) => {
                let alternate = f.alternate();
                f.write_str("capability gaps at this spawn:")?;
                for (i, gap) in gaps.iter().enumerate() {
                    match (alternate, i) {
                        (true, _) => write!(f, "\n  - {gap}")?,
                        (false, 0) => write!(f, " {gap}")?,
                        (false, _) => write!(f, "; {gap}")?,
                    }
                }
                Ok(())
            }
            SpawnError::Apply { step, errno } => write!(
                f,
                "the child failed at step `{step}`: {}; the target did not run",
                io::Error::from_raw_os_error(*errno)
            ),
            SpawnError::Io(e) => e.fmt(f),
            SpawnError::Script { program } => write!(
                f,
                "{} is a script: exec `never` and `program` run binaries only",
                program.display()
            ),
            SpawnError::Interpreter { program, reason } => write!(
                f,
                "{}: its ELF interpreter cannot be allowed ({reason})",
                program.display()
            ),
            SpawnError::HardLinks(found) => {
                f.write_str(
                    "a protected, hidden or class file has another name, which path rules do \
                     not cover:",
                )?;
                let alternate = f.alternate();
                for (i, finding) in found.iter().enumerate() {
                    match (alternate, i) {
                        (true, _) => write!(f, "\n  - {finding}")?,
                        (false, 0) => write!(f, " {finding}")?,
                        (false, _) => write!(f, ", {finding}")?,
                    }
                }
                Ok(())
            }
            SpawnError::GroupLeader => {
                f.write_str("Cage::exec_session in a process group leader that leads no session")
            }
            SpawnError::NoRuntime => {
                f.write_str("spawn_async needs a tokio runtime on the calling thread")
            }
        }?;
        with_hint(f, self.hint())
    }
}

impl std::error::Error for SpawnError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            SpawnError::Path { error, .. }
            | SpawnError::Io(error)
            | SpawnError::Tmpdir(error)
            | SpawnError::Workdir { error, .. } => Some(error),
            SpawnError::Grant(e) => Some(e),
            _ => None,
        }
    }
}

impl SpawnError {
    /// What to do about it: the remedy, or `None` where there is none. A
    /// remedy that lifts a protection says so and comes after the narrower
    /// ones.
    pub fn hint(&self) -> Option<String> {
        Some(match self {
            SpawnError::AlreadySandboxed => ALREADY_SANDBOXED.into(),
            SpawnError::Unsupported(u) => return u.hint(),
            SpawnError::Path { .. } => "create the path, or remove the rule that names it".into(),
            SpawnError::Compile { .. } => COMPILE.into(),
            SpawnError::Grant(e) => return e.hint(),
            SpawnError::Fd { .. } => {
                "hand only open descriptors, and keep their owners alive until the spawn returns"
                    .into()
            }
            SpawnError::Tmpdir(_) => "make the caller's temporary directory writable".into(),
            SpawnError::Workdir { .. } => {
                "create the directory, or set another on the command with current_dir".into()
            }
            SpawnError::Walk { .. } => {
                "raise the limit with CageOptions::with_walk_limit, or make the writable tree \
                 smaller"
                    .into()
            }
            SpawnError::MountMoved { .. } => {
                "spawn again; if it repeats, something replaces paths under the policy while \
                 the cage is in use"
                    .into()
            }
            SpawnError::Gaps(_) => format!(
                "make the cage again where the host enforces it (each gap names what would \
                 lift it), or accept the gaps with Cage::fit {LIFTS}"
            ),
            SpawnError::Apply { step, .. } => format!(
                "the host refused the step `{step}`: run where the kernel allows it (inside a \
                 container, check its seccomp and AppArmor profiles)"
            ),
            SpawnError::Io(e) if e.kind() == io::ErrorKind::NotFound => {
                "name the program by its path, or set PATH on the command".into()
            }
            SpawnError::Io(_) => return None,
            SpawnError::Script { program } => format!(
                "start its interpreter as the program (for example `python3 {}`)",
                program.display()
            ),
            SpawnError::Interpreter { .. } => {
                "use a program whose ELF interpreter is an absolute path to a regular file, or \
                 use Exec::Granted"
                    .into()
            }
            SpawnError::HardLinks(_) => format!(
                "remove the extra name, or exempt a store whose files are never rewritten with \
                 CageOptions::with_link_exemption; or choose LinkAudit::Report or LinkAudit::Off \
                 {LIFTS}"
            ),
            SpawnError::GroupLeader => {
                "start the helper as a plain child, or in a session of its own".into()
            }
            SpawnError::NoRuntime => {
                "call spawn_async from a task of a tokio runtime with its I/O driver enabled".into()
            }
        })
    }
}

impl From<Unsupported> for CageError {
    fn from(e: Unsupported) -> Self {
        CageError::Unsupported(e)
    }
}

impl From<GrantError> for CageError {
    fn from(e: GrantError) -> Self {
        CageError::Grant(e)
    }
}

impl From<Unsupported> for SpawnError {
    fn from(e: Unsupported) -> Self {
        SpawnError::Unsupported(e)
    }
}

impl From<GrantError> for SpawnError {
    fn from(e: GrantError) -> Self {
        SpawnError::Grant(e)
    }
}

impl From<crate::unix::AllowanceError> for SpawnError {
    fn from(e: crate::unix::AllowanceError) -> Self {
        match e {
            crate::unix::AllowanceError::Io(e) => SpawnError::Io(e),
            crate::unix::AllowanceError::Script(program) => SpawnError::Script { program },
            crate::unix::AllowanceError::Interpreter(program, reason) => {
                SpawnError::Interpreter { program, reason }
            }
        }
    }
}

const ALREADY_SANDBOXED: &str = "build the cage in a process that is not sandboxed itself (for \
     example outside the agent's own sandbox, or in a helper started from outside it)";

const COMPILE: &str = "the message names the construct libsandbox refused, usually a raw Seatbelt \
     layer rule: remove or fix it";

const LIMIT: &str = "merge file rules into fewer subpath rules or drop raw layer rules; or raise \
     the limit with macos::CageOptionsExt::with_compile_limit (libsandbox may abort a very large \
     compile)";

fn lower_hint(e: &LowerError) -> Option<String> {
    Some(match e {
        // Only approximations, all of the spawn snapshot: one option
        // accepts them, and it is named in full.
        LowerError::Gaps(gaps)
            if gaps.iter().all(|g| {
                g.kind == GapKind::Approximation && Construct::SPAWN_SNAPSHOT.contains(&g.construct)
            }) =>
        {
            format!(
                "run where the host enforces it exactly (tier T1 for a tier T2 gap); or accept \
                 the spawn snapshot: Cage::with_options(&policy, \
                 &CageOptions::default().with_lower(LowerOptions::default().accept_spawn_snapshot())) \
                 {LIFTS}: paths created after the spawn are not covered; the plan and every \
                 receipt list each approximation"
            )
        }
        // Only approximations: accepted by name, each named in full.
        LowerError::Gaps(gaps) if gaps.iter().all(|g| g.kind == GapKind::Approximation) => {
            let mut names: Vec<String> = gaps
                .iter()
                .map(|g| format!(".allow(Construct::{:?})", g.construct))
                .collect();
            names.sort();
            names.dedup();
            format!(
                "run where the host enforces it exactly (each gap says what it approximates); \
                 or accept them by name: Cage::with_options(&policy, \
                 &CageOptions::default().with_lower(LowerOptions::default(){})) {LIFTS}: the \
                 plan and every receipt list each approximation",
                names.concat()
            )
        }
        LowerError::Gaps(_) => format!(
            "run where the host enforces it (each gap names what would lift it); or accept \
             named relaxations with Cage::fit, or approximations with \
             LowerOptions::allow_degrade {LIFTS}"
        ),
        LowerError::Invalid(_) => "fix the policy: each item names a contradiction".into(),
        LowerError::LimitExceeded { .. } => LIMIT.into(),
        _ => return None,
    })
}

/// With `{:#}`, the hint on a line of its own.
fn with_hint(f: &mut fmt::Formatter<'_>, hint: Option<String>) -> fmt::Result {
    match hint {
        Some(hint) if f.alternate() => write!(f, "\nhint: {hint}"),
        _ => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use procage_policy::{Construct, GapKind, PolicyError, Target};

    fn gap(construct: Construct) -> CapabilityGap {
        CapabilityGap {
            construct,
            target: Target::Linux {
                tier: Tier::T2,
                landlock_abi: 4,
            },
            kind: GapKind::Unsupported,
            subject: None,
        }
    }

    fn io() -> io::Error {
        io::Error::from_raw_os_error(libc::ENOENT)
    }

    fn all_cage() -> Vec<CageError> {
        vec![
            CageError::AlreadySandboxed,
            CageError::Unsupported(Unsupported::EnvClear),
            CageError::Lower(LowerError::Gaps(vec![
                gap(Construct::FsProtect),
                gap(Construct::NetProxy),
                gap(Construct::SignalsSelfAndChildren),
            ])),
            CageError::Lower(LowerError::Invalid(vec![PolicyError::ExecConflict])),
            CageError::Path {
                path: "/nope".into(),
                error: io(),
            },
            CageError::CaseSensitive {
                path: "/Vol/x".into(),
            },
            CageError::Compile {
                message: "bad".into(),
            },
            CageError::LimitExceeded {
                limit: 2000,
                rules: 2001,
            },
            CageError::Grant(GrantError::Undeclared { name: "x".into() }),
            CageError::Explain(ExplainError::NotCanonical { canonical: None }),
            CageError::ProxyFeature,
            CageError::Io(io()),
        ]
    }

    fn all_spawn() -> Vec<SpawnError> {
        vec![
            SpawnError::AlreadySandboxed,
            SpawnError::Unsupported(Unsupported::Tier {
                requested: Tier::T1,
                userns_errno: Some(libc::EPERM),
            }),
            SpawnError::Path {
                path: "/p".into(),
                error: io(),
            },
            SpawnError::Compile {
                message: "bad".into(),
            },
            SpawnError::Grant(GrantError::CoversClass {
                name: "out".into(),
                class: HardDenyClass::Secrets,
            }),
            SpawnError::Fd { fd: 9 },
            SpawnError::Tmpdir(io()),
            SpawnError::Workdir {
                path: "/w".into(),
                error: io(),
            },
            SpawnError::Walk {
                root: "/w".into(),
                limit: 10,
            },
            SpawnError::MountMoved {
                path: "/m".into(),
                link: Some("/l".into()),
            },
            SpawnError::Gaps(vec![gap(Construct::IpcUnixSockets)]),
            SpawnError::Apply {
                step: Step::Landlock,
                errno: libc::EPERM,
            },
            SpawnError::Io(io()),
            SpawnError::Script {
                program: "/w/run.sh".into(),
            },
            SpawnError::Interpreter {
                program: "/w/a.out".into(),
                reason: "not absolute".into(),
            },
            SpawnError::HardLinks(Vec::new()),
            SpawnError::GroupLeader,
            SpawnError::NoRuntime,
        ]
    }

    /// `{}` is one line; `{:#}` adds the hint on a line of its own; a hint
    /// that lifts a protection says so, after a narrower remedy.
    fn check(plain: &str, alternate: &str, hint: Option<&str>) {
        assert!(!plain.contains('\n'), "{plain}");
        assert!(!plain.contains("hint:"), "{plain}");
        match hint {
            Some(hint) => {
                assert!(
                    alternate.ends_with(&format!("\nhint: {hint}")),
                    "{alternate}"
                );
                let lifting = [
                    "waive",
                    "Cage::fit",
                    "allow_degrade",
                    "accept_spawn_snapshot",
                    ".allow(",
                    "LinkAudit::Report",
                ];
                if lifting.iter().any(|w| hint.contains(w)) {
                    let at = hint
                        .find(LIFTS)
                        .unwrap_or_else(|| panic!("unmarked: {hint}"));
                    let first = lifting.iter().filter_map(|w| hint.find(w)).min().unwrap();
                    assert!(first > 0 && at > first, "{hint}");
                    assert!(
                        hint[..first].contains(' '),
                        "a narrower remedy first: {hint}"
                    );
                }
            }
            None => assert!(!alternate.contains("hint:"), "{alternate}"),
        }
    }

    #[test]
    fn every_cage_error_has_one_line_an_alternate_form_and_its_hint() {
        for e in all_cage() {
            check(&e.to_string(), &format!("{e:#}"), e.hint().as_deref());
        }
        let three = &all_cage()[2];
        let lines: Vec<String> = format!("{three:#}").lines().map(String::from).collect();
        assert_eq!(lines.len(), 5, "{lines:?}");
        assert!(lines[1].starts_with("  - ") && lines[3].starts_with("  - "));
        assert!(three.to_string().matches("; ").count() >= 2);
        for needs in [0, 2, 3, 6, 7, 10] {
            assert!(all_cage()[needs].hint().is_some(), "{}", all_cage()[needs]);
        }
    }

    /// Gaps that one option accepts get a hint naming that option in full.
    #[test]
    fn approximation_gaps_name_the_exact_option() {
        let approx = |construct| CapabilityGap {
            kind: GapKind::Approximation,
            ..gap(construct)
        };
        let hint = |gaps| {
            let e = CageError::Lower(LowerError::Gaps(gaps));
            check(&e.to_string(), &format!("{e:#}"), e.hint().as_deref());
            e.hint().unwrap()
        };
        let snapshot = hint(vec![
            approx(Construct::HdTrustHandoff),
            approx(Construct::GrantTmpdir),
        ]);
        assert!(
            snapshot.contains("LowerOptions::default().accept_spawn_snapshot()"),
            "{snapshot}"
        );
        let named = hint(vec![
            approx(Construct::ExecProgram),
            approx(Construct::GrantTmpdir),
        ]);
        assert!(
            named.contains(".allow(Construct::ExecProgram).allow(Construct::GrantTmpdir)"),
            "{named}"
        );
        let mixed = hint(vec![
            approx(Construct::GrantTmpdir),
            gap(Construct::HdTrustHandoff),
        ]);
        assert!(mixed.contains("Cage::fit"), "{mixed}");
    }

    #[test]
    fn every_spawn_error_has_one_line_an_alternate_form_and_its_hint() {
        for e in all_spawn() {
            check(&e.to_string(), &format!("{e:#}"), e.hint().as_deref());
        }
        let grant = &all_spawn()[4];
        assert!(grant.hint().unwrap().contains(LIFTS));
    }

    #[test]
    fn snapshots() {
        let cage = all_cage();
        assert_eq!(
            cage[0].to_string(),
            "the calling process is already sandboxed"
        );
        assert_eq!(
            format!("{:#}", cage[0]),
            format!("the calling process is already sandboxed\nhint: {ALREADY_SANDBOXED}")
        );
        assert_eq!(
            cage[7].to_string(),
            "the profile has 2001 rules, more than the in-process compile limit of 2000"
        );
        assert!(cage[7].hint().unwrap().contains("with_compile_limit"));
        assert_eq!(
            cage[10].hint().unwrap(),
            "build procage with its `proxy` feature (on by default), or reach a proxy of your \
             own through Network::Loopback"
        );
        let spawn = all_spawn();
        assert_eq!(
            spawn[7].to_string(),
            "cannot start in the workdir /w: No such file or directory (os error 2)"
        );
        assert_eq!(
            spawn[11].to_string(),
            "the child failed at step `apply Landlock`: Operation not permitted (os error 1); \
             the target did not run"
        );
        assert_eq!(
            spawn[13].hint().unwrap(),
            "start its interpreter as the program (for example `python3 /w/run.sh`)"
        );
    }
}
