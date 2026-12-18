//! Spawning a caged child on macOS (Seatbelt).
//!
//! A [`Cage`] is a prepared policy. Preparing it:
//!
//! 1. resolves every path to the spelling the kernel matches (`/tmp/x`
//!    becomes `/private/tmp/x`) and records the rewrite;
//! 2. lowers the policy;
//! 3. compiles the profile once, through libsandbox's private interface,
//!    which is resolved at runtime.
//!
//! Resolution also lets the child read the *metadata* of each symlink a
//! policy path passes through, and of `/etc`, `/tmp` and `/var`. The kernel
//! needs this to look up a path in the spelling the caller uses, so the child
//! can see where those links point, but nothing behind them.
//!
//! [`Cage::spawn`] then forks a child that applies the compiled profile with
//! system calls only, confirms that it is sandboxed, consumes the spawn's
//! grant tokens, and only then executes its target. If any step fails, the
//! target never runs and the error names the step.
//!
//! `tests/spawn_macos.rs` and `tests/escape_macos.rs` check this on a real
//! kernel; the [threat model](crate::threat_model) lists every escape class
//! and its evidence.
//!
//! **Limits:**
//!
//! - the base profiles are curated for macOS 26.6.2 (V4's quiet denies for
//!   27.2.1); [`Base::V1`](procage_policy::Base::V1) does not run Xcode's
//!   tool shims (`/usr/bin/git`, `/usr/bin/python3`): use
//!   [`Base::V4`](procage_policy::Base::V4), see `procage_policy::base`;
//! - procage installs no helper program of its own (so R-26 does not apply).
//!
//! With `Tty::Inherit` the child runs in its own process group, so its reads
//! from the shared terminal stop with SIGTTIN, like a background job.

mod canon;
mod child;
mod lifetime;
mod probe;
mod profiles;
mod spawn;
mod sys;
pub(crate) use sys::{open_terminal, set_window};
mod violations;

use std::fmt;
use std::io;
use std::os::fd::{AsRawFd, BorrowedFd};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;

use procage_policy::lower::GrantSlot;
use procage_policy::{
    LowerError, LowerOptions, Plan, Policy, Relax, Relaxed, SeatbeltPlan, Target, Tty, lift, lower,
};

pub use crate::unix::TMPDIR_GRANT;
pub use crate::violation::{Coverage, DeniedBy, Violation, Violations};
pub use child::Child;
pub use probe::{ApplyMethod, probe};

/// Ends the run of a [`Cage::exec_session`] helper: kills every live
/// process of the user in session `pid` (the helper's pid), then its process
/// group. Call it before reaping the helper, while the session's id cannot
/// belong to another process. Pids 0 and 1 are ignored.
pub fn end_session(pid: u32) {
    let Ok(sid) = libc::pid_t::try_from(pid) else {
        return;
    };
    if sid <= 1 {
        return;
    }
    let mut killed = Vec::new();
    // Members forked meanwhile are found by the next look.
    for _ in 0..64 {
        let members: Vec<libc::pid_t> = sys::all_pids()
            .unwrap_or_default()
            .into_iter()
            .filter(|&p| {
                p > 0
                    && !killed.contains(&p)
                    && sys::session_of(p) == Some(sid)
                    && sys::live_of_user(p)
            })
            .collect();
        if members.is_empty() {
            break;
        }
        for member in members {
            sys::kill(member);
            killed.push(member);
        }
    }
    sys::killpg(sid);
}

use crate::unix::TmpdirGuard;

/// A step of the in-child sequence.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Step {
    /// Resetting ignored signals to their default action (a spawn), then
    /// starting a new session (`setsid`).
    Session,
    /// Setting resource limits.
    Rlimit,
    /// Applying the compiled profile.
    Apply,
    /// Confirming that the process is sandboxed.
    Verify,
    /// Consuming a grant token.
    Consume,
    /// Marking inherited descriptors close-on-exec.
    Fds,
}

impl Step {
    fn from_code(code: u32) -> Option<Step> {
        Some(match code {
            sys::steps::SESSION => Step::Session,
            sys::steps::RLIMIT => Step::Rlimit,
            sys::steps::APPLY => Step::Apply,
            sys::steps::VERIFY => Step::Verify,
            sys::steps::CONSUME => Step::Consume,
            sys::steps::FDS => Step::Fds,
            _ => return None,
        })
    }
}

impl fmt::Display for Step {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Step::Session => "new session",
            Step::Rlimit => "resource limits",
            Step::Apply => "apply profile",
            Step::Verify => "verify sandbox",
            Step::Consume => "consume grant token",
            Step::Fds => "close inherited descriptors",
        })
    }
}

/// Something this macOS release or this procage version cannot do.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Unsupported {
    /// A private libsandbox symbol is missing.
    Symbol {
        /// The symbol.
        symbol: &'static str,
        /// `kern.osversion`.
        os_build: String,
    },
    /// The in-child apply method failed its probe on this release.
    ApplyMethod {
        /// `kern.osversion`.
        os_build: String,
        /// What the probe observed.
        detail: String,
    },
    /// A policy setting this backend cannot apply.
    Setting {
        /// The setting.
        setting: &'static str,
    },
    /// The query that finds a run's processes by their sandbox failed its
    /// probe on this release.
    RunMarker {
        /// `kern.osversion`.
        os_build: String,
        /// What the probe observed.
        detail: String,
    },
    /// `EnvPolicy::Passthrough` cannot be used: this standard library does
    /// not show whether `Command::env_clear` was called, so procage cannot
    /// tell whether the caller's environment may be passed.
    EnvClear,
}

impl fmt::Display for Unsupported {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Unsupported::Symbol { symbol, os_build } => {
                write!(
                    f,
                    "libsandbox symbol `{symbol}` is missing on macOS build {os_build}"
                )
            }
            Unsupported::ApplyMethod { os_build, detail } => {
                write!(
                    f,
                    "the in-child apply method failed its probe on macOS build {os_build}: {detail}"
                )
            }
            Unsupported::Setting { setting } => {
                write!(f, "{setting} is not supported in this release")
            }
            Unsupported::EnvClear => write!(
                f,
                "EnvPolicy::Passthrough needs to see whether Command::env_clear was called, \
                 which this Rust standard library does not show; use EnvPolicy::Allowlist"
            ),
            Unsupported::RunMarker { os_build, detail } => {
                write!(
                    f,
                    "the run-marker query failed its probe on macOS build {os_build}: {detail}"
                )
            }
        }
    }
}

/// A problem with a per-spawn grant binding.
#[derive(Debug)]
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
    /// The policy declares the `tmpdir` grant, which [`Cage::exec`] cannot
    /// provide: no handle would remove the directory.
    TmpdirWithExec,
    /// libsandbox issued no token for the path.
    Issue {
        /// The grant.
        name: String,
        /// The resolved path.
        path: String,
    },
}

impl fmt::Display for GrantError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            GrantError::Undeclared { name } => {
                write!(f, "the policy declares no grant named {name:?}")
            }
            GrantError::Missing { name, path, error } => {
                write!(
                    f,
                    "grant {name}: cannot resolve {}: {error}",
                    path.display()
                )
            }
            GrantError::TmpdirWithExec => write!(
                f,
                "the tmpdir grant needs a handle that removes the directory, and Cage::exec \
                 returns none: use Cage::spawn, or bind a directory of your own to another grant"
            ),
            GrantError::Reserved { name } => {
                write!(
                    f,
                    "grant {name} is bound by procage itself (a private temporary directory)"
                )
            }
            GrantError::Issue { name, path } => {
                write!(f, "grant {name}: no extension token issued for {path}")
            }
        }
    }
}

#[cfg(feature = "tokio")]
pub use crate::async_child::AsyncChild;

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

/// Why no caged child runs.
#[derive(Debug)]
#[non_exhaustive]
pub enum SpawnError {
    /// [`Cage::exec_session`] in a process that leads a process group but
    /// no session, which cannot start one: start the helper as a plain
    /// child, or in a session of its own.
    GroupLeader,
    /// This release or version cannot do it.
    Unsupported(Unsupported),
    /// The calling process is already sandboxed; a second profile would fail
    /// or be ignored by the kernel.
    AlreadySandboxed,
    /// The policy could not be lowered for macOS.
    Lower(LowerError),
    /// A policy path could not be resolved.
    Path {
        /// The path.
        path: String,
        /// Why.
        error: io::Error,
    },
    /// An allow rule, an allowed Unix socket or a grant lies on a
    /// case-sensitive volume. Seatbelt matches every path case- and
    /// normalization-insensitively, so it would also allow the path's case
    /// variants there, which are other files.
    CaseSensitive {
        /// The path.
        path: String,
    },
    /// libsandbox refused the profile.
    Compile {
        /// libsandbox's message.
        message: String,
    },
    /// The profile has more rules than the in-process compile limit.
    LimitExceeded {
        /// The limit.
        limit: usize,
        /// The profile's rule count.
        rules: usize,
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
    /// A step in the child failed; the target did not run.
    Apply {
        /// The step.
        step: Step,
        /// The OS error number.
        errno: i32,
    },
    /// Spawning failed (for example, the target cannot be executed).
    Io(io::Error),
    /// Under `Exec::Never` or `Exec::Program` the program is a script
    /// (`#!`). Allowing its interpreter would let the run execute every
    /// script it can read: start the interpreter as the program instead
    /// (`python3 script.py`, not `./script.py`).
    Script {
        /// The script.
        program: PathBuf,
    },
    /// Under `Exec::Never` or `Exec::Program` on Linux, the ELF interpreter
    /// the program names cannot be used (never built on macOS).
    Interpreter {
        /// The program.
        program: PathBuf,
        /// Why.
        reason: String,
    },
    /// A protected, hidden or class file has another name (a hard link),
    /// which path rules do not cover; see [`LinkAudit`](crate::LinkAudit).
    HardLinks(Vec<crate::LinkFinding>),
    /// A question to [`Cage::explain`] has no answer.
    Explain(procage_policy::explain::ExplainError),
    /// [`Cage::spawn_async`] was called outside a tokio runtime.
    #[cfg(feature = "tokio")]
    NoRuntime,
}

impl fmt::Display for SpawnError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SpawnError::GroupLeader => f.write_str(
                "Cage::exec_session in a process group leader that leads no session: \
                 start the helper as a plain child, or in a session of its own",
            ),
            SpawnError::Unsupported(u) => write!(f, "unsupported: {u}"),
            SpawnError::AlreadySandboxed => f.write_str("the calling process is already sandboxed"),
            SpawnError::Lower(e) => write!(f, "{e}"),
            SpawnError::Path { path, error } => write!(f, "cannot resolve {path}: {error}"),
            SpawnError::CaseSensitive { path } => write!(
                f,
                "{path} is on a case-sensitive volume, where Seatbelt would also allow \
                 its case variants: allow rules and grants there are refused"
            ),
            SpawnError::Compile { message } => {
                write!(f, "libsandbox refused the profile: {message}")
            }
            SpawnError::LimitExceeded { limit, rules } => {
                write!(
                    f,
                    "the profile has {rules} rules, more than the in-process compile limit of {limit}"
                )
            }
            SpawnError::Grant(e) => write!(f, "{e}"),
            SpawnError::Fd { fd } => write!(f, "descriptor {fd} handed to the spawn is not open"),
            SpawnError::Tmpdir(e) => {
                write!(f, "cannot create the private temporary directory: {e}")
            }
            SpawnError::Apply { step, errno } => write!(
                f,
                "the child failed at step `{step}`: {}; the target did not run",
                io::Error::from_raw_os_error(*errno)
            ),
            SpawnError::Io(e) => write!(f, "{e}"),
            SpawnError::Script { program } => write!(
                f,
                "{} is a script: exec `never` and `program` run binaries only; start its \
                 interpreter as the program (for example `python3 {}`)",
                program.display(),
                program.display()
            ),
            SpawnError::Interpreter { program, reason } => write!(
                f,
                "{}: its ELF interpreter cannot be allowed ({reason})",
                program.display()
            ),
            SpawnError::HardLinks(found) => f.write_str(&crate::audit::refusal(found)),
            SpawnError::Explain(e) => write!(f, "{e}"),
            #[cfg(feature = "tokio")]
            SpawnError::NoRuntime => {
                f.write_str("spawn_async needs a tokio runtime on the calling thread")
            }
        }
    }
}

impl std::error::Error for SpawnError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            SpawnError::Lower(e) => Some(e),
            SpawnError::Path { error, .. } | SpawnError::Io(error) | SpawnError::Tmpdir(error) => {
                Some(error)
            }
            SpawnError::Grant(GrantError::Missing { error, .. }) => Some(error),
            _ => None,
        }
    }
}

impl From<LowerError> for SpawnError {
    fn from(e: LowerError) -> Self {
        SpawnError::Lower(e)
    }
}

/// A policy path that was rewritten to the spelling the kernel matches.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct PathRewrite {
    /// As written in the policy.
    pub from: String,
    /// As resolved.
    pub to: String,
}

/// Options for [`Cage::with_options`].
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct CageOptions {
    /// Options for lowering the policy.
    pub lower: LowerOptions,
    /// The most rules compiled in-process (default 2,000). libsandbox aborts
    /// its caller on very large profiles; larger ones are refused.
    pub compile_limit: usize,
    /// Whether spawns report the operations the sandbox denies (see
    /// [`CageOptions::with_violations`]).
    pub violations: bool,
    /// Whether receipts hold the policy (see
    /// [`CageOptions::with_policy_in_receipt`]).
    pub policy_in_receipt: bool,
    /// What the link check does before each spawn (default: refuse).
    pub link_audit: crate::LinkAudit,
    /// Subtrees the link check does not examine for protected files (see
    /// [`CageOptions::with_link_exemption`]).
    pub link_exempt: Vec<PathBuf>,
    /// Whether runs note what they leave behind (see
    /// [`CageOptions::with_handoff_audit`]).
    pub handoff_audit: bool,
    /// The most entries one audit walk visits (default 200,000).
    pub walk_limit: usize,
    /// The proxy each run of a `Network::Proxy` policy gets (see
    /// [`CageOptions::with_proxy`]).
    #[cfg(feature = "proxy")]
    pub proxy: Option<procage_proxy::Proxy>,
}

impl Default for CageOptions {
    fn default() -> Self {
        Self {
            lower: LowerOptions::default(),
            compile_limit: 2000,
            violations: false,
            policy_in_receipt: false,
            link_audit: crate::LinkAudit::Refuse,
            link_exempt: Vec::new(),
            handoff_audit: false,
            walk_limit: 200_000,
            #[cfg(feature = "proxy")]
            proxy: None,
        }
    }
}

impl CageOptions {
    /// These options with `lower` as the lowering options.
    pub fn with_lower(mut self, lower: LowerOptions) -> Self {
        self.lower = lower;
        self
    }

    /// These options with an in-process compile limit of `limit` rules.
    pub fn with_compile_limit(mut self, limit: usize) -> Self {
        self.compile_limit = limit;
        self
    }

    /// These options with the link check in `mode` (see [`crate::audit`]).
    pub fn with_link_audit(mut self, mode: crate::LinkAudit) -> Self {
        self.link_audit = mode;
        self
    }

    /// These options with `path` exempt from the link check for protected
    /// files: a file at or below it may have another name. Meant for a store
    /// whose files are written once and never rewritten in place, such as a
    /// repository's `.git/objects`, which a local `git clone` hard-links to
    /// the source repository's. A protected file there can then be changed
    /// through a name in a writable tree (git notices a changed object when
    /// it checks one, as `git fsck` does); hidden files are examined
    /// everywhere. The path must be absolute (a relative one fails the cage
    /// with [`Unsupported::Setting`]); [`Audit`](crate::Audit) lists a run's
    /// exemptions.
    pub fn with_link_exemption(mut self, path: impl AsRef<Path>) -> Self {
        self.link_exempt.push(path.as_ref().to_path_buf());
        self
    }

    /// These options with the handoff audit: each run notes the trust-handoff
    /// files, symbolic links and repositories of the writable trees, and
    /// [`Child::audit`] lists what it created or changed (see [`crate::audit`]).
    pub fn with_handoff_audit(mut self) -> Self {
        self.handoff_audit = true;
        self
    }

    /// These options with audit walks of at most `limit` entries.
    pub fn with_walk_limit(mut self, limit: usize) -> Self {
        self.walk_limit = limit;
        self
    }

    /// These options with receipts that hold the policy itself and the
    /// subjects (often paths) of `fit`'s relaxations. Without it a receipt
    /// names the policy by digest only.
    pub fn with_policy_in_receipt(mut self) -> Self {
        self.policy_in_receipt = true;
        self
    }

    /// These options with violation reporting: every spawn's
    /// [`Child::violations`] lists the operations the sandbox denied it, with
    /// the kind of rule that denied each (see [`crate::violation`]).
    ///
    /// The first such spawn in a process starts one helper, `/usr/bin/log
    /// stream`, which ends with the process. Reporting needs an administrator
    /// account; where it cannot start, spawning still works and the record
    /// says why. Without this option nothing changes: no helper, and the
    /// same profile.
    pub fn with_violations(mut self) -> Self {
        self.violations = true;
        self
    }

    /// These options with a proxy of the cage's own (feature `proxy`): each
    /// run of a `Network::Proxy` policy gets loopback listeners of its own
    /// for the protocols the policy names, the profile allows outbound
    /// connections to those ports only, and the proxy variables
    /// (`HTTP_PROXY`, `HTTPS_PROXY`, `ALL_PROXY`, lower-case too) name them.
    /// The policy's port numbers are not used. Refusals are in
    /// [`Child::violations`] when the cage reports violations; the run's
    /// connections close when the run ends. A policy without
    /// `Network::Proxy` is refused.
    ///
    /// The listeners belong to the cage, one set per run running at once,
    /// each with its profile compiled once: sequential runs reuse the first
    /// set, so a proxied spawn compiles nothing. A run holds its set until
    /// no process of the run is left; connections still queued then are
    /// closed unserved. The set of a run that was detached (or whose end
    /// failed) stays bound, and unserved, until the process exits, so no
    /// later run gets its ports.
    #[cfg(feature = "proxy")]
    pub fn with_proxy(mut self, proxy: procage_proxy::Proxy) -> Self {
        self.proxy = Some(proxy);
        self
    }
}

/// Per-spawn bindings of the policy's grants to existing paths.
#[derive(Debug, Clone, Default)]
pub struct Grants {
    bindings: Vec<(String, PathBuf)>,
}

impl Grants {
    /// No bindings.
    pub fn new() -> Self {
        Self::default()
    }

    /// These bindings plus grant `name` bound to `path`.
    pub fn bind(mut self, name: &str, path: impl AsRef<Path>) -> Self {
        self.bindings
            .push((name.to_string(), path.as_ref().to_path_buf()));
        self
    }
}

/// `plan`'s parameters with the run-marker parameters `marker` and the
/// proxy's `overrides` (which replace a parameter of the same name).
fn params(
    plan: &SeatbeltPlan,
    marker: &[(String, String)],
    overrides: &[(String, String)],
) -> Vec<(String, String)> {
    let mut params = plan.params.clone();
    params.extend_from_slice(marker);
    for (name, value) in overrides {
        match params.iter_mut().find(|(n, _)| n == name) {
            Some(param) => param.1.clone_from(value),
            None => params.push((name.clone(), value.clone())),
        }
    }
    params
}

/// Compiles `plan`'s profile with `params`.
fn compile(
    lib: &sys::Libsandbox,
    plan: &SeatbeltPlan,
    params: &[(String, String)],
) -> Result<Arc<profiles::Bytecode>, SpawnError> {
    lib.compile(&plan.profile, params)
        .map(profiles::Bytecode::compiled)
        .map_err(|message| SpawnError::Compile {
            message: message.unwrap_or_else(|| "<no error text>".into()),
        })
}

/// The bytecode for `plan` with `params`, from the process-wide cache or
/// compiled (and cached); `true` when it was compiled.
fn cached(
    lib: &sys::Libsandbox,
    plan: &SeatbeltPlan,
    params: &[(String, String)],
) -> Result<(Arc<profiles::Bytecode>, bool), SpawnError> {
    let key = profiles::digest(&plan.profile, params);
    if let Some(bytecode) = profiles::cache().get(&key) {
        return Ok((bytecode, false));
    }
    let bytecode = compile(lib, plan, params)?;
    profiles::cache().put(key, bytecode.clone());
    Ok((bytecode, true))
}

/// A cage's compiled slot profiles and, with a proxy, its listener slots;
/// shared by the cage's clones and its runs.
#[derive(Debug, Default)]
pub(crate) struct Slots {
    table: profiles::Table,
    #[cfg(feature = "proxy")]
    pool: Option<crate::proxied::Pool>,
}

/// The slots one run holds: its run-marker slot and its proxy slot. Ended
/// by [`Lease::end`]; dropped without it (detach, a failed spawn), both are
/// retired.
#[derive(Debug)]
pub(crate) struct Lease {
    run: Option<lifetime::Run>,
    proxy: Option<u32>,
    slots: Arc<Slots>,
}

impl Lease {
    pub(crate) fn run(&self) -> Option<&lifetime::Run> {
        self.run.as_ref()
    }

    /// The run ended: each slot is freed when its flag says it is clean,
    /// otherwise retired.
    pub(crate) fn end(mut self, run_clean: bool, proxy_clean: bool) {
        if let Some(run) = self.run.take() {
            if run_clean {
                run.free();
            } else {
                self.slots.table.retire_run(run.slot());
            }
        }
        if let Some(index) = self.proxy.take() {
            self.release_proxy(index, proxy_clean);
        }
    }

    fn release_proxy(&self, index: u32, clean: bool) {
        #[cfg(feature = "proxy")]
        if let Some(pool) = &self.slots.pool
            && !pool.release(index, clean)
        {
            self.slots.table.retire_proxy(index);
        }
        #[cfg(not(feature = "proxy"))]
        let _ = (index, clean);
    }
}

impl Drop for Lease {
    fn drop(&mut self) {
        if let Some(run) = self.run.take() {
            self.slots.table.retire_run(run.slot());
        }
        if let Some(index) = self.proxy.take() {
            self.release_proxy(index, false);
        }
    }
}

/// Lists directories for the link check in batches (`getattrlistbulk`):
/// one call per batch of entries, where reading them one by one takes a
/// call per entry. Keeps its buffer between directories.
pub(crate) struct BulkLister {
    buf: Vec<u8>,
}

impl BulkLister {
    pub(crate) fn new() -> BulkLister {
        BulkLister {
            buf: vec![0; 32 * 1024],
        }
    }

    /// `dir`'s entries, or `None` when it is not on device `dev`. A batch
    /// that does not parse ends the listing with an unreadable entry.
    pub(crate) fn list(
        &mut self,
        dir: &Path,
        dev: u64,
    ) -> io::Result<Option<crate::audit::Listing>> {
        use crate::audit::bulk::{self, Kind};
        use crate::audit::{Kind as MetaKind, Meta};
        use std::os::unix::ffi::OsStrExt;
        let path = std::ffi::CString::new(dir.as_os_str().as_bytes())
            .map_err(|_| io::Error::from_raw_os_error(libc::EINVAL))?;
        let (fd, on) = sys::open_dir(&path)?;
        if on != dev {
            return Ok(None);
        }
        let mut out = Vec::new();
        loop {
            let n = sys::read_bulk(&fd, &mut self.buf)?;
            if n == 0 {
                return Ok(Some(out));
            }
            let Ok(records) = bulk::parse(&self.buf, n) else {
                out.push(None);
                return Ok(Some(out));
            };
            out.extend(records.into_iter().map(|r| {
                let a = r.meta?;
                let name: &std::ffi::OsStr = OsStrExt::from_bytes(r.name);
                let meta = Meta {
                    kind: match a.kind {
                        Kind::File => MetaKind::File,
                        Kind::Dir => MetaKind::Dir,
                        Kind::Symlink => MetaKind::Symlink,
                        Kind::Other => MetaKind::Other,
                    },
                    links: u64::from(a.links),
                    // As `MetadataExt::dev` widens `dev_t`.
                    #[allow(clippy::cast_sign_loss)]
                    dev: i64::from(a.dev) as u64,
                    ino: a.ino,
                    uid: a.uid,
                };
                Some((dir.join(name), meta))
            }));
        }
    }
}

/// Waits until the child `pid` has exited, without reaping it.
#[cfg(feature = "tokio")]
pub(crate) fn wait_exit(pid: libc::pid_t) -> io::Result<()> {
    sys::wait_exit(pid)
}

fn libsandbox() -> Result<&'static sys::Libsandbox, SpawnError> {
    sys::Libsandbox::get().map_err(|symbol| {
        SpawnError::Unsupported(Unsupported::Symbol {
            symbol,
            os_build: sys::os_build(),
        })
    })
}

/// Whether the calling process is sandboxed (by procage or anything else).
pub fn is_sandboxed() -> Result<bool, SpawnError> {
    Ok(libsandbox()?.is_sandboxed())
}

/// A prepared policy: resolved, lowered and compiled, reusable for any number
/// of spawns from any thread.
#[derive(Debug, Clone)]
pub struct Cage {
    plan: SeatbeltPlan,
    /// The profile of the first run-marker slot and proxy slot, the ones
    /// sequential runs use.
    bytecode: Arc<profiles::Bytecode>,
    /// The other slots' profiles, and the proxy's listener slots.
    slots: Arc<Slots>,
    rewrites: Vec<PathRewrite>,
    compiled: bool,
    violations: bool,
    /// What every run's receipt starts from.
    facts: Arc<crate::receipt::CageFacts>,
    /// The audits every spawn runs.
    audit: Arc<crate::audit::CageAudit>,
    /// Answers [`Cage::explain`].
    explainer: Arc<crate::explain::Lazy>,
    /// The cage's own proxy.
    #[cfg(feature = "proxy")]
    proxied: Option<crate::proxied::Proxied>,
}

/// The run-marker and proxy slot of the cage's own profile.
fn first_key(marker: bool, proxy: bool) -> (u32, u32) {
    (
        if marker { 0 } else { profiles::NO_SLOT },
        if proxy { 0 } else { profiles::NO_SLOT },
    )
}

impl Cage {
    /// Prepares `policy` with default options.
    pub fn new(policy: &Policy) -> Result<Cage, SpawnError> {
        Cage::with_options(policy, &CageOptions::default())
    }

    /// Prepares `policy`, giving up exactly the constructs this host cannot
    /// enforce and `relax` accepts. Returns the cage and what was relaxed,
    /// each with what would lift it (unknown on macOS, where gaps are rare).
    /// Any other gap fails as [`Cage::with_options`] does, with every
    /// remaining gap, and nothing is relaxed that `relax` does not name.
    pub fn fit(
        policy: &Policy,
        options: &CageOptions,
        relax: &Relax,
    ) -> Result<(Cage, Vec<Relaxed>), SpawnError> {
        let mut fitted = policy.clone();
        let mut relaxed = Vec::new();
        // Each round relaxes at least one construct; a few always suffice.
        for _ in 0..4 {
            let gaps = match Cage::with_options(&fitted, options) {
                Ok(cage) => return Ok(cage.relaxed(&fitted, options, relaxed)),
                Err(SpawnError::Lower(LowerError::Gaps(gaps))) => gaps,
                Err(e) => return Err(e),
            };
            let done = relax
                .apply(&mut fitted, &gaps)
                .map_err(|rest| SpawnError::Lower(LowerError::Gaps(rest)))?;
            relaxed.extend(done.into_iter().map(|(gap, relaxation)| Relaxed {
                lift: lift(policy, &gap, &options.lower, 0),
                gap,
                relaxation,
            }));
        }
        Cage::with_options(&fitted, options).map(|cage| cage.relaxed(&fitted, options, relaxed))
    }

    /// This cage with its receipts listing `relaxed`.
    fn relaxed(
        mut self,
        fitted: &Policy,
        options: &CageOptions,
        relaxed: Vec<Relaxed>,
    ) -> (Cage, Vec<Relaxed>) {
        self.facts = Arc::new(facts(fitted, options, &self.plan, &relaxed));
        (self, relaxed)
    }

    /// Prepares `policy`. Fails with [`SpawnError::AlreadySandboxed`] in a
    /// process that is itself sandboxed.
    pub fn with_options(policy: &Policy, options: &CageOptions) -> Result<Cage, SpawnError> {
        let lib = libsandbox()?;
        // A sandboxed process cannot cage a child (the kernel refuses or
        // ignores a second profile); say so before anything else fails.
        if lib.is_sandboxed() {
            return Err(SpawnError::AlreadySandboxed);
        }
        #[cfg(feature = "proxy")]
        let proxied = match &options.proxy {
            None => None,
            Some(proxy) => Some(crate::proxied::Proxied::new(proxy, &policy.net).ok_or(
                SpawnError::Unsupported(Unsupported::Setting {
                    setting: "CageOptions::with_proxy without Network::Proxy",
                }),
            )?),
        };
        let (resolved, rewrites) = canon::resolve_policy(policy)?;
        let violations = options.violations || options.lower.violations;
        let mut lower_options = options.lower.clone();
        if violations {
            lower_options = lower_options.with_violations();
        }
        let Plan::Seatbelt(plan) = lower(&resolved, Target::MacOs, &lower_options)? else {
            unreachable!("lowering for macOS yields a Seatbelt plan");
        };
        if plan.rule_count > options.compile_limit {
            return Err(SpawnError::LimitExceeded {
                limit: options.compile_limit,
                rules: plan.rule_count,
            });
        }
        // A forking or reporting policy is compiled for the first run-marker
        // slot, the one sequential runs use, and a proxied one for its first
        // listener slot, bound now.
        let marker = if plan.run_marker || violations {
            lifetime::first_params().to_vec()
        } else {
            Vec::new()
        };
        #[cfg(feature = "proxy")]
        let pool = match &proxied {
            Some(proxied) => Some(crate::proxied::Pool::new(proxied).map_err(SpawnError::Io)?),
            None => None,
        };
        #[cfg(feature = "proxy")]
        let overrides = pool.as_ref().map(|p| p.overrides(0)).unwrap_or_default();
        #[cfg(not(feature = "proxy"))]
        let overrides = Vec::new();
        let params = params(&plan, &marker, &overrides);
        // A profile bound to the cage's own ports is of no use to another
        // cage: it stays out of the process-wide cache.
        let (bytecode, compiled) = if overrides.is_empty() {
            cached(lib, &plan, &params)?
        } else {
            (compile(lib, &plan, &params)?, true)
        };
        let slots = Arc::new(Slots {
            table: profiles::Table::default(),
            #[cfg(feature = "proxy")]
            pool,
        });
        let facts = Arc::new(facts(policy, options, &plan, &[]));
        let audit = Arc::new(cage_audit(&resolved, options)?);
        let explainer = Arc::new(crate::explain::Lazy::new(
            resolved,
            Target::MacOs,
            lower_options,
        ));
        Ok(Cage {
            plan,
            bytecode,
            slots,
            rewrites,
            compiled,
            violations,
            facts,
            audit,
            explainer,
            #[cfg(feature = "proxy")]
            proxied,
        })
    }

    /// Why a child of this cage, spawned with `grants`, may or may not
    /// perform `op` on `path` as the file is now: the deciding rule and what
    /// would change it (see [`procage_policy::explain`]).
    ///
    /// Symbolic links in `path` and the grants' paths are resolved, and the
    /// file's mode is read (set-user-ID files are denied). The grant of the
    /// private temporary directory is left out: its path exists only during
    /// a run.
    ///
    /// The answer names the policy's rules: show it to the user, do not
    /// relay it into the cage unfiltered.
    pub fn explain(
        &self,
        op: procage_policy::explain::Op,
        path: impl AsRef<Path>,
        grants: &Grants,
    ) -> Result<procage_policy::explain::Answer, SpawnError> {
        let path = path.as_ref();
        let question = crate::explain::question(op, path).map_err(|error| SpawnError::Path {
            path: path.display().to_string(),
            error,
        })?;
        let mut bound = Vec::new();
        for (name, p) in &grants.bindings {
            if self.grant_slot(name).is_none() {
                return Err(SpawnError::Grant(GrantError::Undeclared {
                    name: name.clone(),
                }));
            }
            let real = canon::resolve_existing(p).map_err(|error| {
                SpawnError::Grant(GrantError::Missing {
                    name: name.clone(),
                    path: p.clone(),
                    error,
                })
            })?;
            let real: &std::ffi::OsStr = std::os::unix::ffi::OsStrExt::from_bytes(real.as_bytes());
            bound.push((name.clone(), PathBuf::from(real)));
        }
        let context = crate::explain::context(bound, &[]).map_err(SpawnError::Io)?;
        self.explainer
            .get()?
            .explain(&question, &context)
            .map_err(SpawnError::Explain)
    }

    /// The lowered plan (profile text, parameters, grant slots, hygiene).
    pub fn plan(&self) -> &SeatbeltPlan {
        &self.plan
    }

    /// The path rewrites made while preparing.
    pub fn rewrites(&self) -> &[PathRewrite] {
        &self.rewrites
    }

    /// Whether preparing this cage compiled the profile (`false`: the
    /// in-memory cache already held it).
    pub fn compiled(&self) -> bool {
        self.compiled
    }

    fn grant_slot(&self, name: &str) -> Option<&GrantSlot> {
        self.plan.grants.iter().find(|g| g.name.as_str() == name)
    }

    /// Spawns `command` in this cage, with `grants` bound for this spawn.
    ///
    /// The command's program must be executable under the policy. Fails
    /// without forking when the caller is already sandboxed, when the
    /// apply method failed its probe, or when a grant binding is wrong. The
    /// child receives only standard input, output and error.
    ///
    /// The child's environment comes from the policy's
    /// [`EnvPolicy`](procage_policy::EnvPolicy) and the variables set or
    /// removed on `command`, which win (see [`crate::hygiene`]). After
    /// `Command::env_clear`, no variable of the caller is passed under any
    /// policy: the child gets exactly the variables set on `command`. Fails
    /// with [`Unsupported::EnvClear`] before forking when a passthrough
    /// policy is used and the standard library does not show whether
    /// `env_clear` was called.
    pub fn spawn(&self, command: &mut Command, grants: &Grants) -> Result<Child, SpawnError> {
        self.spawn_with_fds(command, grants, &[])
    }

    /// Like [`Cage::spawn`], and also hands `fds` to the child: they stay
    /// open across the exec, at the same numbers. Every other descriptor
    /// numbered 3 or higher is closed in the child.
    pub fn spawn_with_fds(
        &self,
        command: &mut Command,
        grants: &Grants,
        fds: &[BorrowedFd<'_>],
    ) -> Result<Child, SpawnError> {
        let launch = self.launch(command, grants, fds)?;
        let spawned = command.spawn();
        launch.release(command);
        match spawned {
            Ok(inner) => Ok(self.adopt(launch, crate::unix::Proc::Std(inner))),
            Err(e) => Err(launch.abandon(e)),
        }
    }

    /// Everything a spawn does before the fork: the checks, the child
    /// sequence installed on `command`, the link check and the record.
    pub(crate) fn launch(
        &self,
        command: &mut Command,
        grants: &Grants,
        fds: &[BorrowedFd<'_>],
    ) -> Result<Launch, SpawnError> {
        let session = match self.plan.hygiene.tty {
            Tty::Inherit => sys::Session::Group,
            Tty::NewPty => sys::Session::Terminal,
            Tty::None => sys::Session::New,
        };
        let mut lease = self.lease();
        #[cfg(feature = "proxy")]
        let listeners = self.take_proxy(&mut lease, command)?;
        // The link check is the last step before the fork.
        let checked = self
            .prepare(command, grants, fds, session, &mut lease)
            .and_then(|prepared| {
                let run_audit = self.audit.before_spawn().map_err(SpawnError::HardLinks)?;
                Ok((prepared, run_audit))
            });
        let (prepared, run_audit) = match checked {
            Ok(checked) => checked,
            Err(e) => {
                // Nothing was started: the slots are free again.
                lease.end(true, true);
                return Err(e);
            }
        };
        // The record is registered before the fork, so no early denial is
        // missed.
        let report = match lease.run() {
            Some(run) if self.violations => Some(violations::register(run.marker())),
            _ => None,
        };
        let names = grants.bindings.iter().map(|(n, _)| n.clone()).collect();
        Ok(Launch {
            prepared,
            lease,
            run_audit,
            report,
            names,
            #[cfg(feature = "proxy")]
            listeners,
        })
    }

    /// A lease of no slot yet, for one spawn.
    fn lease(&self) -> Lease {
        Lease {
            run: None,
            proxy: None,
            slots: self.slots.clone(),
        }
    }

    /// Takes a proxy listener slot into `lease` and points the proxy
    /// variables on `command` at it: the slot's listeners, for the run's
    /// proxy.
    #[cfg(feature = "proxy")]
    fn take_proxy(
        &self,
        lease: &mut Lease,
        command: &mut Command,
    ) -> Result<Vec<(procage_proxy::Protocol, std::net::TcpListener)>, SpawnError> {
        let Some(pool) = &self.slots.pool else {
            return Ok(Vec::new());
        };
        let taken = pool.take().map_err(SpawnError::Io)?;
        lease.proxy = Some(taken.index);
        crate::proxied::set_env(command, &taken.addrs);
        Ok(taken.listeners)
    }

    /// The handle of the process `launch` was spawned as.
    pub(crate) fn adopt(&self, launch: Launch, inner: crate::unix::Proc) -> Child {
        let Launch {
            prepared,
            lease,
            run_audit,
            report,
            mut names,
            #[cfg(feature = "proxy")]
            listeners,
        } = launch;
        let tmpdir = prepared.tmpdir.disarm();
        if tmpdir.is_some() {
            names.push(TMPDIR_GRANT.into());
        }
        #[cfg(feature = "proxy")]
        let proxy_run = self
            .proxied
            .as_ref()
            .and_then(|p| p.serve(listeners, report.clone()));
        let mut child = Child::new(
            inner,
            prepared.dropped,
            tmpdir,
            lease,
            child::Reporting {
                forking: self.plan.run_marker,
                record: report,
            },
            crate::receipt::RunFacts::new(self.facts.clone(), names),
            run_audit,
        );
        #[cfg(feature = "proxy")]
        child.set_proxy(proxy_run);
        child.set_pty(prepared.pty);
        child
    }

    /// Turns the calling process into `command`, running in this cage: like
    /// std's [`CommandExt::exec`](std::os::unix::process::CommandExt::exec),
    /// it does not fork and returns only on failure.
    ///
    /// This is the entry point for a helper program that other code starts
    /// and owns (an MCP client, a terminal, `tokio::process::Command` with
    /// `kill_on_drop`): after `exec`, the helper's pid, standard streams,
    /// process group and exit status are the command's, so whatever kills
    /// or waits for the helper does so for the command. The confinement is
    /// the one [`Cage::spawn`] gives, except that the session and process
    /// group stay the caller's, and there is no [`Child`] handle:
    ///
    /// - the code that started the helper owns the lifetime. Start the
    ///   helper in its own process group and kill the group to end it;
    /// - descendants that stay in the process group die with that kill.
    ///   A descendant that starts its own session (which the macOS sandbox
    ///   cannot prevent) is not reached: when that matters, use
    ///   [`Cage::spawn`], whose handle finds such descendants.
    ///
    /// Everything that can be checked is checked before the process changes,
    /// and a failure leaves it as it was: a caller that is already
    /// sandboxed, the probe, grant bindings, the `tmpdir` grant (refused:
    /// nothing would remove the directory), the environment (see
    /// [`Cage::spawn`]) and a program that cannot be found. A failure after
    /// that ([`SpawnError::Apply`], or [`SpawnError::Io`] from `execvp`)
    /// leaves the process partly confined: the caller should exit.
    ///
    /// ```no_run
    /// # fn main() {
    /// use std::process::Command;
    /// use procage::native::{Cage, Grants};
    /// use procage::policy::{Base, Policy};
    ///
    /// let mut policy = Policy::default();
    /// policy.base = Base::V1;
    /// let cage = Cage::new(&policy).unwrap_or_else(|e| panic!("{e}"));
    /// let err = cage.exec(&mut Command::new("/bin/date"), &Grants::new());
    /// eprintln!("helper: {err}");
    /// std::process::exit(126);
    /// # }
    /// ```
    ///
    /// For a command whose descendants start process groups of their own
    /// (test runners), see [`Cage::exec_session`].
    pub fn exec(&self, command: &mut Command, grants: &Grants) -> SpawnError {
        self.exec_with_fds(command, grants, &[])
    }

    /// Like [`Cage::exec`], and also keeps `fds` open across the exec, at the
    /// same numbers. Every other descriptor numbered 3 or higher is closed.
    pub fn exec_with_fds(
        &self,
        command: &mut Command,
        grants: &Grants,
        fds: &[BorrowedFd<'_>],
    ) -> SpawnError {
        self.exec_as(command, grants, fds, sys::Session::Keep)
    }

    /// Like [`Cage::exec`], but the command leads a session of its own: the
    /// helper starts one unless it leads one already, and the owner ends the
    /// run with [`end_session`] of the helper's pid, before reaping it.
    /// Seatbelt cannot refuse `setsid`, so on macOS a descendant can still
    /// leave the session, as with [`Cage::exec`].
    ///
    /// A helper that leads a process group but no session (started with
    /// `process_group(0)`) cannot start a session: that fails with
    /// [`SpawnError::GroupLeader`], and `Tty::Inherit` with
    /// [`Unsupported::Setting`], before the process changes. Start the
    /// helper as a plain child, or in a session of its own.
    pub fn exec_session(&self, command: &mut Command, grants: &Grants) -> SpawnError {
        self.exec_session_with_fds(command, grants, &[])
    }

    /// Like [`Cage::exec_session`], and also keeps `fds` open across the
    /// exec, at the same numbers.
    pub fn exec_session_with_fds(
        &self,
        command: &mut Command,
        grants: &Grants,
        fds: &[BorrowedFd<'_>],
    ) -> SpawnError {
        if self.plan.hygiene.tty == Tty::Inherit {
            return SpawnError::Unsupported(Unsupported::Setting {
                setting: "Cage::exec_session with Tty::Inherit",
            });
        }
        if let (false, true) = sys::leads() {
            return SpawnError::GroupLeader;
        }
        self.exec_as(command, grants, fds, sys::Session::Lead)
    }

    fn exec_as(
        &self,
        command: &mut Command,
        grants: &Grants,
        fds: &[BorrowedFd<'_>],
        session: sys::Session,
    ) -> SpawnError {
        use std::os::unix::process::CommandExt;
        if self.plan.hygiene.tty == Tty::NewPty {
            // No handle would hold the terminal's controller side.
            return SpawnError::Unsupported(Unsupported::Setting {
                setting: "Cage::exec with Tty::NewPty",
            });
        }
        if self.grant_slot(TMPDIR_GRANT).is_some() {
            return SpawnError::Grant(GrantError::TmpdirWithExec);
        }
        #[cfg(feature = "proxy")]
        if self.proxied.is_some() {
            // No handle would hold the run's proxy.
            return SpawnError::Unsupported(Unsupported::Setting {
                setting: "Cage::exec with CageOptions::with_proxy",
            });
        }
        let mut lease = self.lease();
        match self.prepare(command, grants, fds, session, &mut lease) {
            // On success `exec` does not return; the run marker (forking
            // policies) is never searched: there is no handle. A failed
            // exec retires the slot (the lease is dropped).
            Ok(_prepared) => match self.audit.before_spawn() {
                Ok(_) => spawn::decode(command.exec()),
                Err(found) => {
                    lease.end(true, true);
                    SpawnError::HardLinks(found)
                }
            },
            Err(e) => {
                lease.end(true, true);
                e
            }
        }
    }

    /// Everything before the fork (or the exec), without changing the
    /// calling process: checks, grant tokens, the environment, the run
    /// marker and the child sequence installed on `command`.
    fn prepare(
        &self,
        command: &mut Command,
        grants: &Grants,
        fds: &[BorrowedFd<'_>],
        session: sys::Session,
        lease: &mut Lease,
    ) -> Result<Prepared, SpawnError> {
        let lib = libsandbox()?;
        if lib.is_sandboxed() {
            return Err(SpawnError::AlreadySandboxed);
        }
        probe()?;
        let keep = kept_fds(fds.iter().map(AsRawFd::as_raw_fd))?;
        if grants.bindings.iter().any(|(name, _)| name == TMPDIR_GRANT) {
            return Err(SpawnError::Grant(GrantError::Reserved {
                name: TMPDIR_GRANT.into(),
            }));
        }
        let tmpdir = match self.grant_slot(TMPDIR_GRANT) {
            Some(_) => Some(crate::unix::private_tmpdir().map_err(SpawnError::Tmpdir)?),
            None => None,
        };
        let removal = TmpdirGuard(tmpdir.clone());
        let mut grants = grants.clone();
        if let Some(dir) = &tmpdir {
            grants = grants.bind(TMPDIR_GRANT, dir);
            if !command.get_envs().any(|(k, _)| k == "TMPDIR") {
                command.env("TMPDIR", dir);
            }
        }
        let mut tokens = spawn::tokens(lib, self, &grants)?;
        let pty = if session == sys::Session::Terminal {
            let (pty, device) = crate::Pty::open().map_err(SpawnError::Io)?;
            tokens.push(spawn::terminal_token(lib, pty.device())?);
            crate::unix::terminal_stdio(command, &device).map_err(SpawnError::Io)?;
            Some(pty)
        } else {
            None
        };
        let dropped = crate::unix::environment(command, &self.plan.hygiene.env)
            .map_err(|_| SpawnError::Unsupported(Unsupported::EnvClear))?;
        if self.plan.hygiene.exec.program_only() {
            // The one program the run may execute, for this spawn only.
            let allowance = crate::unix::program_allowance(command)?;
            tokens.push(spawn::program_token(lib, &allowance.program)?);
        } else if matches!(session, sys::Session::Keep | sys::Session::Lead) {
            crate::unix::find_program(command).map_err(SpawnError::Io)?;
        }
        let bytecode = self.take_run(lib, lease)?;
        let installed = sys::ChildPlan {
            ops: lib.child_ops(),
            bytecode,
            tokens,
            limits: crate::unix::limits(&self.plan.hygiene.limits),
            session,
            keep,
            fd_buffer: sys::fd_buffer(),
        }
        .install(command);
        Ok(Prepared {
            dropped,
            tmpdir: removal,
            pty,
            _installed: installed,
        })
    }

    /// Takes a run-marker slot into `lease` for a forking or reporting
    /// policy, and gives the bytecode bound to the lease's slots: the
    /// cage's own for the first ones, else from the cage's table (compiled
    /// before the fork the first time a slot is used).
    fn take_run(
        &self,
        lib: &sys::Libsandbox,
        lease: &mut Lease,
    ) -> Result<Arc<profiles::Bytecode>, SpawnError> {
        let marker = self.plan.run_marker || self.violations;
        if self.plan.run_marker {
            lifetime::probe(lib)?;
        }
        let run = marker.then(lifetime::Run::take);
        let proxy = lease.proxy;
        let key = (
            run.as_ref().map_or(profiles::NO_SLOT, lifetime::Run::slot),
            proxy.unwrap_or(profiles::NO_SLOT),
        );
        if key == first_key(marker, proxy.is_some()) {
            lease.run = run;
            return Ok(self.bytecode.clone());
        }
        let compiled = self.slots.table.get_or_compile(key, lifetime::retired, || {
            let marker = run
                .as_ref()
                .map(|r| r.params().to_vec())
                .unwrap_or_default();
            compile(
                lib,
                &self.plan,
                &params(&self.plan, &marker, &self.overrides(proxy)),
            )
        });
        match compiled {
            Ok(bytecode) => {
                lease.run = run;
                Ok(bytecode)
            }
            Err(e) => {
                if let Some(run) = run {
                    run.free();
                }
                Err(e)
            }
        }
    }

    /// The profile parameters of proxy slot `proxy`.
    fn overrides(&self, proxy: Option<u32>) -> Vec<(String, String)> {
        #[cfg(feature = "proxy")]
        if let (Some(index), Some(pool)) = (proxy, &self.slots.pool) {
            return pool.overrides(index);
        }
        let _ = proxy;
        Vec::new()
    }
}

/// A spawn up to the fork ([`Cage::launch`]).
pub(crate) struct Launch {
    prepared: Prepared,
    lease: Lease,
    run_audit: crate::audit::RunAudit,
    report: Option<violations::Sink>,
    names: Vec<String>,
    #[cfg(feature = "proxy")]
    listeners: Vec<(procage_proxy::Protocol, std::net::TcpListener)>,
}

impl Launch {
    /// The spawn failed: no process is left behind, but the run's slot is
    /// retired (dropped) rather than freed, to stay on the safe side.
    /// Closes the parent's copies of the terminal on `command`'s standard
    /// streams once the child has them, so the controller sees the run end.
    pub(crate) fn release(&self, command: &mut Command) {
        if self.prepared.pty.is_some() {
            crate::unix::release_stdio(command);
        }
    }

    pub(crate) fn abandon(self, e: std::io::Error) -> SpawnError {
        if let Some(run) = self.lease.run() {
            violations::unregister(run.marker());
        }
        spawn::decode(e)
    }
}

/// What [`Cage::prepare`] made for one spawn.
struct Prepared {
    dropped: Vec<String>,
    tmpdir: TmpdirGuard,
    /// The controller of the run's new terminal (`Tty::NewPty`).
    pty: Option<crate::Pty>,
    /// Held until the spawn (or exec) returned.
    _installed: crate::unix::Installed,
}

/// The descriptors to hand over: those above the standard three, each of
/// which must be open.
fn kept_fds(fds: impl IntoIterator<Item = i32>) -> Result<Vec<i32>, SpawnError> {
    let keep: Vec<i32> = fds.into_iter().filter(|&fd| fd > 2).collect();
    match keep.iter().find(|&&fd| !sys::fd_is_open(fd)) {
        Some(&fd) => Err(SpawnError::Fd { fd }),
        None => Ok(keep),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_descriptor_that_is_not_open_is_refused() {
        // `BorrowedFd` guarantees an open descriptor in safe code; the check
        // guards against one closed by another thread.
        let closed = 1_000_000;
        assert!(matches!(kept_fds([closed]), Err(SpawnError::Fd { fd }) if fd == closed));
        assert_eq!(kept_fds([0, 1, 2]).unwrap(), Vec::<i32>::new());
        let file = std::fs::File::open("/").unwrap();
        let fd = file.as_raw_fd();
        assert_eq!(kept_fds([fd]).unwrap(), vec![fd]);
    }
}

/// Probes for procage's own tests; not part of the API.
#[doc(hidden)]
pub mod testing {
    use super::{SpawnError, Unsupported, sys};

    /// Resolves `symbol` like the symbol table does.
    pub fn resolve_symbol(symbol: &'static str) -> Result<(), SpawnError> {
        if sys::has_symbol(symbol) {
            Ok(())
        } else {
            Err(SpawnError::Unsupported(Unsupported::Symbol {
                symbol,
                os_build: sys::os_build(),
            }))
        }
    }

    /// Ends the violation monitor's helper, as if it had died.
    pub fn stop_violation_monitor() {
        super::violations::stop();
    }

    /// The processes `child`'s run marker finds now (none without a marker).
    pub fn run_members(child: &super::Child) -> std::io::Result<Vec<u32>> {
        let Some(run) = child.run() else {
            return Ok(Vec::new());
        };
        let lib = super::libsandbox().map_err(std::io::Error::other)?;
        let pids = super::lifetime::members(lib, run)?;
        Ok(pids.into_iter().map(i32::cast_unsigned).collect())
    }

    /// The run-marker slot of `child`.
    pub fn run_slot(child: &super::Child) -> Option<u32> {
        child.run().map(super::lifetime::Run::slot)
    }

    /// Profiles compiled in this process so far.
    pub fn compiles() -> usize {
        super::profiles::compiles()
    }

    /// Compiled profiles alive in this process.
    pub fn live_profiles() -> usize {
        super::profiles::live()
    }

    /// Profiles in the process-wide cache.
    pub fn cached_profiles() -> usize {
        super::profiles::cache().len()
    }

    /// Profiles in `cage`'s slot table (its own profile is not counted).
    pub fn slot_profiles(cage: &super::Cage) -> usize {
        cage.slots.table.len()
    }

    /// `cage`'s proxy listener slots: free, held and retired.
    #[cfg(feature = "proxy")]
    pub fn proxy_slots(cage: &super::Cage) -> (usize, usize, usize) {
        cage.slots.pool.as_ref().map_or((0, 0, 0), |p| p.census())
    }

    /// The resident memory of this process, in bytes.
    pub fn resident_bytes() -> u64 {
        sys::task_info().0
    }

    /// The number of threads of this process.
    pub fn threads() -> usize {
        sys::task_info().1
    }

    /// Whether the calling process leads its own session.
    pub fn is_session_leader() -> bool {
        sys::is_session_leader()
    }

    /// Whether the calling process leads its own process group.
    pub fn is_group_leader() -> bool {
        sys::is_group_leader()
    }

    /// Contends for dyld's locks until `stop` is set.
    pub fn dyld_churn(stop: &std::sync::atomic::AtomicBool) {
        sys::dyld_churn(stop);
    }

    /// Clears close-on-exec on `fd`.
    pub fn clear_cloexec(fd: i32) -> bool {
        sys::clear_cloexec(fd).is_ok()
    }

    /// Whether `fd` is open in the calling process.
    pub fn fd_is_open(fd: i32) -> bool {
        sys::fd_is_open(fd)
    }

    /// Whether signal `sig` is ignored in the calling process.
    pub fn signal_ignored(sig: i32) -> bool {
        sys::signal_ignored(sig)
    }

    /// Reaps the caller's child `pid`, blocking; whether it was reaped.
    pub fn reap(pid: u32) -> bool {
        libc::pid_t::try_from(pid).is_ok_and(sys::reap)
    }

    /// Makes `cmd`'s child ignore `signals` before the cage's own steps.
    pub fn ignore_before_spawn(cmd: &mut std::process::Command, signals: &[i32]) {
        sys::ignore_before_spawn(cmd, signals);
    }

    /// Whether process `pid` exists.
    pub fn alive(pid: u32) -> bool {
        libc::pid_t::try_from(pid).is_ok_and(sys::alive)
    }

    /// Spawns `/bin/sleep 30`, in a new session when `setsid`.
    pub fn spawn_sleeper(setsid: bool) -> std::io::Result<u32> {
        sys::spawn_sleeper(setsid)
    }

    /// The soft limits for open files and core size.
    pub fn nofile_and_core() -> Option<(u64, u64)> {
        Some((
            sys::getrlimit(libc::RLIMIT_NOFILE)?.0,
            sys::getrlimit(libc::RLIMIT_CORE)?.0,
        ))
    }

    /// Looks up the Mach service `name`; the `kern_return_t` (0: found).
    pub fn mach_lookup(name: &str) -> i32 {
        std::ffi::CString::new(name).map_or(libc::EINVAL, |c| sys::mach_lookup(&c))
    }

    /// `fcntl(fd, cmd, 0)`; the errno, or 0 on success.
    pub fn fcntl_errno(fd: i32, cmd: i32) -> i32 {
        sys::fcntl_errno(fd, cmd)
    }

    /// Reads another process's arguments and environment
    /// (`KERN_PROCARGS2`); the errno, or 0.
    pub fn procargs_errno(pid: u32) -> i32 {
        libc::pid_t::try_from(pid).map_or(libc::EINVAL, sys::procargs_errno)
    }

    /// Reads another process's arguments through the older `KERN_PROCARGS`
    /// query; the errno, or 0.
    pub fn procargs1_errno(pid: u32) -> i32 {
        libc::pid_t::try_from(pid).map_or(libc::EINVAL, sys::procargs1_errno)
    }

    /// Reads a process's information (`proc_pidinfo`); the errno, or 0.
    pub fn pidinfo_errno(pid: u32) -> i32 {
        libc::pid_t::try_from(pid).map_or(libc::EINVAL, sys::pidinfo_errno)
    }

    /// `kill(pid, sig)`; the errno, or 0.
    pub fn kill_errno(pid: u32, sig: i32) -> i32 {
        libc::pid_t::try_from(pid).map_or(libc::EINVAL, |p| sys::kill_errno(p, sig))
    }

    /// A new pseudo-terminal: the controller and the path of the device.
    pub fn open_pty() -> std::io::Result<(std::os::fd::OwnedFd, std::path::PathBuf)> {
        sys::open_pty()
    }

    /// Makes the terminal `fd` the caller's controlling terminal
    /// (`TIOCSCTTY`); the errno, or 0.
    pub fn make_controlling(fd: i32) -> i32 {
        sys::ioctl_errno(fd, libc::TIOCSCTTY.into())
    }

    /// Pushes `byte` into the input of terminal `fd` (`TIOCSTI`); the
    /// errno, or 0.
    pub fn tiocsti_errno(fd: i32, byte: u8) -> i32 {
        sys::tiocsti_errno(fd, byte)
    }
}

/// What the receipts of a cage made for `policy` start from.
fn facts(
    policy: &Policy,
    options: &CageOptions,
    plan: &SeatbeltPlan,
    relaxed: &[Relaxed],
) -> crate::receipt::CageFacts {
    crate::receipt::CageFacts::new(
        policy,
        options.policy_in_receipt,
        crate::ReceiptBackend::MacOs {
            apply: "path-a".into(),
            os_release: sys::os_release(),
            os_build: sys::os_build(),
        },
        crate::receipt::approximations(&plan.degradations),
        relaxed,
    )
}

/// The audits of a cage for `policy` (resolved): the link check's targets,
/// with the class paths of every home under `/Users`, and the handoff
/// audit's trees.
fn cage_audit(
    policy: &Policy,
    options: &CageOptions,
) -> Result<crate::audit::CageAudit, SpawnError> {
    use procage_policy::{HardDenyClass, presets};
    use std::os::unix::ffi::OsStrExt;
    let homes: Vec<PathBuf> = std::fs::read_dir("/Users")
        .map(|e| {
            e.flatten()
                .filter(|e| e.file_type().is_ok_and(|t| t.is_dir()))
                .map(|e| e.path())
                .collect()
        })
        .unwrap_or_default();
    let mut class_paths = Vec::new();
    if !policy.waive.contains(&HardDenyClass::Secrets) {
        class_paths.extend(crate::audit::class_paths(
            &homes,
            presets::SECRETS_HOME,
            &[],
            true,
        ));
    }
    if !policy.waive.contains(&HardDenyClass::TrustHandoff) {
        class_paths.extend(crate::audit::class_paths(
            &homes,
            presets::HANDOFF_HOME,
            &[],
            false,
        ));
    }
    if !policy.waive.contains(&HardDenyClass::Persistence) {
        let system: Vec<PathBuf> = presets::PERSISTENCE_SYSTEM
            .iter()
            .map(PathBuf::from)
            .collect();
        class_paths.extend(crate::audit::class_paths(
            &homes,
            presets::PERSISTENCE_HOME,
            &system,
            false,
        ));
    }
    let exempt = crate::audit::exemptions(&options.link_exempt, |p| {
        canon::resolve_existing(p)
            .ok()
            .map(|a| PathBuf::from(std::ffi::OsStr::from_bytes(a.as_bytes())))
    })
    .map_err(|setting| SpawnError::Unsupported(Unsupported::Setting { setting }))?;
    let targets = crate::audit::Targets::new(policy, class_paths, sys::uid()).exempting(exempt);
    let handoff = options.handoff_audit.then(|| {
        let trees = policy
            .fs
            .iter()
            .filter(|r| r.access == procage_policy::Access::Write)
            .filter_map(|r| match &r.target {
                procage_policy::FsTarget::Subpath(p) => {
                    Some(PathBuf::from(std::ffi::OsStr::from_bytes(p.as_bytes())))
                }
                _ => None,
            })
            .collect();
        let home = homes
            .iter()
            .flat_map(|h| presets::HANDOFF_HOME.iter().map(move |r| h.join(r)))
            .collect();
        (
            trees,
            presets::HANDOFF_ANYWHERE
                .iter()
                .map(|n| n.to_string())
                .collect(),
            home,
        )
    });
    Ok(crate::audit::CageAudit::new(
        options.link_audit,
        targets,
        handoff,
        options.walk_limit,
    ))
}
