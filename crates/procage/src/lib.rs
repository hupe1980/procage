//! # procage
//!
//! Process sandboxing for Rust. procage runs a child process in a cage on
//! macOS (Seatbelt, applied through libsandbox rather than the deprecated
//! `/usr/bin/sandbox-exec`) and on Linux (Landlock, seccomp and namespaces),
//! without helper binaries. It is meant for commands that run untrusted,
//! adaptive code as your user: an LLM agent's tool calls, a project's build
//! scripts.
//!
//! The API is the same on every OS: [`Cage`], [`Child`], [`CageOptions`],
//! [`SpawnArgs`] and the errors are at the crate root. What only one OS has
//! is in `procage::macos` or `procage::linux`, behind an extension trait. Each backend
//! states its limits, and the [threat model](threat_model) lists every
//! known escape class and its status.
//!
//! Policies are written with [`policy`] (the `procage-policy` crate): a
//! portable intent layer, lowered for each backend. The presets cover the
//! common cases.
//!
//! ```no_run
//! # fn main() -> Result<(), Box<dyn std::error::Error>> {
//! use procage::{Cage, policy::{AbsPath, presets}};
//!
//! let workspace = AbsPath::try_from(std::env::current_dir()?)?;
//! let cage = Cage::new(&presets::agent_readonly(&workspace))?;
//! let out = cage.output(&mut std::process::Command::new("ls"))?;
//! print!("{}", String::from_utf8_lossy(&out.stdout));
//! # Ok(())
//! # }
//! ```
//!
//! A policy's `workdir` is where a command that names no directory starts;
//! the workspace presets set it to the workspace. An error says what to do
//! about it: `{:#}` prints the message, one line per item and the remedy
//! (`hint: …`), which [`CageError::hint`] and [`SpawnError::hint`] also
//! give.
//!
//! # Lifetime and hygiene
//!
//! The run ends when the [`Child`] handle is dropped or [`Child::kill`] is
//! called: every process the run started is killed, double-forked
//! descendants included. The child receives only standard input, output and
//! error (hand others over with [`SpawnArgs::fd`]); its environment follows
//! the policy's [`EnvPolicy`](policy::EnvPolicy) (see [`hygiene`]);
//! declaring the `tmpdir` grant gives each run a private `TMPDIR`.
//!
//! # Helpers: becoming the caged command
//!
//! Sometimes other code starts the process: an MCP client, a terminal,
//! `tokio::process::Command` with `kill_on_drop`. It holds the pid, the
//! pipes and the exit status, and it kills the process when it is done.
//! Give that code a small helper program instead of the command. The helper
//! builds the cage and calls [`Cage::exec`], which confines the helper itself
//! and executes the command in its place:
//!
//! ```no_run
//! # fn main() {
//! use std::process::Command;
//! use procage::{Cage, SpawnArgs};
//! use procage::policy::{Base, Policy};
//!
//! let mut policy = Policy::default();
//! policy.base = Base::System;
//! let cage = Cage::new(&policy).unwrap_or_else(|e| panic!("{e:#}"));
//! let mut command = Command::new("/usr/bin/env");
//! command.current_dir("/tmp"); // a directory the policy lets it read
//! let err = cage.exec(&mut command, &SpawnArgs::new()); // returns only on failure
//! eprintln!("helper: {err:#}");
//! std::process::exit(126);
//! # }
//! ```
//!
//! On the other side, start the helper in its own process group and end it
//! by killing the group:
//!
//! ```no_run
//! # fn main() -> std::io::Result<()> {
//! use std::os::unix::process::CommandExt;
//!
//! let helper = std::process::Command::new("my-helper")
//!     .arg("--")
//!     .arg("server")
//!     .process_group(0)
//!     .spawn()?;
//! // … later: kill -9 -<pid> ends the command and the descendants in its group.
//! # let _ = helper;
//! # Ok(())
//! # }
//! ```
//!
//! The helper must be single-threaded on Linux tier T1 (call `exec` early
//! in `main`). On Linux, descendants cannot leave the process group under
//! the default [`Lifetime::Run`](policy::Lifetime::Run), and the command
//! dies with the helper's parent. On macOS a descendant that starts its own
//! session is not reached by the group kill; use [`Cage::spawn`], whose
//! handle finds it, when that matters. For a command whose descendants start
//! process groups (test runners), use [`Cage::exec_session`]: start the
//! helper as a plain child and end the run with [`end_session`] before
//! reaping it. The `examples/exec_helper.rs` program in the repository is a
//! complete helper.
//!
//! # Fitting a policy to the host
//!
//! A host that cannot enforce part of a policy refuses the cage and lists
//! each part as a capability gap: procage never runs a child under a weaker
//! policy on its own. A harness that would rather run with a known, stated
//! limit than not at all names the relaxations it accepts and calls
//! [`Cage::fit`]. It gets the cage and the list of what was relaxed, each
//! with what would lift it, to show its user:
//!
//! ```no_run
//! # fn main() -> Result<(), Box<dyn std::error::Error>> {
//! use procage::{Cage, CageOptions};
//! use procage::policy::{AbsPath, Access, FsRule, HardDenyClass, Policy, Relax};
//!
//! let mut policy = Policy::default();
//! policy.fs.push(FsRule::tree(Access::Write, AbsPath::new("/w")?));
//! policy.fs.push(FsRule::tree(Access::Protect, AbsPath::new("/w/.git")?));
//!
//! let relax = Relax::new()
//!     .leave_out_protect() // e.g. `.git` inside a writable workspace
//!     .waive(HardDenyClass::TrustHandoff)
//!     .signals_same_user(); // T2 below Linux 6.12 without pidfd_getfd
//! let (cage, relaxed) = Cage::fit(&policy, &CageOptions::default(), &relax)?;
//! for r in &relaxed {
//!     eprintln!("sandbox: {r}");
//!     // fs-protect /w/.git on Linux T2 (Landlock ABI 8): the protect rule is
//!     // left out; tier T1 (user namespaces) would enforce it
//! }
//! # let _ = cage;
//! # Ok(())
//! # }
//! ```
//!
//! Each relaxation has one effect: leave out the protect or hide rule a gap
//! names, waive a hard-deny class, allow no Unix sockets or no network
//! (stricter), or let signals reach every process of the user. Any gap
//! without an accepted relaxation still fails, with every remaining gap.
//! Approximations are a different consent and stay in
//! [`LowerOptions::allow_degrade`](policy::LowerOptions::allow_degrade).
//!
//! # Violations: what the sandbox denied, and why
//!
//! A denied operation reaches the caged program as `EPERM`, which it may
//! print, swallow or misreport. A cage built with
//! [`CageOptions::with_violations`] also tells the harness: after the child
//! exits, [`Output::violations`] (or [`Child::violations`]) lists each
//! denied operation with the process, its [kind](ViolationKind), the target
//! and the kind of rule that denied it, so the harness can explain the
//! failure or ask its user for a grant ([`suggest`]).
//!
//! ```no_run
//! # fn main() -> Result<(), Box<dyn std::error::Error>> {
//! use std::process::Command;
//! use procage::{Cage, CageOptions, ViolationKind};
//! # let policy = procage::policy::Policy::default();
//!
//! let cage = Cage::with_options(&policy, &CageOptions::default().with_violations())?;
//! let out = cage.output(&mut Command::new("/usr/bin/make"))?;
//! for v in &out.violations {
//!     if v.kind == ViolationKind::Write {
//!         eprintln!("sandbox: {v}");
//!         // make (pid 812) was denied file-write-create /Users/a/out.o: not granted by the policy
//!     }
//! }
//! # Ok(())
//! # }
//! ```
//!
//! A record says whether it is complete and what it can show ([`Coverage`]):
//! every denial on macOS, every refused system call on Linux. Identical
//! denials are merged into one entry with a count ([`Violation::repeats`]).
//! Reporting is diagnostic. Enforcement never depends on it.
//!
//! # Receipts: evidence of how a run was caged
//!
//! When a run has exited, its output (or [`Child::receipt`]) gives a
//! [`Receipt`]: the policy's digest ([`policy_digest`]), the preset, the base
//! and its revision ([`base_revision`]), the backend and tier, the OS release and build or the kernel release,
//! everything the cage accepted short of the policy (approximations, `fit`
//! relaxations, waivers, and one field that says whether there was any),
//! the violation record's coverage and count, and how the run ended. Store
//! it with the command's output:
//!
//! ```no_run
//! # fn main() -> Result<(), Box<dyn std::error::Error>> {
//! use procage::{Cage, policy::presets};
//!
//! let cage = Cage::new(&presets::minimal())?;
//! let out = cage.output(&mut std::process::Command::new("/bin/ls"))?;
//! println!("{}", out.receipt.to_json());
//! # Ok(())
//! # }
//! ```
//!
//! A receipt is the caller's own unsigned record, not an attestation: keep
//! it outside every path a later run may write. An empty, complete violation
//! record in it does not prove that nothing was denied (macOS reports are
//! best effort). It holds no environment value, argument or path unless the
//! cage was built with [`CageOptions::with_policy_in_receipt`], which adds
//! every path of the policy to each receipt. A reader refuses a newer version
//! or an unknown field. See the [`receipt`] module for the details.
//!
//! # Audits: what path rules cannot stop
//!
//! Before every spawn, a protected, hidden or credential file with a second
//! name (a hard link) outside the protected set refuses the spawn
//! ([`SpawnError::HardLinks`]; see [`CageOptions::with_link_exemption`] and
//! [`LinkAudit`]). With [`CageOptions::with_handoff_audit`],
//! [`Child::audit`] lists the trust-handoff files, symbolic links and git
//! directories (by name or by layout) a run created or changed. See the
//! [`audit`] module.
//!
//! # Egress through an allowlist (proxy)
//!
//! A `Network::Proxy` policy names the hosts a run may reach in its
//! [`Allowlist`](policy::Allowlist). Each run reaches them through a proxy
//! of its own (feature `proxy`, on by default; [`proxy`]) and no other route,
//! on macOS and both Linux tiers. On tier T1 programs that ignore the proxy
//! variables are routed through it too. A decider
//! (`CageOptions::with_proxy_decider`) can allow, once per host, port and
//! run, what the allowlist does not name. Refusals are in the run's violations.
//!
//! # Async (tokio)
//!
//! With the `tokio` feature, `Cage::spawn_async` takes a
//! `tokio::process::Command` and returns an `AsyncChild`, with the methods
//! of [`Child`] as `async` where they wait. The checks, the child sequence
//! and the errors are the std path's; dropping the handle or awaiting
//! `AsyncChild::kill` ends the run as it does for [`Child`].
//! `AsyncChild::violation_stream` yields the run's violations as they
//! happen and ends when the record is complete. Without a runtime on the
//! calling thread the spawn fails with [`SpawnError::NoRuntime`] before
//! forking. Without the feature procage has no async dependency.
//!
//! Read the [threat model](threat_model) for the adversary, the scope, the
//! limits of an OS sandbox and the status of every known escape class.

pub use procage_policy as policy;

pub mod hygiene;
pub mod threat_model;

#[cfg(target_os = "macos")]
#[path = "macos/mod.rs"]
mod backend;
#[cfg(target_os = "linux")]
#[path = "linux/mod.rs"]
mod backend;

#[cfg(any(target_os = "macos", target_os = "linux"))]
mod error;
#[cfg(all(test, any(target_os = "macos", target_os = "linux")))]
mod golden;
#[cfg(any(target_os = "macos", target_os = "linux"))]
mod handle;
#[cfg(any(target_os = "macos", target_os = "linux"))]
mod options;

#[cfg(any(target_os = "macos", target_os = "linux"))]
pub use backend::{Cage, Child};
#[cfg(any(target_os = "macos", target_os = "linux"))]
pub use error::{CageError, GrantError, SpawnError, Step, Unsupported};
#[cfg(any(target_os = "macos", target_os = "linux"))]
pub use handle::Output;
#[cfg(any(target_os = "macos", target_os = "linux"))]
pub use options::{CageOptions, SpawnArgs};
#[cfg(any(target_os = "macos", target_os = "linux"))]
pub use unix::TMPDIR_GRANT;

/// Ends the run of a [`Cage::exec_session`] helper: kills every live
/// process of the user in session `pid` (the helper's pid), then its process
/// group. Call it before reaping the helper, while the session's id cannot
/// belong to another process. Pids 0 and 1 are ignored.
#[cfg(any(target_os = "macos", target_os = "linux"))]
pub fn end_session(pid: u32) {
    backend::end_session(pid);
}

/// What only macOS has: the probe of the in-child apply method, whether the
/// calling process is sandboxed, the path rewrites of a cage, and the
/// options and cage methods of [`CageOptionsExt`](macos::CageOptionsExt)
/// and [`CageExt`](macos::CageExt).
///
/// The backend applies Seatbelt through libsandbox's private interface,
/// resolved at runtime: every policy path is resolved to the spelling the
/// kernel matches (`/tmp/x` becomes `/private/tmp/x`, a
/// [`PathRewrite`](macos::PathRewrite)), the policy is lowered, and the
/// profile is compiled once per cage. A spawn forks a child that applies
/// the compiled profile with system calls only, confirms that it is
/// sandboxed, consumes the spawn's grant tokens, and only then executes its
/// target; if any step fails, the target never runs and the error names the
/// step.
///
/// Resolution also lets the child read the *metadata* of each symbolic link
/// a policy path passes through, and of `/etc`, `/tmp` and `/var`: the
/// kernel needs it to look up a path in the spelling the caller uses.
///
/// **Limits:** with `Tty::Inherit` the child runs
/// in its own process group, so its reads from the shared terminal stop with
/// `SIGTTIN`, like a background job.
#[cfg(target_os = "macos")]
pub mod macos {
    #[doc(hidden)]
    pub use crate::backend::testing;
    pub use crate::backend::{
        ApplyMethod, CageExt, CageOptionsExt, PathRewrite, is_sandboxed, probe,
    };
}

/// What only Linux has: the host probe ([`probe`](linux::probe())), the
/// newest Landlock ABI the backend uses, and the options and cage methods
/// of [`CageOptionsExt`](linux::CageOptionsExt) and
/// [`CageExt`](linux::CageExt) (tier, homes, runtime directories, the
/// Landlock ABI cap).
///
/// Linux has no single sandbox call. procage combines kernel features into
/// a **tier**, chosen by what the host allows:
///
/// - **T1**: user, mount, IPC, UTS and (unless the policy allows all
///   networking) network namespaces, mounts, Landlock and seccomp. Needs
///   unprivileged user namespaces.
/// - **T2**: Landlock and seccomp only, as in a Docker container with
///   default settings or on a host that restricts user namespaces.
/// - Without either, making a cage fails with
///   [`Unsupported`]. procage never runs a child
///   unsandboxed.
///
/// A cage lowers a policy for the tier and the kernel's Landlock ABI; a
/// construct the tier cannot enforce is a capability gap when the cage is
/// made. A spawn builds everything in the parent (the Landlock ruleset, the
/// seccomp filter, the mounts and id maps) and forks a child that applies it
/// with system calls only: session, parent-death signal, namespaces and
/// mounts (T1), capabilities dropped, resource limits, inherited descriptors
/// marked close-on-exec, `no_new_privs`, Landlock, seccomp, and a check that
/// seccomp and `no_new_privs` hold. If any step fails, the target never runs
/// and the error names the step.
///
/// **Kernels.** Both tiers need Landlock, from ABI 1 (Linux 5.13). Each
/// newer ABI makes more of a policy exact; what an older one cannot express
/// is a capability gap or, where noted, a stricter rule:
///
/// | ABI | Linux | For example | What changes below it |
/// |---|---|---|---|
/// | 1 | 5.13 | Ubuntu 22.04 (5.15) | No sandbox below. |
/// | 3 | 6.2 | Ubuntu 22.04 HWE, 23.10 (6.5) | Landlock cannot deny truncation: procage refuses `truncate(2)` by path and `open` with `O_TRUNC` without write access everywhere, also inside writable paths (truncate through a descriptor opened for writing instead), and `openat2` fails with `ENOSYS`. Debian 12 (6.1) is at ABI 2. |
/// | 4 | 6.7 | Ubuntu 24.04 (6.8) | No TCP rules: with the network off, seccomp still refuses IP sockets, but a TCP socket the caller hands over can connect. |
/// | 6 | 6.12 | Debian 13, RHEL 10 | No signal scope: for `Signals::SelfAndChildren` tier T1 relies on the run's PID namespace, and on T2 the run's seccomp supervisor checks every signal and sends those to the run's own processes itself (neither with `Cage::exec`; on T2 a gap where `pidfd_getfd` is refused). A harness that needs signals there may choose `Signals::SameUser` (every process of the same user) and tell its user. Abstract Unix sockets are not scoped. |
/// | 9 | 7.1 | | No Unix-socket rules: `ipc.unix_sockets` is a gap on T2 and an approximation on T1. |
/// | 10 | 7.2 | | No UDP rules: with the network off, a UDP socket the caller hands over can send. |
///
/// procage uses the rights up to ABI [`BACKEND_MAX_ABI`](linux::BACKEND_MAX_ABI).
/// Distributions backport Landlock (RHEL 9.6 has ABI 5), so
/// [`probe`](linux::probe()) asks the kernel rather than reading its
/// version, and [`CageOptionsExt::with_landlock_abi`](linux::CageOptionsExt::with_landlock_abi)
/// lowers and enforces a policy as on an older kernel.
///
/// **Hard-deny classes, hidden paths and sockets.** The data-driven classes
/// (`secrets`, `trust-handoff`, `persistence`) hold where no rule reaches
/// their paths. Where one does, T1 masks the paths that exist at spawn (an
/// approximation the caller accepts by name) and T2 cannot enforce them (a
/// gap). A hidden path that no write rule reaches is kept out on T2 by
/// granting the trees around it entry by entry, as listed at spawn
/// (accepted with
/// [`LowerOptions::accept_spawn_snapshot`](procage_policy::LowerOptions::accept_spawn_snapshot)).
/// With `Network::All` (or `ipc.unix_sockets` set) the `service-handoff` and
/// `container-engines` classes keep the child from the D-Bus buses, the
/// systemd managers and container engines, found in the system locations and
/// every runtime directory when the cage is made and at each spawn.
///
/// **PID namespace:** on T1 every spawn (except with `Signals::SameUser`)
/// runs in a PID namespace of the run's own under an init of procage's;
/// ending the run, or the caller's death, ends every process in it, so
/// `Lifetime::Run` refuses no `setsid` there.
///
/// **Limits:** no private `/proc`, and on T2 no PID namespace; on T2 with
/// `Lifetime::Tree`, a descendant that double-forks and starts its own
/// session outlives the run; `Network::Loopback` (both tiers), and on T2
/// `Network::Proxy` and signal scoping below Landlock ABI 6, need the run's
/// seccomp supervisor, which takes the child's descriptors with
/// `pidfd_getfd` (a gap where a seccomp profile refuses it, such as
/// Docker's default without `CAP_SYS_PTRACE`), and
/// loopback is TCP only; on T2, Unix-socket restrictions
/// need Landlock ABI 9, and protect (and hide inside a writable tree) are
/// gaps; glob rules are gaps on both tiers; the probe is cached per process.
#[cfg(target_os = "linux")]
pub mod linux {
    #[doc(hidden)]
    pub use crate::backend::testing;
    pub use crate::backend::{
        BACKEND_MAX_ABI, CageExt, CageOptionsExt, OnRefusal, Probe, RestrictError, probe,
        restrict_self,
    };
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
pub mod audit;
#[cfg(any(target_os = "macos", target_os = "linux"))]
pub use audit::{Audit, HandoffFinding, HandoffKind, LinkAudit, LinkFinding};
#[cfg(all(feature = "tokio", any(target_os = "macos", target_os = "linux")))]
mod async_child;
#[cfg(all(feature = "tokio", any(target_os = "macos", target_os = "linux")))]
pub use async_child::AsyncChild;
#[cfg(all(feature = "proxy", any(target_os = "macos", target_os = "linux")))]
mod proxied;
/// The egress proxy a cage runs for each run of a `Network::Proxy` policy
/// (feature `proxy`, on by default).
#[cfg(feature = "proxy")]
pub use procage_proxy as proxy;
#[cfg(any(target_os = "macos", target_os = "linux"))]
mod explain;
#[cfg(any(target_os = "macos", target_os = "linux"))]
mod pty;
#[cfg(any(target_os = "macos", target_os = "linux"))]
pub mod receipt;
#[cfg(any(target_os = "macos", target_os = "linux"))]
pub use pty::Pty;
#[cfg(any(target_os = "macos", target_os = "linux"))]
mod suggest;
#[cfg(any(target_os = "macos", target_os = "linux"))]
pub use procage_policy::Suggestion;
#[cfg(any(target_os = "macos", target_os = "linux"))]
pub use suggest::suggest;
#[cfg(any(target_os = "macos", target_os = "linux"))]
mod unix;
#[cfg(any(target_os = "macos", target_os = "linux"))]
pub use receipt::{
    Receipt, ReceiptApproximation, ReceiptAudit, ReceiptBackend, ReceiptCoverage, ReceiptError,
    ReceiptExit, ReceiptLift, ReceiptPath, ReceiptRelaxation, ReceiptRunMemory, ReceiptViolations,
    base_revision, policy_digest,
};
#[cfg(any(target_os = "macos", target_os = "linux"))]
pub mod violation;
#[cfg(all(feature = "tokio", any(target_os = "macos", target_os = "linux")))]
pub use violation::ViolationStream;
#[cfg(any(target_os = "macos", target_os = "linux"))]
pub use violation::{Coverage, DeniedBy, Violation, ViolationKind, Violations};
