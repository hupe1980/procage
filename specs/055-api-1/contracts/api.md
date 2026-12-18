# Contract: public API changes (0.10.0, frozen by 1.0)

A sketch; names are binding, signatures may tighten in the plan.

## Rust — `procage-policy`

```rust
pub struct Policy { /* … */ pub workdir: Option<AbsPath> }   // + workdir

#[non_exhaustive]
pub enum Network {
    None,
    Loopback(Ports),
    Proxy(Allowlist),        // was Proxy { http: Option<Port>, socks: Option<Port> }
    Ip,
    All,
}

// procage_policy::net (moved from procage-proxy; no_std, core::net);
// Allowlist and AllowlistError are also at the crate root.
pub struct Allowlist { /* entries in order; PartialEq, Eq, Hash, serde */ }
impl Allowlist {
    pub fn new<I, S>(entries: I) -> Result<Allowlist, AllowlistError>;
    pub fn entries(&self) -> impl Iterator<Item = String>;   // canonical text
    pub fn allows_name(&self, name: &str, port: u16) -> bool;
    pub fn in_range(&self, ip: IpAddr) -> bool;
    pub fn address_allowed(&self, ip: IpAddr) -> bool;
}
pub enum Host { Name(String), Ip(IpAddr) }   // closed
pub fn is_public(ip: IpAddr) -> bool;

impl FsRule {
    pub fn tree(access: Access, path: AbsPath) -> FsRule;   // FsTarget::Subpath
    pub fn file(access: Access, path: AbsPath) -> FsRule;   // FsTarget::Literal
}

#[cfg(feature = "std")]                                      // new optional feature
impl TryFrom<&std::path::Path> for AbsPath { /* … */ }
#[cfg(feature = "std")]
impl TryFrom<std::path::PathBuf> for AbsPath { /* … */ }

pub const TMPDIR_GRANT: &str = "tmpdir";                     // also at procage's root
// Policy gains `pub accept: BTreeSet<Construct>` (amendment): the
// approximations the policy accepts by name; presets v4 with `tmpdir`
// accept `Construct::GrantTmpdir` ("grant-tmpdir"), which is also in
// `Construct::SPAWN_SNAPSHOT`.

#[non_exhaustive] pub enum LowerError { /* unchanged variants */ }
// Display: `{}` one line; `{:#}` one gap / error per line.
```

Format: writes and reads `"version": 2` only (hard cut); a version-1
document is refused with an error naming version 2 and the format
reference. An optional top-level `"$schema"` string is accepted and
ignored, never written. `accept` is a list of construct names, written
only when not empty; an unknown name is refused.

`PolicyError::Workdir { path }`: a `workdir` that no read, write or exec
rule of the policy covers, or that a hide rule covers.
`PolicyError::EmptyProxy` is removed (an allowlist is never empty).

Presets: `agent_readonly`, `agent_workspace`, `build` (all versions) set
`workdir = Some(root)`; their rules are unchanged.

## Rust — `procage` (crate root, every OS)

```rust
pub struct Cage;
impl Cage {
    pub fn new(policy: &Policy) -> Result<Cage, CageError>;
    pub fn with_options(policy: &Policy, options: &CageOptions) -> Result<Cage, CageError>;
    pub fn fit(policy: &Policy, options: &CageOptions, relax: &Relax)
        -> Result<(Cage, Vec<Relaxed>), CageError>;
    pub fn explain(&self, op: Op, path: impl AsRef<Path>) -> Result<Answer, CageError>;
    pub fn explain_with(&self, op: Op, path: impl AsRef<Path>, args: &SpawnArgs<'_>)
        -> Result<Answer, CageError>;

    pub fn spawn(&self, cmd: &mut Command) -> Result<Child, SpawnError>;
    pub fn spawn_with(&self, cmd: &mut Command, args: &SpawnArgs<'_>) -> Result<Child, SpawnError>;
    pub fn output(&self, cmd: &mut Command) -> Result<Output, SpawnError>;
    pub fn exec(&self, cmd: &mut Command, args: &SpawnArgs<'_>) -> SpawnError;
    pub fn exec_session(&self, cmd: &mut Command, args: &SpawnArgs<'_>) -> SpawnError;
    #[cfg(feature = "tokio")]
    pub fn spawn_async(&self, cmd: &mut tokio::process::Command) -> Result<AsyncChild, SpawnError>;
    #[cfg(feature = "tokio")]
    pub fn spawn_async_with(&self, cmd: &mut tokio::process::Command, args: &SpawnArgs<'_>)
        -> Result<AsyncChild, SpawnError>;
}

#[derive(Debug, Clone, Default)]
pub struct SpawnArgs<'fd> { /* private */ }                // replaces Grants
impl<'fd> SpawnArgs<'fd> {
    pub fn new() -> Self;
    pub fn grant(self, name: &str, path: impl AsRef<Path>) -> Self;
    pub fn fd(self, fd: BorrowedFd<'fd>) -> Self;
    pub fn fds(self, fds: impl IntoIterator<Item = BorrowedFd<'fd>>) -> Self; // amendment
}

pub struct Child;                                         // no Deref / DerefMut
impl Child {
    pub fn id(&self) -> u32;
    pub fn wait(&mut self) -> io::Result<ExitStatus>;
    pub fn try_wait(&mut self) -> io::Result<Option<ExitStatus>>;
    pub fn wait_timeout(&mut self, limit: Duration) -> io::Result<Option<ExitStatus>>;
    pub fn take_stdin(&mut self) -> Option<ChildStdin>;
    pub fn take_stdout(&mut self) -> Option<ChildStdout>;
    pub fn take_stderr(&mut self) -> Option<ChildStderr>;
    pub fn kill(&mut self) -> io::Result<()>;             // ends the whole run
    pub fn output(self) -> io::Result<Output>;
    pub fn output_timeout(self, limit: Duration) -> io::Result<Output>;
    pub fn as_std(&self) -> &std::process::Child;
    // unchanged: violations, violation_receiver, receipt, audit, take_pty,
    //            dropped_env, tmpdir, detach
}
// AsyncChild: the same, `async` for wait, kill, output, output_timeout;
// as_std() -> &tokio::process::Child.

#[derive(Debug)]
#[non_exhaustive]
pub struct Output {
    pub status: ExitStatus,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    pub violations: Violations,
    pub receipt: Receipt,
    pub timed_out: bool,
    pub truncated: bool,     // a stream passed the output limit
}
impl Output { pub fn success(&self) -> bool; }   // status 0 and not timed out
// GrantError gains CaseSensitive { name, path } (macOS); AsyncChild::id() -> Option<u32>.

#[non_exhaustive] pub enum CageError {
    AlreadySandboxed, Unsupported(Unsupported), Lower(LowerError), Path { .. },
    CaseSensitive { .. } /* macOS only */, Compile { .. } /* macOS only */,
    LimitExceeded { .. } /* macOS only */, Grant(GrantError), Explain(ExplainError),
    ProxyFeature, Io(io::Error),
}
#[non_exhaustive] pub enum SpawnError {
    AlreadySandboxed, Unsupported(Unsupported), Path { .. }, Compile { .. } /* macOS */,
    Grant(GrantError), Fd { .. }, Tmpdir(io::Error), Workdir { path: PathBuf, error: io::Error },
    Walk { .. } /* Linux */, MountMoved { .. } /* Linux */, Gaps(Vec<CapabilityGap>) /* Linux T2 */,
    Apply { step: Step, errno: i32 }, Io(io::Error), Script { .. },
    /* Gaps: capability gaps met at a spawn (Linux service sockets, /proc grants) */
    Interpreter { .. } /* Linux only */, HardLinks(Vec<LinkFinding>), GroupLeader,
    NoRuntime /* only built with tokio; present without it */,
}
#[non_exhaustive] pub enum Unsupported { /* union of both OSes */ }
#[non_exhaustive] pub enum GrantError { /* … */ }
#[non_exhaustive] pub enum Step { /* union of both OSes */ }
impl CageError { pub fn hint(&self) -> Option<String>; }
impl SpawnError { pub fn hint(&self) -> Option<String>; }

#[non_exhaustive]
pub enum ViolationKind { Read, Write, Exec, Connect, Signal, Other }
impl ViolationKind { pub fn as_str(self) -> &'static str; }   // "read", …
pub struct Violation { /* … */ pub kind: ViolationKind, pub operation: String /* unchanged */ }
```

`CageOptions` (root): `with_lower`, `with_violations`, `with_link_audit`,
`with_link_exemption`, `with_handoff_audit`, `with_walk_limit`,
`with_policy_in_receipt`, `with_output_limit` (default 64 MiB per
stream), `with_proxy_limits` and `with_proxy_resolver` (feature `proxy`).
No `with_proxy`; the fields are private; `lower_options()` reads the
lowering options back (amendment).

Also at the root: `Unsupported`, `GrantError`, `Step` (union of both
OSes, non-exhaustive), `end_session(pid)`, `TMPDIR_GRANT`. Kept in
`procage::macos`: `probe`, `ApplyMethod`, `is_sandboxed`, `PathRewrite`;
in `procage::linux`: `probe`, `Probe`, `BACKEND_MAX_ABI`.

OS-only, by extension trait:

```rust
// procage::macos
pub trait CageOptionsExt { fn with_compile_limit(self, rules: usize) -> Self; }
pub trait CageExt { fn plan(&self) -> &SeatbeltPlan; fn rewrites(&self) -> &[PathRewrite];
                    fn compiled(&self) -> bool; }
// procage::linux
pub trait CageOptionsExt { fn with_tier(self, t: Tier) -> Self; fn with_home(self, p: impl AsRef<Path>) -> Self;
                           fn with_runtime_dir(self, p: impl AsRef<Path>) -> Self;
                           fn with_landlock_abi(self, abi: u8) -> Self; }
pub trait CageExt { fn plan(&self) -> &LinuxPlan; fn tier(&self) -> Tier; fn landlock_abi(&self) -> u8; }
```

Removed: `procage::native`, `procage::macos::{Cage, CageOptions, Child,
AsyncChild, Grants, SpawnError, Unsupported, GrantError, Step}` and the
Linux ones, `Grants`, `spawn_with_fds`, `exec_with_fds`,
`exec_session_with_fds`, `spawn_async_with_fds`, `CageOptions::with_proxy`
and the public fields of `CageOptions`, `Deref for Child` / `AsyncChild`,
`kill_all`, `procage_proxy::{Allowlist, Host}` as definitions (re-exported
from `procage-policy`), `PolicyError::EmptyProxy`.

Features: `default = ["proxy"]`.

## The quick start (README, verbatim, built and run in CI)

```rust
use procage::Cage;
use procage::policy::{AbsPath, presets};

let workspace = AbsPath::try_from(std::env::current_dir()?)?;
let cage = Cage::new(&presets::agent_readonly::v4(&workspace))?;
let out = cage.output(&mut std::process::Command::new("ls"))?;
print!("{}", String::from_utf8_lossy(&out.stdout));
```

With crates.io:

```rust
let mut policy = presets::agent_workspace::v4(&workspace);
policy.net = Network::Proxy(Allowlist::new(["crates.io", "*.crates.io"])?);
let out = Cage::new(&policy)?.output(Command::new("cargo").arg("fetch"))?;
// On Linux T1: Cage::with_options(&policy, &CageOptions::default()
//     .with_lower(LowerOptions::default().accept_spawn_snapshot()))
```

## Bindings

Python and Node.js: violations gain `kind` (`"read"`, `"write"`,
`"exec"`, `"connect"`, `"signal"`, `"other"`; open set); errors gain
`hint`; `Policy.workspace` reads the policy's `workdir`; policy JSON
version 2 only is written and read. Other calls unchanged.

## Changes (the changelog lists every one; no aliases)

| 0.9 | 0.10 |
|---|---|
| `use procage::native::{Cage, Grants}` | `use procage::{Cage, SpawnArgs}` |
| `cage.spawn(&mut cmd, &Grants::new())` | `cage.spawn(&mut cmd)` |
| `cage.spawn_with_fds(&mut cmd, &g, &[fd])` | `cage.spawn_with(&mut cmd, &SpawnArgs::new().grant(..).fd(fd))` |
| `child.kill_all()` | `child.kill()` |
| `child.kill()` (std, direct child only) | `child.as_std()` gives no kill; `child.kill()` ends the run |
| `child.wait()` via `Deref` | `child.wait()` (own method) |
| `child.wait_with_output()` | `child.output()` (also violations and receipt) |
| `child.stdout.take()` | `child.take_stdout()` |
| `Network::Proxy { http: Some(p), .. }` + `with_proxy(Proxy::new(allow))` | `Network::Proxy(allow)` |
| own proxy at a loopback port (macOS) | `Network::Loopback(ports)` + proxy variables on the command |
| `Err(SpawnError::Lower(..))` from `Cage::new` | `Err(CageError::Lower(..))` |
| `options.with_tier(t)` | `use procage::linux::CageOptionsExt;` then the same |
| `cage.plan()` | `use procage::macos::CageExt;` (or `linux::CageExt`) then the same |
| `cage.explain(op, p, &Grants::new())` | `cage.explain(op, p)` |
| `"version": 1` policy JSON | `"version": 2` (`net.proxy` is the allowlist; `workdir`) |
| `v.operation.starts_with("file-read")` | `v.kind == ViolationKind::Read` |
