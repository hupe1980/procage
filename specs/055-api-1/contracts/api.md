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

pub struct Allowlist { /* moved from procage-proxy, no_std */ }
impl Allowlist { pub fn new<I, S>(entries: I) -> Result<Allowlist, AllowlistError>; }
pub enum Host { /* moved */ }

impl FsRule {
    pub fn tree(access: Access, path: AbsPath) -> FsRule;   // FsTarget::Subpath
    pub fn file(access: Access, path: AbsPath) -> FsRule;   // FsTarget::Literal
}

#[cfg(feature = "std")]                                      // new optional feature
impl TryFrom<&std::path::Path> for AbsPath { /* … */ }
#[cfg(feature = "std")]
impl TryFrom<std::path::PathBuf> for AbsPath { /* … */ }

#[non_exhaustive] pub enum LowerError { /* unchanged variants */ }
// Display: `{}` one line; `{:#}` one gap / error per line.
```

Format: writes `"version": 2`; reads 1 and 2. Version 1 with
`"net": {"proxy": …}` is refused:
`policy version 1 names proxy ports; since version 2 the allowlist is in the policy: "net": {"proxy": ["crates.io", …]}`.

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
    #[deprecated] pub fn kill_all(&mut self) -> io::Result<()>;   // removed in 1.0
    pub fn output(self) -> Result<Output, SpawnError>;
    pub fn output_timeout(self, limit: Duration) -> Result<Output, SpawnError>;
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

#[non_exhaustive] pub enum CageError {
    AlreadySandboxed, Unsupported(Unsupported), Lower(LowerError), Path { .. },
    CaseSensitive { .. } /* macOS only */, Compile { .. } /* macOS only */,
    LimitExceeded { .. } /* macOS only */, Grant(GrantError), Explain(ExplainError),
    ProxyFeature,
}
#[non_exhaustive] pub enum SpawnError {
    Unsupported(Unsupported), Grant(GrantError), Fd { .. }, Tmpdir(io::Error),
    Apply { step: Step, errno: i32 }, Io(io::Error), Script { .. },
    Interpreter { .. } /* Linux only */, HardLinks(Vec<LinkFinding>), GroupLeader,
    Workdir { path: PathBuf, error: io::Error }, NoRuntime /* tokio */,
}
#[non_exhaustive] pub enum Unsupported { /* union of both OSes */ }
#[non_exhaustive] pub enum GrantError { /* … */ }
#[non_exhaustive] pub enum Step { /* union of both OSes */ }
impl CageError { pub fn hint(&self) -> Option<String>; }
impl SpawnError { pub fn hint(&self) -> Option<String>; }

#[non_exhaustive]
pub enum ViolationKind { Read, Write, Exec, Connect, Signal, Other }
pub struct Violation { /* … */ pub kind: ViolationKind, pub operation: String /* unchanged */ }
```

`CageOptions` (root): `with_lower`, `with_violations`, `with_link_audit`,
`with_link_exemption`, `with_handoff_audit`, `with_walk_limit`,
`with_policy_in_receipt`, `with_output_limit` (default 64 MiB per
stream), `with_proxy_limits` (feature `proxy`). No
`with_proxy`.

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

Removed: `procage::native`, `Grants`, `spawn_with_fds`, `exec_with_fds`,
`exec_session_with_fds`, `spawn_async_with_fds`, `CageOptions::with_proxy`,
`Deref for Child` / `AsyncChild`.

Features: `default = ["proxy"]`.

## The quick start (README, verbatim, built and run in CI)

```rust
use procage::{Cage, policy::{AbsPath, presets}};

let workspace = AbsPath::try_from(std::env::current_dir()?)?;
let out = Cage::new(&presets::agent_readonly::v3(&workspace))?
    .output(std::process::Command::new("make").arg("-n"))?;
print!("{}", String::from_utf8_lossy(&out.stdout));
```

With crates.io:

```rust
let mut policy = presets::agent_workspace::v3(&workspace);
policy.net = Network::Proxy(Allowlist::new(["crates.io", "*.crates.io"])?);
let out = Cage::new(&policy)?.output(Command::new("cargo").arg("fetch"))?;
```

## Bindings

Python and Node.js: violations gain `kind` (`"read"`, `"write"`,
`"exec"`, `"connect"`, `"signal"`, `"other"`; open set); errors gain
`hint`; `Policy.workspace` reads the policy's `workdir`; policy JSON
version 2 is written, versions 1 and 2 are read. Other calls unchanged.

## Migration (excerpt; the full guide is in the changelog and the docs)

| 0.9 | 0.10 |
|---|---|
| `use procage::native::{Cage, Grants}` | `use procage::{Cage, SpawnArgs}` |
| `cage.spawn(&mut cmd, &Grants::new())` | `cage.spawn(&mut cmd)` |
| `cage.spawn_with_fds(&mut cmd, &g, &[fd])` | `cage.spawn_with(&mut cmd, &SpawnArgs::new().grant(..).fd(fd))` |
| `child.kill_all()` | `child.kill()` |
| `child.kill()` (std, direct child only) | `child.as_std()` gives no kill; `child.kill()` ends the run |
| `child.wait()` via `Deref` | `child.wait()` (own method) |
| `child.stdout.take()` | `child.take_stdout()` |
| `Network::Proxy { http: Some(p), .. }` + `with_proxy(Proxy::new(allow))` | `Network::Proxy(allow)` |
| own proxy at a loopback port (macOS) | `Network::Loopback(ports)` + proxy variables on the command |
| `Err(SpawnError::Lower(..))` from `Cage::new` | `Err(CageError::Lower(..))` |
| `options.with_tier(t)` | `use procage::linux::CageOptionsExt;` then the same |
| `v.operation.starts_with("file-read")` | `v.kind == ViolationKind::Read` |
