# Changelog

All notable changes to procage are listed here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/); versions follow
[Semantic Versioning](https://semver.org/).

## [Unreleased]

### Security

- The `trust-handoff` class is at list version 2, in every policy and
  preset (no new preset version; R-07, R-39, R-40). Git followed a `.git`
  file, a `.git` link, `commondir` or a submodule's or worktree's git
  directory to a configuration the child wrote, and hook managers and
  agent, editor and dev-container tools started programs from project
  files the child could write. Now denied: creating `.git` in any form
  (file, link, directory, rename or hard link into the name) and
  rewriting one; `.git/commondir`, `.git/config.worktree`, and `config`,
  `config.worktree`, `commondir` and `hooks` of the git directories under
  `.git/modules` and `.git/worktrees`, which can no longer be created,
  renamed or removed; `.husky`, `.githooks`, `.pre-commit-config.yaml`,
  lefthook's configuration files and script directories; `.gemini`,
  `.opencode`, `opencode.json(c)`, `.zed`, `.continue`, `.aider.conf.yml`,
  `.kiro`, `.roo`, `.amazonq`, `.windsurf`, `.devin`, `.github/hooks`,
  `.github/copilot`, `.devcontainer`, `.devcontainer.json`, `.bash_login`,
  `.zlogin`; in every home `.config/git`, `.config/fish`, `.config/zed`,
  `.config/husky`, and the program-starting files of
  `.config/opencode`, `.config/devin`, `.codeium/windsurf` and `.copilot`
  (configuration, hooks, MCP servers, plugins; not their caches). New
  policies compile into grouped regexes (about 1–2 ms more per new
  policy; cached spawns unchanged). On Linux tier T1 the git structure that exists at spawn is
  pinned and its control files read-only. The hard-deny page lists every
  entry with its source. **Migration**: `git worktree add` (and `worktree
  remove`, `prune`) now needs the class waived, like `git init` and
  `clone`: create worktrees outside the cage before the run. `npm install`
  in a husky project succeeds without installing hooks; `HUSKY=0` silences
  it. On tier T2 a write rule on `~/.config` reaches the class. A
  submodule branch named `config` or `hooks` cannot be updated in a cage.

### Added

- **Transparent egress on Linux T1** (spec 058): with `Network::Proxy`,
  programs that ignore the proxy variables (Node's `fetch`, `git` over SSH,
  any program that opens its own socket) reach the allowed hosts through
  the run's proxy. The run answers its own DNS: an allowed name gets an
  address of the run's own from `198.18.0.0/15`, every other name `REFUSED`
  (a `network-dns` violation), and no query leaves the run. The run's
  seccomp supervisor relays a TCP connect to such an address, or to an
  allowlisted range, to the proxy, which decides it as a `CONNECT`; every
  other connect fails with `EPERM`. UDP to other ports fails at once, so
  HTTP/3 falls back to TCP. The receipt's `backend.network` says
  `transparent`; where the supervisor cannot run it says `namespace`, and
  the namespace stays the boundary. `Protocol::Transparent` in
  procage-proxy names the listener. T2 and macOS are unchanged.

- **The API that 1.0 freezes** (one API on every OS; see Changed and
  Removed for every replacement):
  - `Cage`, `Child`, `CageOptions`, `SpawnArgs`, `CageError`,
    `SpawnError`, `Unsupported`, `GrantError`, `Step`, `end_session` and
    `TMPDIR_GRANT` at the crate root; `AsyncChild` too (feature `tokio`).
  - `Cage::output` runs a command to completion: `Output` holds the exit
    status, standard output and error, the violations and the receipt
    (`timed_out`, `truncated`). `Child::output`, `Child::output_timeout`
    (a run past its deadline is ended), `CageOptions::with_output_limit`
    (default 64 MiB per stream; the rest is read and dropped).
  - `Child::wait_timeout`, woken by the kernel (kqueue on macOS, a pidfd
    on Linux); `Child::{id, wait, try_wait, take_stdin, take_stdout,
    take_stderr, as_std}`.
  - `Policy::workdir`: where a command that names no directory starts. The
    workspace presets set it to the workspace. A `workdir` the policy does
    not let the run read fails the cage (`PolicyError::Workdir`); one that
    is missing at spawn fails the spawn before the fork
    (`SpawnError::Workdir`).
  - `CageError::hint` and `SpawnError::hint`: the remedy, with any that
    lifts a protection marked and listed last; `{:#}` prints the message,
    one line per gap, error or finding, and the hint.
  - `ViolationKind` (`Read`, `Write`, `Exec`, `Connect`, `Signal`,
    `Other`) and `Violation::kind`: the same on every OS. `suggest` decides
    by kind.
  - `CageError::ProxyFeature`, `SpawnError::Workdir`, `SpawnError::Gaps`
    (capability gaps met at a spawn, Linux), `GrantError::CaseSensitive`
    (macOS).
  - `procage::macos::{CageExt, CageOptionsExt}` and
    `procage::linux::{CageExt, CageOptionsExt}`: what only one OS has.
  - `procage_policy::net` (`Allowlist`, `AllowlistError`, `Host`,
    `HostError`, `is_public`; no_std), with `Allowlist` and
    `AllowlistError` at the crate root; `FsRule::tree`, `FsRule::file`;
    `AbsPath: TryFrom<&Path>` and `TryFrom<PathBuf>` (feature `std`, which
    procage enables); `PROXY_HTTP_PORT` and `PROXY_SOCKS_PORT`.
  - Policy format version 2: `net.proxy` is the allowlist, `workdir` is
    written when set, `accept` when not empty, and an optional top-level
    `"$schema"` string is accepted and ignored (never written).
  - `Policy::accept`: the approximations a policy accepts by construct
    name, as `LowerOptions::allow` does for one cage; in the digest, and
    listed in the plan, `explain` and every receipt.
  - The construct `grant-tmpdir`: on Linux the run's private temporary
    directory (the `tmpdir` grant, created empty for each run and removed
    when it ends) is the one place where the `trust-handoff` names are
    not denied (Landlock cannot deny inside a writable tree); everywhere
    else the class holds, and the `tmpdir` grant alone no longer makes the class
    approximated (tier T1) or unsupported (tier T2). Presets v4 accept it
    in the policy, so the README quick start (`agent_readonly::v4`) runs
    as it is on macOS and both Linux tiers, and the Linux CI lanes run it.
    `accept_spawn_snapshot` accepts it too.
  - `SpawnArgs::fds` (several descriptors at once) and
    `CageOptions::lower_options` (the lowering options read back).
  - Capability-gap hints name the exact option: `accept_spawn_snapshot`
    in full when it accepts every gap, `LowerOptions::allow` with each
    construct when only approximations remain; a data class a write rule
    reaches on tier T2 names tier T1, narrower writable trees and the
    waiver.
  - Python and Node.js: `Policy.accept`.
  - Examples, built and run in CI: `quickstart` (the README's quick start,
    checked verbatim), `agent_tool`, `proxy_fetch`, `tokio_stream`,
    `mcp_server`.
  - Python and Node.js: violations carry `kind`, errors carry `hint`, and
    `Policy.workspace` reads the policy's `workdir`.
- `Base::V4` (JSON `"v4"`): V3, with the benign probes developer tools
  make on macOS 27.2 also denied quietly: `system-info` of the type
  `vfs.disk-space` only (the free-space query), reads of Apple's private
  `CoreDevice.framework` and `CoreSimulator.framework` bundles, and the
  `analyticsd`, `analyticsd.messagetracer` and `system.logger` services.
  It allows one service V3 does not, `com.apple.TrustEvaluationAgent`:
  without it `/usr/bin/curl` fails every HTTPS request in a cage on
  macOS 27.2 ("unable to get local issuer certificate"); the agent runs
  outside the sandbox and reads the trust settings itself, so the child
  reads no keychain. On Linux it is V2. On macOS 27.2.1 it
  cuts developer tools' reports outside the hard-deny tier by about 95 %
  against V2, where V3 cuts about 64 %. `explain` names it `base-v4`.
- Presets `minimal::v4`, `agent_readonly::v4`, `agent_workspace::v4`,
  `build::v4` (each preset's v3 on base V4); Python and Node.js accept
  preset version 4.
- `sbpl::Filter::InfoType` (`(info-type "…")`).
- `linux::Probe::pidfd_errno`.
- Benchmarks: a proxied case and the proxy's first-connection latency;
  every case now ends its run with `Child::kill`.
- The handoff audit finds git directories by layout, whatever their name
  (a `HEAD` file beside `objects` and `refs`, or beside `commondir`), and
  lists the ones a run created, the changed `config`, `config.worktree`,
  `commondir` and hooks of every git directory, and changed `.git` files
  (R-40).
- `presets::{HANDOFF_GIT_ENTRIES, HANDOFF_GIT_CONTROL, GIT_CONTROL_NAMES,
  git_entries}`.
- **Binding parity** (spec 057): Python and Node.js reach the Rust API's
  run surface.
  - `Policy.with_proxy` / `withProxy` (the egress proxy; only a policy
    whose network is off takes it), `Policy.with_new_pty` / `withNewPty`
    and `run.pty` (a terminal of the run's own: a file object in Python,
    a `Duplex` in Node.js, with `resize` and `device`).
  - Streams: Python `run.stdin`, `stdout`, `stderr` (file objects) and
    `stdout_async()`, `stderr_async()`; Node.js `run.stdin` (`Writable`),
    `stdout`, `stderr` (`Readable`), read only as fast as consumed.
    Collecting a stream already taken is refused.
  - `run.violation_stream()` / `violationStream({ signal })`: each
    violation as it happens, once per run.
  - `procage.suggest` and `Suggestion` (`weakens`, `apply`, the sentence),
    `Cage.explain` and `Policy.diff` as plain data, and the cage option
    `policy_in_receipt` / `policyInReceipt`; typed `Violation`, `Receipt`,
    `Answer` and `Diff` in both packages.
  - Python wheels for free-threaded CPython 3.15t and later (`abi3t`)
    beside the `abi3` wheel; CI tests Python 3.11, 3.15 and 3.15t and
    Node.js 22.12 and 26 on every lane.
  - `Violation::new`: a violation the caller states, for `suggest`.

### Changed

- **Breaking (a hard cut: no aliases, no shims):**
  - `procage::native::{Cage, Child, CageOptions, …}` and the same names
    in `procage::macos` and `procage::linux` → the crate root
    (`procage::{Cage, Child, CageOptions, …}`).
  - `cage.spawn(&mut cmd, &Grants::new())` → `cage.spawn(&mut cmd)`;
    `Grants::new().bind(name, path)` → `SpawnArgs::new().grant(name,
    path)`; `cage.spawn_with_fds(&mut cmd, &grants, &[fd])` →
    `cage.spawn_with(&mut cmd, &SpawnArgs::new().grant(..).fd(fd))`; the
    same for `exec`, `exec_session` and `spawn_async` (`spawn_async_with`).
  - `Cage::new`, `Cage::with_options`, `Cage::fit` and `explain` return
    `CageError` (was `SpawnError`); spawning returns `SpawnError`.
    `SpawnError::Lower(LowerError::Gaps(..))` at a spawn →
    `SpawnError::Gaps(..)`; from building a cage →
    `CageError::Lower(..)`. `SpawnError::Path::path`,
    `CaseSensitive::path` are `PathBuf` (were `String`).
  - `Cage::explain(op, path, &grants)` → `Cage::explain(op, path)` and
    `Cage::explain_with(op, path, &args)`.
  - `child.kill_all()` → `child.kill()` (ends the whole run);
    `AsyncChild::kill_all` → `AsyncChild::kill`.
  - `Child` and `AsyncChild` no longer dereference to the std or tokio
    child: `child.wait()` and `try_wait()` are their own methods,
    `child.stdout.take()` → `child.take_stdout()` (also `stdin`, `stderr`),
    `child.wait_with_output()` → `child.output()`, the std child's fields
    through `child.as_std()`, `child.id()`.
  - `Network::Proxy { http, socks }` plus `CageOptions::with_proxy(Proxy::new(allow))`
    → `Network::Proxy(allow)`; each run gets both protocols. A proxy of
    your own → `Network::Loopback(ports)` and the proxy variables on the
    command. `CageOptions::with_proxy_limits` and `with_proxy_resolver`
    set what `Proxy::with_limits` and `with_resolver` did.
  - The `proxy` feature is on by default (`default-features = false`
    leaves it out; a `Network::Proxy` policy then fails with
    `CageError::ProxyFeature`).
  - `CageOptions` is one type with private fields: set it with its
    `with_…` methods. `options.with_tier(t)`, `with_home`,
    `with_runtime_dir`, `with_landlock_abi` → the same after `use
    procage::linux::CageOptionsExt;`; `with_compile_limit` → `use
    procage::macos::CageOptionsExt;`. `cage.plan()`, `rewrites()`,
    `compiled()`, `tier()`, `landlock_abi()` → `use
    procage::macos::CageExt;` (or `linux::CageExt`).
  - `procage::macos::probe()` and `is_sandboxed()` fail with
    `Unsupported` (was `SpawnError`).
  - Policy JSON: `"version": 2` only. A version-1 document is refused with
    an error naming version 2 (`net.proxy` holds the allowlist).
  - Errors: `{}` is one line; remedies moved from the message to
    `hint()` (shown by `{:#}`). `LowerError` lists gaps on one line with
    `{}`, one per line with `{:#}`.
  - `#[non_exhaustive]` on the enums a later release may extend (the
    errors, `FsTarget`, `Exec`, `Signals`, `Lifetime`, `EnvPolicy`, `Tty`,
    `Tier`, `Target`, `Plan`, `Outcome`, `GapKind`, the explain and diff
    types, the Seatbelt and Linux plan types, `procage_proxy::Protocol`,
    `ApplyMethod`); closed and documented as such: `Access`, `Ports`,
    `Host`, `seatbelt::Effect`, `explain::Direction`.
  - `procage_proxy::{Allowlist, AllowlistError, Host, HostError,
    is_public}` are re-exported from `procage_policy::net` (one parser; a
    differential test of ten million inputs found no difference).
- The docs, examples and bindings recommend base V4 and presets v4.
- CI also runs weekly, so a new runner image is tested without a commit;
  the macOS escape suite with violation reporting runs on base V4 (it ran
  on V3).
- macOS, a cage's proxy: the listeners belong to the cage, one
  set per run running at once, each compiled once; a proxied spawn no
  longer compiles a profile (measured: from about 10 ms to the cached
  cost). Connections queued on a set when a run ends are closed unserved.
- `procage-proxy`: `Proxy::serve` blocks in `accept` instead of polling
  every 10 ms, so a run's first connection is served at once and an idle
  run never wakes. `Run::close` stops serving and says whether the accept
  loops ended (within a second).
- Linux: ending a run with violation reporting, and the blocking wait for
  a tokio-managed child, wait for their event instead of sleeping in
  1–2 ms steps.
- macOS: the link check (R-08) reads each directory's entries with their
  link counts in batches (`getattrlistbulk`); it finds exactly what the
  entry-by-entry walk finds, and still runs in full before every spawn.
- `presets::git_dir` is replaced by `presets::git_entries`.
- **Breaking (bindings):** a violation's `denied_by` / `deniedBy` is the
  rule kind's code (`not-granted`, `hard-deny:<class>`, `protect`, `hide`,
  `layer`, `lifetime`, `older-kernel`, `exec`, `allowlist`,
  `unknown:<code>`) instead of the Rust debug text. Node.js throws
  `TypeError` for an unknown option instead of ignoring it.

### Removed

- `procage::native` → the crate root.
- `Grants` → `SpawnArgs`.
- `Cage::spawn_with_fds`, `exec_with_fds`, `exec_session_with_fds`,
  `spawn_async_with_fds` → `spawn_with`, `exec`, `exec_session`,
  `spawn_async_with` with `SpawnArgs::fd`.
- `CageOptions::with_proxy` → `Network::Proxy(allowlist)` in the policy.
- The public fields of `CageOptions` → its `with_…` methods.
- `Deref`/`DerefMut` of `Child` and `AsyncChild` → their own methods and
  `as_std`.
- `kill_all` → `kill`.
- `SpawnError::Lower`, `SpawnError::Explain`, `SpawnError::CaseSensitive`,
  `SpawnError::LimitExceeded` → `CageError::{Lower, Explain,
  CaseSensitive, LimitExceeded}` (spawn-time gaps: `SpawnError::Gaps`).
- `PolicyError::EmptyProxy` (an allowlist is never empty).
- Reading policy format version 1.

### Fixed

- Ending a Linux run could send `SIGKILL` to an unrelated process of the
  same user that took the pid of a descendant between the `/proc` listing
  and the signal. Run ending now signals through process file
  descriptors, each checked against the listed start time; where the
  caller's seccomp profile refuses them, `linux::probe().pidfd_errno`
  says so and processes are signalled by pid as before.
- macOS: a long-running host's memory grew without bound. The compile
  cache kept every profile it ever compiled (profile text included), and
  every proxied spawn added one. The process-wide cache now holds at most
  32 profiles (least recently used out, keyed by SHA-256); each cage keeps
  the profiles of its own run-marker and proxy slots and frees a retired
  slot's.
- Node.js: a pending `wait()`, `output()` or stream read held a libuv
  thread-pool thread, so four of them stalled `fs`, `dns` and `crypto`
  calls and further runs. The addon's blocking calls run on threads of
  their own.
- Python and Node.js: a capability gap's `accept` named `allow` only for
  the exec settings and `grant-tmpdir`; it now names it for every
  approximation, as the message says (for example `fs-literal` on Linux,
  `linux-layer` on macOS).
- Linux: a run spawned from a thread that then exited was killed with
  the thread (the parent-death signal belongs to the thread that forks).
  Each spawn, async ones included, now forks on a thread of the run's
  own, started by the calling thread (so the child still inherits that
  thread's seccomp filters and Landlock domain), which lives until the
  child has exited; a run still dies with the process. The Python and
  Node.js packages' own spawner thread is gone.
- `policy::lift` (and so `Relaxed`, receipts and the `procage` command's
  gap lines) said no tier or kernel would enforce a hard-deny class under
  a writable tree on Linux T2, though tier T1 does with the spawn snapshot
  accepted. `Lift`
  and `ReceiptLift` gain `tier1_with_snapshot`; the lift reads "tier T1
  (user namespaces) with the spawn snapshot accepted would enforce it".
  The `procage` command's JSON says `tier1_with_snapshot` where it said
  `tier1_accept`.
- Linux: `suggest` for a file not yet created gave a literal write rule
  that failed the next spawn (`No such file or directory`). A literal
  write rule's file that is missing at spawn while its directory exists
  is now created empty first (mode `0600`, never through a link at its
  name), so the rule grants exactly that file and not its directory.
- Ending a run could block without bound: `kill` and the drop of a
  handle waited for the child in `wait4`. On macOS a child that joined
  another process group of its session was not killed at all (only its
  group was), so the wait never returned. The child is now killed by pid
  too, the wait is bounded (five seconds; `kill` then fails with
  `TimedOut` and the run's marker slot is retired), and a drop hands a
  child still not reaped to a reaper thread.
- macOS: a detached proxied run's ports went back to the system when its
  listeners closed, so a later bind could hand them to a run the survivor
  could then reach. They now stay bound, unserved, until the process
  exits.

## [0.8.0] - 2026-11-14

### Security

- `Exec::Never` let the child execute the base's programs (a caged shell
  under `Base::V3` ran `/bin/echo`), and without a base nothing started
  (macOS, Linux; R-38). It now runs the spawned program and nothing after
  it: the base executes nothing, and on Linux a seccomp supervisor passes
  only the exec that starts the program (`ld.so` and the program itself
  included). Without a supervisor (`Cage::exec`, an enclosing seccomp
  listener) the cage is the gap `exec-never`. On macOS it needs a base,
  and the program may execute itself again. Scripts are refused as the
  program (`SpawnError::Script`). **Migration**: programs that start
  copies of themselves use `Exec::Program`; others use `Exec::Granted`
  with `Exec` rules.

### Added

- `Exec::Program` (JSON `"program"`): the program, as often as it likes.
  Exact on macOS; on Linux the gap `exec-program` (the ELF interpreter
  stays executable).
- Python `Cage(..., allow=[...])`, Node.js `new Cage(policy, { allow })`:
  accept approximations by construct name.
- `DeniedBy::Exec`.

### Changed

- New variants: `Exec::Program`, `linux::Action::Supervise`,
  `linux::RuleTarget::Program`, `linux::Syscall::{Execve, Execveat}`,
  `DenyReason::Exec`; `Hygiene` carries the exec setting.

### Fixed

- A `Command` spawned a second time failed at `new session`: std keeps
  every `pre_exec` closure, so the first spawn's child sequence ran again.
  Each spawn now runs only its own (macOS, Linux).
- macOS: finding a run's processes logged a denial for every sandboxed
  process it checked, tagged with that process's run: false entries in
  other runs' violation records, and a log flood (on macOS 27 most of the
  sandbox log during parallel runs).
- macOS: the violation helper could inherit a pipe another thread was
  creating and hold it open for the life of the process; reading that
  child's output then never ended.
- macOS: a dropped fence report (macOS 27) left a record incomplete; a new
  fence follows every 100 ms.

## [0.7.2] - 2026-11-11

### Fixed

- A spawned child starts with every ignored signal reset to its default
  action (macOS, Linux). A caller that ignored `SIGCHLD` handed that to the
  child, whose `wait` for its own children failed with `ECHILD`; bubblewrap
  0.11.1 fixed the same. `Cage::exec` keeps the caller's dispositions, as
  `execve` does. The job-control signals (`SIGTSTP`, `SIGTTIN`, `SIGTTOU`)
  stay as the caller set them: ignoring them gives a `Tty::Inherit` child
  `EIO` rather than a stop. A failure is reported as `Step::Session`.
- Ending a run whose child was already reaped elsewhere (the caller ignores
  `SIGCHLD` or waits for any child) returned early and left its session and
  process group running (macOS, Linux; R-23). The run now ends them.
- Ending a run after its child was reaped no longer signals a session or
  process group that reuses the child's pid: once no member of the run's
  session or group is left, a live process with that pid is another's and
  is left alone (macOS reuses pids below 100,000 soon).

## [0.7.1] - 2026-11-03

### Fixed

- Release: the npm package is published (0.7.0's upload read the tarball
  path as a GitHub repository and failed; crates.io and PyPI have 0.7.0).
  No code change.

## [0.7.0] - 2026-11-03

### Added

- Node.js bindings: the `procage` package on npm (macOS arm64, Linux x64
  and arm64 with glibc 2.28+, Node.js 22.12+, TypeScript declarations).
  Presets (which run in their workspace) and the versioned JSON format,
  `Cage` with violations, named relaxations and the spawn snapshot,
  `run()` with `shell`, `input`, `timeout`, `AbortSignal`, `check` and
  `encoding`, `Run` with `wait`, `output`, `kill`, violations, the receipt
  and `Symbol.asyncDispose`, typed errors whose gaps name the accepting
  option, and runs that end on abort, timeout, disposal, collection or
  process exit. Built from `bindings/nodejs` (crate `procage-node`, not
  published to crates.io); published by the release workflow with npm
  Trusted Publishing and provenance. A shell tool example.
- `just versions`: the npm package's version is the crates'.

### Changed

- Python: a preset's workspace may end with a slash.

## [0.6.1] - 2026-11-03

### Fixed

- Python wheels: the 0.6.0 wheels carried a stray bytecode file
  (`procage/__pycache__/__init__.cpython-313.pyc`) from a build checkout.
  Python never used it (it checks bytecode against the source and found it
  stale), but a wheel now holds exactly the package sources, its stub and
  marker and one native module, and the build fails otherwise.

### Changed

- Release: the GitHub release is created last, once crates.io and PyPI
  both have the version.

## [0.6.0] - 2026-11-03

### Added

- Python bindings: the `procage` package on PyPI (wheels for macOS arm64
  and Linux x86_64 and aarch64, manylinux_2_28, CPython 3.11+). Presets and
  the versioned JSON format, `Cage` with violations and named relaxations,
  `spawn` with pipes, explicit environment and grants, `Run` with `wait`,
  `communicate`, `kill`, violations and the receipt, `procage.run` in the
  manner of `subprocess.run` (`text`, `check`, `shell`), asyncio twins
  (`run_async`, `communicate_async`, `wait_async`) whose cancellation ends
  the run, typed exceptions whose gaps name the accepting option, and runs that end when their object is collected or the
  interpreter exits. Built from `bindings/python` (crate `procage-py`, not
  published to crates.io); published by the release workflow with PyPI Trusted
  Publishing. A framework-neutral shell tool example.

## [0.5.0] - 2026-11-03

### Added

- `Tty::NewPty`: a new pseudo-terminal per run, on macOS and Linux (both
  tiers). The other end is the child's standard streams and controlling
  terminal; `Child::take_pty()` and `AsyncChild::take_pty()` return the
  controller side as `procage::Pty` (read, write, `set_size`, `device`),
  starting at 80 by 24. The child may use exactly its own device and
  `/dev/tty` (on macOS also the listing of `/dev`), under any base;
  `TIOCSTI` stays denied (R-22). Tested on every lane with an interactive
  shell, `python3 -i` and a full-screen program.
- `procage::suggest(&Policy, &Violation)`: the narrowest change that
  would allow a reported denial on the next spawn, as a
  `procage_policy::Suggestion` (a literal grant, a Unix socket, leaving out
  the covering protect or hide rule, a class waiver or wider signals) with
  `weakens()` and `apply()`, which returns a new policy. Never for the
  `secrets` class, the raw layer, `Lifetime::Run`, the older-kernel guard
  or the proxy.
- `Construct::TtyNewPty` (`tty-new-pty`), `procage_policy::PTY_EXTENSION_CLASS`
  and `procage_policy::linux::TERMINAL_ACCESS`.

### Fixed

- macOS: ending a forking run could kill a process another run had just
  forked, before that process applied its sandbox: the marker search
  checked the run's marker before the probe, and a process sandboxed
  between the two checks matched. The probe is checked first now. Found by
  the concurrent new-terminal test (about one run in three before, none in
  20 after).

### Changed

- `Tty::NewPty` is no longer refused by `Cage::new`; `Cage::exec` and
  `Cage::exec_session` refuse it with `Unsupported::Setting`.

## [0.4.1] - 2026-11-03

### Security

- Linux tier T1: a mount could be moved by a symbolic link or a renamed
  directory planted in a writable tree between the spawn's plan and the
  child's mounts (R-33), so a protected path stayed writable, a hidden one
  readable, and another path was covered. The canary showed it for every
  mount kind before this release. The objects of protect, hide and pin are
  now fixed when the cage is made, and of covers when the spawn plans
  them; the child opens each path without following links, checks its
  device and inode and mounts on that descriptor. A host whose kernel lacks
  `openat2`, `open_tree`, `fsmount`, `mount_setattr` or `move_mount` has no
  tier T1.
- macOS: Seatbelt matches paths case-insensitively on every volume, so an
  allow on a case-sensitive volume also allowed the path's case variants,
  other files there (R-37). An allow rule, an allowed Unix socket, a
  Seatbelt-layer allow or a grant on such a volume is now refused.

### Added

- `linux::SpawnError::MountMoved { path, link }`: a planned mount path that
  now passes a link or names another object.
- `macos::SpawnError::CaseSensitive { path }`.

### Changed

- Linux tier T1: a protected or hidden object replaced after the cage was
  made (for example by an atomic save) refuses later spawns with
  `MountMoved`; make a new cage.
- Tested releases: a CI lane each for macOS 26 and 27 and for Ubuntu 24.04
  (x86_64, arm64) and 26.04, both tiers; the README lists them with their
  builds. macOS 15 is untested.

## [0.4.0] - 2026-11-02

### Added

- `Network::Ip`: any IP address, Unix sockets only at `ipc.unix_sockets`
  (macOS keeps the system resolver's socket). On Linux `socket()` is
  allowed for IPv4 and IPv6 only, so the D-Bus and container-engine
  sockets are out of reach on tier T2 too. Construct `net-ip`.
- `Relax::no_unix_sockets()` answers the `hd-service-handoff` and
  `hd-container-engines` gaps of `Network::All` (tier T2): the network
  becomes `Network::Ip`. `Relaxation::answers(construct)`.

### Changed

- `Network` is `#[non_exhaustive]` (breaking).

## [0.3.2] - 2026-11-02

### Added

- `Cage::exec_session` and `exec_session_with_fds`: the command leads its
  own session; on Linux its descendants may start process groups (test
  runners) but not sessions. `procage::{linux,macos}::end_session(pid)`
  ends that run; macOS cannot refuse `setsid`.
- `SpawnError::GroupLeader`: `exec_session` in a process group leader that
  leads no session.

### Changed

- Every crate takes the workspace version: `procage-proxy` 0.3.2 (no code
  change since 0.3.0).

## [0.3.1] - 2026-11-02

### Fixed

- Linux, `Lifetime::Run`: programs that start process groups
  (cargo-nextest) run; only `setsid` is refused, and ending a run kills the
  child's session. `setpgid` stays refused with `Tty::Inherit` and for
  `Cage::exec`.
- Linux: ending a run kills the child before its descendants, so a shell
  child reports the caller's kill, not its own exit (137).

## [0.3.0] - 2026-11-02

### Added

- Feature `tokio`: `Cage::spawn_async` and `spawn_async_with_fds` return an
  `AsyncChild` (dereferences to `tokio::process::Child`, ends the run on drop
  or `kill_all().await`); `AsyncChild::violation_stream` (`ViolationStream`,
  a `futures_core::Stream`); `SpawnError::NoRuntime`. No async dependency
  without the feature.
- Feature `proxy` and crate `procage-proxy`: with `Network::Proxy` and
  `CageOptions::with_proxy`, each run gets a proxy of its own (HTTP
  `CONNECT`, plain HTTP, SOCKS5) that connects only to the hosts an
  `Allowlist` names, and no other route, on macOS and Linux T1 (a gap on
  T2). Refusals are violations (`DeniedBy::Allowlist`). Escape classes R-35
  (parser differential) and R-36 (direct egress around the proxy).
- Landlock ABI 9 to 11 (`BACKEND_MAX_ABI` 11): from ABI 9 `ipc.unix_sockets`
  is exact on both tiers and the socket classes need no cover while the
  network is off; from ABI 10 a UDP socket the caller hands over cannot send
  with the network off.
- `CageOptions::with_link_exemption(path)`: protected files under a store
  that is never rewritten in place (a local clone's `.git/objects`) are not
  examined by the link check; hidden files still are. `Audit::links_exempt`.
- Kernel matrix: CI and `just kernel` boot mainline kernels 5.15, 6.6, 6.8,
  6.12, 7.0, 7.1, 7.2 and 7.3 with virtme-ng and run the kernel facts and
  every Linux suite in them.

### Fixed

- Linux: files could not move or link between directories (`EXDEV`), so
  `cargo build`, package managers and atomic saves failed. `Write` includes
  Landlock's `REFER` right from ABI 2; protected and hidden targets stay out
  of reach. On ABI 1 such moves still fail.
- Linux: `spawn_with_fds` closed handed-over descriptors that had
  close-on-exec set; they stay open, as on macOS.
- Linux T1: a socket removed by the host after its cover was mounted no
  longer fails the spawn.

### Changed

- The receiver from `Child::violation_receiver` ends once the run's record
  is complete or the run ended.

### Documentation

- Caged git: set `gc.autoDetach=false`, since `setsid` fails under
  `Lifetime::Run`.

## [0.2.0] - 2026-11-02

### Security

- With the network on, a caged child could reach the user's D-Bus bus or
  systemd service manager (Linux) and container engines' sockets (both
  systems), which run code outside the sandbox (R-34). Every policy now
  denies them: `service-handoff` covers the Linux buses and service
  managers, the new `container-engines` class the engines; each preset
  profile gains one rule. **Migration**: builds that need a container engine
  waive `HardDenyClass::ContainerEngines`. On Linux T1 a host with such a
  socket needs `LowerOptions::accept_spawn_snapshot()`; on T2 the cage is
  refused unless the class is waived.
- A hard link made before the run to a protected, hidden or credential file
  now refuses the spawn (R-08): `SpawnError::HardLinks`. **Migration**:
  benign second names: `LinkAudit::Report` or `LinkAudit::Off`.
- macOS: a caged child could read any same-user process's arguments and
  environment (`KERN_PROCARGS2`, R-25). The `process-access` class now
  refuses it in every policy; the run's own processes stay readable. Each
  preset profile gains three rules. **Migration**: a process monitor waives
  `HardDenyClass::ProcessAccess`.

### Added

- Explain and diff (`procage_policy::explain`): `Cage::explain` and
  `Explainer` name the rule that allows or denies reading, writing or
  executing a path, and the narrowest change that would allow a denial;
  `explain::diff` lists what one policy allows that another does not.
  `SpawnError::Explain`. The oracle suite checks every answer against the
  kernel on every CI lane.
- Receipts: `Child::receipt` describes every finished run (policy digest,
  preset and base, backend and tier, OS build or kernel, approximations,
  relaxations, waivers, violation summary, exit); `Receipt::{to_json,
  from_json}` (version 1); `policy_digest`;
  `CageOptions::with_policy_in_receipt`.
- Audits (`procage::audit`): the link check before every spawn
  (`CageOptions::with_link_audit`), the opt-in handoff audit
  (`CageOptions::with_handoff_audit`, `Child::audit`); macOS
  `CageOptions::with_walk_limit`.
- `HardDenyClass::ContainerEngines`, `Construct::HdContainerEngines`; the
  socket lists in `procage_policy::presets` and
  `procage_policy::linux::SocketPaths`; `linux::CageOptions::with_runtime_dir`.
- `Construct::ProcOtherProcesses`,
  `procage_policy::linux::reaches_other_processes`; Seatbelt filters
  `SysctlName` and `SysctlNamePrefix`.
- A spawn benchmark (`just bench`).

### Changed

- Linux: a rule or grant that reaches other processes under `/proc` (`/`,
  `/proc`, or a symbolic link to them) is an approximation accepted by
  name, `proc-other-processes`: without a PID namespace, other processes'
  arguments become readable (not their environment). **Migration**: a
  policy that reads `/` adds
  `LowerOptions::allow(Construct::ProcOtherProcesses)`.
- `SpawnError` is `#[non_exhaustive]` on both systems.
- `LinuxPlan` gains `service_sockets`; `Construct::SPAWN_SNAPSHOT` includes
  the two socket classes.
- procage depends on `serde`, `serde_json` and `sha2`.

## [0.1.0] - 2026-11-01

### Added

- macOS backend: Seatbelt applied in the forked child through libsandbox,
  without `sandbox-exec` or helper binaries.
- Linux backend: tier T1 (namespaces, mounts, Landlock, seccomp) and tier T2
  (Landlock, seccomp), from Landlock ABI 1 (Linux 5.13).
- `procage-policy`: a portable, deny-by-default policy, lowered per target to
  an exact plan or a complete list of capability gaps; `no_std`, optional
  versioned data format (`serde`).
- A hard-deny tier in every policy, waivable only by class name.
- Frozen presets (`minimal`, `agent_readonly`, `agent_workspace`, `build`)
  and base profiles V1 to V3.
- `Cage::fit`: named relaxations, each with what would lift it.
- `Cage::exec`: a helper becomes the caged command.
- Violation reports (`CageOptions::with_violations`): every denial on macOS,
  every refused system call on Linux.
- Process hygiene: inherited descriptors closed, secret-looking variables
  dropped, `env_clear` honoured, private `TMPDIR`, every process of a run
  killed when it ends.
- `procage::native`: one import path for both systems.
- The threat model with its escape-class catalog, checked by a test gate.

## [0.0.1] - 2026-10-27

Name reservation; no code.

[Unreleased]: https://github.com/hupe1980/procage/compare/v0.8.0...HEAD
[0.8.0]: https://github.com/hupe1980/procage/compare/v0.7.2...v0.8.0
[0.7.2]: https://github.com/hupe1980/procage/compare/v0.7.1...v0.7.2
[0.7.1]: https://github.com/hupe1980/procage/compare/v0.7.0...v0.7.1
[0.7.0]: https://github.com/hupe1980/procage/compare/v0.6.1...v0.7.0
[0.6.1]: https://github.com/hupe1980/procage/compare/v0.6.0...v0.6.1
[0.6.0]: https://github.com/hupe1980/procage/compare/v0.5.0...v0.6.0
[0.5.0]: https://github.com/hupe1980/procage/compare/v0.4.1...v0.5.0
[0.4.1]: https://github.com/hupe1980/procage/compare/v0.4.0...v0.4.1
[0.4.0]: https://github.com/hupe1980/procage/compare/v0.3.2...v0.4.0
[0.3.2]: https://github.com/hupe1980/procage/compare/v0.3.1...v0.3.2
[0.3.1]: https://github.com/hupe1980/procage/compare/v0.3.0...v0.3.1
[0.3.0]: https://github.com/hupe1980/procage/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/hupe1980/procage/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/hupe1980/procage/releases/tag/v0.1.0
[0.0.1]: https://crates.io/crates/procage/0.0.1
