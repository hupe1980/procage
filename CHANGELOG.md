# Changelog

All notable changes to procage are listed here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/); versions follow
[Semantic Versioning](https://semver.org/).

## [Unreleased]

## [0.16.0] - 2026-12-23

### Added

- **IPv6 in transparent egress (Linux tier T1).** Programs that use only
  IPv6 now reach allowed hosts without the proxy variables: the run's DNS
  answers `AAAA` (run addresses from `2001:2::/48`) and queries sent to IPv6
  nameservers. Names and connects are decided as over IPv4.

### Changed

- On tier T1 a datagram to a named host fails at once, also from an
  unconnected socket, so HTTP/3 clients fall back to TCP without waiting.
  Before, only connected sockets got an error.
- Resolvers that sort addresses put the run's IPv6 address first.

### Fixed

- On tier T1 a socket limited to IPv6 (`IPV6_V6ONLY`) could not connect to an
  allowed IPv6 address ("Network is unreachable").
- Python: a `run_async` cancelled while its process starts returned before
  the run had ended, leaving the end to garbage collection. The run now ends
  first.

## [0.15.0] - 2026-12-23

**Security fixes for macOS and Linux: update.** On macOS, one compile per
policy, kept on disk if you like. Breaking: see Changed and Removed.

### Added

- **A profile cache on disk (macOS), opt-in**:
  `CageOptions::with_profile_cache(dir)`, `--profile-cache DIR`,
  `profile_cache=` in Python, `profileCache` in Node.js. The next process
  with the same policy compiles nothing. Who can write the directory decides
  what your runs may do: read
  [Profile cache](https://hupe1980.github.io/procage/docs/macos/#profile-cache)
  first. `CageError::ProfileCache` when the directory cannot be trusted.
- `EscapeError::Reserved`: a macOS policy value that contains procage's
  marker placeholder is a gap.

### Security

- **Linux tier T2: a caged program could signal, and kill, any process of
  the user under `Signals::None`, the default.** The signal calls were
  refused, but not making another process the owner of a file (`F_SETOWN`)
  that sends a chosen signal when it is ready (`F_SETSIG`). Setting an owner
  is refused now, and from Landlock ABI 6 the signal scope applies too.
  A program that sets itself as the owner needs `Signals::SelfAndChildren`.
- **Linux: under `Signals::SelfAndChildren` from Landlock ABI 6, a file could
  signal the caller's process group** with `Cage::exec`, or `Tty::Inherit`
  with `Lifetime::Tree`, on kernels without the fix of CVE-2026-72183. A
  process group is refused as an owner now, as are the calls that name the
  owner in memory (`F_SETOWN_EX`, `FIOSETOWN`, `SIOCSPGRP`).
- **A program could outlive its run, on macOS and on Linux tier T2 without a
  cgroup**, by starting its successor and exiting faster than it was looked
  for (more often on a loaded host). Ending a run now repeats the search
  until no process died during it. `Child::kill` fails when two seconds of
  that are not enough. Tier T1 and cgroups were not affected.
- `procage-profiles` is a trust-handoff name: no run that keeps the class can
  create, change or move a file or directory of that name.

### Changed

- `linux::Condition::FileOwnerGroup` is new; Linux plans for `Signals::None`
  and `Signals::SelfAndChildren` have more seccomp rules.
- **Concurrent macOS runs of a forking or reporting cage share one
  compile.** Each run beyond the first compiled its own profile (~8 ms)
  before. A program that runs one command and exits: 13.5 → 10.4 ms, 3.7 ms
  with a profile cache. The profile names a placeholder, and the run's marker is written
  over it in a copy; every forking child asks the kernel for its marker
  before its program runs (`Unsupported::RunMarker` otherwise).
- **Ending a forking run on macOS is about five times faster** (1.0 → 0.2 ms
  with 600 processes): only processes younger than the run's child are asked.
- **A first compile is 20 to 30 % faster**: the hard-deny patterns share
  their common start.
- `SeatbeltPlan::params` is complete, and `SeatbeltPlan::profile` names the
  placeholder `procage_policy::RUN_MARKER`. `CageExt::compiled` is `false`
  for a profile from disk too.

### Removed

- `procage_policy::RUN_PREFIX_PARAM` and `RUN_MARKER_PARAM` (now the
  constants `RUN_PREFIX` and `RUN_MARKER`), `sbpl::Filter::GlobalNameParam`
  and `GlobalNamePrefixParam`.

## [0.14.0] - 2026-12-22

Faster one-shot runs on macOS, and every child proves its profile is
enforced. Breaking: see Removed.

### Changed

- **Every macOS child checks that the kernel enforces its profile.** Each
  profile ends with a quiet deny of `/private/var/empty`
  (`procage_policy::APPLY_CANARY`); the child opens it after applying the
  profile and runs its program only when the open fails with `EPERM`.
  Otherwise the spawn (or `Cage::exec`) fails with
  `Unsupported::ApplyMethod`. This replaces the once-per-process probe, its
  second compile and its extra child: one-shot runs are ~6 ms faster.
- **Ending a forking run on macOS is ~30 % faster.** The marker search
  lists only the caller's processes and asks less of each.
- **Violation reporting starts sooner on macOS.** A reporting cage starts
  the `log stream` helper when it is created, and the start no longer
  waits out a lost first fence. `procage run` with reporting: 88 → 38 ms.

### Removed

- `procage::macos::probe()` and `procage::macos::ApplyMethod`. Delete the
  call: there is nothing to check in advance, every spawn checks itself.


## [0.13.0] - 2026-12-21

Egress decisions for the exact destination, and the program of a run
named apart from its helper. Breaking: see Changed.

### Added

- `CageOptions::with_local_decisions` (`decide_local` in Python,
  `decideLocal` in Node.js): offers the proxy decider loopback, private
  and unique local addresses and `localhost`, refused unasked before.
  Other names that resolve to one stay refused. Receipts say
  `egress_decider_local`.
- The proxy tries a host's next address after 250 ms, or at once when one
  fails, so a dead address or address family no longer loses the host.
- `Reason::Unreachable` for an allowed host that does not accept. It and
  `Reason::Unresolved` answer HTTP 502 instead of 403, and SOCKS5 codes 4
  and 5.
- `Proxy::may_reach` and `Proxy::with_local_decisions` in `procage-proxy`.
- `Child::program_id` and `Child::signal_program` (`AsyncChild` too): the
  host pid of the program itself, and a signal to it alone that never
  reaches a process with a reused pid. On tier T1 `Child::id()` is
  procage's helper outside the run's PID namespace, which its docs now say.

### Changed

- **A decider is asked once per host and port, not once per host.** An
  answer for one port opened every port of the host. A decider that goes
  by host needs no change, but is asked again for another port.
- **On Linux tier T1 the decider is asked at the connect, with its port,
  not at the DNS query.** `Protocol::Dns` (`"dns"`), a flow with port 0,
  `Decisions`, `MAX_DECISIONS` and `Run::decisions` are gone. A denied
  connection is closed; the name still resolves inside the run.
- On tier T1 a direct connect to loopback in an allowlisted range reaches
  the host's loopback, as it did through the proxy variables.

### Fixed

- IPv6 addresses that are not global unicast, and 6to4, Teredo and other
  special ranges, counted as public, so an allowed name could resolve to
  one that carries a private IPv4 destination.
- On tier T1 the run's DNS answers a refused name with `NXDOMAIN`, not
  `REFUSED`, which musl ignores: a refused name took a musl program 5 s,
  and an allowlisted one failed where `resolv.conf` sets `ndots` above its
  dots (Kubernetes).
- On tier T1 `SIGKILL` to `Child::id()` ends the program, as on T2; it
  went on until the handle ended the run.
- `localhost` was offered to the decider and then refused for its address;
  it is refused unasked.

## [0.12.0] - 2026-12-21

One memory limit for a whole run on Linux.

### Added

- `Rlimits::run_memory_bytes`: one memory limit for all processes of a run
  (Linux, both tiers), in a cgroup v2 directory named with
  `linux::CageOptionsExt::with_cgroup`, `--cgroup` or the packages'
  `cgroup`. A run past it is ended whole; runs beside it go on. Where it
  cannot hold it is the gap `limit-run-memory` with the reason, dropped
  only by `Relax::no_run_memory_limit()` (`no-run-memory-limit`).
- `Receipt::run_memory`: the most such a run used, and whether it was ended
  at its limit.

### Fixed

- Node.js: `run` with a `signal` aborted while the spawn was under way
  ignored the abort and ran to its end; it now ends the run and rejects.

## [0.11.0] - 2026-12-21

Least privilege for one known program: a runtime base, syscall
allowlists, a PID namespace per run and a memory limit. Breaking: see
Changed.

### Added

- `Base::Runtime` (`"base": "runtime"`): what one known, dynamically
  linked program needs to load and start, and nothing to look around
  with: no shell, no `/etc`, no listings, no services, no network. A C
  program, a Rust program, `/bin/echo` and Homebrew's `jq`, `rg` and
  `node` start under it with `Exec::Never`.
- `SpawnError::ProgramLink { link, program }` (macOS): a program named
  through a symbolic link the run cannot look up now names the link and
  the real path instead of failing with "Operation not permitted".
- Syscall allowlists (Linux): `linux::Layer::syscalls_allow`, a
  `SyscallSet` of call names and the groups `@startup` and `@renderer`.
  Every other call fails with `ENOSYS` and is reported by name; deny
  rules still answer first. Node.js starts under `@renderer`.
- `procage::linux::restrict_self(&set, OnRefusal)`: the same allowlist
  for the calling process, all threads at once.
- A syscall table of every x86_64 and aarch64 call up to Linux 6.17:
  `Syscall::number(arch)`, `syscall_name`, `syscall_names`;
  `syscalls_deny` accepts any of them (`acct` used to fail the cage).
- Linux tier T1: every spawn runs in a PID namespace of its own, under an
  init of procage's. Ending the run, or the caller's death, ends every
  process in it, daemons and new sessions included. Signals sent to
  `Child::id()` reach the program. Not with `Signals::SameUser` or
  `Cage::exec`.
- `Rlimits::data_bytes` (`RLIMIT_DATA`): each process's private memory.
  macOS does not enforce it: the gap `limit-data`, dropped by
  `Relax::no_data_limit()` (`no-data-limit`).
- Receipts state the run's `limits` and `backend.pid_namespace`.
- `Relaxation::all()`, `name()` and `from_name()`.

### Changed

- Linux tier T1: `Lifetime::Run` no longer refuses `setsid` and
  `setpgid`; git's `gc --auto` and daemonizing programs work. A run's
  other processes keep running after its program exits, until the handle
  is dropped or killed, as on T2 and macOS. Tier T2 is unchanged.
- A syscall name procage does not know is a policy error.
- Every field of a Linux layer is optional in JSON.

### Security

- New allows only in the new runtime base: no existing base or policy
  allows more.
- Linux: a system call numbered above the newest procage knows (469,
  `file_setattr`) fails with `ENOSYS`, so a newer kernel's calls stay
  refused until procage knows them.

## [0.10.0] - 2026-12-19

Per-flow egress decisions made by your code, and the groundwork for
freezing the API at 1.0. Breaking: see Changed and Removed.

### Added

- Per-flow egress decisions: `CageOptions::with_proxy_decider` (and
  `Proxy::with_decider`) asks your code about each host a proxied run's
  allowlist does not allow, once per host and run. It gets
  `Flow { host, port, protocol, run }`, `host` the canonical bare name or
  IP literal on every route; on Linux T1 the run's DNS asks at the query
  and refuses a denied name. Anything but an allow in time denies; hard
  refusals stay. Python: `Cage(..., decide=, decide_timeout=)`; Node.js:
  `new Cage(policy, { decide, decideTimeoutMs })`. Receipts gain
  `egress_decider`.
- `Protocol::Dns`, `Reason::Denied` and `Reason::Undecided` in
  `procage-proxy`.
- [Stability and versions](https://hupe1980.github.io/procage/docs/stability/):
  the policy, receipt and CLI JSON format versions, what a reader must
  accept, the API rules and the MSRV policy.
- The public API of `procage`, `procage-policy` and `procage-proxy` is
  pinned per target and checked in CI (`just api`); the text of every
  public error and hint is pinned in golden files (`just bless`).
- SECURITY.md states response times and the supported versions.

### Changed

- An empty allowlist is valid and allows nothing: each flow is refused,
  or left to a decider.
- The proxy refuses an address literal that is not public, outside the
  allowlisted ranges, first and as `Reason::Address` ("… is not public").
- MSRV 1.98 (N-2), built in CI on macOS and Linux.
- `#[non_exhaustive]` on the public structs and enums that will grow:
  plan types (`SeatbeltPlan`, `LinuxPlan`, their rules and layers),
  `CapabilityGap`, `Degradation`, `Hygiene`, `Lift`, `Relaxed`, the
  explain and diff types, `Ipc`, `Process`, `Rlimits`, `PresetTag`,
  `NameError`, `procage_proxy::Limits` and `Refusal`, the receipt's parts,
  `LinkFinding`, `HandoffFinding`, `EnvDecision`, `macos::PathRewrite`.
  **Migration:** build them with their `new` constructors
  (`CapabilityGap::new`, `Relaxed::new`, `Lift::new`, `PresetTag::new`,
  `seatbelt::Rule::new`, …) or `Default` and field assignment; match
  with `..`.
- Threat model: trust handoff (R-07) and helper replacement (R-26) are
  `won't fix`, with their reasons.

### Removed

- `AllowlistError::Empty`.

## [0.9.0] - 2026-12-19

A breaking release: the API that 1.0 freezes, cut hard (no aliases, no
shims). Every replacement is listed under Changed and Removed.

### Security

- The `trust-handoff` hard-deny class, in every policy and preset, now
  also denies (R-07, R-39, R-40): creating, renaming or rewriting `.git`
  in any form (file, link, directory, hard link); `.git/commondir`,
  `.git/config.worktree` and the `config`, `config.worktree`, `commondir`
  and `hooks` of git directories under `.git/modules` and
  `.git/worktrees`; hook managers (`.husky`, `.githooks`,
  `.pre-commit-config.yaml`, lefthook); agent, editor and dev-container
  configuration that starts programs (`.gemini`, `.opencode`,
  `opencode.json(c)`, `.zed`, `.continue`, `.aider.conf.yml`, `.kiro`,
  `.roo`, `.amazonq`, `.windsurf`, `.devin`, `.github/hooks`,
  `.github/copilot`, `.devcontainer`, `.devcontainer.json`);
  `.bash_login`, `.zlogin`; in every home `.config/git`, `.config/fish`,
  `.config/zed`, `.config/husky` and the program-starting files
  (configuration, hooks, MCP servers, plugins) of `.config/opencode`,
  `.config/devin`, `.codeium/windsurf` and `.copilot`. On Linux tier T1
  the git structure that exists at spawn is pinned and its control files are read-only. **Migration:** `git
  worktree add`, `remove` and `prune` now need the class waived, like
  `git init` and `clone`; in a husky project `npm install` succeeds
  without installing hooks (`HUSKY=0` silences it); a submodule branch
  named `config` or `hooks` cannot be updated in a cage. A new policy
  compiles about 1–2 ms slower; cached spawns are unchanged.
- `Base::System` allows, beyond 0.8.0's `Base::V3`, the lookup of
  `com.apple.TrustEvaluationAgent` (macOS), without which `curl` fails
  every HTTPS request. Policies on `Base::V1` now also get the developer
  tools' read and exec paths (Xcode, the Command Line Tools, Homebrew's
  code) and path-lookup metadata that `V2` added.
- The handoff audit finds git directories by layout, whatever their name,
  and reports created git directories and changed `config`,
  `config.worktree`, `commondir`, hooks and `.git` files (R-40).
- macOS: a detached proxied run's ports were released when its listeners
  closed, so a later run could get ports the survivor still reached. They
  now stay bound, unserved, until the process exits.

### Added

- **The `procage` command** (in the `procage` crate behind the `cli`
  feature, `cargo install procage --features cli`; optional, adds no crate
  to the library's dependencies): `run` cages a command, passes its exit status
  through (125, 126, 127 when it could not start), forwards signals and
  shows each denial with the narrowest change that would allow it (never
  applied); `--receipt` and `--report` write JSON. `check`, `explain`,
  `diff`, `lower`, `preset` and `schema` answer from the library. It reads
  no configuration file and no environment variable. Also on Homebrew
  (`brew install hupe1980/tap/procage`; macOS on Apple silicon, Linux
  x86_64 and arm64), and as static binaries on the GitHub release.
- **A JSON Schema of the policy format** (draft 2020-12, format version
  2): `procage schema`, published at
  <https://hupe1980.github.io/procage/schema/policy.json>. Name it with
  `"$schema"` in a policy file; the reader ignores the key.
- **Allowlisted egress on Linux tier T2 and loopback networking on
  Linux**: `Network::Proxy` on T2 and `Network::Loopback` (TCP only) on
  T1 and T2. The run's seccomp supervisor decides every `connect`, `bind`
  and `listen` and performs the allowed ones itself on a duplicate of the
  child's socket. It needs `pidfd_getfd` (Docker's default seccomp
  profile allows it only with `--cap-add SYS_PTRACE`); without it the cage
  is a typed gap naming the cause.
- **Transparent egress on Linux tier T1**: with `Network::Proxy`,
  programs that ignore the proxy variables (Node's `fetch`, `git` over
  SSH) reach the allowed hosts through the run's proxy. The run answers
  its own DNS: an allowed name gets a run address from `198.18.0.0/15`,
  any other `REFUSED`, and no query leaves the run. UDP to other ports
  fails at once, so HTTP/3 falls back to TCP. `Protocol::Transparent` in
  `procage-proxy`.
- The receipt's `backend.network` (Linux) names what enforces the
  network: `namespace`, `transparent`, `supervisor` or `filter`.
- Receipts record `base_revision`, the digest of the base's rules on the
  run's system (`procage::base_revision`); `explain` and `diff` show it
  for the base's answers, and the policy digest covers the base's rules.
  The base also quietly denies the benign probes developer tools make on
  macOS 27.2 (the free-space query, Apple's private device and simulator
  frameworks, analytics).
- `Cage::output` and `Output` (exit status, stdout, stderr, violations,
  receipt, `timed_out`, `truncated`); `Child::output`,
  `Child::output_timeout`, `Child::wait_timeout` (woken by the kernel);
  `CageOptions::with_output_limit` (default 64 MiB per stream).
- `Policy::workdir`: where a command that names no directory starts; the
  workspace presets set it. An unreadable `workdir` fails the cage
  (`PolicyError::Workdir`), a missing one the spawn (`SpawnError::Workdir`).
- `Policy::accept`: approximations a policy accepts by construct name, in
  its digest, plan, `explain` and receipts. The presets accept
  `grant-tmpdir` (on Linux the run's own temporary directory is the one
  place the `trust-handoff` names are not denied), so `agent_readonly`
  builds on macOS and both Linux tiers without options.
- `Signals::SelfAndChildren` on Linux below Landlock ABI 6 (was a gap on
  both tiers): on tier T1 the program runs in a PID namespace of the
  run's own, and on T2 the run's supervisor checks each signal (and
  `F_SETOWN`) and sends those to the run's own processes itself; where
  no supervisor can run (`pidfd_getfd` refused) it stays a gap.
- `CageError::hint` and `SpawnError::hint`: what to do, with remedies
  that lift a protection marked; `{:#}` prints the message, one line per
  item, and the hint. Capability-gap hints name the exact option.
- `ViolationKind` and `Violation::kind`, the same on every OS;
  `Violation::new` for a violation the caller states.
- `procage::macos::{CageExt, CageOptionsExt}` and
  `procage::linux::{CageExt, CageOptionsExt}` for what only one OS has.
- `SpawnArgs::fds`, `CageOptions::lower_options`,
  `CageError::ProxyFeature`, `SpawnError::Gaps`,
  `GrantError::CaseSensitive`, `linux::Probe::pidfd_errno`,
  `sbpl::Filter::InfoType`.
- `procage_policy::net` (`Allowlist`, `Host`, `is_public` and their
  errors; `no_std`), `FsRule::tree`, `FsRule::file`, `AbsPath:
  TryFrom<&Path>` and `TryFrom<PathBuf>` (feature `std`),
  `PROXY_HTTP_PORT`, `PROXY_SOCKS_PORT`, `presets::{HANDOFF_GIT_ENTRIES,
  HANDOFF_GIT_CONTROL, GIT_CONTROL_NAMES, git_entries}`.
- Policy format version 2: `net.proxy` is the allowlist; `workdir` and
  `accept` are written when set; a top-level `"$schema"` is ignored.
- Examples: `quickstart`, `agent_tool`, `proxy_fetch`, `tokio_stream`,
  `mcp_server`.
- Python and Node.js reach the Rust run surface: `Policy.with_proxy` /
  `withProxy`, `with_new_pty` / `withNewPty` and `run.pty`; streamed
  `stdin`, `stdout` and `stderr`; `violation_stream()` /
  `violationStream()`; `suggest` and `Suggestion`; `Cage.explain` and
  `Policy.diff`; `policy_in_receipt` / `policyInReceipt`;
  `Policy.accept` and `Policy.workspace`; violations carry `kind`, errors
  carry `hint`; typed `Violation`, `Receipt`, `Answer` and `Diff`.
- Python wheels for free-threaded CPython 3.15t and later (`abi3t`)
  beside the `abi3` wheel.

### Changed

- **Breaking:**
  - Bases and presets are unversioned: `Base::V1`–`V3` → `Base::System`
    (JSON `"system"`); `presets::agent_readonly::v3(&ws)` →
    `presets::agent_readonly(&ws)`, likewise `minimal()`,
    `agent_workspace`, `build`; Python `Policy.preset(name, workspace=…)`,
    Node.js `Policy.preset(name, { workspace })`, `procage --preset NAME`.
    `PresetTag` has only `name`; the construct `base-v1`…`base-v3` →
    `base-system`. The base's quiet denies may change in any release; a
    new allow is a Security entry here. Receipts record the base's
    revision.
  - `procage::native::*` and the same names in `procage::macos` and
    `procage::linux` → the crate root (`procage::{Cage, Child,
    CageOptions, …}`).
  - `cage.spawn(&mut cmd, &Grants::new())` → `cage.spawn(&mut cmd)`;
    with grants or descriptors → `cage.spawn_with(&mut cmd,
    &SpawnArgs::new().grant(name, path).fd(fd))`. The same for `exec`,
    `exec_session` and `spawn_async` (`spawn_async_with`).
  - `Cage::new`, `with_options`, `fit` and `explain` return `CageError`
    (was `SpawnError`). Gaps at a spawn are `SpawnError::Gaps`.
    `SpawnError::Path::path` and `CaseSensitive::path` are `PathBuf`.
  - `Cage::explain(op, path, &grants)` → `explain(op, path)` and
    `explain_with(op, path, &args)`.
  - `kill_all` → `kill` on `Child` and `AsyncChild` (ends the whole run).
  - `Child` and `AsyncChild` no longer dereference to the std or tokio
    child: use `wait`, `try_wait`, `id`, `take_stdin`, `take_stdout`,
    `take_stderr`, `output` (was `wait_with_output`) and `as_std`.
  - `Network::Proxy { http, socks }` with `CageOptions::with_proxy` →
    `Network::Proxy(allowlist)`; each run gets both protocols. Your own
    proxy → `Network::Loopback(ports)` and the proxy variables.
    `CageOptions::with_proxy_limits` and `with_proxy_resolver` set the
    cage's proxy limits and resolver.
  - The `proxy` feature is on by default; without it a `Network::Proxy`
    policy fails with `CageError::ProxyFeature`.
  - `CageOptions` has private fields: use its `with_…` methods. Linux-
    and macOS-only options and accessors (`with_tier`, `with_home`,
    `with_runtime_dir`, `with_landlock_abi`, `with_compile_limit`,
    `plan`, `rewrites`, `compiled`, `tier`, `landlock_abi`) need the OS's
    `CageOptionsExt` or `CageExt` in scope.
  - `macos::probe()` and `is_sandboxed()` fail with `Unsupported`.
  - Policy JSON is format version 2 only; a version-1 document is refused
    with an error naming the change.
  - Errors print one line with `{}`; remedies moved to `hint()` (shown by
    `{:#}`).
  - `#[non_exhaustive]` on the enums a later release may extend; `Access`,
    `Ports`, `Host`, `seatbelt::Effect` and `explain::Direction` are
    closed.
  - `procage_proxy::{Allowlist, AllowlistError, Host, HostError,
    is_public}` are re-exports of `procage_policy::net`.
  - `Lift` and `ReceiptLift` gain `tier1_with_snapshot`; the `procage`
    command's JSON says `tier1_with_snapshot` (was `tier1_accept`).
- **Breaking (Python, Node.js):** a violation's `denied_by` / `deniedBy`
  is the rule kind's code (`not-granted`, `hard-deny:<class>`, `protect`,
  …) instead of Rust debug text. Node.js throws `TypeError` for an
  unknown option.
- macOS: a proxied spawn no longer compiles a profile (about 10 ms saved
  per spawn); the listeners belong to the cage.
- `procage-proxy`: `Proxy::serve` blocks in `accept` instead of polling,
  so a run's first connection is served at once; `Run::close` says
  whether the accept loops ended.
- Linux: ending a run with violation reporting and waiting for a
  tokio-managed child no longer poll.
- macOS: the hard-link check reads directories in batches
  (`getattrlistbulk`).

### Removed

- `procage::native` → the crate root.
- `Grants` → `SpawnArgs`.
- `Cage::spawn_with_fds`, `exec_with_fds`, `exec_session_with_fds`,
  `spawn_async_with_fds` → `spawn_with`, `exec`, `exec_session`,
  `spawn_async_with` with `SpawnArgs::fd`.
- `CageOptions::with_proxy` → `Network::Proxy(allowlist)`.
- The public fields of `CageOptions` → its `with_…` methods.
- `Deref`/`DerefMut` of `Child` and `AsyncChild` → their own methods and
  `as_std`.
- `kill_all` → `kill`.
- `SpawnError::{Lower, Explain, CaseSensitive, LimitExceeded}` →
  `CageError::{Lower, Explain, CaseSensitive, LimitExceeded}`.
- `PolicyError::EmptyProxy` (an allowlist is never empty).
- `presets::git_dir` → `presets::git_entries`.
- `Base::V1`, `V2`, `V3` and the versioned preset modules
  (`presets::minimal::v1` …) → `Base::System` and `presets::minimal()` ….
- Reading policy format version 1.

### Fixed

- Linux: ending a run could `SIGKILL` an unrelated process that reused a
  descendant's pid. Runs are now ended through pid file descriptors
  checked against each process's start time (by pid where seccomp
  refuses them; `linux::probe().pidfd_errno` says so).
- Ending a run could block forever, and on macOS a child that moved to
  another process group of its session was not killed. The child is now
  also killed by pid, the wait is bounded (5 s; `kill` then fails with
  `TimedOut`), and a dropped handle's unreaped child goes to a reaper
  thread.
- Linux: a run died with the thread that spawned it. Each spawn now forks
  on a thread of the run's own, so the run outlives the spawning thread
  and still dies with the process.
- macOS: a long-running host's memory grew without bound. The compile
  cache holds at most 32 profiles (least recently used out), and each
  cage frees its retired slots' profiles.
- Linux: `suggest` for a file not yet created gave a write rule that
  failed the next spawn. Such a file is now created empty (mode `0600`,
  never through a link) at spawn.
- `policy::lift` said no tier would enforce a hard-deny class under a
  writable tree on Linux T2; tier T1 does with the spawn snapshot
  accepted.
- Node.js: pending `wait()`, `output()` or stream reads held libuv
  thread-pool threads and stalled `fs`, `dns` and `crypto`.
- Python and Node.js: a capability gap's `accept` now names `allow` for
  every approximation, not only the exec settings and `grant-tmpdir`.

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

[Unreleased]: https://github.com/hupe1980/procage/compare/v0.16.0...HEAD
[0.16.0]: https://github.com/hupe1980/procage/compare/v0.15.0...v0.16.0
[0.15.0]: https://github.com/hupe1980/procage/compare/v0.14.0...v0.15.0
[0.14.0]: https://github.com/hupe1980/procage/compare/v0.13.0...v0.14.0
[0.13.0]: https://github.com/hupe1980/procage/compare/v0.12.0...v0.13.0
[0.12.0]: https://github.com/hupe1980/procage/compare/v0.11.0...v0.12.0
[0.11.0]: https://github.com/hupe1980/procage/compare/v0.10.0...v0.11.0
[0.10.0]: https://github.com/hupe1980/procage/compare/v0.9.0...v0.10.0
[0.9.0]: https://github.com/hupe1980/procage/compare/v0.8.0...v0.9.0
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
