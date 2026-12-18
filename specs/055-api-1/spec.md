# Feature Specification: The API that 1.0 freezes

**Feature Branch**: `055-api-1` (planning directory; commits land on `main`)

**Created**: 2026-12-18

**Status**: Implemented (2026-12-18); amended 2026-12-18 (FR-022 to FR-024: the quick start on Linux, `accept`, gap hints, `SpawnArgs::fds`, `CageOptions::lower_options`)

**Input**: Before 1.0 freezes the Rust API, one breaking minor release makes it what an author of a coding agent, an MCP host or a build orchestrator expects at first contact: a one-shot run that returns output, violations and receipt; a child handle whose `kill` ends the whole run; a working directory that the policy grants; one way to spawn with or without per-spawn extras; network egress through an allowlist stated once, in the policy; errors split by phase that say what to do; small authoring helpers; a portable surface checked on every OS; typed violation kinds; and runnable examples. The struct literals, the frozen presets, typed gaps, `Cage::fit` and the versioned serialised format stay. The Python and Node.js bindings adapt in the same release.

## Context

A review of the public API of procage 0.8.0 on 2026-12-18 found nine
places where the first program a new user writes is longer, less
portable or less safe than it should be. Each was checked against the
code:

1. **No one-shot run in Rust, and a handle that hides the useful
   methods.** Python has `procage.run` and Node.js `run`, both returning
   status, output, violations and receipt. Rust has none. `Child`
   (`crates/procage/src/macos/child.rs`, `crates/procage/src/linux/child.rs`)
   implements `Deref<Target = std::process::Child>`: `wait_with_output`
   takes the child by value and cannot be reached through `Deref`, and
   `child.kill()` resolves to std's, which kills the direct child only
   (the rustdoc warns about it). Ending the run is `kill_all`.
   `AsyncChild` (`crates/procage/src/async_child.rs`) does the same with
   `tokio::process::Child`.
2. **The quick start runs in the wrong directory.** The README's Rust
   quick start spawns `make` in the caller's current directory, which
   the `agent_readonly` preset need not grant; the bindings' `spawn` and
   `run` default to the preset's workspace (`bindings/python/src/lib.rs`,
   `Cage::spawn`: `cwd.or_else(|| self.workspace.clone())`). The
   workspace lives only in the bindings: a Rust `Policy` does not know it
   (`PresetTag` holds name and version only).
3. **Eight spawn entry points, each requiring `&Grants`.** `spawn`,
   `spawn_with_fds`, `exec`, `exec_with_fds`, `exec_session`,
   `exec_session_with_fds` (both backends' `mod.rs`), and `spawn_async`,
   `spawn_async_with_fds` (feature `tokio`). The common case passes
   `&Grants::new()`. `Cage::explain` also takes `&Grants`.
4. **The proxy is configured twice.** The policy says
   `Network::Proxy { http: Option<Port>, socks: Option<Port> }`
   (`crates/procage-policy/src/policy.rs`) and the allowlist is given in
   `CageOptions::with_proxy(procage_proxy::Proxy)`. On macOS the policy's
   ports are unused once the option is set (its rustdoc says so); on
   Linux they are the ports the bridge listens on inside the run's
   network namespace (`crates/procage/src/proxied.rs`,
   `Proxied::protocols`), and a policy without the option is refused.
   Without the option, macOS lets the child reach a proxy the caller runs
   on those loopback ports, which `Network::Loopback` also expresses. The
   allowlist is not part of the policy, so it is in neither the policy
   digest nor the receipt (`crates/procage/src/receipt.rs`, `Receipt`).
   The host parser and the allowlist (`crates/procage-proxy/src/host.rs`,
   `allow.rs`) use only `core::fmt` and `std::net` types that `core::net`
   also has, and the crate has no dependencies.
5. **One error type for every phase, some without a remedy.**
   `SpawnError` is returned by `Cage::new`, `with_options`, `fit`,
   `explain`, every spawn and every exec. `AlreadySandboxed`, `Compile`
   and `LimitExceeded` say what happened but not what to do.
   `LowerError::Gaps` prints every gap on one line separated by `;`
   (`crates/procage-policy/src/lower/mod.rs`, `Display for LowerError`).
   `SpawnError` is `#[non_exhaustive]`; `Unsupported`, `GrantError` and
   `Step` are not, on either backend, and `LowerError` is not either.
   The error types are per OS (`procage::native::SpawnError`), with
   variants that exist on one OS only.
6. **Small helpers are missing.** `AbsPath` converts from `&str`,
   `String`, `&[u8]` and `Vec<u8>` (`crates/procage-policy/src/path.rs`),
   not from `&Path` or `PathBuf`, which is what `std::env::current_dir`
   and every path API return; the policy crate is `no_std`. A file rule
   is `FsRule::new(Access::Read, FsTarget::Subpath(path))`.
7. **The portable surface is a convention.** `procage::native` is
   `procage::macos` or `procage::linux`; the shared subset is listed in
   the crate docs and exercised by `crates/procage/tests/native.rs`, but
   `CageOptions` has OS-only methods next to shared ones
   (`with_compile_limit` on macOS; `with_tier`, `with_home`,
   `with_runtime_dir`, `with_landlock_abi` on Linux), and nothing stops a
   portable program from calling one.
8. **Violations are strings.** `Violation::operation` is the kernel's
   vocabulary (`file-read-data`, `mach-lookup`, a Linux syscall name);
   `procage::suggest` classifies it with `starts_with("file-read")`,
   `"file-write"`, `"process-exec"` (`crates/procage/src/suggest.rs`).
   The bindings expose the same string. A typed kind added after 1.0
   would change the bindings' shapes.
9. **No runnable examples.** `crates/procage/examples/` holds
   `exec_helper.rs` only; the README quick start is not built or run by
   CI.

Constraints that stay: policies are struct literals plus frozen presets
plus the versioned serialised format (a typestate builder was considered
earlier and rejected); typed gaps and `Cage::fit`; frozen presets
(presets v4, not yet released, gain `accept` in the amendment);
`procage-policy` stays `no_std` + `alloc` without `unsafe`; a dependency
is added only where it brings real value.

## Clarifications

### Session 2026-12-18

Decided by the project's scope rule (best-in-class UX and DX, no
overengineering; an external crate only where it brings real value),
without further questions:

- Q: What does the child handle expose? → A: Its own methods, no
  `Deref`: `wait`, `try_wait`, `wait_timeout`, `id`, `take_stdin`,
  `take_stdout`, `take_stderr`, `kill` (ends the whole run: every
  process of it), `output`, `output_timeout`, plus the existing
  `violations`, `violation_receiver`, `receipt`, `audit`, `take_pty`,
  `dropped_env`, `tmpdir`, `detach`. `as_std()` gives `&std::process::Child`
  for what is not listed (read-only: nothing reachable through it can
  end or reap the child behind the run's back). `kill_all` is removed (a
  hard cut: no deprecated aliases). `AsyncChild` has the same
  methods, `async` where they wait.
- Q: Is there a one-shot run? → A: Yes. `Cage::output(&mut Command)`
  pipes stdout and stderr, gives the child a null stdin, runs it to the
  end and returns `Output { status, stdout, stderr, violations, receipt }`.
  `Child::output` and `Child::output_timeout` do the same for a spawned
  child (any stdio the caller chose). On a timeout the run is ended and
  the output says so (`timed_out`), as the bindings' `run` does.
- Q: Does `output` buffer whatever the child writes? → A: No: the child
  is untrusted and the buffer is the caller's memory. Each stream keeps
  at most a limit (default 64 MiB, `CageOptions::with_output_limit`);
  the rest is read and dropped, so the child never blocks on a full
  pipe, and the output says so (`truncated`).
- Q: Where does the default working directory come from? → A: From the
  policy: a new field `Policy::workdir: Option<AbsPath>`, set by every
  preset that takes a workspace, used when the command names no working
  directory (`Command::get_current_dir` is `None`). A directory set on
  the command always wins. It gives no access: it only changes where the
  run starts. The bindings read it instead of keeping the workspace
  beside the policy.
- Q: Which spawn entry points remain? → A: `spawn(&mut cmd)` and
  `spawn_with(&mut cmd, &SpawnArgs)`; `spawn_async` and
  `spawn_async_with` (feature `tokio`); `output(&mut cmd)`;
  `exec(&mut cmd, &SpawnArgs)` and `exec_session(&mut cmd, &SpawnArgs)`
  (helpers usually hand descriptors, so they always take the extras);
  `explain(op, path)` and `explain_with(op, path, &SpawnArgs)`.
  `SpawnArgs` replaces `Grants`: `SpawnArgs::new().grant(name, path).fd(fd)`.
  Seven spawning calls instead of eight, none of which needs an empty
  argument in the common case.
- Q: How is egress through the proxy stated? → A: Once, in the policy:
  `Network::Proxy(Allowlist)`. The run's proxy serves HTTP and SOCKS5 on
  fresh loopback ports and sets the proxy variables for both (one
  allowlist decides both; neither protocol reaches more than the other).
  The host parser and `Allowlist` move into `procage-policy` (no new
  dependency, `core::net`); `procage-proxy` uses them from there, so
  there is still one canonical parser. `CageOptions` keeps only the
  proxy's runtime tuning (connection limits; a resolver for tests). A
  caller's own proxy on a fixed loopback port is
  `Network::Loopback(ports)` with the proxy variables set on the
  command, as today on macOS (a gap on Linux, as today).
- Q: Is the `proxy` feature still opt-in? → A: It becomes a default
  feature: `procage-proxy` has no dependencies and starts threads only
  for a policy that uses `Network::Proxy`. With the feature off, such a
  policy fails to build a cage with an error that names the feature.
- Q: How does the serialised format change? → A: Writers write
  `"version": 2` (the allowlist under `net`, the new `workdir`). Readers
  accept version 2 only (a hard cut, decided 2026-12-18: the project
  keeps no compatibility before 1.0). A version-1 document is refused
  with an error that names version 2 and points to the format reference.
  The policy digest is taken over the version-2 form.
- Q: How are errors split? → A: By phase, at the crate root, with the
  same variants on every OS (a variant that one OS never builds says so):
  `CageError` from `Cage::new`, `with_options`, `fit`, `explain*`;
  `SpawnError` from the spawn, output and exec calls. Every public error
  enum, and every public enum a later release may extend, is
  `#[non_exhaustive]`; an enum that stays closed (such as `Access`)
  says why in its docs. Each
  error has `hint() -> Option<String>`: the remedy, or `None` where there
  is none. `{}` prints one line; `{:#}` prints the message, one line per
  item (gap, policy error, hard link) and the hint.
- Q: What authoring helpers? → A: `AbsPath: TryFrom<&Path>` and
  `TryFrom<PathBuf>` behind a new optional `std` feature of
  `procage-policy` (the orphan rule rules out an impl in `procage`;
  `procage` enables the feature; the `no_std` build is unchanged), and
  `FsRule::tree(Access, AbsPath)` and `FsRule::file(Access, AbsPath)`,
  which keep the kind explicit. No builder.
- Q: What is portable? → A: The crate root: `procage::{Cage,
  CageOptions, Child, AsyncChild, Output, SpawnArgs, CageError,
  SpawnError}` with only the methods every OS has. OS-only options and
  queries move to extension traits, `procage::macos::{CageOptionsExt,
  CageExt}` and `procage::linux::{CageOptionsExt, CageExt}` (tier,
  Landlock ABI, homes, runtime directories, compile limit, the lowered
  plan). `procage::native` is removed. A test crate that uses only the
  root builds and runs on every CI lane.
- Q: What does a typed violation kind contain? → A:
  `Violation::kind: ViolationKind` with `Read`, `Write`, `Exec`,
  `Connect`, `Signal`, `Other`, `#[non_exhaustive]`; `operation` stays
  as the kernel's word. `suggest` uses `kind`. In the bindings `kind` is
  one of the lower-case strings, documented as open (a later release may
  add a value; unknown values must be treated as `other`).
- Q: Which examples? → A: Four, built on every lane and run where the
  lane can: an agent tool (spawn, violations, `suggest`, respawn with the
  narrowest change, never one that lifts a protection without saying
  so), a proxy fetch (one allowed host, one refused), a tokio stream of
  output and violations, and an MCP server over stdio. The README quick
  start is an example of its own, verbatim, so it stays six lines.
- Q: Does the reader accept a `"$schema"` key? → A: Yes, an optional
  top-level string, ignored and never written: editors can validate a
  policy file against the JSON Schema, and digests do not move.
- Q: Which release? → A: One breaking minor release before 1.0 (0.10.0, after the additive
  0.9.0 that carries base V4, the trust-handoff list version 2 and the
  spawn-path work);
  1.0 then freezes this surface. A hard cut: no deprecated aliases, no
  reader for the old format.
- Q: Compatibility with 0.8? → A: None (decided 2026-12-18). The
  changelog lists every change with its new form; there are no aliases
  or shims.

### Session 2026-12-18 (amendment: the quick start on Linux, porting gaps)

Found while implementing: the README quick start fails on both Linux
tiers. The read-only preset's only rule that reaches the trust-handoff
class is its `tmpdir` grant (writable; a grant's path is known only at
spawn, so every name "in any directory" counts as reached): tier T1
reports the spawn-snapshot approximation, tier T2 refuses the class as
unsupported, and the T2 spawn then refused the grant itself
(`GrantError::CoversClass`). Porting also showed three small gaps:
several descriptors need a fold over `SpawnArgs::fd`; `CageOptions` has
no way to read its lowering options back; OS-only options need an
extension-trait import.

- Q: How does the quick start run on Linux and stay fail-closed? → A:
  The `tmpdir` grant is procage's own: it binds it to a private
  directory created empty for each run and removed when the run ends,
  and a spawn cannot bind it. Linux lowering therefore names its one
  weakness as a construct of its own, `grant-tmpdir` (approximated on
  both tiers, exact on macOS, where the hard-deny tier holds inside it):
  the trust-handoff names are not kept out of that directory. Where
  `tmpdir` is the only rule that reaches the class, the class itself is
  exact; where another write rule reaches it, the class's own outcome
  (spawn snapshot on T1, unsupported on T2) covers the directory too, as
  before. A policy gains `accept: BTreeSet<Construct>`, the
  approximations it accepts by construct name (serialised in format
  version 2 as a list of names, written only when not empty; in the
  digest; listed in the plan's degradations, `explain` and every
  receipt). Presets v4 that declare `tmpdir` accept `grant-tmpdir` and
  nothing else; v1–v3 accept nothing (their content is unchanged).
  `Cage::new(&agent_readonly::v4(..))` builds on macOS, T1 and T2.
- Q: And a writable workspace on T2? → A: Unchanged: Landlock cannot
  deny inside a writable tree, so `agent_workspace` and `build` on T2
  stay a gap until the caller waives the class (`Cage::fit` with
  `Relax::waive`); on T1 they need the spawn snapshot. The quick start
  uses the read-only preset, so it needs neither. The gap now says so:
  a data class a write rule reaches on T2 names tier T1, narrower
  writable trees and the waiver.
- Q: What does a gap's hint name? → A: The exact fix. When every gap is
  a spawn-snapshot approximation, the hint is the full expression
  (`CageOptions::default().with_lower(LowerOptions::default().accept_spawn_snapshot())`);
  when only approximations remain, `LowerOptions::default()` with one
  `.allow(Construct::…)` per construct; otherwise the general hint.
  `accept_spawn_snapshot` also accepts `grant-tmpdir` (it is an
  approximation of the file system as it is at spawn: the directory is
  empty then), so callers of v1–v3 presets who accept the snapshot keep
  working.
- Q: Several descriptors? → A: `SpawnArgs::fds(impl IntoIterator<Item =
  BorrowedFd>)`, beside `fd`.
- Q: Reading the lowering options back? → A:
  `CageOptions::lower_options() -> &LowerOptions` (a getter; the
  builders stay the only way to set).
- Q: A prelude or re-export for the OS options? → A: Neither. The
  extension trait is the visible mark that a program uses an OS-only
  option, which is the point of the portable root; rustc already names
  the import when a method is called without it ("trait
  `CageOptionsExt` which provides `with_compile_limit` is implemented
  but not in scope; perhaps you want to import it: `use
  procage::macos::CageOptionsExt;`"), and the docs list both traits.
- Q: Bindings? → A: `Policy.accept` (Python, list of names; Node.js,
  read-only array), with stub and type declarations; a gap of
  `grant-tmpdir` names `allow=["grant-tmpdir"]` / `allow:
  ["grant-tmpdir"]` and the spawn snapshot as the options that accept it.

## User Scenarios & Testing *(mandatory)*

### User Story 1 - Run a command in a workspace and get everything back (Priority: P1)

A developer new to procage cages a build in a workspace and gets its
status, output, violations and receipt from one call, in the workspace,
without reading about grants, descriptors or handles.

**Why this priority**: it is the first program every user writes; today
it needs a handle, an empty `Grants`, a manual working directory and
four further calls, and the README version runs in the wrong directory.

**Independent Test**: the README quick start, copied verbatim into an
example, runs on every lane (macOS, Linux T1 and T2) and prints the
command's output. On Linux the one approximation it needs, the
trust-handoff names inside the run's own temporary directory, is
accepted by name in the preset (`accept: ["grant-tmpdir"]`) and listed
in the receipt.

**Acceptance Scenarios**:

1. **Given** `presets::agent_readonly::v4(&workspace)` and a command
   without a working directory, **When** `Cage::new(&policy)?.output(&mut
   cmd)` runs `pwd`, **Then** it prints the workspace, and the output
   holds the exit status, stdout, stderr, the violation record and the
   receipt.
2. **Given** the same policy and a command with `current_dir(other)`,
   **When** it runs, **Then** it runs in `other` (the command wins).
3. **Given** a policy built without a preset and without `workdir`,
   **When** a command without a working directory runs, **Then** it runs
   in the caller's directory, as today.
4. **Given** a command that starts a background descendant holding the
   output pipe open, **When** `output` is called, **Then** it returns
   once the child has exited, the descendant is ended with the run, and
   nothing hangs.
5. **Given** `Child::output_timeout(1 s)` and a command that sleeps 60 s,
   **When** it is called, **Then** it returns after about 1 s with
   `timed_out` set, and no process of the run is left.

---

### User Story 2 - The handle does what its methods say (Priority: P1)

A caller who holds a child handle calls `kill`, `wait` and `output` on it
and gets procage's behaviour: `kill` ends every process of the run.

**Why this priority**: `child.kill()` today silently kills only the
direct child; descendants keep running until the handle is dropped. That
is a lifetime surprise in a security library.

**Independent Test**: a child that forks a grandchild; `kill` on the
handle; no process of the run remains.

**Acceptance Scenarios**:

1. **Given** a running child with a descendant in another session,
   **When** `child.kill()` is called, **Then** the child and the
   descendant are gone when it returns, on macOS, T1 and T2.
2. **Given** a spawned child with piped stdio, **When** the caller takes
   stdin, writes, and calls `child.output()`, **Then** it gets the output,
   violations and receipt.
3. **Given** the tokio feature, **When** the same is done with
   `AsyncChild`, **Then** the same holds with `.await`.
4. **Given** code that needs a std API not covered, **When** it calls
   `as_std()`, **Then** it gets a shared reference only, through which
   the child cannot be waited for or killed.

---

### User Story 3 - Allowlisted network in four steps (Priority: P1)

A developer lets a caged build reach crates.io and nothing else by
naming the hosts in the policy: preset, workspace, allowed hosts, spawn.

**Why this priority**: today the same intent is split between the
policy's ports and an option's allowlist, the ports mean different things
per OS, and the receipt does not record which hosts were allowed.

**Independent Test**: on macOS and T1 (there with the spawn snapshot
accepted for a writable workspace), a caged `curl` reaches an allowed
host through the run's proxy and is refused another; the receipt and the
digest cover the allowlist.

**Acceptance Scenarios**:

1. **Given** `agent_workspace::v3(&ws)` with
   `net = Network::Proxy(Allowlist::new(["crates.io", "*.crates.io"])?)`,
   **When** the command fetches from `index.crates.io`, **Then** it
   succeeds through the run's proxy, and a fetch from another host is
   refused (and reported when the cage reports violations).
2. **Given** two policies that differ only in their allowlists, **When**
   their receipts are compared, **Then** their digests differ, and with
   the policy in the receipt both allowlists are readable.
3. **Given** any version-1 document, **When** it is read, **Then**
   reading fails with an error that names version 2 and points to the
   format reference (a hard cut: no version-1 reader).
4. **Given** `Network::Proxy` on T2, **When** a cage is built, **Then**
   it fails with the existing gap, as today.
5. **Given** the `proxy` feature turned off, **When** a cage of a proxy
   policy is built, **Then** it fails with an error naming the feature.

---

### User Story 4 - Errors say what happened and what to do (Priority: P2)

A caller who gets an error can tell whether the cage or this one run
failed, read every item of a multi-item error, and see the remedy.

**Why this priority**: setup errors (wrong policy, host cannot enforce)
and run errors (a grant path missing, a program not found) are handled in
different places; the remedy is the difference between a fix and an
issue report.

**Independent Test**: one snapshot test per variant of each public
error: one-line form, alternate form, hint.

**Acceptance Scenarios**:

1. **Given** a policy with three capability gaps, **When** the error is
   printed with `{:#}`, **Then** each gap is on its own line with what
   accepts or lifts it; with `{}` it is one line.
2. **Given** a cage built inside another sandbox, **When** the error's
   `hint()` is read, **Then** it says to build the cage in a process
   that is not sandboxed (for example outside the agent's own sandbox).
3. **Given** a profile over the compile limit, **When** `hint()` is
   read, **Then** it names the option that raises the limit and the
   policy constructs that add rules.
4. **Given** code matching on any public error enum, **When** a later
   release adds a variant, **Then** the code still compiles (every such
   enum is non-exhaustive).

---

### User Story 5 - One program builds on every OS (Priority: P2)

A consumer writes against the crate root and the same code builds on
macOS and Linux; an OS-only knob is visibly OS-only.

**Why this priority**: today portability is a list in the docs; one
call to an OS-only method breaks the other OS's build.

**Independent Test**: a test crate that imports only the crate root
builds and runs on every lane; calling an OS-only option needs the
extension trait in scope, behind the OS's `cfg`.

**Acceptance Scenarios**:

1. **Given** code that uses `procage::{Cage, CageOptions, SpawnArgs,
   Child, Output}`, **When** it is built on macOS and Linux, **Then** it
   compiles without `cfg`.
2. **Given** code that calls `with_tier`, **When** it is built on Linux
   with `procage::linux::CageOptionsExt` in scope, **Then** it compiles;
   without the import it does not.

---

### User Story 6 - Violations a program can act on (Priority: P2)

A harness decides what to do about a denial by its kind (read, write,
exec, connect, signal) without parsing kernel vocabulary, in Rust and in
the bindings.

**Why this priority**: the shape must be fixed before 1.0; the bindings
would otherwise change shape later.

**Independent Test**: caged probes that are denied a read, a write, an
exec, a connect and a signal yield violations of those kinds on each
OS where the denial is reported.

**Acceptance Scenarios**:

1. **Given** violation reporting on macOS, **When** a caged process is
   denied reading, writing and executing a file, connecting and
   signalling, **Then** the violations' kinds are `Read`, `Write`,
   `Exec`, `Connect`, `Signal`.
2. **Given** an operation outside those kinds (a service lookup),
   **When** it is denied, **Then** its kind is `Other` and `suggest`
   proposes no file rule for it.
3. **Given** Python and Node.js, **When** a violation is read, **Then** it
   has a `kind` string with the same value.

---

### User Story 7 - Every change is listed with its new form (Priority: P2)

A consumer of 0.8 finds each removed or renamed item in the changelog
with the form that replaces it; Python and Node.js change in the same
release. There are no aliases (a hard cut).

**Why this priority**: the release is breaking by design; a complete
list keeps its cost low without shims.

**Independent Test**: every before/after pair of the guide compiles
(after) as a doc test; the bindings' test suites pass on the new core.

**Acceptance Scenarios**:

1. **Given** the 0.8 portable-surface test, **When** it is ported with
   the guide only, **Then** it builds and passes.
2. **Given** the bindings, **When** they are released with the core,
   **Then** their public calls are unchanged except where the guide says,
   and violations have `kind`, errors have `hint`.

### Edge Cases

- **`workdir` not readable under the policy** (a policy edited after the
  preset): building the cage fails with a policy error that names the
  directory and says the policy does not grant it, not a bare `EACCES`
  at some later spawn.
- **`workdir` that does not exist at spawn**: the spawn fails before
  forking with an error naming it.
- **`Cage::exec` with a `workdir`**: the helper changes to it before the
  exec when the command names no directory, as a spawn does.
- **A caller's own proxy**: `Network::Loopback` with the port (macOS);
  a gap on Linux as today. The changelog shows it.
- **An empty allowlist**: cannot be built (`Allowlist::new` needs at
  least one entry), as today.
- **Both proxy variables set by the caller on the command**: procage's
  values win for the run's proxy (the child must reach the run's
  listeners, nothing else); documented.
- **A relative program path (`./build.sh`) with a `workdir`**: it
  names the file in the directory the run starts in, the same file for
  the exec allowance (`Exec::Never`, `Exec::Program`) and for the exec;
  std leaves the case platform-specific, so procage resolves it itself.
- **A child that writes more than the output limit**: the rest is
  drained and dropped, the child is not blocked, `truncated` is set.
- **`output` with stdin piped and not written**: the child's stdin is
  closed before waiting, as std's `wait_with_output` does.
- **`output_timeout` racing the child's exit**: if the child exited, the
  status is returned and `timed_out` is false.
- **`as_std()` after the run ended**: still valid; the std child is the
  reaped one.
- **`detach`**: unchanged: gives up lifetime control and returns the std
  child.
- **A version-2 document read by 0.8**: refused (unknown version), as the
  format promises.
- **Violation kinds on Linux**: Landlock file denials are not reported
  (unchanged); reported syscalls map to `Connect`, `Signal`, `Exec` or
  `Other`.
- **Removed names** (`kill_all`, `procage::native`, `Grants`): no
  aliases; the compiler names each, the changelog its replacement.

## Requirements *(mandatory)*

### Functional Requirements

- **FR-001**: `Cage::output(&mut Command)` MUST run the command caged to
  its end with stdout and stderr piped and a null stdin, and return
  `Output { status, stdout, stderr, violations, receipt, timed_out,
  truncated }`.
- **FR-002**: `Child` and `AsyncChild` MUST NOT implement `Deref` or
  `DerefMut`. They MUST offer `wait`, `try_wait`, `wait_timeout`, `id`,
  `take_stdin`, `take_stdout`, `take_stderr`, `kill`, `output`,
  `output_timeout`, `as_std` (shared reference only) and the existing
  run methods; `kill` MUST end every process of the run.
- **FR-003**: `output` and `output_timeout` MUST return once the child
  has exited (or the timeout passed), end the run, and then collect what
  remains in the pipes; a descendant holding a pipe MUST NOT make them
  hang.
- **FR-004**: `output` and `output_timeout` MUST keep at most the
  cage's output limit per stream (default 64 MiB), drain and drop the
  rest, and report `truncated`.
- **FR-005**: `Policy` MUST gain `workdir: Option<AbsPath>`; every
  preset that takes a workspace MUST set it to the workspace; a spawn or
  exec whose command names no working directory MUST start in it; a
  directory on the command MUST win; `workdir` MUST NOT give access. A
  program named by a relative path with a `/` MUST be resolved against
  the directory the run starts in, for the program allowance and for the
  exec alike.
- **FR-006**: The spawning calls MUST be `spawn`, `spawn_with`,
  `output`, `exec`, `exec_session`, and with feature `tokio` `spawn_async`
  and `spawn_async_with`; queries `explain` and `explain_with`.
  `SpawnArgs` MUST carry grants and descriptors and replace `Grants`.
- **FR-007**: `Network::Proxy` MUST hold the allowlist and nothing else;
  every run of such a policy MUST get its own proxy serving HTTP and
  SOCKS5 on fresh loopback ports, with the proxy variables set;
  `CageOptions` MUST NOT carry an allowlist or ports.
- **FR-008**: The host parser and `Allowlist` MUST live in
  `procage-policy` (`no_std` + `alloc`, no new dependency) and be the
  only parser `procage-proxy` uses.
- **FR-009**: The serialised format MUST write and read version 2 only;
  a document of any other version (version 1 included) MUST be refused
  with an error that names the version it read and, for version 1, names
  version 2 and the format reference; an optional top-level `"$schema"`
  string MUST be accepted and ignored and never written; the policy
  digest and the receipt MUST cover the allowlist and `workdir`.
- **FR-010**: The `proxy` feature MUST be on by default; a proxy policy
  without it MUST fail to build a cage with an error naming the feature.
- **FR-011**: Errors MUST be split into `CageError` (building a cage,
  fitting, explaining) and `SpawnError` (spawning, output, exec), at the
  crate root, with the same variants on every OS.
- **FR-012**: Every public error enum and every public enum a later
  release may extend MUST be `#[non_exhaustive]`; an enum left exhaustive
  MUST say why in its docs.
- **FR-013**: Every error MUST offer `hint()`; `AlreadySandboxed`,
  `Compile`, `LimitExceeded`, gaps, `Unsupported` and grant errors MUST
  have one. The alternate form (`{:#}`) MUST print one item per line and
  the hint; the plain form MUST stay one line.
- **FR-014**: Each public error variant MUST have a snapshot test of its
  plain form, alternate form and hint.
- **FR-015**: `procage-policy` MUST gain an optional `std` feature with
  `AbsPath: TryFrom<&Path>` and `TryFrom<PathBuf>`; its `no_std` build
  MUST stay as it is. `FsRule::tree(Access, AbsPath)` and
  `FsRule::file(Access, AbsPath)` MUST exist.
- **FR-016**: The crate root MUST export the portable surface
  (`Cage`, `CageOptions`, `Child`, `AsyncChild`, `Output`, `SpawnArgs`,
  `CageError`, `SpawnError`) with only methods every OS has; OS-only
  options and queries MUST be on extension traits in `procage::macos` and
  `procage::linux`; `procage::native` MUST be removed. A test using only
  the root MUST build and run on every CI lane.
- **FR-017**: `Violation` MUST gain `kind: ViolationKind` (`Read`,
  `Write`, `Exec`, `Connect`, `Signal`, `Other`, non-exhaustive);
  `suggest` MUST decide by `kind`; the bindings MUST expose `kind` as a
  lower-case string documented as open.
- **FR-018**: Four scenario examples (agent tool with violations,
  `suggest` and respawn; proxy fetch; tokio stream; MCP server over
  stdio) and the README quick start, as an example of its own and
  verbatim, MUST build on every lane and run where the lane can.
- **FR-019**: The changelog MUST list every removed or renamed public
  item with its replacement; the documentation shows only the new API,
  every example compiled as a doc test.
- **FR-020**: The Python and Node.js bindings MUST adapt in the same
  release: `workdir` from the policy, `kind` on violations, `hint` on
  errors, and the version-2 format; their other public calls stay.
- **FR-021**: What works stays: struct literals, frozen presets (their
  rules unchanged; only `workdir` is added, and presets v4, not yet
  released, also `accept`), typed gaps, `Cage::fit`, `explain`,
  receipts, the escape suite results.
- **FR-022**: A policy MUST carry `accept`, the approximations it
  accepts by construct name: honoured by lowering like
  `LowerOptions::allow_degrade`, written in format version 2 (a list of
  names, only when not empty; an unknown name refused), part of the
  digest, and each accepted approximation listed in the plan, `explain`
  and the receipt. An `Unsupported` gap MUST NOT be accepted by it.
- **FR-023**: On Linux the reserved `tmpdir` grant MUST be lowered as the
  construct `grant-tmpdir` (approximated on T1 and T2, exact on macOS)
  where it is the only rule that reaches a class with names in any
  directory; the class itself is then exact. Presets v4 that declare
  `tmpdir` MUST accept `grant-tmpdir` and nothing else; presets v1–v3
  MUST accept nothing. The T2 spawn MUST NOT refuse the `tmpdir`
  binding for reaching a class. `LowerOptions::accept_spawn_snapshot`
  MUST accept `grant-tmpdir` too. The README quick start MUST run on the
  Linux CI lanes, and a caged Linux test MUST show a trust-handoff name
  refused in and outside the workspace, written inside `TMPDIR`, and the
  receipt listing `grant-tmpdir`.
- **FR-024**: A capability-gap error's hint MUST name the exact option
  when one option accepts every gap (the spawn snapshot in full; or each
  construct for `LowerOptions::allow`); a data class a write rule
  reaches on T2 MUST name tier T1, narrower writable trees and the
  waiver. `SpawnArgs::fds` and `CageOptions::lower_options` MUST exist;
  the bindings MUST expose `Policy.accept`.

### Key Entities

- **Output**: a finished run: exit status, stdout and stderr bytes, the
  violation record, the receipt, whether it timed out and whether output
  was cut at the limit.
- **SpawnArgs**: what one spawn adds to the cage: grant bindings and the
  descriptors handed to the child.
- **Allowlist**: the hosts and address ranges a proxied run may reach;
  part of the policy, its digest and its receipt.
- **Workdir**: the directory a run starts in when the command names
  none; a starting point, not a permission.
- **ViolationKind**: what a denial was about, in procage's words.
- **CageError / SpawnError**: why no cage was built, and why no run
  started; each with a hint.

<!-- threatspec:begin -->
### Security Requirements *(managed by ThreatSpec — edit threat-model.yaml)*

- **SR-001** (P1): Child and AsyncChild MUST NOT expose mutable access to the underlying std or tokio child, and their kill MUST end every process of the run.
  - Mitigates: `threat.handle-kill-spares-descendants` via `mitigation.handle-owns-lifetime`
  - Given a running child that started a descendant in a session of its own, on macOS, T1 and T2, when the caller calls child.kill() (and, with tokio, awaits AsyncChild::kill), then neither the child nor the descendant is running when it returns
  - Given a compile-fail test that calls kill or wait through as_std(), when it is compiled, then it fails to compile: as_std gives a shared reference only
- **SR-002** (P1): output and output_timeout MUST return once the child has exited or the timeout passed, MUST end the run before draining, and MUST keep at most the output limit per stream.
  - Mitigates: `threat.output-blocked-by-descendant`, `threat.output-memory-exhaustion` via `mitigation.bounded-output`
  - Given a caged shell that starts a background sleeper holding stdout and exits, when Cage::output runs it, then it returns within 1 s of the shell's exit and no process of the run remains
  - Given a caged program that writes 256 MiB to stdout with an output limit of 1 MiB, when Cage::output runs it, then stdout holds 1 MiB, truncated is set, the program exits normally and the caller's memory grows by less than 8 MiB
  - Given output_timeout of 1 s and a caged sleep of 60 s, when it is called, then it returns after about 1 s with timed_out set and no process of the run remains
- **SR-003** (P1): A program named by a relative path with a slash MUST be resolved once, against the directory the run starts in, and the exec allowance and the exec MUST use that same file.
  - Mitigates: `threat.relative-program-two-files` via `mitigation.resolve-in-run-dir`
  - Given Exec::Never, a policy workdir W holding ./tool, and a different ./tool in the caller's directory, when ./tool is spawned without a command directory, then the file in W runs, and executing the caller's ./tool from the run is refused
  - Given the same with current_dir(D) set on the command, when ./tool is spawned, then the file in D runs
- **SR-004** (P1): A policy document of any version other than 2 MUST be refused (version 1 with an error that names version 2 and the format reference), unknown fields MUST be refused, and the only extra key read MUST be an optional top-level $schema string, which MUST be ignored and never written.
  - Mitigates: `threat.v1-proxy-reads-wider` via `mitigation.versioned-read-fails-closed`
  - Given a version-1 document, with or without net proxy ports, when it is read, then reading fails with an error that names version 2 and the format reference, and no policy is returned
  - Given a version-2 document with an unknown field, or a document of version 3, when it is read, then reading fails
  - Given a version-2 document with a top-level $schema string, when it is read and written back, then it reads as without the key, and the written form has no $schema and the same digest
- **SR-005** (P1): The moved host parser and allowlist MUST accept and reject exactly the inputs the 0.8 parser did, and the proxy MUST use no other parser.
  - Mitigates: `threat.moved-parser-diverges` via `mitigation.parser-vectors-and-fuzz`
  - Given the 0.8 parser's test vectors and a differential fuzz run of old against new parser for at least 10 million inputs, when they run, then every input gets the same result from both
  - Given an allowlist entry for all hosts (a bare wildcard or 0.0.0.0/0), when Allowlist::new is called, then it fails, as in 0.8
- **SR-006** (P2): The policy digest MUST cover the allowlist and workdir, and a receipt holding the policy MUST show both.
  - Mitigates: `threat.allowlist-absent-from-receipt` via `mitigation.allowlist-in-policy`
  - Given two policies that differ only in one allowlist entry, or only in workdir, when their runs' receipts are compared, then the digests differ, and with the policy in the receipt the entries are readable
- **SR-007** (P1): A policy with a proxy network MUST fail to build a cage when the proxy feature is off, and CI MUST build and test procage with and without each feature.
  - Mitigates: `threat.proxy-feature-off-weakens` via `mitigation.proxy-feature-fails-closed`
  - Given procage built without default features and a policy with Network::Proxy, when a cage is built, then it fails with an error that names the proxy feature, and no child runs
  - Given the CI feature matrix, when it runs, then every combination of the tokio and proxy features builds and passes its tests
- **SR-008** (P2): Each reported operation MUST map to a violation kind through one table per OS, anything unlisted MUST be Other, and suggest MUST NOT propose more access than the kind names, nor any file rule for Other.
  - Mitigates: `threat.kind-misclassified-widens` via `mitigation.kind-table`
  - Given violation reporting on macOS and caged probes denied a read, a write, an exec, a connect and a signal, when the violations are read, then their kinds are Read, Write, Exec, Connect and Signal
  - Given a denied service lookup or an operation missing from the table, when suggest is asked, then the kind is Other and no file rule is proposed
  - Given a denied write, when suggest is asked, then it proposes write access to that path only, never a broader tree than 0.8 proposed
- **SR-009** (P2): A hint that lifts a protection MUST say so in its text and MUST name a narrower alternative first where one exists.
  - Mitigates: `threat.hint-lifts-protection` via `mitigation.hints-mark-lifting`
  - Given every public error variant, when its plain form, alternate form and hint are rendered, then each matches its reviewed snapshot, and every hint that waives a class or accepts an approximation says that it lifts a protection
- **SR-010** (P2): The agent-tool example MUST NOT apply a suggestion that lifts a protection.
  - Mitigates: `threat.example-applies-lifting-suggestion` via `mitigation.examples-never-lift`
  - Given the agent-tool example run in CI against a command denied a hard-deny path and a plain path, when it respawns, then only the plain path is added, the hard-deny suggestion is printed and not applied, and the second run is still denied the hard-deny path
- **SR-011** (P2): A policy's workdir MUST NOT give access: a workdir that no read, write or exec rule of the policy covers, or that a hide rule covers, MUST make building a cage fail with a policy error that names it.
  - Mitigates: `threat.workdir-grants-access` via `mitigation.workdir-is-no-access`
  - Given a policy whose workdir is outside every rule, when a cage is built, then it fails with a policy error naming the directory, and no child runs
  - Given a preset policy with its workspace as workdir and a command without a directory, when it runs pwd, then it prints the workspace, and a read outside the policy's rules is still denied
- **SR-012** (P1): A policy's accept set MUST accept only approximations it names by construct, never an unsupported gap; on Linux the tmpdir grant MUST be lowered as grant-tmpdir only where it is the only rule that reaches a class with names in any directory, so its acceptance never covers another rule; presets v4 MUST accept grant-tmpdir and nothing else and presets v1-v3 nothing; every accepted approximation MUST appear in the plan's degradations and the run's receipt, and accept MUST be part of the policy digest.
  - Mitigates: `threat.accept-spreads` via `mitigation.narrow-named-acceptance`
  - Given agent_readonly::v4 on Linux T1 and T2, when it is lowered without options, then the plan has exactly one degradation, grant-tmpdir, and on macOS none
  - Given agent_workspace::v4 on Linux, when it is lowered without options, then trust-handoff is a gap (approximation on T1, unsupported on T2) and grant-tmpdir is not recorded
  - Given agent_readonly::v4 with its accept set cleared, when it is lowered on Linux, then the only gap is grant-tmpdir, whose message names accept, the spawn snapshot and allow
  - Given the presets of every version, when their accept sets are read, then v4 presets with tmpdir hold exactly grant-tmpdir and v1-v3 presets hold nothing
  - Given a policy with and one without an accept entry, when both are written in format version 2, then only the first has an accept key, and their digests differ
<!-- threatspec:end -->

## Success Criteria *(mandatory)*

### Measurable Outcomes

- **SC-001**: The README quick start (policy, cage, run, print) is at
  most 6 lines of Rust, builds verbatim on every lane, runs on every lane
  (macOS, Linux T1 and T2) without an option, and runs in the workspace;
  the receipt of a Linux run lists the one approximation the preset
  accepts (`grant-tmpdir`).
- **SC-002**: "Build a project in a workspace with crates.io access"
  takes 4 ideas (preset, workspace, allowed hosts, run) and at most 8
  lines, on macOS and T1. (On T1 the writable workspace also needs the spawn
  snapshot accepted: one more line.)
- **SC-003**: The common spawn needs 0 placeholder arguments (no empty
  grants); spawning calls drop from 8 to 7, and none takes an argument
  it cannot use.
- **SC-004**: 100 % of public error variants have a snapshot test and a
  hint test; 100 % of public error enums are non-exhaustive.
- **SC-005**: 0 lines of `cfg` in the portable test; it builds and
  passes on every lane.
- **SC-006**: 0 caged processes remain after `kill` and after
  `output_timeout`, in the lifetime tests on macOS, T1 and T2.
- **SC-007**: A cached-cage `output` of `/usr/bin/true` costs no more
  than 0.2 ms over `spawn` + `wait` (median, 300 runs), and the spawn
  benchmarks do not regress by more than 5 %.
- **SC-008**: Every removed or renamed public item of 0.8 (per
  `cargo public-api` diff) appears in the changelog with its replacement.

## Assumptions

- One breaking minor release (0.10.0) before 1.0, as a hard cut: no
  aliases, no old-format reader (decided 2026-12-18).
- `Command::get_current_dir` (std, stable since 1.57) tells whether a
  command names a working directory.
- Serving both proxy protocols per run costs one more loopback listener
  and no more reach: both are decided by the same allowlist.
- Record 057 (binding parity) builds the bindings' proxy on the policy's
  allowlist defined here, so no binding needs an allowlist option of its
  own.
- No new external dependency: the output collection uses the threads or
  polling std and tokio already offer; the allowlist moves without
  adding one.
