# Implementation Plan: The API that 1.0 freezes

**Branch**: `055-api-1` (local planning; commits on `main`) | **Date**: 2026-12-18 | **Spec**: [spec.md](spec.md)

## Summary

(Amendment: `Policy::accept` and the construct `grant-tmpdir` let the
quick start run on Linux; exact-option gap hints; `SpawnArgs::fds`;
`CageOptions::lower_options`. See decisions 12–14.)

One breaking change of the public surface of `procage`, `procage-policy`
and `procage-proxy`, with both bindings adapted in the same change, as a
hard cut: no aliases, no shims, no reader for the old policy format.

1. **A portable crate root.** `procage::{Cage, CageOptions, Child,
   AsyncChild, Output, SpawnArgs, CageError, SpawnError, Unsupported,
   GrantError, Step, end_session, TMPDIR_GRANT}`; OS-only knobs and
   queries on extension traits in `procage::macos` and `procage::linux`.
   `procage::native`, `Grants` and the `_with_fds` calls are gone.
2. **A handle without `Deref`** whose `kill` ends the run, with `wait`,
   `wait_timeout`, `take_stdout`, … and a one-shot `output` that returns
   status, bytes, violations and receipt, bounded per stream.
3. **`Policy::workdir`**, set by every preset that takes a workspace,
   used when the command names no directory.
4. **The allowlist in the policy**: `Network::Proxy(Allowlist)`; the host
   parser and `Allowlist` move into `procage-policy` (`no_std`,
   `core::net`); each proxied run serves HTTP and SOCKS5; `proxy` is a
   default feature.
5. **Policy format version 2** only.
6. **Errors by phase** with `hint()` and an alternate multi-line form;
   every public enum that may grow is `#[non_exhaustive]`.
7. **`ViolationKind`** from one table per OS; `suggest` decides by it.
8. **Helpers**: `AbsPath: TryFrom<&Path | PathBuf>` (feature `std` of
   `procage-policy`), `FsRule::tree`, `FsRule::file`.
9. **Five examples** (the README quick start and four scenarios), built
   and run by `just ci`.

## Technical Context

**Language/Version**: Rust 1.99 (edition 2024); Python 3.10+ (PyO3), Node.js 20+ (napi-rs)
**Primary Dependencies**: `libc`, `serde`, `serde_json`, `sha2`, optional `tokio` (gains its `time` and `io-util` features: same crate); no new crate
**Storage**: N/A
**Testing**: `cargo test` (macOS: lib, `spawn_macos`, `escape_macos`, `proxy`, `tokio`, new `portable`, `output`), Docker T1/T2 lanes, `just python`, `just node`, `just bench`, fuzz target `host` (through the re-export), `cargo semver-checks`
**Target Platform**: macOS 26 and 27 (arm64), Linux ≥ 5.13 (T1, T2)
**Project Type**: library (+ Python and Node.js bindings)
**Performance Goals**: SC-007 (`output` ≤ 0.2 ms over `spawn` + `wait`; no spawn benchmark regresses > 5 %)
**Constraints**: constitution IV (child sequence unchanged; new `unsafe` only in `sys`); `procage-policy` stays `no_std` + `alloc`; no new dependency
**Scale/Scope**: every crate, every test, bench, example and fuzz target that uses the API; both bindings; all docs

## Design

### 1. Crate layout and the portable root — `lib.rs`, `error.rs`, `options.rs`, `args.rs`, `handle.rs` (new)

- The backends stay `procage::macos` and `procage::linux` (their `sys`
  modules keep their paths, which the constitution names). `Cage` and
  `Child` are defined in private submodules of the backend and re-exported
  at the root only (`pub` in a `pub(crate)` module), so
  `procage::macos::Cage` does not exist and the root is the one path.
- `CageOptions` is one struct at the root (`options.rs`) with private
  fields, per-OS fields under `cfg`. Portable builders: `with_lower`,
  `with_violations`, `with_link_audit`, `with_link_exemption`,
  `with_handoff_audit`, `with_walk_limit`, `with_policy_in_receipt`,
  `with_output_limit`; with feature `proxy`, `with_proxy_limits` and
  `with_proxy_resolver`.
- Extension traits, sealed (a private supertrait), implemented for the
  root types only: `macos::{CageOptionsExt (with_compile_limit), CageExt
  (plan, rewrites, compiled)}`, `linux::{CageOptionsExt (with_tier,
  with_home, with_runtime_dir, with_landlock_abi), CageExt (plan, tier,
  landlock_abi)}`. The inherent methods they replace become `pub(crate)`.
- `procage::macos` keeps `probe`, `ApplyMethod`, `is_sandboxed`,
  `PathRewrite`; `procage::linux` keeps `probe`, `Probe`,
  `BACKEND_MAX_ABI`. `end_session` and `TMPDIR_GRANT` move to the root
  (both OSes have them).
- `SpawnArgs<'fd>` (`args.rs`): `grant(name, path)` and `fd(BorrowedFd)`,
  by value, `Clone + Default`; replaces `Grants` and every `fds` slice.

### 2. Errors — `error.rs` (new)

- One definition of `CageError`, `SpawnError`, `Unsupported`,
  `GrantError` and `Step`, each `#[non_exhaustive]`, the union of both
  OSes' variants; a variant one OS never builds says so in its docs.
  `NoRuntime` exists without the `tokio` feature too (never built then),
  so a match does not need `cfg`.
- `CageError`: `AlreadySandboxed`, `Unsupported`, `Lower(LowerError)`,
  `Path { path, error }`, `CaseSensitive { path }`, `Compile { message }`,
  `LimitExceeded { limit, rules }`, `Grant` (from `explain_with`),
  `Explain`, `ProxyFeature`, `Io`.
- `SpawnError`: `AlreadySandboxed` (a sandbox applied to the caller
  after the cage was made), `Unsupported`, `Path`, `Compile` (a slot
  profile), `Grant`, `Fd`, `Tmpdir`, `Workdir { path, error }`, `Walk`,
  `MountMoved`, `Apply { step, errno }`, `Io`, `Script`, `Interpreter`,
  `HardLinks`, `GroupLeader`, `Gaps` (a socket that appeared after the
  cage was made, Linux T2), `NoRuntime`.
- Shared helpers return the inner type (`Unsupported`, a compile
  message), and each caller wraps it in its phase's variant: no
  conversion between the two public enums.
- `hint(&self) -> Option<String>`; `Display`: `{}` one line (gaps joined
  with `; `), `{:#}` the message, one line per item (gap, policy error,
  hard link) and `hint: …`. A hint that lifts a protection (waiving,
  accepting an approximation, `fit`) says `(lifts a protection)` and
  names the narrower remedy first (SR-009).
- `LowerError` (policy crate) gains `#[non_exhaustive]` and the same
  alternate form; `CapabilityGap` already displays with its lift.

### 3. The handle — `handle.rs` (new), `macos/child.rs`, `linux/child.rs`, `async_child.rs`

- `Deref`/`DerefMut` removed. The backend `Child` keeps the run logic
  (`signal`, `end`, `violations`, `receipt`, …); one shared
  `impl Child` in `handle.rs` adds the std-facing methods: `id`, `wait`,
  `try_wait`, `wait_timeout`, `take_stdin`/`take_stdout`/`take_stderr`,
  `kill` (the old `kill_all`), `output`, `output_timeout`, `as_std`
  (shared reference).
- `wait_timeout`: `try_wait`, then a kernel wait with a deadline, no
  thread and no polling: macOS `kqueue` `EVFILT_PROC`/`NOTE_EXIT`,
  Linux `poll` on the child's pidfd (a bounded back-off of `try_wait`
  where the probe found pidfds refused). Both in `sys`, both before
  reaping (the reap is `try_wait`).
- `output(self)` / `output_timeout(self, d)`: the child's stdin is
  closed; stdout and stderr (when piped) are read by two threads into
  buffers that keep at most the cage's output limit and drain the rest
  (`truncated`); the calling thread waits for the child (or the
  deadline, then `kill`), ends the run (`receipt`, which kills what is
  left), reads the complete violation record, then joins the readers
  with a 2 s bound (a process outside the run's reach, possible only
  with `Lifetime::Tree` on Linux, could hold a pipe; what was read is
  returned). `timed_out` is true only when the child was still running
  when killed.
- `Cage::output(&mut cmd)`: stdin null, stdout and stderr piped, spawn,
  `Child::output`.
- `AsyncChild`: the same methods; `wait`, `wait_timeout`, `kill`,
  `output`, `output_timeout` are `async` (`tokio::time::timeout`, reader
  tasks); `as_std() -> &tokio::process::Child`. `kill_all` removed.

### 4. Working directory — `policy.rs`, `presets.rs`, both backends

- `Policy::workdir: Option<AbsPath>`; presets `agent_readonly`,
  `agent_workspace` and `build`, every version, set it to the workspace
  (their rules are unchanged; the SBPL fixtures do not move).
- `Policy::validate`: a `workdir` that no read, write or exec rule
  (literal or subpath) covers, or that a hide rule covers, is
  `PolicyError::Workdir` — the cage is refused when it is made, naming
  the directory, before any spawn can fail with a bare `EACCES`.
- At spawn and exec, when `Command::get_current_dir()` is `None`, the
  cage sets the policy's `workdir` on the command (as it sets `TMPDIR`
  and the proxy variables); a missing directory fails before the fork
  (`SpawnError::Workdir`). This happens before the program is found, so
  `./tool` is resolved against the run's directory for the allowance and
  the exec alike (SR-003); `find_program` already joins a relative
  program with slash to the command's directory.

### 5. The allowlist in the policy — `procage-policy/src/net.rs` (new), `procage-proxy`, `proxied.rs`

- `host.rs`, `allow.rs` and `addr.rs` move to `procage_policy::net`
  (`Host`, `HostError`, `Allowlist`, `AllowlistError`, `is_public`), on
  `core::net`, `core::fmt`, `core::error`. `Allowlist` keeps its entries
  in order (`Vec<Entry>`, an entry a name, a wildcard suffix or a range)
  and gains `PartialEq`, `Eq`, `Hash`, `entries()` and `Display` per
  entry in canonical form (lower case, ranges `addr/prefix`, IPv6 in
  brackets); serde writes the entries as strings and reads them through
  `Allowlist::new` (an empty list fails).
- `procage-proxy` depends on `procage-policy` (no features) and
  re-exports these items; its own copies are deleted, so there is one
  parser (SR-005). The fuzz target `host` stays in the proxy crate's
  fuzz package (it reaches the parser through the re-export, beside the
  proxy's request fuzzing); a differential test runs the frozen 0.8
  parser against the moved one.
- `Network::Proxy(Allowlist)`. Lowering: macOS allows outbound
  connections to both proxy parameters (HTTP and SOCKS5); Linux T1 opens
  ports 3128 (HTTP) and 1080 (SOCKS5) inside the run's own network
  namespace (`linux::PROXY_HTTP_PORT`, `PROXY_SOCKS_PORT`), T2 is a gap
  as before. `PolicyError::EmptyProxy` is removed.
- The cage builds its `procage_proxy::Proxy` from the policy's allowlist
  plus the options' limits and resolver. Feature `proxy` off: a proxy
  policy fails with `CageError::ProxyFeature` (SR-007).
- `proxied::set_env` sets `HTTP_PROXY`/`HTTPS_PROXY` to the HTTP
  listener and `ALL_PROXY` to `socks5h://` on the SOCKS5 listener, and
  removes `NO_PROXY`: the run's values win over the command's.

### 6. Format version 2 — `format.rs`

- Writes `"version": 2` and the new fields (`workdir`, `net: {"proxy":
  [entries]}`); reads version 2 only. Any other version is refused;
  version 1 with: "policy format version 1 is not read: rewrite the
  document as version 2 (see the policy format reference)".
- An optional top-level `"$schema"` string is accepted and ignored, and
  never written (editors validate against the JSON Schema; the digest
  is over the written form, so it does not move).
- The digest and the receipt cover the allowlist and `workdir` through
  the serialised policy (SR-006).

### 7. Violation kinds — `violation.rs`, `suggest.rs`

- `ViolationKind { Read, Write, Exec, Connect, Signal, Other }`,
  `#[non_exhaustive]`, `as_str()` (`"read"`, …), `Display`.
- Two tables, both compiled on both OSes and unit-tested: macOS
  operations (`file-read*` → Read; `file-write*` → Write;
  `process-exec*`, `file-map-executable` → Exec; `network-outbound`,
  `network-bind` → Connect; `signal` → Signal) and Linux system calls
  (`execve`, `execveat` → Exec; `connect`, `socket`, `bind`, `sendto`,
  `sendmsg` → Connect; `kill`, `tkill`, `tgkill`, `pidfd_send_signal`,
  `rt_sigqueueinfo` → Signal; `truncate`, `ftruncate`, `open*` with
  `O_TRUNC` → Write); everything else Other. The proxy's refusals are
  Connect.
- `suggest` decides by kind: Read/Write/Exec give a literal rule with
  that access only, Connect a Unix socket path (macOS), Signal the wider
  signal setting, Other nothing.

### 8. Non-exhaustive audit

Errors (`PolicyError`, `PathError`, `GlobError`, `EscapeError`,
`TargetError`, `LowerError`, `ExplainError`, `NameError`) and enums a
later release may extend (`FsTarget`, `Exec`, `Signals`, `Lifetime`,
`EnvPolicy`, `Tty`, `Tier`, `Target`, `Plan`, `Outcome`, `GapKind`,
`Op`, `Decision`, `Decider`, `Change`, `NameKind`, seatbelt `Filter`,
linux `Condition`, `Action`, `Mount`, `RuleTarget`, `LinuxNetwork`,
proxy `Protocol`, `ApplyMethod`, `ReceiptPath`, diff `PathSet`) gain
`#[non_exhaustive]`. Closed, documented why: `Access` (the five kinds
are the model), `Ports` (any or a list), `Host` (a name or an address),
seatbelt `Effect` (allow or deny), diff `Direction`.

### 9. Examples and CI — `crates/procage/examples/`, `justfile`, CI

- `quickstart.rs` (the README block, verbatim), `agent_tool.rs`
  (violations, `suggest`, respawn with non-weakening suggestions only),
  `proxy_fetch.rs` (one allowed host, one refused; needs network),
  `tokio_stream.rs` (`required-features = ["tokio"]`), `mcp_server.rs`
  (a JSON-RPC 2.0 loop over stdio with one `run` tool, `serde_json`
  which is already a dependency).
- `just examples` runs quickstart, agent_tool, tokio_stream and
  mcp_server (with a scripted request); `proxy_fetch` needs the network
  and runs by hand. `just readme` checks that the README's quick start
  equals `examples/quickstart.rs` between markers. Both join `ci` and the
  macOS lanes; the Linux lanes build the examples and run the quick
  start (amendment).
- `lint` builds every example (all targets).

### 10. Bindings — `bindings/python`, `bindings/nodejs`

- Port to the root API; the workspace is the policy's `workdir`
  (`Policy.workspace` reads it); violations gain `kind`; errors gain
  `hint` (Python: an attribute on the exception; Node.js: a property on
  the `Error`); policy JSON version 2 only; stubs and READMEs updated.
  Other calls keep their shape.

### 11. Semver gate

`cargo semver-checks` compares with the last published 0.8.0 and would
call this release major. The version stays 0.8.0 until the release
commit; the gate passes `--release-type major`, the tool's name for the
0.8 → 0.9 bump of a 0.x crate (its `minor` means 0.8.1), which allows
breaking changes and keeps listing what changed.

## Child call sequence (principle IV)

Unchanged: the working directory is set on the command, and std changes
to it before our pre-exec hook, as for any command with `current_dir`.
`kqueue`, `kevent` and `poll` run in the parent.

## Constitution Check

| Principle | Check | Status |
|---|---|---|
| I. Fail closed | a policy's `accept` is the caller's consent by construct name, in the policy the caller chose (document, digest, plan, `explain`, every receipt); presets v4 state theirs (`grant-tmpdir`) in their docs and data, and an unsupported gap is never accepted; a proxy policy without the feature, an unknown or old format version, an unknown field, an empty allowlist, a `workdir` the policy does not grant: typed errors; `output` never buffers past its limit; a timeout ends the whole run | PASS |
| II. Types | `Allowlist` and `ViolationKind` are types; the allowlist joins the policy and its digest; no string parsing in `suggest` | PASS |
| III. Kernel oracle | `agent_readonly::v4` on T1 and T2 refuses a trust-handoff name in and outside the workspace and writes one in `TMPDIR`, its receipt lists `grant-tmpdir` (escape_linux); lifetime after `kill` and `output_timeout`, the workdir and relative-program canaries, violation kinds and the proxy fetch run caged on macOS, T1 and T2 | PASS |
| IV. fork/exec, unsafe | child sequence unchanged; new `unsafe` (`kqueue`/`kevent`, `poll`) only in `macos::sys` and `linux::sys`, with `SAFETY:` | PASS |
| V. Hygiene | `output` gives the child a null stdin; descriptors and environment rules unchanged | PASS |
| VI. Private interfaces | none added | PASS |
| VII. Library | no new global state; the readers of `output` are per call; tokio stays behind its feature; `proxy` is a default feature without dependencies that starts threads only for a proxy policy | PASS |

## Decisions (implementation)

1. **Root types defined in the backends.** `Cage` and `Child` stay in
   `macos`/`linux` (one implementation each), re-exported only at the
   root; the `sys` paths the constitution names do not move.
2. **One `CageOptions`.** Private fields and builders; OS-only builders
   on sealed extension traits. One getter, `lower_options()` (amendment);
   the builders stay the only setters.
3. **The working directory is set on the command**, as `TMPDIR` and the
   proxy variables are: no new step in the child sequence, and the same
   file for the allowance and the exec.
4. **`workdir` is checked when the cage is made**, not at each spawn: a
   policy that does not grant reading its own `workdir` is a policy
   error (`PolicyError::Workdir`), named once and early. A directory
   readable only through the base profile is refused too: the rule must
   be the policy's own (simple, and what every preset does).
5. **Both proxy protocols per run, fixed ports inside the Linux
   namespace.** Inside the run's own network namespace the ports cannot
   collide, so 3128 and 1080 are used; macOS binds fresh loopback ports
   per listener slot as before.
6. **`"$schema"` accepted and ignored** at the top level of a policy
   document: it costs nothing, lets editors validate files against the
   JSON Schema, and is never written, so digests are unchanged.
7. **Five examples.** The quick start is its own example so it stays
   six lines and verbatim; the four scenario examples are separate.
8. **`wait_timeout` by kernel notification** (`kqueue`, pidfd `poll`)
   rather than a waiter thread: no thread left behind when the wait
   times out.
9. **`output` readers are two threads**, not `poll` on both pipes: no new
   `unsafe`, and the thread cost (about 33 µs each, research R3) is inside SC-007's budget.
10. **`NoRuntime` without `cfg`**, so error matches are the same with
    and without features.
11. **Semver gate with `--release-type major`** (above; the tool's name for a 0.x breaking bump).
12. **The quick start on Linux: the policy names its approximation**
    (FR-022, FR-023; research R8). Considered: (a) a read-only preset
    without `tmpdir` (developer tools need a writable `TMPDIR`; Apple's
    shims and most compilers fail without one); (b) the quick start on
    `Cage::fit` with a named relaxation (seven lines, and it would teach
    every reader a relaxation the read-only case does not need); (c)
    treating `tmpdir` as exact on Linux (a silent weakening: constitution
    I); (d) a policy-level `accept` set holding the construct names the
    policy consents to, with `tmpdir`'s weakness split into its own
    construct so the consent cannot spread to a workspace write rule.
    Chosen: (d). Nothing new is weaker than before: where `tmpdir` is
    the only reach, the class was an approximation (T1) or unsupported
    (T2); now the class is exact and the directory is a named,
    accepted, receipted approximation. `grant-tmpdir` joins
    `Construct::SPAWN_SNAPSHOT`, so callers of v1–v3 who accept the
    snapshot are unaffected. The Ledger consults the options and the
    policy; the T2 spawn exempts the `tmpdir` binding from the class
    reach check (procage created the directory empty for that spawn).
13. **Hints name the exact option** (FR-024): computed from the gaps, not
    from the construct list, so a new construct needs no hint table.
14. **No prelude for the OS options**: rustc names the trait to import
    (measured with 1.99), and the import is the visible OS-only mark;
    `SpawnArgs::fds` and `CageOptions::lower_options` are the two
    porting gaps worth an item.

## Project Structure

### Documentation (this feature)

```text
specs/055-api-1/
├── spec.md, plan.md, research.md, data-model.md, quickstart.md
├── contracts/api.md
├── threat-model.yaml, threat-model.md, security/
└── tasks.md
```

### Source Code

```text
crates/procage-policy/src/{net.rs (new: host, allowlist, addresses), policy.rs, format.rs, presets.rs, path.rs, lower/{mod,macos,linux}.rs, linux.rs, lib.rs}
crates/procage-policy/{Cargo.toml (feature std), fuzz/, tests/}
crates/procage-proxy/src/{lib.rs, http.rs, socks.rs} (allow, host, addr removed), Cargo.toml, tests/, fuzz/
crates/procage/src/{lib.rs, error.rs, options.rs, args.rs, handle.rs (new), async_child.rs, proxied.rs, violation.rs, suggest.rs, receipt.rs, explain.rs, unix.rs}
crates/procage/src/macos/{mod.rs, child.rs, sys.rs, probe.rs, canon.rs, spawn.rs}, crates/procage/src/linux/{mod.rs, child.rs, sys.rs, supervisor.rs, spawn.rs}
crates/procage/{examples/ (5), tests/ (all; new portable.rs, output.rs), benches/spawn.rs, fuzz/, Cargo.toml}
crates/procage-kernel-facts (only where it uses the API)
bindings/python/{src/lib.rs, python/procage/__init__.py, _native.pyi, tests, README.md}
bindings/nodejs/{src/lib.rs, index.js, index.d.ts, test, README.md}
justfile, .github/workflows/ci.yml, README.md, site/content/docs/*, CHANGELOG.md
```
