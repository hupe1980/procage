+++
title = "Policies"
description = "The procage policy: a portable, deny-by-default intent layer for files, network, processes, IPC, environment, limits and terminal, and how it is lowered to Seatbelt and Linux plans."
weight = 20

[extra]
group = "Policies"
+++

A `Policy` (`procage::policy`, from the `procage-policy` crate) says what a child may do. It is written once and lowered for each backend. Its default effect is **deny**: `Policy::default()` grants no files, no network, no process creation, no signals, an empty environment and no terminal. `Policy` is `#[non_exhaustive]`: start from `Policy::default()` or a [preset](@/docs/presets.md) and set fields.

## The fields

| Field | Type | Default | What it controls |
|---|---|---|---|
| `fs` | `Vec<FsRule>` | empty | File access, by path or glob |
| `net` | `Network` | `None` | Network access |
| `process` | `Process` | no exec outside rules, no fork, no signals, `Lifetime::Run` | Programs, process creation, signals, lifetime |
| `ipc` | `Ipc` | nothing | POSIX shared memory, System V IPC, Unix sockets |
| `env` | `EnvPolicy` | empty allowlist | The child's environment |
| `limits` | `Rlimits` | core dumps off | Resource limits |
| `tty` | `Tty` | `None` | The controlling terminal |
| `base` | `Base` | `None` | A curated base profile |
| `grants` | `Vec<Grant>` | empty | Paths bound per spawn |
| `waive` | `BTreeSet<HardDenyClass>` | empty | [Hard-deny classes](@/docs/hard-deny.md) removed by name |
| `preset` | `Option<PresetTag>` | `None` | The preset it was built from (informational) |
| `workdir` | `Option<AbsPath>` | `None` | Where a command that names no directory starts; presets set it to the workspace |
| `accept` | `BTreeSet<Construct>` | empty | Approximations the policy accepts by name (see [Lowering](#lowering)); presets v4 accept `grant-tmpdir` |
| `seatbelt`, `linux` | backend layers | `None` | Raw rules for one backend |

A `workdir` must be readable under the policy's own rules (a read, write or exec rule covers it, and no hide rule does): otherwise the policy is invalid (`PolicyError::Workdir`) and no cage is made. A command whose `current_dir` is set starts there instead. A missing `workdir` directory fails the spawn (`SpawnError::Workdir`) before anything runs.

## File rules

A rule is an `Access` on an `FsTarget`:

```rust
use procage::policy::{AbsPath, Access, FsRule, FsTarget, Glob, Policy};

let mut policy = Policy::default();
policy.fs.push(FsRule::tree(Access::Write, AbsPath::new("/work")?)); // FsTarget::Subpath
policy.fs.push(FsRule::tree(Access::Protect, AbsPath::new("/work/.git")?));
policy.fs.push(FsRule::file(Access::Hide, AbsPath::new("/work/.env")?)); // FsTarget::Literal
policy.fs.push(FsRule::new(Access::Read, FsTarget::Glob(Glob::new("/data/**/*.csv")?)));
```

`AbsPath::try_from` takes a `&Path` or a `PathBuf` (feature `std`, on in `procage`).

| Access | Meaning |
|---|---|
| `Read` | Read files and list directories |
| `Write` | Create, change, remove, and move or link between writable trees; includes read |
| `Exec` | Execute programs; includes read |
| `Protect` | Readable but not writable, even inside a writable tree |
| `Hide` | Neither readable nor writable, even inside a readable tree |

| Target | Meaning |
|---|---|
| `Subpath(AbsPath)` | The path and everything under it |
| `Literal(AbsPath)` | Exactly this path |
| `Glob(Glob)` | Paths matching an absolute glob (exact on macOS only; a gap on Linux) |

The order of rules never changes the result. `AbsPath` is an absolute path held as bytes; procage resolves it to the spelling the kernel matches, so a rule written through `/tmp` or a symbolic link still holds (R-02).

## Network

| `Network` | macOS | Linux |
|---|---|---|
| `None` (default) | exact | exact: `socket` is refused for every family (`socketpair` still works); tier T1 also gets an empty network namespace |
| `Loopback(Ports)` | exact | exact, TCP only (UDP refused), through the run's [seccomp supervisor](@/docs/linux.md#loopback-and-proxy-only-networking) |
| `Proxy(Allowlist)` | exact: outbound only to the run's own [proxy](@/docs/proxy.md) | T1: exact (a network namespace); T2: exact, through the run's seccomp supervisor |
| `Ip` | exact: IP addresses, and the system resolver's socket | exact: `socket` only for IPv4 and IPv6 |
| `All` | exact | exact |

`Ip` is the network for commands that should not reach local services: Unix sockets only at `ipc.unix_sockets`, as with the network off, so on Linux the D-Bus and container-engine sockets stay out of reach on every tier without a search. Programs that talk to a local daemon over a Unix socket (nscd, syslog, `gpg-agent`, git's `credential-cache`) fail under it. With `All`, every Unix socket is reachable unless a [hard-deny class](@/docs/hard-deny.md#the-socket-classes) denies it.

## Processes

`Process` has four parts:

- `exec`: what the run may execute (below).
- `fork`: whether the child may create processes (default `false`).
- `signals`: `Signals::None` (default), `SelfAndChildren`, or `SameUser`: every process the OS allows (on Linux, every process of the same user). `SameUser` is for Linux below Landlock ABI 6, which cannot keep signals within the run; procage never picks it on its own.
- `lifetime`: `Lifetime::Run` (default) or `Lifetime::Tree`. See [Lifetime and hygiene](@/docs/lifetime-and-hygiene.md#lifetime).

### Which exec setting?

| Setting | The run may execute | For |
|---|---|---|
| `Exec::Granted` (default) | what an `Exec` rule, grant or the base allows | shells, builds, agent commands |
| `Exec::Any` | any file it can read | trusted tools |
| `Exec::Program` | its program, as often as it likes | programs that start copies of themselves (Python `multiprocessing`, `child_process.fork`) |
| `Exec::Never` | its program, once | a JIT engine's content process, a converter, an evaluator |

Under `Program` and `Never` each spawn allows its own program, the base executes nothing and no `Exec` rule or grant may exist. A script cannot be the program: run `python3 script.py`, not `./script.py`. On macOS `/bin/sh` is a launcher for another shell; name `/bin/bash` or `/bin/zsh`.

| | macOS | Linux |
|---|---|---|
| `Never` | needs a base; the program may execute itself again | exact (a seccomp supervisor passes only the first exec); `Cage::exec` or an enclosing seccomp listener: gap `exec-never` |
| `Program` | exact; needs a base | gap `exec-program`: the ELF interpreter stays executable |

Accept a gap with `LowerOptions::allow(Construct::ExecProgram)` (Python `allow=["exec-program"]`, Node.js `allow: ["exec-program"]`); the receipt lists it. Both settings limit exec, not code: a process that can read and map a file can run it without exec.

## IPC

`Ipc` has `posix_shm` and `sysv` switches and `unix_sockets`: paths at or under which the child may create, bind, listen on and connect to Unix-domain sockets, whatever `net` says. Binding also needs write access to the directory. Socket addresses are limited to 104 bytes on macOS and 108 on Linux. On Linux below Landlock ABI 9, `unix_sockets` is approximated on tier T1 and refused on T2 (see [Linux](@/docs/linux.md#unix-sockets)); on T2, `posix_shm` and `sysv` share the host's (an approximation).

## Environment, limits, terminal

- `EnvPolicy::Allowlist(names)` (default, empty) passes only the named variables of the caller; `EnvPolicy::Passthrough { deny }` passes everything except `deny` and a built-in denylist of secret-looking names. See [Environment](@/docs/lifetime-and-hygiene.md#environment).
- `Rlimits` sets `nproc`, `cpu_seconds`, `fsize_bytes`, `nofile` and `core_bytes` (0 by default: no core dumps).
- `Tty::None` (default), `Tty::Inherit` or `Tty::NewPty` (a new pseudo-terminal). See [The terminal](@/docs/lifetime-and-hygiene.md#the-terminal).

## Base profiles

Under a pure deny-everything policy most programs cannot start. A **base profile** is a curated, frozen set of rules that lets ordinary programs start, and grants nothing the user cares about. A policy has none unless it opts in:

- `Base::V1`: system code and libraries, `/etc` files, locale and time-zone data, standard devices, the sysctls the Rust runtime and `uname` read, and a few system services (user names, notifications, certificate trust). Nothing under `/Users`, the temporary directories or `/Volumes`; no network; no writes beyond standard devices.
- `Base::V2`: V1 plus what developer tools need. On macOS, measured with Apple's tool shims, Xcode, the Command Line Tools and Homebrew: the developer directories, `xcode-select`'s link, the Xcode license state, Homebrew's code directories (not its `etc` or `var`) and OpenSSL configuration. Homebrew's `git` also reads `/opt/homebrew/etc/gitconfig` when it exists: grant it read access. On Linux V2 is the same as V1.
- `Base::V3`: V2, with the probes every program makes refused **quietly**: the logging services (`logd`, `diagnosticd`), `dirhelper`, group membership lookups, the dyld DTrace helper's ioctl and `/dev/tty`. V3 allows exactly what V2 allows; it keeps these probes out of [violation records](@/docs/violations.md). Curated on macOS 26.6.2; on 27.2 it no longer keeps developer tools' records short. On Linux V3 is the same as V2.
- `Base::V4` (recommended): V3, with the benign probes developer tools make on macOS 27.2 also refused quietly: the free-space query (`system-info` of the type `vfs.disk-space` only; every other kind of `system-info` stays reported), reads of Apple's private `CoreDevice.framework` and `CoreSimulator.framework` bundles under `/Library/Developer/PrivateFrameworks`, and the `analyticsd`, `analyticsd.messagetracer` and `system.logger` services. V4 allows one thing V3 does not: the lookup of `com.apple.TrustEvaluationAgent`, through which `/usr/bin/curl` loads the system's trust anchors (without it every HTTPS request fails with "unable to get local issuer certificate"; Apple's App Sandbox allows it to every application). The agent runs outside the sandbox and reads the trust settings itself: the child reads no keychain. A policy that grants one of the quiet targets still gets it. Measured on macOS 27.2.1 (26B131). On Linux V4 is the same as V2.

Each version is frozen: a change is a new version. The macOS allows were measured on macOS 26.6.2 and pass on the 27 lane; V4's quiet denies were measured on 27.2.1. Neither V3 nor V4 silences a target of the [hard-deny tier](@/docs/hard-deny.md) or anything under a home directory, `/Volumes` or a temporary directory. Under `Base::V1`, Xcode shims such as `/usr/bin/git` do not run: use V4 for developer tools.

## Grants

A `Grant { name, access }` declares a named slot for a path chosen per spawn with `SpawnArgs::grant` (see [Getting started](@/docs/getting-started.md#bind-a-path-per-spawn)). On macOS it becomes a sandbox extension, on Linux a Landlock rule for the bound path. The name `tmpdir` (`TMPDIR_GRANT`) is reserved: procage binds it to a private directory it creates empty for each run, sets as `TMPDIR` and removes when the run ends. On Linux, writable, it is the one place the `trust-handoff` names are not kept out of (Landlock cannot deny inside a writable tree): the construct `grant-tmpdir`, an approximation presets v4 accept in the policy.

## Backend layers

`policy.seatbelt` (a `seatbelt::Layer`) and `policy.linux` (a `linux::Layer`) add typed raw rules for one backend. On the other backend a layer is an approximation: ignored only when you allow it by name.

## Lowering

`lower(&policy, target, &options)` turns a policy into a `SeatbeltPlan` or a `LinuxPlan`, or returns the **complete** list of `CapabilityGap`s. Each construct is:

- **exact**: expressed as written;
- **approximated**: the plan can only come close. Lowering returns a gap unless the construct is named in the policy's `accept` or in `LowerOptions::allow_degrade`; when accepted, the plan, `explain` and every receipt list it among the degradations;
- **unsupported**: always a gap; no option turns it into a weaker rule;
- **n/a**: meaningless on the target (for example a macOS-only hard-deny class on Linux).

The cage does this for you; the policy crate can also be used alone, for example to check a policy against every target in a test:

```rust
use procage_policy::{AbsPath, Access, FsRule, LowerOptions, Plan, Policy, Target, Tier, lower};

let mut policy = Policy::default();
policy.fs.push(FsRule::tree(Access::Write, AbsPath::new("/work")?));
policy.fs.push(FsRule::tree(Access::Protect, AbsPath::new("/work/.git")?));

let options = LowerOptions::default();
let Plan::Seatbelt(plan) = lower(&policy, Target::MacOs, &options)? else { unreachable!() };
assert!(plan.profile.contains("(deny file-write* (subpath \"/work/.git\"))"));

// Landlock alone cannot protect a subtree inside a writable one.
let t2 = Target::Linux { tier: Tier::T2, landlock_abi: 6 };
assert!(lower(&policy, t2, &options).is_err());
```

`LowerOptions::allow(construct)` accepts one approximation. `LowerOptions::accept_spawn_snapshot()` accepts every approximation that depends on the file system as procage reads it at spawn: masks of the data-driven hard-deny paths and of the service and engine sockets on tier T1, masked Unix sockets on T1 below ABI 9, piecewise hiding on T2, and `grant-tmpdir`.

A policy can carry its own acceptances in `accept`, by construct name, so a document or preset states them where a reader sees them, and the digest covers them. Presets v4 accept `grant-tmpdir` and nothing else. Reading the whole file system except secrets on Linux needs it together with `Construct::ProcOtherProcesses` (`proc-other-processes`), because a rule on `/` reaches other processes' `/proc` entries (see [Linux](@/docs/linux.md#reading-everything-except-secrets)).

The full lowering table, one row per construct with the macOS, Linux T1 and Linux T2 outcome, is in the rustdoc of `procage_policy::lower`.

A Seatbelt profile is written in fixed blocks: `(deny default)`, every allow, every deny inside an allow (protect, hide, raw denies), and the hard-deny tier last. Within a block rules are sorted.

## A data format

With the `serde` feature, `procage-policy` reads and writes a versioned document, format version 2 (`"version": 2`; a version-1 document is refused with an error naming version 2, as is any other version). `net.proxy` is a list of allowlist entries, `workdir` and `accept` (a list of construct names, written only when not empty) are optional, and an optional top-level `"$schema"` string is accepted and ignored (never written). Unknown fields are refused, since one may be a restriction written by a newer writer, and every value is read through its constructor.
