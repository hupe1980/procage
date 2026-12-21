+++
title = "Policies"
description = "The procage policy: a portable, deny-by-default sandbox policy for files, network, processes, IPC, environment and terminal, lowered to Seatbelt or Landlock."
weight = 20

[extra]
seo_title = "Sandbox policies: files, network, exec · procage"
group = "Policies"
+++

A `Policy` (`procage::policy`) says what a child may do, once for every OS. Everything not granted is denied: `Policy::default()` grants no files, network, process creation, signals, environment or terminal. Start from `Policy::default()` or a [preset](@/docs/presets.md) and set fields.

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
| `base` | `Base` | `None` | `System`: what programs and developer tools need to start; `Runtime`: what one known program needs to load and start |
| `grants` | `Vec<Grant>` | empty | Paths bound per spawn |
| `waive` | `BTreeSet<HardDenyClass>` | empty | [Hard-deny classes](@/docs/hard-deny.md) removed by name |
| `preset` | `Option<PresetTag>` | `None` | The preset it was built from (informational) |
| `workdir` | `Option<AbsPath>` | `None` | Where a command that names no directory starts; presets set it to the workspace |
| `accept` | `BTreeSet<Construct>` | empty | Approximations the policy accepts by name (see [Lowering](#lowering)); presets accept `grant-tmpdir` |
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

The order of rules never changes the result. procage resolves each `AbsPath` to the spelling the kernel matches, so a rule written through `/tmp` or a symbolic link still holds.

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
- `signals`: `Signals::None` (default), `SelfAndChildren`, or `SameUser`: every process the OS allows (on Linux, every process of the same user). `SameUser` is for Linux tier T2 below Landlock ABI 6 where the run's supervisor cannot run (`pidfd_getfd` refused), which cannot keep signals within the run then; procage never picks it on its own.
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
- `Rlimits` sets `nproc`, `cpu_seconds`, `fsize_bytes`, `nofile`, `data_bytes`, `run_memory_bytes` and `core_bytes` (0 by default: no core dumps). `data_bytes` limits each process's private memory (`RLIMIT_DATA`: heap and private mappings), so an allocation past it fails instead of the host running out of memory; it holds per process. `run_memory_bytes` limits all processes of a run together, on Linux in a [cgroup you name](@/docs/linux.md#memory-limit-for-the-run). macOS enforces neither: there they are the gaps `limit-data` and `limit-run-memory` (`Relax::no_data_limit()` and `Relax::no_run_memory_limit()` drop them). Every receipt states the limits the run had.
- `Tty::None` (default), `Tty::Inherit` or `Tty::NewPty` (a new pseudo-terminal). See [The terminal](@/docs/lifetime-and-hygiene.md#the-terminal).

## The base

Under a pure deny-everything policy most programs cannot start. `Base::System` (`"base": "system"`) lets them start and grants nothing in your home, `/Volumes` or the temporary directories.

| | macOS | Linux |
|---|---|---|
| Allows | System code and libraries, `/etc`, locale and time-zone data, standard devices, sysctls, a few system services (user names, notifications, certificate trust, including `com.apple.TrustEvaluationAgent` for `curl` over HTTPS); developer tools: Xcode, the Command Line Tools, `xcode-select`'s link, Homebrew's code directories (not its `etc` or `var`), OpenSSL configuration | System code and libraries, `/etc`, standard devices |
| Denies quietly | Probes every program makes: logging and analytics services, `dirhelper`, group lookups, the DTrace helper, `/dev/tty`, the free-space query, Apple's private `CoreDevice` and `CoreSimulator` frameworks. Kept out of [violation records](@/docs/violations.md) | — |

Quiet denies are not a security contract: any release may change them. Allows are: a new allow is a Security entry in the [changelog](https://github.com/hupe1980/procage/blob/main/CHANGELOG.md). Each [receipt](@/docs/receipts.md) records the base's revision (`base_revision`, a digest of its rules), and the policy digest covers the base's rules. To see everything the base allows, diff a policy against itself without a base (`procage diff`, `explain::diff`).

Quiet denies never cover a [hard-deny](@/docs/hard-deny.md) target, and a policy that grants a quiet target still gets it. Homebrew's `git` also reads `/opt/homebrew/etc/gitconfig`: grant it if it exists.

### The runtime base

`Base::Runtime` (`"base": "runtime"`) is for one program you know, such as a renderer or a converter, started with `Exec::Never`. It lets a dynamically linked program load and start, and gives it nothing to look around with: no shell, no `/etc`, no directory listings, no services, no writes beyond the standard devices.

| | macOS | Linux |
|---|---|---|
| Allows | `/` itself (dyld aborts without it); library files (regular files only, never a listing) under `/usr/lib` and Homebrew's `Cellar`, `opt`, `lib` and `Frameworks`, and the metadata dyld needs to follow their links; OpenSSL's configuration; `SystemVersion.plist`; the `hw.`, `machdep.cpu.` and OS version sysctls (not the host name, the host UUID or the boot arguments); `/dev/null`, `/dev/zero`, `/dev/fd`, `/dev/random`, `/dev/urandom` | Library files (no listing, no exec) under `/lib`, `/lib32`, `/lib64`, `/usr/lib`, `/usr/lib32`, `/usr/lib64`; the loader cache `/etc/ld.so.cache`, musl's search-path files and OpenSSL's `/etc/ssl/openssl.cnf`; the standard devices |
| Denies quietly | `kern.bootargs`, the cryptexes and `/dev/dtracehelper` (where dyld and libSystem look), the system log socket | — |

`/bin/echo`, a C program, a Rust program and Homebrew's `jq`, `rg` and `node` start under it, and `/bin/echo` leaves an empty [violation record](@/docs/violations.md). On Linux, Debian's packaged Node.js starts too once its own JavaScript under `/usr/share/nodejs` is granted. The program's own data (fonts, locale, ICU, time zone, such script directories) is yours to grant. On macOS the system libraries live in the dyld shared cache, which the kernel maps at exec, so none of them needs a rule.

```json
{ "version": 2, "base": "runtime", "process": { "exec": "never" } }
```

Name the program by its real path. On macOS the program's allowance covers that path only, so a program named through a symbolic link the run cannot look up (`/opt/homebrew/bin/jq`, or a path under `/tmp` or `/var`) fails with `SpawnError::ProgramLink`, which names the link and the real path.

## Grants

A `Grant { name, access }` declares a slot for a path chosen per spawn with `SpawnArgs::grant` (see [Getting started](@/docs/getting-started.md#bind-a-path-per-spawn)): a sandbox extension on macOS, a Landlock rule on Linux. The name `tmpdir` (`TMPDIR_GRANT`) is reserved for a private per-run `TMPDIR`, created empty and removed when the run ends. On Linux it is the one place the `trust-handoff` names are not denied (Landlock cannot deny inside a writable tree): the approximation `grant-tmpdir`, which presets accept.

## Backend layers

`policy.seatbelt` (a `seatbelt::Layer`) and `policy.linux` (a `linux::Layer`) add typed raw rules for one backend. On the other backend a layer is an approximation: ignored only when you allow it by name.

A Linux layer has three fields, each optional: `syscalls_deny` (calls refused with `EPERM`), `syscalls_allow` (a [syscall allowlist](@/docs/linux.md#syscall-allowlist): calls and groups such as `@startup` and `@renderer`; everything else fails with `ENOSYS`) and `landlock_extra`. Call names are checked: a name procage does not know is an error, not a rule that never matches.

## Lowering

`lower(&policy, target, &options)` turns a policy into a `SeatbeltPlan` or a `LinuxPlan`, or returns the **complete** list of `CapabilityGap`s. Each construct is:

- **exact**: expressed as written;
- **approximated**: the plan can only come close. Lowering returns a gap unless the construct is named in the policy's `accept` or in `LowerOptions::allow_degrade`; when accepted, the plan, `explain` and every receipt list it among the degradations;
- **unsupported**: always a gap; no option turns it into a weaker rule;
- **n/a**: meaningless on the target (for example a macOS-only hard-deny class on Linux).

The cage does this for you. To check a policy against every target in a test, use the policy crate alone:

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

A policy can carry its own acceptances in `accept`, by construct name; the digest covers them. Presets accept `grant-tmpdir` and nothing else. Reading the whole file system except secrets on Linux needs it together with `Construct::ProcOtherProcesses` (`proc-other-processes`), because a rule on `/` reaches other processes' `/proc` entries (see [Linux](@/docs/linux.md#reading-everything-except-secrets)).

The full lowering table, one row per construct with the macOS, Linux T1 and Linux T2 outcome, is in the rustdoc of `procage_policy::lower`.

A Seatbelt profile is written in fixed blocks: `(deny default)`, every allow, every deny inside an allow (protect, hide, raw denies), and the hard-deny tier last. Within a block rules are sorted.

## A data format

With the `serde` feature, `procage-policy` reads and writes a JSON document, format version 2 (`"version": 2`; any other version is refused). `net.proxy` is the allowlist; `workdir` and `accept` are optional; a top-level `"$schema"` string is ignored, so editors can use the [JSON Schema](@/docs/cli.md#edit-with-a-schema). Unknown fields are refused, since one may be a restriction from a newer writer ([stability](@/docs/stability.md)).
