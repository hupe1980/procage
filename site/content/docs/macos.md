+++
title = "macOS backend"
description = "How procage sandboxes processes on macOS with Seatbelt through libsandbox, without sandbox-exec: path resolution, the in-child sequence, and limits."
weight = 50

[extra]
seo_title = "macOS Seatbelt sandbox without sandbox-exec · procage"
group = "Backends"
nav = "macOS (Seatbelt)"
+++

procage uses **Seatbelt**, the kernel sandbox behind the App Sandbox, without the deprecated `sandbox-exec` and without a helper binary: it compiles and applies profiles through undocumented libsandbox functions, resolved at run time.

## Preparing a cage

`Cage::new` (or `with_options`) on macOS:

1. refuses with `CageError::AlreadySandboxed` if the caller is itself sandboxed (a second profile would fail or be ignored);
2. resolves every policy path to the spelling the kernel matches (`/tmp/x` becomes `/private/tmp/x`, firmlinks and symbolic links are followed) and records each rewrite (`Cage::rewrites()`);
3. lowers the policy to a Seatbelt profile (`Cage::plan()`);
4. compiles the profile once, in process, and caches the bytecode in memory; a program that makes one cage and exits can keep it [on disk](#profile-cache).

To look up a path in the caller's spelling, the kernel needs the child to read the *metadata* of each symbolic link a policy path passes through, and of `/etc`, `/tmp` and `/var`: the child can see where those links point, but nothing behind them.

Seatbelt matches every path case- and Unicode-normalization-insensitively, on every volume (tested on every macOS lane):

- on the default (case-insensitive) volume, a deny or an allow spelled in another case, or composed where the disk has the name decomposed (and the reverse), covers the file;
- a rule through nested symbolic links, a rule for a name created later in another case, and a rule spelled with the data-volume firmlink cover the file;
- on a case-sensitive volume, a deny also covers the name's case variants, and an allow rule, an allowed Unix socket, a Seatbelt-layer allow or a grant is refused with `CageError::CaseSensitive` (a grant bound there at a spawn: `GrantError::CaseSensitive`), since Seatbelt would allow the variants too, which are other files there. The volume is the one of the path's longest existing prefix (`pathconf(_PC_CASE_SENSITIVE)`).

libsandbox aborts its caller on very large profiles, so a profile with more rules than the compile limit (2,000 by default; `CageOptionsExt::with_compile_limit` in `procage::macos`) is refused with `CageError::LimitExceeded`; a profile libsandbox rejects is `CageError::Compile`.

## Spawning

`Cage::spawn` forks a child that, using system calls only:

1. resets ignored signals to their default action, starts a new session (or, with `Tty::Inherit`, its own process group) and sets resource limits;
2. applies the compiled profile;
3. confirms that it is sandboxed;
4. confirms that the kernel enforces the profile: every profile ends with a rule that denies reading `/private/var/empty` (`APPLY_CANARY`), quietly, and the child opens it, going on only when the open fails with `EPERM`;
5. for a policy that forks, confirms that its sandbox carries the run's marker ([below](#finding-a-run-s-processes));
6. consumes the spawn's grant tokens (sandbox extensions for the bound paths);
7. marks every inherited descriptor close-on-exec;

and only then executes the target. If any step fails, the target never runs: `SpawnError::Apply` names the step, and an enforcement check that fails is `Unsupported::ApplyMethod`, naming the macOS build and what the child saw. Every spawn checks this, at the cost of one `open`. A child without its marker is `Unsupported::RunMarker`. Neither is ever a fallback to running unsandboxed.

Under `Exec::Never` and `Exec::Program` the run may execute the program's real path only (a sandbox extension issued for this spawn). A program named through a symbolic link the run cannot look up fails with `SpawnError::ProgramLink`, naming the link and the real path: spawn the real path, or let the policy read the link's metadata.

A denied file access fails with "Operation not permitted". Under `Base::System` alone, common tools (`sh`, `bash`, `zsh`, `cat`, `sed`, `awk`, `perl`, `tar`) run, while the home directory, temporary files and the network stay refused. The [threat model](@/docs/threat-model.md) lists the escape canaries.

## Finding a run's processes

Seatbelt cannot filter `setsid`, so a descendant can leave the child's session and process group. For a forking policy, each run's sandbox therefore carries a marker that no other live run has: one service name it may look up. When the run ends, procage kills the child, its group and the descendants it can reach, then asks libsandbox (an undocumented query) which of your processes created after the run's child carry the marker. Between finding a process and killing it, the process could exit and its id be reused: macOS has no process handle that would close that window.

The profile is compiled once with a placeholder, and each run's marker is written over it in a copy, so concurrent runs, with or without [violation reporting](@/docs/violations.md), share one compile. Each child asks the kernel for its marker before its program runs.

## Profile cache

Compiling a policy takes about 8 ms (M4 Pro). A long-running program pays that once per policy; a program that runs one command and exits pays it every time. Name a directory, and only the first process compiles:

```rust
let options = CageOptions::default().with_profile_cache(home.join("Library/Caches/my-tool"));
let cage = Cage::with_options(&policy, &options)?;
```

(`procage run --profile-cache DIR`, `Cage(policy, profile_cache=…)` in Python, `profileCache` in Node.js. On Linux nothing is compiled and the option does nothing.)

| One process, one run (M4 Pro) | Whole process |
|---|---|
| Without a profile cache | 12.5 ms |
| With one, from the second process on | 4.8 ms |

**Who can write the directory decides what your runs may do.** What is stored there is applied to children. The digest in each file finds damage; it does not protect from a process that can write the directory. procage therefore

- keeps the profiles in `procage-profiles` below your directory, both made for you alone (mode 0700), and fails with `CageError::ProfileCache` when that directory is a link, belongs to another user, or is open to others (any mode but 0700, or an access control list), as one that came with a checkout is;
- denies every run of a policy with the [`trust-handoff`](@/docs/hard-deny.md) class to create, change or move anything of that name, also in a tree the run may write. A policy that waives the class cannot use a cache.

What it cannot do is keep out *other* sandboxes of your user: another tool's, or a cage of yours that waives the class. Do not name a directory they can write, and do not put the cache in a workspace or checkout: use one under `~/Library/Caches`.

A stored profile is used only for the same policy, macOS build (and system library cache), processor type and procage version. The newest 64 are kept. A damaged file is compiled anew, and a directory that cannot be read or written only costs the compile. A cage with a [proxy](@/docs/proxy.md) does not use the cache: its ports are part of its profile.

## Limits

- **Process introspection.** The `process-access` class denies reading other processes' arguments and environment (`kern.procargs*`), their information, task ports and signals; the run's own processes stay readable. `ps` (setuid) and `pgrep` (needs `sysmond`) fail in any cage.
- A new macOS release can add probes that show up as violation records. CI runs weekly on the newest runner images.
- Apple may change or remove the private libsandbox interface in any release. procage reports a missing symbol, a profile the kernel does not enforce or a failed query as `Unsupported`, naming the macOS build.

## Useful calls

| Call | Purpose |
|---|---|
| `procage::macos::is_sandboxed()` | Whether the calling process is sandboxed |
| `CageExt::plan()` | The lowered `SeatbeltPlan`: profile text, parameters, grant slots |
| `CageExt::rewrites()` | Policy paths rewritten to the kernel's spelling |
| `CageExt::compiled()` | Whether preparing compiled the profile or found it cached, in memory or on disk |
| `CageOptions::with_profile_cache(dir)` | Keep compiled profiles [on disk](#profile-cache) |
| `CageOptionsExt::with_compile_limit(rules)` | The in-process compile limit |

`CageExt` and `CageOptionsExt` are in `procage::macos`: `use procage::macos::{CageExt, CageOptionsExt};`.
