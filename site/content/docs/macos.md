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
4. compiles the profile once, in process, and caches the bytecode.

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
5. consumes the spawn's grant tokens (sandbox extensions for the bound paths);
6. marks every inherited descriptor close-on-exec;

and only then executes the target. If any step fails, the target never runs: `SpawnError::Apply` names the step, and an enforcement check that fails is `Unsupported::ApplyMethod`, naming the macOS build and what the child saw. Every spawn checks this, at the cost of one `open`. Before the first forking spawn, procage also checks the query that finds a run's processes; failing is `Unsupported::RunMarker`. Neither is ever a fallback to running unsandboxed.

Under `Exec::Never` and `Exec::Program` the run may execute the program's real path only (a sandbox extension issued for this spawn). A program named through a symbolic link the run cannot look up fails with `SpawnError::ProgramLink`, naming the link and the real path: spawn the real path, or let the policy read the link's metadata.

A denied file access fails with "Operation not permitted". Under `Base::System` alone, common tools (`sh`, `bash`, `zsh`, `cat`, `sed`, `awk`, `perl`, `tar`) run, while the home directory, temporary files and the network stay refused. The [threat model](@/docs/threat-model.md) lists the escape canaries.

## Finding a run's processes

Seatbelt cannot filter `setsid`, so a descendant can leave the child's session and process group, and an empty process group says nothing about it. For a forking policy, each run's profile carries a marker; when the run ends, procage kills the child, its group and the descendants it can reach, then asks libsandbox (an undocumented query) which processes of the caller's user carry the marker: about 0.9 ms with 600 such processes (macOS 27, M4 Pro). Between finding a process and killing it, the process could exit and its id be reused: macOS has no process handle that would close that window.

## Limits

- **Process introspection.** The `process-access` class denies reading other processes' arguments and environment (`kern.procargs*`), their information, task ports and signals; the run's own processes stay readable. `ps` (setuid) and `pgrep` (needs `sysmond`) fail in any cage.
- A new macOS release can add probes that show up as violation records. CI runs weekly on the newest runner images; a later release quiets them.
- Apple may change or remove the private libsandbox interface in any release. procage reports a missing symbol, a profile the kernel does not enforce or a failed query as `Unsupported`, naming the macOS build.

## Useful calls

| Call | Purpose |
|---|---|
| `procage::macos::is_sandboxed()` | Whether the calling process is sandboxed |
| `CageExt::plan()` | The lowered `SeatbeltPlan`: profile text, parameters, grant slots |
| `CageExt::rewrites()` | Policy paths rewritten to the kernel's spelling |
| `CageExt::compiled()` | Whether preparing compiled the profile or found it cached |
| `CageOptionsExt::with_compile_limit(rules)` | The in-process compile limit |

`CageExt` and `CageOptionsExt` are in `procage::macos`: `use procage::macos::{CageExt, CageOptionsExt};`.
