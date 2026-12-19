+++
title = "Violations: what the sandbox denied, and why"
description = "CageOptions::with_violations: list what the sandbox denied a caged command, with the process, the target and the rule behind each: every denial on macOS, every refused system call on Linux."
weight = 75

[extra]
group = "Guides"
nav = "Violations"
+++

A denied operation reaches the caged program as `EPERM` ("Operation not permitted"), which it may print, swallow or misreport. A cage built with `CageOptions::with_violations` tells the harness directly: `Output::violations` (or, for a spawned child, `Child::violations` after it exits) lists each denied operation.

```rust
use std::process::Command;
use procage::{Cage, CageOptions};

let cage = Cage::with_options(&policy, &CageOptions::default().with_violations())?;
let out = cage.output(&mut Command::new("make"))?;

for v in &out.violations {
    eprintln!("sandbox: {v}");
}
```

```text
sandbox: make (pid 812) was denied file-write-create /Users/me/out.o: not granted by the policy
sandbox: cat (pid 815) was denied file-read-data /Users/me/project/.env: the path is hidden
sandbox: sh (pid 816) was denied file-write-create /Users/me/project/.git/hooks/pre-commit: denied by the trust-handoff hard-deny class
```

## Quiet records

- **Base V4** (and V3 before it) refuses the probes every program makes (logging services, the DTrace helper, `dirhelper`, group membership, `/dev/tty`) without reporting them; V4 also the free-space query, Apple's private device and simulator frameworks and the analytics services that developer tools probe on macOS 27.2. On macOS 27.2.1, over a set of everyday and developer commands, V4 cuts the reports outside the hard-deny tier by about 95 % against V2 (V3: about 64 %); commands that do not go through Apple's Xcode shim leave an empty record. The shim's reads of your preferences and caches stay reported: they name your files. So does its LaunchServices lookup, as service handoff.
- **Identical denials merge** into one entry per process, operation, target and rule, with `repeats` counting them (`xcodebuild` retries one refused lookup thousands of times).

## What each violation says

| Field | Meaning |
|---|---|
| `pid`, `process` | The process that was denied: the child or any descendant |
| `operation` | The Seatbelt operation (`file-read-data`, `mach-lookup`, …) or, on Linux, the system call |
| `kind` | The portable `ViolationKind` of the operation: `Read`, `Write`, `Exec`, `Connect` (a refused proxy request too), `Signal` or `Other`; `as_str` gives `read`, `write`, … for logs and JSON |
| `target` | The path, service name or other object, when the kernel names one |
| `denied_by` | Which kind of rule denied it (below) |
| `received` | When procage received the first report |
| `repeats` | How often this exact denial happened (at least 1) |

`denied_by` decides the fix:

| `DeniedBy` | Meaning | Typical fix |
|---|---|---|
| `NotGranted` | Nothing in the policy allows it | Grant the path, if the access is legitimate |
| `Hide` | A `Hide` rule makes the path unreadable | Usually intended; remove the rule only on purpose |
| `Protect` | A `Protect` rule makes the path read-only | Usually intended (`.git`, configuration) |
| `HardDeny(class)` | A hard-deny class: secrets, trust handoff, persistence, privilege, … | Waive the class only if you accept the risk it names |
| `Layer` | A deny rule of your raw layer | Your own rule |
| `Lifetime`, `OlderKernel` | Linux only, see below | |
| `Unknown(code)` | A reason code this version does not know, kept as reported | |

## Reading the record

- **While it runs.** `Child::violation_receiver` yields violations as they arrive. It buffers 1,024; when it lags, later violations are still in the record. It ends once the record is complete or the run ended.
- **Complete.** `Violations::complete` is true once the child has exited and every denial reported before that has arrived. `Child::violations` waits up to a second for this; on a loaded host it may return an incomplete record, which you can read again.
- **Coverage.** `Violations::coverage` says what the record can show: `Observed` (macOS: every denial the kernel logs), `SystemCalls` (Linux: every refused system call), `Off` (the cage was built without the option), `Unavailable(reason)` (reporting could not start or stopped), or `NotObserved` (a platform that reports nothing).
- **Bounded.** A record keeps 10,000 violations and counts the rest (`Violations::dropped`).

An empty record never proves that nothing was denied. Linux reports refused system calls only. macOS reports are best effort: the system drops some before any reader sees them (on macOS 26.6.2, 82 of 640 denials were missing from an independent `log stream` with 16 parallel runs, none in serial runs; on 27.2 about one in 2,000, serial runs too). Use the record to explain a failure, never to rule the sandbox out.

## How it works on macOS

The kernel logs every Seatbelt denial to the unified log with the message of the rule that denied it. A reporting cage's profile sets each rule's message to the run's marker and the rule's kind; nothing else changes, and without the option the profile is identical.

One helper per process, `/usr/bin/log stream`, reads only the messages carrying this process's markers. procage runs it only after checking that `/bin/sh` and `/usr/bin/log` are owned by root, not writable by others and on the read-only system volume; a watchdog ends it when your process exits. The first reporting spawn waits for the helper (about 0.1 s, at most 2 s).

To know when a record is complete, procage makes a *fence*: a short-lived child denied one operation. Denials reach the log in order, so when the fence's denial arrives, every earlier one has too. A run's marker is reused only after such a fence.

Notes:

- `log stream` needs an administrator account. Elsewhere, spawning still works and the record says reporting is unavailable, and why.
- The kernel reports identical denials by one process (same operation and target) once.
- Caged code chooses the paths it is denied, so a target is untrusted text. It cannot change which run a violation belongs to: the run's marker is the last line of the kernel's message.
- `Cage::exec` has no handle, so it has no record.

## How it works on Linux

Every system call procage's seccomp filter refuses is reported, exactly: `ptrace`, `io_uring_setup`, `bpf` and the rest of the hard-deny classes, an IP socket when the policy has no network, `fork` when it does not allow forking, `setsid` under `Lifetime::Run`, and truncation below Landlock ABI 3. The record's coverage is `SystemCalls`.

With reporting on, the filter hands each refused call to a *listener* (seccomp user notification). The child passes the listener to your process before it starts the command and keeps no copy (R-32). A supervisor thread answers every call with `EPERM`, as without reporting, and records the process, the call, a target where the arguments name one (`family AF_INET`, `command TIOCSTI`) and the reason:

| `DeniedBy` on Linux | Meaning |
|---|---|
| `HardDeny(class)` | A hard-deny class: process access, kernel surface, namespaces, socket families, terminal injection |
| `NotGranted` | The policy does not grant it: no network, no forking, `Signals::None`, SysV IPC |
| `Lifetime` | `setsid` under `Lifetime::Run` (and `setpgid` with `Tty::Inherit` or `Cage::exec`), so that ending the run reaches every descendant |
| `OlderKernel` | Below Landlock ABI 3, truncation is refused everywhere |
| `Layer` | Your raw Linux layer's `syscalls_deny` |

A refused call waits for the answer, so the record is **exact and complete** once no process of the run is left, with no log, timing assumption or privileges. A descendant that outlives the child keeps the record open until it exits or `Child::kill` ends the run.

Notes:

- File, network and signal denials come from Landlock, which reports them only to the privileged audit subsystem; they are not in the record.
- A call an outer sandbox refuses first (`bpf` under Docker's default seccomp profile) is not reported.
- Inside a sandbox whose own seccomp filter already uses a listener, the kernel refuses a second one: the run is confined exactly as without reporting, and the record's coverage is `Unavailable` with the reason.
- If your process dies, the kernel answers refused calls with `ENOSYS`: they still fail.
- `Cage::exec` has no supervisor; there the kernel answers with `EPERM` as without reporting.

## From a denial to a grant

`procage::suggest(&policy, &violation)` turns a denial into the narrowest policy change that would allow that operation on the next spawn, or `None`. procage never asks the user and never remembers an answer: the harness shows the suggestion, decides, and spawns again with `suggestion.apply(&policy)`, a new policy. A running child is never widened.

| Denied by | Suggestion |
|---|---|
| nothing (not granted), a file read, write or exec | a literal rule on that path with that access (`Suggestion::Allow`); never its directory, a subpath or a glob |
| nothing, a Unix socket connect | the socket path (`Suggestion::UnixSocket`) |
| a protect or hide rule | leaving out that rule, when exactly one covers the path (`Suggestion::LeaveOut`, weakening) |
| a hard-deny class | its waiver (`Suggestion::Waive`, weakening), except `secrets`: none |
| nothing, a signal (macOS) | `Suggestion::SignalsSameUser` (weakening) |
| the raw layer, `Lifetime::Run`, the older-kernel guard, the proxy | none |

`suggestion.weakens()` is true for every change that lifts a protection rather than granting a path; a suggestion displays as a sentence naming the path and the access. The child chooses what it attempts, so it can provoke denials meant to draw an approval (a shell start-up file, a hook directory): show the suggestion as it is and treat a weakening one as such.

`explain::diff(&old, &new, …)` shows exactly the applied rule (with the base's metadata reads on the way to its path), and the next run's receipt carries the new policy digest and any waiver. On Linux only seccomp refusals are reported, so file suggestions come from macOS (or from a `Violation::new` the caller states); a lossy macOS record loses the suggestions of the denials it lost. On Linux a literal rule binds to the file that exists at spawn (approximation `fs-literal`): for a write rule whose file is missing while its directory exists, the spawn first creates it empty (mode `0600`, never through a link at its name), so a suggestion for a file not yet created grants exactly that file and not its directory. A read or exec rule's file, or a write rule's directory, must still exist, or the spawn fails. Tested on the kernel for each row: the respawn performs the operation and a neighbouring one stays denied.

## Diagnostic, not enforcement

Reporting never changes what the sandbox allows. The escape suite runs with reporting off and on.
