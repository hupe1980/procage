+++
title = "Lifetime and hygiene"
description = "How procage ends a sandboxed run, double-forked daemons included, and keeps descriptors, secret environment variables and the terminal from leaking into it."
weight = 90

[extra]
seo_title = "Kill a process and all its children: lifetime and hygiene · procage"
group = "Guides"
+++

## Lifetime

The **run** starts at spawn and ends when the `Child` handle is dropped or `Child::kill` is called (`Cage::output` and `Child::output` end it once the child exited). A child that exits by itself does not end the run: its descendants are still killed when the handle goes.

Ending the run kills the child (by pid, also when it moved to another process group), its session and process group, every descendant that can still be found from the child, and, for a forking policy:

- **Linux, tier T1:** each spawn runs in a PID namespace of the run's own, under an init of procage's that reaps its orphans. Ending the run ends the init and with it every process of the namespace, so programs may start sessions and process groups and daemonize, under both lifetimes. A caller that dies ends the namespace too (the init watches it). `Signals::SameUser` runs without the namespace, as on T2.
- **Linux, tier T2, `Lifetime::Run` (default):** `setsid` fails with `EPERM` inside the cage, so every descendant stays in the child's session and dies with it, wherever it was reparented. If the caller dies, the child dies with it; its descendants may outlive it. Process groups stay in the session, so test runners such as cargo-nextest work; programs that daemonize fail. With `Tty::Inherit` (the caller's session) `setpgid` fails too. Git's background `gc --auto` prints `fatal: setsid failed`: set `gc.autoDetach=false` (`GIT_CONFIG_COUNT=1`, `GIT_CONFIG_KEY_0=gc.autoDetach`, `GIT_CONFIG_VALUE_0=false`).
- **Linux, tier T2, `Lifetime::Tree`:** programs may start their own sessions and process groups (job-control shells). The run kills the group and the descendants found from the child; a descendant whose parent exits in a session of its own outlives the run.
- **macOS:** the sandbox cannot filter those calls, so each run's processes carry a marker in their sandbox, unique to the run, and are found by it, including descendants reparented to `launchd` and those of a child that already exited. `Lifetime::Tree` behaves like `Run`.

On macOS, and on tier T2 without a [cgroup](@/docs/linux.md#memory-limit-for-the-run), procage ends a run by searching for its processes. The search repeats until no process died while it looked, so a program that keeps starting its successor and exiting is caught too. `Child::kill` fails when two seconds are not enough. Tier T1 and a cgroup end all processes at once.

```rust
let mut child = cage.spawn(&mut command)?;
let stdout = child.take_stdout(); // piped on `command`
// ... read it, then:
child.kill()?; // or just drop `child`
```

| `Child` method | Effect |
|---|---|
| `id()`, `wait()`, `try_wait()` | As std's, for the direct child |
| `wait_timeout(limit)` | Waits at most `limit`, woken by the kernel (kqueue on macOS, a pidfd on Linux) |
| `take_stdin()`, `take_stdout()`, `take_stderr()` | The child's pipes, once |
| `output()`, `output_timeout(limit)` | Collects both streams, waits (a deadline ends the run: `timed_out`), ends the run, and gives an `Output` with the violations and the receipt |
| `kill()` | Ends the run and waits for the child, at most five seconds (a child stuck in the kernel while it exits: `TimedOut`, and the next call tries again) |
| `as_std()` | Read access to the `std::process::Child` |
| `detach()` | Gives up lifetime control and returns the `std::process::Child` |
| `dropped_env()` | Environment names the passthrough denylist dropped |
| `tmpdir()` | The run's private `TMPDIR`, if declared |
| `violations()`, `violation_receiver()` | [What the sandbox denied](@/docs/violations.md) |
| `receipt()`, `audit()` | The run's [receipt](@/docs/receipts.md) and [audit](@/docs/audits.md): `None` until the child exits; reading either ends the run |

`Child` does not dereference to `std::process::Child`: no `kill` or `wait` of the direct child alone can bypass the run. Dropping a `Child` never blocks without a bound: a killed child still not reaped after five seconds is reaped on a thread of its own.

With a [memory limit for the run](@/docs/linux.md#memory-limit-for-the-run) the run has a cgroup of its own, and ending it ends every process in that cgroup, on both tiers and under both lifetimes. `Child::detach` leaves the cgroup and its limit in place; a later cage removes it once it is empty and your process has gone.

## File descriptors

A descriptor opened before the sandbox was applied reads or writes past every path rule. procage marks every inherited descriptor close-on-exec in the child, so it receives only standard input, output and error, even when the caller forgot `O_CLOEXEC`. `Cage::spawn_with` with `SpawnArgs::new().fd(fd)` hands chosen descriptors over at the same numbers, close-on-exec or not; every other descriptor numbered 3 or higher is closed.

## Signals

An ignored signal stays ignored across `execve`. A caller that ignores `SIGCHLD` would hand that to its children, whose `wait` then fails with `ECHILD` (build tools and shells break). A spawned child therefore starts with every ignored signal reset to its default action; the signal mask is empty, as the standard library leaves it. The job-control signals (`SIGTSTP`, `SIGTTIN`, `SIGTTOU`) stay as you set them: ignoring them gives a `Tty::Inherit` child `EIO` on terminal access instead of a stop. If your process reaps children it did not wait for (it ignores `SIGCHLD` or calls `waitpid(-1)`), ending a run still kills its session and process group. `Cage::exec` and `Cage::exec_session` keep the caller's dispositions, as `execve` does: the caller's own process continues.

## Environment

The default `EnvPolicy::Allowlist(vec![])` passes **no** variable of the caller; the child gets exactly those set on the `Command`. With an allowlist, the named variables are passed as written.

With `EnvPolicy::Passthrough { deny }`, every variable except `deny` is passed, and these are dropped even if `deny` does not name them:

- names starting with `DYLD_` or `AWS_`;
- `LD_PRELOAD`, `LD_LIBRARY_PATH` and `SSH_AUTH_SOCK`;
- names ending in `_TOKEN`, `_SECRET`, `_PASSWORD` or `_API_KEY`.

A variable set explicitly on the `Command` is always kept; `Child::dropped_env()` lists what was dropped. After `Command::env_clear`, no variable of the caller is passed under either policy. The standard library has no getter for that call, so procage reads it from the command's `Debug` output, after checking that the output still shows it; if it does not, a passthrough policy fails with `Unsupported::EnvClear` rather than pass your environment. The pure function behind this is `procage::hygiene::environment`.

## The terminal

- `Tty::None` (default): no controlling terminal; the child leads its own session.
- `Tty::Inherit`: the child shares the caller's terminal in its own process group, so its reads stop with `SIGTTIN` like a background job; keystroke injection with `TIOCSTI` (and `TIOCLINUX` on Linux) is denied.
- `Tty::NewPty`: a new pseudo-terminal, which becomes the child's standard input, output and error and its controlling terminal, in a session of its own. `Child::take_pty()` hands over the controller side as a `procage::Pty`: write the child's input, read its output, `set_size(rows, cols)` (it starts at 80 by 24), `device()`.

With `Tty::NewPty`:

- The child may use its own device and `/dev/tty`, no other terminal; pushing input with `TIOCSTI` stays denied.
- When the run ends the terminal closes and every process of the run, background jobs included, is killed.
- Read the controller while the run runs: macOS discards output still unread about 0.6 s after the last process exits; Linux keeps it.
- What the controller reads is untrusted output, escape sequences included. Do not pass it unfiltered to a terminal that acts on them.
- `Cage::exec` and `Cage::exec_session` refuse it: no handle would hold the controller.

## A private temporary directory

Runs that share the per-user temporary directory can read or change each other's files. Declare the reserved grant `tmpdir` and each run gets its own `TMPDIR`, created at spawn and removed when the handle is dropped (not available with [`Cage::exec`](@/docs/exec.md)):

```rust
use procage::policy::{Access, Grant, GrantName};

policy.grants.push(Grant { name: GrantName::new("tmpdir")?, access: Access::Write });
```

You do not bind it; `Child::tmpdir()` returns the path. The `agent_readonly`, `agent_workspace` and `build` presets declare it.

## Resource limits

`policy.limits` (`Rlimits`) sets `nproc`, `cpu_seconds`, `fsize_bytes`, `nofile` and, on Linux, `data_bytes` per process when given, `run_memory_bytes` for [the run as a whole](@/docs/linux.md#memory-limit-for-the-run), and `core_bytes`, which is 0 by default: no core dumps.
