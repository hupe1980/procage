+++
title = "Linux backend and tiers"
description = "How procage sandboxes Linux processes with Landlock, seccomp and namespaces: tiers T1 and T2, a PID namespace per run, syscall allowlists, cgroup memory limits."
weight = 60

[extra]
seo_title = "Linux sandbox: Landlock, seccomp, namespaces · procage"
group = "Backends"
nav = "Linux (tiers)"
+++

procage combines Linux kernel features into a **tier**, the strongest the host allows:

| Tier | Uses | Needs | Typical hosts |
|---|---|---|---|
| **T1** | User, mount, IPC, UTS and (unless the policy allows all networking) network namespaces, mounts, Landlock, seccomp | Unprivileged user namespaces, mounts by descriptor (`openat2`, `open_tree`, `fsmount`, `mount_setattr`, `move_mount`) and Landlock ABI 1+ | Most desktop distributions |
| **T2** | Landlock and seccomp only | Landlock ABI 1+ | A Docker container with default settings; hosts that restrict user namespaces (for example Ubuntu's AppArmor restriction) |
| none | | | Preparing a cage fails with `Unsupported`; procage never runs a child unsandboxed |

`procage::linux::probe()` measures the host once per process: the Landlock ABI (asked of the kernel, since distributions backport it) and whether a user namespace with mounts works, tried in a throwaway child. `CageOptionsExt::with_tier` asks for a tier; T1 where it is unavailable is `Unsupported`. Ending a run signals processes through pidfds checked against their start time, so a reused pid is never signalled; where seccomp refuses pidfds, `probe().pidfd_errno` says so and procage signals by pid.

## Spawning

A `Cage` lowers the policy for the tier and the kernel's Landlock ABI; a construct the tier cannot enforce is a capability gap at preparation. `Cage::spawn` builds everything in the parent (Landlock ruleset, seccomp filter, mounts and id maps) and forks a child that applies it with system calls only, in this order:

1. ignored signals reset to their default action, then session (or process group);
2. parent-death signal;
3. namespaces, id maps and mounts (T1);
4. capabilities dropped;
5. resource limits;
6. inherited descriptors marked close-on-exec;
7. `no_new_privs`;
8. Landlock;
9. seccomp;
10. a check that seccomp and `no_new_privs` hold.

If any step fails, the target never runs and `SpawnError::Apply` names the step. The child holds no capabilities, not even in its bounding set.

Each spawn forks on a thread of the run's own, started by the calling thread, so a run outlives the thread that started it (a pool worker, tokio's blocking threads) and still dies with the process. The child inherits the calling thread's seccomp filters, Landlock domain, credentials and namespaces.

## Landlock ABIs

Both tiers accept Landlock ABI 1 (Linux 5.13) and later. What an older ABI cannot express is a capability gap or, where noted, a stricter rule.

| ABI | Linux | For example | Below it |
|---|---|---|---|
| 1 | 5.13 | Ubuntu 22.04 (5.15) | No sandbox at all |
| 2 | 5.19 | Debian 12 (6.1) | Files cannot move or link between directories: such a move fails with `EXDEV` |
| 3 | 6.2 | Ubuntu 22.04 HWE, 23.10 | Landlock cannot deny truncation, so procage refuses `truncate` by path and `open` with `O_TRUNC` without write access *everywhere*, also inside writable paths (truncate through a descriptor opened for writing instead), and `openat2` fails with `ENOSYS`. |
| 4 | 6.7 | Ubuntu 24.04 (6.8) | No TCP rules: with the network off seccomp still refuses IP sockets, but a TCP socket the caller hands over can connect (tier T2) |
| 6 | 6.12 | Debian 13, RHEL 10 | No signal scope: for `Signals::SelfAndChildren` tier T1 keeps signals within the run's [PID namespace](#pid-namespace), and on T2 the run's [seccomp supervisor](#signals-below-landlock-abi-6) checks every signal (neither with `Cage::exec`). Abstract Unix sockets are not scoped |
| 9 | 7.1 | | No Unix-socket rules: `ipc.unix_sockets` is approximated on T1 and refused on T2 |
| 10 | 7.2 | | No UDP rules: with the network off, a UDP socket the caller hands over can send |

RHEL 9.6 has ABI 5 through backports. procage uses Landlock rights up to ABI 11 (`procage::linux::BACKEND_MAX_ABI`); the [kernel matrix](@/docs/testing.md#where-they-have-run) tests every step of the table on a mainline kernel.

### Testing against older kernels

`CageOptionsExt::with_landlock_abi` lowers and enforces a policy as on an older kernel: to see the gaps your users' kernels give, or to give a fleet the same plan. A cap above the kernel's ABI has no effect.

```rust
use procage::linux::{CageExt, CageOptionsExt};
use procage::policy::Policy;
use procage::{Cage, CageOptions};

// What does this policy get on Debian 12 (Linux 6.1, ABI 2)?
let cage = Cage::with_options(&Policy::default(), &CageOptions::default().with_landlock_abi(2))?;
assert_eq!(cage.landlock_abi(), 2);
```

## PID namespace

On tier T1 every spawn runs in a PID namespace of the run's own: the program sees itself as pid 2 under an init of procage's (pid 1), which reaps orphans and reports the program's exit status. The receipt says so (`backend.pid_namespace`).

- **The run is the namespace.** Ending it (drop, `Child::kill`, or the end of `output`) kills the init, and the kernel kills every process in the namespace, including daemons, double-forked grandchildren and new sessions. So `Lifetime::Run` refuses nothing on T1: `setsid`, `setpgid` and daemonizing programs (git's `gc --auto`) work, and `Lifetime::Tree` behaves like `Run`.
- **A dead caller ends it too.** The init watches the caller through a process file descriptor and exits when the caller does, so a crashed harness leaves no processes behind. Where pidfds are refused, the init dies with procage's helper process instead.
- **Signals stay inside.** No process outside the namespace has a pid there, so `Signals::SelfAndChildren` holds below Landlock ABI 6 without a supervisor.
- **Signals to the child reach the program.** `Child::id()` is the host pid of procage's helper process, which passes every signal it can catch on to the program's process group, so `kill(child.id(), SIGTERM)` and the CLI's forwarding work as without the namespace. `SIGKILL` to it kills the program; `SIGSTOP` stops only the helper.
- **The program itself**, on every tier: `child.program_id()` is its host pid (for a debugger or `/proc`), and `child.signal_program(signal)` signals it alone through a process file descriptor, never a process that took its pid.
- **Pids are the namespace's.** A pid the program prints (`$!`, a pid file) is a namespace pid; on the host, the last field of `NSpid` in `/proc/<pid>/status` maps it.
- **Cost.** The namespace adds one fork per spawn, about 0.2 ms (see [benchmarks](@/docs/testing.md#benchmarks)).

`Signals::SameUser` starts no namespace, since it lets the program signal processes outside the run. `Cage::exec` cannot start one (the calling process cannot enter a PID namespace itself) and keeps refusing `setsid` under `Lifetime::Run`.

## Signals below Landlock ABI 6

`Signals::SelfAndChildren` lets the program signal itself and the processes of its run. From Landlock ABI 6 (Linux 6.12) Landlock's signal scope enforces it on both tiers, and seccomp refuses to make a process group a file's owner ([below](#signals-through-a-file)). Below it, tier T1 relies on the run's [PID namespace](#pid-namespace), in which no other process has a pid.

Tier T2 has no namespace, so the run's seccomp supervisor decides every `kill`, `tkill`, `tgkill`, `rt_sigqueueinfo`, `rt_tgsigqueueinfo`, `pidfd_send_signal` and `fcntl(F_SETOWN)`:

- **The run is its session** (with `Tty::Inherit`, its process group). Under `Lifetime::Run` no process can leave it, so a daemonized grandchild still counts; under `Lifetime::Tree`, a process that starts a session of its own reaches that session only.
- **A signal to another process of the run** is sent by the supervisor through a process file descriptor it checked, never by number, since a pid can be reused. It carries the caller's pid and uid (`si_code` is `SI_QUEUE`).
- **A call aimed at the caller's own process, thread or process group** runs as asked.
- **Everything else fails with `EPERM`**: a process outside the run, `kill(-1)`, a thread of another process, a `siginfo` with a code only the kernel may use, any other file owner.

Each checked signal costs a round trip to the parent (tens of microseconds). Nothing is trapped from ABI 6 or on T1.

The supervisor takes the child's `pidfd_send_signal` descriptor with [`pidfd_getfd`](#loopback-and-proxy-only-networking), like loopback networking: where that is refused (Docker's default profile without `CAP_SYS_PTRACE`), or with `Cage::exec`, the construct is a gap, and `Relax::signals_same_user()` is the named way out.

## Signals through a file

A process can signal without a signal call: it makes another process, or a process group, the owner of a file (`F_SETOWN`), chooses the signal (`F_SETSIG`), and the kernel sends it when the file is ready. procage closes that way too:

- `Signals::None`: no file gets an owner. `F_SETOWN`, `F_SETOWN_EX`, `FIOSETOWN` and `SIOCSPGRP` fail with `EPERM`, for the program itself as well. A server that sets itself as the owner of a socket (nginx in its master process) needs `Signals::SelfAndChildren`.
- `Signals::SelfAndChildren` from Landlock ABI 6: `F_SETOWN` with a process works, and Landlock drops a signal that would leave the run. A process group is refused, as are the calls that name the owner in memory: kernels without the fix of [CVE-2026-72183](https://www.cve.org/CVERecord?id=CVE-2026-72183) could signal the caller's whole group. Below ABI 6 on T2, the supervisor decides, as above.

## Loopback and proxy-only networking

`Network::Loopback` (both tiers) and `Network::Proxy` on T2 have no network namespace: the run's seccomp supervisor in the parent decides every `connect`, `bind` and `listen`. It takes a duplicate of the child's socket (`pidfd_getfd`, Linux 5.6), checks that it is a TCP stream socket, reads the address once into its own memory, decides, and performs the call itself on the duplicate. The kernel never reads the child's arguments again, so a sibling thread can neither change the address after the check nor swap the socket. The child gets the kernel's answer (`0`, `EINPROGRESS`, `ECONNREFUSED`, …), and one slow connect never delays another call. Only TCP stream sockets for IPv4 and IPv6 exist in the run (and Unix sockets where `ipc.unix_sockets` names paths); UDP, raw, packet, SCTP and MPTCP sockets and Fast Open sends are refused.

| Setting | Connect | Bind | Listen |
|---|---|---|---|
| `Proxy` (T2) | the run's own proxy listeners only (fresh loopback ports per run) | refused | refused |
| `Loopback(ports)` | `127.0.0.0/8` and `::1` at the ports (an IPv4-mapped address counts as its IPv4 address) | loopback at the ports, never `0.0.0.0` or `::`, never a privileged port; port 0 only with `Ports::Any` | only a socket bound there |

Every refusal is `EPERM` and, with violation reporting, a violation naming the operation and the address. A Unix socket's `connect` and `bind` resolve a path in the child's context, so the kernel carries them out; a TCP socket swapped in meanwhile is refused by the child's Landlock domain, which handles TCP with no port rule. The run's proxy keeps serving, and its listeners stay bound, until no process of the run is left, so no other program can take a port the run may connect to. The receipt's `backend.network` says `supervisor`.

`Network::Proxy` on T1 keeps the network namespace as its boundary and uses the supervisor for one call only: `connect`, to route programs that ignore the proxy variables ([transparent egress](@/docs/proxy.md#programs-that-ignore-the-proxy-variables-linux-t1)). The child, before it is restricted, makes every address local to its namespace and the run addresses unreachable to datagrams, then opens the run's DNS socket on port 53, which the parent serves. The supervisor makes a connect to the proxy ports as asked, relays a TCP connect to a run address or an allowlisted range to the proxy's transparent listener, and refuses every other one; a Unix socket's connect is the kernel's, and a UDP socket's stays in the namespace. Where the supervisor cannot run, the cage is built without the routing. The receipt says `transparent`, or `namespace` without the routing.

The parent needs the right to take the child's descriptors; a stock kernel gives it. Where it is missing, the cage is a capability gap naming the cause, never a weaker sandbox: an enclosing seccomp listener, Yama `ptrace_scope` 3, or a seccomp profile that refuses `pidfd_getfd`. **Docker's default profile allows `pidfd_getfd` only with `CAP_SYS_PTRACE`**: run the container with `--cap-add SYS_PTRACE` (for a non-root user this adds no effective capability). `Cage::exec` leaves no parent to supervise and is refused. A supervised connect costs about 64 µs, a spawn about 0.1 ms more.

## Mounts that cannot be moved

On T1 another process with write access could replace a planned mount path with a symbolic link or another directory between planning and mounting. procage fixes the object of each protect, hide and pin when the cage is made, and of each cover when the spawn plans it. The child opens every path from `/` without following any link (`openat2` with `RESOLVE_NO_SYMLINKS`), checks the device and inode, and mounts on that descriptor with the mount's flags set before it is attached. Otherwise the spawn fails with `SpawnError::MountMoved`, naming the path and the link, if any. A cover whose file was removed is skipped, as a file created after the spawn is never covered. A protected or hidden object replaced after the cage was made (an editor's atomic save, for example) refuses every later spawn: make a new cage.

## Reading everything except secrets

A policy that reads `/` reaches the paths of the `secrets`, `trust-handoff` and `persistence` classes, and other processes' `/proc` entries.

- On **T1** the class paths that exist at spawn are masked.
- On **T2** a hidden path (an `Access::Hide` rule, or the secrets class) that no write rule reaches is kept out by granting the trees around it entry by entry, as listed at spawn: entries added later on the way are denied, the directories on the way cannot be listed, symbolic links on the way are not followed, and `stat` of the hidden path still works.
- A hidden or protected path **inside a writable tree** cannot be kept out on T2, and a write grant bound around one fails the spawn.

Each of these is an approximation accepted with `LowerOptions::accept_spawn_snapshot()`. The cage mounts no `/proc` of its own (T1's PID namespace leaves the host's in place), so a rule or grant that reaches `/proc` beyond `/proc/self` and `/proc/thread-self` (on `/` or `/proc`, through a symbolic link to them, or a grant bound to such a path) exposes other processes' arguments, though not their environment: the approximation `proc-other-processes`, accepted only by name (`LowerOptions::allow(Construct::ProcOtherProcesses)`).

Looking for class paths under writable trees walks them; a tree with more entries than the walk limit (`CageOptions::with_walk_limit`, 200,000 by default) fails the spawn with `SpawnError::Walk` rather than going unchecked.

## Unix sockets

`ipc.unix_sockets` allows `AF_UNIX` sockets when the network is off or `Network::Ip`. From ABI 9 Landlock enforces it exactly on both tiers: a pathname socket outside the allowed paths cannot be connected to, abstract sockets are scoped to the run, and the D-Bus, systemd and engine sockets need no cover. With `Network::All`, every pathname socket stays reachable, on every ABI. On T1 below ABI 9, abstract sockets stay inside the cage's network namespace, and every listening socket outside the allowed paths, as listed in `/proc/net/unix` at spawn, is masked; sockets bound later stay reachable (an approximation accepted with `accept_spawn_snapshot()`). With `Network::Ip` there is no network namespace, so on T1 abstract sockets are kept out by the scope from ABI 6 and the setting is refused below it. T2 below ABI 9 cannot restrict pathname sockets and refuses the setting.

The D-Bus, systemd and container-engine sockets are kept out by the [socket classes](@/docs/hard-deny.md#the-socket-classes).

## What the tests observe

A denied file access fails with "Permission denied". On T1 a protected subtree is a read-only file system that neither `umount` nor a remount undoes. The [threat model](@/docs/threat-model.md) lists the escape canaries per tier.

## Syscall allowlist

procage's filter refuses what the policy's rules name and allows the rest. A Linux layer can turn that around: `syscalls_allow` lists the system calls the program may make, and every other call fails with `ENOSYS` (the answer for a call the kernel does not have, so a C library falls back where it can: `clone3` to `clone`).

```json
{ "version": 2, "base": "runtime", "linux": { "syscalls_allow": ["@renderer", "inotify_init1"] } }
```

```rust
use procage::policy::linux::{Layer, SyscallSet};
policy.linux = Some(Layer::default().with_syscalls_allow(SyscallSet::renderer()));
```

An entry is a call's name or a group. Groups stay as written in the policy (its digest covers the names, not their contents) and grow with procage's revisions:

| Group | Calls |
|---|---|
| `@startup` | What a dynamically linked program needs to load, start its threads and work on descriptors it opens: `access arch_prctl brk clock_getres clock_gettime clock_nanosleep clone clone3 close exit exit_group faccessat faccessat2 fcntl fstat fstatfs futex getcwd getdents64 getegid geteuid getgid getpid getppid getrandom gettid gettimeofday getuid ioctl lseek lstat madvise mmap mprotect mremap munmap nanosleep newfstatat open openat poll ppoll pread64 prlimit64 read readlink readlinkat readv rseq rt_sigaction rt_sigprocmask rt_sigreturn sched_getaffinity sched_yield set_robust_list set_tid_address sigaltstack stat statfs statx sysinfo tgkill uname write writev` |
| `@renderer` | `@startup`, and event loops, pipes, socket messages, timers, sealed memory and file updates a renderer or converter (Node.js, a headless browser's helper) makes: `capget dup dup2 dup3 epoll_create1 epoll_ctl epoll_pwait epoll_pwait2 epoll_wait eventfd2 fallocate fdatasync flock fsync ftruncate getpriority getrusage memfd_create membarrier mkdirat pipe2 prctl preadv pselect6 pwrite64 pwritev recvfrom recvmsg renameat renameat2 sched_getparam sched_getscheduler sendmsg sendto setpriority shutdown timerfd_create timerfd_gettime timerfd_settime times unlinkat utimensat` |

What the list allows, the rest of the policy still decides: the filter checks the deny rules (hard-deny classes, the network and fork rules, `Exec::Never`, your `syscalls_deny`) first, so listing `socket` under `Network::None` still refuses IP sockets with `EPERM`. A call a group lacks on the running architecture (`open` on aarch64) is left out. Beyond the list, the filter always allows the calls the child makes to start the program (`execve`, the listener handover: `close exit exit_group pipe2 prctl recvfrom rt_sigreturn sendmsg write`). With [violation reports](@/docs/violations.md) on, every refused call is recorded by name as `NotGranted`, so a run under a too-narrow list says what to add.

Call names are those of x86_64 and aarch64 up to Linux 6.17 (`procage::policy::linux::syscall_names()`); a name procage does not know is a policy error, in `syscalls_allow` and in `syscalls_deny`. Without an allowlist, a call numbered above the newest procage knows fails with `ENOSYS` too: a newer kernel's calls are refused until procage knows them. The list costs nothing measurable per spawn; each call passes a balanced tree of comparisons. On macOS a Linux layer is the approximation `linux-layer`.

### Restricting your own process

A program that does its set-up first (loads fonts, starts worker threads) and then only works on untrusted input can narrow itself the same way:

```rust
use procage::linux::{OnRefusal, restrict_self};
use procage::policy::linux::SyscallSet;

restrict_self(&SyscallSet::renderer(), OnRefusal::KillProcess)?;
```

Every thread of the process changes at once or none does; the filter is irreversible, stacks on any the process already has, and sets `no_new_privs`. The process keeps exactly the set, `exit`, `exit_group` and `rt_sigreturn`; `OnRefusal::Enosys` answers other calls with `ENOSYS`, `OnRefusal::KillProcess` ends the process with `SIGSYS`. Errors: `RestrictError::UnsupportedArch` (neither x86_64 nor aarch64), `NoNewPrivs` and `Filter` (the kernel refused, with its error), `Thread { tid }` (a thread could not be synchronised, for example one with a filter of its own).

## Memory limit for the run

`limits.run_memory_bytes` is one budget for every process of a run together. The kernel holds such a limit only in a cgroup, so name a cgroup v2 directory you may write:

```rust
use procage::linux::CageOptionsExt;

policy.limits.run_memory_bytes = Some(512 << 20);
let cage = Cage::with_options(&policy, &CageOptions::default().with_cgroup(".."))?;
```

Each run gets a cgroup of its own there, entered before the program starts and removed with the run. A run that needs more is ended whole (`SIGKILL`); runs beside it and your process go on. The [receipt](@/docs/receipts.md) says so (`run_memory.limit_reached`) and gives the most the run used. Swap is off for the run. The limit counts what the kernel charges to the run: private and shared memory, files in memory file systems, page cache (reclaimed first) and kernel memory. It works on both tiers and adds 0.1 to 0.2 ms per spawn.

**Where the directory comes from.** In a systemd service (systemd 254 or later), these two lines give the service a subtree of its own and put it in a cgroup below it, so the directory is `..`:

```ini
[Service]
Delegate=memory
DelegateSubgroup=host
```

A relative path starts at your process's own cgroup. Elsewhere, create the subtree yourself: you need write access to the directory, its `cgroup.procs` and its `cgroup.subtree_control`, the memory controller must reach it, and your process must run in a cgroup *below* it, because a cgroup that limits its children holds no process itself. procage turns the controller on inside the directory and touches nothing else.

**When it cannot hold,** making the cage fails with the gap `limit-run-memory` and the reason: no directory named, no cgroup v2, cgroups mounted read-only (a container's default), your process in the wrong cgroup, or a write rule that reaches the cgroup file system, with which the run could lift its own limit. `Cage::exec` cannot hold it either: nobody would end the run. `Relax::no_run_memory_limit()` drops the limit by name.

While the limit is set, `clone3` fails with `ENOSYS` even with the `namespaces` class waived: it can start a process in another cgroup. C libraries fall back to `clone`.

## Limits

- No private `/proc` (Docker refuses mounting a fresh one, and T1's PID namespace leaves the host's in place): reaching other processes' `/proc` entries is an [approximation](#reading-everything-except-secrets). On T2 there is no PID namespace: below Landlock ABI 6 the run's [seccomp supervisor](#signals-below-landlock-abi-6), which needs `pidfd_getfd`, keeps signals within the run.
- On T2 with `Lifetime::Tree`, a descendant that double-forks into a session of its own outlives the run; on T2 a caller that dies takes only the child with it.
- `limits.data_bytes` limits each process (`RLIMIT_DATA`), not the run: a program that forks may use it once per process. [`limits.run_memory_bytes`](#memory-limit-for-the-run) limits the run, given a cgroup.
- Loopback networking is TCP only: UDP sockets are refused. Programs that ignore the proxy variables reach the network only on T1. Loopback networking, and proxy-only networking on T2 (which needs a [proxy of the cage's own](@/docs/proxy.md)), need [`pidfd_getfd`](#loopback-and-proxy-only-networking): a gap where the parent may not take the child's descriptors.
- Protect, and hide inside a writable tree, are gaps on T2; glob rules are gaps on both tiers.
- Below Landlock ABI 2 no file moves or links between directories (`EXDEV`). From ABI 2 they do within the writable trees and the run's `TMPDIR`; Landlock refuses a move that would give a file a right it lacks, or take it out of a read-only tree.
- The probe is cached per process, not per boot.
- Case-folding directories (ext4 `casefold`) are untested: no lane has one. Landlock rules and the T1 mounts follow inodes, not spellings; how the data-class names found at spawn match in such a directory is not measured.

## Options

| `CageOptions` | Purpose |
|---|---|
| `with_lower(LowerOptions)` | Lowering options: accepted approximations, rule limit |
| `with_tier(Tier)` | Ask for T1 or T2 instead of the strongest available (`procage::linux::CageOptionsExt`) |
| `with_landlock_abi(u8)` | Behave as on an older kernel (`procage::linux::CageOptionsExt`) |
| `with_home(path)` | One more home directory for the data-driven classes (`procage::linux::CageOptionsExt`) |
| `with_runtime_dir(path)` | One more runtime directory for the socket classes (`procage::linux::CageOptionsExt`) |
| `with_cgroup(path)` | The directory for the runs' cgroups, for a [memory limit for the run](#memory-limit-for-the-run) (`procage::linux::CageOptionsExt`) |
| `with_walk_limit(usize)` | Entries one spawn may visit looking for class paths under writable trees |
| `with_violations()` | [Violation reports](@/docs/violations.md) |
| `with_link_audit(LinkAudit)`, `with_link_exemption(path)`, `with_handoff_audit()` | [Audits](@/docs/audits.md) |
| `with_policy_in_receipt()` | The policy in each [receipt](@/docs/receipts.md) |

## Violation reports

With `CageOptions::with_violations`, every system call the seccomp filter refuses is reported exactly, on both tiers and without privileges; Landlock's file, network and signal denials are not. See [Violations](@/docs/violations.md#how-it-works-on-linux).
