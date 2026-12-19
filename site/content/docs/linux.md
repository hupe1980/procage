+++
title = "Linux backend and tiers"
description = "How procage combines Landlock, seccomp and namespaces on Linux into tiers T1 and T2, what each Landlock ABI changes, how to test against older kernels, and its limits."
weight = 60

[extra]
group = "Backends"
nav = "Linux (tiers)"
+++

Linux has no single sandbox call. procage combines kernel features into a **tier**, chosen by what the host allows:

| Tier | Uses | Needs | Typical hosts |
|---|---|---|---|
| **T1** | User, mount, IPC, UTS and (unless the policy allows all networking) network namespaces, mounts, Landlock, seccomp | Unprivileged user namespaces, mounts by descriptor (`openat2`, `open_tree`, `fsmount`, `mount_setattr`, `move_mount`) and Landlock ABI 1+ | Most desktop distributions |
| **T2** | Landlock and seccomp only | Landlock ABI 1+ | A Docker container with default settings; hosts that restrict user namespaces (for example Ubuntu's AppArmor restriction) |
| none | | | Preparing a cage fails with `Unsupported`; procage never runs a child unsandboxed |

`procage::linux::probe()` measures the host once per process: the Landlock ABI (asked of the kernel, since distributions backport Landlock) and whether a user namespace with mounts works, tried in a throwaway child with the same calls the T1 child makes. `Cage::with_options` picks the strongest tier unless `CageOptionsExt::with_tier` (`procage::linux`) asks for one; asking for T1 where it is unavailable is `Unsupported`. Ending a run signals the child, its descendants and its session through process file descriptors, each checked against the start time listed in `/proc`, so a pid reused meanwhile by another process is never signalled; where the seccomp profile refuses them, `probe().pidfd_errno` says so and processes are signalled by pid.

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

The parent-death signal belongs to the thread that forks the child, not to the process: were that thread to exit, the kernel would kill the run. So each spawn (`spawn`, `spawn_async`, the Python and Node.js packages) forks on a thread of the run's own, started by the calling thread, which lives until the child has exited; the calling thread waits for the fork. A run therefore outlives the thread that started it (a pool worker, a Python thread, tokio's blocking threads) and still dies with the process. Started by the calling thread, the run's thread passes on what a fork there would have: that thread's seccomp filters, Landlock domain, `no_new_privs`, credentials and namespaces.

## Landlock ABIs

Both tiers accept Landlock ABI 1 (Linux 5.13) and later. What an older ABI cannot express is a capability gap or, where noted, a stricter rule.

| ABI | Linux | For example | Below it |
|---|---|---|---|
| 1 | 5.13 | Ubuntu 22.04 (5.15) | No sandbox at all |
| 2 | 5.19 | Debian 12 (6.1) | Files cannot move or link between directories: such a move fails with `EXDEV` |
| 3 | 6.2 | Ubuntu 22.04 HWE, 23.10 | Landlock cannot deny truncation, so procage refuses `truncate` by path and `open` with `O_TRUNC` without write access *everywhere*, also inside writable paths (truncate through a descriptor opened for writing instead), and `openat2` fails with `ENOSYS`. |
| 4 | 6.7 | Ubuntu 24.04 (6.8) | No TCP rules: with the network off seccomp still refuses IP sockets, but a TCP socket the caller hands over can connect (tier T2) |
| 6 | 6.12 | Debian 13, RHEL 10 | No signal scope: `Signals::SelfAndChildren` is a gap. Abstract Unix sockets are not scoped |
| 9 | 7.1 | | No Unix-socket rules: `ipc.unix_sockets` is approximated on T1 and refused on T2 |
| 10 | 7.2 | | No UDP rules: with the network off, a UDP socket the caller hands over can send |

RHEL 9.6 has ABI 5 through backports. procage uses Landlock rights up to ABI 11 (`procage::linux::BACKEND_MAX_ABI`); the [kernel matrix](@/docs/testing.md#where-they-have-run) runs every step of the table, and ABI 11, on a mainline kernel. ABI 11's no-new-privileges flag changes nothing: the child sets no-new-privileges itself before its seccomp filter on every kernel.

### Testing against older kernels

`CageOptionsExt::with_landlock_abi` (`use procage::linux::CageOptionsExt`) lowers and enforces a policy as on an older kernel: to see which gaps your users' kernels give, or to give every host of a fleet the same plan. A cap above the kernel's ABI has no effect.

```rust
use procage::linux::{CageExt, CageOptionsExt};
use procage::policy::Policy;
use procage::{Cage, CageOptions};

// What does this policy get on Debian 12 (Linux 6.1, ABI 2)?
let cage = Cage::with_options(&Policy::default(), &CageOptions::default().with_landlock_abi(2))?;
assert_eq!(cage.landlock_abi(), 2);
```

## Loopback and proxy-only networking

`Network::Loopback` (both tiers) and `Network::Proxy` on T2 have no network namespace: the run's seccomp supervisor in the parent decides the network instead. The filter traps `connect`, `bind` and `listen`; the supervisor takes a duplicate of the child's socket (`pidfd_getfd`, Linux 5.6), checks on it that it is a TCP stream socket, reads the address once into its own memory, decides, and performs the call itself on the duplicate, returning the kernel's answer (`0`, `EINPROGRESS`, `ECONNREFUSED`, …) as the child's. The kernel never reads the child's arguments again, so a sibling thread can neither change the address after the check nor put another socket at the descriptor. Blocking connects are carried out by a pool of workers per run (at most 512), so one slow connect never delays another call. The filter allows only TCP stream sockets for IPv4 and IPv6 (and Unix sockets where `ipc.unix_sockets` names paths) and refuses Fast Open sends; UDP, raw, packet, SCTP and MPTCP sockets are refused.

| Setting | Connect | Bind | Listen |
|---|---|---|---|
| `Proxy` (T2) | the run's own proxy listeners only (fresh loopback ports per run) | refused | refused |
| `Loopback(ports)` | `127.0.0.0/8` and `::1` at the ports (an IPv4-mapped address counts as its IPv4 address) | loopback at the ports, never `0.0.0.0` or `::`, never a privileged port; port 0 only with `Ports::Any` | only a socket bound there |

Every refusal is `EPERM` and, with violation reporting, a violation naming the operation and the address. A Unix socket's `connect` and `bind` resolve a path in the child's context, so the kernel carries them out; a TCP socket swapped in meanwhile is refused by the child's Landlock domain, which handles TCP with no port rule. The run's proxy keeps serving, and its listeners stay bound, until no process of the run is left, so no other program can take a port the run may connect to. The receipt's `backend.network` says `supervisor`.

`Network::Proxy` on T1 keeps the network namespace as its boundary and uses the supervisor for one call only: `connect`, to route programs that ignore the proxy variables ([transparent egress](@/docs/proxy.md#programs-that-ignore-the-proxy-variables-linux-t1)). The child, before it is restricted, makes every IPv4 address local to its namespace (one route, `local 0.0.0.0/0 dev lo`) and opens the run's DNS socket on port 53, which the parent serves. The supervisor makes a connect to the proxy ports as asked, relays a TCP connect to a run address or an allowlisted range to the proxy's transparent listener, and refuses every other one; a Unix socket's connect is the kernel's, and a UDP socket's stays in the namespace. Where the supervisor cannot run, the cage is built without the routing. The receipt says `transparent`, or `namespace` without the routing.

The parent needs the right to take the child's descriptors. A stock kernel gives it (Yama `ptrace_scope` 1 lets a parent reach its descendants). Where it is missing, the cage is a capability gap naming the cause, never a weaker sandbox: an enclosing seccomp listener (another sandbox's supervisor), Yama `ptrace_scope` 3, or a seccomp profile that refuses `pidfd_getfd`. **Docker's default profile allows `pidfd_getfd` only with `CAP_SYS_PTRACE`**: run the container with `--cap-add SYS_PTRACE` (for a non-root user this adds no effective capability), or with a profile that allows the call. `Cage::exec` leaves no parent to supervise and is refused. Measured in Docker on Apple silicon (Linux 7.0): a supervised loopback connect costs about 64 µs more at the median than a plain one, and a spawn about 0.1 ms more.

## Mounts that cannot be moved

On T1 the child mounts after the parent planned the mounts, and another process with write access to the tree could replace a planned path with a symbolic link or rename another directory into its place in between (R-33). procage fixes the object of each protect, hide and pin when the cage is made, and of each cover when the spawn plans it. The child opens every path from `/` without following any link (`openat2` with `RESOLVE_NO_SYMLINKS`), checks the device and inode, and mounts on that descriptor with the mount's flags set before it is attached. Otherwise the spawn fails with `SpawnError::MountMoved`, naming the path and the link, if any. A cover whose file was removed is skipped, as a file created after the spawn is never covered. A protected or hidden object replaced after the cage was made (an editor's atomic save, for example) refuses every later spawn: make a new cage.

## Reading everything except secrets

A policy that reads `/` reaches the paths of the `secrets`, `trust-handoff` and `persistence` classes, and other processes' `/proc` entries.

- On **T1** the class paths that exist at spawn are masked.
- On **T2** a hidden path (an `Access::Hide` rule, or the secrets class) that no write rule reaches is kept out by granting the trees around it entry by entry, as listed at spawn: entries added later on the way are denied, the directories on the way cannot be listed, symbolic links on the way are not followed, and `stat` of the hidden path still works.
- A hidden or protected path **inside a writable tree** cannot be kept out on T2, and a write grant bound around one fails the spawn.

Each of these is an approximation accepted with `LowerOptions::accept_spawn_snapshot()`. Without a PID namespace, a rule or grant that reaches `/proc` beyond `/proc/self` and `/proc/thread-self` (on `/` or `/proc`, through a symbolic link to them, or a grant bound to such a path) exposes other processes' arguments, though not their environment (R-25): the approximation `proc-other-processes`, accepted only by name (`LowerOptions::allow(Construct::ProcOtherProcesses)`).

Looking for class paths under writable trees walks them; a tree with more entries than the walk limit (`CageOptions::with_walk_limit`, 200,000 by default) fails the spawn with `SpawnError::Walk` rather than going unchecked.

## Unix sockets

`ipc.unix_sockets` allows `AF_UNIX` sockets when the network is off or `Network::Ip`. From ABI 9 Landlock enforces it exactly on both tiers: a pathname socket outside the allowed paths cannot be connected to, abstract sockets are scoped to the run, and the D-Bus, systemd and engine sockets need no cover. With `Network::All`, every pathname socket stays reachable, on every ABI. On T1 below ABI 9, abstract sockets stay inside the cage's network namespace, and every listening socket outside the allowed paths, as listed in `/proc/net/unix` at spawn, is masked; sockets bound later stay reachable (an approximation accepted with `accept_spawn_snapshot()`). With `Network::Ip` there is no network namespace, so on T1 abstract sockets are kept out by the scope from ABI 6 and the setting is refused below it. T2 below ABI 9 cannot restrict pathname sockets and refuses the setting.

The D-Bus, systemd and container-engine sockets are kept out by the [socket classes](@/docs/hard-deny.md#the-socket-classes).

## What the tests observe

The tests (`tests/spawn_linux.rs`, `tests/escape_linux.rs`) run in containers on tier T1 (seccomp unconfined) and tier T2 (Docker's defaults, and with `CAP_SYS_PTRACE` for the supervised network), with T2 also forced on the T1 host; the [threat model](@/docs/threat-model.md) lists the canaries per escape class. Beyond those:

- a denied file access fails with "permission denied" (macOS says "operation not permitted");
- on T1 a protected subtree is a read-only file system that neither `umount` nor a read-write remount undoes;
- on T1, 1,000 spawns of a policy with every mount kind, from four threads while four others allocate and lock, all run caged;
- with the Landlock ABI capped at 1, 2, 3 and 5, on both tiers, writes stay in the workspace, the network is off, `ptrace` is refused and no file outside the writable paths can be truncated.

## Limits

- No PID namespace or private `/proc`: keeping signals within the run needs Landlock ABI 6, and reaching other processes' `/proc` entries is an [approximation](#reading-everything-except-secrets).
- With `Lifetime::Tree`, a descendant that double-forks into a session of its own outlives the run.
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
| `with_walk_limit(usize)` | Entries one spawn may visit looking for class paths under writable trees |
| `with_violations()` | [Violation reports](@/docs/violations.md) |
| `with_link_audit(LinkAudit)`, `with_link_exemption(path)`, `with_handoff_audit()` | [Audits](@/docs/audits.md) |
| `with_policy_in_receipt()` | The policy in each [receipt](@/docs/receipts.md) |

## Violation reports

With `CageOptions::with_violations`, every system call the seccomp filter refuses is reported exactly, on both tiers and without privileges; Landlock's file, network and signal denials are not. See [Violations](@/docs/violations.md#how-it-works-on-linux).
