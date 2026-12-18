# Research: allowlisted egress on Linux T2, and loopback on Linux

Written 2026-12-18 against procage 0.8.0. Statements about the kernel cite
its documentation; everything else was marked to be measured and is recorded in R9.

## R1. Why the kernel cannot run the decided call

- `seccomp_unotify(2)`: the supervisor receives the syscall number and
  registers. Pointer arguments live in the target's memory, which another
  thread can change after the supervisor read it. The page describes
  `SECCOMP_USER_NOTIF_FLAG_CONTINUE` (Linux 5.5) as letting the kernel run
  the call with the target's (possibly changed) arguments and warns against
  using it to enforce a security policy.
- Consequence: for IP calls the supervisor performs the call itself with its
  own copy of the arguments. `CONTINUE` is used only where a kernel layer
  makes the race harmless (R4).

## R2. Interfaces used

| Interface | Kernel | Source |
|---|---|---|
| `SECCOMP_RET_USER_NOTIF`, `SECCOMP_FILTER_FLAG_NEW_LISTENER` | 5.0 | `seccomp(2)`, `seccomp_unotify(2)` |
| `SECCOMP_IOCTL_NOTIF_ID_VALID` (stale-call check) | 5.0 | `seccomp_unotify(2)` |
| `pidfd_open` | 5.3 | `pidfd_open(2)` |
| `pidfd_getfd` (needs `PTRACE_MODE_ATTACH_REALCREDS`) | 5.6 | `pidfd_getfd(2)` |
| `SECCOMP_FILTER_FLAG_WAIT_KILLABLE_RECV` (optional) | 5.19 | `seccomp(2)` |
| Landlock `LANDLOCK_ACCESS_NET_BIND_TCP`, `CONNECT_TCP` (ABI 4) | 6.7 | kernel Landlock documentation |
| `process_vm_readv` (address read; same ptrace check) | 3.2 | `process_vm_readv(2)` |

`seccomp(2)` documents `EBUSY` when a listener is requested while a filter
with a listener is already installed: an outer notification sandbox makes
the supervisor impossible, as it does today for `Exec::Never` (spec 051).

Not used: `SECCOMP_IOCTL_NOTIF_ADDFD` (5.9) — injecting a socket the parent
connected would drop the options and binding the child set on its own;
newer seccomp flags announced for later kernels are not relied on.

## R3. Performing the call on a duplicate

`pidfd_getfd(2)` returns a new descriptor for the same open file
description. Connecting, binding or listening on it changes the socket the
child holds. File status flags (`O_NONBLOCK`) are shared, so a non-blocking
child gets `EINPROGRESS` from the parent's connect.

The family, type and protocol are read from the duplicate
(`SO_DOMAIN`, `SO_TYPE`, `SO_PROTOCOL`, `socket(7)`): the object checked is
the object acted on, whatever the child does to its descriptor table
meanwhile. The socket's owner is set at `socket()` time by the child.

**Measured in R9** (all but (b) and (d)): (a) result codes of the parent's connect for blocking
and non-blocking sockets, refused ports and a full backlog on loopback;
(b) `EINTR` behaviour of an interrupted blocking connect, with and without
killable waiting; (c) median added latency per connect (target ≤ 100 µs) and
the spawn overhead of the supervisor (target ≤ 0.5 ms); (d) that a Unix
listener performed by the parent reports the parent's pid as peer
credentials (`unix(7)`, `SO_PEERCRED`).

## R4. Unix sockets and the descriptor-swap race

A Unix socket's `connect` and `bind` resolve a path in the caller's mount
namespace, under its Landlock domain and credentials, so they must run in
the child (`CONTINUE`). A sibling thread can put another socket at the same
descriptor number after the check. With the filter's `socket()` rule, the
only other socket kind is a TCP socket; with Landlock ABI 4 handling
`CONNECT_TCP` and `BIND_TCP` without a rule, the child's own TCP connect or
bind is refused by the kernel. Landlock's port hooks do not see Fast Open,
which the filter refuses by flag; they do not see `listen`'s implicit bind,
which is why `listen` is always performed by the supervisor.

**Measured in R9**: a canary that swaps an unbound and a bound TCP socket
onto a Unix socket's descriptor during `connect`, `bind` and `listen`, 100 000
iterations, on ABI 4+ kernels.

## R5. Socket kinds refused at `socket()`

The type argument is masked with `SOCK_TYPE_MASK` (`SOCK_NONBLOCK` and
`SOCK_CLOEXEC` are flags, `socket(2)`). Allowed: `SOCK_STREAM` with protocol
0 or `IPPROTO_TCP`. Refused among others: `IPPROTO_MPTCP` (262, `mptcp`
documentation), `IPPROTO_SCTP` (its `connectx` takes addresses through
`setsockopt`), `SOCK_DGRAM` (UDP, UDP-Lite and ICMP "ping" sockets, which
`net.ipv4.ping_group_range` enables for all groups on some distributions,
`icmp(7)`), `SOCK_RAW`, `SOCK_SEQPACKET`, `AF_PACKET`, `AF_NETLINK`.
`MSG_FASTOPEN` is in the flags register of `sendto`, `sendmsg` and
`sendmmsg` (`tcp(7)`), so a filter can refuse it without reading memory.

## R6. Containers and Yama

- Docker's default seccomp profile allows `seccomp`, `pidfd_open` and
  `pidfd_send_signal`; `pidfd_getfd` only with `CAP_SYS_PTRACE` (measured,
  R9).
- Yama (`ptrace_scope`, kernel Yama documentation): 0 and 1 allow a parent
  to attach to its descendant; 2 needs `CAP_SYS_PTRACE`; 3 forbids attach.
  Ubuntu 24.04 and 26.04 default to 1 (R9).
- Runtimes that install their own notification listener (system-call
  interception in some container managers): a gap (`EBUSY`), **to be
  measured** where a lane exists.

## R7. Prior art

- Syd (an unprivileged seccomp-notify sandbox) uses `pidfd_getfd` and
  `SECCOMP_IOCTL_NOTIF_ADDFD` to act on the sandboxed process's behalf and
  documents `CONTINUE` as a race it avoids where it can.
- gVisor confines networking with its own user-space stack; rejected here
  as a second network implementation in the trusted base.
- macOS: procage's profile already allows outbound connections to the
  run's proxy ports only; this change gives T2 the same contract.

## R8. Canary plan (T2 lane, and T1 where noted)

R-36 on T2: direct TCP over IPv4, IPv6 and an IPv4-mapped address; UDP;
DNS to the configured resolver and to `127.0.0.53`; Fast Open
(`sendto` and `sendmsg` with `MSG_FASTOPEN`); MPTCP; SCTP; raw and ping
sockets; another loopback port; another run's listener; `bind` and
`listen` (bound and unbound); io_uring (stays hard-denied). Race canaries:
address flip, descriptor swap (R4). Loopback on T1 and T2: bind/listen/
accept on `127.0.0.1` and `::1`, a host service on loopback, refusals for
`0.0.0.0`, `::`, non-loopback addresses, privileged ports and UDP.
Supervisor failure: simulated outer listener; a non-dumpable child.

## R9. Measured (2026-12-18)

Docker Desktop on Apple silicon, Linux 7.0.14-linuxkit (aarch64, Landlock
ABI 8), the containers of `just linux` (T2), `just linux-egress` (T2 with
`CAP_SYS_PTRACE`) and `just linux-t1` (T1), user `nobody`.

- **Docker's default seccomp profile refuses `pidfd_getfd`** with `EPERM`
  unless the container has `CAP_SYS_PTRACE` (the profile lists it with
  `kcmp` and `process_madvise` under that capability); `pidfd_open` and
  `process_vm_readv` are allowed. With
  `--cap-add SYS_PTRACE` (no effective capability for a non-root user)
  every canary passes. Decision: the cage probes `pidfd_getfd` on the
  parent itself when it is made, and a refusal is a gap naming the remedy;
  the CI container job runs both profiles (R-36 asserts the gap under the
  default one). containerd's default profile has the same source.
- **Yama**: absent in Docker Desktop's kernel; Ubuntu 24.04 and 26.04 ship
  `ptrace_scope` 1 (the CI runners: parent to descendant allowed).
- **Thread lookups**: `pidfd_open` of a thread that does not lead its group
  fails with `ENOENT` on Linux 7.0 (`EINVAL` before 6.9); the supervisor
  then opens the group leader named in `/proc/<tid>/status`.
- **Result codes**: blocking connect to a listening loopback port `0`;
  non-blocking `EINPROGRESS`; malformed calls answered as the kernel does
  (`AF_UNSPEC` connect `0`, IPv6 address on an IPv4 socket `EAFNOSUPPORT`,
  8-byte and 129-byte lengths `EINVAL`, unreadable address `EFAULT`,
  `/dev/null` `ENOTSOCK`, closed number `EBADF`).
- **Races** (20,000 and 100,000 iterations per run, T1 and T2): address
  flip — about 30 % of connects reached the allowed port, the rest `EPERM`,
  0 reached the forbidden one; descriptor swap with Unix sockets (T1, the
  spawn snapshot below ABI 9) — 0 reached the forbidden port, and about
  6 % of the calls were TCP calls the kernel carried out after `CONTINUE`
  and Landlock refused (`EACCES`): the backstop is what closes that race.
- **Worker pool**: with 256 connects blocked on a full backlog, a connect
  to a listening port was answered in 0–4 ms; the run ended with the
  others pending.
- **Latency** (`PROCAGE_MEASURE=1`, medians): a loopback connect 8 µs
  unsupervised, 72 µs supervised (+64 µs; target ≤ 100 µs); a spawn of
  `/bin/true` +144 µs on T1 and +102 µs on T2 (target ≤ 0.5 ms).
- **Not measured**: `EINTR` of a blocking connect interrupted by a signal
  (killable waiting, 5.19, is used where offered); peer credentials of a
  Unix listener the parent listened on (the parent's, per `unix(7)`).
