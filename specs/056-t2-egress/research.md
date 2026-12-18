# Research: allowlisted egress on Linux T2, and loopback on Linux

Written 2026-12-18 against procage 0.8.0. Statements about the kernel cite
its documentation; everything else is marked **to be measured** and is
measured before the plan is accepted, on the CI lanes named below.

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

**To be measured**: (a) result codes of the parent's connect for blocking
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

**To be measured**: a canary that swaps an unbound and a bound TCP socket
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

- Docker's default seccomp profile allows `seccomp`; `pidfd_getfd`,
  `pidfd_open` and `pidfd_send_signal` were added to it in 2020. **To be
  measured** on a Docker lane with the current engine.
- Yama (`ptrace_scope`, kernel Yama documentation): 0 and 1 allow a parent
  to attach to its descendant; 2 needs `CAP_SYS_PTRACE`; 3 forbids attach.
  **To be measured**: Ubuntu 24.04 and 26.04 default to 1.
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
