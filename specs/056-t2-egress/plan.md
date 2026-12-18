# Implementation Plan: Allowlisted egress on Linux tier T2, and loopback networking on Linux

**Branch**: `056-t2-egress` (local planning; commits on `main`) | **Date**: 2026-12-18 | **Spec**: [spec.md](spec.md)

## Summary

The run's seccomp notification supervisor, which already serves violation
reporting and `Exec::Never`, becomes the network boundary wherever Linux
has no network namespace to offer one: `Network::Proxy` on tier T2 and
`Network::Loopback` on both tiers. The filter traps `connect`, `bind` and
`listen`; the supervisor duplicates the child's socket (`pidfd_getfd`),
checks family, type and protocol on the duplicate, copies the address
once into its own memory, decides, and performs the call itself on the
duplicate, returning the kernel's result. `socket()` admits only TCP
stream sockets (and Unix sockets where the policy names them); Fast Open
sends are refused by flag. Where no supervisor can run, the cage or the
spawn fails with a typed gap. No new dependency.

## Technical Context

**Language/Version**: Rust 1.99 (edition 2024)
**Primary Dependencies**: `libc` (existing); no new crate
**Storage**: N/A
**Testing**: `cargo test` (policy unit and property tests, filter interpreter tests, supervisor unit tests), the Linux escape suite on T2 and T1 lanes in Docker (`just linux`, `just linux-t1`, `just linux-no-pidfd`), `PROCAGE_ESCAPE_VIOLATIONS=1` and `PROCAGE_ASYNC=1` passes, kernel facts lanes, the mainline kernel matrix (`just kernel`), a fuzz target for the address parser, macOS `just test` and `just escape` (no regression)
**Target Platform**: Linux ≥ 5.13 (tier T1, T2); macOS unchanged
**Project Type**: library (+ Python and Node.js bindings, which call the same Rust)
**Performance Goals**: SC-003: ≤ 100 µs median added per supervised loopback `connect` (10,000 connects), ≤ 0.5 ms median added per spawn (300 spawns)
**Constraints**: constitution IV (the filter and every buffer of the child sequence are built in the parent; the child's new steps are syscalls); `unsafe` only in `linux::sys`; `procage-policy` stays `no_std` + `alloc` and free of `unsafe`
**Scale/Scope**: policy crate (Linux lowering, filter conditions, the endpoint rule and address parser), the Linux backend (filter builder, supervisor, child hand-over, cage and spawn), receipts, escape suite, docs

## Design

### 1. The plan — `procage-policy/src/linux.rs`, `linux/endpoint.rs` (new), `lower/linux.rs`

- `Syscall` gains `connect`, `bind`, `listen`, `sendto`, `sendmsg`,
  `sendmmsg`.
- `Condition` gains:
  - `SocketNotTcp { unix: bool }` — `socket` unless (family `AF_INET`
    or `AF_INET6`, `type & SOCK_TYPE_MASK == SOCK_STREAM`, protocol 0 or
    `IPPROTO_TCP`) or (`unix` and family `AF_UNIX`);
  - `FlagsAny { arg, mask }` — the call's argument `arg` has any bit of
    `mask` (`MSG_FASTOPEN` in the flags of `sendto` (arg 3), `sendmsg`
    (arg 2), `sendmmsg` (arg 3)).
  `Condition::matches` decides both exactly as the filter (low 32 bits).
- `LinuxNetwork::LoopbackRelay` (never built: loopback was a gap) is
  replaced by `LinuxNetwork::Supervised(SupervisedNet)`, with
  `SupervisedNet::{Proxy, Loopback(Ports)}`.
- Lowering, for `Network::Proxy` on T2 and `Network::Loopback` on T1 and
  T2 (outcome exact):
  - seccomp: `deny_if(socket, SocketNotTcp { unix })`, `supervise` for
    `connect`, `bind`, `listen` (reason `None`: refusals are "not
    granted"), `deny_if(sendto|sendmsg|sendmmsg, FlagsAny(MSG_FASTOPEN))`;
  - Landlock: the ABI's network rights handled with **no** port rule (ABI
    4+): the child's own TCP connect and bind always fail; only the
    supervisor's performed calls, made outside the child's domain,
    connect or bind;
  - T1 `Network::Loopback`: no network namespace (`ns.net = false`): the
    child reaches the host's loopback;
  - `unix_off` (the socket classes hold without help) includes
    `Network::Loopback`; `ipc-unix-sockets` with `Network::Loopback` on T1
    is treated as with `Network::Ip` (no namespace: below ABI 6
    unsupported, from ABI 6 the scope keeps abstract sockets out).
  - Unix sockets with a supervised network need Landlock ABI 4 (FR-006).
    The existing `ipc-unix-sockets` rules already demand more (T2: ABI 9;
    T1 without a namespace: ABI 6), so no separate gap is reachable; a
    lowering test asserts that every plan with a supervised network and
    Unix sockets handles TCP connect and bind, and the supervisor checks
    it again at run time (§3).
- `procage_policy::linux::endpoint` (pure, `no_std`, fuzzed):
  - `parse(bytes) -> Result<Addr, AddrError>`: `AF_UNSPEC`, `AF_INET`
    (≥ 16 bytes), `AF_INET6` (≥ 24 bytes, the kernel's minimum); the
    family is native-endian, ports and addresses network order; any other
    family or a short buffer is an error (`EINVAL` to the child).
  - `Rule { net: SupervisedNet, listeners: Vec<SocketAddr>,
    unprivileged_from: u16 }` and `Rule::allows(Call, &Addr) -> bool`,
    with `Call::{Connect, Bind, Listen}` (for `Listen` the address is the
    socket's own, read from the duplicate). One canonical decision: an
    IPv4-mapped IPv6 address is its IPv4 address (only the mapped form:
    `::127.0.0.1` is not loopback, as for the kernel); `AF_UNSPEC` is
    allowed for `connect` (dissolving) and refused for `bind` (the kernel
    reads it as `INADDR_ANY`).
    - Proxy: `connect` only to an address of `listeners`; no `bind`, no
      `listen`.
    - Loopback: `connect` to `127.0.0.0/8` or `::1` at an allowed port;
      `bind` there at an allowed port `≥ unprivileged_from`, port 0 only
      with `Ports::Any`; `listen` on a socket bound there (port ≠ 0).
      `0.0.0.0` and `::` are refused for every call.

### 2. The filter — `procage/src/linux/seccomp.rs`

Numbers for the six calls. `SocketNotTcp`: `ld family; jeq AF_UNIX →
(unix ? allow : deny); jeq AF_INET → type; jeq AF_INET6 → type; deny;
type: ld type; and 0xf; jeq SOCK_STREAM → proto, else deny; proto: ld
protocol; jeq 0 → allow; jeq 6 → allow; deny`. `FlagsAny`: `ld arg;
jset mask → deny`. Both are checked against `Condition::matches` by the
existing differential test of the filter interpreter.

### 3. The supervisor — `procage/src/linux/supervisor.rs`, `linux/sys.rs`

- Per notification of `connect`/`bind`/`listen` (the rule's syscall
  dispatches; `execve` keeps its sentinel logic):
  1. the thread's process: `pidfd_open(tid)`, and for a thread that does
     not lead its group (`EINVAL` before 6.9, `ENOENT` after) the `Tgid`
     of `/proc/<tid>/status`;
  2. `pidfd_getfd(pidfd, fd)`: the duplicate (an error such as `EBADF`
     is the answer, as the kernel's own);
  3. `SO_DOMAIN`, `SO_TYPE`, `SO_PROTOCOL` on the duplicate:
     - `AF_UNIX` `connect`/`bind`: `CONTINUE` only when the plan's
       Landlock handles TCP connect and bind (a sibling thread that swaps
       an IP socket in is then refused by the kernel), else `EPERM`;
       `listen`: performed on the duplicate;
     - `AF_INET`/`AF_INET6` stream TCP: decided below; anything else
       (a datagram socket the caller handed in): `EPERM`;
  4. the address: `min(len, 128)` bytes read once with
     `process_vm_readv` into a fixed buffer (`EFAULT` when unreadable),
     parsed (§1); a family that is not the socket's (except `connect`
     with `AF_UNSPEC`) is `EAFNOSUPPORT`, as the kernel answers; for
     `listen` the duplicate's own address (`getsockname`);
  5. `SECCOMP_IOCTL_NOTIF_ID_VALID`: a withdrawn call is dropped, nothing
     is performed;
  6. allowed: `connect`, `bind` or `listen(backlog)` on the duplicate
     with the supervisor's copy, the kernel's result returned
     (`SECCOMP_IOCTL_NOTIF_SEND` with `val`/`error`); refused: `EPERM`,
     and with violation reporting a violation (`connect`, `bind` or
     `listen`, target `address:port`, not granted).
- Blocking connects (the file description has no `O_NONBLOCK`) run on a
  pool of worker threads per run (64 KiB stacks), started only when no
  idle worker is free and reused afterwards, at most 512; everything else
  is answered inline. Each blocked worker stands for a blocked thread of
  the child, so the child's own thread count bounds the pool before the
  cap does. A connect waiting for a worker waits; it never proceeds
  unchecked. The listener is shared (`Arc`) so workers answer.
- `CONTINUE` is never sent for an IP decision (`answer_continue` stays
  documented for the exec sentinel and Unix calls).
- The run's proxy (its `Run`, which owns the listeners) is kept by the
  supervisor thread once it serves and dropped when the listener hangs up
  (no process of the run is left), before the run's end is signalled: the
  ports cannot be taken over while the child lives, also after its handle
  was detached (SR-007). Copies of the listeners would not do: stopping
  the proxy shuts the listening socket down, which every copy shares.

### 4. The hand-over and the confirmation — `linux/sys.rs` (child), `supervisor.rs`

- The child's message carries its pid (`getpid`) and the address of a
  byte on its stack: `[1, pid, addr]` with the listener (and sentinel).
- `Notify` gains `network: bool`. With it (and with supervised exec) a
  refused listener fails the spawn (no filter without the supervised
  rules). With it, the child then blocks in `recv` for the supervisor's
  answer before continuing to the exec; the supervisor confirms that it
  can take a descriptor (`pidfd_open(pid)`, `pidfd_getfd` of the child's
  end of the socket pair) and read memory (`process_vm_readv` of the
  byte), and answers `[1]` or `[0, errno]`. A refusal fails the child at
  step `listener` with that errno; the parent turns it into the gap
  (§5). Nothing of the program has run.
- Where the kernel supports it (5.19), the listener is installed with
  `SECCOMP_FILTER_FLAG_WAIT_KILLABLE_RECV`: on `EINVAL` the child retries
  without it. A received call then waits killably only.

Child call sequence (principle IV; new calls marked +): … `landlock_restrict_self`,
`seccomp(SET_MODE_FILTER, NEW_LISTENER[|WAIT_KILLABLE_RECV])` (+ retry on
`EINVAL`), `pipe2` (exec sentinel), + `getpid`, `sendmsg`, `close`, +
`recvmsg` (confirmation, network only), `prctl` checks, `execve`. Every
buffer is allocated in the parent (`Notify::control`, the 13-byte message
and the 5-byte answer on the child's stack). The multithreaded spawn
tests cover it.

### 5. The cage and the spawn — `linux/mod.rs`

- `Cage` keeps `net: Option<CageNet>` (the plan's `SupervisedNet`,
  the TCP backstop flag, `unprivileged_from` read from
  `/proc/sys/net/ipv4/ip_unprivileged_port_start` at cage creation,
  default 1024).
- At cage creation with a supervised network: `probe_listener()` (an
  enclosing listener: `EBUSY`), Yama `ptrace_scope` 3 and `pidfd_getfd`
  refused on the parent itself (a seccomp profile: Docker's default
  without `CAP_SYS_PTRACE`, `EPERM`; a kernel before 5.6, `ENOSYS`; the
  gap's subject names the remedy) are gaps
  (`net-proxy` or `net-loopback`, kind unsupported, the cause as
  subject). `Relax::no_loopback` still lifts `net-loopback` gaps.
- At spawn: the filter always notifies; T2 `Network::Proxy` binds two
  fresh listeners on `127.0.0.1:0` in the parent (no pool: Linux compiles
  nothing per port), points the proxy variables at them, gives their
  addresses to the supervisor's rule and serves them with the run's
  proxy, which the supervisor keeps. A failed confirmation, a refused
  listener or a failed listener step becomes `SpawnError::Gaps` naming
  the cause (Yama 2, an outer listener installed after the cage, another
  refusal).
- `Cage::exec` with a supervised network: a gap ("leaves no parent to
  supervise the network"); with `Network::Proxy` the existing
  `Unsupported::Setting` comes first.
- Receipts: `ReceiptBackend::Linux` gains `network`: `namespace` (T1
  proxy and none), `supervisor` (T2 proxy, loopback), `filter` (T2 none,
  IP, all).

### 6. CI

FR-012: a `container` job on `ubuntu-24.04` runs `just linux`, the
backend's suites in a container under Docker's default seccomp profile
(tier T2; the supervised network is the typed gap there,
`PROCAGE_EXPECT_NET_SUPERVISOR=0`), and `just linux-egress`, the same
with `--cap-add SYS_PTRACE` (every R-36 and loopback canary,
`PROCAGE_EXPECT_NET_SUPERVISOR=1`); the shipped Ubuntu lanes run them on
the host (T2) and with user namespaces allowed (T1), expecting the
supervisor, as does the kernel matrix. The kernel lane's test list follows the test
files (`portable`, `output` replaced `native`).

### 7. Docs

Lowering table (`net-proxy` T2 exact, `net-loopback` T1/T2 exact, with
the mechanism and contract), `Network` rustdoc, `crate::linux` docs,
README tier matrix and known limits, `THREAT_MODEL.md` (R-36 on T2,
loopback contract), site `linux.md`, `proxy.md`, `policies.md`,
`presets.md`, `receipts.md`, `threat-model.md`, FAQ, CHANGELOG.

## Constitution Check

| Principle | Check | Status |
|---|---|---|
| I. Fail closed | no supervisor, no descriptor access, `Cage::exec`: typed gaps; refused socket kinds and endpoints: `EPERM`; a stale call is never performed; no approximation offered | PASS |
| II. Types | `SupervisedNet`, `endpoint::Rule`, `Addr` are types; the decision lives in one fuzzed, `no_std` function | PASS |
| III. Kernel oracle | every R-36 route and race canary caged on T2 (Docker default profile) and T1 lanes, failing under `PROCAGE_EXPECT_TIER`; latency measured on the lanes | PASS |
| IV. fork/exec, unsafe | filter built in the parent; new child steps are `getpid`, `sendmsg`, `recvmsg`, a second `seccomp` on `EINVAL`; new `unsafe` only in `linux::sys` with `SAFETY:` | PASS |
| V. Hygiene | the confirmation duplicates the child's socket-pair end only in the parent and closes it at once; the program holds no supervisor descriptor (R-38 canary) | PASS |
| VI. Private interfaces | none; all kernel interfaces documented | PASS |
| VII. Library | per-run threads only (supervisor, workers), no new global state; no async runtime | PASS |

## Decisions (implementation)

1. **A proxy-only cage always has its own proxy.** Without the `proxy`
   feature a `Network::Proxy` policy builds no cage
   (`CageError::ProxyFeature`), so the spec's case "without a proxy of
   procage's" does not occur: the rule is the run's listeners, always.
2. **Fresh listeners per T2 run**, not a slot pool: the pool exists on
   macOS to reuse a compiled profile; Linux compiles nothing per port.
3. **The confirmation happens in the child sequence** (one round trip
   before the exec), so a host that refuses descriptor access fails the
   spawn before the program's first instruction, and Yama changes at run
   time are seen.
4. **Unix `connect`/`bind` continue only with the TCP backstop**; without
   it they are refused, even for a descriptor the caller handed in.
5. **Errors as the kernel's where nothing is refused**: a bad descriptor
   (`EBADF`, `ENOTSOCK`), unreadable memory (`EFAULT`), a family that is
   not the socket's (`EAFNOSUPPORT`); malformed or short addresses
   `EINVAL`; policy refusals `EPERM` (and recorded).
6. **The process is opened by `pidfd_open(tid)`, else through
   `/proc/<tid>/status`**, and the call confirmed by
   `SECCOMP_IOCTL_NOTIF_ID_VALID` after the duplicate and the read.
7. **Blocking connects on a bounded, lazily grown pool** (at most 512
   per run, idle workers reused): a smaller pool would let a child that
   holds blocking connects to a full backlog delay its own other
   connects (SR-009 asks for 256).
8. **Killable waiting where available** (5.19), silently without it: it
   only narrows the `EINTR` edge case.
9. **Privileged ports from the host's sysctl**, read once per cage.
10. **No supervisor in a container without `CAP_SYS_PTRACE` is a gap**,
    not a fallback (measured, research R9): every alternative without
    `pidfd_getfd` either re-reads the child's arguments (`CONTINUE`) or
    replaces its socket and loses its options; the gap names the remedy.

## Project Structure

### Documentation (this feature)

```text
specs/056-t2-egress/
├── spec.md, plan.md, research.md, data-model.md, quickstart.md
├── contracts/api.md
├── threat-model.yaml, threat-model.md, security/
└── tasks.md
```

### Source Code

```text
crates/procage-policy/src/{linux.rs, linux/endpoint.rs (new), lower/linux.rs, lowering.md, policy.rs, lib.rs}
crates/procage-policy/fuzz/fuzz_targets/sockaddr.rs (new), fuzz/Cargo.toml
crates/procage/src/linux/{seccomp.rs, supervisor.rs, sys.rs, mod.rs}, crates/procage/src/{receipt.rs, proxied.rs}
crates/procage/tests/{escape_linux.rs, receipts.rs, spawn_linux.rs}
crates/procage/THREAT_MODEL.md, README.md, CHANGELOG.md, site/content/docs/*
justfile (fuzz-all), .github/workflows/ci.yml (a T2 container job), .github/kernel-lane.sh
```
