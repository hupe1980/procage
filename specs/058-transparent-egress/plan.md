# Implementation Plan: Transparent egress on Linux T1

**Branch**: `058-transparent-egress` (local planning; commits on `main`) | **Date**: 2026-12-19 | **Spec**: [spec.md](spec.md)

## Summary

`Network::Proxy` on tier T1 also serves programs that ignore the proxy
variables. Inside the run's network namespace every IPv4 address becomes
local, the run's own DNS answerer (a thread in the parent) answers allowed
names with run addresses from `198.18.0.0/15`, and the run's seccomp
supervisor routes each TCP `connect` to a run address or an allowlisted
range to the proxy's new transparent listener, preceded by a target
record; the proxy decides it as a `CONNECT`. No public API change, no new
dependency, no netfilter.

## Technical Context

**Language/Version**: Rust 1.99 (edition 2024)
**Primary Dependencies**: `libc` (existing); no new crate
**Storage**: N/A (per-run name table in memory)
**Testing**: unit tests (DNS codec, name table, routing decision, the
netlink message), the proxy crate's end-to-end test of the transparent
listener, caged tests on the T1 lane (`tests/proxy.rs`: a program that
ignores the proxy variables, a multithreaded parent), the escape suite's
R-36 canary on T1 and T2, the receipt test, `PROCAGE_MEASURE=1`
measurements
**Target Platform**: Linux tier T1; T2 and macOS unchanged
**Project Type**: library (+ bindings, unchanged)
**Performance Goals**: SC-003 (≤ 3 ms per spawn, ≤ 1 ms per routed connect)
**Constraints**: constitution IV (the child's new steps are system calls on
parent-prepared buffers); `unsafe` only in `linux::sys`; `procage-policy`
stays `no_std`
**Scale/Scope**: the T1 lowering of `Network::Proxy`, the Linux backend
(bridge, supervisor, a new `transparent` module), `procage-proxy`
(`Protocol::Transparent`), docs

## Constitution Check

| Principle | How this plan meets it |
|---|---|
| I. Fail closed | The namespace stays the boundary; routing only adds reach. Without a supervisor the cage is built without routing and the receipt says `namespace` (no weaker confinement). A failed child step fails the spawn. Refused names and connects are `REFUSED`/`EPERM` and violations. |
| II. Types over strings | Names are canonicalised by the policy's one host parser (`Host::parse`) before the allowlist decides; the target record carries the canonical name. |
| III. Kernel is the oracle | Caged tests on the T1 lane observe resolution, connects, refusals and UDP; R-36 canary extended. |
| IV. Syscalls only between fork and exec | New child steps listed below, buffers allocated by the parent; multithreaded-parent test. |
| V. Hygiene | No new descriptor reaches the program: the route socket and the DNS socket are closed in the child after the hand-over (close-on-exec). |
| VI. Private interfaces | None used. |
| VII. A library | No global state; per-run threads end with the run. |

## Design

### 1. Lowering — `procage-policy/src/lower/linux.rs`

T1 `Network::Proxy`: socket families `AF_INET`, `AF_INET6` (+ `AF_UNIX`
with Unix sockets), and `connect` → `Action::Supervise`. `bind` and
`listen` stay unsupervised (the namespace holds them). Landlock unchanged
(connect to the proxy ports only from the child's own context; the
supervisor's performed connects are outside the child's domain).
`Allowlist::allows_host(name)`: a name entry allows the name at some
port (what the DNS answers).

### 2. Cage — `procage/src/linux/mod.rs`

At cage creation, a T1 plan with the routing rule probes the supervisor
(seccomp listener, Yama `ptrace_scope` 3, `pidfd_getfd`). Fine: a
`CageNet { transparent: true }`, so every spawn installs the notifying
filter and starts the supervisor. Not fine: the rule is dropped and the
cage is the plain bridge. The receipt's `network` is `transparent` when the
plan keeps the rule.

### 3. Child sequence — `sys::Bridge::open` (constitution IV)

The full sequence of the bridge step, after the namespaces and mounts and
before the capabilities are dropped (new steps marked ★):

1. `socket(AF_INET, SOCK_DGRAM|SOCK_CLOEXEC)`, `ioctl(SIOCGIFFLAGS)`,
   `ioctl(SIOCSIFFLAGS, IFF_UP)` on `lo`, `close`;
2. ★ `socket(AF_NETLINK, SOCK_RAW|SOCK_CLOEXEC, NETLINK_ROUTE)`,
   `send` of the 36-byte `RTM_NEWROUTE` message the parent encoded
   (`local 0.0.0.0/0 dev lo`, table local, scope host,
   `NLM_F_REQUEST|ACK|CREATE|EXCL`), `recv` into the parent's 256-byte
   buffer, the `NLMSG_ERROR` code checked, `close`;
3. per port (HTTP 3128, SOCKS5 1080, ★ transparent 3129):
   `socket(AF_INET, SOCK_STREAM|SOCK_CLOEXEC)`, `bind(127.0.0.1:port)`,
   `listen(128)`, `sendmsg(SCM_RIGHTS)` with the parent's control buffer,
   `close`;
4. ★ `socket(AF_INET, SOCK_DGRAM|SOCK_CLOEXEC)`, `bind(0.0.0.0:53)`,
   `sendmsg(SCM_RIGHTS)`, `close`.

Every result is checked; a failure is `Step::Listener` with its errno.

### 4. The parent — `procage/src/linux/transparent.rs` (new)

- `Names`: name ↔ index, at most 16 384 per run; run address
  `198.18.0.1 + index`.
- `reply(query, allowed, names)`: the DNS codec. One question, no
  compression on input; `A` of an allowed name → the run address (TTL
  300); other types of an allowed name → `NOERROR`, no answer; any other
  name → `REFUSED` (recorded); opcode ≠ 0 → `NOTIMP`; malformed →
  `FORMERR`; responses and short datagrams → nothing.
- `Answerer`: a thread per run on the DNS socket (`IP_PKTINFO`, 1 s
  receive timeout), answering from the query's destination address. Kept
  in the supervisor's keep slot, so it serves while any process of the
  run is left; dropped with the supervisor (stop flag, `shutdown`).
- `Route::decide(to)` for a TCP connect: loopback at a proxy port → as
  asked; a run address with a name allowed at that port → relay with the
  name; an address in a range → relay with the address; everything else →
  refused (`EPERM`, `DeniedBy::Allowlist`).

### 5. Supervisor — `procage/src/linux/supervisor.rs`

`Net.route: Option<Route>` (T1 only). A routed `connect`: Unix → continue
(the namespace and Landlock hold); a non-TCP IP socket → performed as
asked (inside the namespace); TCP → `Route::decide`. A relayed connect is
a worker job: connect the duplicate to `127.0.0.1:3129` (or
`::ffff:127.0.0.1:3129`), wait for completion when non-blocking, write the
target record, answer `0`; a socket already connected or connecting gets
the kernel's answer and no record. The address reading is shared with the
supervised network (`address()`).

### 6. Proxy — `procage-proxy`

`Protocol::Transparent`: one target record in the SOCKS5 address form,
then the client's bytes; decided by `Proxy::open` (the `CONNECT` path);
refused targets closed without a reply and reported with protocol
`transparent`. The SOCKS5 address reader is shared.

### 7. Docs

Proxy page (Linux T1 row, residuals), Linux page, receipts page
(`transparent`), lowering table (`net-proxy`), README feature line,
THREAT_MODEL.md R-36, CHANGELOG.

## Project Structure

```text
crates/procage-policy/src/net.rs              Allowlist::allows_host
crates/procage-policy/src/lower/linux.rs      T1 proxy: connect supervised, AF_INET6
crates/procage-proxy/src/{lib,socks,transparent}.rs
crates/procage/src/linux/{mod,supervisor,sys,transparent}.rs
crates/procage/src/{proxied,violation}.rs
crates/procage/tests/{proxy,escape_linux}.rs
```

## Complexity Tracking

None: no new crate, no new public intent, no helper process.
