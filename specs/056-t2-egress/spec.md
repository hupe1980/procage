# Feature Specification: Allowlisted egress on Linux tier T2, and loopback networking on Linux

**Feature Branch**: `056-t2-egress` (planning directory; commits land on `main`)

**Created**: 2026-12-18

**Status**: Implemented (2026-12-18)

**Input**: `Network::Proxy` — egress only through the run's own allowlisting proxy — works on macOS and on Linux tier T1, but tier T2 refuses every proxy-only cage, and `Network::Loopback` is unsupported on both Linux tiers. T2 is the tier of stock Ubuntu 24.04 and 26.04 (where AppArmor restricts unprivileged user namespaces) and of Docker containers under the default seccomp profile: the hosts where most agents run. An agent harness there can today choose between no network and the whole network. This change makes both settings enforceable on those hosts through the run's seccomp notification supervisor, which procage already runs for violation reporting and `Exec::Never`.

## Context

What procage 0.8.0 does on Linux:

| Setting | T1 | T2 |
|---|---|---|
| `Network::Proxy` | exact: the run's own network namespace, whose only endpoints are the proxy listeners the parent bridges in; Landlock port rules as a second layer | gap (unsupported) |
| `Network::Loopback` | gap (unsupported) | gap (unsupported) |

T2 has no network namespace. Landlock's TCP port rules (ABI 4, Linux 6.7)
are not a boundary on their own: they match ports, not addresses; TCP Fast
Open connected without the hook they check on every kernel with Landlock
network rules until a fix in the 7.2 cycle, and no erratum bit tells a
patched kernel from an unpatched one; MPTCP and UDP are out of their scope.

The run's seccomp filter can trap a call and hand it to a supervisor in the
parent (`SECCOMP_RET_USER_NOTIF`, Linux 5.0). The supervisor sees the
call's registers, not its memory: a socket address passed by pointer must
be read from the child, and a sibling thread can change it after the read.
`seccomp_unotify(2)` states that letting the kernel run the call after the
check (`SECCOMP_USER_NOTIF_FLAG_CONTINUE`) re-reads that memory and must not
be used to enforce a security decision. A supervisor that enforces must
therefore carry out the decided call itself, on its own copy of the
arguments. `pidfd_getfd(2)` (Linux 5.6) gives the parent a duplicate of the
child's socket (the same open file description), on which the parent can
`connect`, `bind` or `listen` with the address it checked; the child's
socket is then connected, bound or listening, exactly as if the child had
made the call. Sandboxes built on seccomp notification (Syd among them)
use the same interfaces to stay clear of these races.

## Clarifications

### Session 2026-12-18

Decided by the project's scope rule (best in class, no overengineering;
an external crate only where it brings real value). Research and the
measurement plan are in [research.md](research.md).

- Q: Which mechanism enforces the network on T2? → A: The run's seccomp
  notification supervisor. The filter traps `connect`, `bind` and `listen`;
  the supervisor duplicates the child's socket (`pidfd_getfd`), checks the
  family, type and protocol on that duplicate, reads the address once into
  its own memory, decides, and performs the call itself on the duplicate
  with its copy, returning the kernel's result (`0`, `EINPROGRESS`,
  `ECONNREFUSED`, …) as the child's. Every refusal is `EPERM` and a
  violation when the run reports them. Rejected: Landlock port rules alone
  (no addresses, Fast Open, MPTCP); `CONTINUE` for any IP call (the
  documented race); replacing the child's socket with one the parent
  connected (`SECCOMP_IOCTL_NOTIF_ADDFD`), which loses the options and
  binding the child set on its own socket; eBPF cgroup hooks (need
  privilege); an in-process user-space network stack (heavy, a second
  network implementation to trust).
- Q: Which socket kinds may a supervised run create? → A: Decided by the
  filter at `socket()`, from registers alone: `AF_INET` and `AF_INET6` with
  `SOCK_STREAM` and protocol 0 or `IPPROTO_TCP` (plus `AF_UNIX` where the
  policy names Unix sockets). Refused: UDP and every other datagram socket
  (ICMP "ping" sockets included), raw and packet sockets, SCTP,
  `IPPROTO_MPTCP`, and every other family. Fast Open sends
  (`MSG_FASTOPEN` on `sendto`, `sendmsg`, `sendmmsg`) are refused by flag;
  `TCP_FASTOPEN_CONNECT` stays allowed, since the address it later uses is
  the one the supervisor connected. io_uring stays in the hard-deny tier.
- Q: UDP under `Network::Loopback`? → A: Not on Linux. A datagram's address
  travels inside `sendmsg`'s message header, which the filter cannot see,
  so allowing UDP would mean trapping every `sendmsg` of the run, TCP
  included. Following the precedent of documented, narrower platform
  contracts (the macOS re-execution under `Exec::Never`), `net-loopback` is
  **exact** on Linux with the stated contract "TCP only; UDP sockets are
  refused", not an approximation the caller must accept. A later record may
  add UDP if a consumer needs it.
- Q: Which Linux tiers gain what? → A: `Network::Proxy` on T2 (T1 keeps its
  network namespace, which needs no supervisor and is the stronger
  boundary). `Network::Loopback` on T1 and T2, both through the supervisor
  and without a network namespace, so the child reaches the host's loopback
  exactly as on macOS (a database or test server the harness started on
  `localhost`), not a private loopback of its own.
- Q: What may a proxy-only child reach on T2? → A: Connect to the run's
  own listeners only (each run gets fresh loopback ports, as on macOS). A
  proxy-only cage always has its own proxy: without the `proxy` feature
  such a policy builds no cage. Nothing else: no other loopback port, no
  listener of another run, no `bind` or `listen` on an IP socket (a
  listening socket on the host's network would be an inbound route out).
- Q: What does `Network::Loopback` allow on Linux? → A: Connect to
  `127.0.0.0/8` and `::1` (an IPv4-mapped loopback address counts as its
  IPv4 address) at the policy's ports; bind there at those ports (port 0
  only with `Ports::Any`); listen only on a socket bound there. Binding to
  `0.0.0.0` or `::` is refused, never rewritten, as on macOS. Binding a
  privileged port (below the host's unprivileged port start) is refused,
  since the parent would bind it with its own capabilities. The host's
  loopback services are reachable at the allowed ports, which include any
  local resolver or proxy listening there: documented, as on macOS; a
  caller that wants no route out names its ports.
- Q: How do Unix sockets combine with a supervised network? → A: A Unix
  socket's `connect` and `bind` resolve a path in the child's mount
  namespace, under its Landlock domain, with its credentials, so the
  supervisor cannot perform them; it lets the kernel run them
  (`CONTINUE`). The race then is a sibling thread putting an IP socket at
  the same descriptor number between the check and the call. That route is
  closed by the kernel, not the supervisor: the child's Landlock domain
  handles TCP connect and bind with no port rule (ABI 4, Linux 6.7), so an
  IP connect or bind the child's own context makes always fails, and no
  other IP socket kind can exist. `listen` is always performed by the
  supervisor (on a Unix socket too: an unbound IP socket swapped in would
  otherwise be bound to every address by the kernel); a Unix listener's
  peer credentials then name the parent process (same user), documented.
  A policy with Unix sockets and a supervised network on a kernel below
  Landlock ABI 4 is a typed gap naming the kernel requirement.
- Q: What if the supervisor cannot run? → A: A typed gap, never a fallback.
  Before the program's first instruction the spawn confirms that the
  listener was installed and that the parent can take a descriptor from the
  child; otherwise it fails with a gap that names the cause (an outer
  seccomp listener, `EBUSY`; Yama `ptrace_scope` 2 or 3 or another refusal,
  `EPERM`; `Cage::exec`, which leaves no parent). Where the cause is known
  at cage creation (an outer listener, Yama 3, a seccomp profile that
  refuses `pidfd_getfd`, probed on the parent itself), the cage is refused
  then; `Cage::exec` is refused before anything changes. No approximation
  is offered: Landlock port rules alone are no boundary. Measured: Docker's
  default seccomp profile (and containerd's, from the same source) allows
  `pidfd_getfd` only to containers with `CAP_SYS_PTRACE`; the gap names
  that remedy (`--cap-add SYS_PTRACE`, or a profile that allows the call).
- Q: Where is the mechanism named? → A: The lowering table (T2
  `net-proxy`, T1/T2 `net-loopback`: exact, through the supervisor), the
  Linux entry of the receipt, which names how the network was confined
  (`namespace`, `supervisor` or `filter`), and the threat model (R-36 for
  T2). `explain` does not model network operations today; that stays
  unchanged.
- Q: New dependencies? → A: None. The supervisor, `pidfd_getfd` and the
  address parsing are a few hundred lines in procage's existing `sys`
  module and `libc`; no crate would add value.
- Q: Performance? → A: One notification per `connect`, `bind` and `listen`,
  none per byte sent; blocking connects are carried out off the supervisor's
  answering loop, so one slow connect never delays another call of the run.

## User Scenarios & Testing *(mandatory)*

### User Story 1 - A proxy-only agent on stock Ubuntu and in Docker (Priority: P1)

A harness runs an agent on Ubuntu 24.04 (tier T2) or in a Docker container
(with `CAP_SYS_PTRACE`, which lets Docker's default seccomp profile allow
`pidfd_getfd`; without it the cage is a typed gap naming that remedy)
with `Network::Proxy` and procage's proxy allowing `crates.io`. A caged
`cargo build` fetches through the proxy; every other route fails and is
reported.

**Why this priority**: it is the gap. The tier most agents run on has no
allowlisted egress today.

**Independent Test**: on a T2 lane, a caged child reaches an allowed local
test host through the proxy and is refused a direct connection by every
route R-36 names.

**Acceptance Scenarios**:

1. **Given** T2 and `Network::Proxy` with the cage's proxy, **When** the
   child connects through the run's listener to an allowed host, **Then**
   the connection succeeds, blocking and non-blocking.
2. **Given** the same cage, **When** the child tries a direct TCP connection
   over IPv4 and IPv6 (an IPv4-mapped address included), a UDP datagram,
   its own DNS query, a Fast Open send, an MPTCP or SCTP socket, a raw or
   ping socket, another loopback port or another run's listener, **Then**
   each fails and, with violation reporting on, is reported with its
   target address.
3. **Given** the same cage, **When** the child binds or listens on an IP
   socket, or listens on an unbound one, **Then** it is refused.
4. **Given** two runs of T2 proxy-only cages at once, **When** the child
   of one connects to the other run's listener, **Then** it is refused.

---

### User Story 2 - The check cannot be raced (Priority: P1)

A hostile child that changes its arguments while the supervisor decides
still reaches only what the policy allows.

**Why this priority**: a supervisor that can be raced is no boundary; the
known failures of notification-based sandboxes are exactly this.

**Independent Test**: stress canaries that flip the socket address in
memory and swap descriptors between threads during a connect, many
thousand times.

**Acceptance Scenarios**:

1. **Given** a supervised network, **When** a sibling thread rewrites the
   address from an allowed one to a forbidden one while `connect` is in
   flight, **Then** the socket is connected to the allowed address or not at
   all, never to the forbidden one.
2. **Given** a policy with Unix sockets, **When** a sibling thread puts an
   IP socket at the descriptor of a Unix `connect`, `bind` or `listen` in
   flight, **Then** the IP socket is not connected, bound or listening
   anywhere the policy does not allow.
3. **Given** a child that frees the address memory or exits mid-call,
   **When** the supervisor answers, **Then** it neither crashes nor answers
   another call, and the run's other calls proceed.

---

### User Story 3 - Loopback networking on Linux (Priority: P2)

A harness using the `build` preset (`Network::Loopback`) runs a test suite
that starts a server on `127.0.0.1:8080` and connects to a database the
harness started on `localhost:5432`, on T1 and T2.

**Why this priority**: the preset is unusable on Linux today; loopback is
the common shape of tests and local services.

**Independent Test**: a caged child binds, listens and accepts on a
loopback port, connects to a host service on loopback, and is refused any
non-loopback address.

**Acceptance Scenarios**:

1. **Given** `Network::Loopback(Ports::Any)` on T1 and T2, **When** the child
   binds `127.0.0.1:0`, listens and a second caged process connects,
   **Then** both succeed; a host process on loopback can connect too.
2. **Given** `Network::Loopback` with ports 5432 and 8080, **When** the child
   connects to `127.0.0.1:5432` and `127.0.0.1:6379`, **Then** the first
   succeeds and the second is refused.
3. **Given** `Network::Loopback`, **When** the child binds `0.0.0.0` or `::`,
   connects to a non-loopback address, or creates a UDP socket, **Then**
   each is refused.

---

### User Story 4 - Failure is typed and the record is honest (Priority: P2)

Where the supervisor cannot run, the caller learns it before anything runs,
and every report names the mechanism.

**Why this priority**: principle I; a cage that silently ran without its
network boundary would be the worst outcome.

**Independent Test**: simulate an outer notification listener and a Yama
setting that forbids taking descriptors; read the lowering table, gaps and
receipts.

**Acceptance Scenarios**:

1. **Given** an outer seccomp listener (simulated), **When** a run with a
   supervised network is spawned, **Then** it fails with a typed gap naming
   the cause, and the program never runs.
2. **Given** a host where the parent cannot take the child's descriptors,
   **When** a run is spawned, **Then** it fails the same way.
3. **Given** a supervised run, **When** its receipt is read, **Then** the
   Linux entry names the supervisor as the network mechanism and
   `enforced_as_written` is true.
4. **Given** the lowering table, **When** the table test compares it with
   the lowering on every target and ABI, **Then** `net-proxy` and
   `net-loopback` match.

### Edge Cases

- **Non-blocking connect**: the duplicate shares the file status flags, so
  the parent's connect returns `EINPROGRESS` and the child polls as usual.
- **A blocking connect interrupted by a signal**: the child sees `EINTR`
  while the connection may complete, as with an interrupted native
  connect; a retry sees `EALREADY` or `EISCONN`. Where the kernel offers it
  (Linux 5.19), received notifications wait killably only, so ordinary
  signals do not interrupt them.
- **`connect` with `AF_UNSPEC`** (dissolving an association): performed on
  the duplicate.
- **A malformed or short address**: refused (`EINVAL`) before any call.
- **The child makes itself non-dumpable**: on T2 the parent can no longer
  take its descriptors and its IP calls are refused (it can only weaken
  itself); on T1 the parent holds the capabilities of the child's user
  namespace and still decides them.
- **The thread or process is gone, or the notification was withdrawn**:
  checked after reading the address (`SECCOMP_IOCTL_NOTIF_ID_VALID`);
  nothing is performed for a stale call.
- **Descriptors the caller passes in** (an already connected socket): the
  caller's choice, documented; procage cannot re-check a connection made
  before the run.
- **Many concurrent connects**: bounded per run; beyond the bound a call
  waits, never succeeds unchecked.
- **`TCP_FASTOPEN_CONNECT`**: allowed; the later send goes to the address the
  supervisor connected.
- **Credentials of performed calls**: the socket keeps the child's owner
  (set at `socket()`), so owner-matching firewall rules still see the
  child; cgroup socket hooks see the parent's call, documented.
- **Combined with `Exec::Never` or violation reporting**: one supervisor
  serves all three.
- **Lifetime**: the supervisor ends when the run's last process exits, as
  today.

## Requirements *(mandatory)*

### Functional Requirements

- **FR-001**: `Network::Proxy` MUST be supported on tier T2: a proxy-only
  child MUST reach only the run's own proxy listeners, by every route
  R-36 names.
- **FR-002**: `Network::Loopback` MUST be supported on tiers T1 and T2 as
  TCP to and from the host's loopback addresses at the policy's ports;
  UDP sockets MUST be refused, and the Linux contract MUST say so.
- **FR-003**: Every allowed IP `connect`, `bind` and `listen` of a
  supervised run MUST be performed by the supervisor on a duplicate of the
  child's socket with the supervisor's own copy of the arguments, checked
  on that duplicate; the kernel MUST NOT re-read an IP call's arguments
  from the child after the decision.
- **FR-004**: Under a supervised network, `socket()` MUST allow only TCP
  stream sockets for `AF_INET` and `AF_INET6` (and `AF_UNIX` where the
  policy names Unix sockets); Fast Open sends MUST be refused.
- **FR-005**: Under `Network::Proxy`, IP `bind` and `listen` MUST be
  refused; under `Network::Loopback`, `bind` MUST allow only loopback
  addresses at allowed, unprivileged ports, and `listen` only sockets bound
  there.
- **FR-006**: A Unix socket's `connect` and `bind` MAY be left to the
  kernel only where the child's Landlock domain refuses every TCP connect
  and bind of its own (ABI 4+); below that, a supervised network with Unix
  sockets MUST be a typed gap.
- **FR-007**: Where the supervisor cannot be installed or cannot take the
  child's descriptors, the spawn MUST fail with a typed gap naming the
  cause before the program's first instruction; no weaker enforcement may
  replace it.
- **FR-008**: Every refused network call MUST return `EPERM` (`EINVAL` for a
  malformed address) and, with violation reporting on, be recorded with its
  operation and target address and port.
- **FR-009**: The lowering table, the `Network` docs, the README tier
  matrix, the threat model (R-36) and the changelog MUST state the new
  support, its mechanism and its kernel requirements; the receipt's Linux
  entry MUST name the network mechanism.
- **FR-010**: Python and Node.js bindings MUST behave as Rust for both
  settings (no binding-specific API).
- **FR-011**: T1 `Network::Proxy`, `Network::None`, `Network::Ip` and
  `Network::All` MUST behave as before (their tests unchanged).
- **FR-012**: The escape suite MUST run every R-36 canary on a T2 lane and
  the loopback canaries on T1 and T2 lanes; CI MUST include T2 runs inside
  a container under Docker's default seccomp profile, without
  `CAP_SYS_PTRACE` (asserting the typed gap) and with it (every canary).

### Key Entities

- **Supervised network**: the run's network mode on Linux where the
  supervisor decides every IP `connect`, `bind` and `listen`; its rule is
  the set of allowed endpoints (the run's proxy listeners, or loopback at
  the policy's ports).
- **Network mechanism** (receipt): `namespace` (T1 proxy, none), `supervisor`
  (T2 proxy, Linux loopback) or `filter` (socket families only: none on T2,
  IP, all).

<!-- threatspec:begin -->
### Security Requirements *(managed by ThreatSpec — edit threat-model.yaml)*

- **SR-001** (P1): Every allowed IP connect, bind and listen of a supervised run MUST be performed by the supervisor on a duplicate of the child's socket with the supervisor's own copy of the arguments; the kernel MUST NOT re-read an IP call's arguments from the child after the decision.
  - Mitigates: `threat.descriptor-swap`, `threat.sockaddr-race` via `mitigation.perform-on-duplicate`
  - Given T2 with Network::Proxy and a sibling thread flipping the address between the run's listener and a forbidden host, when the child connects 100 000 times, then no socket is ever connected to the forbidden host
  - Given a non-blocking socket, when the child connects to the run's listener, then it gets EINPROGRESS and the connection completes
- **SR-002** (P1): A Unix socket's connect or bind MAY be left to the kernel only where the child's Landlock domain refuses every TCP connect and bind of its own (ABI 4+); listen MUST always be performed by the supervisor; below ABI 4 a supervised network with Unix sockets MUST be a typed gap.
  - Mitigates: `threat.descriptor-swap`, `threat.inbound-route` via `mitigation.landlock-net-backstop`
  - Given a supervised network with Unix sockets on ABI 4+ and a sibling thread swapping an unbound and a bound TCP socket onto a Unix socket's descriptor, when connect, bind and listen are called 100 000 times each, then no TCP socket is connected, bound or listening outside the policy
  - Given Landlock ABI below 4 and Unix sockets with Network::Proxy on T2, when the cage is created, then it fails with a gap naming the kernel requirement
- **SR-003** (P1): Under a supervised network the run MUST be able to create only TCP stream sockets for AF_INET and AF_INET6 (and AF_UNIX where named), and every Fast Open send MUST be refused.
  - Mitigates: `threat.unmediated-socket-kind` via `mitigation.socket-kind-filter`
  - Given T2 with Network::Proxy, when the child creates UDP, ping, raw, packet, SCTP and MPTCP sockets and sends with MSG_FASTOPEN on sendto and sendmsg, then each fails with EPERM
- **SR-004** (P1): Under Network::Proxy a child MUST connect only to the run's own proxy listeners and MUST NOT bind or listen on an IP socket.
  - Mitigates: `threat.family-confusion`, `threat.inbound-route`, `threat.other-loopback-endpoint`, `threat.privilege-by-proxy` via `mitigation.endpoint-rules`
  - Given T2 with Network::Proxy and the cage's proxy, when the child connects directly over IPv4, IPv6 and an IPv4-mapped address, sends a DNS query, connects to another loopback port and to another run's listener, then each fails and an allowed fetch through the run's listener succeeds
  - Given the same cage, when the child binds an IP socket or listens on an unbound one, then both are refused
- **SR-005** (P1): Under Network::Loopback on T1 and T2 a child MUST connect only to loopback addresses at the policy's ports, bind only there at unprivileged ports, and listen only on sockets bound there.
  - Mitigates: `threat.family-confusion`, `threat.inbound-route`, `threat.other-loopback-endpoint`, `threat.privilege-by-proxy` via `mitigation.endpoint-rules`
  - Given Network::Loopback with ports 5432 and 8080, when the child connects to 127.0.0.1:5432 and 127.0.0.1:6379, then the first succeeds and the second is refused
  - Given Network::Loopback(Ports::Any), when the child binds 0.0.0.0, ::, or a privileged loopback port, or connects to a non-loopback address, then each is refused, while bind, listen and accept on 127.0.0.1 and ::1 succeed
- **SR-006** (P1): Where the supervisor cannot be installed or cannot take the child's descriptors, the cage (where the cause shows at creation, such as a seccomp profile refusing pidfd_getfd) or the spawn MUST fail with a typed gap naming the cause before the program's first instruction, with no weaker enforcement in its place.
  - Mitigates: `threat.confirmation-hang`, `threat.supervisor-unavailable` via `mitigation.no-supervisor-is-a-gap`
  - Given a simulated outer notification listener, when a run with a supervised network is spawned, then it fails with the gap and the program never runs
  - Given Cage::exec with Network::Proxy on T2, when it is called, then it fails before the cage is applied
  - Given a container under Docker's default seccomp profile without CAP_SYS_PTRACE, when a cage with a supervised network is created, then it fails with a gap naming pidfd_getfd and the remedy
- **SR-007** (P2): The parent MUST keep each proxy listener of a T2 run bound, and serving, until the run's last process has exited, also when the run's handle is gone.
  - Mitigates: `threat.listener-port-reused` via `mitigation.listener-held-for-run`
  - Given a run whose handle was detached while the child lives, when another local process tries to bind the listener's port, then the bind fails and the child's connect is not served by it
- **SR-008** (P1): The supervisor MUST read at most the size of a socket address into a fixed buffer, MUST NOT panic on any input, and MUST confirm the notification is still valid after the read and before performing any call.
  - Mitigates: `threat.hostile-sockaddr`, `threat.stale-notification` via `mitigation.validated-notification`
  - Given arbitrary bytes and lengths as a socket address, when the parser runs (fuzz target), then it returns an address or a typed error and never panics
  - Given a child thread that exits while its connect is pending, when the supervisor answers, then no call is performed for it and the run's other calls proceed
- **SR-009** (P2): A blocking connect MUST NOT delay the supervisor's answer to any other call of the run, and concurrent performed calls MUST be bounded per run; past the bound a call waits.
  - Mitigates: `threat.supervisor-flood` via `mitigation.bounded-workers`
  - Given a child holding 256 blocking connects to a full-backlog loopback listener, when another thread connects to the run's proxy, then it is answered without waiting for the others
- **SR-010** (P1): The lowering table, the Network docs, the README tier matrix and R-36 MUST state the new support and mechanism per tier and ABI, the receipt's Linux entry MUST name the network mechanism, and each statement MUST be backed by a caged test on a T2 lane, including containers under Docker's default seccomp profile without CAP_SYS_PTRACE (the typed gap) and with it (every canary).
  - Mitigates: `threat.report-disagrees` via `mitigation.kernel-checked-reports`
  - Given the lowering table, when the table test compares it with the lowering on every target and ABI, then net-proxy and net-loopback match their outcomes
  - Given a supervised run, when its receipt is read, then the network mechanism is supervisor and enforced_as_written is true
- **SR-011** (P2): Every network call the supervisor refuses MUST be recorded as a violation with its operation, address and port when the run reports violations.
  - Mitigates: `threat.refusal-unrecorded` via `mitigation.refusals-recorded`
  - Given T2 with Network::Proxy and violation reporting, when the child connects to 203.0.113.7:443, then the violation names connect and 203.0.113.7:443
- **SR-012** (P1): The supervisor MUST decide on an address exactly as the kernel will read it: the address family MUST be the socket's (connect MAY dissolve with AF_UNSPEC), bind with AF_UNSPEC MUST be refused, and only the IPv4-mapped form of an IPv6 address MUST count as IPv4.
  - Mitigates: `threat.family-confusion`, `threat.inbound-route`, `threat.other-loopback-endpoint`, `threat.privilege-by-proxy` via `mitigation.endpoint-rules`
  - Given Network::Loopback(Ports::Any) on T2, when the child binds an IPv4 socket with AF_UNSPEC, connects an IPv6 socket to ::127.0.0.1 and connects an IPv4 socket with an AF_INET6 address, then the bind and the first connect are refused with EPERM, the second fails with EAFNOSUPPORT, and no socket is bound or connected
  - Given arbitrary addresses, when the endpoint rule decides them, then IPv4-mapped loopback is allowed exactly where 127.0.0.1 is, and every other IPv6 form of an IPv4 address is not loopback
<!-- threatspec:end -->

## Success Criteria *(mandatory)*

### Measurable Outcomes

- **SC-001**: On T2 lanes (stock Ubuntu and a Docker container with
  `CAP_SYS_PTRACE`), 0 of the
  R-36 routes succeed from a proxy-only child, and an allowed fetch through
  the proxy succeeds; before this change a proxy-only cage could not be
  created on T2 at all.
- **SC-002**: 0 forbidden connections in 100 000 iterations of each race
  canary (address flip, descriptor swap).
- **SC-003**: A supervised `connect` to loopback adds no more than 100 µs at
  the median over a native one (10 000 connects; measured: +64 µs), and a
  supervised run's spawn costs no more than 0.5 ms over the same spawn
  without it (median, 300 spawns).
- **SC-004**: The `build` preset runs a test suite with a loopback server on
  T1 and T2 without any accepted approximation.
- **SC-005**: Every host where the supervisor cannot run fails the spawn
  with a gap naming the cause; 0 runs proceed without their network
  boundary.

## Assumptions

- Kernel requirements, all below procage's minimum (Landlock ABI 1, Linux
  5.13) except one: notification listener (5.0), `pidfd_open` (5.3),
  `pidfd_getfd` (5.6); Landlock ABI 4 (6.7) only when a supervised network
  is combined with Unix sockets. Killable waiting (5.19) is used where
  present, not required. Nothing relies on newer seccomp flags.
- `pidfd_getfd` and reading the child's memory need ptrace-attach rights
  over the child (`pidfd_getfd(2)`, `ptrace(2)`). The parent is the
  child's parent and the same user, which Yama `ptrace_scope` 1 permits; 2
  and 3 do not (the CI runners ship 1).
- Docker's default seccomp profile allows `seccomp` and `pidfd_open`, and
  `pidfd_getfd` only with `CAP_SYS_PTRACE` (measured: `EPERM` without it,
  served with `--cap-add SYS_PTRACE`); runtimes that run their own
  notification listener are a gap (an outer listener).
- The change only adds support; no policy changes meaning except that the
  receipt gains one field (additive).
