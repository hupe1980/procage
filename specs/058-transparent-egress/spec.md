# Feature Specification: Transparent egress — programs that ignore proxy settings reach allowlisted hosts on Linux T1

**Feature Branch**: `058-transparent-egress` (planning directory; commits land on `main`)

**Created**: 2026-12-18

**Status**: Implemented (2026-12-19); re-scoped 2026-12-19 after record 056

**Input**: `Network::Proxy` gives a run egress only through its own allowlisting proxy, announced through the proxy variables. Programs that ignore those variables (many language runtimes' HTTP clients, `git` over SSH, Go and Rust tools built without proxy support, anything that opens a socket itself) simply fail to connect. An external contribution proposed a transparent relay for Linux tier T1: every TCP and UDP flow of the run redirected to the parent by netfilter, named by what it carries (TLS SNI, HTTP `Host`, DNS question, QUIC SNI), checked, and relayed. Review found the idea sound and the code not mergeable as it stood; the first version of this record (2026-12-18) specified that design. Record 056 then landed a seccomp notification supervisor that performs a run's `connect` itself on a duplicate of the child's socket. This revision re-decides the design against the code on `main`.

## Context

What procage does on Linux after record 056:

| Setting | T1 | T2 |
|---|---|---|
| `Network::Proxy` | the run's own network namespace, whose only endpoints are the proxy listeners the parent bridges in; the proxy variables name them | the run's supervisor lets the child connect to the run's own proxy listeners only; the proxy variables name them |

A program that ignores the proxy variables resolves a name with the system
resolver (a UDP query to the nameserver in `/etc/resolv.conf`), then
connects to an address. On T1 both fail inside the namespace (no route); on
T2 the filter refuses the UDP socket and the supervisor the connect.

The first version of this record bridged that gap by naming every flow
from its bytes. That needed netfilter redirection set up by netlink from
the child, a TLS ClientHello and HTTP request parser with deadlines, rules
for flows that carry no name (silent clients, SSH, HTTP/2 prior knowledge,
ECH), "address-bound" allowlist entries for them, a map of real addresses
per name to keep one CDN tenant from reaching the next, a new
`Network::Transparent` intent and a new `LinuxNetwork` variant.

Two facts make almost all of that unnecessary:

1. **The run answers its own DNS.** A run that owns its resolver can give
   each allowed name an address of its own, from a range no real host
   uses (the "fake-IP" mode of transparent proxies such as sing-box,
   Clash and Surge, which use `198.18.0.0/15`). A connect to such an
   address then names its host by the address alone: no bytes need to be
   read, every TCP protocol works (TLS, plain HTTP, SSH, a database), and
   two names never share an address, so the shared-address problem does
   not arise.
2. **The supervisor already performs `connect`** (record 056). On T1 it
   can perform a connect to a run address as a connect to the run's
   proxy, preceded by a record naming the target, and the proxy decides
   exactly as for an HTTP `CONNECT` or a SOCKS5 request: the same
   allowlist, the same single resolution, the same address checks. No
   netfilter rule, no netlink filter tables, no new decision code.

The network namespace stays the boundary: nothing the supervisor does can
leave it (a socket belongs to the namespace it was created in), so the
routing adds reach for programs, not trust in the supervisor.

## Clarifications

### Session 2026-12-18

The first version decided by the scope rule: Linux T1 only; no helper
process; decisions by allowlist only (no outside decision maker); no QUIC
naming (no cryptography dependency); every UDP datagram but DNS refused at
once so HTTP/3 clients fall back to TCP; names bound by SNI or `Host`;
address-bound entries for nameless protocols; the relay answers DNS
itself and never forwards a query; a new `Network::Transparent` intent.

### Session 2026-12-19 (re-scope after record 056)

Decided without a questioning round by the project's scope rule
(best-in-class, no overengineering; an external crate only where it brings
real value). Research: [research.md](research.md).

- Q: Is 058 delivered by 056? → A: **No, but most of its machinery is
  superseded.** 056 makes `Network::Proxy` enforceable on T2; it adds no
  reach for programs that ignore the proxy variables on any tier. 058
  shrinks to that reach on T1, built from 056's supervisor and the
  existing proxy.
- Q: How does a flow get its name? → A: **From the run's own DNS answer
  (synthetic addresses), not from the flow's bytes.** The run's DNS
  answers an allowed name's `A` query with an address of its own from
  `198.18.0.0/15` (benchmarking, never public, refused by the proxy's
  address check), the same address for the same name for the whole run,
  at most 16 384 names per run. Rejected: SNI and `Host` naming (parsers,
  deadlines, shared-address rules, address-bound entries, and still blind
  to every nameless protocol); a map of real addresses (the CDN problem
  the first version spent five requirements on).
- Q: How does a connect reach the proxy? → A: **The run's supervisor
  routes it.** On T1 the filter hands `connect` to the supervisor (the
  only call it supervises there). For a TCP socket: a run address (with a
  name) or an address in an allowlisted range is performed as a connect
  to the proxy's transparent listener in the run's namespace, followed by
  one target record (the SOCKS5 address form: name or address, and
  port); a loopback address at a proxy port is performed as asked; every
  other connect is refused (`EPERM`, a violation). A run address without
  a name and a name the allowlist refuses at that port are refused at the
  connect. The proxy decides the target again on its own, as for
  `CONNECT`. Rejected: netfilter `REDIRECT` or `TPROXY` (netlink filter
  tables built for the child, kernel modules, a privileged step); a
  userspace TCP/IP stack on a TUN device (pasta, slirp4netns, gVisor's
  netstack: a second network implementation, or a helper process and a
  dependency, for what one `connect` does).
- Q: How do DNS queries reach the run's answerer? → A: **One local route
  in the run's namespace.** The child sequence adds `local 0.0.0.0/0 dev
  lo` (every IPv4 address is local in the namespace; one netlink message
  the parent encodes before the fork) and opens a UDP socket on
  `0.0.0.0:53`, which it hands to the parent with the proxy listeners. A
  query to any nameserver arrives there whatever the resolver (`glibc`,
  `musl`, Go), and the answer leaves from the address it was sent to
  (`IP_PKTINFO`), as the resolver expects. A UDP datagram to any other
  port meets no socket and fails at once with port unreachable, so HTTP/3
  clients fall back to TCP without waiting (FR-002 of the first version,
  now a side effect). Rejected: rewriting `/etc/resolv.conf` (a mount over
  a file that is often a symbolic link, and resolvers that ignore it);
  supervising `sendto` (an unconnected datagram's address is invisible to
  the filter in `sendmsg`).
- Q: What does the run's DNS answer? → A: For a name an allowlist entry
  names (at any port): `A` with its run address (TTL 300 s); every other
  type (`AAAA`, `HTTPS`, `SVCB`, `TXT`, …) an empty answer, so clients
  use IPv4 and learn neither ECH keys nor HTTP/3 hints. For any other
  name: `REFUSED` and a violation. Malformed queries get `FORMERR` or no
  answer. No query is ever sent to a resolver: an allowed name is
  resolved by the proxy when a flow opens, as for `CONNECT`.
- Q: A new intent or API? → A: **None.** `Network::Proxy` keeps its
  contract (egress only to the hosts its allowlist names, through the
  run's proxy, the proxy variables set); on T1 the same proxy also
  serves programs that ignore the variables. No `Network::Transparent`,
  no `LinuxNetwork` variant, no binding or CLI change. The receipt's
  Linux `network` names the mechanism: `transparent` (namespace plus
  routing) instead of `namespace`.
- Q: What if the supervisor cannot run on T1? → A: The cage is built
  without the routing (as before this record) and its receipt says
  `namespace`. The boundary is the namespace either way, so this is no
  weaker confinement (principle I), only less reach; it is recorded,
  never silent. Where the supervisor is probed fine but the spawn cannot
  confirm it, the spawn fails with the `net-proxy` gap, as on T2.
- Q: T2 and macOS? → A: **Unchanged.** T2 has no namespace in which the
  run can own DNS: a datagram's destination travels in `sendmsg`'s
  message header, which a filter cannot see, and Landlock's UDP rights
  (ABI 10) restrict ports, not addresses, so letting the child send DNS
  would let it send any datagram to port 53 anywhere. macOS has no
  per-process redirection a sandboxed child cannot bypass. Both keep the
  proxy variables only.
- Q: IPv6? → A: `AF_INET6` sockets are allowed on T1 (the namespace is the
  boundary; Java and others open them by default) and routed like IPv4;
  the run's DNS answers no `AAAA`. A nameserver reached only over IPv6
  gets no answer (documented residual).
- Q: Dependencies? → A: None, in any crate.

## User Scenarios & Testing *(mandatory)*

### User Story 1 - A program that ignores proxy variables reaches allowed hosts only (Priority: P1)

A harness allows `crates.io` and `api.example.com:443` and runs, on Linux
T1, a tool that resolves names itself and opens TCP connections directly.
The tool works against the allowed hosts; every other name fails to
resolve at once and is reported.

**Why this priority**: it is the gap. Today such a program fails against
every host under `Network::Proxy`, so a harness falls back to
`Network::Ip`, which allows everything.

**Independent Test**: on a T1 lane, a caged program with no proxy variables
resolves names with the system resolver and connects with plain TCP to a
local echo host standing in for an allowed name, and to a refused name and
a literal address.

**Acceptance Scenarios**:

1. **Given** an allowed name, **When** the child resolves it with
   `getaddrinfo` and connects, **Then** the connection reaches the allowed
   host's upstream (resolved by the proxy) and bytes pass unchanged both
   ways.
2. **Given** a name not on the list, **When** the child resolves it,
   **Then** the answer is `REFUSED`, no resolver outside the run sees the
   query, and the run's violations name the host.
3. **Given** an allowed name with a port-limited entry, **When** the child
   connects to its run address at another port, **Then** the connect fails
   with `EPERM` and is reported.
4. **Given** a literal address outside every allowlisted range, **When**
   the child connects to it, **Then** the connect fails with `EPERM` and is
   reported; inside a range, it reaches it through the proxy.

---

### User Story 2 - Nothing leaves the run except through the proxy (Priority: P1)

**Why this priority**: principle I; routing must add reach, never a route.

**Independent Test**: the existing direct-egress canaries plus raw UDP to
port 53 and 443 at public and loopback addresses, run against a host-side
receiver.

**Acceptance Scenarios**:

1. **Given** a T1 proxy run, **When** the child sends UDP to any address
   at port 53, **Then** only the run's own answerer receives it.
2. **Given** a T1 proxy run, **When** the child sends UDP to any other
   port (QUIC included), **Then** it fails at once (`ECONNREFUSED`) and
   nothing leaves the namespace.
3. **Given** a T1 proxy run, **When** the child connects to loopback at a
   port that is no proxy listener, or to an address that is neither a run
   address nor in a range, **Then** the connect fails with `EPERM`.

---

### User Story 3 - The record is honest (Priority: P2)

**Acceptance Scenarios**:

1. **Given** a T1 proxy run with the routing, **When** its receipt is
   read, **Then** the Linux `network` is `transparent`.
2. **Given** a T1 host where the supervisor cannot run, **When** a proxy
   cage is built, **Then** it is built without the routing and its receipt
   says `namespace`.

### Edge Cases

- **Search domains** (`ndots`): a resolver may try `crates.io.corp.example`
  first; that name is refused and reported, then the bare name is
  answered. Noise in the record, no reach.
- **A run address the run never handed out**, or one after the name cap:
  refused at the connect.
- **`getpeername`** on a routed socket names the proxy's transparent
  listener, not the run address (documented).
- **Encrypted DNS** (DoH to an allowed host): an ordinary flow to that
  host; the addresses it returns are real ones, reached only if a range
  allows them.
- **DNS over TCP**: a TCP connect to port 53 of a nameserver address, so
  refused unless that address is in a range. Resolvers fall back to TCP
  only on truncation, which the run's tiny answers never set.
- **Allowed name that resolves only to non-public addresses**: the proxy
  refuses the flow as for `CONNECT` and reports the address.
- **Proxy-aware programs**: keep using the proxy variables; both paths
  meet the same proxy.
- **Several runs at once**: each has its own namespace, answerer, name
  table, proxy and record.
- **Domain fronting** inside TLS: the same residual as `CONNECT`.

## Requirements *(mandatory)*

### Functional Requirements

- **FR-001**: Under `Network::Proxy` on T1, where the run's supervisor can
  run, a TCP connect to a run address MUST reach the host its name names,
  through the run's proxy and decided by its allowlist, and a connect to
  an address in an allowlisted range MUST reach that address the same way.
- **FR-002**: The run MUST answer every DNS query sent over UDP to any IPv4
  address at port 53 itself: an allowed name's `A` with its run address,
  other types of an allowed name with an empty answer, any other name with
  `REFUSED`; it MUST NOT send any query to a resolver.
- **FR-003**: Run addresses MUST come from `198.18.0.0/15`, MUST be stable
  per name for the run, MUST be bounded per run, and MUST be the run's
  own (no other run's table decides them).
- **FR-004**: Every other TCP connect of the run (loopback at a port that
  is no proxy listener, an address neither a run address nor in a range,
  a run address without a name, a name refused at that port) MUST fail
  with `EPERM`.
- **FR-005**: UDP to any port but 53 MUST fail at once inside the run's
  namespace; nothing the routing does MAY create a route out of the
  namespace.
- **FR-006**: The proxy MUST decide a routed flow's target with the same
  allowlist, resolution and address checks as an HTTP `CONNECT`, and MUST
  NOT alter relayed bytes.
- **FR-007**: The child sequence's new steps (one netlink route message
  and one UDP socket) MUST be system calls on buffers the parent prepared,
  each checked; a failure MUST fail the spawn before the program runs.
- **FR-008**: Where the supervisor cannot run on T1, the cage MUST be built
  without the routing and its receipt MUST say `namespace`; with the
  routing it MUST say `transparent`. A spawn whose supervisor cannot be
  confirmed MUST fail with the `net-proxy` gap.
- **FR-009**: Refused DNS names, refused connects and the proxy's refusals
  MUST be violations of their run when it reports violations, with the
  name or address escaped.
- **FR-010**: T2, macOS and every other network setting MUST behave as
  before; no public API, binding or CLI changes.
- **FR-011**: No new dependency in any crate.
- **FR-012**: The docs, the lowering table, the threat model and the
  changelog MUST state what the routing reaches and its residuals
  (`getpeername`, IPv6-only nameservers, programs that bypass the system
  resolver, T2 and macOS without it).

### Key Entities

- **Run address**: an address in `198.18.0.0/15` the run's DNS handed out
  for one allowed name.
- **Name table**: a run's names and their run addresses; bounded, in
  memory, shared by the run's answerer and supervisor.
- **Target record**: the name or address and port the supervisor writes
  ahead of a routed connection's bytes (SOCKS5 address form).

<!-- threatspec:begin -->
### Security Requirements *(managed by ThreatSpec — edit threat-model.yaml)*

- **SR-001** (P1): A Network::Proxy run on T1 MUST have no route out of its network namespace except the proxy: datagrams to any address MUST stay in the namespace, and every connect the supervisor performs MUST be on the child's own socket.
  - Mitigates: `threat.route-out-of-namespace` via `mitigation.namespace-stays-the-boundary`
  - Given a T1 proxy run with the routing, when the child tries direct TCP to public and loopback addresses, IPv6, mapped addresses, Fast Open, MPTCP, SCTP, raw and packet sockets, and UDP to public and loopback addresses, then no attempt reaches the host's loopback or a host-side receiver, and every TCP attempt fails
  - Given a T1 proxy run, when the child sends UDP to a public address at a port other than 53, then it fails at once with ECONNREFUSED
- **SR-002** (P1): The run's DNS MUST answer every query it receives itself and MUST NOT send any query to a resolver: a refused name gets REFUSED, an allowed name's A query its run address, any other type of an allowed name an empty answer.
  - Mitigates: `threat.dns-exfiltration` via `mitigation.answer-never-forward`
  - Given a T1 proxy run allowing allowed.test, when the child resolves other.test with the system resolver, then resolution fails, and the run's record names other.test
  - Given the DNS codec, when it answers A, AAAA, HTTPS, SVCB and TXT for an allowed name, then A carries a run address under the query's id and the others are empty
- **SR-003** (P1): A routed TCP connect MUST be relayed only for a run address of this run whose name the allowlist allows at that port, or for an address inside an allowlisted range; loopback MUST be reached only at the proxy ports; every other connect MUST fail with EPERM.
  - Mitigates: `threat.connect-to-wrong-host`, `threat.forged-target-record` via `mitigation.route-by-own-table`
  - Given a run address handed out for a name allowed only at port 1, when the child connects to it at another port, then the connect fails with EPERM and is recorded
  - Given a run address never handed out, an address outside every range, the unspecified address and a loopback port that is no proxy listener, when the child connects, then each fails with EPERM
  - Given an IPv4-mapped form of a run address, when an IPv6 socket connects to it, then it is routed as its IPv4 address
- **SR-004** (P1): The proxy MUST decide every target record on the transparent listener as a CONNECT to that target (allowlist, resolution, address checks), MUST close a refused target without a reply, and MUST NOT alter the bytes it relays.
  - Mitigates: `threat.connect-to-wrong-host`, `threat.forged-target-record` via `mitigation.route-by-own-table`
  - Given the transparent listener, when records for a name off the list, an address in no range, a malformed name and an unknown kind arrive, then each is closed unanswered and reported, and the refused name is never resolved
  - Given an allowed record, when 65 536 random bytes follow it, then they come back unchanged
- **SR-005** (P1): The DNS codec MUST accept one question without compression within the name and label bounds, MUST read the name with the policy's host parser, MUST show refused names escaped, and MUST NOT panic on any input.
  - Mitigates: `threat.dns-parser-confusion` via `mitigation.strict-dns-codec`
  - Given a query with a compression pointer, two questions, a truncated question or a non-zero opcode, when it is answered, then the answer is FORMERR or NOTIMP and names no host
  - Given a label with a control byte, when it is refused, then the recorded name is escaped
  - Given arbitrary bytes, when they are answered, then nothing panics
- **SR-006** (P2): A run MUST hand out at most 16 384 names; past that a new name MUST be refused, never given another name's address; routed connects MUST use the supervisor's bounded workers.
  - Mitigates: `threat.name-flood` via `mitigation.bounded-run`
  - Given a run that has handed out 16 384 names, when a new name is queried, then it is refused while known names keep their addresses
- **SR-007** (P2): Each run MUST have its own namespace, DNS answerer, name table, proxy and record.
  - Mitigates: `threat.cross-run-reach` via `mitigation.per-run-everything`
  - Given transparent runs spawned from 8 threads at once, when each resolves and connects, then each gets its own first run address and reaches the allowed host
- **SR-008** (P1): The child sequence's new steps MUST be system calls on buffers the parent prepared, each checked, a failure failing the spawn before the program runs.
  - Mitigates: `threat.setup-step-unchecked` via `mitigation.checked-prepared-steps`
  - Given the plan's call sequence, when the sys module is reviewed, then every new step is a system call on a parent buffer with its result checked
  - Given a multithreaded parent, when transparent runs are spawned concurrently, then every spawn returns and every run routes
- **SR-009** (P2): The receipt's Linux network MUST be transparent exactly when the cage applies the routing, and the docs MUST state the routing's residuals.
  - Mitigates: `threat.report-disagrees` via `mitigation.receipt-from-plan`
  - Given a T1 proxy run where the supervisor can run, when its receipt is read, then network is transparent
  - Given the proxy page and THREAT_MODEL.md, when they are reviewed, then they name T1 only, IPv4 run addresses, getpeername, encrypted DNS and DNS over TCP as residuals
- **SR-010** (P2): Every refused name, routed connect and transparent target MUST be recorded in its run's violations when the run reports them.
  - Mitigates: `threat.refusal-unrecorded` via `mitigation.recorded-refusals`
  - Given a T1 proxy run with violation reporting, when a refused name is resolved, a refused connect made and an unresolvable allowed name routed, then the record names each
<!-- threatspec:end -->

## Success Criteria *(mandatory)*

### Measurable Outcomes

- **SC-001**: A caged program that sets no proxy and uses `getaddrinfo`
  and plain TCP reaches an allowed local stand-in on a T1 lane; under the
  same policy before this change it failed.
- **SC-002**: 0 of the direct-egress canaries reach a host-side receiver
  or a refused host on the T1 lane.
- **SC-003**: Spawning a T1 proxy run costs at most 3 ms more with the
  routing than without (median of 100 spawns), and a routed connect adds
  at most 1 ms over a `CONNECT` through the proxy (median of 200).
- **SC-004**: Switching a harness from the proxy variables to a program
  that ignores them needs no policy change.

## Assumptions

- Local routes (`RTN_LOCAL` in the local table) can be added by the owner
  of a user-namespace network namespace on every kernel T1 supports
  (measured on Linux 7.0).
- Resolvers send their query to the nameserver address and accept the
  answer from it (glibc connects its UDP socket; musl compares the
  source): `IP_PKTINFO` answers from that address.

## Out of Scope

- SNI or `Host` naming, QUIC naming, an outside decision maker, address-
  bound entries (superseded by run addresses).
- T2 and macOS routing (see Clarifications).
- IPv6 run addresses and `AAAA` answers.
