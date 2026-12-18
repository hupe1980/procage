# Feature Specification: Transparent egress — allowlisted network for programs that ignore proxy settings

**Feature Branch**: `058-transparent-egress` (planning directory; commits land on `main`)

**Created**: 2026-12-18

**Status**: Specified (2026-12-18)

**Input**: `Network::Proxy` gives a run egress only through its own allowlisting proxy, announced through the proxy variables. Programs that ignore those variables (many language runtimes' HTTP clients, `git` over SSH, Go and Rust tools built without proxy support, anything that opens a socket itself) simply fail to connect. An external contribution proposed a transparent relay for Linux tier T1: every TCP and UDP flow of the run is redirected to the parent, named by what it carries (TLS SNI, HTTP `Host`, DNS question, QUIC SNI, else the address), checked, and relayed. Review found the idea sound and the code not mergeable as it stood. This record is the design the review asked for first: what transparent egress promises, what fails closed, and how it meets the constitution. The implementation may come from the contributor against this record.

## Context

`Network::Proxy` (0.3.0) has two halves that this mode keeps: a kernel
boundary (on T1 a network namespace whose only endpoints are the parent's
listeners, R-36) and one canonical host parser with checked resolution
(R-35). Transparent egress changes only how a flow reaches the parent:
by kernel redirection inside the run's network namespace instead of by the
program's own choice to use a proxy.

The external contribution and its review raised these design questions,
each answered below as a decision (Clarifications) and a requirement:

1. **Principle IV.** The proposal encoded netlink messages and allocated
   between fork and exec, and ran a forked helper that never executed a
   program and built its seccomp filter after the fork.
2. **Helper hardening.** A failed seccomp install, a failed non-dumpable or
   death-signal call were ignored; "ready" was signalled before privileges
   were dropped; descriptors above 1024 stayed open.
3. **Names on shared addresses.** Flows the relay could not name (a client
   silent for 400 ms on a non-HTTPS port, TLS sent to an HTTP port, QUIC off
   port 443 or with a short header, the second request on an HTTP
   keep-alive connection) were allowed whenever *any* allowed name had
   resolved to the address, then relayed uninspected. On a CDN address that
   reaches every tenant of the CDN.
4. **Lifetime.** Relayed flows had no deadlines and no teardown at run end;
   a blocking write under a lock that teardown also takes could hang the
   end of a run; a failed relay start skipped the run's session cleanup;
   one slow decision stalled every UDP flow and every DNS query.
5. **Control protocol.** Decisions were asked of an outside program over a
   protocol defined outside this repository.
6. **Dependencies.** QUIC naming pulled a young single-maintainer parsing
   crate and two cryptography crates onto every target, breaking the
   duplicate-crate gate and the macOS cross-target lint.
7. **Tests** returned early on hosts that were not T1 and counted as passed.
8. **API.** `LinuxNetwork` gained a variant without being
   `#[non_exhaustive]`.

## Clarifications

### Session 2026-12-18

Decided without a questioning round by the project's scope rule
(best-in-class, no overengineering; an external crate only where it brings
real value, in-tree by default).

- Q: Which platforms and tiers? → A: **Linux T1 first.** T1 already gives
  each run a network namespace whose only way out is the parent. T2 and
  macOS refuse the mode with a typed `CapabilityGap` (`net-transparent`);
  neither falls back to `Network::Ip`, `Network::Proxy` or a weaker
  boundary. T2 has no namespace; record 056 (T2 egress through a seccomp
  notification supervisor) could later carry this mode to T2 by handing the
  child, at `connect`, a socket the parent connected after its check (the
  child's memory is read once and the parent connects to the address it
  checked, so a changed argument does not matter). That is a later record,
  after 056 ships and with its own measurements; it is out of scope here.
  macOS has no per-process redirection a sandboxed child cannot bypass
  without a system extension; it stays a gap.
- Q: Where does the relay run, given principle IV (syscalls only between
  fork and exec) and "no helper binaries"? → A: **In the caller's process,
  as threads, like the proxy; no helper process of any kind.** Rejected:
  a forked helper that never executes (violates IV for its whole life); a
  helper binary (conflicts with the no-helper-binaries claim, and would need
  write protection and a digest check under principle V); re-executing the
  caller's own binary as a helper (turns every consumer's executable into a
  privileged entry point procage cannot vouch for). What makes "no helper"
  possible: kernel redirection inside the run's namespace preserves the
  addresses a reply must come from, so no process needs a network privilege
  after setup. The child sequence, while it still holds its namespace's
  capabilities and before Landlock and seccomp, installs the redirection
  and opens the relay's listeners, from requests the parent encoded before
  the fork into fixed buffers (no allocation, no encoding in the child), then
  hands the listeners to the parent over the socket pair the T1 proxy
  already uses, and drops every privilege as T1 does today. The exact
  redirection (netfilter redirect or TPROXY, and the route that sends every
  destination into it) is chosen in the plan by measurement on the kernel
  matrix; the requirement is the outcome, not the mechanism.
- Q: Does the first version ask an outside decision maker (a per-run
  control socket)? → A: **No. The first version decides by allowlist only,
  like `Network::Proxy`**: the same allowlist type, the same canonical
  parser, the same refusal of private, loopback, link-local and metadata
  addresses unless allowlisted. Decisions are in memory and never block on
  anything outside procage. A decision hook (interactive approval) is a
  later record; it must specify its protocol in this repository (versioned,
  length-framed, bounded, with a deadline) and deny on every error, timeout
  and malformed answer, and a slow answer must stall only its own flow.
- Q: QUIC (HTTP/3)? → A: **Not in the first version.** Naming a QUIC flow
  means removing header protection and decrypting the Initial packet
  (AES-128-GCM, HKDF-SHA-256, AES header protection, version-specific
  salts); procage depends on no cryptography beyond SHA-2. Writing AES
  in-tree is not acceptable, and the proposed crates did not bring enough
  value for their weight, maturity and cross-compile cost. Instead every UDP
  datagram that is not DNS is refused at once with a port-unreachable
  answer, so clients that try HTTP/3 fail fast and fall back to TCP, which
  the relay names. A later record may add QUIC naming behind a Cargo
  feature, built only for Linux, on a maintained cryptography crate, if
  measurements show a real need (a client that cannot fall back).
- Q: What does name filtering promise on addresses many names share? → A:
  **A flow is relayed only when it is named and its name is allowed, or when
  its address itself is allowed.** In detail (FR-006 to FR-012):
  a TLS flow is bound to its ClientHello's SNI, a plain-HTTP connection to
  the `Host` of its first request and every later request on it must name
  the same host; the named host must be allowed **and** the destination must
  be an address the relay itself resolved for that name; anything the relay
  cannot name (no client bytes before the naming deadline, an unknown
  protocol, a missing or invalid SNI, ECH, HTTP/2 prior knowledge) is
  refused unless the address is inside an allowlisted address range or the
  caller named that host and port as address-bound. The protocol is read
  from the bytes, never inferred from the port.
- Q: How does a program reach a server-speaks-first service (SSH, SMTP, a
  database) that carries no name? → A: Through an **address-bound entry**:
  the caller lists `host:port` explicitly as address-bound; a flow to that
  port and to an address the relay resolved for that host is relayed
  without naming. The docs state its residual: another service on the same
  address and port is reachable too. Address-bound entries need an explicit
  port, are never implied by an ordinary allowlist entry, and are listed in
  the receipt.
- Q: What does the relay's DNS do? → A: It **answers every DNS query of the
  run itself** (UDP and TCP port 53, to any address) and never forwards the
  child's packets: an allowed name is resolved by the same resolution path
  the proxy uses, the checked addresses are returned under the query's own
  ID and question with a short TTL, and the relay remembers them for the run
  (bounded, expiring). A refused name gets `REFUSED` at once and is never
  sent to any resolver. `HTTPS` and `SVCB` queries get an empty answer, so
  clients learn neither ECH keys nor HTTP/3 hints; other query types get
  `REFUSED`. Encrypted DNS to an allowed host is an ordinary named flow; the
  addresses it yields are not ones the relay resolved, so they are reached
  only by a flow whose SNI resolves to them.
- Q: Proxy variables in this mode? → A: None are set; every program takes
  the same path. A cage given both proxy options and the transparent mode
  (or a policy whose network is something else) is refused with a typed
  error, never resolved by picking one.
- Q: Flow deadlines? → A: A naming deadline and a connect deadline (10 s
  each, as the proxy's handshake deadline) and the per-run cap of
  concurrent flows; every flow is closed when the run ends. No idle
  timeout: a long-lived flow is legitimate (streams, WebSockets), costs one
  slot of the run's cap, and ends with the run.
- Q: Public API? → A: A new `Network::Transparent` intent (`Network` is
  already `#[non_exhaustive]`); the allowlist and the address-bound entries
  are supplied the way the proxy's allowlist is. `LinuxNetwork` becomes
  `#[non_exhaustive]` in the same release as its new variant, with a
  migration note. Python and Node.js expose the mode with their usual
  naming (camelCase in Node.js).

## User Scenarios & Testing *(mandatory)*

### User Story 1 - A program that ignores proxy variables reaches allowed hosts only (Priority: P1)

A harness allows `crates.io`, `*.npmjs.org` and `api.example.com` and runs
a tool whose HTTP client ignores proxy variables. The tool works against
the allowed hosts; a request to any other host fails at once and is
reported.

**Why this priority**: it is the gap. Today such a program fails against
every host under `Network::Proxy`, so the harness falls back to
`Network::Ip`, which allows everything.

**Independent Test**: on a T1 lane, a caged client that sets no proxy
connects by name to local upstreams standing in for allowed and refused
hosts, over IPv4 and IPv6.

**Acceptance Scenarios**:

1. **Given** an allowed name, **When** the child resolves it with the
   system resolver and connects over TLS or plain HTTP, **Then** the
   connection succeeds and the bytes arrive unchanged.
2. **Given** a name not on the list, **When** the child resolves it,
   **Then** the answer is `REFUSED`, no resolver outside the cage sees the
   query, and the run's violations name the host.
3. **Given** a refused name and an address the child already knows,
   **When** it connects there with an allowed SNI or `Host`, **Then** the
   flow is refused unless the relay resolved that address for that name.

---

### User Story 2 - Shared addresses do not widen the allowlist (Priority: P1)

A caller allows one tenant of a CDN. Caged code cannot reach another
tenant on the same addresses, by any naming trick the relay can see.

**Why this priority**: name filtering that falls back to "the address is
known" on silence or ambiguity allows a whole CDN.

**Independent Test**: one local upstream answers for an allowed and a
refused name on the same address; probes try every nameless and mismatched
variant.

**Acceptance Scenarios**:

1. **Given** the shared address, **When** the child stays silent past the
   naming deadline, sends TLS to port 80, sends HTTP to port 443, sends an
   unknown protocol, sends a ClientHello without SNI, with an invalid SNI or
   with ECH, or opens HTTP/2 with prior knowledge, **Then** each flow is
   refused and reported.
2. **Given** a plain-HTTP keep-alive connection whose first request names
   the allowed host, **When** a later request names the refused host,
   **Then** the connection is closed before that request is relayed.
3. **Given** an address-bound entry `git.example.com:22`, **When** the child
   connects to port 22 of an address the relay resolved for that host,
   **Then** the flow is relayed without naming; to port 22 of any other
   address, it is refused.

---

### User Story 3 - The mode is enforced or refused, never weaker (Priority: P1)

**Why this priority**: principle I.

**Independent Test**: build the cage on T2, macOS and a T1 host without the
kernel features; run direct-egress canaries on T1.

**Acceptance Scenarios**:

1. **Given** T2 or macOS, **When** a transparent cage is built, **Then** it
   fails with `CapabilityGap` (`net-transparent`).
2. **Given** a T1 host whose kernel cannot redirect inside a user
   namespace, **When** the cage is built, **Then** it fails with a typed gap
   naming the missing feature, found by probe.
3. **Given** a transparent run on T1, **When** the child tries raw sockets,
   ICMP, non-DNS UDP, QUIC, TCP Fast Open, MPTCP, another run's listener or
   a route past the relay, **Then** nothing leaves the namespace except
   through the relay's checks.

---

### User Story 4 - The relay cannot hang or outlive the run (Priority: P2)

**Independent Test**: a run with stalled peers, a slow resolver and a
failing spawn; measure teardown and other flows.

**Acceptance Scenarios**:

1. **Given** open relayed flows and a peer that stops reading, **When** the
   run ends, **Then** every flow is closed and the end of the run does not
   wait on the peer.
2. **Given** a resolver that takes 5 s for one name, **When** the child
   queries other names and opens other flows meanwhile, **Then** those are
   answered and relayed without waiting.
3. **Given** a relay setup step that fails in the child, **When** the spawn
   is attempted, **Then** it fails with a typed error, the program never
   runs, and nothing of the run (processes, listeners, threads) is left.

### Edge Cases

- **HTTP Upgrade (WebSocket)**: the upgrade request is checked like any
  request; the stream becomes opaque only after the server answers `101`;
  any other answer closes the connection.
- **ClientHello split across segments or records**: reassembled up to a
  bound before the naming deadline; incomplete or over the bound, refused.
- **A second ClientHello (HelloRetryRequest)**: the first one names the
  flow; the server must reject a changed SNI. Stated as residual with
  domain fronting.
- **Domain fronting**: inside TLS the relay cannot see the HTTP host; a
  provider that routes by the inner host reaches other tenants. Same
  residual as `Network::Proxy`, stated in the docs.
- **Hard-coded addresses**: a named flow to an address the relay did not
  resolve is checked by a fresh resolution of the name; if the address is
  not in it, refused.
- **Upstream unreachable or IPv6-only host on an IPv4-only host**: the flow
  is closed; the child sees a reset, as on a real network.
- **Allowed name resolving only to refused addresses**: `REFUSED` and a
  violation naming name and address.
- **DNS map full**: the oldest entries expire first; a flow whose entry
  expired is checked by a fresh resolution, never allowed by absence.
- **Encrypted DNS over port 853**: a nameless flow, refused unless
  address-bound.
- **Several transparent runs at once**: each has its own namespace,
  listeners, DNS map and violations.

## Requirements *(mandatory)*

### Functional Requirements

- **FR-001**: Under `Network::Transparent` on T1, every TCP flow and every
  DNS query of the run MUST reach the parent's relay, and nothing else
  MUST leave the run's network namespace.
- **FR-002**: UDP other than DNS (QUIC included) MUST be refused at once
  with a port-unreachable answer, and reported.
- **FR-003**: T2 and macOS MUST refuse the mode with `CapabilityGap`
  (`net-transparent`); a T1 host lacking a kernel feature the mode needs
  MUST refuse it with a typed gap found by probe. No path MAY fall back to
  another network mode.
- **FR-004**: The code between fork and exec MUST issue only system calls on
  buffers the parent prepared; its full call sequence MUST be listed in the
  plan and covered by a multithreaded-parent spawn test. No process other
  than the program and its descendants MAY exist for the run.
- **FR-005**: Every setup step MUST be checked; a failure MUST fail the
  spawn before the program runs, and MUST leave no process, descriptor or
  thread of the run behind. The run MUST be reported started only after
  the child has dropped every privilege.
- **FR-006**: The relay MUST decide by the allowlist type, the canonical
  host parser and the address checks of `procage-proxy`; it MUST refuse an
  empty or too-wide allowlist at construction.
- **FR-007**: The relay MUST read the protocol from the flow's bytes, never
  from its port, within a naming deadline and a size bound.
- **FR-008**: A TLS flow MUST be bound to its ClientHello's SNI; a missing,
  invalid or non-ASCII SNI, or an ECH extension, MUST refuse the flow.
- **FR-009**: A plain-HTTP connection MUST be bound to the `Host` of its
  first request; the relay MUST read every later request head on it, by the
  request framing, and MUST close the connection before relaying a request
  that names another host or whose framing is ambiguous.
- **FR-010**: A named flow MUST be relayed only when its name is allowed
  and its destination is an address the relay resolved for that name
  (from the run's map or a fresh resolution).
- **FR-011**: A flow the relay cannot name MUST be refused unless its
  destination is inside an allowlisted address range, or matches an
  address-bound `host:port` entry the caller listed.
- **FR-012**: The relay MUST answer DNS itself: allowed names with checked
  addresses under the query's ID and question; refused names with `REFUSED`
  and no outside query; `HTTPS`/`SVCB` with an empty answer; other types
  with `REFUSED`; malformed queries without crashing.
- **FR-013**: Each run MUST be bounded (concurrent flows, pending DNS
  queries, DNS map size), and a slow resolution or upstream MUST delay only
  its own query or flow.
- **FR-014**: Every flow MUST be closed when its run ends, and ending a run
  MUST NOT block on a peer, a resolver or a lock held across I/O.
- **FR-015**: Every refusal MUST be a violation of its run (host or
  address, port, reason), escaped and within the run's cap.
- **FR-016**: The receipt MUST record the mode and every address-bound
  entry.
- **FR-017**: `LinuxNetwork` MUST become `#[non_exhaustive]`; the change
  MUST ship with a migration note. A cage given both the transparent mode
  and proxy options, or the transparent allowlist with another network
  mode, MUST be refused with a typed error.
- **FR-018**: `procage-proxy` and `procage` MUST gain no new dependency for
  this mode.
- **FR-019**: The relay MUST NOT terminate TLS or alter bytes it relays.
- **FR-020**: Tests MUST use local upstreams and a test resolver, never
  the internet; on a lane that expects T1 (`PROCAGE_EXPECT_TIER`) they MUST
  fail, not skip, when the tier or a feature the lane declares is missing.
- **FR-021**: The threat model MUST gain escape classes for transparent
  egress (naming bypass on shared addresses, direct egress around the
  relay) with canaries, and the docs MUST state what naming promises and
  its residuals (domain fronting, address-bound entries).

### Key Entities

- **Transparent egress mode**: the network intent of a run; T1 only.
- **Allowlist**: the proxy's allowlist (hosts, wildcard suffixes, ports,
  address ranges), unchanged.
- **Address-bound entry**: `host:port`, explicit, admitting nameless flows
  to the addresses the relay resolved for that host.
- **Run DNS map**: the addresses the relay resolved for each allowed name in
  this run; bounded and expiring.
- **Flow name**: SNI, HTTP `Host`, or none.

<!-- threatspec:begin -->
### Security Requirements *(managed by ThreatSpec — edit threat-model.yaml)*

- **SR-001** (P1): Under Network::Transparent a flow the relay cannot name (no client bytes before the naming deadline, an unknown protocol, TLS without SNI, HTTP/2 prior knowledge) MUST be refused unless its destination is inside an allowlisted address range or matches an address-bound host:port entry for an address the relay resolved for that host.
  - Mitigates: `threat.nameless-flow-on-shared-address`, `threat.sni-address-mismatch` via `mitigation.name-or-address-bound`
  - Given one local upstream answering an allowed and a refused name on the same address, with the allowed name on the list, when the child stays silent past the deadline, sends an unknown protocol, a ClientHello without SNI, or HTTP/2 prior knowledge to that address, then each flow is refused and reported, and the upstream sees no connection
  - Given an address-bound entry for an allowed host on port 22, when the child connects to port 22 of an address the relay resolved for that host and of another address, then the first is relayed without naming and the second is refused
- **SR-002** (P1): A named flow MUST be relayed only when its name is allowed and its destination is among the addresses the relay resolved for that name, from the run's map or a fresh resolution.
  - Mitigates: `threat.nameless-flow-on-shared-address`, `threat.sni-address-mismatch` via `mitigation.name-or-address-bound`
  - Given an allowed name and an address the relay never resolved for it, when the child connects there with that name as SNI and as Host, then both flows are refused and the violation names name and address
  - Given an allowed name whose map entry expired, when the child connects to an address a fresh resolution still returns, then the flow is relayed
- **SR-003** (P1): On a plain-HTTP connection the relay MUST read every request head by the request framing, MUST close the connection before relaying a request whose Host differs from the first or whose framing is ambiguous, and MUST relay opaquely after an upgrade only when the server answered 101.
  - Mitigates: `threat.keepalive-host-switch` via `mitigation.every-request-checked`
  - Given a keep-alive connection whose first request names the allowed host, when a later request, pipelined or after a chunked body, names the refused host on the same address, then the connection is closed before that request reaches the upstream
  - Given a request with both Content-Length and Transfer-Encoding, when it is sent, then the connection is closed
  - Given an upgrade request the server answers with 400, when the client sends a request for the refused host next, then the connection is closed
- **SR-004** (P1): The relay MUST read a flow's protocol from its bytes, never its port, within a deadline and a size bound; it MUST refuse a missing, invalid or non-ASCII SNI and any ECH extension; its parsers MUST NOT panic on any input.
  - Mitigates: `threat.naming-parser-confusion` via `mitigation.strict-naming-parsers`
  - Given TLS with the refused SNI sent to port 80 and HTTP naming the refused host sent to port 443, when the child sends them, then both are refused
  - Given a ClientHello with an allowed SNI split across TCP segments and TLS records within the bound, when it is sent, then the flow is relayed; over the bound or past the deadline it is refused
  - Given a ClientHello with ECH or an SNI with a NUL, a trailing control byte or non-ASCII, when it is sent, then the flow is refused
  - Given the fuzz targets for the TLS, HTTP and DNS parsers, when they run in CI, then no input panics or reads past its bound
- **SR-005** (P1): A transparent run on T1 MUST have no way out of its network namespace except the relay's listeners; UDP other than DNS MUST be refused at once with port-unreachable.
  - Mitigates: `threat.direct-egress-around-relay` via `mitigation.namespace-only-relay`
  - Given a transparent run on T1, when the child tries raw sockets, ICMP, UDP to port 443 and other ports, TCP Fast Open, MPTCP, IPv6, a DNS server on another port and another run's listener, then nothing reaches the outside except through the relay's checks, one escape-suite canary per route
  - Given a QUIC client that falls back to TCP, when it connects to an allowed host, then its UDP attempt fails at once and the TCP flow is relayed
- **SR-006** (P1): The relay MUST answer every DNS query of the run itself: a refused name with REFUSED and no query to any resolver; an allowed name with checked addresses under the query's ID and question; HTTPS and SVCB with an empty answer; other types with REFUSED.
  - Mitigates: `threat.dns-exfiltration` via `mitigation.relay-answers-dns`
  - Given a counting test resolver, when the child queries a refused name, a TXT and a PTR record, over UDP and TCP, to any server address, then each answer is REFUSED and the resolver saw no query
  - Given an allowed name, when the child queries A, AAAA and HTTPS, then A and AAAA carry the checked addresses under the query's ID and HTTPS is empty
- **SR-007** (P1): The relay MUST refuse loopback, private, link-local, unspecified and metadata addresses in every notation, after resolution and for address literals, unless allowlisted.
  - Mitigates: `threat.inward-resolution` via `mitigation.proxy-address-checks`
  - Given an allowed name resolving to 127.0.0.1, 169.254.169.254 or ::ffff:10.0.0.1, when the child resolves and connects, then the answer is REFUSED, no flow reaches the address and the violation names name and address
- **SR-008** (P2): The run's DNS map MUST hold only addresses the relay resolved for that run, MUST be bounded and expiring, and an absent or expired entry MUST lead to a fresh resolution, never to an allow.
  - Mitigates: `threat.cross-run-reach`, `threat.stale-dns-map` via `mitigation.own-resolution-map`
  - Given a full map, when the child opens a flow whose entry was evicted, then the relay resolves again and decides on that answer
  - Given two runs with different allowlists, when run A connects to an address only run B resolved, then the flow is refused
- **SR-009** (P1): The code between fork and exec MUST issue only system calls on buffers the parent prepared, MUST check every result, and no process other than the program and its descendants MAY exist for the run.
  - Mitigates: `threat.helper-keeps-privilege`, `threat.pre-exec-allocation`, `threat.setup-failure-leak` via `mitigation.no-helper-checked-setup`
  - Given a parent with 8 threads spawning concurrently, when 100 transparent runs are spawned, then every spawn returns and every run relays
  - Given the plan's call sequence, when the sys module is reviewed, then every step between fork and exec is a system call on a prepared buffer and its result is checked
  - Given a transparent run, when the processes of the run are listed, then only the program and its descendants exist
- **SR-010** (P1): A failed setup step MUST fail the spawn before the program runs and MUST leave no process, listener or relay thread of the run; the run MUST be reported started only after every privilege was dropped.
  - Mitigates: `threat.helper-keeps-privilege`, `threat.pre-exec-allocation`, `threat.setup-failure-leak` via `mitigation.no-helper-checked-setup`
  - Given each setup step made to fail by injection, when a transparent run is spawned, then the spawn returns a typed error, the program never ran, and no process, descriptor or thread of the run remains
  - Given a started run, when its capabilities are read, then the child holds no capability in its namespace
- **SR-011** (P2): Each run MUST be bounded in concurrent flows, pending queries and map size, with naming and connect deadlines; a slow resolution or upstream MUST delay only its own query or flow.
  - Mitigates: `threat.flow-outlives-run`, `threat.relay-stall` via `mitigation.bounded-nonblocking-relay`
  - Given a resolver stalled 5 s for one name, when the child sends 100 other queries and flows, then they complete without waiting for it
  - Given a child opening flows beyond the cap, when the run continues, then the excess is refused and other runs keep working
- **SR-012** (P1): Every flow MUST be closed when its run ends, and ending a run MUST NOT block on a peer, a resolver or a lock held across I/O.
  - Mitigates: `threat.flow-outlives-run`, `threat.relay-stall` via `mitigation.bounded-nonblocking-relay`
  - Given 64 open flows to peers that stopped reading, when the run ends, then every flow is closed within 100 ms
- **SR-013** (P1): T2 and macOS MUST refuse the mode with CapabilityGap net-transparent; a T1 host lacking a needed kernel feature MUST refuse it with a typed gap found by probe; a cage with both proxy options and the mode, or the transparent allowlist with another mode, MUST be a typed error; no path MAY fall back.
  - Mitigates: `threat.mode-confusion`, `threat.silent-fallback` via `mitigation.typed-gap-probe`
  - Given T2 and macOS, when a transparent cage is built, then it fails with CapabilityGap net-transparent
  - Given a T1 host whose probe finds no redirection in a user namespace, when a transparent cage is built, then it fails with a typed gap naming the feature
  - Given proxy options together with the mode, when the cage is built, then it fails with a typed error
- **SR-014** (P2): Each run MUST have its own namespace, listeners, DNS map and violation record; a child MUST NOT reach another run's listeners.
  - Mitigates: `threat.cross-run-reach` via `mitigation.per-run-relay`
  - Given two concurrent runs with different allowlists, when the child of run A requests a host only run B allows, also at run B's listener addresses, then it is refused and only run A's violations record it
- **SR-015** (P2): The relay MUST NOT terminate TLS or alter relayed bytes; the bytes read to name a flow MUST reach the upstream unchanged.
  - Mitigates: `threat.payload-tampering` via `mitigation.opaque-relay`
  - Given an allowed local upstream that hashes what it receives, when the child sends random bytes after a ClientHello and after an HTTP request, then the hashes on both ends match
- **SR-016** (P2): procage and procage-proxy MUST gain no dependency for this mode; the dependency gates MUST pass on every target.
  - Mitigates: `threat.crypto-dependency` via `mitigation.no-new-dependency`
  - Given the change, when the dependency and duplicate-crate gates and the cross-target lint run, then they pass and the dependency tree is unchanged
- **SR-017** (P2): Every refusal MUST be recorded in its run's violations with host or address, port and reason, escaped and within the cap; the receipt MUST list the mode and every address-bound entry.
  - Mitigates: `threat.unreported-refusal` via `mitigation.recorded-refusals`
  - Given a refused name containing an escape sequence, when the violation is read, then the name is shown escaped
  - Given a run with an address-bound entry, when its receipt is read, then the entry is listed
- **SR-018** (P2): The docs and the threat model MUST state what naming promises and its residuals, and the relay tests MUST use local upstreams and fail, not skip, on a lane that expects T1.
  - Mitigates: `threat.naming-overclaim` via `mitigation.honest-claims-fail-not-skip`
  - Given a lane with PROCAGE_EXPECT_TIER set to T1 on a host that is not T1, when the relay tests run, then they fail
  - Given THREAT_MODEL.md and the mode's docs, when they are reviewed, then they list the escape classes with canaries and name domain fronting, a second ClientHello and address-bound entries as residuals
<!-- threatspec:end -->

## Success Criteria *(mandatory)*

### Measurable Outcomes

- **SC-001**: A program that ignores proxy variables completes a package
  install against local registry stand-ins with only their names allowed;
  under `Network::Proxy` the same program fails.
- **SC-002**: 0 of the shared-address probes (User Story 2) and 0 of the
  direct-egress canaries reach a refused host or route, on every T1 lane.
- **SC-003**: Spawning a transparent run costs at most 3 ms more than a
  proxy-only run (median, 300 cached-cage spawns), and a bulk transfer
  through the relay reaches at least 80% of the same transfer through
  `Network::Proxy`.
- **SC-004**: With one resolution stalled for 5 s, 100 other queries and
  flows of the run complete without waiting for it; ending a run with 64
  open flows to non-reading peers takes under 100 ms.
- **SC-005**: Switching a harness from `Network::Proxy` to the transparent
  mode is a one-line policy change with the same allowlist.

## Assumptions

- Kernel redirection inside a user-namespace-owned network namespace is
  available on the kernels T1 supports where the netfilter modules are
  present; hosts without them get the typed gap. The plan measures this on
  the kernel matrix before design is final.
- Clients fall back from HTTP/3 to TCP when UDP fails fast; the plan
  confirms it for the common clients.
- The proxy's resolution path (blocking resolution on bounded threads) is
  reused; the relay adds no resolver of its own.

## Out of Scope

- QUIC naming, an outside decision maker, T2 and macOS support (later
  records, as decided above).
- Content inspection, TLS interception, per-URL rules.
