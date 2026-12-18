# Threat Model: Allowlisted egress on Linux tier T2, and loopback networking on Linux

**Feature**: `056-t2-egress` · **Generated**: 2026-12-18T21:40:50Z · **Profiles**: stride, llm, agent · **Canonical**: `threat-model.yaml`

> Rendered by ThreatSpec. Edit `threat-model.yaml`, not this file.

## Summary

| Threats | Critical | High | Medium | Low | Needs clarification | Not applicable | Mitigations | Requirements | Decisions |
|---|---|---|---|---|---|---|---|---|---|
| 15 | 2 | 5 | 5 | 3 | 0 | 31 | 10 | 12 | 0 |

## Actors

| ID | Name | Trust | Description |
|---|---|---|---|
| `actor.caged-code` | Arbitrary code in the caged child and its descendants (an agent's commands, untrusted packages) | untrusted |  |
| `actor.harness` | The caller that builds the policy, runs the proxy, spawns runs and reads receipts | trusted |  |

## Trust Zones

| ID | Name | Trust rating | Description |
|---|---|---|---|
| `tz.cage` | The caged child and its descendants | 5 |  |
| `tz.harness` | The caller process: lowering, the supervisor, the proxy listeners | 90 |  |
| `tz.kernel` | seccomp, Landlock and the socket layer of the kernel | 95 |  |

## Assets

| ID | Name | Type | Classification | C / I / A | Source |
|---|---|---|---|---|---|
| `asset.egress-boundary` | What a run may reach on the network: only its proxy listeners, or loopback at the policy's ports | capability | confidential | 90 / 85 / 30 | spec.md#Context |
| `asset.harness` | The caller process that hosts the supervisor and the proxy | capability | internal | 60 / 80 / 60 | spec.md#FR-007 |
| `asset.reports` | The truth of the lowering table, gaps, violations and receipts about the network | log | internal | 10 / 80 / 20 | spec.md#FR-009 |

## Components

| ID | Name | Type | Trust zone | Source |
|---|---|---|---|---|
| `component.lowering` | Linux lowering of Network::Proxy and Network::Loopback and its gaps | library | `tz.harness` | spec.md#FR-009 |
| `component.net-supervisor` | The run's notification supervisor in the parent, extended to decide and perform connect, bind and listen | library | `tz.harness` | spec.md#Clarifications |
| `component.proxy-listeners` | The run's proxy listeners on host loopback (T2) | library | `tz.harness` | spec.md#FR-001 |
| `component.reports` | Lowering table, receipt, violations and bindings | library | `tz.harness` | spec.md#FR-009 |
| `component.socket-filter` | The run's seccomp filter: socket kinds by register, Fast Open by flag, connect, bind and listen trapped to the supervisor | library | `tz.kernel` | spec.md#FR-004 |

## Data Flows

| ID | Name | From | To | Assets | Crosses |
|---|---|---|---|---|---|
| `flow.notifications` | Trapped calls reach the supervisor; it reads the address from the child's memory and takes the socket | `component.socket-filter` | `component.net-supervisor` | `asset.egress-boundary` | `tz.kernel`, `tz.harness` |
| `flow.performed-calls` | The supervisor performs the decided call on the duplicate and answers the child | `component.net-supervisor` | `tz.kernel` | `asset.egress-boundary` | `tz.harness`, `tz.kernel` |
| `flow.proxy-traffic` | The child's connections to the run's proxy listeners | `actor.caged-code` | `component.proxy-listeners` | `asset.egress-boundary` | `tz.cage`, `tz.harness` |
| `flow.socket-calls` | Processes of the run call socket, connect, bind, listen, sendto and sendmsg | `actor.caged-code` | `component.socket-filter` | `asset.egress-boundary` | `tz.cage`, `tz.kernel` |

```mermaid
flowchart LR
    actor_caged_code(["Arbitrary code in the caged child and its descendants (an agent's commands, untrusted packages)"])
    actor_harness(["The caller that builds the policy, runs the proxy, spawns runs and reads receipts"])
    subgraph tz_cage["The caged child and its descendants"]
    end
    subgraph tz_harness["The caller process: lowering, the supervisor, the proxy listeners"]
        component_lowering["Linux lowering of Network::Proxy and Network::Loopback and its gaps"]
        component_net_supervisor["The run's notification supervisor in the parent, extended to decide and perform connect, bind and listen"]
        component_proxy_listeners["The run's proxy listeners on host loopback (T2)"]
        component_reports["Lowering table, receipt, violations and bindings"]
    end
    subgraph tz_kernel["seccomp, Landlock and the socket layer of the kernel"]
        component_socket_filter["The run's seccomp filter: socket kinds by register, Fast Open by flag, connect, bind and listen trapped to the supervisor"]
    end
    component_socket_filter -->|"Trapped calls reach the supervisor; it reads the address from the child's memory and takes the socket"| component_net_supervisor
    component_net_supervisor -->|"The supervisor performs the decided call on the duplicate and answers the child"| tz_kernel
    actor_caged_code -->|"The child's connections to the run's proxy listeners"| component_proxy_listeners
    actor_caged_code -->|"Processes of the run call socket, connect, bind, listen, sendto and sendmsg"| component_socket_filter
```

## Threats

| ID | Threat | Category | Technique | Severity | Status | Mitigations | Mappings | Source |
|---|---|---|---|---|---|---|---|---|
| `threat.sockaddr-race` | Caged code rewrites the socket address in its memory between the supervisor's check and the connect, bind or sendto the kernel then performs, and reaches a forbidden host | Elevation of Privilege | broken-access-control | **critical** | mitigated | `mitigation.perform-on-duplicate` |  | spec.md#Context |
| `threat.unmediated-socket-kind` | Caged code reaches the network by a route the supervisor never sees: UDP or another datagram socket, a ping, raw or packet socket, SCTP, MPTCP, a Fast Open send, or io_uring | Elevation of Privilege | broken-access-control | **critical** | mitigated | `mitigation.socket-kind-filter` |  | spec.md#US1 |
| `threat.descriptor-swap` | Caged code puts an IP socket at the descriptor number of a Unix socket call in flight, so a call the supervisor left to the kernel connects, binds or listens the IP socket | Elevation of Privilege | broken-access-control | **high** | mitigated | `mitigation.landlock-net-backstop`, `mitigation.perform-on-duplicate` |  | spec.md#Clarifications |
| `threat.family-confusion` | The supervisor decides on one reading of an address while the kernel uses another: bind with AF_UNSPEC (read as INADDR_ANY), a family that is not the socket's, or an IPv4-compatible IPv6 address taken for IPv4 | Elevation of Privilege | broken-access-control | **high** | mitigated | `mitigation.endpoint-rules` |  | plan.md#1-the-plan |
| `threat.inbound-route` | Caged code opens an inbound route: binds 0.0.0.0 or ::, or listens on an unbound socket which the kernel binds to every address, and serves data to a remote peer | Elevation of Privilege | broken-access-control | **high** | mitigated | `mitigation.endpoint-rules`, `mitigation.landlock-net-backstop` |  | spec.md#FR-005 |
| `threat.other-loopback-endpoint` | A proxy-only child reaches another loopback port, another run's proxy listener, or a non-loopback host through an IPv4-mapped or unusual address spelling the decision reads differently from the kernel | Elevation of Privilege | broken-access-control | **high** | mitigated | `mitigation.endpoint-rules` |  | spec.md#US1 |
| `threat.supervisor-unavailable` | Where no supervisor can run (an outer notification listener, Yama forbidding descriptor access, Cage::exec) the run proceeds with weaker enforcement or none | Elevation of Privilege | broken-access-control | **high** | mitigated | `mitigation.no-supervisor-is-a-gap` |  | spec.md#FR-007 |
| `threat.hostile-sockaddr` | A malformed, short or oversized address, or an unreadable pointer, makes the supervisor panic, read out of bounds or misparse the address | Tampering | injection | **medium** | mitigated | `mitigation.validated-notification` |  | spec.md#Edge-Cases |
| `threat.listener-port-reused` | The run's proxy listener closes while the child lives and another local process binds its port, so the allowed endpoint reaches a foreign service | Tampering | stale-derived-state | **medium** | mitigated | `mitigation.listener-held-for-run` |  | spec.md#FR-001 |
| `threat.privilege-by-proxy` | A call the supervisor performs succeeds with the parent's privileges where the child's own would fail (a privileged port bound by a parent running as root) | Elevation of Privilege | broken-access-control | **medium** | mitigated | `mitigation.endpoint-rules` |  | spec.md#Clarifications |
| `threat.report-disagrees` | The lowering table, the README, the receipt or the gap messages state a network mechanism or support that the kernel does not enforce on that tier and ABI | Tampering | output-integrity | **medium** | mitigated | `mitigation.kernel-checked-reports` |  | spec.md#FR-009 |
| `threat.supervisor-flood` | Caged code floods blocking connects or calls to a full backlog so the supervisor stops answering the run's other calls, or exhausts the caller's threads | Denial of Service | resource-exhaustion | **medium** | mitigated | `mitigation.bounded-workers` |  | spec.md#Clarifications |
| `threat.confirmation-hang` | The child waits in the spawn's confirmation for an answer the supervisor never sends, so the spawn hangs | Denial of Service | operational-degradation | **low** | mitigated | `mitigation.no-supervisor-is-a-gap` |  | plan.md#4-the-hand-over-and-the-confirmation |
| `threat.refusal-unrecorded` | A refused network call of a run that reports violations is not recorded, or recorded without its target, so the caller cannot see an exfiltration attempt | Repudiation | missing-audit-trail | **low** | mitigated | `mitigation.refusals-recorded` |  | spec.md#FR-008 |
| `threat.stale-notification` | The calling thread exits or the call is withdrawn and the id or pid is reused, so the supervisor reads another process's memory or performs a call for a call that no longer waits | Tampering | injection | **low** | mitigated | `mitigation.validated-notification` |  | spec.md#Edge-Cases |

### Techniques evaluated without findings

| Technique | Disposition | Reason |
|---|---|---|
| credential-theft | not-applicable | no authentication surface: the change decides socket calls of the caged child; no credential is held or checked |
| identity-spoofing | no-threat-detected | checked flow.notifications: the supervisor identifies the calling thread from the kernel's notification, never from a claim of the child; pid reuse is modelled as threat.stale-notification |
| integrity-check-mistaken-for-authentication | not-applicable | no message integrity check or signature in this change |
| signature-domain-confusion | not-applicable | nothing is signed |
| data-tampering-in-transit | no-threat-detected | checked flow.proxy-traffic: the child's traffic to the run's proxy is unchanged from macOS and T1 (loopback, content end-to-end TLS); the proxy's parsing is covered by R-35 and its own record |
| data-tampering-at-rest | not-applicable | no data is stored by this change |
| durability-failure | not-applicable | no persistent store; the supervisor's state lives only for the run |
| unsafe-build-configuration | not-applicable | no new crate or feature; with and without the proxy feature the lowering decides the same endpoints rule, tested on both |
| dependency-compromise | not-applicable | no new dependency: the supervisor uses libc and procage's own sys module |
| cross-tenant-leak | not-applicable | single caller; separation between runs of one caller is modelled as threat.other-loopback-endpoint |
| privilege-escalation-via-config | not-applicable | no persistent configuration; the policy is the caller's input and its lowering is covered by threat.report-disagrees |
| sensitive-data-exposure | no-threat-detected | checked component.reports: a violation names the refused address and port, which the child itself chose; the receipt gains only the mechanism name |
| prompt-injection-direct | not-applicable | procage is a library that calls no model and runs no agent; LLM-written code is the adversary inside the child, modelled under STRIDE |
| prompt-injection-indirect | not-applicable | procage is a library that calls no model and runs no agent; LLM-written code is the adversary inside the child, modelled under STRIDE |
| sensitive-information-disclosure | not-applicable | procage is a library that calls no model and runs no agent; LLM-written code is the adversary inside the child, modelled under STRIDE |
| excessive-agency | not-applicable | procage is a library that calls no model and runs no agent; LLM-written code is the adversary inside the child, modelled under STRIDE |
| model-supply-chain | not-applicable | procage is a library that calls no model and runs no agent; LLM-written code is the adversary inside the child, modelled under STRIDE |
| training-data-poisoning | not-applicable | procage is a library that calls no model and runs no agent; LLM-written code is the adversary inside the child, modelled under STRIDE |
| unbounded-consumption | not-applicable | procage is a library that calls no model and runs no agent; LLM-written code is the adversary inside the child, modelled under STRIDE |
| misinformation | not-applicable | procage is a library that calls no model and runs no agent; LLM-written code is the adversary inside the child, modelled under STRIDE |
| hidden-context-exposure | not-applicable | procage is a library that calls no model and runs no agent; LLM-written code is the adversary inside the child, modelled under STRIDE |
| vector-embedding-weakness | not-applicable | procage is a library that calls no model and runs no agent; LLM-written code is the adversary inside the child, modelled under STRIDE |
| improper-output-handling | not-applicable | procage is a library that calls no model and runs no agent; LLM-written code is the adversary inside the child, modelled under STRIDE |
| model-extraction | not-applicable | procage is a library that calls no model and runs no agent; LLM-written code is the adversary inside the child, modelled under STRIDE |
| goal-hijack | not-applicable | procage is a library that calls no model and runs no agent; LLM-written code is the adversary inside the child, modelled under STRIDE |
| tool-misuse | not-applicable | procage is a library that calls no model and runs no agent; LLM-written code is the adversary inside the child, modelled under STRIDE |
| identity-privilege-abuse | not-applicable | procage is a library that calls no model and runs no agent; LLM-written code is the adversary inside the child, modelled under STRIDE |
| agentic-supply-chain | not-applicable | procage is a library that calls no model and runs no agent; LLM-written code is the adversary inside the child, modelled under STRIDE |
| unexpected-code-execution | not-applicable | procage is a library that calls no model and runs no agent; LLM-written code is the adversary inside the child, modelled under STRIDE |
| memory-context-poisoning | not-applicable | procage is a library that calls no model and runs no agent; LLM-written code is the adversary inside the child, modelled under STRIDE |
| insecure-inter-agent-communication | not-applicable | procage is a library that calls no model and runs no agent; LLM-written code is the adversary inside the child, modelled under STRIDE |
| cascading-failure | not-applicable | procage is a library that calls no model and runs no agent; LLM-written code is the adversary inside the child, modelled under STRIDE |
| human-agent-trust-exploitation | not-applicable | procage is a library that calls no model and runs no agent; LLM-written code is the adversary inside the child, modelled under STRIDE |
| rogue-agent | not-applicable | procage is a library that calls no model and runs no agent; LLM-written code is the adversary inside the child, modelled under STRIDE |

## Mitigations

| ID | Mitigation | Kind | Threats | Requirements | Touchpoints | Status |
|---|---|---|---|---|---|---|
| `mitigation.bounded-workers` | Blocking connects run off the answering loop on a bounded number of workers per run; past the bound a call waits, never passes unchecked | preventive | `threat.supervisor-flood` | SR-009 | `crates/procage/src/linux/supervisor.rs` | verified |
| `mitigation.endpoint-rules` | One canonical endpoint decision: only the IPv4-mapped form counts as IPv4; the address family must be the socket's, and bind with AF_UNSPEC is refused; Proxy allows connect to the run's listeners only and refuses every IP bind and listen; Loopback allows loopback addresses at allowed unprivileged ports and listen only on sockets bound there | preventive | `threat.inbound-route`, `threat.other-loopback-endpoint`, `threat.privilege-by-proxy`, `threat.family-confusion` | SR-004, SR-005, SR-012 | `crates/procage-policy/src/linux/endpoint.rs`, `crates/procage/src/linux/supervisor.rs`, `crates/procage-policy/src/lower/linux.rs` | verified |
| `mitigation.kernel-checked-reports` | The lowering table test, R-36 canaries on T2 lanes (stock Ubuntu and Docker) and loopback canaries on T1 and T2 back every statement; the receipt names the mechanism used | detective | `threat.report-disagrees` | SR-010 | `crates/procage-policy/src/lowering.md`, `crates/procage-policy/src/lower/linux.rs`, `crates/procage/src/receipt.rs`, `crates/procage/tests/escape_linux.rs` | verified |
| `mitigation.landlock-net-backstop` | Unix connect and bind are left to the kernel only where the child's Landlock domain handles TCP connect and bind with no rule (ABI 4+), so a swapped-in IP socket fails; listen is always performed by the supervisor; below ABI 4 with Unix sockets the cage is a typed gap | preventive | `threat.descriptor-swap`, `threat.inbound-route` | SR-002 | `crates/procage-policy/src/lower/linux.rs`, `crates/procage/src/linux/supervisor.rs` | verified |
| `mitigation.listener-held-for-run` | The run's supervisor keeps the run's proxy (its listeners bound and served) until the run's last process has exited, so a port cannot be bound by anyone else while the child may connect | preventive | `threat.listener-port-reused` | SR-007 | `crates/procage/src/linux/supervisor.rs`, `crates/procage/src/linux/mod.rs` | verified |
| `mitigation.no-supervisor-is-a-gap` | The cage refuses a host with an enclosing listener, Yama ptrace_scope 3 or a refused pidfd_getfd (probed on the parent itself); the spawn confirms the listener and descriptor and memory access in the child sequence before the exec, else fails with a typed gap naming the cause; the supervisor answers the confirmation or closes its end; no approximation exists | preventive | `threat.supervisor-unavailable`, `threat.confirmation-hang` | SR-006 | `crates/procage/src/linux/mod.rs`, `crates/procage/src/linux/sys.rs`, `crates/procage/src/linux/supervisor.rs` | verified |
| `mitigation.perform-on-duplicate` | The supervisor duplicates the child's socket with pidfd_getfd, checks family, type and protocol on the duplicate, reads the address once into its own memory and performs connect, bind or listen itself on the duplicate with that copy; never CONTINUE for an IP call | preventive | `threat.sockaddr-race`, `threat.descriptor-swap` | SR-001 | `crates/procage/src/linux/supervisor.rs`, `crates/procage/src/linux/sys.rs` | verified |
| `mitigation.refusals-recorded` | Every refusal of the supervisor is a violation with operation, address and port when the run reports violations | detective | `threat.refusal-unrecorded` | SR-011 | `crates/procage/src/linux/supervisor.rs` | verified |
| `mitigation.socket-kind-filter` | The filter allows only TCP stream sockets for AF_INET and AF_INET6 (protocol 0 or IPPROTO_TCP) and AF_UNIX where named, and refuses MSG_FASTOPEN on sendto, sendmsg and sendmmsg by flag; io_uring stays hard-denied | preventive | `threat.unmediated-socket-kind` | SR-003 | `crates/procage-policy/src/linux.rs`, `crates/procage-policy/src/lower/linux.rs`, `crates/procage/src/linux/seccomp.rs` | verified |
| `mitigation.validated-notification` | The address is read with a bounded length into a fixed buffer, parsed without panics (fuzzed), and the notification is confirmed valid after the read and before any call is performed | preventive | `threat.stale-notification`, `threat.hostile-sockaddr` | SR-008 | `crates/procage-policy/src/linux/endpoint.rs`, `crates/procage-policy/fuzz/fuzz_targets/sockaddr.rs`, `crates/procage/src/linux/supervisor.rs`, `crates/procage/src/linux/sys.rs` | verified |

## Security Requirements

### SR-001 (P1) — verified

Every allowed IP connect, bind and listen of a supervised run MUST be performed by the supervisor on a duplicate of the child's socket with the supervisor's own copy of the arguments; the kernel MUST NOT re-read an IP call's arguments from the child after the decision.

- **Given** T2 with Network::Proxy and a sibling thread flipping the address between the run's listener and a forbidden host, **when** the child connects 100 000 times, **then** no socket is ever connected to the forbidden host
- **Given** a non-blocking socket, **when** the child connects to the run's listener, **then** it gets EINPROGRESS and the connection completes
- Mitigations: `mitigation.perform-on-duplicate`
- Tasks: T006, T007, T009, T010
- Verification `verification.sr-001.2026-12-18`: test → pass (verified) — `crates/procage/tests/escape_linux.rs::r36_the_address_cannot_be_flipped`

### SR-002 (P1) — verified

A Unix socket's connect or bind MAY be left to the kernel only where the child's Landlock domain refuses every TCP connect and bind of its own (ABI 4+); listen MUST always be performed by the supervisor; below ABI 4 a supervised network with Unix sockets MUST be a typed gap.

- **Given** a supervised network with Unix sockets on ABI 4+ and a sibling thread swapping an unbound and a bound TCP socket onto a Unix socket's descriptor, **when** connect, bind and listen are called 100 000 times each, **then** no TCP socket is connected, bound or listening outside the policy
- **Given** Landlock ABI below 4 and Unix sockets with Network::Proxy on T2, **when** the cage is created, **then** it fails with a gap naming the kernel requirement
- Mitigations: `mitigation.landlock-net-backstop`
- Tasks: T004, T010
- Verification `verification.sr-002.2026-12-18`: test → pass (verified) — `crates/procage/tests/escape_linux.rs::r36_a_swapped_descriptor_reaches_nothing`

### SR-003 (P1) — verified

Under a supervised network the run MUST be able to create only TCP stream sockets for AF_INET and AF_INET6 (and AF_UNIX where named), and every Fast Open send MUST be refused.

- **Given** T2 with Network::Proxy, **when** the child creates UDP, ping, raw, packet, SCTP and MPTCP sockets and sends with MSG_FASTOPEN on sendto and sendmsg, **then** each fails with EPERM
- Mitigations: `mitigation.socket-kind-filter`
- Tasks: T002, T004, T005, T009
- Verification `verification.sr-003.2026-12-18`: test → pass (verified) — `crates/procage/tests/escape_linux.rs::r36_a_proxy_only_child_has_no_other_route`

### SR-004 (P1) — verified

Under Network::Proxy a child MUST connect only to the run's own proxy listeners and MUST NOT bind or listen on an IP socket.

- **Given** T2 with Network::Proxy and the cage's proxy, **when** the child connects directly over IPv4, IPv6 and an IPv4-mapped address, sends a DNS query, connects to another loopback port and to another run's listener, **then** each fails and an allowed fetch through the run's listener succeeds
- **Given** the same cage, **when** the child binds an IP socket or listens on an unbound one, **then** both are refused
- Mitigations: `mitigation.endpoint-rules`
- Tasks: T003, T007, T009
- Verification `verification.sr-004.2026-12-18`: test → pass (verified) — `crates/procage/tests/escape_linux.rs::r36_a_proxy_only_child_has_no_other_route`

### SR-005 (P1) — verified

Under Network::Loopback on T1 and T2 a child MUST connect only to loopback addresses at the policy's ports, bind only there at unprivileged ports, and listen only on sockets bound there.

- **Given** Network::Loopback with ports 5432 and 8080, **when** the child connects to 127.0.0.1:5432 and 127.0.0.1:6379, **then** the first succeeds and the second is refused
- **Given** Network::Loopback(Ports::Any), **when** the child binds 0.0.0.0, ::, or a privileged loopback port, or connects to a non-loopback address, **then** each is refused, while bind, listen and accept on 127.0.0.1 and ::1 succeed
- Mitigations: `mitigation.endpoint-rules`
- Tasks: T003, T011
- Verification `verification.sr-005.2026-12-18`: test → pass (verified) — `crates/procage/tests/escape_linux.rs::r09_loopback_reaches_only_its_ports`

### SR-006 (P1) — verified

Where the supervisor cannot be installed or cannot take the child's descriptors, the cage (where the cause shows at creation, such as a seccomp profile refusing pidfd_getfd) or the spawn MUST fail with a typed gap naming the cause before the program's first instruction, with no weaker enforcement in its place.

- **Given** a simulated outer notification listener, **when** a run with a supervised network is spawned, **then** it fails with the gap and the program never runs
- **Given** Cage::exec with Network::Proxy on T2, **when** it is called, **then** it fails before the cage is applied
- **Given** a container under Docker's default seccomp profile without CAP_SYS_PTRACE, **when** a cage with a supervised network is created, **then** it fails with a gap naming pidfd_getfd and the remedy
- Mitigations: `mitigation.no-supervisor-is-a-gap`
- Tasks: T013
- Verification `verification.sr-006.2026-12-18`: test → pass (verified) — `crates/procage/tests/escape_linux.rs::r36_no_supervisor_is_a_gap`

### SR-007 (P2) — verified

The parent MUST keep each proxy listener of a T2 run bound, and serving, until the run's last process has exited, also when the run's handle is gone.

- **Given** a run whose handle was detached while the child lives, **when** another local process tries to bind the listener's port, **then** the bind fails and the child's connect is not served by it
- Mitigations: `mitigation.listener-held-for-run`
- Tasks: T008, T009
- Verification `verification.sr-007.2026-12-18`: test → pass (verified) — `crates/procage/tests/escape_linux.rs::r36_the_listeners_outlive_the_proxy`

### SR-008 (P1) — verified

The supervisor MUST read at most the size of a socket address into a fixed buffer, MUST NOT panic on any input, and MUST confirm the notification is still valid after the read and before performing any call.

- **Given** arbitrary bytes and lengths as a socket address, **when** the parser runs (fuzz target), **then** it returns an address or a typed error and never panics
- **Given** a child thread that exits while its connect is pending, **when** the supervisor answers, **then** no call is performed for it and the run's other calls proceed
- Mitigations: `mitigation.validated-notification`
- Tasks: T003, T006, T010
- Verification `verification.sr-008.2026-12-18`: test → pass (verified) — `crates/procage-policy/src/linux/endpoint.rs::tests::decisions_are_total_and_mapped_addresses_are_ipv4`

### SR-009 (P2) — verified

A blocking connect MUST NOT delay the supervisor's answer to any other call of the run, and concurrent performed calls MUST be bounded per run; past the bound a call waits.

- **Given** a child holding 256 blocking connects to a full-backlog loopback listener, **when** another thread connects to the run's proxy, **then** it is answered without waiting for the others
- Mitigations: `mitigation.bounded-workers`
- Tasks: T012
- Verification `verification.sr-009.2026-12-18`: test → pass (verified) — `crates/procage/tests/escape_linux.rs::r36_blocked_connects_do_not_stall_the_run`

### SR-010 (P1) — verified

The lowering table, the Network docs, the README tier matrix and R-36 MUST state the new support and mechanism per tier and ABI, the receipt's Linux entry MUST name the network mechanism, and each statement MUST be backed by a caged test on a T2 lane, including containers under Docker's default seccomp profile without CAP_SYS_PTRACE (the typed gap) and with it (every canary).

- **Given** the lowering table, **when** the table test compares it with the lowering on every target and ABI, **then** net-proxy and net-loopback match their outcomes
- **Given** a supervised run, **when** its receipt is read, **then** the network mechanism is supervisor and enforced_as_written is true
- Mitigations: `mitigation.kernel-checked-reports`
- Tasks: T004, T014, T015, T016, T018
- Verification `verification.sr-010.2026-12-18`: test → pass (verified) — `crates/procage/tests/spawn_linux.rs::the_receipt_names_the_network_mechanism`

### SR-011 (P2) — verified

Every network call the supervisor refuses MUST be recorded as a violation with its operation, address and port when the run reports violations.

- **Given** T2 with Network::Proxy and violation reporting, **when** the child connects to 203.0.113.7:443, **then** the violation names connect and 203.0.113.7:443
- Mitigations: `mitigation.refusals-recorded`
- Tasks: T007, T009
- Verification `verification.sr-011.2026-12-18`: test → pass (verified) — `crates/procage/tests/escape_linux.rs::r36_a_run_reaches_only_its_own_listeners`

### SR-012 (P1) — verified

The supervisor MUST decide on an address exactly as the kernel will read it: the address family MUST be the socket's (connect MAY dissolve with AF_UNSPEC), bind with AF_UNSPEC MUST be refused, and only the IPv4-mapped form of an IPv6 address MUST count as IPv4.

- **Given** Network::Loopback(Ports::Any) on T2, **when** the child binds an IPv4 socket with AF_UNSPEC, connects an IPv6 socket to ::127.0.0.1 and connects an IPv4 socket with an AF_INET6 address, **then** the bind and the first connect are refused with EPERM, the second fails with EAFNOSUPPORT, and no socket is bound or connected
- **Given** arbitrary addresses, **when** the endpoint rule decides them, **then** IPv4-mapped loopback is allowed exactly where 127.0.0.1 is, and every other IPv6 form of an IPv4 address is not loopback
- Mitigations: `mitigation.endpoint-rules`
- Tasks: T003, T007, T009
- Verification `verification.sr-012.2026-12-18`: test → pass (verified) — `crates/procage/tests/escape_linux.rs::r36_a_proxy_only_child_has_no_other_route`
