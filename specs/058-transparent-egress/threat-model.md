# Threat Model: Transparent egress: programs that ignore proxy settings reach allowlisted hosts on Linux T1

**Feature**: `058-transparent-egress` · **Generated**: 2026-12-19T00:11:01Z · **Profiles**: stride, llm, agent · **Canonical**: `threat-model.yaml`

> Rendered by ThreatSpec. Edit `threat-model.yaml`, not this file.

## Summary

| Threats | Critical | High | Medium | Low | Needs clarification | Not applicable | Mitigations | Requirements | Decisions |
|---|---|---|---|---|---|---|---|---|---|
| 10 | 0 | 5 | 5 | 0 | 0 | 28 | 9 | 10 | 0 |

## Actors

| ID | Name | Trust | Description |
|---|---|---|---|
| `actor.caged-code` | Arbitrary code in the caged child and its descendants (an agent's commands, untrusted tools) | untrusted |  |
| `actor.harness` | The caller that builds the policy and allowlist, spawns runs and reads violations and receipts | trusted |  |
| `actor.upstream` | Remote servers and the host's resolver the proxy talks to | untrusted |  |

## Trust Zones

| ID | Name | Trust rating | Description |
|---|---|---|---|
| `tz.cage` | The caged child and its descendants in the run's network namespace | 5 |  |
| `tz.harness` | The caller process: cage construction, the run's supervisor, DNS answerer and proxy threads | 90 |  |
| `tz.internet` | Remote hosts and resolvers outside the machine | 10 |  |
| `tz.kernel` | The Linux kernel: the run's network namespace and its local route, seccomp, Landlock | 95 |  |

## Assets

| ID | Name | Type | Classification | C / I / A | Source |
|---|---|---|---|---|---|
| `asset.egress-boundary` | Which hosts a run can reach: only names and ranges the allowlist admits, through the run's proxy | capability | internal | 80 / 90 / 30 | spec.md#FR-001 |
| `asset.harness` | The caller process that runs the supervisor, the answerer and the proxy | capability | internal | 60 / 80 / 70 | spec.md#FR-007 |
| `asset.host-data` | Data the caged code can read and could send out, and the host's own network services | data | confidential | 90 / 50 / 30 | spec.md#User-Story-1 |
| `asset.reports` | Violations, receipts and the docs' claims about what the routing reaches | log | internal | 20 / 80 / 20 | spec.md#FR-008 |

## Components

| ID | Name | Type | Trust zone | Source |
|---|---|---|---|---|
| `component.cage` | Lowering and cage construction: the T1 proxy plan with connect supervised, the supervisor probe, the receipt's network | library | `tz.harness` | spec.md#FR-008 |
| `component.child-setup` | Child sequence between fork and exec: the local route, the proxy and transparent listeners and the DNS socket, from parent-prepared buffers | library | `tz.harness` | spec.md#FR-007 |
| `component.dns-answerer` | The run's DNS answerer and its codec | library | `tz.harness` | spec.md#FR-002 |
| `component.dns-map` | Per-run map of real addresses per name (superseded design of 2026-12-18; kept for its retired threats) | library | `tz.harness` | spec.md#Clarifications |
| `component.flow-namer` | Flow naming by TLS SNI and HTTP Host (superseded design of 2026-12-18; kept for its retired threats) | library | `tz.harness` | spec.md#Clarifications |
| `component.lowering` | Network::Transparent lowering and option conflicts (superseded design of 2026-12-18; kept for its retired threats) | library | `tz.harness` | spec.md#Clarifications |
| `component.name-table` | The run's names and their run addresses | library | `tz.harness` | spec.md#FR-003 |
| `component.namespace` | The run's network namespace: loopback with every IPv4 address local, the run's sockets only | library | `tz.kernel` | spec.md#FR-005 |
| `component.proxy` | The run's proxy: the transparent listener decided as CONNECT, resolution, address checks, relay | library | `tz.harness` | spec.md#FR-006 |
| `component.redirection` | Netfilter redirection in the run's namespace (superseded design of 2026-12-18; kept for its retired threats) | library | `tz.kernel` | spec.md#Clarifications |
| `component.relay` | The relay threads of the first design (superseded design of 2026-12-18; kept for its retired threats) | library | `tz.harness` | spec.md#Clarifications |
| `component.relay-dns` | The relay's DNS answerer of the first design (superseded design of 2026-12-18; kept for its retired threats) | library | `tz.harness` | spec.md#Clarifications |
| `component.router` | The run's supervisor routing each connect: as asked, to the transparent listener with a target record, or refused | library | `tz.harness` | spec.md#FR-001 |

## Data Flows

| ID | Name | From | To | Assets | Crosses |
|---|---|---|---|---|---|
| `flow.child-connect` | The child's connect calls, decided and performed by the run's supervisor | `actor.caged-code` | `component.router` | `asset.egress-boundary` | `tz.cage`, `tz.harness` |
| `flow.child-dns` | The child's DNS queries to any nameserver address, received by the run's answerer | `actor.caged-code` | `component.dns-answerer` | `asset.egress-boundary`, `asset.host-data` | `tz.cage`, `tz.kernel`, `tz.harness` |
| `flow.child-tcp` | The child's TCP flows redirected to the relay (superseded design of 2026-12-18; kept for its retired threats) | `actor.caged-code` | `component.relay` | `asset.egress-boundary` | `tz.cage`, `tz.kernel`, `tz.harness` |
| `flow.child-udp` | The child's other datagrams, which meet no socket in the namespace | `actor.caged-code` | `component.namespace` | `asset.egress-boundary` | `tz.cage`, `tz.kernel` |
| `flow.proxy-upstream` | The proxy's resolutions and connections to the outside | `component.proxy` | `tz.internet` | `asset.host-data`, `asset.egress-boundary` | `tz.harness`, `tz.internet` |
| `flow.relay-upstream` | The relay's connections to the outside (superseded design of 2026-12-18; kept for its retired threats) | `component.relay` | `tz.internet` | `asset.host-data` | `tz.harness`, `tz.internet` |
| `flow.report` | The caller reads violations, the receipt and the docs | `component.cage` | `actor.harness` | `asset.reports` |  |
| `flow.routed-tcp` | A routed connection: the target record, then the child's bytes, to the proxy's transparent listener | `component.router` | `component.proxy` | `asset.egress-boundary`, `asset.host-data` | `tz.cage`, `tz.kernel`, `tz.harness` |

```mermaid
flowchart LR
    actor_caged_code(["Arbitrary code in the caged child and its descendants (an agent's commands, untrusted tools)"])
    actor_harness(["The caller that builds the policy and allowlist, spawns runs and reads violations and receipts"])
    actor_upstream(["Remote servers and the host's resolver the proxy talks to"])
    subgraph tz_cage["The caged child and its descendants in the run's network namespace"]
    end
    subgraph tz_harness["The caller process: cage construction, the run's supervisor, DNS answerer and proxy threads"]
        component_cage["Lowering and cage construction: the T1 proxy plan with connect supervised, the supervisor probe, the receipt's network"]
        component_child_setup["Child sequence between fork and exec: the local route, the proxy and transparent listeners and the DNS socket, from parent-prepared buffers"]
        component_dns_answerer["The run's DNS answerer and its codec"]
        component_dns_map["Per-run map of real addresses per name (superseded design of 2026-12-18; kept for its retired threats)"]
        component_flow_namer["Flow naming by TLS SNI and HTTP Host (superseded design of 2026-12-18; kept for its retired threats)"]
        component_lowering["Network::Transparent lowering and option conflicts (superseded design of 2026-12-18; kept for its retired threats)"]
        component_name_table["The run's names and their run addresses"]
        component_proxy["The run's proxy: the transparent listener decided as CONNECT, resolution, address checks, relay"]
        component_relay["The relay threads of the first design (superseded design of 2026-12-18; kept for its retired threats)"]
        component_relay_dns["The relay's DNS answerer of the first design (superseded design of 2026-12-18; kept for its retired threats)"]
        component_router["The run's supervisor routing each connect: as asked, to the transparent listener with a target record, or refused"]
    end
    subgraph tz_internet["Remote hosts and resolvers outside the machine"]
    end
    subgraph tz_kernel["The Linux kernel: the run's network namespace and its local route, seccomp, Landlock"]
        component_namespace["The run's network namespace: loopback with every IPv4 address local, the run's sockets only"]
        component_redirection["Netfilter redirection in the run's namespace (superseded design of 2026-12-18; kept for its retired threats)"]
    end
    actor_caged_code -->|"The child's connect calls, decided and performed by the run's supervisor"| component_router
    actor_caged_code -->|"The child's DNS queries to any nameserver address, received by the run's answerer"| component_dns_answerer
    actor_caged_code -->|"The child's TCP flows redirected to the relay (superseded design of 2026-12-18; kept for its retired threats)"| component_relay
    actor_caged_code -->|"The child's other datagrams, which meet no socket in the namespace"| component_namespace
    component_proxy -->|"The proxy's resolutions and connections to the outside"| tz_internet
    component_relay -->|"The relay's connections to the outside (superseded design of 2026-12-18; kept for its retired threats)"| tz_internet
    component_cage -->|"The caller reads violations, the receipt and the docs"| actor_harness
    component_router -->|"A routed connection: the target record, then the child's bytes, to the proxy's transparent listener"| component_proxy
```

## Threats

| ID | Threat | Category | Technique | Severity | Status | Mitigations | Mappings | Source |
|---|---|---|---|---|---|---|---|---|
| `threat.connect-to-wrong-host` | A routed connect reaches a host the allowlist does not admit there: a run address used at a port its name is not allowed on, a run address the run never handed out or another run's, a hard-coded address in the range, an address in another notation, or a loopback port the child's own Landlock domain refuses but the supervisor's connect does not | Elevation of Privilege | broken-access-control | **high** | mitigated | `mitigation.route-by-own-table` |  | spec.md#FR-004 |
| `threat.dns-exfiltration` | Caged code encodes host data in DNS names, which leave the machine if the run forwards or resolves the child's queries | Information Disclosure | sensitive-data-exposure | **high** | mitigated | `mitigation.answer-never-forward` |  | spec.md#FR-002 |
| `threat.dns-parser-confusion` | A malformed or hostile query (compression pointers, oversized labels, NUL or control bytes, a response sent as a query) crashes the answerer, is read as another name than the allowlist checks, or puts raw control bytes into a violation | Tampering | injection | **high** | mitigated | `mitigation.strict-dns-codec` |  | spec.md#FR-002 |
| `threat.forged-target-record` | Caged code writes a target record of its own (directly to the transparent listener, or by a sibling thread writing first on the routed socket) so that the proxy relays to a host the routing would have refused | Elevation of Privilege | broken-access-control | **high** | mitigated | `mitigation.route-by-own-table` |  | spec.md#FR-006 |
| `threat.route-out-of-namespace` | Caged code reaches the outside without the proxy: a datagram or raw packet now that every IPv4 address is local, an IPv6 socket, TCP Fast Open or MPTCP, or a connect the supervisor performs that leaves the run's namespace | Elevation of Privilege | broken-access-control | **high** | mitigated | `mitigation.namespace-stays-the-boundary` |  | spec.md#FR-005 |
| `threat.cross-run-reach` | Caged code of one run is answered by another run's DNS, routed by another run's name table, or reaches another run's listeners, and its refusals land in the other run's record | Information Disclosure | cross-tenant-leak | **medium** | mitigated | `mitigation.per-run-everything` |  | spec.md#Edge-Cases |
| `threat.name-flood` | Caged code floods the answerer with distinct names or the supervisor with routed connects, exhausting the caller's memory or threads or stalling other calls of the run | Denial of Service | resource-exhaustion | **medium** | mitigated | `mitigation.bounded-run` |  | spec.md#FR-003 |
| `threat.refusal-unrecorded` | A refused name, a refused connect or a refused target is not recorded in the run's violations, so the caller cannot tell what the run tried | Repudiation | missing-audit-trail | **medium** | mitigated | `mitigation.recorded-refusals` |  | spec.md#FR-009 |
| `threat.report-disagrees` | The receipt says transparent when the run had no routing (or the reverse), or the docs promise reach the routing does not give (IPv6, encrypted DNS, getpeername, T2 and macOS) | Tampering | output-integrity | **medium** | mitigated | `mitigation.receipt-from-plan` |  | spec.md#FR-008 |
| `threat.setup-step-unchecked` | A child setup step (the local route, a listener, the DNS socket) fails or allocates between fork and exec, and the program runs anyway, or a parent with many threads deadlocks the child | Elevation of Privilege | broken-access-control | **medium** | mitigated | `mitigation.checked-prepared-steps` |  | spec.md#FR-007 |

### Techniques evaluated without findings

| Technique | Disposition | Reason |
|---|---|---|
| prompt-injection-direct | not-applicable | procage is a library that calls no model and runs no agent; model-written code is the adversary inside the child, modelled under STRIDE |
| prompt-injection-indirect | not-applicable | procage is a library that calls no model and runs no agent; model-written code is the adversary inside the child, modelled under STRIDE |
| sensitive-information-disclosure | not-applicable | procage is a library that calls no model and runs no agent; model-written code is the adversary inside the child, modelled under STRIDE |
| excessive-agency | not-applicable | procage is a library that calls no model and runs no agent; model-written code is the adversary inside the child, modelled under STRIDE |
| model-supply-chain | not-applicable | procage is a library that calls no model and runs no agent; model-written code is the adversary inside the child, modelled under STRIDE |
| training-data-poisoning | not-applicable | procage is a library that calls no model and runs no agent; model-written code is the adversary inside the child, modelled under STRIDE |
| unbounded-consumption | not-applicable | procage is a library that calls no model and runs no agent; model-written code is the adversary inside the child, modelled under STRIDE |
| misinformation | not-applicable | procage is a library that calls no model and runs no agent; model-written code is the adversary inside the child, modelled under STRIDE |
| hidden-context-exposure | not-applicable | procage is a library that calls no model and runs no agent; model-written code is the adversary inside the child, modelled under STRIDE |
| vector-embedding-weakness | not-applicable | procage is a library that calls no model and runs no agent; model-written code is the adversary inside the child, modelled under STRIDE |
| improper-output-handling | not-applicable | procage is a library that calls no model and runs no agent; model-written code is the adversary inside the child, modelled under STRIDE |
| model-extraction | not-applicable | procage is a library that calls no model and runs no agent; model-written code is the adversary inside the child, modelled under STRIDE |
| goal-hijack | not-applicable | procage is a library that runs no agent; agent-run commands are the adversary inside the child, modelled under STRIDE |
| tool-misuse | not-applicable | procage is a library that runs no agent; agent-run commands are the adversary inside the child, modelled under STRIDE |
| identity-privilege-abuse | not-applicable | procage is a library that runs no agent; agent-run commands are the adversary inside the child, modelled under STRIDE |
| agentic-supply-chain | not-applicable | procage is a library that runs no agent; agent-run commands are the adversary inside the child, modelled under STRIDE |
| unexpected-code-execution | not-applicable | procage is a library that runs no agent; agent-run commands are the adversary inside the child, modelled under STRIDE |
| memory-context-poisoning | not-applicable | procage is a library that runs no agent; agent-run commands are the adversary inside the child, modelled under STRIDE |
| insecure-inter-agent-communication | not-applicable | procage is a library that runs no agent; agent-run commands are the adversary inside the child, modelled under STRIDE |
| cascading-failure | not-applicable | procage is a library that runs no agent; agent-run commands are the adversary inside the child, modelled under STRIDE |
| human-agent-trust-exploitation | not-applicable | procage is a library that runs no agent; agent-run commands are the adversary inside the child, modelled under STRIDE |
| rogue-agent | not-applicable | procage is a library that runs no agent; agent-run commands are the adversary inside the child, modelled under STRIDE |
| credential-theft | not-applicable | no authentication surface: the run's DNS and the proxy decide by allowlist; no credential is presented or stored |
| identity-spoofing | not-applicable | no authentication surface: a routed connection is attributed to its run by the namespace its listener lives in, not by a claimed identity (cross-run confusion is threat.cross-run-reach) |
| integrity-check-mistaken-for-authentication | no-threat-detected | checked the target record and the run addresses: neither is treated as proof of anything; the proxy decides every record again by the allowlist (threat.forged-target-record) |
| signature-domain-confusion | not-applicable | no signatures or keys |
| data-tampering-at-rest | not-applicable | no persistent store; the name table lives in memory for one run |
| durability-failure | not-applicable | no persistent store |
| privilege-escalation-via-config | not-applicable | no persistent configuration store; the routing has no setting of its own |
| unsafe-build-configuration | no-threat-detected | checked the feature matrix: the routing exists only with the proxy feature, and without it a Network::Proxy policy builds no cage (the features gate runs the portable test without default features); the lints build every feature set on the Linux targets |
| dependency-compromise | no-threat-detected | checked the dependency tree: the change adds no crate to any package (cargo deny and the features gate unchanged) |
| data-tampering-in-transit | no-threat-detected | checked the relay path: the proxy copies bytes unchanged after the target record and never terminates TLS; integrity end to end is the program's own (TLS), as for CONNECT |
| stale-derived-state | no-threat-detected | checked the name table: an entry never changes within a run (no expiry, no reuse of an address), and it holds names, not resolved addresses; every routed flow is resolved afresh by the proxy, so no stale answer decides a destination |
| operational-degradation | no-threat-detected | checked the external peers (the host resolver and upstreams): only the proxy talks to them, with its existing per-run connection cap and 10 s handshake and connect deadline; the supervisor's routed connect goes to a listener in the run's namespace and waits at most 10 s on a worker; the DNS answerer never queries anyone |

## Mitigations

| ID | Mitigation | Kind | Threats | Requirements | Touchpoints | Status |
|---|---|---|---|---|---|---|
| `mitigation.answer-never-forward` | The run's DNS answers every query itself and sends none to any resolver; refused names get REFUSED, allowed names a run address | preventive | `threat.dns-exfiltration` | SR-002 | `crates/procage/src/linux/transparent.rs` | verified |
| `mitigation.bounded-run` | At most 16 384 names per run, 512-byte queries, the supervisor's bounded worker pool and the proxy's per-run connection cap | preventive | `threat.name-flood` | SR-006 | `crates/procage/src/linux/transparent.rs`, `crates/procage/src/linux/supervisor.rs` | verified |
| `mitigation.checked-prepared-steps` | Every new child step is a system call on a parent-prepared buffer with its result checked, failing the spawn before the program runs; tested under a multithreaded parent | preventive | `threat.setup-step-unchecked` | SR-008 | `crates/procage/src/linux/sys.rs`, `crates/procage/tests/proxy.rs` | verified |
| `mitigation.namespace-stays-the-boundary` | The run's namespace stays the only boundary the routing relies on: the local route makes addresses local and forwards nothing, the supervisor performs calls only on the child's own sockets (which belong to the namespace), and the escape suite runs every direct route on T1 | preventive | `threat.route-out-of-namespace` | SR-001 | `crates/procage/src/linux/sys.rs`, `crates/procage/src/linux/supervisor.rs`, `crates/procage/tests/escape_linux.rs` | verified |
| `mitigation.per-run-everything` | Each run has its own namespace, DNS socket, answerer, name table, proxy and record; the answerer lives with the run's supervisor | preventive | `threat.cross-run-reach` | SR-007 | `crates/procage/src/linux/mod.rs` | verified |
| `mitigation.receipt-from-plan` | The receipt's network is derived from the plan the cage applies (the routing rule kept or dropped), checked by a caged test; the docs state the residuals | detective | `threat.report-disagrees` | SR-009 | `crates/procage/src/linux/mod.rs`, `site/content/docs/proxy.md` | verified |
| `mitigation.recorded-refusals` | Refused names, connects and targets become violations of their run, escaped and within its cap | detective | `threat.refusal-unrecorded` | SR-010 | `crates/procage/src/violation.rs`, `crates/procage/src/linux/supervisor.rs` | verified |
| `mitigation.route-by-own-table` | The supervisor decides on the canonical address: loopback only at proxy ports, a run address only through this run's table and the name's allowed ports, any other address only in a range; the proxy decides the target again | preventive | `threat.connect-to-wrong-host`, `threat.forged-target-record` | SR-003, SR-004 | `crates/procage/src/linux/transparent.rs`, `crates/procage/src/linux/supervisor.rs`, `crates/procage-proxy/src/transparent.rs` | verified |
| `mitigation.strict-dns-codec` | One question, no compression on input, label and name bounds, the policy's host parser for the name, escaped names in violations, no panic on any input | preventive | `threat.dns-parser-confusion` | SR-005 | `crates/procage/src/linux/transparent.rs` | verified |

## Security Requirements

### SR-001 (P1) — verified

A Network::Proxy run on T1 MUST have no route out of its network namespace except the proxy: datagrams to any address MUST stay in the namespace, and every connect the supervisor performs MUST be on the child's own socket.

- **Given** a T1 proxy run with the routing, **when** the child tries direct TCP to public and loopback addresses, IPv6, mapped addresses, Fast Open, MPTCP, SCTP, raw and packet sockets, and UDP to public and loopback addresses, **then** no attempt reaches the host's loopback or a host-side receiver, and every TCP attempt fails
- **Given** a T1 proxy run, **when** the child sends UDP to a public address at a port other than 53, **then** it fails at once with ECONNREFUSED
- Mitigations: `mitigation.namespace-stays-the-boundary`
- Tasks: T003 ✓, T011 ✓
- Verification `verification.sr-001.2026-12-19`: test → pass (verified) — `crates/procage/tests/escape_linux.rs::r36_a_proxy_only_child_has_no_other_route`

### SR-002 (P1) — verified

The run's DNS MUST answer every query it receives itself and MUST NOT send any query to a resolver: a refused name gets REFUSED, an allowed name's A query its run address, any other type of an allowed name an empty answer.

- **Given** a T1 proxy run allowing allowed.test, **when** the child resolves other.test with the system resolver, **then** resolution fails, and the run's record names other.test
- **Given** the DNS codec, **when** it answers A, AAAA, HTTPS, SVCB and TXT for an allowed name, **then** A carries a run address under the query's id and the others are empty
- Mitigations: `mitigation.answer-never-forward`
- Tasks: T005 ✓, T007 ✓, T010 ✓
- Verification `verification.sr-002.2026-12-19`: test → pass (verified) — `crates/procage/tests/proxy.rs::programs_that_ignore_the_proxy_variables_reach_allowed_hosts_on_t1`

### SR-003 (P1) — verified

A routed TCP connect MUST be relayed only for a run address of this run whose name the allowlist allows at that port, or for an address inside an allowlisted range; loopback MUST be reached only at the proxy ports; every other connect MUST fail with EPERM.

- **Given** a run address handed out for a name allowed only at port 1, **when** the child connects to it at another port, **then** the connect fails with EPERM and is recorded
- **Given** a run address never handed out, an address outside every range, the unspecified address and a loopback port that is no proxy listener, **when** the child connects, **then** each fails with EPERM
- **Given** an IPv4-mapped form of a run address, **when** an IPv6 socket connects to it, **then** it is routed as its IPv4 address
- Mitigations: `mitigation.route-by-own-table`
- Tasks: T002 ✓, T003 ✓, T005 ✓, T008 ✓, T010 ✓
- Verification `verification.sr-003.2026-12-19`: test → pass (verified) — `crates/procage/src/linux/transparent.rs::connects_are_routed_by_name_or_range_only`

### SR-004 (P1) — verified

The proxy MUST decide every target record on the transparent listener as a CONNECT to that target (allowlist, resolution, address checks), MUST close a refused target without a reply, and MUST NOT alter the bytes it relays.

- **Given** the transparent listener, **when** records for a name off the list, an address in no range, a malformed name and an unknown kind arrive, **then** each is closed unanswered and reported, and the refused name is never resolved
- **Given** an allowed record, **when** 65 536 random bytes follow it, **then** they come back unchanged
- Mitigations: `mitigation.route-by-own-table`
- Tasks: T004 ✓
- Verification `verification.sr-004.2026-12-19`: test → pass (verified) — `crates/procage-proxy/tests/proxy.rs::a_routed_connection_is_decided_as_a_connect_and_never_answered`

### SR-005 (P1) — verified

The DNS codec MUST accept one question without compression within the name and label bounds, MUST read the name with the policy's host parser, MUST show refused names escaped, and MUST NOT panic on any input.

- **Given** a query with a compression pointer, two questions, a truncated question or a non-zero opcode, **when** it is answered, **then** the answer is FORMERR or NOTIMP and names no host
- **Given** a label with a control byte, **when** it is refused, **then** the recorded name is escaped
- **Given** arbitrary bytes, **when** they are answered, **then** nothing panics
- Mitigations: `mitigation.strict-dns-codec`
- Tasks: T005 ✓
- Verification `verification.sr-005.2026-12-19`: test → pass (verified) — `crates/procage/src/linux/transparent.rs::malformed_queries_are_answered_without_a_name`

### SR-006 (P2) — verified

A run MUST hand out at most 16 384 names; past that a new name MUST be refused, never given another name's address; routed connects MUST use the supervisor's bounded workers.

- **Given** a run that has handed out 16 384 names, **when** a new name is queried, **then** it is refused while known names keep their addresses
- Mitigations: `mitigation.bounded-run`
- Tasks: T005 ✓, T008 ✓
- Verification `verification.sr-006.2026-12-19`: test → pass (verified) — `crates/procage/src/linux/transparent.rs::the_name_table_is_bounded`

### SR-007 (P2) — verified

Each run MUST have its own namespace, DNS answerer, name table, proxy and record.

- **Given** transparent runs spawned from 8 threads at once, **when** each resolves and connects, **then** each gets its own first run address and reaches the allowed host
- Mitigations: `mitigation.per-run-everything`
- Tasks: T007 ✓, T009 ✓, T012 ✓
- Verification `verification.sr-007.2026-12-19`: test → pass (verified) — `crates/procage/tests/proxy.rs::transparent_runs_from_a_multithreaded_parent`

### SR-008 (P1) — verified

The child sequence's new steps MUST be system calls on buffers the parent prepared, each checked, a failure failing the spawn before the program runs.

- **Given** the plan's call sequence, **when** the sys module is reviewed, **then** every new step is a system call on a parent buffer with its result checked
- **Given** a multithreaded parent, **when** transparent runs are spawned concurrently, **then** every spawn returns and every run routes
- Mitigations: `mitigation.checked-prepared-steps`
- Tasks: T006 ✓, T012 ✓
- Verification `verification.sr-008.2026-12-19`: test → pass (verified) — `crates/procage/tests/proxy.rs::transparent_runs_from_a_multithreaded_parent`

### SR-009 (P2) — verified

The receipt's Linux network MUST be transparent exactly when the cage applies the routing, and the docs MUST state the routing's residuals.

- **Given** a T1 proxy run where the supervisor can run, **when** its receipt is read, **then** network is transparent
- **Given** the proxy page and THREAT_MODEL.md, **when** they are reviewed, **then** they name T1 only, IPv4 run addresses, getpeername, encrypted DNS and DNS over TCP as residuals
- Mitigations: `mitigation.receipt-from-plan`
- Tasks: T009 ✓, T010 ✓, T013 ✓, T014 ✓
- Verification `verification.sr-009.2026-12-19`: test → pass (verified) — `crates/procage/tests/proxy.rs::programs_that_ignore_the_proxy_variables_reach_allowed_hosts_on_t1`

### SR-010 (P2) — verified

Every refused name, routed connect and transparent target MUST be recorded in its run's violations when the run reports them.

- **Given** a T1 proxy run with violation reporting, **when** a refused name is resolved, a refused connect made and an unresolvable allowed name routed, **then** the record names each
- Mitigations: `mitigation.recorded-refusals`
- Tasks: T010 ✓
- Verification `verification.sr-010.2026-12-19`: test → pass (verified) — `crates/procage/tests/proxy.rs::programs_that_ignore_the_proxy_variables_reach_allowed_hosts_on_t1`
