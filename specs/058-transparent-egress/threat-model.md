# Threat Model: Transparent egress: allowlisted network for programs that ignore proxy settings

**Feature**: `058-transparent-egress` · **Generated**: 2026-12-18T18:14:37Z · **Profiles**: stride, llm, agent · **Canonical**: `threat-model.yaml`

> Rendered by ThreatSpec. Edit `threat-model.yaml`, not this file.

## Summary

| Threats | Critical | High | Medium | Low | Needs clarification | Not applicable | Mitigations | Requirements | Decisions |
|---|---|---|---|---|---|---|---|---|---|
| 20 | 5 | 7 | 7 | 1 | 0 | 28 | 15 | 18 | 0 |

## Actors

| ID | Name | Trust | Description |
|---|---|---|---|
| `actor.caged-code` | Arbitrary code in the caged child and its descendants (an agent's commands, untrusted tools) | untrusted |  |
| `actor.harness` | The caller that builds the policy and allowlist, spawns runs and reads violations and receipts | trusted |  |
| `actor.upstream` | Remote servers and resolvers the relay talks to, including shared CDN front ends | untrusted |  |

## Trust Zones

| ID | Name | Trust rating | Description |
|---|---|---|---|
| `tz.cage` | The caged child and its descendants in the run's network namespace | 5 |  |
| `tz.harness` | The caller process: lowering, spawn preparation and the relay threads | 90 |  |
| `tz.internet` | Remote hosts and resolvers outside the machine | 10 |  |
| `tz.kernel` | The Linux kernel: namespaces, netfilter redirection, Landlock, seccomp | 95 |  |

## Assets

| ID | Name | Type | Classification | C / I / A | Source |
|---|---|---|---|---|---|
| `asset.egress-boundary` | Which hosts a run can reach: only names and addresses the allowlist admits | capability | internal | 80 / 90 / 30 | spec.md#FR-001 |
| `asset.harness` | The caller process that prepares spawns and runs the relay | capability | internal | 60 / 80 / 70 | spec.md#FR-004 |
| `asset.host-data` | Data the caged code can read and could send out, and the host's own network services | data | confidential | 90 / 50 / 30 | spec.md#User-Story-1 |
| `asset.reports` | Violations, receipts and the docs' claims about what transparent egress enforces | log | internal | 20 / 80 / 20 | spec.md#FR-015 |

## Components

| ID | Name | Type | Trust zone | Source |
|---|---|---|---|---|
| `component.child-setup` | Child sequence between fork and exec: redirection and listeners from parent-prepared buffers, handover, privilege drop | library | `tz.harness` | spec.md#Clarifications |
| `component.dns-map` | Per-run map of addresses the relay resolved for each allowed name | library | `tz.harness` | spec.md#Key-Entities |
| `component.flow-namer` | Flow naming: protocol from bytes, TLS SNI, HTTP Host per request, deadlines and bounds | library | `tz.harness` | spec.md#FR-007 |
| `component.lowering` | Policy lowering and cage construction: Network::Transparent to LinuxNetwork, gaps, probe, option conflicts | library | `tz.harness` | spec.md#FR-003 |
| `component.redirection` | Kernel redirection in the run's network namespace sending every TCP flow and DNS query to the relay's listeners | library | `tz.kernel` | spec.md#FR-001 |
| `component.relay` | The relay threads in the caller: accept, decide, connect, copy, teardown | library | `tz.harness` | spec.md#Clarifications |
| `component.relay-dns` | The relay's DNS answerer using the proxy's resolution path | library | `tz.harness` | spec.md#FR-012 |

## Data Flows

| ID | Name | From | To | Assets | Crosses |
|---|---|---|---|---|---|
| `flow.child-dns` | The child's DNS queries, redirected to the relay's answerer | `actor.caged-code` | `component.relay-dns` | `asset.egress-boundary`, `asset.host-data` | `tz.cage`, `tz.kernel`, `tz.harness` |
| `flow.child-tcp` | The child's TCP flows, redirected to the relay | `actor.caged-code` | `component.relay` | `asset.egress-boundary`, `asset.host-data` | `tz.cage`, `tz.kernel`, `tz.harness` |
| `flow.child-udp` | The child's other UDP (QUIC and the rest), refused in the namespace | `actor.caged-code` | `component.redirection` | `asset.egress-boundary` | `tz.cage`, `tz.kernel` |
| `flow.relay-upstream` | The relay's connections and resolutions to the outside | `component.relay` | `tz.internet` | `asset.host-data`, `asset.egress-boundary` | `tz.harness`, `tz.internet` |
| `flow.report` | The caller reads violations, the receipt and the docs | `component.relay` | `actor.harness` | `asset.reports` |  |

```mermaid
flowchart LR
    actor_caged_code(["Arbitrary code in the caged child and its descendants (an agent's commands, untrusted tools)"])
    actor_harness(["The caller that builds the policy and allowlist, spawns runs and reads violations and receipts"])
    actor_upstream(["Remote servers and resolvers the relay talks to, including shared CDN front ends"])
    subgraph tz_cage["The caged child and its descendants in the run's network namespace"]
    end
    subgraph tz_harness["The caller process: lowering, spawn preparation and the relay threads"]
        component_child_setup["Child sequence between fork and exec: redirection and listeners from parent-prepared buffers, handover, privilege drop"]
        component_dns_map["Per-run map of addresses the relay resolved for each allowed name"]
        component_flow_namer["Flow naming: protocol from bytes, TLS SNI, HTTP Host per request, deadlines and bounds"]
        component_lowering["Policy lowering and cage construction: Network::Transparent to LinuxNetwork, gaps, probe, option conflicts"]
        component_relay["The relay threads in the caller: accept, decide, connect, copy, teardown"]
        component_relay_dns["The relay's DNS answerer using the proxy's resolution path"]
    end
    subgraph tz_internet["Remote hosts and resolvers outside the machine"]
    end
    subgraph tz_kernel["The Linux kernel: namespaces, netfilter redirection, Landlock, seccomp"]
        component_redirection["Kernel redirection in the run's network namespace sending every TCP flow and DNS query to the relay's listeners"]
    end
    actor_caged_code -->|"The child's DNS queries, redirected to the relay's answerer"| component_relay_dns
    actor_caged_code -->|"The child's TCP flows, redirected to the relay"| component_relay
    actor_caged_code -->|"The child's other UDP (QUIC and the rest), refused in the namespace"| component_redirection
    component_relay -->|"The relay's connections and resolutions to the outside"| tz_internet
    component_relay -->|"The caller reads violations, the receipt and the docs"| actor_harness
```

## Threats

| ID | Threat | Category | Technique | Severity | Status | Mitigations | Mappings | Source |
|---|---|---|---|---|---|---|---|---|
| `threat.dns-exfiltration` | Caged code encodes data in DNS queries for refused names, or in query types the relay passes on, and the queries reach a resolver outside the cage | Information Disclosure | sensitive-data-exposure | **critical** | open | `mitigation.relay-answers-dns` |  | spec.md#FR-012 |
| `threat.keepalive-host-switch` | Caged code sends a first plain-HTTP request naming an allowed host and later requests on the same keep-alive connection, or after a refused upgrade, naming another tenant of the address | Elevation of Privilege | broken-access-control | **critical** | open | `mitigation.every-request-checked` |  | spec.md#FR-009 |
| `threat.nameless-flow-on-shared-address` | Caged code reaches another tenant of a shared address (a CDN) by sending nothing the relay can name (silence past the deadline, an unknown protocol, TLS without SNI, HTTP/2 prior knowledge) and having the flow allowed because some allowed name resolved to that address | Elevation of Privilege | broken-access-control | **critical** | open | `mitigation.name-or-address-bound` |  | spec.md#Context |
| `threat.naming-parser-confusion` | Caged code crafts bytes the relay names differently from the server (TLS on an HTTP port, a ClientHello split across segments or records, an invalid or non-ASCII SNI, ECH hiding the inner name, oversized input) so a refused host is reached or the relay panics | Tampering | injection | **critical** | open | `mitigation.strict-naming-parsers` |  | spec.md#FR-007 |
| `threat.sni-address-mismatch` | Caged code connects to an address learned elsewhere (hard-coded, encrypted DNS to an allowed resolver, another name's answer) with an allowed SNI or Host, reaching a server the allowed name does not resolve to | Elevation of Privilege | broken-access-control | **critical** | open | `mitigation.name-or-address-bound` |  | spec.md#FR-010 |
| `threat.direct-egress-around-relay` | Caged code leaves the run's network namespace without passing the relay: non-DNS UDP or QUIC, raw sockets or ICMP, TCP Fast Open, MPTCP, IPv6, a route the redirection does not cover, or another run's listener | Elevation of Privilege | broken-access-control | **high** | open | `mitigation.namespace-only-relay` |  | spec.md#FR-001 |
| `threat.helper-keeps-privilege` | A process of the run other than the program keeps a network privilege in the namespace (a forked helper), or the child runs the program after a setup step (seccomp, non-dumpable, death signal, privilege drop) failed unnoticed | Elevation of Privilege | broken-access-control | **high** | open | `mitigation.no-helper-checked-setup` |  | spec.md#Context |
| `threat.inward-resolution` | An allowed name resolves to a loopback, private, link-local or metadata address and the relay connects the caged code to the host's own services or the cloud metadata endpoint | Elevation of Privilege | broken-access-control | **high** | open | `mitigation.proxy-address-checks` |  | spec.md#FR-006 |
| `threat.pre-exec-allocation` | Setup code between fork and exec allocates, encodes or takes a lock, deadlocking or corrupting the child of a multithreaded caller | Denial of Service | operational-degradation | **high** | open | `mitigation.no-helper-checked-setup` |  | spec.md#Context |
| `threat.setup-failure-leak` | A relay setup failure after fork kills only the direct child and leaves processes, listeners or relay threads of the run behind, outliving the run with a path to the network | Elevation of Privilege | broken-access-control | **high** | open | `mitigation.no-helper-checked-setup` |  | spec.md#FR-005 |
| `threat.silent-fallback` | On T2, macOS or a T1 host without the kernel features, the mode silently becomes another network mode (direct IP, proxy variables, Landlock ports only) | Elevation of Privilege | broken-access-control | **high** | open | `mitigation.typed-gap-probe` |  | spec.md#FR-003 |
| `threat.stale-dns-map` | The run's DNS map allows an address by an expired, evicted or foreign entry, or by the absence of an entry, after the name stopped resolving there | Tampering | stale-derived-state | **high** | open | `mitigation.own-resolution-map` |  | spec.md#Edge-Cases |
| `threat.cross-run-reach` | Caged code of one run reaches another run's listeners, or is decided by another run's allowlist or DNS map, and its refusals land in the other run's record | Information Disclosure | cross-tenant-leak | **medium** | open | `mitigation.own-resolution-map`, `mitigation.per-run-relay` |  | spec.md#Edge-Cases |
| `threat.crypto-dependency` | Naming QUIC pulls young or heavy cryptography and parsing crates onto every target, widening the supply chain and breaking the duplicate-crate and cross-target gates | Tampering | dependency-compromise | **medium** | open | `mitigation.no-new-dependency` |  | spec.md#Context |
| `threat.flow-outlives-run` | A relayed flow stays open after its run ended, keeping a channel to the outside the caller believes closed | Elevation of Privilege | broken-access-control | **medium** | open | `mitigation.bounded-nonblocking-relay` |  | spec.md#FR-014 |
| `threat.mode-confusion` | A cage given both proxy options and the transparent mode, or the transparent allowlist with another network mode, silently picks one and the caller's intended boundary is not the one enforced | Elevation of Privilege | broken-access-control | **medium** | open | `mitigation.typed-gap-probe` |  | spec.md#FR-017 |
| `threat.naming-overclaim` | Docs or tests claim more than naming gives: domain fronting inside TLS, a second ClientHello, other services behind an address-bound entry, or a test lane that skips the relay tests and passes | Tampering | output-integrity | **medium** | open | `mitigation.honest-claims-fail-not-skip` |  | spec.md#FR-021 |
| `threat.relay-stall` | Caged code or a slow resolver or upstream stalls the relay: one slow resolution blocks every DNS query and flow, a peer that stops reading blocks a write held under a lock teardown needs, or flows pile up without bound | Denial of Service | resource-exhaustion | **medium** | open | `mitigation.bounded-nonblocking-relay` |  | spec.md#FR-013 |
| `threat.unreported-refusal` | A refusal of the relay is not recorded in its run's violations, or is recorded with raw control bytes from a child-chosen name, or an address-bound entry is missing from the receipt | Repudiation | missing-audit-trail | **medium** | open | `mitigation.recorded-refusals` |  | spec.md#FR-015 |
| `threat.payload-tampering` | The relay alters, truncates or reorders the bytes it relays, or terminates TLS | Tampering | data-tampering-in-transit | **low** | open | `mitigation.opaque-relay` |  | spec.md#FR-019 |

### Techniques evaluated without findings

| Technique | Disposition | Reason |
|---|---|---|
| credential-theft | not-applicable | no authentication surface: the relay decides by allowlist, no credential is presented or stored |
| identity-spoofing | not-applicable | no authentication surface: flows are attributed to a run by the listener they arrive on, not by a claimed identity (cross-run confusion is threat.cross-run-reach) |
| integrity-check-mistaken-for-authentication | no-threat-detected | checked the naming path: SNI and Host are treated as claims checked against the allowlist and the relay's own resolution, never as proof of the server's identity |
| signature-domain-confusion | not-applicable | no signatures or keys |
| data-tampering-at-rest | not-applicable | no persistent store; the DNS map lives in memory for one run |
| durability-failure | not-applicable | no persistent store |
| privilege-escalation-via-config | not-applicable | no persistent configuration store; conflicting options at construction are threat.mode-confusion |
| unsafe-build-configuration | no-threat-detected | checked the feature matrix: the mode adds no Cargo feature and no dependency; the only feature-gated part is the existing proxy feature, built by the existing features gate |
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

## Mitigations

| ID | Mitigation | Kind | Threats | Requirements | Touchpoints | Status |
|---|---|---|---|---|---|---|
| `mitigation.bounded-nonblocking-relay` | Per-run caps on flows, pending queries and map size; naming and connect deadlines; resolution off the packet path so a slow one delays only itself; no I/O under a lock teardown takes; every flow closed at run end | preventive | `threat.relay-stall`, `threat.flow-outlives-run` | SR-011, SR-012 | `component.relay`, `component.relay-dns` | required |
| `mitigation.every-request-checked` | A plain-HTTP connection is bound to its first Host; every later request head is read by the request framing and must name the same host; ambiguous framing closes; an upgrade turns opaque only on 101 | preventive | `threat.keepalive-host-switch` | SR-003 | `component.flow-namer` | required |
| `mitigation.honest-claims-fail-not-skip` | The docs and the threat model state what naming promises and its residuals (domain fronting, second ClientHello, address-bound entries); relay tests use local upstreams and fail, not skip, on lanes that expect T1 | detective | `threat.naming-overclaim` | SR-018 | `flow.report` | required |
| `mitigation.name-or-address-bound` | A flow is relayed only when named and allowed with a destination the relay resolved for that name, or when its address is in an allowlisted range or matches an explicit address-bound host:port entry; everything else is refused | preventive | `threat.nameless-flow-on-shared-address`, `threat.sni-address-mismatch` | SR-001, SR-002 | `component.flow-namer`, `component.dns-map` | required |
| `mitigation.namespace-only-relay` | The run's network namespace has no way out but the redirection into the parent's listeners; non-DNS UDP is refused with port-unreachable; raw sockets and other families stay denied as on T1 proxy-only | preventive | `threat.direct-egress-around-relay` | SR-005 | `component.redirection`, `component.child-setup` | required |
| `mitigation.no-helper-checked-setup` | No helper process exists: the child sequence performs setup from parent-prepared fixed buffers with syscalls only, checks every result, hands the listeners over and drops every privilege before the run is reported started; any failure fails the spawn and cleans up the run's session | preventive | `threat.helper-keeps-privilege`, `threat.pre-exec-allocation`, `threat.setup-failure-leak` | SR-009, SR-010 | `component.child-setup` | required |
| `mitigation.no-new-dependency` | No QUIC naming in this version (UDP other than DNS refused, clients fall back to TCP); procage and procage-proxy gain no dependency, checked by the dependency gates | preventive | `threat.crypto-dependency` | SR-016 | `component.relay` | required |
| `mitigation.opaque-relay` | After the decision the relay copies bytes unchanged in both directions, including the bytes it read to name the flow, and never terminates TLS | preventive | `threat.payload-tampering` | SR-015 | `component.relay` | required |
| `mitigation.own-resolution-map` | The run's DNS map holds only addresses the relay resolved for that run, is bounded and expiring, and an absent or expired entry leads to a fresh resolution, never to an allow | preventive | `threat.stale-dns-map`, `threat.cross-run-reach` | SR-008 | `component.dns-map` | required |
| `mitigation.per-run-relay` | Each run has its own namespace, listeners, DNS map and violations; a run's child cannot address another run's listeners | preventive | `threat.cross-run-reach` | SR-014 | `component.relay`, `component.redirection` | required |
| `mitigation.proxy-address-checks` | The relay reuses the proxy's allowlist, canonical parser and refusal of loopback, private, link-local and metadata addresses (all notations) unless allowlisted | preventive | `threat.inward-resolution` | SR-007 | `component.relay-dns`, `component.relay` | required |
| `mitigation.recorded-refusals` | Every refusal is a violation of its run with host or address, port and reason, escaped and capped; the receipt lists the mode and every address-bound entry | detective | `threat.unreported-refusal` | SR-017 | `component.relay`, `flow.report` | required |
| `mitigation.relay-answers-dns` | The relay answers every DNS query itself from its own checked resolution under the query's ID; refused names get REFUSED with no outside query; HTTPS and SVCB get an empty answer; other types REFUSED | preventive | `threat.dns-exfiltration` | SR-006 | `component.relay-dns` | required |
| `mitigation.strict-naming-parsers` | The protocol is read from the bytes within a deadline and a size bound; a ClientHello is reassembled or refused; a missing, invalid or non-ASCII SNI and ECH refuse the flow; the parsers are fuzzed and never panic | preventive | `threat.naming-parser-confusion` | SR-004 | `component.flow-namer` | required |
| `mitigation.typed-gap-probe` | T2 and macOS refuse the mode with CapabilityGap net-transparent; T1 probes the kernel features and refuses with a typed gap; conflicting network options are a typed error | preventive | `threat.silent-fallback`, `threat.mode-confusion` | SR-013 | `component.lowering` | required |

## Security Requirements

### SR-001 (P1) — unverified

Under Network::Transparent a flow the relay cannot name (no client bytes before the naming deadline, an unknown protocol, TLS without SNI, HTTP/2 prior knowledge) MUST be refused unless its destination is inside an allowlisted address range or matches an address-bound host:port entry for an address the relay resolved for that host.

- **Given** one local upstream answering an allowed and a refused name on the same address, with the allowed name on the list, **when** the child stays silent past the deadline, sends an unknown protocol, a ClientHello without SNI, or HTTP/2 prior knowledge to that address, **then** each flow is refused and reported, and the upstream sees no connection
- **Given** an address-bound entry for an allowed host on port 22, **when** the child connects to port 22 of an address the relay resolved for that host and of another address, **then** the first is relayed without naming and the second is refused
- Mitigations: `mitigation.name-or-address-bound`
- Tasks: — none —

### SR-002 (P1) — unverified

A named flow MUST be relayed only when its name is allowed and its destination is among the addresses the relay resolved for that name, from the run's map or a fresh resolution.

- **Given** an allowed name and an address the relay never resolved for it, **when** the child connects there with that name as SNI and as Host, **then** both flows are refused and the violation names name and address
- **Given** an allowed name whose map entry expired, **when** the child connects to an address a fresh resolution still returns, **then** the flow is relayed
- Mitigations: `mitigation.name-or-address-bound`
- Tasks: — none —

### SR-003 (P1) — unverified

On a plain-HTTP connection the relay MUST read every request head by the request framing, MUST close the connection before relaying a request whose Host differs from the first or whose framing is ambiguous, and MUST relay opaquely after an upgrade only when the server answered 101.

- **Given** a keep-alive connection whose first request names the allowed host, **when** a later request, pipelined or after a chunked body, names the refused host on the same address, **then** the connection is closed before that request reaches the upstream
- **Given** a request with both Content-Length and Transfer-Encoding, **when** it is sent, **then** the connection is closed
- **Given** an upgrade request the server answers with 400, **when** the client sends a request for the refused host next, **then** the connection is closed
- Mitigations: `mitigation.every-request-checked`
- Tasks: — none —

### SR-004 (P1) — unverified

The relay MUST read a flow's protocol from its bytes, never its port, within a deadline and a size bound; it MUST refuse a missing, invalid or non-ASCII SNI and any ECH extension; its parsers MUST NOT panic on any input.

- **Given** TLS with the refused SNI sent to port 80 and HTTP naming the refused host sent to port 443, **when** the child sends them, **then** both are refused
- **Given** a ClientHello with an allowed SNI split across TCP segments and TLS records within the bound, **when** it is sent, **then** the flow is relayed; over the bound or past the deadline it is refused
- **Given** a ClientHello with ECH or an SNI with a NUL, a trailing control byte or non-ASCII, **when** it is sent, **then** the flow is refused
- **Given** the fuzz targets for the TLS, HTTP and DNS parsers, **when** they run in CI, **then** no input panics or reads past its bound
- Mitigations: `mitigation.strict-naming-parsers`
- Tasks: — none —

### SR-005 (P1) — unverified

A transparent run on T1 MUST have no way out of its network namespace except the relay's listeners; UDP other than DNS MUST be refused at once with port-unreachable.

- **Given** a transparent run on T1, **when** the child tries raw sockets, ICMP, UDP to port 443 and other ports, TCP Fast Open, MPTCP, IPv6, a DNS server on another port and another run's listener, **then** nothing reaches the outside except through the relay's checks, one escape-suite canary per route
- **Given** a QUIC client that falls back to TCP, **when** it connects to an allowed host, **then** its UDP attempt fails at once and the TCP flow is relayed
- Mitigations: `mitigation.namespace-only-relay`
- Tasks: — none —

### SR-006 (P1) — unverified

The relay MUST answer every DNS query of the run itself: a refused name with REFUSED and no query to any resolver; an allowed name with checked addresses under the query's ID and question; HTTPS and SVCB with an empty answer; other types with REFUSED.

- **Given** a counting test resolver, **when** the child queries a refused name, a TXT and a PTR record, over UDP and TCP, to any server address, **then** each answer is REFUSED and the resolver saw no query
- **Given** an allowed name, **when** the child queries A, AAAA and HTTPS, **then** A and AAAA carry the checked addresses under the query's ID and HTTPS is empty
- Mitigations: `mitigation.relay-answers-dns`
- Tasks: — none —

### SR-007 (P1) — unverified

The relay MUST refuse loopback, private, link-local, unspecified and metadata addresses in every notation, after resolution and for address literals, unless allowlisted.

- **Given** an allowed name resolving to 127.0.0.1, 169.254.169.254 or ::ffff:10.0.0.1, **when** the child resolves and connects, **then** the answer is REFUSED, no flow reaches the address and the violation names name and address
- Mitigations: `mitigation.proxy-address-checks`
- Tasks: — none —

### SR-008 (P2) — unverified

The run's DNS map MUST hold only addresses the relay resolved for that run, MUST be bounded and expiring, and an absent or expired entry MUST lead to a fresh resolution, never to an allow.

- **Given** a full map, **when** the child opens a flow whose entry was evicted, **then** the relay resolves again and decides on that answer
- **Given** two runs with different allowlists, **when** run A connects to an address only run B resolved, **then** the flow is refused
- Mitigations: `mitigation.own-resolution-map`
- Tasks: — none —

### SR-009 (P1) — unverified

The code between fork and exec MUST issue only system calls on buffers the parent prepared, MUST check every result, and no process other than the program and its descendants MAY exist for the run.

- **Given** a parent with 8 threads spawning concurrently, **when** 100 transparent runs are spawned, **then** every spawn returns and every run relays
- **Given** the plan's call sequence, **when** the sys module is reviewed, **then** every step between fork and exec is a system call on a prepared buffer and its result is checked
- **Given** a transparent run, **when** the processes of the run are listed, **then** only the program and its descendants exist
- Mitigations: `mitigation.no-helper-checked-setup`
- Tasks: — none —

### SR-010 (P1) — unverified

A failed setup step MUST fail the spawn before the program runs and MUST leave no process, listener or relay thread of the run; the run MUST be reported started only after every privilege was dropped.

- **Given** each setup step made to fail by injection, **when** a transparent run is spawned, **then** the spawn returns a typed error, the program never ran, and no process, descriptor or thread of the run remains
- **Given** a started run, **when** its capabilities are read, **then** the child holds no capability in its namespace
- Mitigations: `mitigation.no-helper-checked-setup`
- Tasks: — none —

### SR-011 (P2) — unverified

Each run MUST be bounded in concurrent flows, pending queries and map size, with naming and connect deadlines; a slow resolution or upstream MUST delay only its own query or flow.

- **Given** a resolver stalled 5 s for one name, **when** the child sends 100 other queries and flows, **then** they complete without waiting for it
- **Given** a child opening flows beyond the cap, **when** the run continues, **then** the excess is refused and other runs keep working
- Mitigations: `mitigation.bounded-nonblocking-relay`
- Tasks: — none —

### SR-012 (P1) — unverified

Every flow MUST be closed when its run ends, and ending a run MUST NOT block on a peer, a resolver or a lock held across I/O.

- **Given** 64 open flows to peers that stopped reading, **when** the run ends, **then** every flow is closed within 100 ms
- Mitigations: `mitigation.bounded-nonblocking-relay`
- Tasks: — none —

### SR-013 (P1) — unverified

T2 and macOS MUST refuse the mode with CapabilityGap net-transparent; a T1 host lacking a needed kernel feature MUST refuse it with a typed gap found by probe; a cage with both proxy options and the mode, or the transparent allowlist with another mode, MUST be a typed error; no path MAY fall back.

- **Given** T2 and macOS, **when** a transparent cage is built, **then** it fails with CapabilityGap net-transparent
- **Given** a T1 host whose probe finds no redirection in a user namespace, **when** a transparent cage is built, **then** it fails with a typed gap naming the feature
- **Given** proxy options together with the mode, **when** the cage is built, **then** it fails with a typed error
- Mitigations: `mitigation.typed-gap-probe`
- Tasks: — none —

### SR-014 (P2) — unverified

Each run MUST have its own namespace, listeners, DNS map and violation record; a child MUST NOT reach another run's listeners.

- **Given** two concurrent runs with different allowlists, **when** the child of run A requests a host only run B allows, also at run B's listener addresses, **then** it is refused and only run A's violations record it
- Mitigations: `mitigation.per-run-relay`
- Tasks: — none —

### SR-015 (P2) — unverified

The relay MUST NOT terminate TLS or alter relayed bytes; the bytes read to name a flow MUST reach the upstream unchanged.

- **Given** an allowed local upstream that hashes what it receives, **when** the child sends random bytes after a ClientHello and after an HTTP request, **then** the hashes on both ends match
- Mitigations: `mitigation.opaque-relay`
- Tasks: — none —

### SR-016 (P2) — unverified

procage and procage-proxy MUST gain no dependency for this mode; the dependency gates MUST pass on every target.

- **Given** the change, **when** the dependency and duplicate-crate gates and the cross-target lint run, **then** they pass and the dependency tree is unchanged
- Mitigations: `mitigation.no-new-dependency`
- Tasks: — none —

### SR-017 (P2) — unverified

Every refusal MUST be recorded in its run's violations with host or address, port and reason, escaped and within the cap; the receipt MUST list the mode and every address-bound entry.

- **Given** a refused name containing an escape sequence, **when** the violation is read, **then** the name is shown escaped
- **Given** a run with an address-bound entry, **when** its receipt is read, **then** the entry is listed
- Mitigations: `mitigation.recorded-refusals`
- Tasks: — none —

### SR-018 (P2) — unverified

The docs and the threat model MUST state what naming promises and its residuals, and the relay tests MUST use local upstreams and fail, not skip, on a lane that expects T1.

- **Given** a lane with PROCAGE_EXPECT_TIER set to T1 on a host that is not T1, **when** the relay tests run, **then** they fail
- **Given** THREAT_MODEL.md and the mode's docs, **when** they are reviewed, **then** they list the escape classes with canaries and name domain fronting, a second ClientHello and address-bound entries as residuals
- Mitigations: `mitigation.honest-claims-fail-not-skip`
- Tasks: — none —
