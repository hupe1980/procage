# Threat Model: Binding parity: what agent hosts need, in Python and Node.js

**Feature**: `057-binding-parity` · **Generated**: 2026-12-19T00:06:11Z · **Profiles**: stride, llm, agent · **Canonical**: `threat-model.yaml`

> Rendered by ThreatSpec. Edit `threat-model.yaml`, not this file.

## Summary

| Threats | Critical | High | Medium | Low | Needs clarification | Not applicable | Mitigations | Requirements | Decisions |
|---|---|---|---|---|---|---|---|---|---|
| 15 | 0 | 6 | 7 | 2 | 0 | 29 | 15 | 15 | 0 |

## Actors

| ID | Name | Trust | Description |
|---|---|---|---|
| `actor.caged-code` | Arbitrary code an agent host runs in the cage (model-written commands) | untrusted |  |
| `actor.consumer` | Developer of a Python or Node.js agent host that calls the bindings | trusted |  |
| `actor.contributor` | procage contributor who edits the bindings, their tests or CI | semi-trusted |  |
| `actor.supply-chain` | An attacker on the package path: a build dependency, a CI action or the index upload | untrusted |  |
| `actor.user` | The person who approves or rejects suggestions in the agent host | trusted |  |

## Trust Zones

| ID | Name | Trust rating | Description |
|---|---|---|---|
| `tz.build` | CI that builds, tests and publishes the wheels and the npm package | 70 |  |
| `tz.cage` | The caged child and its descendants | 5 |  |
| `tz.host` | The Python or Node.js process that hosts the bindings and the agent | 85 |  |
| `tz.internet` | Hosts beyond the proxy, allowlisted or not | 10 |  |

## Assets

| ID | Name | Type | Classification | C / I / A | Source |
|---|---|---|---|---|---|
| `asset.host` | The user's files, secrets, environment, terminal and processes outside the policy | credential | secret | 100 / 90 / 50 | spec.md#Context |
| `asset.host-process` | The agent host process's memory, event loop and the output it acts on | capability | internal | 30 / 60 / 70 | spec.md#User-Story-2 |
| `asset.package` | The published wheels (abi3 and free-threaded) and the npm package | source-code | public | 0 / 100 / 40 | spec.md#FR-011 |
| `asset.policy` | The policy and the network it chooses, and their enforcement | configuration | internal | 20 / 95 / 20 | spec.md#FR-002 |
| `asset.receipt` | The receipt and violation record of a run | audit-log | internal | 20 / 80 / 30 | spec.md#FR-005 |

## Components

| ID | Name | Type | Trust zone | Source |
|---|---|---|---|---|
| `component.bindings` | The Python and Node.js bindings (native module and wrapper) over procage | library | `tz.host` | spec.md#Requirements |
| `component.ci` | The CI matrix and the release workflow | pipeline | `tz.build` | spec.md#FR-011 |
| `component.proxy` | procage's egress proxy, one per spawn, on loopback in the host | service | `tz.host` | spec.md#Clarifications |

## Data Flows

| ID | Name | From | To | Assets | Crosses |
|---|---|---|---|---|---|
| `flow.child-output` | The caged child's stdout, stderr, terminal and violations reach the bindings as streams | `tz.cage` | `component.bindings` | `asset.host-process`, `asset.receipt` | `tz.cage`, `tz.host` |
| `flow.configure` | The agent host passes the policy, the proxy option and suggestions to the bindings | `actor.consumer` | `component.bindings` | `asset.policy` |  |
| `flow.proxy-egress` | The caged child connects through the proxy to an allowlisted host | `tz.cage` | `tz.internet` | `asset.host` | `tz.cage`, `tz.host`, `tz.internet` |
| `flow.publish` | CI builds the wheels and the npm package and publishes them | `component.ci` | `actor.consumer` | `asset.package` | `tz.build`, `tz.host` |

```mermaid
flowchart LR
    actor_caged_code(["Arbitrary code an agent host runs in the cage (model-written commands)"])
    actor_consumer(["Developer of a Python or Node.js agent host that calls the bindings"])
    actor_contributor(["procage contributor who edits the bindings, their tests or CI"])
    actor_supply_chain(["An attacker on the package path: a build dependency, a CI action or the index upload"])
    actor_user(["The person who approves or rejects suggestions in the agent host"])
    subgraph tz_build["CI that builds, tests and publishes the wheels and the npm package"]
        component_ci["The CI matrix and the release workflow"]
    end
    subgraph tz_cage["The caged child and its descendants"]
    end
    subgraph tz_host["The Python or Node.js process that hosts the bindings and the agent"]
        component_bindings["The Python and Node.js bindings (native module and wrapper) over procage"]
        component_proxy["procage's egress proxy, one per spawn, on loopback in the host"]
    end
    subgraph tz_internet["Hosts beyond the proxy, allowlisted or not"]
    end
    tz_cage -->|"The caged child's stdout, stderr, terminal and violations reach the bindings as streams"| component_bindings
    actor_consumer -->|"The agent host passes the policy, the proxy option and suggestions to the bindings"| component_bindings
    tz_cage -->|"The caged child connects through the proxy to an allowlisted host"| tz_internet
    component_ci -->|"CI builds the wheels and the npm package and publishes them"| actor_consumer
```

## Threats

| ID | Threat | Category | Technique | Severity | Status | Mitigations | Mappings | Source |
|---|---|---|---|---|---|---|---|---|
| `threat.free-threaded-race` | On free-threaded Python the binding's run handles are used from several threads without the interpreter lock, so a close races a wait or a stream read and a run's processes outlive its handle or memory is corrupted | Denial of Service | unsafe-build-configuration | **high** | open | `mitigation.free-threaded-tested` |  | spec.md#Clarifications |
| `threat.provoked-approval` | Caged code provokes a denial meant to draw an approval (a shell start-up file, a hook directory, a protected path), and the host shows the suggestion so that the user approves a weakening change, or the binding applies it to the running child | Elevation of Privilege | human-agent-trust-exploitation | **high** | mitigated | `mitigation.suggestion-as-is` |  | spec.md#User-Story-3 |
| `threat.proxy-allowlist-bypass` | Caged code reaches a host not on the allowlist because the binding widens the list (allow-all, a resolver override, an ignored entry) or leaves a direct route open beside the proxy | Elevation of Privilege | broken-access-control | **high** | mitigated | `mitigation.allowlist-passthrough` |  | spec.md#User-Story-1 |
| `threat.proxy-network-override` | with_proxy or a cage-level option silently replaces or merges with the policy's own network setting (loopback, ip, all, or an existing allowlist), so the run gets a network other than the one the caller or the policy author chose | Elevation of Privilege | broken-access-control | **high** | mitigated | `mitigation.network-conflict-refused` |  | spec.md#Clarifications |
| `threat.proxy-option-ignored` | A binding built without procage's proxy support accepts the proxy option and drops it, or its tests pass without exercising the proxy because a tool, a tier or a network peer is missing and the test skips | Elevation of Privilege | unsafe-build-configuration | **high** | open | `mitigation.proxy-built-and-tested` |  | spec.md#FR-012 |
| `threat.run-killed-with-spawning-thread` | A binding spawns a run from a short-lived thread, so on Linux the run is killed when that thread exits (the parent-death signal is per thread) | Denial of Service | operational-degradation | **high** | mitigated | `mitigation.long-lived-spawner` |  | research.md#R3 |
| `threat.collected-after-stream` | After part of stdout was read as a stream, collected output returns only the rest without error, so the host acts on truncated output it believes complete | Tampering | output-integrity | **medium** | mitigated | `mitigation.one-reading-mode` |  | spec.md#FR-004 |
| `threat.host-pool-starvation` | Pending binding calls of caged runs (waits, stream reads, the violation stream) occupy the host runtime's shared worker pool, so other runs and the host's own file, DNS and crypto calls stall | Denial of Service | resource-exhaustion | **medium** | mitigated | `mitigation.own-threads` |  | plan.md#Design |
| `threat.new-artifacts-unpinned` | The new free-threaded wheels and the added CI lanes are built or published outside the pinned, trusted-publishing release path | Tampering | dependency-compromise | **medium** | open | `mitigation.same-release-path` |  | spec.md#FR-011 |
| `threat.proxy-widening-unrecorded` | The allowlist a binding adds to a policy is missing from the receipt or not covered by its policy digest, so an auditor reading the receipt cannot tell which hosts a run could reach | Repudiation | missing-audit-trail | **medium** | mitigated | `mitigation.widening-recorded` |  | spec.md#FR-002 |
| `threat.pty-host-terminal` | With the new terminal, the child reaches the host's controlling terminal, inherits the controller, or the controller outlives the run | Elevation of Privilege | broken-access-control | **medium** | mitigated | `mitigation.rust-pty` |  | spec.md#User-Story-5 |
| `threat.stream-unbounded-buffer` | Caged code floods stdout, stderr or denials and the binding buffers them without bound while the host reads slowly or not at all, exhausting the agent host's memory | Denial of Service | resource-exhaustion | **medium** | mitigated | `mitigation.backpressure` |  | spec.md#Edge-Cases |
| `threat.violation-stream-loss` | The violation stream drops denials (a second consumer, an early end before the monitor drained, a full queue) or consumes them so the violation list no longer holds them, hiding what the sandbox denied | Repudiation | missing-audit-trail | **medium** | mitigated | `mitigation.complete-violation-record` |  | spec.md#FR-005 |
| `threat.explain-disagrees` | The binding maps an explain operation, a path or a diff target wrongly, so explain answers allowed where the kernel denies or the reverse, and diff hides a widening | Tampering | output-integrity | **low** | mitigated | `mitigation.explain-kernel-agreement` |  | spec.md#User-Story-4 |
| `threat.explain-relayed` | explain, diff and suggestion answers name the policy's protect and hide rules and are relayed to the caged code, which learns where secrets are kept | Information Disclosure | sensitive-data-exposure | **low** | mitigated | `mitigation.answers-to-caller` |  | spec.md#Edge-Cases |

### Techniques evaluated without findings

| Technique | Disposition | Reason |
|---|---|---|
| credential-theft | not-applicable | no authentication surface in the bindings; publishing credentials are modelled as threat.new-artifacts-unpinned |
| identity-spoofing | not-applicable | no authentication surface: the proxy authenticates no client, it is reachable only from the run's own cage |
| integrity-check-mistaken-for-authentication | no-threat-detected | checked the proxy option, suggest and the receipt types: no digest or checksum is used to decide who may do what |
| signature-domain-confusion | not-applicable | no authentication surface and no signing key in this change |
| data-tampering-in-transit | no-threat-detected | checked flow.proxy-egress: the bindings add no transport; the child's TLS runs end to end through the Rust proxy, which tunnels without inspecting or terminating it |
| data-tampering-at-rest | not-applicable | no persistent-store surface: the bindings write no store |
| durability-failure | not-applicable | no persistent-store surface |
| stale-derived-state | not-applicable | no derived-state surface: explain and diff are computed per call from the policy, nothing is cached in the bindings |
| injection | no-threat-detected | checked hosts entries, explain operations and diff targets: each is parsed by procage's typed parsers (the allowlist, the operation and target enums); no binding string reaches a profile, a filter or a shell, and refusals escape control bytes |
| cross-tenant-leak | not-applicable | no shared-tenant surface: one process owns its runs |
| privilege-escalation-via-config | not-applicable | no persistent-store surface; network configuration conflicts are modelled under broken-access-control as threat.proxy-network-override |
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
| goal-hijack | not-applicable | procage is a library that calls no model and runs no agent; model-written code is the adversary inside the child, modelled under STRIDE |
| tool-misuse | not-applicable | procage is a library that calls no model and runs no agent; model-written code is the adversary inside the child, modelled under STRIDE |
| identity-privilege-abuse | not-applicable | procage is a library that calls no model and runs no agent; model-written code is the adversary inside the child, modelled under STRIDE |
| agentic-supply-chain | not-applicable | procage is a library that calls no model and runs no agent; model-written code is the adversary inside the child, modelled under STRIDE |
| unexpected-code-execution | not-applicable | procage is a library that calls no model and runs no agent; model-written code is the adversary inside the child, modelled under STRIDE |
| memory-context-poisoning | not-applicable | procage is a library that calls no model and runs no agent; model-written code is the adversary inside the child, modelled under STRIDE |
| insecure-inter-agent-communication | not-applicable | procage is a library that calls no model and runs no agent; model-written code is the adversary inside the child, modelled under STRIDE |
| cascading-failure | not-applicable | procage is a library that calls no model and runs no agent; model-written code is the adversary inside the child, modelled under STRIDE |
| rogue-agent | not-applicable | procage is a library that calls no model and runs no agent; model-written code is the adversary inside the child, modelled under STRIDE |

## Mitigations

| ID | Mitigation | Kind | Threats | Requirements | Touchpoints | Status |
|---|---|---|---|---|---|---|
| `mitigation.allowlist-passthrough` | The allowlist entries go unchanged to procage's allowlist; no allow-all, no resolver override, no port numbers; the proxy network leaves no direct route | preventive | `threat.proxy-allowlist-bypass` | SR-002 | `bindings/common/src/lib.rs`, `bindings/python/src/lib.rs`, `bindings/nodejs/src/lib.rs` | verified |
| `mitigation.answers-to-caller` | Answers go to the caller only; the examples show them to the user and never relay them into the cage | preventive | `threat.explain-relayed` | SR-010 | `bindings/python/examples/shell_tool.py`, `bindings/nodejs/examples/shell-tool.js`, `site/content/docs/python.md`, `site/content/docs/nodejs.md` | verified |
| `mitigation.backpressure` | Streams carry pipe backpressure; violation and chunk queues are bounded and drop nothing silently | preventive | `threat.stream-unbounded-buffer` | SR-005 | `bindings/python/python/procage/__init__.py`, `bindings/nodejs/index.js`, `bindings/nodejs/src/lib.rs` | verified |
| `mitigation.complete-violation-record` | One violation stream per run, ended only after the monitor drained; the list keeps every violation | detective | `threat.violation-stream-loss` | SR-007 | `bindings/python/src/lib.rs`, `bindings/nodejs/src/lib.rs` | verified |
| `mitigation.explain-kernel-agreement` | explain and diff from the bindings are tested against the Rust answers and the kernel for the reliable operations | detective | `threat.explain-disagrees` | SR-009 | `bindings/common/src/lib.rs`, `bindings/python/tests/test_procage.py`, `bindings/nodejs/test/procage.test.js` | verified |
| `mitigation.free-threaded-tested` | Free-threaded support is declared only after concurrency tests pass on a 3.15t lane on every platform | preventive | `threat.free-threaded-race` | SR-012 | `bindings/python/Cargo.toml`, `bindings/python/src/lib.rs`, `bindings/python/wheel.sh`, `.github/workflows/ci.yml` | required |
| `mitigation.long-lived-spawner` | On Linux procage forks each spawn on a thread of the run's own that lives until the child has exited; both bindings spawn through it | preventive | `threat.run-killed-with-spawning-thread` | SR-015 | `crates/procage/src/linux/spawner.rs`, `bindings/python/src/lib.rs`, `bindings/nodejs/src/lib.rs` | verified |
| `mitigation.network-conflict-refused` | with_proxy applies only to a policy whose network is off and refuses every other network, an existing allowlist included, with PolicyError; there is no cage-level allowlist option | preventive | `threat.proxy-network-override` | SR-001 | `bindings/common/src/lib.rs`, `bindings/nodejs/index.js` | verified |
| `mitigation.one-reading-mode` | A stream read as a stream refuses collected output with an error | preventive | `threat.collected-after-stream` | SR-006 | `bindings/python/python/procage/__init__.py`, `bindings/nodejs/index.js` | verified |
| `mitigation.own-threads` | Every blocking call of the Node.js addon runs on a thread of its own and settles a deferred promise; none uses libuv's pool | preventive | `threat.host-pool-starvation` | SR-014 | `bindings/nodejs/src/lib.rs` | verified |
| `mitigation.proxy-built-and-tested` | The bindings build procage with proxy support; tests use a loopback upstream and fail, never skip, when a tool, tier or peer is missing | preventive | `threat.proxy-option-ignored` | SR-004 | `bindings/python/Cargo.toml`, `bindings/nodejs/Cargo.toml`, `bindings/python/tests/test_procage.py`, `bindings/nodejs/test/procage.test.js` | required |
| `mitigation.rust-pty` | The new terminal is procage's Tty::NewPty; the controller stays in the parent and closes when the run ends | preventive | `threat.pty-host-terminal` | SR-011 | `bindings/common/src/lib.rs`, `bindings/python/python/procage/__init__.py`, `bindings/nodejs/index.js` | verified |
| `mitigation.same-release-path` | New wheels and lanes go through the existing SHA-pinned trusted-publishing release workflow | preventive | `threat.new-artifacts-unpinned` | SR-013 | `.github/workflows/release.yml`, `.github/workflows/ci.yml` | required |
| `mitigation.suggestion-as-is` | Suggestions keep Rust's results: weakens marked, sentence names path and access, none for secrets, apply returns a new policy and never touches a running child | preventive | `threat.provoked-approval` | SR-008 | `bindings/common/src/lib.rs`, `crates/procage/src/violation.rs` | verified |
| `mitigation.widening-recorded` | The allowlist is part of the policy: the receipt's policy shows it and its digest covers it | detective | `threat.proxy-widening-unrecorded` | SR-003 | `bindings/python/src/lib.rs`, `bindings/nodejs/src/lib.rs` | verified |

## Security Requirements

### SR-001 (P1) — verified

with_proxy MUST apply only to a policy whose network is off and MUST raise PolicyError naming the policy's network for any other network, an existing allowlist included; the bindings MUST offer no second place (a cage option) to set an allowlist, so no two network settings resolve by precedence.

- **Given** a policy whose network is loopback, ip, all or an allowlist, **when** with_proxy or withProxy is called, **then** PolicyError names that network
- **Given** a preset whose network is off, **when** with_proxy is called with one host, **then** a new policy is returned whose network is the proxy with that allowlist and the original policy is unchanged
- **Given** the Cage constructor in either language, **when** it is given an allowlist or proxy option, **then** it is rejected as an unknown option
- Mitigations: `mitigation.network-conflict-refused`
- Tasks: T003 ✓, T008 ✓, T009 ✓, T010 ✓
- Verification `verification.sr-001.2026-12-18`: test → pass (verified) — `bindings/python/tests/test_procage.py::test_with_proxy_refuses_any_other_network`

### SR-002 (P1) — verified

The bindings MUST pass allowlist entries unchanged to procage's allowlist, MUST offer no allow-all, resolver override or port numbers, and a caged command MUST reach only allowlisted hosts and only through the run's proxy.

- **Given** a loopback upstream started by the test and allowlisted by address, **when** a caged command requests it through the run's proxy, **then** the request succeeds
- **Given** the same cage, **when** the command requests a second loopback address not on the list, or connects to the upstream directly, **then** the connection fails and, with violations recorded, a violation of kind connect denied by the allowlist names the host and port
- **Given** an empty allowlist, '*' or a wildcard over one label, **when** with_proxy is called, **then** PolicyError names the entry
- Mitigations: `mitigation.allowlist-passthrough`
- Tasks: T003 ✓, T008 ✓, T009 ✓, T010 ✓
- Verification `verification.sr-002.2026-12-18`: test → pass (verified) — `bindings/python/tests/test_procage.py::test_only_the_allowlisted_upstream_is_reached`

### SR-003 (P2) — verified

The receipt of a run whose policy has an allowlist MUST show the allowlist in its policy and its policy digest MUST cover it.

- **Given** two policies that differ only in their allowlists, **when** a run ends under each, **then** the receipts' digests differ and each receipt's policy lists its hosts
- Mitigations: `mitigation.widening-recorded`
- Tasks: T009 ✓, T010 ✓
- Verification `verification.sr-003.2026-12-18`: test → pass (verified) — `bindings/python/tests/test_procage.py::test_the_receipt_shows_and_digests_the_allowlist`

### SR-004 (P1) — not verified (latest: pending-ci)

Each binding MUST be built with procage's proxy support, and its proxy, stream and terminal tests MUST use only loopback peers and MUST fail, never skip, when a tool, a tier or a peer is missing.

- **Given** a lane without the HTTP client the proxy test uses, **when** the binding tests run, **then** the proxy test fails
- **Given** the binding test sources, **when** the test gate scans them, **then** no test names a public host and none skips on a missing tool
- Mitigations: `mitigation.proxy-built-and-tested`
- Tasks: T006 ✓, T009 ✓, T010 ✓
- Verification `verification.sr-004.2026-12-18`: ci → pending (pending-ci) — `specs/057-binding-parity/security/records/SR-004-20261218T233546Z.json`

### SR-005 (P2) — verified

Streamed output MUST carry the pipe's backpressure to the child, and the bindings MUST hold at most a bounded amount of unread output and violations per run.

- **Given** a caged command writing 1 GiB to stdout, **when** the host reads nothing for 5 seconds, **then** the binding's memory grows by less than a fixed bound and the child is blocked on the pipe
- **Given** the same, **when** the run is killed, **then** the child ends and the stream ends
- Mitigations: `mitigation.backpressure`
- Tasks: T011 ✓, T013 ✓, T014 ✓, T016 ✓
- Verification `verification.sr-005.2026-12-18`: test → pass (verified) — `bindings/python/tests/test_procage.py::test_an_unread_flood_blocks_the_child_not_the_host`

### SR-006 (P2) — verified

Asking for collected output of a stream already read as a stream MUST raise an error and MUST NOT return partial output.

- **Given** a run whose stdout was read in part as a stream, **when** communicate or output is called, **then** an error is raised naming the stream
- Mitigations: `mitigation.one-reading-mode`
- Tasks: T011 ✓, T013 ✓, T014 ✓, T016 ✓
- Verification `verification.sr-006.2026-12-18`: test → pass (verified) — `bindings/python/tests/test_procage.py::test_collecting_a_stream_already_read_raises`

### SR-007 (P2) — verified

A run MUST have at most one violation stream; it MUST yield each violation the live receiver delivers once (procage buffers 1,024 for a lagging reader) and end only after the run ended and the record is complete, and the violation list MUST still hold every violation.

- **Given** a cage recording violations and a command denied three times, **when** the host iterates the violation stream to its end, **then** it yields three violations and violations() then returns the same three
- **Given** a violation stream already taken, **when** a second one is asked for, **then** an error is raised
- Mitigations: `mitigation.complete-violation-record`
- Tasks: T012 ✓, T013 ✓, T015 ✓, T016 ✓
- Verification `verification.sr-007.2026-12-18`: test → pass (verified) — `bindings/python/tests/test_procage.py::test_the_violation_stream_yields_each_violation_once`

### SR-008 (P1) — verified

suggest MUST return procage's suggestion unchanged: weakens true for changes that lift a protection, no suggestion for the secrets class, a sentence naming the path and the access; apply MUST return a new policy and MUST NOT change the cage or any running child.

- **Given** a denial by a protect rule, **when** suggest is called, **then** the suggestion has weakens true
- **Given** a denial of a file in the secrets class, **when** suggest is called, **then** it returns None or null
- **Given** a running child and a suggestion, **when** apply is called, **then** the child's next attempt is still denied and only the returned policy grants it
- Mitigations: `mitigation.suggestion-as-is`
- Tasks: T002 ✓, T003 ✓, T017 ✓, T018 ✓
- Verification `verification.sr-008.2026-12-18`: test → pass (verified) — `bindings/python/tests/test_procage.py::test_a_denied_write_suggests_that_path_and_the_retry_succeeds`

### SR-009 (P2) — verified

explain and diff from the bindings MUST return the Rust answers for the same input, and explain MUST agree with the kernel for every operation proven reliable.

- **Given** a path under a protect rule, **when** explain write is asked and the write is attempted caged, **then** explain answers denied by that rule and the kernel denies
- **Given** a preset and the same preset with one grant, **when** diff is called, **then** the grant's rule is listed for every target
- Mitigations: `mitigation.explain-kernel-agreement`
- Tasks: T003 ✓, T019 ✓, T020 ✓
- Verification `verification.sr-009.2026-12-18`: test → pass (verified) — `bindings/python/tests/test_procage.py::test_a_protected_path_is_explained_denied_and_the_kernel_agrees`

### SR-010 (P3) — verified

explain, diff and suggest answers MUST be returned only to the caller, and the documented examples MUST show them to the user and MUST NOT relay them into a caged command.

- **Given** the documented examples, **when** they are reviewed, **then** no answer is written to a caged command's input, environment or files
- Mitigations: `mitigation.answers-to-caller`
- Tasks: T027 ✓
- Verification `verification.sr-010.2026-12-18`: test → pass (verified) — `bindings/python/tests/test_procage.py::test_the_shell_tool_keeps_suggestions_for_the_user`

### SR-011 (P1) — verified

The new terminal MUST be procage's own: the child's controlling terminal is the run's new terminal, the host's terminal is unreachable, the controller never reaches the child, and it closes when the run ends.

- **Given** a policy with the new terminal (with_new_pty), **when** a caged command opens /dev/tty and prints its terminal name, **then** it names the run's terminal, not the host's
- **Given** the run ends, **when** the host reads the controller, **then** the read ends
- Mitigations: `mitigation.rust-pty`
- Tasks: T021 ✓, T022 ✓
- Verification `verification.sr-011.2026-12-18`: test → pass (verified) — `bindings/python/tests/test_procage.py::test_the_run_has_a_terminal_of_its_own`

### SR-012 (P2) — not verified (latest: pending-ci)

Free-threaded wheels MUST be published only when the binding's concurrency tests pass on a free-threaded lane on every platform, and the module MUST declare that it does not need the interpreter lock only then.

- **Given** Python 3.15t and 16 threads sharing one cage, spawning, streaming, waiting and closing runs concurrently, **when** the tests run, **then** all pass, no caged process outlives its handle and the interpreter lock stays disabled
- Mitigations: `mitigation.free-threaded-tested`
- Tasks: T023 ✓, T024 ✓, T025 ✓
- Verification `verification.sr-012.2026-12-18`: ci → pending (pending-ci) — `specs/057-binding-parity/security/records/SR-012-20261218T234335Z.json`

### SR-013 (P2) — not verified (latest: pending-ci)

Every new wheel and CI lane MUST be built from the tagged commit by SHA-pinned actions and published only through the existing trusted-publishing workflow.

- **Given** the release workflow with the free-threaded wheels, **when** the workflows gate runs, **then** every action is SHA-pinned and the wheels are published by the trusted-publishing job
- Mitigations: `mitigation.same-release-path`
- Tasks: T025 ✓
- Verification `verification.sr-013.2026-12-18`: ci → pending (pending-ci) — `specs/057-binding-parity/security/records/SR-013-20261218T233423Z.json`

### SR-014 (P2) — verified

No blocking call of the Node.js binding MAY run on libuv's thread pool; runs with pending waits, stream reads and violation streams MUST NOT delay other runs or the host's own pool work.

- **Given** eight caged runs each with a pending wait, stdout read and violation stream, and libuv's pool at its default size, **when** the host reads a file and spawns another run, **then** a file read of the host and a ninth run complete while they are pending
- Mitigations: `mitigation.own-threads`
- Tasks: T005 ✓, T014 ✓, T016 ✓
- Verification `verification.sr-014.2026-12-18`: test → pass (verified) — `bindings/nodejs/test/procage.test.js::pending streams leave the thread pool to the host`

### SR-015 (P2) — verified

A run MUST outlive the host thread that started it: the bindings MUST NOT spawn a caged child from a thread that can exit before the run ends.

- **Given** a run started from a Python thread that has since exited, **when** the host collects its output, **then** the command ran to its end and exited 0
- **Given** the Node.js addon, whose calls each run on a new thread, **when** a command that sleeps and prints is run on Linux, **then** it exits 0 with its output
- Mitigations: `mitigation.long-lived-spawner`
- Tasks: T030 ✓
- Verification `verification.sr-015.2026-12-18`: test → pass (verified) — `bindings/python/tests/test_procage.py::test_a_run_outlives_the_thread_that_started_it`
