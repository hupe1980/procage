# Threat Model: A fast and bounded spawn path

**Feature**: `054-spawn-path` · **Generated**: 2026-12-18T18:30:48Z · **Profiles**: stride, llm, agent · **Canonical**: `threat-model.yaml`

> Rendered by ThreatSpec. Edit `threat-model.yaml`, not this file.

## Summary

| Threats | Critical | High | Medium | Low | Needs clarification | Not applicable | Mitigations | Requirements | Decisions |
|---|---|---|---|---|---|---|---|---|---|
| 11 | 0 | 3 | 5 | 3 | 0 | 30 | 8 | 9 | 0 |

## Actors

| ID | Name | Trust | Description |
|---|---|---|---|
| `actor.caged-code` | Code in a caged run and its descendants, including survivors of a detached run | untrusted |  |
| `actor.harness` | The long-running caller that makes cages, spawns runs and reads records | trusted |  |

## Trust Zones

| ID | Name | Trust rating | Description |
|---|---|---|---|
| `tz.cage` | Caged runs and their descendants | 5 |  |
| `tz.harness` | The caller process: cache, slot tables, proxy, run ending | 90 |  |
| `tz.kernel` | Seatbelt, Landlock, seccomp and the process table | 95 |  |

## Assets

| ID | Name | Type | Classification | C / I / A | Source |
|---|---|---|---|---|---|
| `asset.cage-boundary` | That each spawn is caged by its own policy, and protected files keep their protection (R-08) | capability | internal | 80 / 90 / 20 | spec.md#FR-001 |
| `asset.host` | The caller process and the other processes of its user: memory, threads, and freedom from stray signals | capability | internal | 20 / 80 / 80 | spec.md#US1 |
| `asset.run-separation` | That a run reaches only its own proxy and is found only by its own marker (R-36) | capability | internal | 60 / 80 / 20 | spec.md#FR-005 |
| `asset.violation-record` | The per-run record of proxied connections and refusals | log | internal | 30 / 70 / 30 | spec.md#FR-005 |

## Components

| ID | Name | Type | Trust zone | Source |
|---|---|---|---|---|
| `component.benchmarks` | The spawn benchmark and the published medians | library | `tz.harness` | spec.md#FR-011 |
| `component.compile-cache` | Process-wide compile cache (SHA-256 key, 32 entries, LRU) | library | `tz.harness` | spec.md#FR-001 |
| `component.link-check` | macOS link check with bulk directory reads | library | `tz.harness` | spec.md#FR-009 |
| `component.proxy-pool` | Per-cage pool of proxy listener slots and their blocking accept loops | library | `tz.harness` | spec.md#FR-004 |
| `component.run-end` | Linux run ending (listing, process file descriptors, signals) and event-driven waits | library | `tz.harness` | spec.md#FR-007 |
| `component.slot-table` | Per-cage table of compiled profiles per run-marker and proxy slot | library | `tz.harness` | spec.md#FR-002 |

## Data Flows

| ID | Name | From | To | Assets | Crosses |
|---|---|---|---|---|---|
| `flow.proxy-connect` | A caged process connects to a loopback proxy listener | `actor.caged-code` | `component.proxy-pool` | `asset.run-separation` | `tz.cage`, `tz.harness` |
| `flow.record` | The proxy records connections and refusals into the run's record | `component.proxy-pool` | `actor.harness` | `asset.violation-record` |  |
| `flow.signal` | Run ending lists processes and signals them | `component.run-end` | `tz.kernel` | `asset.host` | `tz.harness`, `tz.kernel` |
| `flow.walk` | The link check reads directories that earlier runs could write | `component.link-check` | `tz.kernel` | `asset.cage-boundary`, `asset.host` | `tz.harness`, `tz.kernel` |

```mermaid
flowchart LR
    actor_caged_code(["Code in a caged run and its descendants, including survivors of a detached run"])
    actor_harness(["The long-running caller that makes cages, spawns runs and reads records"])
    subgraph tz_cage["Caged runs and their descendants"]
    end
    subgraph tz_harness["The caller process: cache, slot tables, proxy, run ending"]
        component_benchmarks["The spawn benchmark and the published medians"]
        component_compile_cache["Process-wide compile cache (SHA-256 key, 32 entries, LRU)"]
        component_link_check["macOS link check with bulk directory reads"]
        component_proxy_pool["Per-cage pool of proxy listener slots and their blocking accept loops"]
        component_run_end["Linux run ending (listing, process file descriptors, signals) and event-driven waits"]
        component_slot_table["Per-cage table of compiled profiles per run-marker and proxy slot"]
    end
    subgraph tz_kernel["Seatbelt, Landlock, seccomp and the process table"]
    end
    actor_caged_code -->|"A caged process connects to a loopback proxy listener"| component_proxy_pool
    component_proxy_pool -->|"The proxy records connections and refusals into the run's record"| actor_harness
    component_run_end -->|"Run ending lists processes and signals them"| tz_kernel
    component_link_check -->|"The link check reads directories that earlier runs could write"| tz_kernel
```

## Threats

| ID | Threat | Category | Technique | Severity | Status | Mitigations | Mappings | Source |
|---|---|---|---|---|---|---|---|---|
| `threat.cache-unbounded` | A long-running host's memory grows without bound because each proxied spawn, each distinct policy or each retired slot adds a compiled profile that is never freed | Denial of Service | resource-exhaustion | **high** | mitigated | `mitigation.bounded-cache` |  | spec.md#Context |
| `threat.pid-reuse-signal` | Ending a Linux run sends SIGKILL to an unrelated process of the caller's user that took the pid of a descendant which exited between the /proc listing and the signal | Tampering, Denial of Service | broken-access-control | **high** | mitigated | `mitigation.pidfd-confirmed` |  | spec.md#Context |
| `threat.proxy-slot-crosses-runs` | Code in one run reaches the proxy listener of another run of the same cage, or a connection it queued before its run ended is served and attributed in the next run of the same slot | Elevation of Privilege, Repudiation | broken-access-control | **high** | mitigated | `mitigation.slot-lifecycle` |  | spec.md#FR-005 |
| `threat.cache-wrong-profile` | A spawn is caged by a profile compiled for another policy, another run-marker slot or another proxy slot, because a cache key or slot index maps two different (profile, parameters) pairs to one entry | Elevation of Privilege | stale-derived-state | **medium** | mitigated | `mitigation.digest-and-slot-keys` |  | spec.md#FR-001 |
| `threat.hostile-tree-walk` | Code in an earlier run fills a writable tree under a class directory with entries crafted to make the bulk walk loop, overflow its buffer or exceed its bound | Denial of Service, Tampering | injection | **medium** | mitigated | `mitigation.walk-equivalence` |  | spec.md#FR-009 |
| `threat.link-check-misses` | The faster macOS link check misses a protected or hidden file with a second name (a bulk read truncated, an entry skipped, a cache between spawns), so the child reads or writes it through a name the path rules do not cover (R-08) | Elevation of Privilege, Information Disclosure | broken-access-control | **medium** | mitigated | `mitigation.walk-equivalence` |  | spec.md#FR-009 |
| `threat.pidfd-fallback-silent` | Where the caller's seccomp profile refuses process file descriptors, run ending silently uses the racy path and the caller believes it is race-free | Repudiation | missing-audit-trail | **medium** | mitigated | `mitigation.probe-reports-path` |  | spec.md#FR-008 |
| `threat.retired-slot-reused` | A slot retired after detach or a failed kill is handed to a later run (its marker or its listener), so a surviving process of the old run is found as, or reaches the proxy of, the new run | Elevation of Privilege | broken-access-control | **medium** | mitigated | `mitigation.slot-lifecycle` |  | spec.md#FR-004 |
| `threat.lost-wakeup` | An event-driven wait misses its event (supervisor end, child exit, accept shutdown) and blocks kill_all, drop or the proxy shutdown forever | Denial of Service | operational-degradation | **low** | mitigated | `mitigation.bounded-waits` |  | spec.md#FR-007 |
| `threat.proxy-attribution-lost` | A proxied connection or refusal is recorded under the wrong run, or dropped, when listeners outlive runs, so the caller's violation record misstates what the run did | Repudiation | missing-audit-trail | **low** | mitigated | `mitigation.slot-lifecycle` |  | spec.md#FR-005 |
| `threat.retired-listeners-exhaust` | A host that detaches many proxied runs keeps each retired slot's listeners bound until it exits, so its descriptors or accept threads grow with every detach | Denial of Service | resource-exhaustion | **low** | mitigated | `mitigation.bounded-retirement` |  | plan.md#3-proxy-listener-pool-macos |

### Techniques evaluated without findings

| Technique | Disposition | Reason |
|---|---|---|
| credential-theft | not-applicable | no authentication surface: the change is to caching, waiting, signalling and a metadata walk |
| identity-spoofing | not-applicable | no authentication surface; which run a proxy connection belongs to is modelled as threat.proxy-slot-crosses-runs |
| signature-domain-confusion | not-applicable | no signatures; the SHA-256 digest is a cache key, not an authenticator |
| integrity-check-mistaken-for-authentication | no-threat-detected | checked component.compile-cache: the digest keys entries the caller process itself computed from its own profile text; nothing outside the process writes the cache, so no origin needs proving |
| data-tampering-in-transit | not-applicable | no new data in transit; the proxy's protocol handling is unchanged |
| data-tampering-at-rest | not-applicable | nothing is persisted: the compile cache and slot tables are in memory only |
| durability-failure | not-applicable | nothing is persisted |
| output-integrity | no-threat-detected | checked component.benchmarks and the probe report: the published medians carry host, build and date (benchmarks record rule), and the probe field states the path in use; covered by SR-008 |
| unsafe-build-configuration | no-threat-detected | checked the proxy and tokio features: the listener pool exists only with the proxy feature and the tokio wait only with the tokio feature; the existing all-features and feature-powerset jobs build every combination; no new dependency |
| dependency-compromise | no-threat-detected | checked FR-012: no new crate; SHA-256 comes from the sha2 crate procage already depends on for receipts |
| sensitive-data-exposure | no-threat-detected | checked the slot tables and the cache: they hold compiled profiles and ports the caller already had; nothing of the child is stored |
| cross-tenant-leak | not-applicable | single caller process; separation between runs of one caller is modelled as threat.proxy-slot-crosses-runs and threat.cache-wrong-profile |
| privilege-escalation-via-config | not-applicable | no persistent configuration; the cache bound is a constant, not an option |
| prompt-injection-direct | not-applicable | procage is a library that calls no model and runs no agent; code in the child is the adversary, modelled under STRIDE |
| prompt-injection-indirect | not-applicable | procage is a library that calls no model and runs no agent; code in the child is the adversary, modelled under STRIDE |
| sensitive-information-disclosure | not-applicable | procage is a library that calls no model and runs no agent; code in the child is the adversary, modelled under STRIDE |
| excessive-agency | not-applicable | procage is a library that calls no model and runs no agent; code in the child is the adversary, modelled under STRIDE |
| model-supply-chain | not-applicable | procage is a library that calls no model and runs no agent; code in the child is the adversary, modelled under STRIDE |
| training-data-poisoning | not-applicable | procage is a library that calls no model and runs no agent; code in the child is the adversary, modelled under STRIDE |
| unbounded-consumption | not-applicable | procage is a library that calls no model and runs no agent; code in the child is the adversary, modelled under STRIDE |
| misinformation | not-applicable | procage is a library that calls no model and runs no agent; code in the child is the adversary, modelled under STRIDE |
| hidden-context-exposure | not-applicable | procage is a library that calls no model and runs no agent; code in the child is the adversary, modelled under STRIDE |
| vector-embedding-weakness | not-applicable | procage is a library that calls no model and runs no agent; code in the child is the adversary, modelled under STRIDE |
| improper-output-handling | not-applicable | procage is a library that calls no model and runs no agent; code in the child is the adversary, modelled under STRIDE |
| model-extraction | not-applicable | procage is a library that calls no model and runs no agent; code in the child is the adversary, modelled under STRIDE |
| goal-hijack | not-applicable | procage is a library that calls no model and runs no agent; code in the child is the adversary, modelled under STRIDE |
| tool-misuse | not-applicable | procage is a library that calls no model and runs no agent; code in the child is the adversary, modelled under STRIDE |
| identity-privilege-abuse | not-applicable | procage is a library that calls no model and runs no agent; code in the child is the adversary, modelled under STRIDE |
| agentic-supply-chain | not-applicable | procage is a library that calls no model and runs no agent; code in the child is the adversary, modelled under STRIDE |
| unexpected-code-execution | not-applicable | procage is a library that calls no model and runs no agent; code in the child is the adversary, modelled under STRIDE |
| memory-context-poisoning | not-applicable | procage is a library that calls no model and runs no agent; code in the child is the adversary, modelled under STRIDE |
| insecure-inter-agent-communication | not-applicable | procage is a library that calls no model and runs no agent; code in the child is the adversary, modelled under STRIDE |
| cascading-failure | not-applicable | procage is a library that calls no model and runs no agent; code in the child is the adversary, modelled under STRIDE |
| human-agent-trust-exploitation | not-applicable | procage is a library that calls no model and runs no agent; code in the child is the adversary, modelled under STRIDE |
| rogue-agent | not-applicable | procage is a library that calls no model and runs no agent; code in the child is the adversary, modelled under STRIDE |

## Mitigations

| ID | Mitigation | Kind | Threats | Requirements | Touchpoints | Status |
|---|---|---|---|---|---|---|
| `mitigation.bounded-cache` | At most 32 entries process-wide, least recently used out; proxy-bound profiles never enter it; a cage frees its slot profiles on retirement and on drop; slot 0 of a proxied cage is compiled once | preventive | `threat.cache-unbounded` | SR-002 | `crates/procage/src/macos/profiles.rs`, `crates/procage/src/macos/mod.rs`, `crates/procage/src/macos/lifetime.rs`, `crates/procage/src/proxied.rs` | verified |
| `mitigation.bounded-retirement` | A retired slot keeps exactly one listener per protocol and no thread; only detach, a failed kill, a record without its fence or accept loops that did not stop retire a slot; the cost is documented | preventive | `threat.retired-listeners-exhaust` | SR-009 | `crates/procage/src/proxied.rs`, `crates/procage/src/macos/child.rs` | verified |
| `mitigation.bounded-waits` | Every event-driven wait keeps a deadline (today's 1 s and 2 s for the supervisor) and the shutdown wake is sent after the stop flag is set; tests end runs from a multithreaded parent | preventive | `threat.lost-wakeup` | SR-006 | `crates/procage-proxy/src/lib.rs`, `crates/procage/src/linux/supervisor.rs`, `crates/procage/src/linux/child.rs`, `crates/procage/src/unix.rs` | verified |
| `mitigation.digest-and-slot-keys` | The process-wide cache is keyed by SHA-256 over length-prefixed profile text and every parameter; slot tables are indexed by the exact (run-marker slot, proxy slot) and filled only from a compile with that slot's parameters | preventive | `threat.cache-wrong-profile` | SR-001 | `crates/procage/src/macos/profiles.rs`, `crates/procage/src/macos/mod.rs` | verified |
| `mitigation.pidfd-confirmed` | Signals on Linux go through a process file descriptor whose start time was confirmed against the listing after opening; a mismatch is left alone; the direct child's descriptor is opened at spawn | preventive | `threat.pid-reuse-signal` | SR-005 | `crates/procage/src/linux/child.rs`, `crates/procage/src/linux/sys.rs` | verified |
| `mitigation.probe-reports-path` | The Linux probe records whether process file descriptors are usable and reports the run-ending path in use | detective | `threat.pidfd-fallback-silent` | SR-008 | `crates/procage/src/linux/probe.rs` | verified |
| `mitigation.slot-lifecycle` | A slot is held until no process of the run is left; a freed slot's queued connections are closed unserved before reuse; a retired slot is never reused and its listeners stay bound and unserved until the process exits | preventive | `threat.retired-slot-reused`, `threat.proxy-slot-crosses-runs`, `threat.proxy-attribution-lost` | SR-003, SR-004 | `crates/procage/src/proxied.rs`, `crates/procage/src/macos/child.rs`, `crates/procage/src/macos/lifetime.rs`, `crates/procage-proxy/src/lib.rs` | verified |
| `mitigation.walk-equivalence` | The bulk walk is a full walk before every spawn with no cache between spawns; its results are checked against the per-file walk on a generated corpus; any short or failed bulk read makes the result incomplete; the record parser is bounded and fuzzed | preventive | `threat.link-check-misses`, `threat.hostile-tree-walk` | SR-007 | `crates/procage/src/audit.rs`, `crates/procage/src/audit/bulk.rs`, `crates/procage/src/macos/sys.rs` | verified |

## Security Requirements

### SR-001 (P1) — verified

A spawn MUST be caged by the profile compiled for exactly its policy, run-marker slot and proxy slot; the process-wide cache MUST be keyed by a SHA-256 digest over the length-prefixed profile text and every parameter name and value.

- **Given** two policies whose profiles differ in one parameter value, and two whose parameter boundaries are shifted (name ab value c, name a value bc), **when** both are compiled and cached, **then** each spawn applies its own profile, checked by a caged probe the other profile would allow
- **Given** one cage with 4 concurrent forking runs, **when** each run's child probes for its own marker and another run's marker, **then** each finds only its own
- Mitigations: `mitigation.digest-and-slot-keys`
- Tasks: T002 ✓, T004 ✓, T005 ✓
- Verification `verification.sr-001.2026-12-18`: test → pass (verified) — `crates/procage/tests/proxy.rs::concurrent_runs_reach_only_their_own_slot`

### SR-002 (P1) — verified

The process-wide compile cache MUST hold at most 32 compiled profiles; profiles bound to proxy ports MUST NOT enter it; a cage MUST free the profile of a retired slot and all its slot profiles when dropped.

- **Given** 10,000 cages from distinct policies, each dropped, **when** the cache is inspected, **then** it holds at most 32 profiles
- **Given** one proxied cage on macOS, **when** it runs 10,000 sequential spawns, **then** no spawn compiles and the number of compiled profiles the process holds does not change
- **Given** a cage that ran 8 concurrent runs, one of them detached, **when** the cage is dropped, **then** none of its slot profiles remains
- Mitigations: `mitigation.bounded-cache`
- Tasks: T003 ✓, T004 ✓, T006 ✓, T009 ✓, T026 ✓
- Verification `verification.sr-002.2026-12-18`: test → pass (verified) — `crates/procage/tests/soak.rs::a_long_running_host_stays_bounded`

### SR-003 (P1) — verified

Each run MUST reach only its own proxy listeners; a proxy slot MUST be held until no process of its run is left, and a retired slot MUST never be reused and its listeners MUST stay bound and unserved until the process exits.

- **Given** two concurrent proxied runs of one cage on macOS, **when** each child connects to the other's proxy port, **then** the kernel refuses both, and each run's own proxy works
- **Given** a detached proxied run whose child survives, **when** 20 later runs of the same cage take slots and the survivor connects to every port it can name, **then** it reaches none of their listeners
- Mitigations: `mitigation.slot-lifecycle`
- Tasks: T008 ✓, T009 ✓
- Verification `verification.sr-003.2026-12-18`: test → pass (verified) — `crates/procage/tests/proxy.rs::a_detached_survivor_reaches_no_later_listener`

### SR-004 (P2) — verified

Every proxied connection and refusal MUST be recorded under the run that made it; connections queued on a freed slot MUST be closed unserved before the slot is reused.

- **Given** a run that ends with a connection queued on its listener, **when** the next run takes the same slot, **then** the queued connection is closed without being served and appears in no run's record
- **Given** two concurrent proxied runs with violation reporting, each refused one host, **when** the records are read, **then** each holds exactly its own refusal
- Mitigations: `mitigation.slot-lifecycle`
- Tasks: T008 ✓, T010 ✓
- Verification `verification.sr-004.2026-12-18`: test → pass (verified) — `crates/procage/tests/proxy.rs::a_queued_connection_is_closed_unserved`

### SR-005 (P1) — verified

On Linux, where process file descriptors are usable, ending a run MUST signal processes only through a process file descriptor whose identity was confirmed after opening, and MUST NOT signal a process outside the run.

- **Given** T1 and T2 with forced pid reuse by sentinel processes, and runs with short-lived descendants, **when** 10,000 runs end through kill_all, **then** no sentinel receives a signal and no process of any run is left
- **Given** a descendant that exits between the listing and the open, **when** the run ends, **then** nothing is signalled for that pid
- Mitigations: `mitigation.pidfd-confirmed`
- Tasks: T012 ✓, T013 ✓, T014 ✓
- Verification `verification.sr-005.2026-12-18`: test → pass (verified) — `crates/procage/tests/spawn_linux.rs::ending_runs_signals_no_stranger`

### SR-006 (P2) — verified

Waits on the run-end and proxy paths MUST wake on their event without timed sleeps and MUST keep a deadline, so no lost event blocks kill_all, drop or proxy shutdown.

- **Given** violation reporting on T1 and T2 from a parent with 8 threads ending runs concurrently, **when** 1,000 runs end, **then** every kill_all returns and every record is complete
- **Given** an idle proxied run, **when** 1 s passes and then the run ends, **then** its accept threads did not wake during the second and exit at the end
- Mitigations: `mitigation.bounded-waits`
- Tasks: T007 ✓, T016 ✓, T017 ✓, T018 ✓
- Verification `verification.sr-006.2026-12-18`: test → pass (verified) — `crates/procage/tests/spawn_linux.rs::reporting_runs_end_from_many_threads`

### SR-007 (P1) — verified

The macOS link check MUST walk every target before every spawn and MUST return the same findings, completeness and visited count as the per-file walk; a short or failed bulk read MUST make the result incomplete, and the record reader MUST be bounded and never panic.

- **Given** a generated corpus of trees with hard links inside and outside protected trees, symbolic links, unreadable directories and the walk limit reached, **when** both walks run, **then** their results are equal on every tree
- **Given** a cage whose first spawn passed the check, **when** a hard link to a protected file is made in a directory the check never reads, then the cage spawns again, **then** the spawn is refused
- **Given** arbitrary bytes as a bulk directory buffer (fuzz target), **when** the reader parses it, **then** it returns entries or an error, never panics, and reads no byte past the buffer
- Mitigations: `mitigation.walk-equivalence`
- Tasks: T019 ✓, T020 ✓, T021 ✓, T022 ✓, T023 ✓, T024 ✓
- Verification `verification.sr-007.2026-12-18`: test → pass (verified) — `crates/procage/src/audit.rs::tests::the_bulk_walk_equals_the_walk_by_entry`

### SR-008 (P3) — verified

linux::probe() MUST report whether run ending uses process file descriptors, and the fallback MUST be the 0.8.0 run-ending path, unweakened.

- **Given** a container whose seccomp profile refuses pidfd_open, **when** probe() is read and a run with descendants ends, **then** the probe reports the fallback and no process of the run is left
- Mitigations: `mitigation.probe-reports-path`
- Tasks: T012 ✓, T015 ✓
- Verification `verification.sr-008.2026-12-18`: test → pass (verified) — `crates/procage/tests/spawn_linux.rs::the_probe_reports_the_expected_tier`

### SR-009 (P3) — verified

A retired proxy slot MUST keep only its listeners (one per protocol) and no accept thread, and a slot MUST be retired only after detach, a failed kill, an undelivered record or accept loops that did not stop in time

- **Given** a proxied cage on macOS and a run that is detached, **when** its slot is retired, **then** the process holds one more listener per protocol of the policy, no more proxy threads than before the run, and the slot's compiled profile is freed
- **Given** a run that ended cleanly, **when** its slot is released, **then** the slot is free and the next run reuses its ports
- Mitigations: `mitigation.bounded-retirement`
- Tasks: T008 ✓, T011 ✓
- Verification `verification.sr-009.2026-12-18`: test → pass (verified) — `crates/procage/tests/soak.rs::a_long_running_host_stays_bounded`
