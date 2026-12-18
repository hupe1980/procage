# Threat Model: The API that 1.0 freezes

**Feature**: `055-api-1` · **Generated**: 2026-12-18T21:54:13Z · **Profiles**: stride, llm, agent · **Canonical**: `threat-model.yaml`

> Rendered by ThreatSpec. Edit `threat-model.yaml`, not this file.

## Summary

| Threats | Critical | High | Medium | Low | Needs clarification | Not applicable | Mitigations | Requirements | Decisions |
|---|---|---|---|---|---|---|---|---|---|
| 13 | 0 | 3 | 9 | 1 | 0 | 31 | 12 | 12 | 0 |

## Actors

| ID | Name | Trust | Description |
|---|---|---|---|
| `actor.caged-code` | Arbitrary code in the caged child and its descendants (an agent's commands, a project's build scripts) | untrusted |  |
| `actor.harness` | The caller that builds policies, spawns runs and acts on output, violations, hints and receipts | trusted |  |
| `actor.policy-document` | A serialised policy from a configuration file or a binding caller, possibly written for an older format version | semi-trusted |  |

## Trust Zones

| ID | Name | Trust rating | Description |
|---|---|---|---|
| `tz.cage` | The caged child and its descendants | 5 |  |
| `tz.harness` | The caller process: policy reading, lowering, spawn, proxy, output collection | 90 |  |
| `tz.internet` | Hosts a proxied run connects to | 10 |  |
| `tz.kernel` | Seatbelt, Landlock, seccomp and the process machinery of the kernel | 95 |  |

## Assets

| ID | Name | Type | Classification | C / I / A | Source |
|---|---|---|---|---|---|
| `asset.access-boundary` | What a run may read, write and execute, and the narrowest changes procage proposes to it | capability | internal | 70 / 85 / 20 | spec.md#Context |
| `asset.egress-boundary` | The hosts a proxied run can reach | capability | internal | 80 / 70 / 20 | spec.md#User-Story-3 |
| `asset.harness` | The caller process: its memory and its progress | capability | internal | 60 / 70 / 70 | spec.md#User-Story-1 |
| `asset.policy-document` | Serialised policies (format version 2; an older document is refused) | configuration | internal | 30 / 85 / 30 | spec.md#Clarifications |
| `asset.reports` | The truth of receipts, digests, violation kinds and hints | log | internal | 20 / 80 / 20 | spec.md#User-Story-4 |
| `asset.run-lifetime` | The guarantee that no process a run started outlives the run | capability | internal | 30 / 80 / 40 | spec.md#User-Story-2 |

## Components

| ID | Name | Type | Trust zone | Source |
|---|---|---|---|---|
| `component.allowlist-parser` | Host parser and Allowlist, moved into the no_std policy crate | library | `tz.harness` | spec.md#FR-008 |
| `component.bindings` | Python and Node.js bindings | library | `tz.harness` | spec.md#FR-020 |
| `component.child-handle` | Child and AsyncChild: wait, kill, output with limit and timeout, as_std | library | `tz.harness` | spec.md#FR-002 |
| `component.errors` | CageError and SpawnError: plain and alternate forms, hints | library | `tz.harness` | spec.md#FR-011 |
| `component.examples` | Runnable examples: the README quick start and four scenario examples | library | `tz.harness` | spec.md#FR-018 |
| `component.policy-accept` | Policy::accept, the approximations a policy accepts by construct name, and the grant-tmpdir construct of the Linux lowering | library | `tz.harness` | spec.md#FR-022 |
| `component.policy-format` | Serialised policy format: version 2 only (hard cut), optional $schema ignored; workdir; Network::Proxy(Allowlist) | library | `tz.harness` | plan.md#6-format-version-2 |
| `component.portable-surface` | Crate-root portable API and per-OS extension traits | library | `tz.harness` | spec.md#FR-016 |
| `component.receipt` | Receipt and policy digest | library | `tz.harness` | spec.md#FR-009 |
| `component.run-proxy` | The per-run egress proxy (HTTP and SOCKS5) and the proxy feature | library | `tz.harness` | spec.md#FR-007 |
| `component.spawn-entry` | Cage spawn, spawn_with, output, exec, exec_session; SpawnArgs; workdir and program resolution | library | `tz.harness` | spec.md#FR-006 |
| `component.violations-suggest` | ViolationKind classification and suggest | library | `tz.harness` | spec.md#FR-017 |
| `component.workdir` | Policy workdir: validated against the policy's own rules, set on a command that names no directory | library | `tz.harness` | plan.md#4-working-directory |

## Data Flows

| ID | Name | From | To | Assets | Crosses |
|---|---|---|---|---|---|
| `flow.child-output` | The caged child writes stdout and stderr into the caller's pipes | `actor.caged-code` | `component.child-handle` | `asset.harness` | `tz.cage`, `tz.harness` |
| `flow.egress` | Caged code connects through the run's proxy to allowlisted hosts | `actor.caged-code` | `tz.internet` | `asset.egress-boundary` | `tz.cage`, `tz.harness`, `tz.internet` |
| `flow.errors` | Errors with hints reach the caller | `component.errors` | `actor.harness` | `asset.reports` |  |
| `flow.policy-document` | A serialised policy is read into a Policy | `actor.policy-document` | `component.policy-format` | `asset.policy-document`, `asset.egress-boundary` | `tz.harness` |
| `flow.spawn` | The caller spawns a command with SpawnArgs and the policy's workdir | `actor.harness` | `component.spawn-entry` | `asset.access-boundary` |  |
| `flow.violations` | Denials reach the caller as violations with a kind, and suggest turns them into changes | `tz.kernel` | `component.violations-suggest` | `asset.reports`, `asset.access-boundary` | `tz.kernel`, `tz.harness` |

```mermaid
flowchart LR
    actor_caged_code(["Arbitrary code in the caged child and its descendants (an agent's commands, a project's build scripts)"])
    actor_harness(["The caller that builds policies, spawns runs and acts on output, violations, hints and receipts"])
    actor_policy_document(["A serialised policy from a configuration file or a binding caller, possibly written for an older format version"])
    subgraph tz_cage["The caged child and its descendants"]
    end
    subgraph tz_harness["The caller process: policy reading, lowering, spawn, proxy, output collection"]
        component_allowlist_parser["Host parser and Allowlist, moved into the no_std policy crate"]
        component_bindings["Python and Node.js bindings"]
        component_child_handle["Child and AsyncChild: wait, kill, output with limit and timeout, as_std"]
        component_errors["CageError and SpawnError: plain and alternate forms, hints"]
        component_examples["Runnable examples: the README quick start and four scenario examples"]
        component_policy_accept["Policy::accept, the approximations a policy accepts by construct name, and the grant-tmpdir construct of the Linux lowering"]
        component_policy_format["Serialised policy format: version 2 only (hard cut), optional $schema ignored; workdir; Network::Proxy(Allowlist)"]
        component_portable_surface["Crate-root portable API and per-OS extension traits"]
        component_receipt["Receipt and policy digest"]
        component_run_proxy["The per-run egress proxy (HTTP and SOCKS5) and the proxy feature"]
        component_spawn_entry["Cage spawn, spawn_with, output, exec, exec_session; SpawnArgs; workdir and program resolution"]
        component_violations_suggest["ViolationKind classification and suggest"]
        component_workdir["Policy workdir: validated against the policy's own rules, set on a command that names no directory"]
    end
    subgraph tz_internet["Hosts a proxied run connects to"]
    end
    subgraph tz_kernel["Seatbelt, Landlock, seccomp and the process machinery of the kernel"]
    end
    actor_caged_code -->|"The caged child writes stdout and stderr into the caller's pipes"| component_child_handle
    actor_caged_code -->|"Caged code connects through the run's proxy to allowlisted hosts"| tz_internet
    component_errors -->|"Errors with hints reach the caller"| actor_harness
    actor_policy_document -->|"A serialised policy is read into a Policy"| component_policy_format
    actor_harness -->|"The caller spawns a command with SpawnArgs and the policy's workdir"| component_spawn_entry
    tz_kernel -->|"Denials reach the caller as violations with a kind, and suggest turns them into changes"| component_violations_suggest
```

## Threats

| ID | Threat | Category | Technique | Severity | Status | Mitigations | Mappings | Source |
|---|---|---|---|---|---|---|---|---|
| `threat.allowlist-absent-from-receipt` | The allowlist a run's proxy used is neither in the policy digest nor in the receipt, so after the fact nobody can tell which hosts a run could reach | Repudiation | missing-audit-trail | **high** | mitigated | `mitigation.allowlist-in-policy` |  | spec.md#Context |
| `threat.handle-kill-spares-descendants` | A caller ends a run with the handle's kill, which reaches std's kill through Deref and stops only the direct child, so caged descendants keep running with the run's rights until the handle is dropped | Elevation of Privilege | broken-access-control | **high** | mitigated | `mitigation.handle-owns-lifetime` |  | spec.md#Context |
| `threat.relative-program-two-files` | With a workdir, a program named by a relative path with a slash is resolved against the caller's directory for the exec allowance but executed relative to the workdir (or the reverse), so the run executes a file other than the one that was checked and allowed | Elevation of Privilege | broken-access-control | **high** | mitigated | `mitigation.resolve-in-run-dir` |  | spec.md#Edge-Cases |
| `threat.accept-spreads` | An acceptance carried in a policy (a preset v4, a document from a configuration file) silently covers more than the reader saw: it spreads to a writable workspace's trust-handoff names, turns an unsupported gap into a run, or leaves no trace in the receipt, so caged code writes a handoff file the class should deny | Elevation of Privilege | broken-access-control | **medium** | mitigated | `mitigation.narrow-named-acceptance` |  | spec.md#FR-023 |
| `threat.example-applies-lifting-suggestion` | The shipped agent-tool example respawns with every suggestion, including one that lifts a protection, and consumers copy the loop into production harnesses | Elevation of Privilege | broken-access-control | **medium** | mitigated | `mitigation.examples-never-lift` |  | spec.md#Clarifications |
| `threat.hint-lifts-protection` | An error hint recommends a remedy that lifts a protection (waiving a hard-deny class, accepting an approximation, a broader rule) without saying so, and the caller applies it as the fix | Elevation of Privilege | output-integrity | **medium** | mitigated | `mitigation.hints-mark-lifting` |  | spec.md#User-Story-4 |
| `threat.kind-misclassified-widens` | A denial is given the wrong violation kind (a write reported as a read, a read as a write, a service lookup as a file access), and suggest or a harness acting on the kind proposes more access than the denied operation needed | Elevation of Privilege | output-integrity | **medium** | mitigated | `mitigation.kind-table` |  | spec.md#User-Story-6 |
| `threat.moved-parser-diverges` | Moving the host parser and allowlist into the policy crate changes what a host string or entry means (case, trailing dot, IDNA form, IPv6 zone, wildcard depth), so the proxy allows a host the caller did not name | Tampering | injection | **medium** | mitigated | `mitigation.parser-vectors-and-fuzz` |  | spec.md#Clarifications |
| `threat.output-blocked-by-descendant` | Caged code leaves a descendant holding the stdout or stderr pipe open, so a one-shot output call never returns and the caller hangs | Denial of Service | resource-exhaustion | **medium** | mitigated | `mitigation.bounded-output` |  | spec.md#User-Story-1 |
| `threat.output-memory-exhaustion` | Caged code writes gigabytes to stdout or stderr and a one-shot output call buffers all of it in the caller's memory | Denial of Service | resource-exhaustion | **medium** | mitigated | `mitigation.bounded-output` |  | spec.md#Clarifications |
| `threat.proxy-feature-off-weakens` | With the proxy feature turned off, a policy with a proxy network builds a cage that drops the network rule or allows more than the allowlist | Tampering | unsafe-build-configuration | **medium** | open | `mitigation.proxy-feature-fails-closed` |  | spec.md#Clarifications |
| `threat.v1-proxy-reads-wider` | A version-1 policy document (proxy ports, no allowlist, no workdir) is read by the version-2 reader into a policy that allows more network than it said, silently | Elevation of Privilege | injection | **medium** | mitigated | `mitigation.versioned-read-fails-closed` |  | spec.md#FR-009 |
| `threat.workdir-grants-access` | A harness treats the policy's workdir as a permission, or a workdir outside the policy's rules makes runs start where the child cannot read, so the harness widens the policy to fix a bare EACCES | Elevation of Privilege | broken-access-control | **low** | mitigated | `mitigation.workdir-is-no-access` |  | spec.md#Edge-Cases |

### Techniques evaluated without findings

| Technique | Disposition | Reason |
|---|---|---|
| credential-theft | not-applicable | no authentication surface: the change is to the Rust API shape, the policy format and its bindings |
| identity-spoofing | not-applicable | no authentication surface |
| signature-domain-confusion | not-applicable | nothing is signed; the policy digest identifies a policy and is not a signature |
| integrity-check-mistaken-for-authentication | no-threat-detected | checked component.receipt: the policy digest (SHA-256 of the serialised policy) identifies the policy a run used; neither the receipt nor the docs present it as proof of origin, and this change keeps that wording |
| data-tampering-in-transit | no-threat-detected | checked component.run-proxy and flow.egress: the run's proxy relays bytes unchanged and never terminates TLS, as before; this change moves where the allowlist is stated, not how traffic is relayed |
| data-tampering-at-rest | not-applicable | no persistent-store surface: procage stores nothing; policy documents are the caller's files, read as input (flow.policy-document) |
| durability-failure | not-applicable | no persistent-store surface |
| stale-derived-state | not-applicable | no derived-state surface is changed: the compile cache is keyed by profile text and parameters, and neither workdir nor the allowlist enters the profile text (the proxy ports are per-run parameters, as today) |
| cross-tenant-leak | not-applicable | single caller per process; separation between runs is unchanged by this change |
| operational-degradation | not-applicable | no external-dependency surface is added: the run's proxy resolves names as before |
| privilege-escalation-via-config | not-applicable | no persistent-store surface; a policy document that asks for more is the policy author's choice, and reading an older one wider is threat.v1-proxy-reads-wider |
| sensitive-data-exposure | no-threat-detected | checked component.errors, component.receipt and component.child-handle: hints and the alternate error form print only paths, gap names and settings the caller supplied (as the one-line form does today); the allowlist enters a receipt only with the policy-in-receipt option, which already exposes the whole policy; collected output stays in the caller's memory |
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
| human-agent-trust-exploitation | not-applicable | procage is a library that calls no model and runs no agent; model-written code is the adversary inside the child, modelled under STRIDE |
| rogue-agent | not-applicable | procage is a library that calls no model and runs no agent; model-written code is the adversary inside the child, modelled under STRIDE |
| dependency-compromise | no-threat-detected | checked component.run-proxy and component.allowlist-parser: the change adds no external dependency; the parser moves between two workspace crates, and the proxy feature that becomes a default pulls in only the in-workspace procage-proxy crate, which has no dependencies; cargo-deny still gates the tree |

## Mitigations

| ID | Mitigation | Kind | Threats | Requirements | Touchpoints | Status |
|---|---|---|---|---|---|---|
| `mitigation.allowlist-in-policy` | The allowlist and workdir are part of the policy, so the digest covers them and a receipt with the policy shows them | detective | `threat.allowlist-absent-from-receipt` | SR-006 | `crates/procage-policy/src/net.rs`, `crates/procage-policy/src/format.rs`, `crates/procage/src/receipt.rs`, `crates/procage/tests/receipts.rs` | verified |
| `mitigation.bounded-output` | output returns at the child's exit or the timeout, ends the run, then drains the pipes; each stream keeps at most the output limit and drops the rest, reporting truncated | preventive | `threat.output-blocked-by-descendant`, `threat.output-memory-exhaustion` | SR-002 | `crates/procage/src/handle.rs`, `crates/procage/src/async_child.rs`, `crates/procage/tests/output.rs` | verified |
| `mitigation.examples-never-lift` | The agent-tool example applies only suggestions that lift no protection and prints the others for a person to decide; a CI test runs its denial path | preventive | `threat.example-applies-lifting-suggestion` | SR-010 | `crates/procage/examples/agent_tool.rs`, `justfile` | verified |
| `mitigation.handle-owns-lifetime` | Child and AsyncChild have no Deref; kill ends every process of the run; as_std gives a shared reference only; kill_all is removed (hard cut) | preventive | `threat.handle-kill-spares-descendants` | SR-001 | `crates/procage/src/handle.rs`, `crates/procage/src/async_child.rs`, `crates/procage/src/macos/child.rs`, `crates/procage/src/linux/child.rs` | verified |
| `mitigation.hints-mark-lifting` | A hint that lifts a protection says so in words and names the narrower alternative first where one exists; every hint is a snapshot | preventive | `threat.hint-lifts-protection` | SR-009 | `crates/procage/src/error.rs`, `crates/procage-policy/src/lower/mod.rs` | verified |
| `mitigation.kind-table` | One classification table per OS from kernel operation to kind, tested per entry with caged probes; anything unlisted is Other; suggest derives access from the kind and proposes nothing for Other | preventive | `threat.kind-misclassified-widens` | SR-008 | `crates/procage/src/violation.rs`, `crates/procage/src/suggest.rs`, `crates/procage/tests/suggest_macos.rs` | verified |
| `mitigation.narrow-named-acceptance` | The tmpdir weakness is its own construct (grant-tmpdir), recorded only where the tmpdir grant is the only reach of the class, so accepting it never covers a workspace rule; accept honours approximations only (an unsupported gap stays a gap); presets v4 accept grant-tmpdir and nothing else, v1-v3 nothing; accept is in the document, the digest, the plan's degradations, explain and every receipt; tests pin each | preventive | `threat.accept-spreads` | SR-012 | `crates/procage-policy/src/lower/linux.rs`, `crates/procage-policy/src/lower/mod.rs`, `crates/procage-policy/src/presets.rs`, `crates/procage-policy/src/format.rs`, `crates/procage-policy/tests/presets.rs`, `crates/procage/src/linux/mod.rs` | verified |
| `mitigation.parser-vectors-and-fuzz` | The host parser and allowlist move with their test vectors and fuzz target unchanged; the proxy calls only the moved parser; a differential test runs old against new before the old one is deleted | detective | `threat.moved-parser-diverges` | SR-005 | `crates/procage-policy/src/net.rs`, `crates/procage-proxy/src/lib.rs`, `crates/procage-proxy/tests/parser_differential.rs`, `crates/procage-policy/fuzz` | verified |
| `mitigation.proxy-feature-fails-closed` | A proxy policy without the proxy feature fails to build a cage with an error naming the feature; CI builds and tests the feature matrix | preventive | `threat.proxy-feature-off-weakens` | SR-007 | `crates/procage/src/macos/mod.rs`, `crates/procage/src/linux/mod.rs`, `crates/procage/Cargo.toml`, `justfile` | required |
| `mitigation.resolve-in-run-dir` | procage resolves a relative program path with a slash against the directory the run starts in, once, and uses that file for the allowance and the exec | preventive | `threat.relative-program-two-files` | SR-003 | `crates/procage/src/macos/mod.rs`, `crates/procage/src/linux/mod.rs`, `crates/procage/src/unix.rs`, `crates/procage/tests/spawn_macos.rs` | verified |
| `mitigation.versioned-read-fails-closed` | Readers accept version 2 only; version 1 and every other version are refused (version 1 with an error naming version 2 and the format reference); unknown fields are refused; $schema is the one extra key, ignored and never written | preventive | `threat.v1-proxy-reads-wider` | SR-004 | `crates/procage-policy/src/format.rs`, `crates/procage-policy/tests/format.rs` | verified |
| `mitigation.workdir-is-no-access` | workdir gives no access: Policy::validate refuses a workdir no read, write or exec rule of the policy covers, or a hide rule covers; it is only set on commands that name no directory | preventive | `threat.workdir-grants-access` | SR-011 | `crates/procage-policy/src/policy.rs`, `crates/procage/src/macos/mod.rs`, `crates/procage/src/linux/mod.rs` | verified |

## Security Requirements

### SR-001 (P1) — verified

Child and AsyncChild MUST NOT expose mutable access to the underlying std or tokio child, and their kill MUST end every process of the run.

- **Given** a running child that started a descendant in a session of its own, on macOS, T1 and T2, **when** the caller calls child.kill() (and, with tokio, awaits AsyncChild::kill), **then** neither the child nor the descendant is running when it returns
- **Given** a compile-fail test that calls kill or wait through as_std(), **when** it is compiled, **then** it fails to compile: as_std gives a shared reference only
- Mitigations: `mitigation.handle-owns-lifetime`
- Tasks: T014 ✓, T015 ✓, T016 ✓
- Verification `verification.sr-001.2026-12-18`: test → pass (verified) — `crates/procage/tests/escape_macos.rs::r23_kill_ends_descendants_in_another_session`
- Verification `verification.sr-001.2026-12-18-2`: test → pass (verified) — `crates/procage/tests/escape_macos.rs::r23_kill_ends_descendants_in_another_session`

### SR-002 (P1) — verified

output and output_timeout MUST return once the child has exited or the timeout passed, MUST end the run before draining, and MUST keep at most the output limit per stream.

- **Given** a caged shell that starts a background sleeper holding stdout and exits, **when** Cage::output runs it, **then** it returns within 1 s of the shell's exit and no process of the run remains
- **Given** a caged program that writes 256 MiB to stdout with an output limit of 1 MiB, **when** Cage::output runs it, **then** stdout holds 1 MiB, truncated is set, the program exits normally and the caller's memory grows by less than 8 MiB
- **Given** output_timeout of 1 s and a caged sleep of 60 s, **when** it is called, **then** it returns after about 1 s with timed_out set and no process of the run remains
- Mitigations: `mitigation.bounded-output`
- Tasks: T011 ✓, T012 ✓
- Verification `verification.sr-002.2026-12-18`: test → pass (verified) — `crates/procage/tests/output.rs::a_descendant_holding_the_pipe_does_not_hold_output`
- Verification `verification.sr-002.2026-12-18-2`: test → pass (verified) — `crates/procage/tests/output.rs::a_descendant_holding_the_pipe_does_not_hold_output`

### SR-003 (P1) — verified

A program named by a relative path with a slash MUST be resolved once, against the directory the run starts in, and the exec allowance and the exec MUST use that same file.

- **Given** Exec::Never, a policy workdir W holding ./tool, and a different ./tool in the caller's directory, **when** ./tool is spawned without a command directory, **then** the file in W runs, and executing the caller's ./tool from the run is refused
- **Given** the same with current_dir(D) set on the command, **when** ./tool is spawned, **then** the file in D runs
- Mitigations: `mitigation.resolve-in-run-dir`
- Tasks: T010 ✓, T013 ✓
- Verification `verification.sr-003.2026-12-18`: test → pass (verified) — `crates/procage/tests/output.rs::a_relative_program_is_resolved_once_where_the_run_starts`
- Verification `verification.sr-003.2026-12-18-2`: test → pass (verified) — `crates/procage/tests/output.rs::a_relative_program_is_resolved_once_where_the_run_starts`

### SR-004 (P1) — verified

A policy document of any version other than 2 MUST be refused (version 1 with an error that names version 2 and the format reference), unknown fields MUST be refused, and the only extra key read MUST be an optional top-level $schema string, which MUST be ignored and never written.

- **Given** a version-1 document, with or without net proxy ports, **when** it is read, **then** reading fails with an error that names version 2 and the format reference, and no policy is returned
- **Given** a version-2 document with an unknown field, or a document of version 3, **when** it is read, **then** reading fails
- **Given** a version-2 document with a top-level $schema string, **when** it is read and written back, **then** it reads as without the key, and the written form has no $schema and the same digest
- Mitigations: `mitigation.versioned-read-fails-closed`
- Tasks: T004 ✓, T005 ✓
- Verification `verification.sr-004.2026-12-18`: test → pass (verified) — `crates/procage-policy/tests/format.rs::versions_other_than_two_are_refused`
- Verification `verification.sr-004.2026-12-18-2`: test → pass (verified) — `crates/procage-policy/tests/format.rs::versions_other_than_two_are_refused`

### SR-005 (P1) — verified

The moved host parser and allowlist MUST accept and reject exactly the inputs the 0.8 parser did, and the proxy MUST use no other parser.

- **Given** the 0.8 parser's test vectors and a differential fuzz run of old against new parser for at least 10 million inputs, **when** they run, **then** every input gets the same result from both
- **Given** an allowlist entry for all hosts (a bare wildcard or 0.0.0.0/0), **when** Allowlist::new is called, **then** it fails, as in 0.8
- Mitigations: `mitigation.parser-vectors-and-fuzz`
- Tasks: T002 ✓, T003 ✓
- Verification `verification.sr-005.2026-12-18`: test → pass (verified) — `crates/procage-proxy/tests/parser_differential.rs::the_moved_parser_decides_as_the_old_one`
- Verification `verification.sr-005.2026-12-18-2`: test → pass (verified) — `crates/procage-proxy/tests/parser_differential.rs::the_moved_parser_decides_as_the_old_one`

### SR-006 (P2) — verified

The policy digest MUST cover the allowlist and workdir, and a receipt holding the policy MUST show both.

- **Given** two policies that differ only in one allowlist entry, or only in workdir, **when** their runs' receipts are compared, **then** the digests differ, and with the policy in the receipt the entries are readable
- Mitigations: `mitigation.allowlist-in-policy`
- Tasks: T018 ✓
- Verification `verification.sr-006.2026-12-18`: test → pass (verified) — `crates/procage/tests/receipts.rs::every_part_of_the_policy_is_in_the_digest`
- Verification `verification.sr-006.2026-12-18-2`: test → pass (verified) — `crates/procage/tests/receipts.rs::every_part_of_the_policy_is_in_the_digest`

### SR-007 (P1) — not verified (latest: pending-ci)

A policy with a proxy network MUST fail to build a cage when the proxy feature is off, and CI MUST build and test procage with and without each feature.

- **Given** procage built without default features and a policy with Network::Proxy, **when** a cage is built, **then** it fails with an error that names the proxy feature, and no child runs
- **Given** the CI feature matrix, **when** it runs, **then** every combination of the tokio and proxy features builds and passes its tests
- Mitigations: `mitigation.proxy-feature-fails-closed`
- Tasks: T017 ✓, T019 ✓
- Verification `verification.sr-007.2026-12-18`: ci → pending (pending-ci) — `specs/055-api-1/security/records/SR-007-20261218T212323Z.json`
- Verification `verification.sr-007.2026-12-18-2`: ci → pending (pending-ci) — `specs/055-api-1/security/records/SR-007-20261218T212323Z.json`

### SR-008 (P2) — verified

Each reported operation MUST map to a violation kind through one table per OS, anything unlisted MUST be Other, and suggest MUST NOT propose more access than the kind names, nor any file rule for Other.

- **Given** violation reporting on macOS and caged probes denied a read, a write, an exec, a connect and a signal, **when** the violations are read, **then** their kinds are Read, Write, Exec, Connect and Signal
- **Given** a denied service lookup or an operation missing from the table, **when** suggest is asked, **then** the kind is Other and no file rule is proposed
- **Given** a denied write, **when** suggest is asked, **then** it proposes write access to that path only, never a broader tree than 0.8 proposed
- Mitigations: `mitigation.kind-table`
- Tasks: T023 ✓, T024 ✓
- Verification `verification.sr-008.2026-12-18`: test → pass (verified) — `crates/procage/tests/suggest_macos.rs::a_denied_signal_has_its_kind_and_suggests_only_its_waiver`
- Verification `verification.sr-008.2026-12-18-2`: test → pass (verified) — `crates/procage/tests/suggest_macos.rs::a_denied_signal_has_its_kind_and_suggests_only_its_waiver`

### SR-009 (P2) — verified

A hint that lifts a protection MUST say so in its text and MUST name a narrower alternative first where one exists.

- **Given** every public error variant, **when** its plain form, alternate form and hint are rendered, **then** each matches its reviewed snapshot, and every hint that waives a class or accepts an approximation says that it lifts a protection
- Mitigations: `mitigation.hints-mark-lifting`
- Tasks: T007 ✓, T020 ✓, T038 ✓
- Verification `verification.sr-009.2026-12-18`: test → pass (verified) — `crates/procage/src/error.rs::tests::snapshots`
- Verification `verification.sr-009.2026-12-18-2`: test → pass (verified) — `crates/procage/src/error.rs::tests::snapshots`

### SR-010 (P2) — verified

The agent-tool example MUST NOT apply a suggestion that lifts a protection.

- **Given** the agent-tool example run in CI against a command denied a hard-deny path and a plain path, **when** it respawns, **then** only the plain path is added, the hard-deny suggestion is printed and not applied, and the second run is still denied the hard-deny path
- Mitigations: `mitigation.examples-never-lift`
- Tasks: T029 ✓
- Verification `verification.sr-010.2026-12-18`: test → pass (verified) — `justfile:174`
- Verification `verification.sr-010.2026-12-18-2`: test → pass (verified) — `justfile:174`

### SR-011 (P2) — verified

A policy's workdir MUST NOT give access: a workdir that no read, write or exec rule of the policy covers, or that a hide rule covers, MUST make building a cage fail with a policy error that names it.

- **Given** a policy whose workdir is outside every rule, **when** a cage is built, **then** it fails with a policy error naming the directory, and no child runs
- **Given** a preset policy with its workspace as workdir and a command without a directory, **when** it runs pwd, **then** it prints the workspace, and a read outside the policy's rules is still denied
- Mitigations: `mitigation.workdir-is-no-access`
- Tasks: T004 ✓, T010 ✓, T012 ✓
- Verification `verification.sr-011.2026-12-18`: test → pass (verified) — `crates/procage/tests/portable.rs::an_ungranted_workdir_builds_no_cage`
- Verification `verification.sr-011.2026-12-18-2`: test → pass (verified) — `crates/procage/tests/portable.rs::an_ungranted_workdir_builds_no_cage`

### SR-012 (P1) — verified

A policy's accept set MUST accept only approximations it names by construct, never an unsupported gap; on Linux the tmpdir grant MUST be lowered as grant-tmpdir only where it is the only rule that reaches a class with names in any directory, so its acceptance never covers another rule; presets v4 MUST accept grant-tmpdir and nothing else and presets v1-v3 nothing; every accepted approximation MUST appear in the plan's degradations and the run's receipt, and accept MUST be part of the policy digest.

- **Given** agent_readonly::v4 on Linux T1 and T2, **when** it is lowered without options, **then** the plan has exactly one degradation, grant-tmpdir, and on macOS none
- **Given** agent_workspace::v4 on Linux, **when** it is lowered without options, **then** trust-handoff is a gap (approximation on T1, unsupported on T2) and grant-tmpdir is not recorded
- **Given** agent_readonly::v4 with its accept set cleared, **when** it is lowered on Linux, **then** the only gap is grant-tmpdir, whose message names accept, the spawn snapshot and allow
- **Given** the presets of every version, **when** their accept sets are read, **then** v4 presets with tmpdir hold exactly grant-tmpdir and v1-v3 presets hold nothing
- **Given** a policy with and one without an accept entry, **when** both are written in format version 2, **then** only the first has an accept key, and their digests differ
- Mitigations: `mitigation.narrow-named-acceptance`
- Tasks: T034 ✓, T035 ✓, T036 ✓, T037 ✓, T040 ✓, T041 ✓, T044 ✓
- Verification `verification.sr-012.2026-12-18`: test → pass (verified) — `crates/procage-policy/tests/presets.rs::v4_presets_accept_only_the_tmpdir_approximation`
