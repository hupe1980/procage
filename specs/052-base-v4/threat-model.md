# Threat Model: Base V4 — quiet records on macOS 27.2 and later

**Feature**: `052-base-v4` · **Generated**: 2026-12-18T21:52:28Z · **Profiles**: stride, llm, agent · **Canonical**: `threat-model.yaml`

> Rendered by ThreatSpec. Edit `threat-model.yaml`, not this file.

## Summary

| Threats | Critical | High | Medium | Low | Needs clarification | Not applicable | Mitigations | Requirements | Decisions |
|---|---|---|---|---|---|---|---|---|---|
| 8 | 0 | 0 | 3 | 5 | 0 | 33 | 8 | 8 | 0 |

## Actors

| ID | Name | Trust | Description |
|---|---|---|---|
| `actor.caged-code` | Arbitrary code in the caged child | untrusted |  |
| `actor.consumer` | Developer of a harness that picks a base or preset | trusted |  |
| `actor.contributor` | procage contributor who edits the base, the presets or the tests | semi-trusted |  |
| `actor.platform` | Apple, shipping macOS point releases that change what tools probe and how libsandbox reads a profile | trusted |  |

## Trust Zones

| ID | Name | Trust rating | Description |
|---|---|---|---|
| `tz.cage` | The caged child | 5 |  |
| `tz.harness` | The harness that builds cages, and procage in it | 90 |  |
| `tz.os` | The kernel, libsandbox and the unified log of the macOS release in use | 95 |  |

## Assets

| ID | Name | Type | Classification | C / I / A | Source |
|---|---|---|---|---|---|
| `asset.grants` | Access the caller's policy grants the child (a read grant, a terminal, a layer allow) | capability | internal | 0 / 50 / 60 | spec.md#Edge-Cases |
| `asset.host` | The user's files, secrets and processes outside the policy | credential | secret | 100 / 90 / 50 | spec.md#Context |
| `asset.record` | The violation record the harness shows its user and may act on | capability | internal | 30 / 80 / 30 | spec.md#US1 |

## Components

| ID | Name | Type | Trust zone | Source |
|---|---|---|---|---|
| `component.base` | Base V4: V3 plus quiet denies of a fixed list (policy crate) | library | `tz.harness` | spec.md#FR-001 |
| `component.info-type` | The typed info-type filter of the policy IR | library | `tz.harness` | spec.md#FR-003 |
| `component.libsandbox` | libsandbox and the Seatbelt kernel extension of the running macOS release | service | `tz.os` | spec.md#Assumptions |
| `component.presets` | Presets v4, the frozen fixtures and the bindings' preset tables | library | `tz.harness` | spec.md#FR-006 |
| `component.tests` | The shrink tests of V3 and V4 and the weekly CI run | service | `tz.harness` | spec.md#FR-007 |
| `component.trust-agent` | Apple's per-user TrustEvaluationAgent, outside the sandbox, which answers trust-settings queries for Security.framework | service | `tz.os` | spec.md#FR-013 |

## Data Flows

| ID | Name | From | To | Assets | Crosses |
|---|---|---|---|---|---|
| `flow.compile` | The profile is compiled and applied by libsandbox | `component.base` | `component.libsandbox` | `asset.host` | `tz.harness`, `tz.os` |
| `flow.confine` | The V4 profile confines the child | `component.base` | `tz.cage` | `asset.host`, `asset.grants` | `tz.harness`, `tz.cage` |
| `flow.record` | Reported denials reach the harness's record | `component.libsandbox` | `tz.harness` | `asset.record` | `tz.os`, `tz.harness` |
| `flow.trust-lookup` | Caged code looks up com.apple.TrustEvaluationAgent and sends it trust queries (V4 only) | `tz.cage` | `component.trust-agent` | `asset.host` | `tz.cage`, `tz.os` |

```mermaid
flowchart LR
    actor_caged_code(["Arbitrary code in the caged child"])
    actor_consumer(["Developer of a harness that picks a base or preset"])
    actor_contributor(["procage contributor who edits the base, the presets or the tests"])
    actor_platform(["Apple, shipping macOS point releases that change what tools probe and how libsandbox reads a profile"])
    subgraph tz_cage["The caged child"]
    end
    subgraph tz_harness["The harness that builds cages, and procage in it"]
        component_base["Base V4: V3 plus quiet denies of a fixed list (policy crate)"]
        component_info_type["The typed info-type filter of the policy IR"]
        component_presets["Presets v4, the frozen fixtures and the bindings' preset tables"]
        component_tests["The shrink tests of V3 and V4 and the weekly CI run"]
    end
    subgraph tz_os["The kernel, libsandbox and the unified log of the macOS release in use"]
        component_libsandbox["libsandbox and the Seatbelt kernel extension of the running macOS release"]
        component_trust_agent["Apple's per-user TrustEvaluationAgent, outside the sandbox, which answers trust-settings queries for Security.framework"]
    end
    component_base -->|"The profile is compiled and applied by libsandbox"| component_libsandbox
    component_base -->|"The V4 profile confines the child"| tz_cage
    component_libsandbox -->|"Reported denials reach the harness's record"| tz_harness
    tz_cage -->|"Caged code looks up com.apple.TrustEvaluationAgent and sends it trust queries (V4 only)"| component_trust_agent
```

## Threats

| ID | Threat | Category | Technique | Severity | Status | Mitigations | Mappings | Source |
|---|---|---|---|---|---|---|---|---|
| `threat.point-release-drift` | A macOS point release (27.3's consent change, a later one) adds probes or changes how a quiet rule or consent applies to caged children, and no lane runs it, so records flood again or tools fail unnoticed | Denial of Service | operational-degradation | **medium** | open | `mitigation.release-watch` |  | spec.md#Context |
| `threat.preset-version-mismatch` | Preset or binding version 4 resolves to another base (the preset builder's catch-all maps every version above 2 to V3; a binding table misses version 4), so a caller gets a base other than the one named | Tampering | broken-access-control | **medium** | mitigated | `mitigation.exact-versions` |  | spec.md#FR-006 |
| `threat.v4-loosens` | V4 allows something V3 refuses (a quiet rule written as allow, a changed V2 rule), or V1-V3 or presets v1-v3 change silently, so caged code reaches more of the host | Elevation of Privilege | broken-access-control | **medium** | mitigated | `mitigation.strip-equals-v3` |  | spec.md#FR-001 |
| `threat.bound-masks-regression` | The split bound counts a denial as hard-deny tier by its target text rather than by the rule that refused it, so a flood outside the tier passes the 90 % bound and the test output misstates V4's effect | Tampering | output-integrity | **low** | mitigated | `mitigation.tier-by-rule` |  | spec.md#FR-007 |
| `threat.info-type-misread` | libsandbox ignores or widens the info-type filter on some release, so the quiet free-space rule silences every system-info denial, or the profile fails to compile and spawns fail | Repudiation | missing-audit-trail | **low** | mitigated | `mitigation.info-type-fact` |  | spec.md#FR-003 |
| `threat.quiet-hides-attack` | A V4 quiet rule covers a security-relevant target (the LaunchServices handoff, a data class, the user's files, or every system-info type through a broad rule), so caged code's attempts on it go unreported | Repudiation | missing-audit-trail | **low** | mitigated | `mitigation.quiet-list-rules` |  | spec.md#Clarifications |
| `threat.quiet-overrides-allow` | A V4 quiet deny placed after the allows refuses access the caller's policy grants (a read grant covering the CoreDevice bundle, a layer allow of system-info) | Denial of Service | broken-access-control | **low** | mitigated | `mitigation.quiet-first` |  | spec.md#Edge-Cases |
| `threat.trust-agent-reach` | The V4 allow of com.apple.TrustEvaluationAgent lets caged code send messages to an unsandboxed per-user agent, so a flaw in the agent or a broader allow (a prefix, a further service, keychain reads) would reach the user's trust settings or keychains | Elevation of Privilege | broken-access-control | **low** | mitigated | `mitigation.one-exact-trust-service` |  | spec.md#FR-013 |

### Techniques evaluated without findings

| Technique | Disposition | Reason |
|---|---|---|
| credential-theft | not-applicable | no authentication surface: the change adds base rules and presets |
| identity-spoofing | not-applicable | no authentication or network-boundary surface |
| integrity-check-mistaken-for-authentication | no-threat-detected | checked component.presets and component.tests: fixtures are compared for byte equality to detect drift, never used to authenticate anything |
| signature-domain-confusion | not-applicable | no keys or signatures in the change |
| data-tampering-in-transit | not-applicable | no network-boundary surface; the record still comes from the local unified log, unchanged by this change |
| data-tampering-at-rest | not-applicable | no persistent store: bases and presets are code constants; fixtures are test files |
| durability-failure | not-applicable | no persistent store |
| stale-derived-state | not-applicable | no derived-state surface: the in-memory compile cache is keyed by the full profile text, and a V4 profile is a different text from V3 |
| unsafe-build-configuration | not-applicable | no third-party code and no new feature switch; V4 is a base enum variant, no Cargo feature |
| injection | no-threat-detected | checked component.base: the new info-type filter value and every quiet target are constants rendered through the audited escaper; no caller or child data reaches them |
| dependency-compromise | not-applicable | no new dependency: no external crate is added |
| sensitive-data-exposure | no-threat-detected | checked component.base and flow.record: V4 refuses the free-space query and the framework reads, so no new value reaches the child; the record shows fewer entries, each a target the code itself tried |
| cross-tenant-leak | not-applicable | no shared-tenant surface |
| resource-exhaustion | no-threat-detected | checked component.record: V4 lowers the number of records; the record cap and the saturating repeat count are unchanged, and the retried LaunchServices lookup stays one merged entry per process |
| privilege-escalation-via-config | not-applicable | no persistent-store surface; a loosening of the base through code is threat.v4-loosens |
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
| `mitigation.exact-versions` | The preset builder and both bindings map each version explicitly with no catch-all; an unknown version is an error; a test asserts each preset vN lowers with Base VN | preventive | `threat.preset-version-mismatch` | SR-005 | `crates/procage-policy/src/presets.rs`, `bindings/python/src/lib.rs`, `bindings/nodejs/src/lib.rs`, `crates/procage-policy/tests/presets.rs`, `bindings/python/tests/test_procage.py`, `bindings/nodejs/test/procage.test.js` | verified |
| `mitigation.info-type-fact` | A kernel fact (KF-M31) on every macOS lane: the info-type filter compiles, the vfs.disk-space query statfs makes is refused (rounded) without a log line, and a quiet rule of another information type leaves it logged; if any supported release fails it, the free-space rule is left out of V4 before release | detective | `threat.info-type-misread` | SR-003 | `crates/procage-policy/src/sbpl.rs`, `crates/procage-kernel-facts/src/bin/kf-probe/macos.rs`, `crates/procage-kernel-facts/tests/kernel_facts.rs` | verified |
| `mitigation.one-exact-trust-service` | V4 allows exactly one global name, com.apple.TrustEvaluationAgent, with no prefix and no file allow; the strip test pins it as the only allow V4 adds; the caged test shows the lookup refused under V3 and allowed under V4 and curl over HTTPS failing under V3 and working under V4; keychains stay hard-denied secrets; App Sandbox allows the same lookup to every application | preventive | `threat.trust-agent-reach` | SR-008 | `crates/procage-policy/src/base.rs`, `crates/procage-policy/src/lower/macos.rs`, `crates/procage-policy/tests/base.rs`, `crates/procage/tests/spawn_macos.rs` | verified |
| `mitigation.quiet-first` | V4's quiet denies are emitted with V3's, directly after (deny default); a caged test grants read of /Library/Developer and reads the CoreDevice bundle | preventive | `threat.quiet-overrides-allow` | SR-004 | `crates/procage-policy/src/lower/macos.rs`, `crates/procage-policy/tests/base.rs`, `crates/procage/tests/spawn_macos.rs` | verified |
| `mitigation.quiet-list-rules` | A fixed V4 quiet list, every entry named exactly; a test proves no entry is a hard-deny or data-class target, under a home, /Volumes or a temporary directory, or an unfiltered operation; caged tests show the LaunchServices lookup and another system-info type still reported | preventive | `threat.quiet-hides-attack` | SR-002 | `crates/procage-policy/src/base.rs`, `crates/procage-policy/tests/base.rs`, `crates/procage/tests/spawn_macos.rs` | verified |
| `mitigation.release-watch` | V4 measured on 26.6, 27.0, 27.2.1 and 27.3 before release; weekly scheduled macOS CI; the V4 test prints the macOS version, build and ten largest remaining entries on every run | detective | `threat.point-release-drift` | SR-006 | `.github/workflows/ci.yml`, `crates/procage/tests/spawn_macos.rs`, `specs/052-base-v4/research.md` | required |
| `mitigation.strip-equals-v3` | For every reference policy, V4 minus its added quiet rules equals V3 (and minus all no-report rules equals V2); V1-V3 and presets v1-v3 fixtures unchanged; presets v4 pinned; escape suite on V4 with reporting on every macOS lane; Linux lowers V4 as V2 | preventive | `threat.v4-loosens` | SR-001 | `crates/procage-policy/tests/base.rs`, `crates/procage-policy/tests/presets.rs`, `crates/procage-policy/src/lower/linux.rs`, `crates/procage/tests/escape_macos.rs`, `justfile` | verified |
| `mitigation.tier-by-rule` | The test classifies a denial as hard-deny tier by the rule that refused it (the record's denied-by), never by target text, and prints both counts | preventive | `threat.bound-masks-regression` | SR-007 | `crates/procage/tests/spawn_macos.rs` | verified |

## Security Requirements

### SR-001 (P1) — verified

V4 MUST allow nothing V3 does not except the one lookup of SR-008: for every reference policy, the V4 profile minus its added no-report rules and that allow MUST equal the V3 profile; V4 MUST leave the V1, V2 and V3 rules and presets v1-v3 byte-identical (a hard-deny list version tightens every policy and is not a base change); on Linux V4 MUST lower as V2; the escape suite MUST pass on base V4 with reporting.

- **Given** every reference policy on V4, **when** its profile is rendered, **then** removing V4's added no-report lines and its one trust-evaluation allow gives its V3 profile
- **Given** the frozen fixtures, **when** the tests run, **then** V1-V3 and presets v1-v3 match, their only differences from before V4 being hard-deny list versions
- **Given** base V4 with violation reporting on a macOS lane, **when** the escape suite runs, **then** every canary is refused
- Mitigations: `mitigation.strip-equals-v3`
- Tasks: T007 ✓, T013 ✓, T015 ✓, T018 ✓, T024 ✓, T026 ✓
- Verification `verification.sr-001.2026-12-18`: test → pass (verified) — `crates/procage-policy/tests/base.rs::v4_is_v3_plus_quiet_denies`
- Verification `verification.sr-001.2026-12-18-2`: test → pass (verified) — `crates/procage-policy/tests/base.rs::v4_is_v3_plus_quiet_denies`
- Verification `verification.sr-001.2026-12-18-3`: test → pass (verified) — `crates/procage-policy/tests/base.rs::v4_is_v3_plus_quiet_denies`

### SR-002 (P2) — verified

Every V4 quiet entry MUST be named exactly (one information type, one bundle subpath, one service name or one literal) and MUST NOT be a target of a hard-deny rule or data class, or lie under a home directory, /Volumes or a temporary directory; com.apple.lsd.modifydb MUST stay reported.

- **Given** the V4 quiet list, **when** compared with every hard-deny and data-class rule and the excluded roots, **then** no target is shared and no entry is an unfiltered operation
- **Given** clang under base V4, **when** the record is read, **then** com.apple.lsd.modifydb is reported as service handoff
- Mitigations: `mitigation.quiet-list-rules`
- Tasks: T005 ✓, T011 ✓, T014 ✓
- Verification `verification.sr-002.2026-12-18`: test → pass (verified) — `crates/procage-policy/tests/base.rs::v4_quiet_entries_follow_the_list_rules`
- Verification `verification.sr-002.2026-12-18-2`: test → pass (verified) — `crates/procage-policy/tests/base.rs::v4_quiet_entries_follow_the_list_rules`
- Verification `verification.sr-002.2026-12-18-3`: test → pass (verified) — `crates/procage-policy/tests/base.rs::v4_quiet_entries_follow_the_list_rules`

### SR-003 (P2) — verified

The info-type filter MUST be proven on every macOS lane before V4 relies on it: it compiles, the vfs.disk-space query is refused without a report, and a system-info denial of a type the quiet rule does not name is still reported; otherwise V4 MUST NOT carry the free-space rule and MUST NOT quiet system-info as a whole.

- **Given** a quiet deny of system-info for info-type vfs.disk-space, **when** a caged process queries free space with statfs, **then** the figure is rounded and no log line names the query
- **Given** a quiet deny of system-info for info-type net.link.addr, **when** a caged process queries free space with statfs, **then** the query is refused and logged as system-info vfs.disk-space
- Mitigations: `mitigation.info-type-fact`
- Tasks: T004 ✓, T008 ✓, T010 ✓
- Verification `verification.sr-003.2026-12-18`: test → pass (verified) — `crates/procage-kernel-facts/tests/kernel_facts.rs::m31`
- Verification `verification.sr-003.2026-12-18-2`: test → pass (verified) — `crates/procage-kernel-facts/tests/kernel_facts.rs::m31`
- Verification `verification.sr-003.2026-12-18-3`: test → pass (verified) — `crates/procage-kernel-facts/tests/kernel_facts.rs::m31`

### SR-004 (P2) — verified

V4's quiet denies MUST come before every allow, so access the caller's policy grants is never refused by them.

- **Given** base V4 and a policy granting read of /Library/Developer, **when** the child reads the CoreDevice framework bundle, **then** the read succeeds
- Mitigations: `mitigation.quiet-first`
- Tasks: T006 ✓, T012 ✓, T013 ✓
- Verification `verification.sr-004.2026-12-18`: test → pass (verified) — `crates/procage/tests/spawn_macos.rs::v4_keeps_a_granted_framework_bundle`
- Verification `verification.sr-004.2026-12-18-2`: test → pass (verified) — `crates/procage/tests/spawn_macos.rs::v4_keeps_a_granted_framework_bundle`
- Verification `verification.sr-004.2026-12-18-3`: test → pass (verified) — `crates/procage/tests/spawn_macos.rs::v4_keeps_a_granted_framework_bundle`

### SR-005 (P2) — verified

Preset and binding version N MUST resolve to Base VN exactly, with no catch-all; an unknown preset version MUST be an error.

- **Given** each preset at versions 1 to 4, **when** it is built in Rust, Python and Node, **then** its base is the version named
- **Given** preset version 5, **when** requested from a binding, **then** it is an error
- Mitigations: `mitigation.exact-versions`
- Tasks: T017 ✓, T018 ✓, T019 ✓
- Verification `verification.sr-005.2026-12-18`: test → pass (verified) — `crates/procage-policy/tests/presets.rs::preset_versions_name_their_base`
- Verification `verification.sr-005.2026-12-18-2`: test → pass (verified) — `crates/procage-policy/tests/presets.rs::preset_versions_name_their_base`
- Verification `verification.sr-005.2026-12-18-3`: test → pass (verified) — `crates/procage-policy/tests/presets.rs::preset_versions_name_their_base`

### SR-006 (P2) — not verified (latest: pending-ci)

V4 MUST be measured on macOS 26.6, 27.0, 27.2.1 and 27.3 before its first release, with the full records and the 27.3 consent finding recorded per build; the macOS CI job MUST run weekly, and the V4 test MUST print the macOS version, build and ten largest remaining entries on every run.

- **Given** the weekly scheduled run, **when** the V4 test runs on each macOS lane, **then** its output names the build and the ten largest remaining entries
- Mitigations: `mitigation.release-watch`
- Tasks: T009 ✓, T016 ✓, T020 ✓, T023
- Verification `verification.sr-006.2026-12-18`: ci → pending (pending-ci) — `specs/052-base-v4/security/records/SR-006-20261218T185350Z.json`
- Verification `verification.sr-006.2026-12-18-2`: ci → pending (pending-ci) — `specs/052-base-v4/security/records/SR-006-20261218T185350Z.json`
- Verification `verification.sr-006.2026-12-18-3`: ci → pending (pending-ci) — `specs/052-base-v4/security/records/SR-006-20261218T185350Z.json`

### SR-007 (P3) — verified

The V4 bound MUST classify a denial as hard-deny tier by the rule that refused it, never by its target text, and MUST print both counts.

- **Given** a record holding one entry refused by a hard-deny rule and one refused by the default deny, both naming a LaunchServices file or service, **when** the test counts them, **then** the first counts inside the hard-deny tier and the second outside it
- Mitigations: `mitigation.tier-by-rule`
- Tasks: T009 ✓
- Verification `verification.sr-007.2026-12-18`: test → pass (verified) — `crates/procage/tests/spawn_macos.rs::v4_keeps_the_launchservices_handoff_reported`
- Verification `verification.sr-007.2026-12-18-2`: test → pass (verified) — `crates/procage/tests/spawn_macos.rs::v4_keeps_the_launchservices_handoff_reported`
- Verification `verification.sr-007.2026-12-18-3`: test → pass (verified) — `crates/procage/tests/spawn_macos.rs::v4_keeps_the_launchservices_handoff_reported`

### SR-008 (P2) — verified

Base V4 MUST allow on macOS exactly one Mach service beyond V3, the global name com.apple.TrustEvaluationAgent (no prefix), and no keychain or trust-settings file; under V3 the lookup MUST stay refused.

- **Given** a caged child on base V3 and on base V4, **when** it looks up com.apple.TrustEvaluationAgent, **then** the sandbox refuses it under V3 (BOOTSTRAP_NOT_PRIVILEGED) and not under V4
- **Given** a network that reaches example.com and a cage on V3 and on V4 with the proxy allowing it, **when** /usr/bin/curl fetches https://example.com, **then** it fails certificate verification under V3 and returns HTTP 200 under V4
- **Given** every reference policy on V4, **when** its profile is compared with V3's, **then** the only added allow is the mach-lookup of that one global name
- Mitigations: `mitigation.one-exact-trust-service`
- Tasks: T024 ✓, T025 ✓, T026 ✓, T027 ✓
- Verification `verification.sr-008.2026-12-18`: test → pass (verified) — `crates/procage/tests/spawn_macos.rs::v4_lets_tls_clients_evaluate_trust`
