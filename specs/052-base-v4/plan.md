# Implementation Plan: Base V4 — quiet records on macOS 27.2 and later

**Branch**: `052-base-v4` (local planning; commits on `main`) | **Date**: 2026-12-18 | **Spec**: [spec.md](spec.md)

## Summary

Base V4 is V3 plus three quiet deny rules and one Mach allow (D8, the
trust-evaluation agent, added by the amendment), measured on macOS 27.2.1
(26B131): `system-info` of the information type `vfs.disk-space` only, reads
of the CoreDevice and CoreSimulator framework bundles, and three logging and
analytics services. The policy IR gains one typed filter
(`sbpl::Filter::InfoType`, rendered through the escaper); presets gain `v4`;
the bindings accept version 4; a kernel fact (KF-M31) pins the filter; the
caged V4 test bounds reports outside the hard-deny tier (≥ 90 % cut against
V2, measured 94.8 %) and prints the release, both counts and the ten largest
entries; CI also runs weekly. No new crate, no new mechanism.

## Technical Context

**Language/Version**: Rust 1.99 (edition 2024)
**Primary Dependencies**: none new (`libc` for `statfs` in the kernel-fact probe, already a dependency)
**Storage**: N/A
**Testing**: `cargo test -p procage-policy` (strip-equals-V3, list rules, fixtures v4, Linux = V2); `cargo test -p procage --test spawn_macos v4_` (caged); `just facts KF-M31`; escape suite on base V4 with reporting; Docker T1/T2 lanes
**Target Platform**: macOS 26.6 and 27.x (arm64), Linux ≥ 5.13
**Project Type**: library (+ Python and Node.js bindings)
**Performance Goals**: none new; three more profile lines (compile cost unchanged within noise); fewer log lines to parse per run
**Constraints**: V4 leaves V1–V3 and presets v1–v3 byte-identical (pinned fixtures; only a hard-deny list version, which applies to every policy, changes them)
**Scale/Scope**: policy crate (base, sbpl, lowering, presets), kernel facts, caged tests, two bindings, docs, CI

## Constitution Check

| Principle | Check | Status |
|---|---|---|
| I. Fail closed | V4 adds quiet denies and one exactly named Mach allow (D8, pinned by the strip test and SR-008's caged test); strip-equals-V3 test for every reference policy; V1–V3 frozen by fixtures; `system-info` never quieted unfiltered | PASS |
| II. Types over strings | `Base::V4`, `Construct::BaseV4`, `Filter::InfoType`; preset version → base by an exhaustive match (no catch-all) | PASS |
| III. Kernel is the oracle | KF-M31 (filter compiles, refuses, silences only its type); caged V4 tests (bound, LaunchServices still reported, grant wins, free-space query quiet) | PASS |
| IV. Syscalls only between fork and exec; unsafe in `sys` | No child-side change; the probe's `statfs` lives in `procage-kernel-facts/src/sys/macos.rs` | PASS |
| V. Hygiene | unchanged | PASS |
| VI. Private interfaces, honestly | `info-type` is an undocumented SBPL filter: pinned by KF-M31 on every lane, as `(with no-report)` is by KF-M30 | PASS |
| VII. A library, not a harness | no new API surface beyond the base version, its presets and one filter variant | PASS |

## Design

1. **`Base::V4`** (`policy.rs`, serde `"v4"`); `Construct::BaseV4`
   (`"base-v4"`), exact on macOS and both Linux tiers; lowering table row.
2. **`sbpl::Filter::InfoType(String)`** → `(info-type "…")` via
   `string_value` (the escaper; long values become parameters); included in
   `Rule::values`, so `push` refuses an unquotable value as for every filter.
3. **`base::macos_v4_quiet()`** = `macos_v3_quiet()` followed by:
   `mach-lookup` of `MACOS_V4_QUIET_SERVICES`; `file-read*` of the subpaths
   `MACOS_V4_QUIET_BUNDLES`; `system-info` of `MACOS_V4_QUIET_INFO_TYPES`.
   Each constant documents the release and build it was measured on.
4. **macOS lowering**: `Base::V2 | V3 | V4` share V2's allows (V4 adds
   the one allow of D8); V3 and V4 add their quiet block (the block is emitted directly after
   `(deny default)`, before every allow). **Linux**: V4 lowers as V2.
5. **Presets**: `base(name, Base)` derives the version from the base by an
   exhaustive match (`Base::None` unreachable); `minimal::v4`,
   `agent_readonly::v4`, `agent_workspace::v4`, `build::v4`; fixtures
   `*-v4.sb`.
6. **Bindings**: Python and Node.js `Policy.preset(name, 4, …)`; typed
   `Literal[1, 2, 3, 4]` / `1 | 2 | 3 | 4`; examples move to 4; an unknown
   version stays an error.
7. **Kernel fact KF-M31**: probe step `quiet-info-type <tag> <dir> <type>`
   applies a deny-default profile with a quiet `system-info` deny of the
   given type, calls `statfs("/")`, then reads a default-denied fence. With
   `vfs.disk-space` the figure is rounded and no line is logged; with
   `net.link.addr` the free-space query is logged (the filter tells types
   apart).
8. **Caged tests** (`spawn_macos.rs`): the V3 shrink test keeps V3 and
   documents its bound per release (90 % on 26, 75 % on 27.0, printed
   only elsewhere); `v4_shrinks_developer_tool_records` (bound outside the
   hard-deny tier, classified by `DeniedBy`, both counts and the top ten
   printed with the release); `v4_quiets_the_free_space_query`,
   `v4_keeps_the_launchservices_handoff_reported`,
   `v4_keeps_a_granted_framework_bundle`; Exec-never canaries on V4.
9. **Escape suite**: `PROCAGE_ESCAPE_BASE=v4` (an unknown value panics);
   `just escape` and CI run the reporting suite on V4 instead of V3.
10. **CI**: `schedule:` weekly (Monday 05:17 UTC) on the existing workflow.
11. **Docs**: base module table (V3/V4, measured builds), site policies,
    presets, violations, macOS, getting-started and examples, README,
    bindings READMEs and stubs, THREAT_MODEL statement, CHANGELOG.

## Decisions (implementation)

- **D1 — The V4 tail (research R2)**: of the entries outside the ten
  largest, only the logging and analytics services join V4
  (`analyticsd`, `analyticsd.messagetracer`, `system.logger`), the same
  class as V3's `logd` and `diagnosticd`. `DiskArbitration`, `FSEvents`,
  `coreservicesd` and `distributed_notifications` stay reported: they act
  on or watch things outside the cage (mounts, the host's file events,
  LaunchServices, other processes' notifications), so a harness may want
  to see them. Home paths stay reported (spec rule).
- **D2 — "Another information type" in KF-M31**: on macOS 27.2.1 no
  unentitled call reaches a `net.link.addr` check (interface hardware
  addresses read `02:00:00:00:00:00` even unsandboxed, research R4), so the
  fact proves type discrimination the other way round: a quiet rule of
  `net.link.addr` leaves the free-space query reported. Both halves of
  SR-003 hold: the named type is quiet, a `system-info` denial of a type
  the rule does not name is reported.
- **D3 — Escape suite base**: the reporting run moves from V3 to V4 rather
  than adding a fourth run: V4's allows equal V3's but one Mach service
  (D8) and its quiet set is a superset, so a canary reported under V4 is
  reported under V3; the lane keeps its time budget.
- **D4 — Weekly schedule on the whole workflow**: one `schedule:` trigger,
  no new workflow or job; the Linux lanes running weekly too is cheap and
  catches image drift there as well.
- **D5 — Preset versions**: `base(name, Base)` instead of
  `base(name, u32)` with `_ => V3`: the catch-all would have silently mapped
  any new version to V3 (SR-005).
- **D6 — Docs recommend V4** and examples use presets v4, as V3 was
  recommended over V2; V3 stays available and frozen.
- **D7 — No external crate**: rules, constants, one filter, fixtures and
  tests in existing crates.
- **D8 — The trust-evaluation lookup (FR-013, research R8)**: one allow
  rule, `(allow mach-lookup (global-name "com.apple.TrustEvaluationAgent"))`,
  emitted with V2's allows for V4 only (`base::macos_v4_allow`,
  `MACOS_V4_SERVICES`); the strip test pins it next to the quiet lines.
  Rejected: allowing `com.apple.SecurityServer`, `com.apple.ocspd` or
  keychain reads (never requested in the measurement); a prefix rule; a
  change to V1–V3 (frozen). The hermetic test compares the lookup's
  result under V3 and V4 (the sandbox's `BOOTSTRAP_NOT_PRIVILEGED`
  against anything else); the end-to-end curl check runs where the
  network reaches `example.com` and says when it is skipped. A local TLS
  server cannot stand in: a certificate the system does not trust fails
  with or without the lookup, and `--cacert` bypasses it.

## Project Structure

### Documentation (this feature)

```text
specs/052-base-v4/
├── spec.md, plan.md, research.md, data-model.md, quickstart.md, tasks.md
├── contracts/api.md
├── threat-model.yaml, threat-model.md
└── checklists/requirements.md
```

### Source Code (repository root)

```text
crates/procage-policy/src/{policy.rs, base.rs, sbpl.rs, seatbelt.rs, presets.rs, lowering.md, lower/{mod.rs, macos.rs, linux.rs}}
crates/procage-policy/tests/{base.rs, presets.rs, explain.rs, common/mod.rs, fixtures/presets/*-v4.sb}
crates/procage-kernel-facts/{src/sys/macos.rs, src/bin/kf-probe/macos.rs, tests/kernel_facts.rs}
crates/procage/tests/{spawn_macos.rs, escape_macos.rs}
crates/procage/{src/lib.rs, src/macos/mod.rs, THREAT_MODEL.md}
bindings/{python,nodejs}/…, .github/workflows/ci.yml, justfile
README.md, CHANGELOG.md, site/content/docs/*.md
```

## Complexity Tracking

None.
