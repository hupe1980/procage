# Tasks: Base V4 — quiet records on macOS 27.2 and later

**Input**: [plan.md](plan.md), [spec.md](spec.md), [research.md](research.md), [data-model.md](data-model.md), [contracts/api.md](contracts/api.md), [quickstart.md](quickstart.md)

Tests are part of each story: the constitution (III) requires a caged test
for every enforcement claim, and every SR has acceptance scenarios.

## Phase 1: Setup

- [X] T001 Measure on macOS 27.2.1: the full V3 record of the developer-tool set (three runs), which calls issue the free-space query, and whether libsandbox compiles `(info-type …)` and tells types apart; record in specs/052-base-v4/research.md (R1–R4)

## Phase 2: Foundational (blocks every story)

- [X] T002 Add `Base::V4` (serde `"v4"`, doc: V3 plus the quiet denies measured on 27.2.1; allows nothing V3 does not; Linux as V2; frozen at its first release) — crates/procage-policy/src/policy.rs
- [X] T003 [P] Add `Construct::BaseV4` (`"base-v4"`), its lowering-table row (exact on macOS, T1, T2) and its reference policy — crates/procage-policy/src/lower/mod.rs, crates/procage-policy/src/lowering.md, crates/procage-policy/tests/common/mod.rs
- [X] T004 [P] [SR-003] Add `sbpl::Filter::InfoType(String)` rendered `(info-type "…")` through `string_value`, listed in `Rule::values`; unit test for rendering and escaping — crates/procage-policy/src/sbpl.rs

## Phase 3: User Story 1 — Developer-tool records stay short (P1) 🎯 MVP

**Goal**: under V4 on 27.2.1 every command of the set succeeds and reports outside the hard-deny tier fall by ≥ 90 % against V2.
**Independent test**: `cargo test -p procage --test spawn_macos v4_ -- --nocapture`.

- [X] T005 [SR-002] [US1] `MACOS_V4_QUIET_SERVICES`, `MACOS_V4_QUIET_BUNDLES`, `MACOS_V4_QUIET_INFO_TYPES` (each documented with the release and build measured) and `macos_v4_quiet()` = V3's quiet rules then the three new ones; module docs: V3/V4 table — crates/procage-policy/src/base.rs
- [X] T006 [SR-004] [US1] macOS lowering: `Base::V4` emits `macos_v4_quiet()` in the quiet block (before every allow) with V2's allows, ledger `base-v4` exact — crates/procage-policy/src/lower/macos.rs
- [X] T007 [P] [SR-001] [US1] Linux lowering: `Base::V4` lowers as V2, ledger `base-v4` exact — crates/procage-policy/src/lower/linux.rs
- [X] T008 [SR-003] [US1] Kernel fact KF-M31 and probe step `quiet-info-type` (statfs in the `sys` module): quiet `vfs.disk-space` → rounded, no log line; quiet `net.link.addr` → the free-space query is logged — crates/procage-kernel-facts/src/sys/macos.rs, crates/procage-kernel-facts/src/bin/kf-probe/macos.rs, crates/procage-kernel-facts/tests/kernel_facts.rs
- [X] T009 [SR-006] [SR-007] [US1] Shared tool-set measurement (`tool_set`, `tool_record` counting by `DeniedBy::HardDeny`, `shrink_runs`, `print_top` with `sw_vers` version and build) and `v4_shrinks_developer_tool_records` (≥ 90 % outside the tier in one of three runs; no V3/V4 quiet target; every command succeeds) — crates/procage/tests/spawn_macos.rs
- [X] T010 [SR-003] [US1] `v4_quiets_the_free_space_query`: `df /` reports `system-info vfs.disk-space` under V3, not under V4; `/bin/ls` under V4 leaves an empty, complete record — crates/procage/tests/spawn_macos.rs
- [X] T011 [SR-002] [US1] `v4_keeps_the_launchservices_handoff_reported`: `clang` under V4 reports `com.apple.lsd.modifydb` once per process as service handoff — crates/procage/tests/spawn_macos.rs
- [X] T012 [SR-004] [US1] `v4_keeps_a_granted_framework_bundle`: without a grant the CoreDevice bundle is refused, with read of `/Library/Developer` it is listed — crates/procage/tests/spawn_macos.rs

**Checkpoint**: V4 lowers, KF-M31 passes, the V4 caged tests pass on 27.2.1.

## Phase 4: User Story 2 — V4 hides nothing that matters and allows only the trust lookup (P1)

**Goal**: V4 = V3 + three quiet lines (+ the FR-013 allow, Phase 8); V4 changes no V1–V3 rule and no preset v1–v3 line; escape suite on V4.
**Independent test**: `cargo test -p procage-policy`; `just escape`.

- [X] T013 [SR-001] [SR-004] [US2] `v4_is_v3_plus_quiet_denies` (every reference policy: the added lines are exactly the three pinned ones, before every allow; stripping them gives V3) and `v4_lowers_like_v2_on_linux`; `Exec::Never`/`Program` base test includes V4 — crates/procage-policy/tests/base.rs
- [X] T014 [SR-002] [US2] `v4_quiet_entries_follow_the_list_rules`: no service, bundle or type shared with a hard-deny or data-class rule, none under the excluded roots, no `com.apple.lsd.` service, no unfiltered quiet rule — crates/procage-policy/tests/base.rs
- [X] T015 [SR-001] [US2] Escape suite: `PROCAGE_ESCAPE_BASE=v4` (an unknown value panics), `r38_only_the_program_executes` over V1–V4; `just escape` and the macOS CI lane run the reporting suite on V4 — crates/procage/tests/escape_macos.rs, justfile, .github/workflows/ci.yml
- [X] T016 [SR-006] [US2] V3's shrink test: V3 unchanged; bound per release (90 % on 26, 75 % on 27.0, printed only on other releases); asserts success and the absence of V3's quiet probes everywhere — crates/procage/tests/spawn_macos.rs

## Phase 5: User Story 3 — Upgrading is one name (P2)

**Goal**: presets v4 and binding version 4.
**Independent test**: `cargo test -p procage-policy --test presets`; `just python`; `just node`.

- [X] T017 [SR-005] [US3] Presets: `base(name, Base)` with an exhaustive version match (no catch-all); `minimal::v4`, `agent_readonly::v4`, `agent_workspace::v4`, `build::v4`; module docs table — crates/procage-policy/src/presets.rs
- [X] T018 [SR-001] [SR-005] [US3] Fixtures `*-v4.sb` pinned; `v4_presets_differ_from_v3_only_by_the_base`; `preset_versions_name_their_base`; Linux `/proc` check includes v4; explain's preset diff walks v1–v4 (v4 only tightens) — crates/procage-policy/tests/presets.rs, crates/procage-policy/tests/fixtures/presets/, crates/procage-policy/tests/explain.rs
- [X] T019 [SR-005] [US3] Bindings accept version 4 (Python, Node.js), stubs `Literal[1, 2, 3, 4]` / `1 | 2 | 3 | 4`, examples and READMEs on 4; tests: version N has base `vN` for every preset, version 5 is a `PolicyError` — bindings/python/src/lib.rs, bindings/nodejs/src/lib.rs, bindings/python/python/procage/_native.pyi, bindings/nodejs/index.d.ts, bindings/python/tests/test_procage.py, bindings/nodejs/test/procage.test.js

## Phase 6: User Story 4 — A new point release is caught early (P2)

**Goal**: weekly CI; the V4 test names the build and the ten largest entries.
**Independent test**: the workflow has a `schedule:` trigger; the V4 test output.

- [X] T020 [SR-006] [US4] `schedule:` (weekly) on the CI workflow; `just workflows` stays green — .github/workflows/ci.yml

## Phase 7: Polish & cross-cutting

- [X] T021 [P] Docs: site policies, presets, violations, macOS, getting-started and examples recommend V4 / presets v4 and list what V4 silences, where it was measured and that it allows nothing more; README; crate docs (`lib.rs`, `macos/mod.rs`, `seatbelt.rs`); THREAT_MODEL statement on releases; CHANGELOG under Unreleased — site/content/docs/, README.md, crates/procage/src/lib.rs, crates/procage/src/macos/mod.rs, crates/procage-policy/src/seatbelt.rs, crates/procage/THREAT_MODEL.md, CHANGELOG.md
- [X] T022 Gates: `just ci`; `just escape`; `just facts`; `just linux`; `just linux-t1`; `just python`; `just node`; record results in specs/052-base-v4/quickstart.md
- [ ] T023 [SR-006] Release gate (before V4's first release, not this change): V4 test, KF-M31 and the escape suite green on the `macos-26` and `xcode-27` lanes; local measurement on macOS 27.3 with the consent finding; record builds in specs/052-base-v4/research.md (R6)

## Phase 8: Amendment — HTTPS in a cage (FR-013)

- [X] T024 [SR-001] [SR-008] Measure what TLS clients need on 27.2.1 (curl, git, `security verify-cert`; services and keychain files); record in research R8 — specs/052-base-v4/research.md
- [X] T025 [SR-008] `MACOS_V4_SERVICES` and `macos_v4_allow` (one exact global name), emitted for V4 only; module docs — crates/procage-policy/src/base.rs, crates/procage-policy/src/lower/macos.rs
- [X] T026 [SR-001] [SR-008] Pin the allow in the strip test (`MACOS_V4_ALLOWED`) and in the preset-diff test (the only loosening entry from v3 to v4); re-bless the presets v4 fixtures (one added line each) — crates/procage-policy/tests/base.rs, crates/procage-policy/tests/explain.rs, crates/procage-policy/tests/fixtures/presets/
- [X] T027 [SR-008] Caged test `v4_lets_tls_clients_evaluate_trust`: lookup refused under V3, allowed under V4; curl over HTTPS through the run's proxy fails under V3 and succeeds under V4 where the network allows — crates/procage/tests/spawn_macos.rs
- [X] T028 [P] Docs: base table and `Base::V4` rustdoc, lowering table, site policies page, README (what V4 adds), CHANGELOG under Unreleased — crates/procage-policy/src/base.rs, crates/procage-policy/src/policy.rs, crates/procage-policy/src/lowering.md, site/content/docs/policies.md, README.md, CHANGELOG.md
- [X] T029 Gates after the amendment: `just ci`, `just escape`, `just test`, `just linux`, `just linux-t1`, `just python`, `just node`; record in specs/052-base-v4/quickstart.md

## Dependencies

Phase 2 before every story. US1 (T005–T012) before US2's strip test
(T013) and before presets (T017). US3 and US4 are independent of each
other. T022 last; T023 after merge, before release.

## Parallel examples

- T003, T004 together (different files).
- T007 with T005/T006 (Linux vs macOS lowering).
- T019 (bindings) with T020 (CI) and T021 (docs).

## Implementation strategy

MVP: Phase 2 + US1 (V4 lowers and bounds the record on 27.2.1). Then US2
(proof it is V3 plus quiet lines), US3 (presets, bindings), US4 (weekly
CI), docs and gates.
