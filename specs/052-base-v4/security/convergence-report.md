## Security Convergence — 052-base-v4

Judged on `30e5f2a` (clean) · 2026-12-18T18:54:33Z

| Metric | Value |
|---|---|
| Threats (active) | 7 |
| Open blocking threats | 0  |
| Threats waiting only on CI | 1 threat.point-release-drift |
| Security requirements | 7 |
| verified | 6 |
| pending CI (passing local run of the CI command) | 1 SR-006 |
| implemented, unverified | 0  |
| partial | 0  |
| missing | 0  |
| covered by decision (not blocking) | 0  |
| Expired decisions | 0  |
| Planning drift (spec.md, plan.md) | none |

**Status: PENDING CI**

Pending CI: after the push, record each CI run: `threatspec.sh record --requirement SR-006 --ci-url <run-url> --result pass`

| Requirement | Verdict | Method | Evidence | Judged on | Justification |
|---|---|---|---|---|---|
| SR-001 | verified | test | `crates/procage-policy/tests/base.rs::v4_is_v3_plus_quiet_denies` | `30e5f2a` | For every reference policy the V4 profile adds exactly the three pinned quiet lines and minus them equals V3; V1-V3 and presets v1-v3 fixtures pass unchanged; V4 lowers to the V2 plan on every Linux target; the macOS escape suite passes 34/34 (1 ignored) on base V4 with reporting on macOS 27.2.1 (26B131). Also: crates/procage-policy/tests/base.rs::v4_lowers_like_v2_on_linux, crates/procage-policy/tests/presets.rs::every_v4_preset_is_pinned, crates/procage/tests/escape_macos.rs (PROCAGE_ESCAPE_BASE=v4). |
| SR-002 | verified | test | `crates/procage-policy/tests/base.rs::v4_quiet_entries_follow_the_list_rules` | `30e5f2a` | No V4 service, bundle or information type appears in a hard-deny or data-class rule, none lies under a home, /Volumes or temporary root, no quiet rule is unfiltered; caged clang under V4 reports com.apple.lsd.modifydb once per process as service handoff. Also: crates/procage/tests/spawn_macos.rs::v4_keeps_the_launchservices_handoff_reported. |
| SR-003 | verified | test | `crates/procage-kernel-facts/tests/kernel_facts.rs::m31` | `30e5f2a` | KF-M31 passes on 27.2.1: with a quiet vfs.disk-space rule statfs succeeds with a rounded figure and no log line; with a quiet net.link.addr rule the free-space query is logged. The filter renders through the escaper. Caged df reports the query under V3 and not under V4. Also: crates/procage-policy/src/sbpl.rs::tests::rendering, crates/procage/tests/spawn_macos.rs::v4_quiets_the_free_space_query. |
| SR-004 | verified | test | `crates/procage/tests/spawn_macos.rs::v4_keeps_a_granted_framework_bundle` | `30e5f2a` | The V4 quiet lines precede every allow in every reference profile; a caged ls of the CoreDevice bundle is refused under V4 and succeeds once the policy grants read of /Library/Developer. Also: crates/procage-policy/tests/base.rs::v4_is_v3_plus_quiet_denies. |
| SR-005 | verified | test | `crates/procage-policy/tests/presets.rs::preset_versions_name_their_base` | `30e5f2a` | Every preset at versions 1-4 has base VN and tag N in Rust, Python (32 tests OK) and Node.js (27 pass, 1 skipped); version 5 raises PolicyError in both bindings; the Rust builder maps Base to version by an exhaustive match. Also: bindings/python/tests/test_procage.py::test_preset_version_n_is_on_base_vn, bindings/nodejs/test/procage.test.js (preset version N is on base VN). |
| SR-006 | pending-ci | ci | `specs/052-base-v4/security/records/SR-006-20261218T185350Z.json` | `30e5f2a` | The workflow has a weekly schedule and the V4 test prints the macOS version, build and ten largest entries (seen locally on 27.2.1, 26B131). No CI run is on record yet, and the 26.6, 27.0 and 27.3 measurements are a release gate (T023). Also: crates/procage/tests/spawn_macos.rs::v4_shrinks_developer_tool_records. |
| SR-007 | verified | test | `crates/procage/tests/spawn_macos.rs::v4_keeps_the_launchservices_handoff_reported` | `30e5f2a` | tool_record counts by DeniedBy::HardDeny; the test asserts the LaunchServices lookup is HardDeny(ServiceHandoff) and counted inside, while the shim's LaunchServices preference reads are NotGranted and counted outside; both counts are printed per base. Also: crates/procage/tests/spawn_macos.rs::v4_shrinks_developer_tool_records. |
