## Security Convergence — 052-base-v4

Judged on base `f89dc2c`, working tree modified (50 paths, sha256:1d48be8d0506…) · 2026-12-18T22:15:40Z

The verdicts describe the working tree, not the commit alone. Paths that differ from it (digest `sha256:1d48be8d0506726e347deb6a2789ec3f998b034c54aad9b872e7c58b28184184`):

- `.github/workflows/ci.yml`
- `CHANGELOG.md`
- `README.md`
- `bindings/nodejs/README.md`
- `bindings/nodejs/index.d.ts`
- `bindings/nodejs/index.js`
- `bindings/nodejs/src/lib.rs`
- `bindings/nodejs/test/procage.test.js`
- `bindings/python/README.md`
- `bindings/python/python/procage/_native.pyi`
- `bindings/python/src/lib.rs`
- `bindings/python/tests/test_procage.py`
- `crates/procage-policy/src/base.rs`
- `crates/procage-policy/src/format.rs`
- `crates/procage-policy/src/lib.rs`
- `crates/procage-policy/src/lower/linux.rs`
- `crates/procage-policy/src/lower/macos.rs`
- `crates/procage-policy/src/lower/mod.rs`
- `crates/procage-policy/src/lowering.md`
- `crates/procage-policy/src/policy.rs`
- `crates/procage-policy/src/presets.rs`
- `crates/procage-policy/tests/base.rs`
- `crates/procage-policy/tests/common/mod.rs`
- `crates/procage-policy/tests/explain.rs`
- `crates/procage-policy/tests/fixtures/presets/agent_readonly-v4.sb`
- `crates/procage-policy/tests/fixtures/presets/agent_workspace-v4.sb`
- `crates/procage-policy/tests/fixtures/presets/build-v4.sb`
- `crates/procage-policy/tests/fixtures/presets/minimal-v4.sb`
- `crates/procage-policy/tests/format.rs`
- `crates/procage-policy/tests/gaps.rs`
- `crates/procage-policy/tests/lowering_table.rs`
- `crates/procage-policy/tests/presets.rs`
- `crates/procage/src/error.rs`
- `crates/procage/src/linux/mod.rs`
- `crates/procage/src/options.rs`
- `crates/procage/src/unix.rs`
- `crates/procage/tests/escape_linux.rs`
- `crates/procage/tests/output.rs`
- `crates/procage/tests/pty.rs`
- `crates/procage/tests/receipts.rs`
- `crates/procage/tests/spawn_linux.rs`
- `crates/procage/tests/spawn_macos.rs`
- `justfile`
- `site/content/_index.md`
- `site/content/docs/getting-started.md`
- `site/content/docs/nodejs.md`
- `site/content/docs/policies.md`
- `site/content/docs/presets.md`
- `site/content/docs/python.md`
- `site/content/docs/receipts.md`

| Metric | Value |
|---|---|
| Threats (active) | 8 |
| Open blocking threats | 0  |
| Threats waiting only on CI | 1 threat.point-release-drift |
| Security requirements | 8 |
| verified | 7 |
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
| SR-008 | verified | test | `crates/procage/tests/spawn_macos.rs::v4_lets_tls_clients_evaluate_trust` | `f89dc2c` + modified tree | The lookup of com.apple.TrustEvaluationAgent is refused under V3 and allowed under V4; /usr/bin/curl over the run's proxy exits 60 under V3 and 0 (HTTP 200) under V4 on macOS 27.2.1. The allow is the only one V4 adds and is pinned: crates/procage-policy/tests/base.rs::v4_is_v3_plus_quiet_denies, crates/procage-policy/tests/explain.rs::preset_versions_differ_only_in_their_base. No keychain path is allowed (the secrets class stays exact). |
