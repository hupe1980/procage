## Security Convergence — 055-api-1

Judged on base `f89dc2c`, working tree modified (50 paths, sha256:1d48be8d0506…) · 2026-12-18T22:15:42Z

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
| Threats (active) | 13 |
| Open blocking threats | 0  |
| Threats waiting only on CI | 1 threat.proxy-feature-off-weakens |
| Security requirements | 12 |
| verified | 11 |
| pending CI (passing local run of the CI command) | 1 SR-007 |
| implemented, unverified | 0  |
| partial | 0  |
| missing | 0  |
| covered by decision (not blocking) | 0  |
| Expired decisions | 0  |
| Planning drift (spec.md, plan.md) | none |

**Status: PENDING CI**

Pending CI: after the push, record each CI run: `threatspec.sh record --requirement SR-007 --ci-url <run-url> --result pass`

| Requirement | Verdict | Method | Evidence | Judged on | Justification |
|---|---|---|---|---|---|
| SR-001 | verified | test | `crates/procage/tests/escape_macos.rs::r23_kill_ends_descendants_in_another_session` | `654ba78` + modified tree | A forking child starts a sleeper in its group and one in a session of its own; Child::kill returns, the child is reaped and both sleepers are gone within 2 s. The async path is crates/procage/tests/tokio.rs::kill_ends_the_run_and_the_receipt_says_so (macOS, T1, T2), and the compile-fail doctest on Child::as_std in crates/procage/src/handle.rs shows kill and wait cannot be reached through it. Neither Child nor AsyncChild implements Deref. |
| SR-002 | verified | test | `crates/procage/tests/output.rs::a_descendant_holding_the_pipe_does_not_hold_output` | `654ba78` + modified tree | A shell that leaves a background sleeper holding stdout returns from Cage::output within 1 s and the sleeper is gone. a_large_stream_is_cut_at_the_limit writes 256 MiB against a 1 MiB limit: 1 MiB kept, truncated set, the writer exits normally. a_deadline_ends_the_whole_run: output_timeout returns with timed_out and no process of the run left. The caller's memory bound is structural, not measured: each reader keeps at most the limit plus one 16 KiB buffer (handle.rs Reader::start). |
| SR-003 | verified | test | `crates/procage/tests/output.rs::a_relative_program_is_resolved_once_where_the_run_starts` | `654ba78` + modified tree | Under Exec::Never, ./tool spawned without a directory runs the workdir's file, and its attempt to execute the other directory's tool fails to start; with current_dir set on the command, that directory's tool runs and reports it as its working directory. |
| SR-004 | verified | test | `crates/procage-policy/tests/format.rs::versions_other_than_two_are_refused` | `654ba78` + modified tree | Version 1 (also with v1 proxy ports first) is refused naming version 2; version 3 and a missing version are refused. unknown_fields_are_refused covers unknown keys and a non-string $schema; the_schema_key_changes_no_digest_input reads every reference policy with $schema equal to the plain one and writes it without the key. |
| SR-005 | verified | test | `crates/procage-proxy/tests/parser_differential.rs::the_moved_parser_decides_as_the_old_one` | `654ba78` + modified tree | The frozen 0.8 parser and the moved one decide the same for the vectors and random inputs (200,000 by default; a 10 million run in release passed). The net.rs tests refuse the bare wildcard and 0.0.0.0/0 entries, and procage-proxy has no parser of its own (host.rs, allow.rs, addr.rs deleted; it re-exports procage_policy::net). |
| SR-006 | verified | test | `crates/procage/tests/receipts.rs::every_part_of_the_policy_is_in_the_digest` | `654ba78` + modified tree | Changing only workdir, or only one allowlist entry, changes the digest; the written policy (what a receipt with the policy holds) shows the entries and the workdir. A receipt holding the policy equal to the run's is asserted in the same file. |
| SR-007 | pending-ci | ci | `specs/055-api-1/security/records/SR-007-20261218T212323Z.json` | `654ba78` + modified tree | Locally the features gate builds procage on macOS and aarch64 Linux with every combination of tokio and proxy, checks the dependency trees, and runs crates/procage/tests/portable.rs::a_proxy_policy_needs_the_proxy_feature without default features (CageError::ProxyFeature, whose hint names the feature, checked before anything else on both OSes). No CI run is on record yet. |
| SR-008 | verified | test | `crates/procage/tests/suggest_macos.rs::a_denied_signal_has_its_kind_and_suggests_only_its_waiver` | `654ba78` + modified tree | On the kernel, the suggest cases assert the kind of each denial: a read, a write, an exec and a connect (case helper) and a signal (this test, which suggests only the weakening waiver of the class that denied it). violation.rs operations_have_their_kind_on_both_oses maps both tables with mach-lookup and unlisted syscalls to Other; suggest.rs nothing_without_a_safe_change gives no rule for a mach-lookup denial; a denied write suggests the literal path only. |
| SR-009 | verified | test | `crates/procage/src/error.rs::tests::snapshots` | `654ba78` + modified tree | Every CageError and SpawnError variant is rendered plain, alternate and hint and compared with its reviewed snapshot; hints that waive a class or accept an approximation end with (lifts a protection) after the narrower remedy. |
| SR-010 | verified | test | `justfile:174` | `654ba78` + modified tree | just examples (in ci and the macOS lanes) runs agent_tool, which is denied a plain path outside the workspace and the hard-deny .envrc, applies only the suggestion that does not weaken, and asserts wrote: hello and .envrc written: false on the respawn. |
| SR-011 | verified | test | `crates/procage/tests/portable.rs::an_ungranted_workdir_builds_no_cage` | `654ba78` + modified tree | A workdir no rule covers fails Cage::new with a policy error naming the directory (portable, every lane); format.rs workdir_must_be_granted also refuses a hidden workdir. output.rs a_command_without_a_directory_starts_in_the_workdir runs pwd in the preset's workspace and cat of a file beside it is still denied. |
| SR-012 | verified | test | `crates/procage-policy/tests/presets.rs::v4_presets_accept_only_the_tmpdir_approximation` | `f89dc2c` + modified tree | Presets v4 accept exactly grant-tmpdir; the acceptance does not cover a writable workspace (the_tmpdir_acceptance_does_not_cover_a_writable_workspace), is a named gap without it (the_tmpdir_approximation_is_a_named_gap), enters the digest (crates/procage/tests/receipts.rs). On Linux T1 and T2 the caged readonly v4 preset refuses .envrc in and outside the workspace, writes it in TMPDIR and lists grant-tmpdir in the receipt: crates/procage/tests/escape_linux.rs::readonly_preset_v4_needs_no_option_and_names_its_approximation. |
