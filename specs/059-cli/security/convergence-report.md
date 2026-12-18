## Security Convergence — 059-cli

Judged on base `b7209e3`, working tree modified (66 paths, sha256:d4ffdf6d5c19…) · 2026-12-18T23:09:24Z

The verdicts describe the working tree, not the commit alone. Paths that differ from it (digest `sha256:d4ffdf6d5c19c6439dc803e3ab55a03db588898456eeda0b19437ea9f9aa5d7b`):

- `.github/workflows/ci.yml`
- `.github/workflows/release.yml`
- `CHANGELOG.md`
- `Cargo.lock`
- `Cargo.toml`
- `README.md`
- `crates/procage-cli/Cargo.toml`
- `crates/procage-cli/LICENSE-APACHE`
- `crates/procage-cli/LICENSE-MIT`
- `crates/procage-cli/README.md`
- `crates/procage-cli/schema/policy-v2.json`
- `crates/procage-cli/schema/policy.json`
- `crates/procage-cli/src/args.rs`
- `crates/procage-cli/src/check.rs`
- `crates/procage-cli/src/diff.rs`
- `crates/procage-cli/src/explain.rs`
- `crates/procage-cli/src/help.rs`
- `crates/procage-cli/src/lower.rs`
- `crates/procage-cli/src/main.rs`
- `crates/procage-cli/src/out.rs`
- `crates/procage-cli/src/preset.rs`
- `crates/procage-cli/src/run.rs`
- `crates/procage-cli/src/schema.rs`
- `crates/procage-cli/src/source.rs`
- `crates/procage-cli/src/sys.rs`
- `crates/procage-cli/src/target.rs`
- `crates/procage-cli/tests/cli.rs`
- `crates/procage-cli/tests/fixtures/invalid/bad-grant-name.json`
- `crates/procage-cli/tests/fixtures/invalid/byte-path-relative.json`
- `crates/procage-cli/tests/fixtures/invalid/dotdot-path.json`
- `crates/procage-cli/tests/fixtures/invalid/empty-allowlist.json`
- `crates/procage-cli/tests/fixtures/invalid/missing-version.json`
- `crates/procage-cli/tests/fixtures/invalid/nested-unknown-field.json`
- `crates/procage-cli/tests/fixtures/invalid/old-proxy-shape.json`
- `crates/procage-cli/tests/fixtures/invalid/port-zero.json`
- `crates/procage-cli/tests/fixtures/invalid/relative-path.json`
- `crates/procage-cli/tests/fixtures/invalid/schema-number.json`
- `crates/procage-cli/tests/fixtures/invalid/trailing-slash.json`
- `crates/procage-cli/tests/fixtures/invalid/two-targets.json`
- `crates/procage-cli/tests/fixtures/invalid/unknown-access.json`
- `crates/procage-cli/tests/fixtures/invalid/unknown-class.json`
- `crates/procage-cli/tests/fixtures/invalid/unknown-construct.json`
- `crates/procage-cli/tests/fixtures/invalid/unknown-field.json`
- `crates/procage-cli/tests/fixtures/invalid/unknown-operation.json`
- `crates/procage-cli/tests/fixtures/invalid/version-0.json`
- `crates/procage-cli/tests/fixtures/invalid/version-1.json`
- `crates/procage-cli/tests/fixtures/invalid/version-99.json`
- `crates/procage-cli/tests/fixtures/valid/documented-example.json`
- `crates/procage-cli/tests/fixtures/valid/every-section.json`
- `crates/procage-cli/tests/fixtures/valid/minimal.json`
- … and 16 more

| Metric | Value |
|---|---|
| Threats (active) | 16 |
| Open blocking threats | 0  |
| Threats waiting only on CI | 3 threat.crate-name-squat, threat.first-publish-token, threat.new-dependency |
| Security requirements | 13 |
| verified | 11 |
| pending CI (passing local run of the CI command) | 2 SR-010, SR-011 |
| implemented, unverified | 0  |
| partial | 0  |
| missing | 0  |
| covered by decision (not blocking) | 0  |
| Expired decisions | 0  |
| Planning drift (spec.md, plan.md) | none |

**Status: PENDING CI**

Pending CI: after the push, record each CI run: `threatspec.sh record --requirement SR-010 --ci-url <run-url> --result pass`; `threatspec.sh record --requirement SR-011 --ci-url <run-url> --result pass`

| Requirement | Verdict | Method | Evidence | Judged on | Justification |
|---|---|---|---|---|---|
| SR-001 | verified | test | `crates/procage-cli/tests/run.rs::report_files_are_safe_from_the_child` | `b7209e3` + modified tree | A report path inside the writable workspace exits 125 and nothing runs; a link at the path is refused with its target unchanged; a link swapped in while the command runs does not redirect the write (the file was opened before the start); a directory is refused. crates/procage-cli/tests/run.rs::additions_are_listed_and_in_the_receipts_digest checks mode 0600. Passed on macOS, Linux T2 and T1 (just linux, just linux-t1). |
| SR-002 | verified | test | `crates/procage-cli/tests/run.rs::additions_are_listed_and_in_the_receipts_digest` | `b7209e3` + modified tree | --write is in the --dry-run policy, the summary and the receipt digest (the printed policy with the relaxations the report lists; none on macOS). a_command_that_did_not_start_is_125_126_or_127 runs a policy with a gap without --relax: exit 125, the gap and its accepting argument listed, the marker not created. Passed on macOS, T2 and T1. |
| SR-003 | verified | test | `crates/procage-cli/tests/run.rs::denials_are_escaped_and_suggestions_marked` | `b7209e3` + modified tree | A denied path with ESC [2K and CR appears as x\x1b[2K\x0dforged and procage's summary holds no raw ESC or CR (macOS; Linux reports system calls, not paths). The escaping function is unit-tested for C0, DEL, C1 and backslash in crates/procage-cli/src/out.rs. |
| SR-004 | verified | test | `crates/procage-cli/tests/run.rs::denials_are_escaped_and_suggestions_marked` | `b7209e3` + modified tree | A protect-rule denial prints 'suggestion [weakens]: leave out the protect rule', a missing write grant prints 'suggestion: allow writing', and the policy file is byte-identical after the run (macOS, where file denials are reported). |
| SR-005 | verified | test | `crates/procage-cli/tests/run.rs::a_policy_the_child_may_rewrite_is_called_out` | `b7209e3` + modified tree | A policy file inside the writable workspace gives the summary warning and policy_writable_by_child true in the report; outside it, neither. Passed on macOS, T2 and T1. |
| SR-006 | verified | test | `crates/procage-cli/tests/cli.rs::no_file_or_variable_changes_the_effective_policy` | `b7209e3` + modified tree | Files named like settings in the working directory and HOME and PROCAGE_* variables leave the --dry-run policy byte-identical. The source reads std::env only for args (no env::var call in crates/procage-cli/src). |
| SR-007 | verified | test | `crates/procage-cli/tests/run.rs::the_commands_status_passes_through` | `b7209e3` + modified tree | Exit codes 0, 1, 3, 125, 255 pass through with started true; a SIGTERM-killed command gives 143 and signal 15. a_command_that_did_not_start_is_125_126_or_127 gives 127, 126 and 125 with started false. crates/procage-cli/tests/cli.rs covers check, explain and diff 0/1/2 and usage errors 2. |
| SR-008 | verified | test | `crates/procage-cli/tests/run.rs::an_interrupt_is_passed_on_and_ends_the_run` | `b7209e3` + modified tree | SIGINT with a descendant ignoring it: exit 130, no process of the run left, receipt written with signal 2. the_command_receives_the_signal_and_a_second_one_ends_the_run: the command's own TERM trap runs and its status 7 passes through (no inherited mask); a command ignoring SIGINT survives the first and the second ends the run with 130. Passed on macOS, T2 and T1. |
| SR-009 | verified | test | `crates/procage-cli/tests/schema.rs::valid_fixtures_pass_both` | `b7209e3` + modified tree | Every preset version, every reference policy and mutated documents the reader accepts validate; the 20 invalid fixtures fail in both the schema and the reader; the schema's property names equal the writer's keys; every version the reader accepts has a schema; the bundle validates offline; the site copies are identical. $schema handling is the reader's (crates/procage-policy/tests/format.rs). |
| SR-010 | pending-ci | ci | `specs/059-cli/security/records/SR-010-20261218T230850Z.json` | `b7209e3` + modified tree | Locally the features gate compares procage-cli's normal graph (all targets) with procage's and finds only procage-cli and serde_json added; boon is a dev-dependency. No CI run is on record yet. |
| SR-011 | pending-ci | ci | `specs/059-cli/security/records/SR-011-20261218T230852Z.json` | `b7209e3` + modified tree | Locally procage-cli packages with its schema and README, and the release workflow lists it after procage with the first-publish token rule in a comment; the site page and both READMEs name 'cargo install procage-cli'. The publish itself, the token revocation and Trusted Publishing happen at the first release. |
| SR-012 | verified | test | `crates/procage-cli/tests/cli.rs::check_stops_reading_after_one_mebibyte` | `b7209e3` + modified tree | An endless stream on standard input: check - exits 2 naming the 1 MiB limit; the reader takes at most 1 MiB + 1 byte (source.rs read_document). |
| SR-013 | verified | review | `crates/procage-cli/tests/cli.rs::the_library_never_starts_the_command` | `b7209e3` + modified tree | The test searches the library, policy, proxy and binding sources for spawning or locating a procage binary and finds nothing; the library's suites ran without the binary installed (just ci, just linux). README and site/content/docs/cli.md call the command optional and keep the no-helper-binary claim. |
